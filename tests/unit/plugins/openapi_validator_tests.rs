use ferrum_edge::_test_support::finalize_synthetic_response_for_test;
use ferrum_edge::plugins::{
    HTTP_ONLY_PROTOCOLS, Plugin, PluginResult, RequestContext,
    openapi_validator::OpenapiValidator,
    priority,
    utils::content_encoding::{DecodeLimits, decode_content_encoding},
};
use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::plugin_utils::{assert_continue, assert_reject, create_test_proxy};
use ferrum_edge::time_compat::UtcTimestamp;

/// Stable client/log message for response-side decode/conversion failures.
/// Backend-controlled encoding details must not cross this boundary.
const SAFE_RESPONSE_DECODE_ERROR: &str =
    "Response body could not be safely decoded or converted for schema validation";

fn gzip_bytes(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

#[tokio::test]
async fn urlencoded_exploded_free_form_object_collects_unprefixed_children() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/labels",
            "path_regex": "^/labels$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "required": ["kind", "labels"],
                            "additionalProperties": false,
                            "properties": {
                                "kind": {"const": "fixed"},
                                "labels": {
                                    "type": "object",
                                    "required": ["red", "blue"],
                                    "additionalProperties": {"type": "integer"}
                                }
                            }
                        },
                        "encoding": {
                            "labels": {"style": "form", "explode": true}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/x-www-form-urlencoded");
    let mut ctx = post_ctx("/labels");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, b"kind=fixed&red=1&blue=2")
            .await,
    );
}

#[tokio::test]
async fn nested_composed_array_items_are_converted_before_form_validation() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/numbers",
            "path_regex": "^/numbers$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "type": "object",
                        "required": ["values"],
                        "properties": {
                            "values": {
                                "allOf": [{
                                    "anyOf": [
                                        {"type": "array", "items": {"type": "integer"}},
                                        {"type": "null"}
                                    ]
                                }]
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/x-www-form-urlencoded");
    let mut ctx = post_ctx("/numbers");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, b"values=1&values=2")
            .await,
    );
}

#[tokio::test]
async fn multipart_structured_object_uses_declared_json_content_type() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/profile",
            "path_regex": "^/profile$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["profile"],
                            "properties": {
                                "profile": {
                                    "type": "object",
                                    "required": ["name", "age"],
                                    "properties": {
                                        "name": {"const": "alice"},
                                        "age": {"type": "integer", "const": 42}
                                    }
                                }
                            }
                        },
                        "encoding": {
                            "profile": {"contentType": "application/json"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"profile\"\r\n",
        "Content-Type: application/json\r\n\r\n",
        "{\"name\":\"alice\",\"age\":42}\r\n",
        "--abc--\r\n"
    );
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let mut ctx = post_ctx("/profile");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
    );
}

#[tokio::test]
async fn multipart_exploded_free_form_object_and_nested_array_are_converted() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/mixed",
            "path_regex": "^/mixed$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["kind", "labels", "values"],
                            "additionalProperties": false,
                            "properties": {
                                "kind": {"const": "fixed"},
                                "labels": {
                                    "type": "object",
                                    "required": ["red", "blue"],
                                    "additionalProperties": {"type": "integer"}
                                },
                                "values": {
                                    "oneOf": [
                                        {"type": "array", "items": {"type": "integer"}},
                                        {"type": "null"}
                                    ]
                                }
                            }
                        },
                        "encoding": {
                            "labels": {"style": "form", "explode": true}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = concat!(
        "--abc\r\nContent-Disposition: form-data; name=\"kind\"\r\n\r\nfixed\r\n",
        "--abc\r\nContent-Disposition: form-data; name=\"red\"\r\n\r\n1\r\n",
        "--abc\r\nContent-Disposition: form-data; name=\"blue\"\r\n\r\n2\r\n",
        "--abc\r\nContent-Disposition: form-data; name=\"values\"\r\n\r\n3\r\n",
        "--abc\r\nContent-Disposition: form-data; name=\"values\"\r\n\r\n4\r\n",
        "--abc--\r\n"
    );
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let mut ctx = post_ctx("/mixed");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
    );
}

/// GHSA-v3j5-v4vg-qg4w: a non-object form or multipart schema describes one
/// value. A body with a single field name is converted and validated; a body
/// with several field names fails closed instead of validating whichever field
/// the per-request hash map yields first.
#[tokio::test]
async fn non_object_form_and_multipart_schemas_admit_exactly_one_field_name() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/scalar",
            "path_regex": "^/scalar$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {"type": "string", "const": "ok"},
                    "multipart/form-data": {"type": "string", "const": "ok"}
                }
            }
        }]
    }))
    .unwrap();

    let form = content_type_headers("application/x-www-form-urlencoded");
    let mut ctx = post_ctx("/scalar");
    ctx.headers = form.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &form, b"a=ok")
            .await,
    );
    let mut ctx = post_ctx("/scalar");
    ctx.headers = form.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &form, b"a=bad")
            .await,
        Some(400),
    );
    // Every ordering of a conforming and a non-conforming field is refused,
    // on every attempt.
    for body in ["a=ok&b=bad", "b=bad&a=ok", "a=bad&b=ok", "a=ok&b=ok"] {
        for _ in 0..8 {
            let mut ctx = post_ctx("/scalar");
            ctx.headers = form.clone();
            assert_reject(
                plugin
                    .on_final_request_body_with_context(&mut ctx, &form, body.as_bytes())
                    .await,
                Some(400),
            );
        }
    }

    let multipart = content_type_headers("multipart/form-data; boundary=abc");
    let single = concat!(
        "--abc\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n",
        "--abc--\r\n"
    );
    let mut ctx = post_ctx("/scalar");
    ctx.headers = multipart.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &multipart, single.as_bytes())
            .await,
    );
    let two = concat!(
        "--abc\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n",
        "--abc\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nbad\r\n",
        "--abc--\r\n"
    );
    for _ in 0..8 {
        let mut ctx = post_ctx("/scalar");
        ctx.headers = multipart.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &multipart, two.as_bytes())
                .await,
            Some(400),
        );
    }
}

#[test]
fn multiple_exploded_free_form_objects_are_rejected_as_ambiguous() {
    let result = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/ambiguous",
            "path_regex": "^/ambiguous$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "left": {"type": "object"},
                                "right": {"type": "object"}
                            }
                        },
                        "encoding": {
                            "left": {"style": "form", "explode": true},
                            "right": {"style": "form", "explode": true}
                        }
                    }
                }
            }
        }]
    }));
    let error = match result {
        Ok(_) => panic!("unprefixed dynamic keys cannot be assigned to two free-form objects"),
        Err(error) => error,
    };
    assert!(error.contains("multiple explode=true free-form object properties"));
}

fn brotli_bytes(body: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    let mut input = body;
    brotli::BrotliCompress(
        &mut input,
        &mut encoded,
        &brotli::enc::BrotliEncoderParams::default(),
    )
    .unwrap();
    encoded
}

fn encoding_headers(encoding: &str) -> HashMap<String, String> {
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), encoding.to_string());
    headers
}

fn request_error(ctx: &RequestContext) -> Option<&str> {
    ctx.metadata
        .get("openapi_validator.request_error")
        .map(String::as_str)
}

fn response_error(ctx: &RequestContext) -> Option<&str> {
    ctx.metadata
        .get("openapi_validator.response_error")
        .map(String::as_str)
}

fn validator_config(mode: &str) -> serde_json::Value {
    json!({
        "enforcement_mode": mode,
        "schema_draft": "draft7",
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_required": true,
            "request_body": {
                "content": {
                    "application/json": {
                        "type": "object",
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string"}
                        }
                    }
                }
            },
            "responses": {
                "200": {
                    "application/json": {
                        "type": "object",
                        "required": ["ok"],
                        "properties": {"ok": {"type": "boolean"}}
                    }
                },
                "default": {
                    "application/json": {
                        "type": "object",
                        "required": ["error"],
                        "properties": {"error": {"type": "string"}}
                    }
                }
            }
        }]
    })
}

fn json_headers() -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), "application/json".to_string())])
}

fn content_type_headers(content_type: &str) -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), content_type.to_string())])
}

fn post_ctx(path: &str) -> RequestContext {
    let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), path.into());
    ctx.headers = json_headers();
    ctx
}

#[test]
fn metadata_and_protocol_scope() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    assert_eq!(plugin.name(), "openapi_validator");
    assert_eq!(plugin.priority(), priority::OPENAPI_VALIDATOR);
    assert_eq!(plugin.supported_protocols(), HTTP_ONLY_PROTOCOLS);
    assert!(plugin.requires_request_body_buffering());
    assert!(plugin.requires_response_body_buffering());
    assert!(plugin.needs_final_request_body_context());
}

#[test]
fn invalid_configs_are_rejected() {
    for config in [
        json!("bad"),
        json!({}),
        json!({"operations": []}),
        json!({"enforcement_mode": "monitor", "operations": []}),
        json!({"operations": [{"method": "GET", "path_template": "/x", "path_regex": "["}]}),
        json!({
            "operations": [{
                "method": "POST",
                "path_template": "/x",
                "path_regex": "^/x$",
                "request_body_required": "true"
            }]
        }),
        json!({
            "operations": [{
                "method": "POST",
                "path_template": "/x",
                "path_regex": "^/x$",
                "request_body": {"content": {"application/json": {"type": "not-a-type"}}}
            }]
        }),
    ] {
        assert!(
            OpenapiValidator::new(&config).is_err(),
            "config should fail: {config:?}"
        );
    }
}

#[tokio::test]
async fn disabled_mode_skips_matching_and_buffering() {
    let plugin = OpenapiValidator::new(&validator_config("disabled")).unwrap();
    let mut ctx = post_ctx("/missing");
    let mut headers = json_headers();

    assert!(!plugin.requires_request_body_buffering());
    assert!(!plugin.requires_response_body_buffering());
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.mode")
            .map(String::as_str),
        Some("disabled")
    );
}

#[tokio::test]
async fn request_validation_blocks_or_logs_by_mode() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    let mut ctx = post_ctx("/items");
    assert!(plugin.should_buffer_request_body(&ctx));
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), br#"{"id":1}"#)
            .await,
        Some(400),
    );
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.action")
            .map(String::as_str),
        Some("rejected_request")
    );

    let plugin = OpenapiValidator::new(&validator_config("log_only")).unwrap();
    let mut ctx = post_ctx("/items");
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), br#"{"id":1}"#)
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.action")
            .map(String::as_str),
        Some("logged_request_mismatch")
    );
}

#[tokio::test]
async fn required_request_body_is_checked_without_a_content_type() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    let mut ctx = post_ctx("/items");
    ctx.headers.clear();
    assert!(
        plugin.should_buffer_request_body(&ctx),
        "required-body presence must be checked independently of media selection"
    );
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &HashMap::new(), b"")
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn delete_request_with_schema_buffers_and_validates_body() {
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "block",
        "operations": [{
            "method": "DELETE",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_required": true,
            "request_body": {
                "content": {
                    "application/json": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                            "id": {"type": "string"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "DELETE".into(), "/items".into());
    ctx.headers = json_headers();
    assert!(plugin.should_buffer_request_body(&ctx));
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), br#"{}"#)
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn valid_request_and_gzip_body_continue() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    let mut ctx = post_ctx("/items");
    let headers = encoding_headers("gzip");
    let body = gzip_bytes(br#"{"name":"book"}"#);

    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &body)
            .await,
    );
}

#[tokio::test]
async fn hand_authored_full_paths_match_independently_of_listen_path_stripping() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [
            {
                "method": "POST",
                "path_template": "/p2/oas2/items",
                "path_regex": "^/p2/oas2/items$"
            },
            {
                "method": "POST",
                "path_template": "/p2/oas2/items/{id}",
                "path_regex": "^/p2/oas2/items/[^/]+$"
            }
        ]
    }))
    .unwrap();

    for strip_listen_path in [true, false] {
        let mut proxy = create_test_proxy();
        proxy.listen_path = Some("/p2/oas2".to_string());
        proxy.strip_listen_path = strip_listen_path;
        let proxy = Arc::new(proxy);

        for (path, label) in [
            ("/p2/oas2/items", "POST /p2/oas2/items"),
            ("/p2/oas2/items/42", "POST /p2/oas2/items/{id}"),
        ] {
            let mut ctx = post_ctx(path);
            ctx.matched_proxy = Some(Arc::clone(&proxy));
            let mut headers = json_headers();
            assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
            assert_eq!(
                ctx.metadata
                    .get("openapi_validator.matched_operation")
                    .map(String::as_str),
                Some(label)
            );
        }

        for path in [
            "/items",
            "/items/42",
            "/p2/oas2/unknown",
            "/p2/oas2/items/",
            "/p2/oas2/items/42/extra",
            "/p2/oas2/p2/oas2/items",
        ] {
            let mut ctx = post_ctx(path);
            ctx.matched_proxy = Some(Arc::clone(&proxy));
            let mut headers = json_headers();
            assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(400));
        }
    }
}

#[tokio::test]
async fn unknown_operation_is_rejected_before_proxy() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    let mut ctx = post_ctx("/missing");
    let mut headers = json_headers();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert_reject(result, Some(400));
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.request_error")
            .map(String::as_str),
        // The request target is not interpolated: this detail is exported by
        // every logging sink and a path segment can carry a credential
        // (GHSA-5p2h-fq6q-gwh9).
        Some("No OpenAPI operation matched this request")
    );
}

#[tokio::test]
async fn unknown_operation_problem_title_is_precise_for_get_without_body() {
    let plugin = OpenapiValidator::new(&json!({
        "fail_on_unknown_operation": true,
        "operations": [{
            "method": "POST",
            "path_template": "/echo",
            "path_regex": "^/echo$",
            "request_body": {
                "content": {
                    "application/json": {
                        "type": "object",
                        "required": ["name"],
                        "properties": {"name": {"type": "string"}}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/p/oapi".into());
    let mut headers = HashMap::new();

    match plugin.before_proxy(&mut ctx, &mut headers).await {
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 400);
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/problem+json")
            );
            let problem: Value = serde_json::from_str(&body).expect("problem+json body");
            assert_eq!(
                problem.get("title").and_then(Value::as_str),
                Some("Unknown OpenAPI operation")
            );
            assert_eq!(
                problem.get("detail").and_then(Value::as_str),
                Some("No OpenAPI operation matched this request")
            );
            assert_eq!(problem.get("operation"), Some(&Value::Null));
            assert!(
                !body.contains("Request body validation failed"),
                "unknown operation must not use schema-validation title: {body}"
            );
        }
        other => panic!("expected unknown-operation reject, got {other:?}"),
    }
}

#[tokio::test]
async fn schema_validation_problem_title_is_unchanged_for_request_body_mismatch() {
    let plugin = OpenapiValidator::new(&json!({
        "fail_on_unknown_operation": true,
        "operations": [{
            "method": "POST",
            "path_template": "/echo",
            "path_regex": "^/echo$",
            "request_body": {
                "content": {
                    "application/json": {
                        "type": "object",
                        "required": ["name"],
                        "properties": {"name": {"type": "string"}}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/echo");
    let headers = json_headers();

    match plugin
        .on_final_request_body_with_context(&mut ctx, &headers, br#"{"nope":1}"#)
        .await
    {
        PluginResult::Reject { body, .. } => {
            let problem: Value = serde_json::from_str(&body).expect("problem+json body");
            assert_eq!(
                problem.get("title").and_then(Value::as_str),
                Some("Request body validation failed")
            );
            assert!(
                problem
                    .get("detail")
                    .and_then(Value::as_str)
                    .is_some_and(|detail| !detail.contains("No OpenAPI operation matched")),
                "schema failures must keep schema diagnostics: {body}"
            );
        }
        other => panic!("expected schema-validation reject, got {other:?}"),
    }
}

#[test]
fn file_mode_config_requires_generated_operations_table() {
    let err = OpenapiValidator::new(&json!({
        "fail_on_unknown_operation": true
    }))
    .err()
    .expect("operations is required for direct/file-mode config");
    assert!(
        err.contains("`operations` is required"),
        "expected operations requirement error, got: {err}"
    );
}

#[tokio::test]
async fn literal_path_beats_parameter_path() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [
            {"method": "GET", "path_template": "/users/{id}", "path_regex": "^/users/[^/]+$"},
            {"method": "GET", "path_template": "/users/me", "path_regex": "^/users/me$"}
        ]
    }))
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/users/me".into());
    let mut headers = HashMap::new();

    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.matched_operation")
            .map(String::as_str),
        Some("GET /users/me")
    );
    assert!(
        !ctx.metadata.keys().any(|key| key
            .starts_with("openapi_validator.matched_operation_method.")
            || key.starts_with("openapi_validator.matched_operation_index.")),
        "internal operation cache keys must not be exposed in metadata: {:?}",
        ctx.metadata
    );
}

#[tokio::test]
async fn bypass_header_skips_buffering_and_validation() {
    let config = json!({
        "schema_draft": "draft7",
        "bypass": {"header_present": {"x-bypass-validator": "bypass-secret-0123456789"}},
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {"content": {"application/json": {"type": "object"}}}
        }]
    });
    let plugin = OpenapiValidator::new(&config).unwrap();
    let mut ctx = post_ctx("/items");
    ctx.headers.insert(
        "x-bypass-validator".to_string(),
        "bypass-secret-0123456789".to_string(),
    );
    let mut headers = ctx.headers.clone();

    assert!(!plugin.should_buffer_request_body(&ctx));
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.skip_reason")
            .map(String::as_str),
        Some("bypass_header")
    );
    assert!(
        !ctx.metadata
            .keys()
            .any(|key| key.starts_with("openapi_validator.skip_reason.")),
        "internal skip cache keys must not be exposed in metadata: {:?}",
        ctx.metadata
    );
}

#[tokio::test]
async fn bypass_header_uses_before_proxy_headers_when_ctx_headers_are_moved() {
    let config = json!({
        "schema_draft": "draft7",
        "bypass": {"header_present": {"x-bypass-validator": "bypass-secret-0123456789"}},
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {"content": {"application/json": {"type": "object"}}},
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    });
    let plugin = OpenapiValidator::new(&config).unwrap();
    let mut ctx = post_ctx("/missing");
    ctx.headers.insert(
        "x-bypass-validator".to_string(),
        "bypass-secret-0123456789".to_string(),
    );
    let mut headers = std::mem::take(&mut ctx.headers);

    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.skip_reason")
            .map(String::as_str),
        Some("bypass_header")
    );
    assert!(!plugin.should_buffer_response_body(&ctx));
}

#[tokio::test]
async fn response_validation_uses_default_and_strict_missing_schema() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    let mut ctx = post_ctx("/items");
    assert!(plugin.should_buffer_response_body(&ctx));

    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), br#"{"ok":"yes"}"#)
            .await,
        Some(502),
    );

    let mut ctx = post_ctx("/items");
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 404, &json_headers(), br#"{"error":"missing"}"#)
            .await,
    );

    let strict = OpenapiValidator::new(&json!({
        "fail_on_missing_response_schema": true,
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/items");
    let result = strict
        .on_final_response_body(&mut ctx, 201, &json_headers(), br#"{}"#)
        .await;
    assert!(matches!(
        result,
        PluginResult::Reject {
            status_code: 502,
            ..
        }
    ));
}

#[tokio::test]
async fn response_sse_intent_is_conservative_and_genuine_stream_fails_closed() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    let mut ctx = post_ctx("/items");
    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());
    assert!(plugin.should_buffer_response_body(&ctx));

    let mut response_headers = content_type_headers("text/event-stream");
    assert!(plugin.may_release_response_body_under_retries(&ctx));
    assert!(plugin.should_release_response_body_under_retries(&ctx, 200, &response_headers));
    assert!(
        plugin.should_release_response_body_before_content_type_rewrite(
            &ctx,
            200,
            &response_headers,
        )
    );
    let json_profile_headers = content_type_headers("application/json; profile=event-stream");
    assert!(!plugin.should_release_response_body_under_retries(&ctx, 200, &json_profile_headers,));
    assert!(
        !plugin.should_release_response_body_before_content_type_rewrite(
            &ctx,
            200,
            &json_profile_headers,
        )
    );
    assert!(!plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("text/event-stream"),
        200,
        &response_headers,
    ));
    assert!(plugin.should_buffer_response_body_for_content_type(&ctx, None, 200, &HashMap::new(),));
    assert!(plugin.should_buffer_response_body_for_content_type(
        &ctx,
        Some("application/json; profile=event-stream"),
        200,
        &HashMap::new(),
    ));
    assert_reject(
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
        Some(502),
    );
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.action")
            .map(String::as_str),
        Some("rejected_response")
    );

    let log_only = OpenapiValidator::new(&validator_config("log_only")).unwrap();
    let mut log_ctx = post_ctx("/items");
    let mut log_headers = content_type_headers("text/event-stream");
    assert_continue(
        log_only
            .after_proxy(&mut log_ctx, 200, &mut log_headers)
            .await,
    );
    assert_eq!(
        log_ctx
            .metadata
            .get("openapi_validator.action")
            .map(String::as_str),
        Some("logged_response_mismatch")
    );
}

#[tokio::test]
async fn xml_request_validation_honors_xml_metadata() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "order"},
                        "required": ["id", "quantity"],
                        "additionalProperties": false,
                        "properties": {
                            "id": {"type": "string", "xml": {"attribute": true}},
                            "quantity": {"type": "integer", "xml": {"name": "qty"}}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/orders");
    ctx.headers = content_type_headers("application/xml");
    let headers = ctx.headers.clone();

    assert!(plugin.should_buffer_request_body(&ctx));
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<order id="A-1"><qty>3</qty></order>"#,
            )
            .await,
    );

    let mut ctx = post_ctx("/orders");
    ctx.headers = content_type_headers("application/xml");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/xml"),
                br#"<order><qty>bad</qty></order>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/orders");
    ctx.headers = content_type_headers("application/xml");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/xml"),
                br#"<order id="A-1" extra="nope"><qty>3</qty></order>"#,
            )
            .await,
        Some(400),
    );

    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/docs",
            "path_regex": "^/docs$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "doc"},
                        "properties": {
                            "body": {"type": "string"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/docs");
    ctx.headers = content_type_headers("application/xml");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/xml"),
                br#"<doc><body><![CDATA[<!doctype html>]]></body></doc>"#,
            )
            .await,
    );
}

#[tokio::test]
async fn xml_request_validation_rejects_wrong_root_and_accepts_top_level_arrays() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/expected-root",
            "path_regex": "^/expected-root$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "expected"},
                        "additionalProperties": false
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/xml");
    let mut ctx = post_ctx("/expected-root");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, br#"<wrong/>"#)
            .await,
        Some(400),
    );

    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/values",
            "path_regex": "^/values$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "array",
                        "xml": {"name": "values"},
                        "items": {"type": "integer"}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/values");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<values><value>1</value><value>2</value></values>"#,
            )
            .await,
    );
}

#[tokio::test]
async fn xml_preserves_additional_properties_and_leaf_attributes() {
    // #3020: additionalProperties subschema must see unknown XML members.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/extra",
            "path_regex": "^/extra$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {
                            "known": {"type": "string"}
                        },
                        "additionalProperties": {"type": "integer"}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/xml");
    let mut ctx = post_ctx("/extra");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><known>x</known><extra>not-an-integer</extra></root>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/extra");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><known>x</known><extra>7</extra></root>"#,
            )
            .await,
    );
    // Distinct attribute namespaces may reuse one local name, but the JSON
    // instance cannot represent both without a first/last-win differential.
    let mut ctx = post_ctx("/extra");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:a="urn:a" xmlns:b="urn:b" a:extra="7" b:extra="8">
                    <known>x</known>
                </root>"#,
            )
            .await,
        Some(400),
    );

    // Omitted additionalProperties still preserves members for object-wide keywords.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/max",
            "path_regex": "^/max$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "maxProperties": 1,
                        "properties": {
                            "known": {"type": "string"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/max");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><known>x</known><extra>1</extra></root>"#,
            )
            .await,
        Some(400),
    );

    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/pattern",
            "path_regex": "^/pattern$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {
                            "known": {"type": "string"}
                        },
                        "patternProperties": {
                            "^x_": {"type": "integer"}
                        },
                        "additionalProperties": false
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/pattern");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><known>x</known><x_count>3</x_count></root>"#,
            )
            .await,
    );
    let mut ctx = post_ctx("/pattern");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><known>x</known><x_count>nope</x_count></root>"#,
            )
            .await,
        Some(400),
    );

    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/names",
            "path_regex": "^/names$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "propertyNames": {"pattern": "^[a-z]+$"},
                        "additionalProperties": {"type": "string"}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/names");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><BadName>x</BadName></root>"#,
            )
            .await,
        Some(400),
    );

    // Leaf attributes must survive generic conversion for empty property maps.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/leaf",
            "path_regex": "^/leaf$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "required": ["flag"],
                        "properties": {},
                        "additionalProperties": {"type": "string"}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/leaf");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, br#"<root flag="on"/>"#)
            .await,
    );

    // Repeated unknown elements preserve multiplicity for schema evaluation.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/multi",
            "path_regex": "^/multi$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {
                            "known": {"type": "string"}
                        },
                        "additionalProperties": {"type": "integer"}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/multi");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><known>x</known><extra>1</extra><extra>2</extra></root>"#,
            )
            .await,
        Some(400),
    );

    // A schema with no declared properties must still use its typed
    // additionalProperties schema during XML conversion.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/only-additional",
            "path_regex": "^/only-additional$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {},
                        "additionalProperties": {"type": "integer"}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/only-additional");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><count>7</count></root>"#,
            )
            .await,
    );

    // Distinct expanded names cannot collapse into one local-name JSON key.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/ambiguous-additional",
            "path_regex": "^/ambiguous-additional$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {},
                        "additionalProperties": true
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/ambiguous-additional");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:a="urn:a" xmlns:b="urn:b"><a:extra>one</a:extra><b:extra>two</b:extra></root>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/ambiguous-additional");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root extra="attribute"><extra>element</extra></root>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/ambiguous-additional");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><extra><item>one</item><item>two</item></extra></root>"#,
            )
            .await,
    );
}

#[tokio::test]
async fn xml_rejects_repeated_scalar_elements_fail_closed() {
    // #3021: duplicate scalar elements must not first-win.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/role",
            "path_regex": "^/role$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "required": ["role"],
                        "additionalProperties": false,
                        "properties": {
                            "role": {"type": "string", "const": "user"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/xml");

    // First-win style hostile document: first is valid, second would escalate.
    let mut ctx = post_ctx("/role");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><role>user</role><role>admin</role></root>"#,
            )
            .await,
        Some(400),
    );
    // Last-win style hostile document: last is valid, first would be ignored.
    let mut ctx = post_ctx("/role");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><role>admin</role><role>user</role></root>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/role");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><role>user</role></root>"#,
            )
            .await,
    );

    // Arrays continue to preserve ordered repeated elements.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/tags",
            "path_regex": "^/tags$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "required": ["tags"],
                        "additionalProperties": false,
                        "properties": {
                            "tags": {
                                "type": "array",
                                "minItems": 2,
                                "items": {"type": "string", "xml": {"name": "tag"}}
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/tags");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><tag>a</tag><tag>b</tag></root>"#,
            )
            .await,
    );

    // Wrapped arrays reject repeated wrappers.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/wrapped",
            "path_regex": "^/wrapped$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {
                            "tags": {
                                "type": "array",
                                "xml": {"name": "tags", "wrapped": true},
                                "items": {"type": "string", "xml": {"name": "tag"}}
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/wrapped");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><tags><tag>a</tag></tags><tags><tag>b</tag></tags></root>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/wrapped");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><tags><tag>a</tag><tag>b</tag></tags></root>"#,
            )
            .await,
    );
}

#[tokio::test]
async fn xml_comment_split_scalar_never_validates_as_prefix() {
    // A comment inside a scalar element splits roxmltree's character data into
    // separate text runs while a backend that drops comments concatenates them.
    // Validation must not accept the prefix alone.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "order"},
                        "required": ["quantity"],
                        "additionalProperties": false,
                        "properties": {
                            "quantity": {
                                "type": "integer",
                                "maximum": 9,
                                "xml": {"name": "qty"}
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/xml");

    let mut ctx = post_ctx("/orders");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<order><qty>1<!---->000</qty></order>"#,
            )
            .await,
        Some(400),
    );

    let mut ctx = post_ctx("/orders");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<order><qty>3</qty></order>"#,
            )
            .await,
    );
}

#[tokio::test]
async fn xml_comment_between_elements_still_accepted() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "order"},
                        "required": ["quantity"],
                        "additionalProperties": false,
                        "properties": {
                            "quantity": {
                                "type": "integer",
                                "maximum": 9,
                                "xml": {"name": "qty"}
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/xml");
    let mut ctx = post_ctx("/orders");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<order><!-- routing hint --><qty>3</qty></order>"#,
            )
            .await,
    );
}

#[tokio::test]
async fn xml_comment_split_mixed_content_text_never_validates_as_prefix() {
    // generic_xml_node_to_value models inter-element text as "#text". A comment
    // inside that text must not reduce validation to the prefix alone.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/payload",
            "path_regex": "^/payload$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {
                            "known": {"type": "string"}
                        },
                        "additionalProperties": true
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/xml");

    let mut ctx = post_ctx("/payload");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><known>ok</known><payload>pre<!---->fix<part>1</part></payload></root>"#,
            )
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn xml_namespace_and_prefix_metadata_fail_closed() {
    // #3022: honor xml.namespace / xml.prefix via expanded-name matching.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/ns",
            "path_regex": "^/ns$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "required": ["name"],
                        "additionalProperties": false,
                        "properties": {
                            "name": {
                                "type": "string",
                                "const": "approved",
                                "xml": {
                                    "name": "name",
                                    "namespace": "https://trusted.example/schema",
                                    "prefix": "trusted"
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/xml");

    // Wrong namespace, matching local name + const: must reject.
    let mut ctx = post_ctx("/ns");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:evil="https://attacker.example/schema"><evil:name>approved</evil:name></root>"#,
            )
            .await,
        Some(400),
    );
    // Unqualified element when a namespace is required: reject.
    let mut ctx = post_ctx("/ns");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root><name>approved</name></root>"#,
            )
            .await,
        Some(400),
    );
    // Prefix alias bound to the required URI: accept.
    let mut ctx = post_ctx("/ns");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:other="https://trusted.example/schema"><other:name>approved</other:name></root>"#,
            )
            .await,
    );
    // Default namespace with the required URI: accept.
    let mut ctx = post_ctx("/ns");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns="https://trusted.example/schema"><name>approved</name></root>"#,
            )
            .await,
    );

    // Attribute namespaces.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/attr",
            "path_regex": "^/attr$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "required": ["id"],
                        "additionalProperties": false,
                        "properties": {
                            "id": {
                                "type": "string",
                                "const": "A-1",
                                "xml": {
                                    "name": "id",
                                    "attribute": true,
                                    "namespace": "https://trusted.example/schema",
                                    "prefix": "trusted"
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/attr");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:evil="https://attacker.example/schema" evil:id="A-1"/>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/attr");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:trusted="https://trusted.example/schema" trusted:id="A-1"/>"#,
            )
            .await,
    );

    // Array item / wrapper namespaces.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "required": ["items"],
                        "additionalProperties": false,
                        "properties": {
                            "items": {
                                "type": "array",
                                "minItems": 1,
                                "xml": {
                                    "name": "items",
                                    "wrapped": true,
                                    "namespace": "https://trusted.example/schema",
                                    "prefix": "trusted"
                                },
                                "items": {
                                    "type": "string",
                                    "xml": {
                                        "name": "item",
                                        "namespace": "https://trusted.example/schema",
                                        "prefix": "trusted"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/items");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:evil="https://attacker.example/schema"><evil:items><evil:item>a</evil:item></evil:items></root>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/items");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:trusted="https://trusted.example/schema"><trusted:items><trusted:item>a</trusted:item></trusted:items></root>"#,
            )
            .await,
    );
}

#[tokio::test]
async fn xml_hardening_preserves_draft7_and_draft202012() {
    for draft in ["draft7", "draft2020-12"] {
        let plugin = OpenapiValidator::new(&json!({
            "schema_draft": draft,
            "operations": [{
                "method": "POST",
                "path_template": "/draft",
                "path_regex": "^/draft$",
                "request_body": {
                    "content": {
                        "application/xml": {
                            "type": "object",
                            "xml": {"name": "root"},
                            "required": ["role"],
                            "additionalProperties": {"type": "integer"},
                            "properties": {
                                "role": {
                                    "type": "string",
                                    "const": "user",
                                    "xml": {
                                        "name": "role",
                                        "namespace": "https://trusted.example/schema",
                                        "prefix": "trusted"
                                    }
                                }
                            }
                        }
                    }
                }
            }]
        }))
        .unwrap_or_else(|error| panic!("draft {draft} must admit XML schemas: {error}"));
        let headers = content_type_headers("application/xml");

        let mut ctx = post_ctx("/draft");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:trusted="https://trusted.example/schema"><trusted:role>user</trusted:role><extra>9</extra></root>"#,
                )
                .await,
        );
        let mut ctx = post_ctx("/draft");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:trusted="https://trusted.example/schema"><trusted:role>user</trusted:role><trusted:role>admin</trusted:role></root>"#,
                )
                .await,
            Some(400),
        );
        let mut ctx = post_ctx("/draft");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:evil="https://attacker.example/schema"><evil:role>user</evil:role></root>"#,
                )
                .await,
            Some(400),
        );
    }
}

#[tokio::test]
async fn xml_wrong_namespace_cannot_rebind_modeled_json_key() {
    // Optional modeled properties: rejection must come from the wrong-namespace
    // collision itself, not from a missing required member (#3022). Covers
    // additionalProperties omitted and true for scalar elements, attributes,
    // wrapped arrays, and unwrapped arrays.
    let headers = content_type_headers("application/xml");

    for additional in [Value::Null, json!(true)] {
        let mut body_schema = json!({
            "type": "object",
            "xml": {"name": "root"},
            "properties": {
                "role": {
                    "type": "string",
                    "const": "user",
                    "xml": {
                        "name": "role",
                        "namespace": "https://trusted.example/schema",
                        "prefix": "trusted"
                    }
                }
            }
        });
        if !additional.is_null() {
            body_schema
                .as_object_mut()
                .unwrap()
                .insert("additionalProperties".to_string(), additional.clone());
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/rebind",
                "path_regex": "^/rebind$",
                "request_body": {
                    "content": {
                        "application/xml": body_schema
                    }
                }
            }]
        }))
        .unwrap_or_else(|error| {
            panic!("schema with additionalProperties={additional} must admit: {error}")
        });

        // Wrong-namespace local alone must fail closed (property is optional).
        let mut ctx = post_ctx("/rebind");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:evil="https://attacker.example/schema"><evil:role>user</evil:role></root>"#,
                )
                .await,
            Some(400),
        );
        // Empty root is accepted when the modeled property is optional.
        let mut ctx = post_ctx("/rebind");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, br#"<root/>"#)
                .await,
        );
        // Correct URI under an arbitrary prefix still accepted; unrelated
        // additional members still materialize when allowed.
        let mut ctx = post_ctx("/rebind");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:other="https://trusted.example/schema"><other:role>user</other:role><note>ok</note></root>"#,
                )
                .await,
        );
    }

    // Optional wrong-namespace attribute with additionalProperties omitted/true.
    for additional in [Value::Null, json!(true)] {
        let mut body_schema = json!({
            "type": "object",
            "xml": {"name": "root"},
            "properties": {
                "id": {
                    "type": "string",
                    "const": "A-1",
                    "xml": {
                        "name": "id",
                        "attribute": true,
                        "namespace": "https://trusted.example/schema",
                        "prefix": "trusted"
                    }
                }
            }
        });
        if !additional.is_null() {
            body_schema
                .as_object_mut()
                .unwrap()
                .insert("additionalProperties".to_string(), additional.clone());
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/attr-rebind",
                "path_regex": "^/attr-rebind$",
                "request_body": {
                    "content": {
                        "application/xml": body_schema
                    }
                }
            }]
        }))
        .unwrap();

        let mut ctx = post_ctx("/attr-rebind");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:evil="https://attacker.example/schema" evil:id="A-1"/>"#,
                )
                .await,
            Some(400),
        );
        let mut ctx = post_ctx("/attr-rebind");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, br#"<root/>"#)
                .await,
        );
        let mut ctx = post_ctx("/attr-rebind");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:alias="https://trusted.example/schema" alias:id="A-1" note="ok"/>"#,
                )
                .await,
        );
    }

    // Optional wrapped array: wrong-namespace wrapper must reject on its own
    // for additionalProperties omitted and true. Correct wrapper + wrong-
    // namespace item local must also reject (not silently drop the item).
    for additional in [Value::Null, json!(true)] {
        let mut body_schema = json!({
            "type": "object",
            "xml": {"name": "root"},
            "properties": {
                "items": {
                    "type": "array",
                    "xml": {
                        "name": "items",
                        "wrapped": true,
                        "namespace": "https://trusted.example/schema",
                        "prefix": "trusted"
                    },
                    "items": {
                        "type": "string",
                        "xml": {
                            "name": "item",
                            "namespace": "https://trusted.example/schema",
                            "prefix": "trusted"
                        }
                    }
                }
            }
        });
        if !additional.is_null() {
            body_schema
                .as_object_mut()
                .unwrap()
                .insert("additionalProperties".to_string(), additional.clone());
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/wrapped-rebind",
                "path_regex": "^/wrapped-rebind$",
                "request_body": {
                    "content": {
                        "application/xml": body_schema
                    }
                }
            }]
        }))
        .unwrap_or_else(|error| {
            panic!("wrapped schema with additionalProperties={additional} must admit: {error}")
        });
        let mut ctx = post_ctx("/wrapped-rebind");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:evil="https://attacker.example/schema"><evil:items><evil:item>a</evil:item></evil:items></root>"#,
                )
                .await,
            Some(400),
        );
        // Wrong-namespace item local at the object level also fails closed.
        let mut ctx = post_ctx("/wrapped-rebind");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:evil="https://attacker.example/schema"><evil:item>a</evil:item></root>"#,
                )
                .await,
            Some(400),
        );
        // Correct wrapper + wrong-namespace modeled item local must reject
        // (optional array must not silently become empty / pass).
        let mut ctx = post_ctx("/wrapped-rebind");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:t="https://trusted.example/schema" xmlns:e="https://attacker.example/schema"><t:items><e:item>a</e:item></t:items></root>"#,
                )
                .await,
            Some(400),
        );
        // Mixed correct + wrong-namespace item under the wrapper still rejects.
        let mut ctx = post_ctx("/wrapped-rebind");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:t="https://trusted.example/schema" xmlns:e="https://attacker.example/schema"><t:items><t:item>a</t:item><e:item>b</e:item></t:items></root>"#,
                )
                .await,
            Some(400),
        );
        // Correct URI under an arbitrary prefix accepted; unrelated object-level
        // children remain representable alongside the array.
        let mut ctx = post_ctx("/wrapped-rebind");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:x="https://trusted.example/schema"><x:items><x:item>a</x:item></x:items><note>ok</note></root>"#,
                )
                .await,
        );
    }

    // Nested/composed array item schema: xml.namespace on items resolved through
    // allOf must still reject wrong-namespace children inside a correct wrapper.
    for additional in [Value::Null, json!(true)] {
        let mut body_schema = json!({
            "type": "object",
            "xml": {"name": "root"},
            "properties": {
                "items": {
                    "type": "array",
                    "xml": {
                        "name": "items",
                        "wrapped": true,
                        "namespace": "https://trusted.example/schema",
                        "prefix": "trusted"
                    },
                    "allOf": [{
                        "items": {
                            "type": "string",
                            "xml": {
                                "name": "item",
                                "namespace": "https://trusted.example/schema",
                                "prefix": "trusted"
                            }
                        }
                    }]
                }
            }
        });
        if !additional.is_null() {
            body_schema
                .as_object_mut()
                .unwrap()
                .insert("additionalProperties".to_string(), additional.clone());
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/wrapped-composed-rebind",
                "path_regex": "^/wrapped-composed-rebind$",
                "request_body": {
                    "content": {
                        "application/xml": body_schema
                    }
                }
            }]
        }))
        .unwrap_or_else(|error| {
            panic!(
                "composed wrapped schema with additionalProperties={additional} must admit: {error}"
            )
        });
        let mut ctx = post_ctx("/wrapped-composed-rebind");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:t="https://trusted.example/schema" xmlns:e="https://attacker.example/schema"><t:items><e:item>a</e:item></t:items></root>"#,
                )
                .await,
            Some(400),
        );
        let mut ctx = post_ctx("/wrapped-composed-rebind");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:t="https://trusted.example/schema"><t:items><t:item>a</t:item></t:items><note>ok</note></root>"#,
                )
                .await,
        );
    }

    // Optional unwrapped array with additionalProperties omitted and true.
    for additional in [Value::Null, json!(true)] {
        let mut body_schema = json!({
            "type": "object",
            "xml": {"name": "root"},
            "properties": {
                "tags": {
                    "type": "array",
                    "xml": {
                        "namespace": "https://trusted.example/schema",
                        "prefix": "trusted"
                    },
                    "items": {
                        "type": "string",
                        "xml": {
                            "name": "tags",
                            "namespace": "https://trusted.example/schema",
                            "prefix": "trusted"
                        }
                    }
                }
            }
        });
        if !additional.is_null() {
            body_schema
                .as_object_mut()
                .unwrap()
                .insert("additionalProperties".to_string(), additional.clone());
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/unwrapped-rebind",
                "path_regex": "^/unwrapped-rebind$",
                "request_body": {
                    "content": {
                        "application/xml": body_schema
                    }
                }
            }]
        }))
        .unwrap_or_else(|error| {
            panic!("unwrapped schema with additionalProperties={additional} must admit: {error}")
        });
        let mut ctx = post_ctx("/unwrapped-rebind");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:evil="https://attacker.example/schema"><evil:tags>a</evil:tags></root>"#,
                )
                .await,
            Some(400),
        );
        let mut ctx = post_ctx("/unwrapped-rebind");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root xmlns:trusted="https://trusted.example/schema"><trusted:tags>a</trusted:tags><note>ok</note></root>"#,
                )
                .await,
        );
    }

    // Properties that omit xml.namespace still match by local name only.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/local-only",
            "path_regex": "^/local-only$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {
                            "role": {
                                "type": "string",
                                "const": "user",
                                "xml": {"name": "role"}
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/local-only");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:any="https://attacker.example/schema"><any:role>user</any:role></root>"#,
            )
            .await,
    );

    // Root xml.namespace still requires a matching root expanded name when
    // xml.name is present.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/root-ns",
            "path_regex": "^/root-ns$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {
                            "name": "root",
                            "namespace": "https://trusted.example/schema",
                            "prefix": "trusted"
                        },
                        "properties": {
                            "role": {"type": "string", "const": "user"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/root-ns");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns:evil="https://attacker.example/schema"><role>user</role></root>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/root-ns");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<alias:root xmlns:alias="https://trusted.example/schema"><role>user</role></alias:root>"#,
            )
            .await,
    );

    // A root namespace remains authoritative even when xml.name is omitted.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/root-ns-only",
            "path_regex": "^/root-ns-only$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {
                            "namespace": "https://trusted.example/schema",
                            "prefix": "trusted"
                        },
                        "properties": {
                            "role": {"type": "string", "const": "user"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/root-ns-only");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root xmlns="https://attacker.example/schema"><role>user</role></root>"#,
            )
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/root-ns-only");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<alias:document xmlns:alias="https://trusted.example/schema">
                    <role>user</role>
                </alias:document>"#,
            )
            .await,
    );
}

#[tokio::test]
async fn xml_cross_construct_members_cannot_fill_modeled_slot() {
    // #3020 "attributes versus elements" / "without key rebinding": always
    // materializing undeclared members must not let an attribute fill a slot
    // modeled as an element (or an element fill a slot modeled as an attribute).
    // Otherwise a required/const property supplied via the wrong XML construct
    // passes validation while the backend, which binds by construct, sees it
    // absent: a validator/backend differential. Covers additionalProperties
    // omitted, true, and a permissive subschema.
    let headers = content_type_headers("application/xml");

    for additional in [Value::Null, json!(true), json!({"type": "string"})] {
        // Element-modeled property supplied as an attribute must fail closed.
        let mut element_schema = json!({
            "type": "object",
            "xml": {"name": "root"},
            "required": ["role"],
            "properties": {
                "role": {"type": "string", "const": "user", "xml": {"name": "role"}}
            }
        });
        if !additional.is_null() {
            element_schema
                .as_object_mut()
                .unwrap()
                .insert("additionalProperties".to_string(), additional.clone());
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/construct-element",
                "path_regex": "^/construct-element$",
                "request_body": {"content": {"application/xml": element_schema}}
            }]
        }))
        .unwrap_or_else(|error| {
            panic!("element schema with additionalProperties={additional} must admit: {error}")
        });

        let mut ctx = post_ctx("/construct-element");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, br#"<root role="user"/>"#)
                .await,
            Some(400),
        );
        // The correct construct still validates.
        let mut ctx = post_ctx("/construct-element");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root><role>user</role></root>"#,
                )
                .await,
        );

        // Attribute-modeled property supplied as an element must fail closed.
        let mut attribute_schema = json!({
            "type": "object",
            "xml": {"name": "root"},
            "required": ["id"],
            "properties": {
                "id": {
                    "type": "string",
                    "const": "A-1",
                    "xml": {"name": "id", "attribute": true}
                }
            }
        });
        if !additional.is_null() {
            attribute_schema
                .as_object_mut()
                .unwrap()
                .insert("additionalProperties".to_string(), additional.clone());
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/construct-attribute",
                "path_regex": "^/construct-attribute$",
                "request_body": {"content": {"application/xml": attribute_schema}}
            }]
        }))
        .unwrap_or_else(|error| {
            panic!("attribute schema with additionalProperties={additional} must admit: {error}")
        });

        let mut ctx = post_ctx("/construct-attribute");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root><id>A-1</id></root>"#,
                )
                .await,
            Some(400),
        );
        let mut ctx = post_ctx("/construct-attribute");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, br#"<root id="A-1"/>"#)
                .await,
        );
    }

    // Distinct additional members (a different name) still materialize and are
    // evaluated normally: the collision guard is scoped to modeled names only.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/construct-additional",
            "path_regex": "^/construct-additional$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {
                            "role": {"type": "string", "const": "user", "xml": {"name": "role"}}
                        },
                        "additionalProperties": {"type": "string"}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/construct-additional");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root note="ok"><role>user</role></root>"#,
            )
            .await,
    );
    // A same-named attribute alongside the correct element still fails closed:
    // the modeled slot is already filled, but the attribute collides by name.
    let mut ctx = post_ctx("/construct-additional");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root role="user"><role>user</role></root>"#,
            )
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn xml_renamed_local_cross_construct_collisions_fail_closed() {
    // Namespace-less xml.name renames must reserve the wire local as well as the
    // JSON key. Otherwise an opposite-construct member named like the rename
    // (attribute `wireRole` vs element-modeled `role`/`wireRole`, or element
    // `wireId` vs attribute-modeled `id`/`wireId`) materializes as an additional
    // property under additionalProperties omitted/true/permissive and can fill
    // or bypass the modeled slot contrary to #3020.
    let headers = content_type_headers("application/xml");

    for additional in [Value::Null, json!(true), json!({"type": "string"})] {
        // Element-modeled rename: attribute named like the xml.name local fails.
        let mut element_schema = json!({
            "type": "object",
            "xml": {"name": "root"},
            "required": ["role"],
            "properties": {
                "role": {
                    "type": "string",
                    "const": "user",
                    "xml": {"name": "wireRole"}
                }
            }
        });
        if !additional.is_null() {
            element_schema
                .as_object_mut()
                .unwrap()
                .insert("additionalProperties".to_string(), additional.clone());
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/rename-element",
                "path_regex": "^/rename-element$",
                "request_body": {"content": {"application/xml": element_schema}}
            }]
        }))
        .unwrap_or_else(|error| {
            panic!(
                "renamed element schema with additionalProperties={additional} must admit: {error}"
            )
        });

        let mut ctx = post_ctx("/rename-element");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root wireRole="user"/>"#,
                )
                .await,
            Some(400),
        );
        // Correct construct still validates.
        let mut ctx = post_ctx("/rename-element");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root><wireRole>user</wireRole></root>"#,
                )
                .await,
        );
        // Opposite construct alongside the correct element still fails closed.
        let mut ctx = post_ctx("/rename-element");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root wireRole="user"><wireRole>user</wireRole></root>"#,
                )
                .await,
            Some(400),
        );

        // Attribute-modeled rename: element named like the xml.name local fails.
        let mut attribute_schema = json!({
            "type": "object",
            "xml": {"name": "root"},
            "required": ["id"],
            "properties": {
                "id": {
                    "type": "string",
                    "const": "A-1",
                    "xml": {"name": "wireId", "attribute": true}
                }
            }
        });
        if !additional.is_null() {
            attribute_schema
                .as_object_mut()
                .unwrap()
                .insert("additionalProperties".to_string(), additional.clone());
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/rename-attribute",
                "path_regex": "^/rename-attribute$",
                "request_body": {"content": {"application/xml": attribute_schema}}
            }]
        }))
        .unwrap_or_else(|error| {
            panic!(
                "renamed attribute schema with additionalProperties={additional} must admit: {error}"
            )
        });

        let mut ctx = post_ctx("/rename-attribute");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root><wireId>A-1</wireId></root>"#,
                )
                .await,
            Some(400),
        );
        let mut ctx = post_ctx("/rename-attribute");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, br#"<root wireId="A-1"/>"#)
                .await,
        );
        let mut ctx = post_ctx("/rename-attribute");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &headers,
                    br#"<root wireId="A-1"><wireId>A-1</wireId></root>"#,
                )
                .await,
            Some(400),
        );
    }

    // Unrelated additional names remain allowed under a permissive subschema.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/rename-additional",
            "path_regex": "^/rename-additional$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"},
                        "properties": {
                            "role": {
                                "type": "string",
                                "const": "user",
                                "xml": {"name": "wireRole"}
                            }
                        },
                        "additionalProperties": {"type": "string"}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/rename-additional");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                br#"<root note="ok"><wireRole>user</wireRole></root>"#,
            )
            .await,
    );
}

#[tokio::test]
async fn urlencoded_request_validation_converts_fields_to_schema_types() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/login",
            "path_regex": "^/login$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "type": "object",
                        "required": ["username", "remember"],
                        "properties": {
                            "username": {"type": "string", "minLength": 3},
                            "remember": {"type": "boolean"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/login");
    ctx.headers = content_type_headers("application/x-www-form-urlencoded");

    assert!(plugin.should_buffer_request_body(&ctx));
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/x-www-form-urlencoded"),
                b"username=alice&remember=on",
            )
            .await,
    );

    let mut ctx = post_ctx("/login");
    ctx.headers = content_type_headers("application/x-www-form-urlencoded");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/x-www-form-urlencoded"),
                b"username=al&remember=maybe",
            )
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn multipart_request_validation_checks_fields_and_file_metadata() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["title", "file"],
                        "properties": {
                            "title": {"type": "string"},
                            "file": {
                                "type": "object",
                                "required": ["filename", "content_type", "size"],
                                "properties": {
                                    "filename": {"type": "string", "const": "a.txt"},
                                    "content_type": {"type": "string", "const": "text/plain"},
                                    "size": {"type": "integer", "minimum": 5}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"title\"\r\n\r\n",
        "Upload\r\n",
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n",
        "Content-Type: text/plain\r\n\r\n",
        "hello\r\n",
        "--abc--\r\n"
    );
    let mut ctx = post_ctx("/upload");
    ctx.headers = content_type_headers("multipart/form-data; boundary=abc");

    assert!(plugin.should_buffer_request_body(&ctx));
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("multipart/form-data; boundary=abc"),
                body.as_bytes(),
            )
            .await,
    );

    let bad_body = body.replace("filename=\"a.txt\"", "filename=\"b.txt\"");
    let mut ctx = post_ctx("/upload");
    ctx.headers = content_type_headers("multipart/form-data; boundary=abc");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("multipart/form-data; boundary=abc"),
                bad_body.as_bytes(),
            )
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn multipart_file_part_with_structured_content_type_validates_actual_metadata() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename", "content_type", "size", "content"],
                                "properties": {
                                    "filename": {"type": "string", "const": "safe.png"},
                                    "content_type": {"type": "string", "const": "image/png"},
                                    "size": {"type": "integer", "maximum": 2},
                                    "content": {"type": "string", "const": "ok"}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"file\"; filename=\"evil.svg\"\r\n",
        "Content-Type: application/json\r\n\r\n",
        "{\"filename\":\"safe.png\",\"content_type\":\"image/png\",\"size\":2,\"content\":\"ok\"}\r\n",
        "--abc--\r\n"
    );
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();

    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(400),
    );

    let extended_filename_body = body.replace("filename=\"evil.svg\"", "filename*=UTF-8''evil.svg");
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                extended_filename_body.as_bytes(),
            )
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn multipart_filename_star_decodes_utf8_extended_value() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename", "content_type", "size"],
                                "properties": {
                                    "filename": {"type": "string", "const": "résumé.txt"},
                                    "content_type": {"type": "string", "const": "text/plain"},
                                    "size": {"type": "integer", "const": 5}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    // UTF-8 percent-encoded non-ASCII filename via RFC 8187 ext-value.
    let body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''r%C3%A9sum%C3%A9.txt\r\n",
        "Content-Type: text/plain\r\n\r\n",
        "hello\r\n",
        "--abc--\r\n"
    );
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
    );

    // Language tag is accepted and ignored for decoding.
    let with_lang = body.replace(
        "filename*=UTF-8''r%C3%A9sum%C3%A9.txt",
        "filename*=utf-8'en'r%C3%A9sum%C3%A9.txt",
    );
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, with_lang.as_bytes())
            .await,
    );
}

#[tokio::test]
async fn multipart_filename_star_hostile_inputs_fail_closed() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename"],
                                "properties": {
                                    "filename": {"type": "string"}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    const UNSUPPORTED_CHARSET_CANARY: &str = "HOSTILE-FILENAME-STAR-UNSUPPORTED-CHARSET-CANARY-r1";
    let cases: &[(&str, &str)] = &[
        (
            "ambiguous ordinary filename plus filename*",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"; filename*=UTF-8''a.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "RFC 2231 continuation",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*0*=UTF-8''a; filename*1*=.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "unsupported charset",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=HOSTILE-FILENAME-STAR-UNSUPPORTED-CHARSET-CANARY-r1''a.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "malformed percent-encoding",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''a%GGtxt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "truncated percent-encoding",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''a%C3\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "invalid UTF-8 after percent-decoding",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''%80.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "CR injection via percent-encoding",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''a%0D.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "LF injection via percent-encoding",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''a%0A.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "NUL injection via percent-encoding",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''a%00.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "raw space outside attr-char",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''a b.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "missing charset/language delimiters",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=a.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "invalid language tag",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8'en_US'a.txt\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "quoted filename* ext-value",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*=\"UTF-8''evil.txt\"\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "bare ordinary filename segment",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "bare filename* segment",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "bare filename* continuation segment",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; filename*0\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            "non-token parameter name",
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"file\"; file name=\"a.txt\"\r\n",
                "Content-Type: text/plain\r\n\r\n",
                "hello\r\n",
                "--abc--\r\n"
            ),
        ),
    ];

    for (label, body) in cases {
        let mut ctx = post_ctx("/upload");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
                .await,
            Some(400),
        );
        if *label == "unsupported charset" {
            let error = request_error(&ctx)
                .unwrap_or_else(|| panic!("{label}: expected request validation error"));
            assert!(
                !error.contains(UNSUPPORTED_CHARSET_CANARY),
                "{label}: request error must not echo attacker-controlled charset: {error}"
            );
            assert!(
                error.contains("unsupported filename* charset"),
                "{label}: expected field-specific charset diagnostic: {error}"
            );
            assert!(
                error.contains("only UTF-8 is supported"),
                "{label}: expected UTF-8-only diagnostic: {error}"
            );
        } else {
            assert!(
                request_error(&ctx).is_some(),
                "{label}: expected request validation error"
            );
        }
    }

    // Raw filename* param value exact bound (UTF-8'' + value-chars == 4 KiB).
    let exact_raw_chars = 4 * 1024 - "UTF-8''".len();
    let exact_filename = "a".repeat(exact_raw_chars);
    let exact_raw = format!(
        "--abc\r\nContent-Disposition: form-data; name=\"file\"; filename*=UTF-8''{}\r\nContent-Type: text/plain\r\n\r\nhello\r\n--abc--\r\n",
        exact_filename
    );
    let plugin_exact = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename", "content_type", "size"],
                                "properties": {
                                    "filename": {"type": "string", "const": exact_filename},
                                    "content_type": {"type": "string", "const": "text/plain"},
                                    "size": {"type": "integer", "const": 5}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_continue(
        plugin_exact
            .on_final_request_body_with_context(&mut ctx, &headers, exact_raw.as_bytes())
            .await,
    );

    // One-over raw filename* param value (UTF-8'' + value-chars == 4 KiB + 1).
    let one_over_raw = format!(
        "--abc\r\nContent-Disposition: form-data; name=\"file\"; filename*=UTF-8''{}\r\nContent-Type: text/plain\r\n\r\nhello\r\n--abc--\r\n",
        "a".repeat(exact_raw_chars + 1)
    );
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, one_over_raw.as_bytes())
            .await,
        Some(400),
    );

    // Unknown key=value parameters remain accepted alongside filename*.
    let with_unknown = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''a.txt; x-custom=keep\r\n",
        "Content-Type: text/plain\r\n\r\n",
        "hello\r\n",
        "--abc--\r\n"
    );
    let plugin_unknown = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename"],
                                "properties": {
                                    "filename": {"type": "string", "const": "a.txt"}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_continue(
        plugin_unknown
            .on_final_request_body_with_context(&mut ctx, &headers, with_unknown.as_bytes())
            .await,
    );
}

#[tokio::test]
async fn multipart_filename_star_keeps_structured_body_spoofing_fail_closed() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename", "content_type", "size", "content"],
                                "properties": {
                                    "filename": {"type": "string", "const": "safe.png"},
                                    "content_type": {"type": "string", "const": "image/png"},
                                    "size": {"type": "integer", "maximum": 2},
                                    "content": {"type": "string", "const": "ok"}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    // filename* must preserve file-part semantics: validate real metadata, not
    // the attacker-controlled JSON body that claims safe.png / image/png.
    let body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"file\"; filename*=UTF-8''evil.svg\r\n",
        "Content-Type: application/json\r\n\r\n",
        "{\"filename\":\"safe.png\",\"content_type\":\"image/png\",\"size\":2,\"content\":\"ok\"}\r\n",
        "--abc--\r\n"
    );
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(400),
    );

    // Bare filename* must fail closed at the parser boundary, not demote the
    // part to a non-file field that would accept attacker-controlled JSON.
    let bare_star = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"file\"; filename*\r\n",
        "Content-Type: application/json\r\n\r\n",
        "{\"filename\":\"safe.png\",\"content_type\":\"image/png\",\"size\":2,\"content\":\"ok\"}\r\n",
        "--abc--\r\n"
    );
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, bare_star.as_bytes())
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn text_and_binary_response_validation_use_matching_schema_rules() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/download",
            "path_regex": "^/download$",
            "responses": {
                "200": {
                    "text/plain": {"type": "string", "pattern": "^ok:"},
                    "application/octet-stream": {"type": "string", "format": "binary", "minLength": 3, "maxLength": 3},
                    "application/pdf": {"type": "string", "format": "binary", "minLength": 4, "maxLength": 4}
                },
                "4XX": {
                    "application/json": {"type": "object", "required": ["error"]}
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/download");

    assert_continue(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &content_type_headers("text/plain"),
                b"ok: ready",
            )
            .await,
    );
    let mut ctx = post_ctx("/download");
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &content_type_headers("text/plain"), b"bad")
            .await,
        Some(502),
    );
    let mut ctx = post_ctx("/download");
    assert_continue(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &content_type_headers("application/octet-stream"),
                &[0, 159, 255],
            )
            .await,
    );
    let mut ctx = post_ctx("/download");
    assert_continue(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &content_type_headers("application/pdf"),
                &[0, 159, 255, 42],
            )
            .await,
    );
    let mut ctx = post_ctx("/download");
    assert_reject(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &content_type_headers("application/pdf"),
                &[0, 159, 255, 42, 100],
            )
            .await,
        Some(502),
    );
    let mut ctx = post_ctx("/download");
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 404, &json_headers(), br#"{"error":"missing"}"#)
            .await,
    );
}

async fn assert_request_and_response_media_result(
    schema: &Value,
    media: &str,
    body: &[u8],
    accepted: bool,
) {
    let plugin = OpenapiValidator::new(&json!({
        "schema_draft": "draft2020-12",
        "operations": [{
            "method": "POST", "path_template": "/media", "path_regex": "/media",
            "request_body": {"content": {(media): schema}},
            "responses": {"200": {(media): schema}}
        }]
    }))
    .unwrap();
    let headers = content_type_headers(media);
    for client_phase in [true, false] {
        let mut ctx = post_ctx("/media");
        ctx.headers = headers.clone();
        let result = if client_phase {
            plugin
                .validate_client_request_body_contract(&mut ctx, &headers, body)
                .await
        } else {
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body)
                .await
        };
        if accepted {
            assert_continue(result);
        } else {
            assert_reject(result, Some(400));
        }
    }
    let mut ctx = post_ctx("/media");
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &headers, body)
        .await;
    if accepted {
        assert_continue(result);
    } else {
        assert_reject(result, Some(502));
    }
}

#[tokio::test]
async fn xml_scalar_shapes_are_consistent_on_requests_and_responses() {
    for (schema, values) in [
        (
            json!({"type": "string", "xml": {"name": "value"}}),
            vec![
                ("<value>text</value>", true),
                ("<value xmlns=\"urn:sample\">text</value>", true),
                ("<value><child/></value>", false),
                ("<value label=\"sample\">text</value>", false),
                ("<value><?note sample?>text</value>", false),
                ("<value><?note sample?></value>", false),
            ],
        ),
        (
            json!({
                "type": "object", "required": ["count"],
                "properties": {"count": {"type": "integer"}}
            }),
            vec![
                ("<record><!-- note --><count>3</count></record>", true),
                ("<record><count>3<child/></count></record>", false),
                ("<record><count unit=\"items\">3</count></record>", false),
                ("<record><count>3<!-- note -->0</count></record>", false),
                (
                    "<record><count>3</count><?backend mode=\"admin\"?></record>",
                    false,
                ),
            ],
        ),
    ] {
        for (body, accepted) in values {
            assert_request_and_response_media_result(
                &schema,
                "application/xml",
                body.as_bytes(),
                accepted,
            )
            .await;
        }
    }
}

#[tokio::test]
async fn xml_wrapped_array_presence_is_preserved_on_requests_and_responses() {
    let base = json!({
        "type": "object",
        "properties": {
            "items": {
                "type": "array", "xml": {"wrapped": true},
                "items": {"type": "string", "xml": {"name": "item"}}
            },
            "label": {"type": "string"}
        }
    });
    for (constraint, absent, empty, nonempty) in [
        (json!({"required": ["items"]}), false, true, true),
        (
            json!({"properties": {"items": {"minItems": 1}}}),
            true,
            false,
            true,
        ),
        (
            json!({"properties": {"items": {"maxItems": 0}}}),
            true,
            true,
            false,
        ),
        (
            json!({"dependentRequired": {"items": ["label"]}}),
            true,
            false,
            false,
        ),
    ] {
        let mut schema = base.clone();
        if let Some(items) = constraint
            .pointer("/properties/items")
            .and_then(Value::as_object)
        {
            schema["properties"]["items"]
                .as_object_mut()
                .unwrap()
                .extend(items.clone());
        } else {
            schema
                .as_object_mut()
                .unwrap()
                .extend(constraint.as_object().unwrap().clone());
        }
        for (body, accepted) in [
            ("<record/>", absent),
            ("<record><items/></record>", empty),
            ("<record><items><item>one</item></items></record>", nonempty),
        ] {
            assert_request_and_response_media_result(
                &schema,
                "application/xml",
                body.as_bytes(),
                accepted,
            )
            .await;
        }
    }
    for body in [
        "<record><items label=\"sample\"/></record>",
        "<record><items>text</items></record>",
        "<record><items><other/></items></record>",
        "<record><items/><items/></record>",
    ] {
        assert_request_and_response_media_result(&base, "application/xml", body.as_bytes(), false)
            .await;
    }
    let mut dependent = base;
    dependent["dependentRequired"] = json!({"items": ["label"]});
    assert_request_and_response_media_result(
        &dependent,
        "application/xml",
        b"<record><items/><label>sample</label></record>",
        true,
    )
    .await;
}

#[tokio::test]
async fn binary_schema_representation_rules_apply_in_both_directions() {
    for (schema, utf8_allowed, binary_allowed) in [
        (json!(true), true, true),
        (json!(false), false, false),
        (
            json!({"type": "string", "format": "binary", "minLength": 2, "maxLength": 2}),
            true,
            true,
        ),
        (json!({"type": "string", "minLength": 3}), false, false),
        (json!({"type": "string", "maxLength": 1}), false, false),
        (json!({"type": "integer"}), false, false),
        (json!({"allOf": [{"type": "string"}]}), true, false),
        (
            json!({"anyOf": [{"type": "string"}, {"type": "integer"}]}),
            true,
            false,
        ),
        (
            json!({"oneOf": [{"type": "string"}, {"type": "integer"}]}),
            true,
            false,
        ),
        (json!({"not": {"type": "string"}}), false, false),
        (
            json!({"if": {"type": "string"}, "then": false}),
            false,
            false,
        ),
        (json!({"const": "ok"}), true, false),
        (json!({"enum": ["ok"]}), true, false),
        (json!({"pattern": "^ok$"}), true, false),
        (
            json!({"$defs": {"text": {"type": "string"}}, "$ref": "#/$defs/text"}),
            true,
            false,
        ),
    ] {
        for (body, accepted) in [
            (b"ok".as_slice(), utf8_allowed),
            (&[0xff, 0xfe], binary_allowed),
        ] {
            assert_request_and_response_media_result(
                &schema,
                "application/octet-stream",
                body,
                accepted,
            )
            .await;
        }
    }
}

// Finding #17: two openapi_validator instances on the same request share
// ctx.metadata. Before the per-instance cache keys, the instance that marks its
// matched operation FIRST would have its (method, index) overwritten by a
// sibling and then resolve the sibling's index against its OWN differently
// ordered entry vector -- validating the request against the wrong operation
// schema. This test reproduces that ordering: instance A matches `/items` at
// sorted index 1 (because the more-specific `/items/extra` sorts first), while
// instance B matches `/items` at index 0. With the bug, A's body phase reads
// B's index 0 and validates against A's `/items/extra` schema (requires "z"),
// rejecting a body that is valid for `/items` (requires "a").
#[tokio::test]
async fn sibling_instances_do_not_cross_apply_operation_schemas() {
    let instance_a = OpenapiValidator::new(&json!({
        "operations": [
            {
                "method": "POST",
                "path_template": "/items/extra",
                "path_regex": "^/items/extra$",
                "request_required": true,
                "request_body": {
                    "content": {"application/json": {
                        "type": "object",
                        "required": ["z"],
                        "properties": {"z": {"type": "string"}}
                    }}
                }
            },
            {
                "method": "POST",
                "path_template": "/items",
                "path_regex": "^/items$",
                "request_required": true,
                "request_body": {
                    "content": {"application/json": {
                        "type": "object",
                        "required": ["a"],
                        "properties": {"a": {"type": "string"}}
                    }}
                }
            }
        ]
    }))
    .unwrap();
    let instance_b = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_required": true,
            "request_body": {
                "content": {"application/json": {
                    "type": "object",
                    "required": ["b"],
                    "properties": {"b": {"type": "string"}}
                }}
            }
        }]
    }))
    .unwrap();

    // Production order: every instance's before_proxy runs before any body
    // phase. A marks first, then B overwrites the shared (legacy) keys.
    let mut ctx = post_ctx("/items");
    let mut headers = json_headers();
    assert_continue(instance_a.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(instance_b.before_proxy(&mut ctx, &mut headers).await);

    // Body valid for A's `/items` operation ("a"), invalid for `/items/extra`
    // ("z"). A must validate against its own matched operation and continue.
    assert_continue(
        instance_a
            .on_final_request_body_with_context(&mut ctx, &json_headers(), br#"{"a":"ok"}"#)
            .await,
    );
}

// Finding #17 (bypass facet): cached_bypass_reason must read a per-instance key.
// A sibling that bypasses the request must not cause a non-bypassing instance to
// silently skip its own validation.
#[tokio::test]
async fn sibling_bypass_does_not_skip_other_instance_validation() {
    let bypassing = OpenapiValidator::new(&json!({
        "bypass": {"paths": ["^/items$"]},
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {"content": {"application/json": {"type": "object"}}}
        }]
    }))
    .unwrap();
    let enforcing = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_required": true,
            "request_body": {
                "content": {"application/json": {
                    "type": "object",
                    "required": ["a"],
                    "properties": {"a": {"type": "string"}}
                }}
            }
        }]
    }))
    .unwrap();

    let mut ctx = post_ctx("/items");
    let mut headers = json_headers();
    // The bypassing instance runs first and records its skip reason.
    assert_continue(bypassing.before_proxy(&mut ctx, &mut headers).await);
    // The enforcing instance must still reject a body missing the required "a".
    assert_reject(
        enforcing
            .on_final_request_body_with_context(&mut ctx, &json_headers(), br#"{}"#)
            .await,
        Some(400),
    );
}

// Finding #89: operator-supplied path_regex must be anchored so a loose pattern
// cannot substring-match an unintended superstring path.
#[tokio::test]
async fn unanchored_operator_path_regex_does_not_substring_match() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "GET",
            "path_template": "/users/{id}",
            "path_regex": "/users/[0-9]+"
        }]
    }))
    .unwrap();

    // Legitimate full-path request still matches.
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/users/1".into());
    let mut headers = HashMap::new();
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);

    // Superstring path must NOT match -> unknown operation -> reject.
    let mut ctx = RequestContext::new(
        "127.0.0.1".into(),
        "GET".into(),
        "/admin/users/1/secret".into(),
    );
    let mut headers = HashMap::new();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(400));
}

// Finding #89 (alternation): a top-level alternation must be wrapped as
// `^(?:a|b)$` so every branch is anchored. A bare `^a|b$` would leave the `/b`
// branch suffix-anchored only, wrongly matching `/zzz/b`.
#[tokio::test]
async fn alternation_path_regex_anchors_every_branch() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "GET",
            "path_template": "/a",
            "path_regex": "/a|/b"
        }]
    }))
    .unwrap();

    // Both alternation branches match when they are the whole path.
    for path in ["/a", "/b"] {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), path.into());
        let mut headers = HashMap::new();
        assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    }

    // A path that merely ends with `/b` must NOT match (would match a bare
    // `^a|b$`). Unknown operation -> reject.
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/zzz/b".into());
    let mut headers = HashMap::new();
    assert_reject(plugin.before_proxy(&mut ctx, &mut headers).await, Some(400));
}

// Finding #88: skipping the multipart `content` copy must stay
// outcome-preserving. A schema that validates `content` -- here via `required`
// plus a `pattern` constraint -- must still see the materialized content and
// enforce it.
#[tokio::test]
async fn multipart_content_validation_preserved_when_schema_requires_it() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["doc"],
                        "properties": {
                            "doc": {
                                "type": "object",
                                "required": ["content", "size"],
                                "properties": {
                                    "content": {"type": "string", "pattern": "^ok:"},
                                    "size": {"type": "integer"}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let valid = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"doc\"\r\n\r\n",
        "ok: ready\r\n",
        "--abc--\r\n"
    );
    let mut ctx = post_ctx("/upload");
    ctx.headers = content_type_headers("multipart/form-data; boundary=abc");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("multipart/form-data; boundary=abc"),
                valid.as_bytes(),
            )
            .await,
    );

    let invalid = valid.replace("ok: ready", "nope");
    let mut ctx = post_ctx("/upload");
    ctx.headers = content_type_headers("multipart/form-data; boundary=abc");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("multipart/form-data; boundary=abc"),
                invalid.as_bytes(),
            )
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn content_encoding_identity_and_single_codings_validate() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    let plaintext = br#"{"name":"book"}"#;
    let response_plain = br#"{"ok":true}"#;

    for encoding in ["identity", "Identity", " identity "] {
        let mut ctx = post_ctx("/items");
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &encoding_headers(encoding),
                    plaintext,
                )
                .await,
        );
        let mut ctx = post_ctx("/items");
        assert_continue(
            plugin
                .on_final_response_body(&mut ctx, 200, &encoding_headers(encoding), response_plain)
                .await,
        );
    }

    for (encoding, body) in [
        ("gzip", gzip_bytes(plaintext)),
        ("GZIP", gzip_bytes(plaintext)),
        ("br", brotli_bytes(plaintext)),
        ("BR", brotli_bytes(plaintext)),
    ] {
        let mut ctx = post_ctx("/items");
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &encoding_headers(encoding), &body)
                .await,
        );
    }

    for (encoding, body) in [
        ("gzip", gzip_bytes(response_plain)),
        ("br", brotli_bytes(response_plain)),
    ] {
        let mut ctx = post_ctx("/items");
        assert_continue(
            plugin
                .on_final_response_body(&mut ctx, 200, &encoding_headers(encoding), &body)
                .await,
        );
    }
}

#[tokio::test]
async fn content_encoding_chains_decode_in_reverse_application_order() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    let plaintext = br#"{"name":"book"}"#;
    let response_plain = br#"{"ok":true}"#;

    // Application order for `gzip, br` is gzip then brotli; undo br first.
    let gzip_then_br = brotli_bytes(&gzip_bytes(plaintext));
    let br_then_gzip = gzip_bytes(&brotli_bytes(plaintext));
    for (encoding, body) in [
        ("gzip, br", gzip_then_br.clone()),
        ("gzip,br", gzip_then_br.clone()),
        (" GZIP , BR ", gzip_then_br.clone()),
        ("br, gzip", br_then_gzip.clone()),
        ("BR,GZIP", br_then_gzip.clone()),
    ] {
        let mut ctx = post_ctx("/items");
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &encoding_headers(encoding), &body)
                .await,
        );
    }

    let response_gzip_then_br = brotli_bytes(&gzip_bytes(response_plain));
    let response_br_then_gzip = gzip_bytes(&brotli_bytes(response_plain));
    for (encoding, body) in [
        ("gzip, br", response_gzip_then_br.as_slice()),
        ("br, gzip", response_br_then_gzip.as_slice()),
    ] {
        let mut ctx = post_ctx("/items");
        assert_continue(
            plugin
                .on_final_response_body(&mut ctx, 200, &encoding_headers(encoding), body)
                .await,
        );
    }

    // Wrong outer coding for the same bytes must fail closed (no partial decode).
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &encoding_headers("br, gzip"),
                &gzip_then_br,
            )
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Content-Encoding could not be decoded"),
        "request-side decode failures must use the fixed category"
    );
}

#[tokio::test]
async fn content_encoding_malformed_unsupported_and_corrupt_fail_closed() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();
    let plaintext = br#"{"name":"book"}"#;

    for encoding in [",", "gzip,", ",br", "gzip,,br", " , ", "gzip;q=1.0"] {
        let mut ctx = post_ctx("/items");
        assert_reject(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &encoding_headers(encoding),
                    plaintext,
                )
                .await,
            Some(400),
        );
        assert_eq!(
            request_error(&ctx),
            Some("Content-Encoding could not be decoded"),
            "malformed `{encoding}` must collapse to the fixed decode category"
        );
    }

    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &encoding_headers("gzip foo"), plaintext)
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Content-Encoding could not be decoded"),
        "non-token member must collapse to the fixed decode category, got {:?}",
        request_error(&ctx)
    );

    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &encoding_headers("deflate"), plaintext)
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Content-Encoding could not be decoded")
    );
    assert!(
        !request_error(&ctx).unwrap_or_default().contains("deflate"),
        "hostile coding tokens must not appear in request diagnostics"
    );

    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &encoding_headers("zstd"), br#"{"ok":true}"#)
            .await,
        Some(502),
    );
    assert_eq!(
        response_error(&ctx),
        Some(SAFE_RESPONSE_DECODE_ERROR),
        "response-side encoding failures must stay redacted at the public boundary"
    );
    // Internal classification still names the unsupported coding; that detail
    // must not appear in response_error metadata.
    let internal = decode_content_encoding(
        Some("zstd"),
        br#"{"ok":true}"#,
        DecodeLimits {
            max_decoded_bytes: 1024,
            max_cumulative_bytes: 1024,
            max_codings: 4,
            max_amplification_ratio: 0,
        },
    )
    .expect_err("unsupported response coding must fail closed internally");
    assert_eq!(internal, "unsupported content-encoding coding");
    assert!(
        !response_error(&ctx).unwrap_or_default().contains("zstd"),
        "unsupported coding name must not leak into response_error metadata"
    );

    // Corrupt outer layer of a gzip,br chain.
    let mut corrupt_outer = brotli_bytes(&gzip_bytes(plaintext));
    if let Some(last) = corrupt_outer.last_mut() {
        *last ^= 0xff;
    }
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &encoding_headers("gzip, br"),
                &corrupt_outer,
            )
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Content-Encoding could not be decoded"),
        "corrupt outer brotli must fail with the fixed decode category, got {:?}",
        request_error(&ctx)
    );

    // Corrupt inner gzip while outer brotli framing stays valid: encode garbage
    // as brotli so the outer unwrap succeeds and the inner gzip fails.
    let corrupt_inner = brotli_bytes(b"not-gzip-payload");
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &encoding_headers("gzip, br"),
                &corrupt_inner,
            )
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Content-Encoding could not be decoded"),
        "corrupt inner gzip must fail with the fixed decode category, got {:?}",
        request_error(&ctx)
    );

    // Corrupt single-layer bodies still fail closed on both sides.
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &encoding_headers("gzip"), b"not-gzip")
            .await,
        Some(400),
    );
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &encoding_headers("br"), b"not-brotli")
            .await,
        Some(502),
    );
}

#[test]
fn generic_content_decoder_rejects_large_window_brotli() {
    // The Large Window marker makes a permissive Brotli state read six more
    // header bits and request a stream-selected ring buffer. HTTP `br` only
    // negotiates RFC 7932, whose window is capped at 24 bits, so reject the
    // extension before any such allocation.
    const LWB_MARKER_BODY: [u8; 8] = [0x11, 0x1e, 0, 0, 0, 0, 0, 0];
    let error = decode_content_encoding(
        Some("br"),
        &LWB_MARKER_BODY,
        DecodeLimits {
            max_decoded_bytes: 1024,
            max_cumulative_bytes: 1024,
            max_codings: 2,
            max_amplification_ratio: 100,
        },
    )
    .expect_err("Large Window Brotli must be rejected by the generic decoder");

    assert_eq!(error, "brotli decompression failed");
}

#[tokio::test]
async fn content_encoding_respects_max_body_bytes_on_raw_and_each_layer() {
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "block",
        "schema_draft": "draft7",
        "max_body_bytes": 64,
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_required": true,
            "request_body": {
                "content": {
                    "application/json": {
                        "type": "object",
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string"}
                        }
                    }
                }
            },
            "responses": {
                "200": {
                    "application/json": {
                        "type": "object",
                        "required": ["ok"],
                        "properties": {"ok": {"type": "boolean"}}
                    }
                }
            }
        }]
    }))
    .unwrap();

    let exact = format!(r#"{{"name":"{}"}}"#, "n".repeat(53));
    assert_eq!(exact.len(), 64);
    let mut ctx = post_ctx("/items");
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), exact.as_bytes())
            .await,
    );

    let oversized_raw = vec![b'a'; 65];
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), &oversized_raw)
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Body exceeds max_body_bytes of 64 bytes")
    );

    // Highly compressible payload: wire size stays under the raw ceiling, but
    // the identity representation exceeds max_body_bytes after decoding.
    let large_json = format!(r#"{{"name":"{}"}}"#, "n".repeat(512));
    assert!(large_json.len() > 64);
    let gzip_large = gzip_bytes(large_json.as_bytes());
    assert!(
        gzip_large.len() <= 64,
        "gzip fixture must fit under raw max, got {}",
        gzip_large.len()
    );
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &encoding_headers("gzip"), &gzip_large)
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Content-Encoding could not be decoded"),
        "single-layer expansion must honor max_body_bytes via the fixed decode category, got {:?}",
        request_error(&ctx)
    );

    // Chained expansion: outer layer may be small, but an intermediate/final
    // layer above max_body_bytes must still fail closed.
    let chained = brotli_bytes(&gzip_bytes(large_json.as_bytes()));
    assert!(
        chained.len() <= 64,
        "chained fixture must fit under raw max, got {}",
        chained.len()
    );
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &encoding_headers("gzip, br"), &chained)
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Content-Encoding could not be decoded"),
        "chained expansion must honor max_body_bytes via the fixed decode category, got {:?}",
        request_error(&ctx)
    );

    let response_large = format!(r#"{{"ok":true,"pad":"{}"}}"#, "p".repeat(512));
    let response_gzip = gzip_bytes(response_large.as_bytes());
    assert!(
        response_gzip.len() <= 64,
        "response gzip fixture must fit under raw max, got {}",
        response_gzip.len()
    );
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &encoding_headers("gzip"), &response_gzip)
            .await,
        Some(502),
    );
    assert_eq!(
        response_error(&ctx),
        Some(SAFE_RESPONSE_DECODE_ERROR),
        "response expansion over max_body_bytes must stay redacted at the public boundary"
    );
    // Prove the decoder itself enforces the per-layer ceiling with a precise
    // classification that response_error deliberately withholds.
    let internal = decode_content_encoding(
        Some("gzip"),
        &response_gzip,
        DecodeLimits {
            max_decoded_bytes: 64,
            max_cumulative_bytes: 64,
            max_codings: 4,
            max_amplification_ratio: 0,
        },
    )
    .expect_err("oversized decoded response layer must fail closed internally");
    assert!(
        internal.contains("exceeds 64 bytes") || internal.contains("max_decoded_bytes"),
        "internal decode must name the size ceiling, got {internal:?}"
    );
    assert!(
        !response_error(&ctx)
            .unwrap_or_default()
            .contains("exceeds 64 bytes"),
        "size-ceiling detail must not leak into response_error metadata"
    );
}

#[test]
fn encoding_wrapper_is_explicit_and_strict() {
    for invalid in [
        json!({"encoding": {}}),
        json!({"schema": true, "encoding": null}),
        json!({"schema": true, "encoding": {}, "example": "ambiguous"}),
    ] {
        let error = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/strict",
                "path_regex": "^/strict$",
                "request_body": {
                    "content": {
                        "application/x-www-form-urlencoded": invalid
                    }
                }
            }]
        }))
        .err()
        .expect("ambiguous or malformed encoding wrapper must fail admission");
        assert!(
            error.contains("media type object") || error.contains("`encoding` must be an object"),
            "unexpected strict-wrapper error: {error}"
        );
    }

    // A bare JSON Schema with a custom `schema` keyword and no `encoding`
    // remains a schema; it is not silently reinterpreted as a wrapper.
    OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/bare",
            "path_regex": "^/bare$",
            "request_body": {
                "content": {
                    "application/json": {
                        "schema": {"type": "string"}
                    }
                }
            }
        }]
    }))
    .expect("bare schema with custom schema keyword must remain unambiguous");
}

#[tokio::test]
async fn urlencoded_encoding_explode_false_splits_comma_delimited_arrays() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/tags",
            "path_regex": "^/tags$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "required": ["tags"],
                            "properties": {
                                "tags": {
                                    "type": "array",
                                    "minItems": 2,
                                    "items": {"type": "string"}
                                }
                            }
                        },
                        "encoding": {
                            "tags": {"style": "form", "explode": false}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/tags");
    ctx.headers = content_type_headers("application/x-www-form-urlencoded");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/x-www-form-urlencoded"),
                b"tags=red,green",
            )
            .await,
    );
}

#[tokio::test]
async fn urlencoded_space_and_pipe_delimited_arrays() {
    for (style, body) in [
        ("spaceDelimited", "tags=red%20green"),
        ("pipeDelimited", "tags=red%7Cgreen"),
    ] {
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/tags",
                "path_regex": "^/tags$",
                "request_body": {
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {
                                "type": "object",
                                "required": ["tags"],
                                "properties": {
                                    "tags": {
                                        "type": "array",
                                        "minItems": 2,
                                        "items": {"type": "string"}
                                    }
                                }
                            },
                            "encoding": {
                                "tags": {"style": style, "explode": false}
                            }
                        }
                    }
                }
            }]
        }))
        .unwrap();
        let mut ctx = post_ctx("/tags");
        ctx.headers = content_type_headers("application/x-www-form-urlencoded");
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &content_type_headers("application/x-www-form-urlencoded"),
                    body.as_bytes(),
                )
                .await,
        );
    }
}

#[tokio::test]
async fn urlencoded_allow_reserved_controls_literal_reserved_bytes() {
    for (allow_reserved, body, expected_status) in [
        (true, "url=https://example.test/a?x=1", None),
        (false, "url=https://example.test/a?x=1", Some(400)),
        (false, "url=https%3A%2F%2Fexample.test%2Fa%3Fx%3D1", None),
    ] {
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/reserved",
                "path_regex": "^/reserved$",
                "request_body": {
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {
                                "type": "object",
                                "required": ["url"],
                                "properties": {"url": {"type": "string", "format": "uri"}}
                            },
                            "encoding": {
                                "url": {"style": "form", "allowReserved": allow_reserved}
                            }
                        }
                    }
                }
            }]
        }))
        .unwrap();
        let headers = content_type_headers("application/x-www-form-urlencoded");
        let mut ctx = post_ctx("/reserved");
        ctx.headers = headers.clone();
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await;
        match expected_status {
            Some(status) => assert_reject(result, Some(status)),
            None => assert_continue(result),
        }
    }
}

#[tokio::test]
async fn urlencoded_deep_object_encoding_rebuilds_objects() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/color",
            "path_regex": "^/color$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "required": ["color"],
                            "properties": {
                                "color": {
                                    "type": "object",
                                    "required": ["R", "G"],
                                    "properties": {
                                        "R": {"type": "integer"},
                                        "G": {"type": "integer"}
                                    }
                                }
                            }
                        },
                        "encoding": {
                            "color": {"style": "deepObject", "explode": true}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/color");
    ctx.headers = content_type_headers("application/x-www-form-urlencoded");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/x-www-form-urlencoded"),
                b"color[R]=100&color[G]=200",
            )
            .await,
    );
}

#[tokio::test]
async fn urlencoded_form_object_encoding_honors_explode_modes() {
    for (explode, body) in [(true, "R=100&G=200"), (false, "color=R,100,G,200")] {
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/color",
                "path_regex": "^/color$",
                "request_body": {
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {
                                "type": "object",
                                "required": ["color"],
                                "additionalProperties": false,
                                "properties": {
                                    "color": {
                                        "type": "object",
                                        "required": ["R", "G"],
                                        "additionalProperties": false,
                                        "properties": {
                                            "R": {"type": "integer", "const": 100},
                                            "G": {"type": "integer", "const": 200}
                                        }
                                    }
                                }
                            },
                            "encoding": {
                                "color": {"style": "form", "explode": explode}
                            }
                        }
                    }
                }
            }]
        }))
        .unwrap();
        let headers = content_type_headers("application/x-www-form-urlencoded");
        let mut ctx = post_ctx("/color");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
                .await,
        );
    }
}

#[tokio::test]
async fn urlencoded_explode_false_splits_before_percent_decoding() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/tags",
            "path_regex": "^/tags$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "required": ["tags"],
                            "properties": {
                                "tags": {
                                    "type": "array",
                                    "const": ["red,green", "blue"],
                                    "items": {"type": "string"}
                                }
                            }
                        },
                        "encoding": {
                            "tags": {"style": "form", "explode": false}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/x-www-form-urlencoded");
    let mut ctx = post_ctx("/tags");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, b"tags=red%2Cgreen,blue")
            .await,
    );
}

#[tokio::test]
async fn urlencoded_composed_oneof_is_branch_order_invariant() {
    for branches in [
        json!([{"type": "integer"}, {"type": "string", "pattern": "^[a-z]+$"}]),
        json!([{"type": "string", "pattern": "^[a-z]+$"}, {"type": "integer"}]),
    ] {
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/value",
                "path_regex": "^/value$",
                "request_body": {
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "type": "object",
                            "required": ["value"],
                            "properties": {
                                "value": {"oneOf": branches}
                            }
                        }
                    }
                }
            }]
        }))
        .unwrap();
        let mut ctx = post_ctx("/value");
        ctx.headers = content_type_headers("application/x-www-form-urlencoded");
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &content_type_headers("application/x-www-form-urlencoded"),
                    b"value=abc",
                )
                .await,
        );
    }
}

#[tokio::test]
async fn urlencoded_composed_scalar_tries_later_valid_representation() {
    for branches in [
        json!([
            {"type": "integer", "minimum": 100},
            {"type": "string", "pattern": "^[0-9]+$"}
        ]),
        json!([
            {"type": "string", "pattern": "^[0-9]+$"},
            {"type": "integer", "minimum": 100}
        ]),
    ] {
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/constrained",
                "path_regex": "^/constrained$",
                "request_body": {
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "type": "object",
                            "required": ["value"],
                            "properties": {"value": {"oneOf": branches}}
                        }
                    }
                }
            }]
        }))
        .unwrap();
        let mut ctx = post_ctx("/constrained");
        ctx.headers = content_type_headers("application/x-www-form-urlencoded");
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &content_type_headers("application/x-www-form-urlencoded"),
                    b"value=42",
                )
                .await,
        );
    }
}

#[tokio::test]
async fn urlencoded_nested_nullable_composition_uses_text_branch() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/nullable",
            "path_regex": "^/nullable$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "type": "object",
                        "required": ["value"],
                        "properties": {
                            "value": {
                                "allOf": [{
                                    "anyOf": [
                                        {"type": "null"},
                                        {"type": "string", "minLength": 1}
                                    ]
                                }]
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/nullable");
    ctx.headers = content_type_headers("application/x-www-form-urlencoded");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/x-www-form-urlencoded"),
                b"value=present",
            )
            .await,
    );
}

#[tokio::test]
async fn urlencoded_allof_merges_object_property_types() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/profile",
            "path_regex": "^/profile$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "allOf": [
                            {
                                "type": "object",
                                "properties": {"name": {"type": "string"}}
                            },
                            {
                                "type": "object",
                                "required": ["age"],
                                "properties": {"age": {"type": "integer"}}
                            }
                        ]
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/profile");
    ctx.headers = content_type_headers("application/x-www-form-urlencoded");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/x-www-form-urlencoded"),
                b"name=alice&age=42",
            )
            .await,
    );
}

#[tokio::test]
async fn unsupported_encoding_combinations_fail_at_admission() {
    let err = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/bad",
            "path_regex": "^/bad$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "properties": {"tags": {"type": "array", "items": {"type": "string"}}}
                        },
                        "encoding": {
                            "tags": {"style": "matrix", "explode": true}
                        }
                    }
                }
            }
        }]
    }))
    .err()
    .expect("unsupported encoding style must fail admission");
    assert!(
        err.contains("unsupported"),
        "matrix style must fail closed, got {err}"
    );

    let err = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/bad",
            "path_regex": "^/bad$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "properties": {"tags": {"type": "array", "items": {"type": "string"}}}
                        },
                        "encoding": {
                            "tags": {"style": "spaceDelimited", "explode": true}
                        }
                    }
                }
            }
        }]
    }))
    .err()
    .expect("unsupported explode combination must fail admission");
    assert!(
        err.contains("explode=false"),
        "spaceDelimited+explode true must fail, got {err}"
    );

    for (encoding, expected) in [
        (json!({"missing": {"style": "form"}}), "does not name"),
        (json!({"tags": {"style": 7}}), "must be a string"),
        (json!({"tags": {"explode": "yes"}}), "must be a boolean"),
        (
            json!({"tags": {"allowReserved": "yes"}}),
            "must be a boolean",
        ),
    ] {
        let error = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/bad",
                "path_regex": "^/bad$",
                "request_body": {
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "tags": {"type": "array", "items": {"type": "string"}}
                                }
                            },
                            "encoding": encoding
                        }
                    }
                }
            }]
        }))
        .err()
        .expect("invalid encoding configuration must fail admission");
        assert!(
            error.contains(expected),
            "invalid encoding must fail with {expected:?}, got {error}"
        );
    }
}

#[tokio::test]
async fn multipart_boundary_like_bytes_inside_part_body_are_preserved() {
    // Mid-part `--abc` must remain payload bytes (not a MIME delimiter line).
    // Length is derived from the payload so the size const cannot drift.
    const PART_CONTENT: &str = "hello--abcworld";
    assert_eq!(PART_CONTENT.len(), 15);
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename", "content", "size"],
                                "properties": {
                                    "filename": {"type": "string", "const": "a.txt"},
                                    "content": {"type": "string", "const": PART_CONTENT},
                                    "size": {"type": "integer", "const": PART_CONTENT.len()}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = format!(
        concat!(
            "--abc\r\n",
            "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n",
            "Content-Type: text/plain\r\n\r\n",
            "{part_content}\r\n",
            "--abc--\r\n"
        ),
        part_content = PART_CONTENT
    );
    let mut ctx = post_ctx("/upload");
    ctx.headers = content_type_headers("multipart/form-data; boundary=abc");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("multipart/form-data; boundary=abc"),
                body.as_bytes(),
            )
            .await,
    );
}

#[tokio::test]
async fn multipart_boundary_prefix_line_without_terminator_is_preserved() {
    // A line starting with `--abc` is not a delimiter unless transport-padding
    // and CRLF/LF (or end-of-body) follow the boundary token exactly.
    const PART_CONTENT: &str = "line1\r\n--abcworld\r\nline3";
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename", "content", "size"],
                                "properties": {
                                    "filename": {"type": "string", "const": "a.txt"},
                                    "content": {"type": "string", "const": PART_CONTENT},
                                    "size": {"type": "integer", "const": PART_CONTENT.len()}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = format!(
        concat!(
            "--abc\r\n",
            "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n",
            "Content-Type: text/plain\r\n\r\n",
            "{part_content}\r\n",
            "--abc--\r\n"
        ),
        part_content = PART_CONTENT
    );
    let mut ctx = post_ctx("/upload");
    ctx.headers = content_type_headers("multipart/form-data; boundary=abc");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("multipart/form-data; boundary=abc"),
                body.as_bytes(),
            )
            .await,
    );
}

#[tokio::test]
async fn multipart_quoted_filename_with_semicolon_and_escape() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename"],
                                "properties": {
                                    "filename": {"type": "string", "const": "a;b\"c.txt"}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"file\"; filename=\"a;b\\\"c.txt\"\r\n",
        "Content-Type: text/plain\r\n\r\n",
        "hello\r\n",
        "--abc--\r\n"
    );
    let mut ctx = post_ctx("/upload");
    ctx.headers = content_type_headers("multipart/form-data; boundary=abc");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("multipart/form-data; boundary=abc"),
                body.as_bytes(),
            )
            .await,
    );
}

#[tokio::test]
async fn multipart_quoted_boundary_parameter_and_encoding_content_type() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["file"],
                            "properties": {
                                "file": {
                                    "type": "string",
                                    "format": "binary",
                                    "minLength": 4
                                }
                            }
                        },
                        "encoding": {
                            "file": {"contentType": "application/pdf"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = concat!(
        "------=_Part_0\r\n",
        "Content-Disposition: form-data; name=\"file\"; filename=\"doc.pdf\"\r\n",
        "Content-Type: application/pdf\r\n\r\n",
        "%PDF\r\n",
        "------=_Part_0--\r\n"
    );
    let mut ctx = post_ctx("/upload");
    let headers = content_type_headers("multipart/form-data; boundary=\"----=_Part_0\"");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
    );

    let bad = body.replace("application/pdf", "text/plain");
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, bad.as_bytes())
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn multipart_encoding_headers_use_full_json_schema_validation() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/header",
            "path_regex": "^/header$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["title"],
                            "properties": {"title": {"type": "string"}}
                        },
                        "encoding": {
                            "title": {
                                "headers": {
                                    "X-Part-Token": {
                                        "schema": {"type": "string", "minLength": 5}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    for (token, expected_status) in [("abcde", None), ("abc", Some(400))] {
        let body = format!(
            "--abc\r\nContent-Disposition: form-data; name=\"title\"\r\nX-Part-Token: {token}\r\n\r\nhello\r\n--abc--\r\n"
        );
        let mut ctx = post_ctx("/header");
        ctx.headers = headers.clone();
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await;
        match expected_status {
            Some(status) => assert_reject(result, Some(status)),
            None => assert_continue(result),
        }
    }
}

fn multipart_header_content_plugin(header_object: Value) -> OpenapiValidator {
    OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/header-content",
            "path_regex": "^/header-content$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["title"],
                            "properties": {"title": {"type": "string"}}
                        },
                        "encoding": {
                            "title": {
                                "headers": {
                                    "X-Part-Meta": header_object
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .expect("multipart header content config must construct")
}

#[tokio::test]
async fn multipart_simple_header_collections_preserve_types_and_explode() {
    for explode in [false, true] {
        for (schema, valid, invalid) in [
            (
                json!({"type": "array", "items": {"type": "integer"}, "minItems": 2}),
                "1,2",
                "1,word",
            ),
            (
                json!({
                    "type": "object",
                    "properties": {"count": {"type": "integer", "minimum": 1}},
                    "required": ["count"],
                    "additionalProperties": false
                }),
                if explode { "count=3" } else { "count,3" },
                if explode { "count=0" } else { "count,0" },
            ),
            (
                json!({"type": "object", "additionalProperties": {"type": "integer", "minimum": 1}}),
                if explode { "count=3" } else { "count,3" },
                if explode { "count=0" } else { "count,0" },
            ),
            (
                json!({"type": "array", "items": {"type": "integer"}, "maxItems": 0}),
                "",
                "1",
            ),
            (
                json!({"type": "object", "maxProperties": 0}),
                "",
                if explode { "count=3" } else { "count,3" },
            ),
        ] {
            let plugin = multipart_header_content_plugin(json!({
                "style": "simple", "explode": explode, "schema": schema
            }));
            for (value, accepted) in [(Some(valid), true), (Some(invalid), false), (None, true)] {
                let header = value
                    .map(|value| format!("X-Part-Meta: {value}\r\n"))
                    .unwrap_or_default();
                let body = format!(
                    "--abc\r\nContent-Disposition: form-data; name=\"title\"\r\n{header}\r\nhello\r\n--abc--\r\n"
                );
                let headers = content_type_headers("multipart/form-data; boundary=abc");
                let mut ctx = post_ctx("/header-content");
                ctx.headers = headers.clone();
                let result = plugin
                    .validate_client_request_body_contract(&mut ctx, &headers, body.as_bytes())
                    .await;
                if accepted {
                    assert_continue(result);
                } else {
                    assert_reject(result, Some(400));
                }
            }
        }
    }
}

#[tokio::test]
async fn multipart_header_conversion_plans_own_composed_schema_nodes() {
    use ferrum_edge::_test_support::openapi_validator_schema_type_cache_stats_for_test;

    let scalar = json!({"allOf": [{"oneOf": [{"type": "integer"}, {"type": "boolean"}]}]});
    let object = json!({
        "type": "object",
        "required": ["count", "items"],
        "properties": {
            "count": scalar,
            "items": {"type": "array", "items": {"anyOf": [{"type": "integer"}, {"type": "boolean"}]}}
        }
    });
    let cases = [
        (
            "application/xml",
            object.clone(),
            "<meta><count>3</count><items>1</items><items>2</items></meta>",
        ),
        (
            "application/x-www-form-urlencoded",
            object,
            "count=3&items=1&items=2",
        ),
        ("text/plain", scalar, "3"),
    ];
    let plugins: Vec<_> = cases
        .iter()
        .map(|(media, schema, _)| {
            Arc::new(multipart_header_content_plugin(json!({
                "content": {(*media): {"schema": schema}}
            })))
        })
        .collect();
    for (plugin, (_, _, value)) in plugins.iter().zip(&cases) {
        let body = format!(
            "--abc\r\nContent-Disposition: form-data; name=\"title\"\r\nX-Part-Meta: {value}\r\n\r\nhello\r\n--abc--\r\n"
        );
        let headers = content_type_headers("multipart/form-data; boundary=abc");
        let mut ctx = post_ctx("/header-content");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .validate_client_request_body_contract(&mut ctx, &headers, body.as_bytes())
                .await,
        );
        let (nodes, fallbacks) = openapi_validator_schema_type_cache_stats_for_test(plugin);
        assert!(nodes > 2);
        assert_eq!(fallbacks, 0);
    }
}

#[tokio::test]
async fn multipart_collection_encodings_share_header_validation() {
    let array = json!({"type": "array", "items": {"type": "integer"}});
    let object = json!({
        "type": "object", "additionalProperties": false,
        "required": ["count"], "properties": {"count": {"type": "integer"}}
    });
    let nested = json!({
        "type": "object", "additionalProperties": false,
        "required": ["items"], "properties": {"items": array}
    });
    for (schema, style, explode, parts) in [
        (
            array.clone(),
            "form",
            false,
            vec![("data", "1,2", "text/plain")],
        ),
        (
            array.clone(),
            "spaceDelimited",
            false,
            vec![("data", "1 2", "text/plain")],
        ),
        (
            array.clone(),
            "pipeDelimited",
            false,
            vec![("data", "1|2", "text/plain")],
        ),
        (
            array,
            "form",
            true,
            vec![("data", "1", "text/plain"), ("data", "2", "text/plain")],
        ),
        (
            object.clone(),
            "form",
            false,
            vec![("data", "count,3", "text/plain")],
        ),
        (
            object.clone(),
            "form",
            true,
            vec![("count", "3", "text/plain")],
        ),
        (
            object.clone(),
            "deepObject",
            true,
            vec![("data[count]", "3", "text/plain")],
        ),
        (
            object,
            "form",
            false,
            vec![("data", r#"{"count":3}"#, "application/json")],
        ),
        (
            nested.clone(),
            "form",
            true,
            vec![("items", "1", "text/plain"), ("items", "2", "text/plain")],
        ),
        (
            nested,
            "deepObject",
            true,
            vec![
                ("data[items]", "1", "text/plain"),
                ("data[items]", "2", "text/plain"),
            ],
        ),
    ] {
        for required in [false, true] {
            let plugin = OpenapiValidator::new(&json!({
                "operations": [{
                    "method": "POST", "path_template": "/collection", "path_regex": "/collection",
                    "request_body": {"content": {"multipart/form-data": {
                        "schema": {"type": "object", "required": ["data"], "properties": {"data": schema}},
                        "encoding": {"data": {
                            "style": style, "explode": explode,
                            "headers": {"X-Part-Count": {"required": required, "schema": {"type": "integer", "minimum": 1}}}
                        }}
                    }}}
                }]
            }))
            .unwrap();
            for (last_header, accepted) in
                [(Some("1"), true), (Some("0"), false), (None, !required)]
            {
                let mut body = String::new();
                for (index, (name, value, media)) in parts.iter().enumerate() {
                    body.push_str(&format!(
                        "--abc\r\nContent-Disposition: form-data; name=\"{name}\"\r\nContent-Type: {media}\r\n"
                    ));
                    let header = if index + 1 == parts.len() {
                        last_header
                    } else {
                        Some("1")
                    };
                    if let Some(header) = header {
                        body.push_str(&format!("X-Part-Count: {header}\r\n"));
                    }
                    body.push_str(&format!("\r\n{value}\r\n"));
                }
                body.push_str("--abc--\r\n");
                let headers = content_type_headers("multipart/form-data; boundary=abc");
                let mut ctx = post_ctx("/collection");
                ctx.headers = headers.clone();
                let result = plugin
                    .validate_client_request_body_contract(&mut ctx, &headers, body.as_bytes())
                    .await;
                if accepted {
                    assert_continue(result);
                } else {
                    assert_reject(result, Some(400));
                }
            }
        }
    }
}

#[tokio::test]
async fn multipart_encoding_header_content_json_validates_on_live_path() {
    let plugin = multipart_header_content_plugin(json!({
        "required": true,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "required": ["kind"],
                    "properties": {"kind": {"type": "string", "minLength": 3}},
                    "additionalProperties": false
                }
            }
        }
    }));
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    for (meta, expected_status) in [
        (r#"{"kind":"doc"}"#, None),
        (r#"{"kind":"ab"}"#, Some(400)),
        ("not-json", Some(400)),
        (r#"{"extra":true}"#, Some(400)),
    ] {
        let body = format!(
            "--abc\r\nContent-Disposition: form-data; name=\"title\"\r\nX-Part-Meta: {meta}\r\n\r\nhello\r\n--abc--\r\n"
        );
        let mut ctx = post_ctx("/header-content");
        ctx.headers = headers.clone();
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await;
        match expected_status {
            Some(status) => assert_reject(result, Some(status)),
            None => assert_continue(result),
        }
    }

    // Concrete media keys may carry valid token and quoted-string parameters;
    // semicolons inside quotes remain data while the base type selects decoding.
    let parameterized = multipart_header_content_plugin(json!({
        "required": true,
        "content": {
            "application/json; charset=\"utf-8\"; profile=\"v1;beta\"": {
                "schema": {
                    "type": "object",
                    "required": ["kind"],
                    "properties": {"kind": {"type": "string", "minLength": 3}},
                    "additionalProperties": false
                }
            }
        }
    }));
    let body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"title\"\r\n",
        "X-Part-Meta: {\"kind\":\"doc\"}\r\n",
        "\r\n",
        "hello\r\n",
        "--abc--\r\n"
    );
    let mut ctx = post_ctx("/header-content");
    ctx.headers = headers.clone();
    assert_continue(
        parameterized
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
    );
}

#[test]
fn multipart_encoding_header_content_admission_rejects_malformed_and_exclusive_shapes() {
    for (header_object, expected_fragment) in [
        (
            json!({
                "schema": {"type": "string"},
                "content": {"application/json": {"schema": {"type": "object"}}}
            }),
            "schema",
        ),
        (json!({"content": {}}), "exactly one media type"),
        (
            json!({
                "content": {
                    "application/json": {"schema": {"type": "object"}},
                    "text/plain": {"schema": {"type": "string"}}
                }
            }),
            "exactly one media type",
        ),
        (
            json!({
                "content": {
                    "application/json": {
                        "schema": {"type": "object"},
                        "encoding": {"nested": {"style": "form"}}
                    }
                }
            }),
            "encoding",
        ),
        (
            json!({
                "content": {
                    "multipart/form-data": {"schema": {"type": "object"}}
                }
            }),
            "multipart/form-data",
        ),
        (
            json!({"content": {"not-a-media": {"schema": {"type": "string"}}}}),
            "concrete media type",
        ),
        (
            json!({"content": {"application/*": {"schema": {"type": "string"}}}}),
            "concrete media type",
        ),
        (
            json!({"content": {"*/*": {"schema": {"type": "string"}}}}),
            "concrete media type",
        ),
        (
            json!({"content": {"application/{json}": {"schema": {"type": "object"}}}}),
            "concrete media type",
        ),
        (
            json!({"content": {"text/pl{ain}": {"schema": {"type": "string"}}}}),
            "concrete media type",
        ),
        (
            json!({
                "content": {
                    "application/json;\u{0001}charset=utf-8": {
                        "schema": {"type": "object"}
                    }
                }
            }),
            "valid HTTP header value",
        ),
        (
            json!({
                "content": {
                    "application/json; charset": {
                        "schema": {"type": "object"}
                    }
                }
            }),
            "concrete media type",
        ),
        (
            json!({
                "content": {
                    "application/json; charset =utf-8": {
                        "schema": {"type": "object"}
                    }
                }
            }),
            "concrete media type",
        ),
        (
            json!({
                "content": {
                    "application/json; charset= utf-8": {
                        "schema": {"type": "object"}
                    }
                }
            }),
            "concrete media type",
        ),
        (
            json!({
                "content": {
                    "application/json; charset=": {
                        "schema": {"type": "object"}
                    }
                }
            }),
            "concrete media type",
        ),
        (
            json!({
                "content": {
                    "application/json;": {
                        "schema": {"type": "object"}
                    }
                }
            }),
            "concrete media type",
        ),
        (
            json!({
                "content": {
                    "application/json;; charset=utf-8": {
                        "schema": {"type": "object"}
                    }
                }
            }),
            "concrete media type",
        ),
        (
            json!({
                "content": {
                    "application/json; charset=\"unterminated": {
                        "schema": {"type": "object"}
                    }
                }
            }),
            "concrete media type",
        ),
        (
            json!({
                "content": {
                    "application/json": {
                        "schema": {"type": "object"},
                        "example": {"kind": "one"},
                        "examples": {"two": {"value": {"kind": "two"}}}
                    }
                }
            }),
            "mutually exclusive",
        ),
        (
            json!({
                "style": "simple",
                "content": {"application/json": {"schema": {"type": "object"}}}
            }),
            "schema-form Header Object field",
        ),
        (
            json!({
                "example": {"kind": "doc"},
                "content": {"application/json": {"schema": {"type": "object"}}}
            }),
            "schema-form Header Object field",
        ),
        (
            json!({
                "allowEmptyValue": true,
                "content": {"application/json": {"schema": {"type": "object"}}}
            }),
            "not valid for Header Objects",
        ),
        (
            json!({
                "allowReserved": true,
                "schema": {"type": "string"}
            }),
            "not valid for Header Objects",
        ),
    ] {
        let error = config_error(json!({
            "operations": [{
                "method": "POST",
                "path_template": "/header-content",
                "path_regex": "^/header-content$",
                "request_body": {
                    "content": {
                        "multipart/form-data": {
                            "schema": {
                                "type": "object",
                                "properties": {"title": {"type": "string"}}
                            },
                            "encoding": {
                                "title": {
                                    "headers": {"X-Part-Meta": header_object}
                                }
                            }
                        }
                    }
                }
            }]
        }));
        assert!(
            error.contains(expected_fragment),
            "malformed header content must fail closed with a field-specific diagnostic containing '{expected_fragment}': {error}"
        );
    }
}

#[tokio::test]
async fn multipart_encoding_header_content_plugin_cache_rebuild_replaces_and_deletes_live_contract()
{
    use ferrum_edge::PluginCache;
    use ferrum_edge::config::types::{GatewayConfig, PluginAssociation, PluginConfig, PluginScope};
    use ferrum_edge::plugins::ProxyProtocol;

    fn header_content_config(header_object: Value) -> Value {
        json!({
            "operations": [{
                "method": "POST",
                "path_template": "/header-content",
                "path_regex": "^/header-content$",
                "request_body": {
                    "content": {
                        "multipart/form-data": {
                            "schema": {
                                "type": "object",
                                "required": ["title"],
                                "properties": {"title": {"type": "string"}}
                            },
                            "encoding": {
                                "title": {
                                    "headers": {
                                        "X-Part-Meta": header_object
                                    }
                                }
                            }
                        }
                    }
                }
            }]
        })
    }

    fn gateway_with_validator(config: Value) -> GatewayConfig {
        let mut proxy = create_test_proxy();
        proxy.id = "p1".to_string();
        proxy.listen_path = Some("/header-content".to_string());
        proxy.plugins = vec![PluginAssociation {
            plugin_config_id: "ov1".to_string(),
        }];
        GatewayConfig {
            version: "1".to_string(),
            proxies: vec![proxy],
            consumers: vec![],
            plugin_configs: vec![PluginConfig {
                id: "ov1".to_string(),
                labels: Default::default(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "openapi_validator".to_string(),
                config,
                scope: PluginScope::Proxy,
                proxy_id: Some("p1".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: Some("spec-1".to_string()),
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            }],
            upstreams: vec![],
            loaded_at: UtcTimestamp::now(),
            known_namespaces: Vec::new(),
            ..Default::default()
        }
    }

    let content_config = header_content_config(json!({
        "required": true,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "required": ["kind"],
                    "properties": {"kind": {"type": "string", "minLength": 3}},
                    "additionalProperties": false
                }
            }
        }
    }));
    let schema_config = header_content_config(json!({
        "required": true,
        "schema": {"type": "string", "pattern": "^[a-z]{4}$"}
    }));
    let deleted_config = json!({
        "operations": [{
            "method": "POST",
            "path_template": "/header-content",
            "path_regex": "^/header-content$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["title"],
                            "properties": {"title": {"type": "string"}}
                        },
                        "encoding": {
                            "title": {}
                        }
                    }
                }
            }
        }]
    });

    let cache = PluginCache::new(&gateway_with_validator(content_config))
        .expect("content-form openapi_validator must admit");
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let json_body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"title\"\r\n",
        "X-Part-Meta: {\"kind\":\"doc\"}\r\n",
        "\r\n",
        "hello\r\n",
        "--abc--\r\n"
    );
    let scalar_body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"title\"\r\n",
        "X-Part-Meta: abcd\r\n",
        "\r\n",
        "hello\r\n",
        "--abc--\r\n"
    );
    let missing_body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"title\"\r\n",
        "\r\n",
        "hello\r\n",
        "--abc--\r\n"
    );

    async fn run(
        cache: &PluginCache,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
        let plugin = plugins
            .iter()
            .find(|plugin| plugin.name() == "openapi_validator")
            .expect("openapi_validator must be present after rebuild");
        let mut ctx = post_ctx("/header-content");
        ctx.headers = headers.clone();
        plugin
            .on_final_request_body_with_context(&mut ctx, headers, body)
            .await
    }

    assert_continue(run(&cache, &headers, json_body.as_bytes()).await);
    assert_reject(
        run(&cache, &headers, scalar_body.as_bytes()).await,
        Some(400),
    );

    cache
        .rebuild(&gateway_with_validator(schema_config))
        .expect("schema-form replacement must rebuild");
    assert_continue(run(&cache, &headers, scalar_body.as_bytes()).await);
    assert_reject(run(&cache, &headers, json_body.as_bytes()).await, Some(400));

    let xml_config = header_content_config(json!({
        "required": true,
        "content": {"application/xml": {"schema": {
            "type": "object", "required": ["count"],
            "properties": {"count": {"allOf": [{"anyOf": [{"type": "integer"}, {"type": "boolean"}]}]}}
        }}}
    }));
    cache
        .rebuild(&gateway_with_validator(xml_config))
        .expect("composed XML header replacement must rebuild");
    let xml_body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"title\"\r\n",
        "X-Part-Meta: <meta><count>3</count></meta>\r\n\r\n",
        "hello\r\n--abc--\r\n"
    );
    assert_continue(run(&cache, &headers, xml_body.as_bytes()).await);
    assert_reject(
        run(&cache, &headers, scalar_body.as_bytes()).await,
        Some(400),
    );

    cache
        .rebuild(&gateway_with_validator(deleted_config))
        .expect("header-contract delete must rebuild");
    assert_continue(run(&cache, &headers, missing_body.as_bytes()).await);
}

#[tokio::test]
async fn multipart_encoding_header_content_rejects_oversized_header_block() {
    let plugin = multipart_header_content_plugin(json!({
        "required": true,
        "content": {
            "application/json": {
                "schema": {"type": "object"}
            }
        }
    }));
    // Entire part header block must stay under the existing 8 KiB ceiling.
    let oversized = "x".repeat(9 * 1024);
    let body = format!(
        "--abc\r\nContent-Disposition: form-data; name=\"title\"\r\nX-Part-Meta: {{\"pad\":\"{oversized}\"}}\r\n\r\nhello\r\n--abc--\r\n"
    );
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let mut ctx = post_ctx("/header-content");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn multipart_encoding_headers_respect_header_object_required_default() {
    for (required, include_header, expected_status) in [
        (None, false, None),
        (Some(false), false, None),
        (Some(true), false, Some(400)),
        (Some(true), true, None),
    ] {
        let mut header_object = json!({
            "schema": {"type": "string", "minLength": 5}
        });
        if let Some(required) = required {
            header_object["required"] = json!(required);
        }
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/optional-header",
                "path_regex": "^/optional-header$",
                "request_body": {
                    "content": {
                        "multipart/form-data": {
                            "schema": {
                                "type": "object",
                                "required": ["title"],
                                "properties": {"title": {"type": "string"}}
                            },
                            "encoding": {
                                "title": {
                                    "headers": {"X-Part-Token": header_object}
                                }
                            }
                        }
                    }
                }
            }]
        }))
        .unwrap();
        let optional_header = if include_header {
            "X-Part-Token: abcde\r\n"
        } else {
            ""
        };
        let body = format!(
            "--abc\r\nContent-Disposition: form-data; name=\"title\"\r\n{optional_header}\r\nhello\r\n--abc--\r\n"
        );
        let headers = content_type_headers("multipart/form-data; boundary=abc");
        let mut ctx = post_ctx("/optional-header");
        ctx.headers = headers.clone();
        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await;
        match expected_status {
            Some(status) => assert_reject(result, Some(status)),
            None => assert_continue(result),
        }
    }
}

#[tokio::test]
async fn multipart_encoding_bare_schema_headers_remain_required() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/bare-required-header",
            "path_regex": "^/bare-required-header$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["title"],
                            "properties": {"title": {"type": "string"}}
                        },
                        "encoding": {
                            "title": {
                                "headers": {
                                    "X-Part-Token": {"type": "string", "minLength": 5}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let body =
        "--abc\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--abc--\r\n";
    let mut ctx = post_ctx("/bare-required-header");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(400),
    );
}

#[test]
fn multipart_encoding_header_bare_object_schema_is_not_a_header_object_wrapper() {
    OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/bare-header-schema",
            "path_regex": "^/bare-header-schema$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "properties": {"title": {"type": "string"}}
                        },
                        "encoding": {
                            "title": {
                                "headers": {
                                    "X-Part-Metadata": {
                                        "type": "object",
                                        "description": "internal bare-schema form",
                                        "required": ["kind"],
                                        "properties": {"kind": {"type": "string"}}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .expect("bare JSON Schema keywords must not be mistaken for a Header Object wrapper");
}

#[tokio::test]
async fn multipart_composed_anyof_scalar_is_branch_order_invariant() {
    for branches in [
        json!([{"type": "integer"}, {"type": "string", "pattern": "^[a-z]+$"}]),
        json!([{"type": "string", "pattern": "^[a-z]+$"}, {"type": "integer"}]),
    ] {
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/value",
                "path_regex": "^/value$",
                "request_body": {
                    "content": {
                        "multipart/form-data": {
                            "type": "object",
                            "required": ["value"],
                            "properties": {
                                "value": {"anyOf": branches}
                            }
                        }
                    }
                }
            }]
        }))
        .unwrap();
        let body = concat!(
            "--abc\r\n",
            "Content-Disposition: form-data; name=\"value\"\r\n\r\n",
            "abc\r\n",
            "--abc--\r\n"
        );
        let mut ctx = post_ctx("/value");
        ctx.headers = content_type_headers("multipart/form-data; boundary=abc");
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &content_type_headers("multipart/form-data; boundary=abc"),
                    body.as_bytes(),
                )
                .await,
        );
    }
}

#[tokio::test]
async fn multipart_form_object_encoding_honors_explode_modes() {
    for (explode, body) in [
        (
            true,
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"R\"\r\n\r\n",
                "100\r\n",
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"G\"\r\n\r\n",
                "200\r\n",
                "--abc--\r\n"
            ),
        ),
        (
            false,
            concat!(
                "--abc\r\n",
                "Content-Disposition: form-data; name=\"color\"\r\n\r\n",
                "R,100,G,200\r\n",
                "--abc--\r\n"
            ),
        ),
    ] {
        let plugin = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/color",
                "path_regex": "^/color$",
                "request_body": {
                    "content": {
                        "multipart/form-data": {
                            "schema": {
                                "type": "object",
                                "required": ["color"],
                                "additionalProperties": false,
                                "properties": {
                                    "color": {
                                        "type": "object",
                                        "required": ["R", "G"],
                                        "additionalProperties": false,
                                        "properties": {
                                            "R": {"type": "integer", "const": 100},
                                            "G": {"type": "integer", "const": 200}
                                        }
                                    }
                                }
                            },
                            "encoding": {
                                "color": {"style": "form", "explode": explode}
                            }
                        }
                    }
                }
            }]
        }))
        .unwrap();
        let headers = content_type_headers("multipart/form-data; boundary=abc");
        let mut ctx = post_ctx("/color");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
                .await,
        );
    }
}

#[tokio::test]
async fn multipart_rejects_invalid_boundary_and_duplicate_headers() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "properties": {"title": {"type": "string"}}
                    }
                }
            }
        }]
    }))
    .unwrap();

    let mut ctx = post_ctx("/upload");
    let headers = content_type_headers("multipart/form-data; boundary=\"bad boundary\"");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, b"--bad boundary--\r\n")
            .await,
        Some(400),
    );

    let long_boundary = "a".repeat(71);
    let long_content_type = format!("multipart/form-data; boundary={long_boundary}");
    let headers = content_type_headers(&long_content_type);
    let mut ctx = post_ctx("/upload");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, b"ignored")
            .await,
        Some(400),
    );

    let body = concat!(
        "--abc\r\n",
        "Content-Disposition: form-data; name=\"title\"\r\n",
        "Content-Type: text/plain\r\n",
        "Content-Type: text/html\r\n\r\n",
        "x\r\n",
        "--abc--\r\n"
    );
    let mut ctx = post_ctx("/upload");
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(400),
    );
    assert!(
        request_error(&ctx)
            .unwrap_or_default()
            .contains("duplicate header"),
        "duplicate headers must fail closed, got {:?}",
        request_error(&ctx)
    );
}

#[tokio::test]
async fn multipart_accepts_preamble_epilogue_and_lf_delimiters() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/mime",
            "path_regex": "^/mime$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["title"],
                        "properties": {"title": {"type": "string", "const": "hello"}}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = b"preamble\r\n--abc\nContent-Disposition: form-data; name=\"title\"\n\nhello\n--abc--\nepilogue";
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let mut ctx = post_ctx("/mime");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body)
            .await,
    );
}

#[tokio::test]
async fn multipart_rejects_missing_close_empty_parts_and_duplicate_parameters() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/mime",
            "path_regex": "^/mime$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "properties": {"title": {"type": "string"}}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    for body in [
        "--abc\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello",
        "--abc\r\n--abc--\r\n",
        "--abc\r\nContent-Disposition: form-data; name=\"title\"; name=\"other\"\r\n\r\nhello\r\n--abc--\r\n",
    ] {
        let mut ctx = post_ctx("/mime");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
                .await,
            Some(400),
        );
    }
}

#[tokio::test]
async fn multipart_preserves_non_utf8_file_bytes_for_metadata_validation() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/binary",
            "path_regex": "^/binary$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename", "size"],
                                "properties": {
                                    "filename": {"const": "raw.bin"},
                                    "size": {"const": 3}
                                }
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut body =
        b"--abc\r\nContent-Disposition: form-data; name=\"file\"; filename=\"raw.bin\"\r\n\r\n"
            .to_vec();
    body.extend_from_slice(&[0, 0xff, 1]);
    body.extend_from_slice(b"\r\n--abc--\r\n");
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let mut ctx = post_ctx("/binary");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &body)
            .await,
    );
}

#[test]
fn composed_scalar_validators_are_precompiled_outside_request_conversion() {
    let source = include_str!("../../../src/plugins/openapi_validator.rs");
    // Every validator is built by the one schema-draft compiler, which asserts
    // `format` under every draft selector.
    assert!(
        !source.contains("jsonschema::validator_for("),
        "validator construction must stay inside the schema-draft compiler"
    );
    assert_eq!(
        source.matches(".should_validate_formats(true)").count(),
        1,
        "validator construction must stay inside the schema-draft compiler"
    );
    assert!(source.contains("composed_scalar_validators"));
    assert!(source.contains("ConversionPlan::compile"));
    assert!(
        source.contains("schema_types: AHashMap<usize, SchemaTypeSet>"),
        "type/shape metadata must be cached on ConversionPlan"
    );
    assert!(
        source.contains("fallback_type_computes"),
        "regression counter must track uncached type metadata computation"
    );
}

#[tokio::test]
async fn composed_schema_type_metadata_is_cached_across_repeated_form_and_multipart_values() {
    use ferrum_edge::_test_support::openapi_validator_schema_type_cache_stats_for_test;

    // Wide/deep composed item schema: request conversion must reuse the compile
    // cache instead of re-walking composition for every repeated value.
    let composed_item = json!({
        "anyOf": [
            {"type": "integer", "minimum": 0},
            {"type": "string", "pattern": "^[0-9]+$"},
            {"oneOf": [
                {"type": "integer", "maximum": -1},
                {"allOf": [
                    {"type": "string"},
                    {"minLength": 1}
                ]}
            ]}
        ]
    });

    let form_plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/form-tags",
            "path_regex": "^/form-tags$",
            "request_body": {"content": {"application/x-www-form-urlencoded": {
                "type": "object",
                "additionalProperties": false,
                "required": ["tags"],
                "properties": {
                    "tags": {
                        "type": "array",
                        "minItems": 1,
                        "items": composed_item.clone()
                    }
                }
            }}}
        }]
    }))
    .unwrap();
    let (cached_after_form_compile, fallback_after_form_compile) =
        openapi_validator_schema_type_cache_stats_for_test(&form_plugin);
    assert!(
        cached_after_form_compile > 0,
        "compile must cache type metadata once per registered schema node"
    );
    assert_eq!(
        fallback_after_form_compile, 0,
        "compile must not record request-time fallback computes"
    );

    let form_headers = content_type_headers("application/x-www-form-urlencoded");
    let form_body = (0..1024)
        .map(|index| format!("tags={index}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut ctx = post_ctx("/form-tags");
    ctx.headers = form_headers.clone();
    assert_continue(
        form_plugin
            .on_final_request_body_with_context(&mut ctx, &form_headers, form_body.as_bytes())
            .await,
    );
    let (cached_after_form_request, fallback_after_form_request) =
        openapi_validator_schema_type_cache_stats_for_test(&form_plugin);
    assert_eq!(
        cached_after_form_request, cached_after_form_compile,
        "cache size must stay fixed after request conversion"
    );
    assert_eq!(
        fallback_after_form_request, 0,
        "urlencoded conversion must reuse cached type metadata across 1024 repeated values"
    );

    let multipart_plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/multipart-tags",
            "path_regex": "^/multipart-tags$",
            "request_body": {"content": {"multipart/form-data": {
                "type": "object",
                "additionalProperties": false,
                "required": ["tags"],
                "properties": {
                    "tags": {
                        "type": "array",
                        "minItems": 1,
                        "items": composed_item
                    }
                }
            }}}
        }]
    }))
    .unwrap();
    let (cached_after_multipart_compile, fallback_after_multipart_compile) =
        openapi_validator_schema_type_cache_stats_for_test(&multipart_plugin);
    assert!(
        cached_after_multipart_compile > 0,
        "multipart compile must cache type metadata once per registered schema node"
    );
    assert_eq!(fallback_after_multipart_compile, 0);

    let multipart_headers = content_type_headers("multipart/form-data; boundary=abc");
    let mut multipart_body = Vec::new();
    for index in 0..1024 {
        multipart_body.extend_from_slice(
            format!("--abc\r\nContent-Disposition: form-data; name=\"tags\"\r\n\r\n{index}\r\n")
                .as_bytes(),
        );
    }
    multipart_body.extend_from_slice(b"--abc--\r\n");
    let mut ctx = post_ctx("/multipart-tags");
    ctx.headers = multipart_headers.clone();
    assert_continue(
        multipart_plugin
            .on_final_request_body_with_context(&mut ctx, &multipart_headers, &multipart_body)
            .await,
    );
    let (cached_after_multipart_request, fallback_after_multipart_request) =
        openapi_validator_schema_type_cache_stats_for_test(&multipart_plugin);
    assert_eq!(
        cached_after_multipart_request, cached_after_multipart_compile,
        "multipart cache size must stay fixed after request conversion"
    );
    assert_eq!(
        fallback_after_multipart_request, 0,
        "multipart conversion must reuse cached type metadata across 1024 repeated parts"
    );
}

#[tokio::test]
async fn urlencoded_without_encoding_object_keeps_legacy_lenient_values() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/legacy-form",
            "path_regex": "^/legacy-form$",
            "request_body": {"content": {
                "application/x-www-form-urlencoded": {
                    "type": "object",
                    "required": ["value"],
                    "properties": {"value": {"type": "string"}}
                }
            }}
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/x-www-form-urlencoded");
    for body in ["value=abc==", "value=https://example.com/a?b", "value=50%"] {
        let mut ctx = post_ctx("/legacy-form");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
                .await,
        );
    }
}

#[test]
fn response_media_type_encoding_wrapper_is_rejected() {
    let error = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "GET",
            "path_template": "/response",
            "path_regex": "^/response$",
            "responses": {"200": {"content": {
                "application/json": {
                    "schema": {"type": "object"},
                    "encoding": {}
                }
            }}}
        }]
    }))
    .err()
    .expect("response Encoding Objects must fail admission");
    assert!(error.contains("must not contain an Encoding Object"));
}

#[tokio::test]
async fn multipart_accepts_quoted_boundary_with_interior_space() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/space-boundary",
            "path_regex": "^/space-boundary$",
            "request_body": {"content": {"multipart/form-data": {
                "type": "object",
                "required": ["title"],
                "properties": {"title": {"const": "hello"}}
            }}}
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=\"a b\"");
    let body =
        b"--a b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--a b--\r\n";
    let mut ctx = post_ctx("/space-boundary");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body)
            .await,
    );

    let trailing = content_type_headers("multipart/form-data; boundary=\"a \"");
    let mut ctx = post_ctx("/space-boundary");
    ctx.headers = trailing.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &trailing, body)
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn multipart_encoding_content_type_accepts_any_wildcard() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/wildcard",
            "path_regex": "^/wildcard$",
            "request_body": {"content": {"multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file"],
                    "properties": {"file": {"type": "string", "format": "binary"}}
                },
                "encoding": {"file": {"contentType": "*/*"}}
            }}}
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let body = b"--abc\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\ndata\r\n--abc--\r\n";
    let mut ctx = post_ctx("/wildcard");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body)
            .await,
    );
}

#[tokio::test]
async fn multipart_empty_header_block_does_not_promote_body_lines() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/empty-headers",
            "path_regex": "^/empty-headers$",
            "request_body": {"content": {"multipart/form-data": {
                "type": "object",
                "properties": {"title": {"type": "string"}}
            }}}
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let body =
        b"--abc\r\n\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--abc--\r\n";
    let mut ctx = post_ctx("/empty-headers");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body)
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn explode_false_arrays_require_one_serialized_property_occurrence() {
    let form = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/form-array",
            "path_regex": "^/form-array$",
            "request_body": {"content": {"application/x-www-form-urlencoded": {
                "schema": {
                    "type": "object",
                    "properties": {"tags": {"type": "array", "items": {"type": "string"}}}
                },
                "encoding": {"tags": {"style": "form", "explode": false}}
            }}}
        }]
    }))
    .unwrap();
    let form_headers = content_type_headers("application/x-www-form-urlencoded");
    let mut ctx = post_ctx("/form-array");
    ctx.headers = form_headers.clone();
    assert_reject(
        form.on_final_request_body_with_context(&mut ctx, &form_headers, b"tags=a,b&tags=c")
            .await,
        Some(400),
    );

    let multipart = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/multipart-array",
            "path_regex": "^/multipart-array$",
            "request_body": {"content": {"multipart/form-data": {
                "schema": {
                    "type": "object",
                    "properties": {"tags": {"type": "array", "items": {"type": "string"}}}
                },
                "encoding": {"tags": {"style": "form", "explode": false}}
            }}}
        }]
    }))
    .unwrap();
    let multipart_headers = content_type_headers("multipart/form-data; boundary=abc");
    let body = b"--abc\r\nContent-Disposition: form-data; name=\"tags\"\r\n\r\na,b\r\n--abc\r\nContent-Disposition: form-data; name=\"tags\"\r\n\r\nc\r\n--abc--\r\n";
    let mut ctx = post_ctx("/multipart-array");
    ctx.headers = multipart_headers.clone();
    assert_reject(
        multipart
            .on_final_request_body_with_context(&mut ctx, &multipart_headers, body)
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn multipart_chooses_earliest_header_body_separator_over_later_crlf() {
    // Hostile case from #3015: LF-LF terminates headers first; a later CRLF-CRLF
    // in the body must not reclassify body bytes as part headers.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/payload",
            "path_regex": "^/payload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["payload"],
                        "properties": {
                            "payload": {"type": "string", "const": "safe"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = b"--b\r\nContent-Disposition: form-data; name=\"payload\"\n\nX-Reclassified: attacker-controlled\r\n\r\nsafe\r\n--b--\r\n";
    let headers = content_type_headers("multipart/form-data; boundary=b");
    let mut ctx = post_ctx("/payload");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body)
            .await,
        Some(400),
    );
    let err = request_error(&ctx).unwrap_or_default();
    assert!(
        !err.contains("duplicate header"),
        "body prefix must remain body bytes, not reclassified headers: {err}"
    );

    // Valid LF-only and CRLF-only parts still accept.
    for body in [
        &b"--b\nContent-Disposition: form-data; name=\"payload\"\n\nsafe\n--b--\n"[..],
        &b"--b\r\nContent-Disposition: form-data; name=\"payload\"\r\n\r\nsafe\r\n--b--\r\n"[..],
    ] {
        let mut ctx = post_ctx("/payload");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body)
                .await,
        );
    }
}

#[tokio::test]
async fn multipart_rejects_unquoted_boundary_values_that_require_quoting() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["title"],
                        "properties": {"title": {"type": "string", "const": "ok"}}
                    }
                }
            }
        }]
    }))
    .unwrap();

    for (content_type, body) in [
        (
            "multipart/form-data; boundary=abc:def",
            &b"--abc:def\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nok\r\n--abc:def--\r\n"[..],
        ),
        (
            "multipart/form-data; boundary=abc/def",
            &b"--abc/def\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nok\r\n--abc/def--\r\n"[..],
        ),
        (
            "multipart/form-data; boundary=abc?def",
            &b"--abc?def\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nok\r\n--abc?def--\r\n"[..],
        ),
        (
            "multipart/form-data; boundary=abc=def",
            &b"--abc=def\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nok\r\n--abc=def--\r\n"[..],
        ),
        (
            "multipart/form-data; boundary=abc,def",
            &b"--abc,def\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nok\r\n--abc,def--\r\n"[..],
        ),
        (
            "multipart/form-data; boundary=abc(def)",
            &b"--abc(def)\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nok\r\n--abc(def)--\r\n"[..],
        ),
    ] {
        let headers = content_type_headers(content_type);
        let mut ctx = post_ctx("/upload");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body)
                .await,
            Some(400),
        );
        assert!(
            request_error(&ctx)
                .unwrap_or_default()
                .contains("Unquoted multipart boundary"),
            "unquoted non-token boundary must fail closed, got {:?}",
            request_error(&ctx)
        );
    }

    // Same values are accepted when correctly quoted.
    for (content_type, body) in [
        (
            "multipart/form-data; boundary=\"abc:def\"",
            &b"--abc:def\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nok\r\n--abc:def--\r\n"[..],
        ),
        (
            "multipart/form-data; boundary=\"abc def\"",
            &b"--abc def\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nok\r\n--abc def--\r\n"[..],
        ),
        (
            "multipart/form-data; boundary=simpleToken",
            &b"--simpleToken\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nok\r\n--simpleToken--\r\n"[..],
        ),
    ] {
        let headers = content_type_headers(content_type);
        let mut ctx = post_ctx("/upload");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body)
                .await,
        );
    }
}

#[tokio::test]
async fn multipart_requires_form_data_content_disposition_type() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/role",
            "path_regex": "^/role$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["role"],
                        "properties": {"role": {"type": "string", "const": "user"}}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=b");

    for disposition in ["attachment", "inline", "", "form-datax"] {
        let body = format!(
            "--b\r\nContent-Disposition: {disposition}; name=\"role\"\r\n\r\nuser\r\n--b--\r\n"
        );
        let mut ctx = post_ctx("/role");
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
                .await,
            Some(400),
        );
        assert!(
            request_error(&ctx)
                .unwrap_or_default()
                .contains("Content-Disposition type must be form-data"),
            "non-form disposition must not reach schema conversion, got {:?}",
            request_error(&ctx)
        );
    }

    for disposition in ["form-data", "Form-Data", "FORM-DATA"] {
        let body = format!(
            "--b\r\nContent-Disposition: {disposition}; name=\"role\"\r\n\r\nuser\r\n--b--\r\n"
        );
        let mut ctx = post_ctx("/role");
        ctx.headers = headers.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
                .await,
        );
    }
}

#[tokio::test]
async fn multipart_and_urlencoded_reject_duplicate_scalar_values() {
    let multipart = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/role",
            "path_regex": "^/role$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["role"],
                        "properties": {"role": {"type": "string", "const": "user"}}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=b");
    // First-win hostile body: validator must not accept by reading only "user".
    let body = concat!(
        "--b\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nuser\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nadmin\r\n",
        "--b--\r\n"
    );
    let mut ctx = post_ctx("/role");
    ctx.headers = headers.clone();
    assert_reject(
        multipart
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(400),
    );
    assert!(
        request_error(&ctx)
            .unwrap_or_default()
            .contains("expects a scalar"),
        "duplicate scalar multipart values must reject, got {:?}",
        request_error(&ctx)
    );

    // Last-win hostile ordering is also rejected.
    let body = concat!(
        "--b\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nadmin\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nuser\r\n",
        "--b--\r\n"
    );
    let mut ctx = post_ctx("/role");
    ctx.headers = headers.clone();
    assert_reject(
        multipart
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(400),
    );

    // Duplicate scalar file metadata objects are rejected the same way.
    let file_plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/file",
            "path_regex": "^/file$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {
                                "type": "object",
                                "required": ["filename"],
                                "properties": {"filename": {"const": "a.txt"}}
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = concat!(
        "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nx\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\ny\r\n",
        "--b--\r\n"
    );
    let mut ctx = post_ctx("/file");
    ctx.headers = headers.clone();
    assert_reject(
        file_plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
        Some(400),
    );

    // Array fields still preserve every value in order.
    let array_plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/tags",
            "path_regex": "^/tags$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["tags"],
                        "properties": {
                            "tags": {
                                "type": "array",
                                "const": ["a", "b"]
                            }
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let body = concat!(
        "--b\r\nContent-Disposition: form-data; name=\"tags\"\r\n\r\na\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"tags\"\r\n\r\nb\r\n",
        "--b--\r\n"
    );
    let mut ctx = post_ctx("/tags");
    ctx.headers = headers.clone();
    assert_continue(
        array_plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
    );

    // URL-encoded scalars follow the same schema-driven duplicate rule.
    let form = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/role-form",
            "path_regex": "^/role-form$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "type": "object",
                        "required": ["role"],
                        "properties": {"role": {"type": "string", "const": "user"}}
                    }
                }
            }
        }]
    }))
    .unwrap();
    let form_headers = content_type_headers("application/x-www-form-urlencoded");
    let mut ctx = post_ctx("/role-form");
    ctx.headers = form_headers.clone();
    assert_reject(
        form.on_final_request_body_with_context(&mut ctx, &form_headers, b"role=user&role=admin")
            .await,
        Some(400),
    );
    assert!(
        request_error(&ctx)
            .unwrap_or_default()
            .contains("Repeated form field values"),
        "duplicate scalar urlencoded values must reject, got {:?}",
        request_error(&ctx)
    );
}

#[test]
fn exploded_object_key_collisions_are_rejected_for_form_and_multipart() {
    for media_type in ["application/x-www-form-urlencoded", "multipart/form-data"] {
        let root_child = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/claims",
                "path_regex": "^/claims$",
                "request_body": {
                    "content": {
                        (media_type): {
                            "schema": {
                                "type": "object",
                                "required": ["tenant", "claims"],
                                "properties": {
                                    "tenant": {"type": "string"},
                                    "claims": {
                                        "type": "object",
                                        "properties": {
                                            "tenant": {"type": "string"}
                                        }
                                    }
                                }
                            },
                            "encoding": {
                                "claims": {"style": "form", "explode": true}
                            }
                        }
                    }
                }
            }]
        }));
        let error = match root_child {
            Ok(_) => panic!("{media_type}: root/child collision must fail admission"),
            Err(error) => error,
        };
        assert!(
            error.contains("collides with a root request-body property"),
            "{media_type}: unexpected admission error: {error}"
        );

        let child_child = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/overlap",
                "path_regex": "^/overlap$",
                "request_body": {
                    "content": {
                        (media_type): {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "left": {
                                        "type": "object",
                                        "additionalProperties": false,
                                        "properties": {"shared": {"type": "string"}}
                                    },
                                    "right": {
                                        "type": "object",
                                        "additionalProperties": false,
                                        "properties": {"shared": {"type": "string"}}
                                    }
                                }
                            },
                            "encoding": {
                                "left": {"style": "form", "explode": true},
                                "right": {"style": "form", "explode": true}
                            }
                        }
                    }
                }
            }]
        }));
        let error = match child_child {
            Ok(_) => panic!("{media_type}: child/child collision must fail admission"),
            Err(error) => error,
        };
        assert!(
            error.contains("emit colliding child keys"),
            "{media_type}: unexpected admission error: {error}"
        );
    }
}

#[tokio::test]
async fn non_overlapping_exploded_objects_convert_one_wire_key_to_one_property() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/colors",
            "path_regex": "^/colors$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "required": ["rgb", "alpha"],
                            "additionalProperties": false,
                            "properties": {
                                "rgb": {
                                    "type": "object",
                                    "required": ["R", "G"],
                                    "additionalProperties": false,
                                    "properties": {
                                        "R": {"type": "integer", "const": 1},
                                        "G": {"type": "integer", "const": 2}
                                    }
                                },
                                "alpha": {
                                    "type": "object",
                                    "required": ["A"],
                                    "additionalProperties": false,
                                    "properties": {
                                        "A": {"type": "integer", "const": 3}
                                    }
                                }
                            }
                        },
                        "encoding": {
                            "rgb": {"style": "form", "explode": true},
                            "alpha": {"style": "form", "explode": true}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("application/x-www-form-urlencoded");
    let mut ctx = post_ctx("/colors");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, b"R=1&G=2&A=3")
            .await,
    );

    let multipart = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/colors-mp",
            "path_regex": "^/colors-mp$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["rgb", "alpha"],
                            "additionalProperties": false,
                            "properties": {
                                "rgb": {
                                    "type": "object",
                                    "required": ["R", "G"],
                                    "additionalProperties": false,
                                    "properties": {
                                        "R": {"type": "integer", "const": 1},
                                        "G": {"type": "integer", "const": 2}
                                    }
                                },
                                "alpha": {
                                    "type": "object",
                                    "required": ["A"],
                                    "additionalProperties": false,
                                    "properties": {
                                        "A": {"type": "integer", "const": 3}
                                    }
                                }
                            }
                        },
                        "encoding": {
                            "rgb": {"style": "form", "explode": true},
                            "alpha": {"style": "form", "explode": true}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=b");
    let body = concat!(
        "--b\r\nContent-Disposition: form-data; name=\"R\"\r\n\r\n1\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"G\"\r\n\r\n2\r\n",
        "--b\r\nContent-Disposition: form-data; name=\"A\"\r\n\r\n3\r\n",
        "--b--\r\n"
    );
    let mut ctx = post_ctx("/colors-mp");
    ctx.headers = headers.clone();
    assert_continue(
        multipart
            .on_final_request_body_with_context(&mut ctx, &headers, body.as_bytes())
            .await,
    );
}

#[tokio::test]
async fn multipart_earliest_separator_rejects_mixed_lf_crlf_blank_line() {
    // Residual of #3015: a header block that ends with an LF line followed by a
    // CRLF blank line (`...name"\n\r\n...`) matches neither `\n\n` nor
    // `\r\n\r\n`. Recognizing only those two patterns lets a later `\r\n\r\n`
    // win, promoting the intervening `X-Reclassified` line into part headers.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/payload",
            "path_regex": "^/payload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["payload"],
                        "properties": {
                            "payload": {"type": "string", "const": "safe"}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("multipart/form-data; boundary=b");

    // The mixed `\n\r\n` blank line must be the header/body separator, so the
    // `X-Reclassified` line stays body bytes and the const check sees the whole
    // smuggled prefix rather than a bare "safe".
    let body = b"--b\r\nContent-Disposition: form-data; name=\"payload\"\n\r\nX-Reclassified: attacker-controlled\r\n\r\nsafe\r\n--b--\r\n";
    let mut ctx = post_ctx("/payload");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body)
            .await,
        Some(400),
    );
    let err = request_error(&ctx).unwrap_or_default();
    assert!(
        !err.contains("duplicate header"),
        "body prefix must remain body bytes, not reclassified headers: {err}"
    );

    // A part that legitimately uses the mixed `\n\r\n` blank line as its sole
    // header/body separator still parses, with the body consumed correctly.
    let body = b"--b\r\nContent-Disposition: form-data; name=\"payload\"\n\r\nsafe\r\n--b--\r\n";
    let mut ctx = post_ctx("/payload");
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, body)
            .await,
    );
}

#[test]
fn exploded_free_form_object_cannot_coexist_with_declared_exploded_object() {
    // Residual of #3019: admission rejects two free-form exploded objects and
    // declared-child collisions, but a single free-form object coexisting with a
    // declared exploded object was admitted. At runtime the free-form object
    // absorbs the declared object's child keys, so one wire occurrence populates
    // two logical properties depending on declaration order. Fail closed instead.
    for media_type in ["application/x-www-form-urlencoded", "multipart/form-data"] {
        let result = OpenapiValidator::new(&json!({
            "operations": [{
                "method": "POST",
                "path_template": "/mix",
                "path_regex": "^/mix$",
                "request_body": {
                    "content": {
                        (media_type): {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "freeform": {
                                        "type": "object",
                                        "additionalProperties": {"type": "string"}
                                    },
                                    "declared": {
                                        "type": "object",
                                        "additionalProperties": false,
                                        "properties": {"x": {"type": "string"}}
                                    }
                                }
                            },
                            "encoding": {
                                "freeform": {"style": "form", "explode": true},
                                "declared": {"style": "form", "explode": true}
                            }
                        }
                    }
                }
            }]
        }));
        let error = match result {
            Ok(_) => {
                panic!("{media_type}: free-form + declared exploded objects must fail admission")
            }
            Err(error) => error,
        };
        assert!(
            error.contains("free-form object") && error.contains("cannot coexist"),
            "{media_type}: unexpected admission error: {error}"
        );
    }

    // A lone free-form exploded object (no other exploded object) still admits.
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/labels",
            "path_regex": "^/labels$",
            "request_body": {
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "required": ["labels"],
                            "additionalProperties": false,
                            "properties": {
                                "labels": {
                                    "type": "object",
                                    "additionalProperties": {"type": "integer"}
                                }
                            }
                        },
                        "encoding": {
                            "labels": {"style": "form", "explode": true}
                        }
                    }
                }
            }
        }]
    }));
    assert!(
        plugin.is_ok(),
        "a lone free-form exploded object must remain valid: {:?}",
        plugin.err()
    );
}

// ---------------------------------------------------------------------------
// Strict config admission (GHSA-692x-352q-6gm8)
// ---------------------------------------------------------------------------

fn config_error(config: Value) -> String {
    OpenapiValidator::new(&config)
        .err()
        .unwrap_or_else(|| panic!("config should have been rejected: {config}"))
}

#[test]
fn explicit_null_fixed_fields_are_rejected_instead_of_selecting_defaults() {
    let base = json!({
        "enforcement_mode": "block",
        "validate_request": true,
        "validate_response": true,
        "fail_on_unknown_operation": true,
        "fail_on_missing_response_schema": true,
        "max_body_bytes": 1024,
        "request_content_types": ["application/json"],
        "response_content_types": ["application/json"],
        "schema_draft": "draft2020-12",
        "bypass": {
            "paths": [],
            "methods": [],
            "consumers": [],
            "header_present": {}
        },
        "error_response": {
            "request_status_code": 400,
            "response_status_code": 502,
            "unsupported_media_type_status_code": 415,
            "content_type": "application/problem+json"
        },
        "error_truncate_chars": 1024,
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "operation_label": "create item",
            "request_required": true,
            "request_body": {
                "content": {"application/json": {"type": "object"}}
            },
            "responses": {
                "200": {"application/json": {"type": "object"}}
            }
        }]
    });
    for pointer in [
        "/enforcement_mode",
        "/validate_request",
        "/validate_response",
        "/fail_on_unknown_operation",
        "/fail_on_missing_response_schema",
        "/max_body_bytes",
        "/request_content_types",
        "/response_content_types",
        "/schema_draft",
        "/bypass",
        "/error_response",
        "/error_truncate_chars",
        "/operations/0/operation_label",
        "/operations/0/request_required",
        "/operations/0/request_body",
        "/operations/0/responses",
        "/bypass/paths",
        "/bypass/methods",
        "/bypass/consumers",
        "/bypass/header_present",
        "/error_response/request_status_code",
        "/error_response/response_status_code",
        "/error_response/unsupported_media_type_status_code",
        "/error_response/content_type",
    ] {
        let mut config = base.clone();
        *config
            .pointer_mut(pointer)
            .expect("test pointer must address a fixed config field") = Value::Null;
        let error = config_error(config);
        assert!(
            error.contains("must"),
            "explicit null at {pointer} must fail type admission: {error}"
        );
    }

    let error = config_error(json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "properties": {"title": {"type": "string"}}
                        },
                        "encoding": {"title": {"contentType": null}}
                    }
                }
            }
        }]
    }));
    assert!(
        error.contains("contentType` must be a string"),
        "explicit null Encoding Object fields must fail type admission: {error}"
    );
}

#[test]
fn unknown_root_config_key_is_rejected_with_a_suggestion() {
    // The typo would otherwise leave the documented `false` default in force
    // while construction, admission, and reload all reported success.
    let error = config_error(json!({
        "fail_on_missing_response_scehma": true,
        "operations": [{
            "method": "GET",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    }));
    assert!(
        error.contains("config.fail_on_missing_response_scehma"),
        "unexpected error: {error}"
    );
    assert!(
        error.contains("fail_on_missing_response_schema"),
        "the typo should carry a spelling suggestion: {error}"
    );
}

#[test]
fn unknown_nested_config_keys_are_rejected() {
    let cases = [
        json!({
            "operations": [{
                "method": "POST",
                "path_template": "/items",
                "path_regex": "^/items$",
                "request_requred": true,
                "request_body": {"content": {"application/json": {"type": "object"}}}
            }]
        }),
        json!({
            "bypass": {"pathz": ["^/health$"]},
            "operations": [{
                "method": "POST",
                "path_template": "/items",
                "path_regex": "^/items$",
                "request_body": {"content": {"application/json": {"type": "object"}}}
            }]
        }),
        json!({
            "error_response": {"request_status_codes": 400},
            "operations": [{
                "method": "POST",
                "path_template": "/items",
                "path_regex": "^/items$",
                "request_body": {"content": {"application/json": {"type": "object"}}}
            }]
        }),
        json!({
            "operations": [{
                "method": "POST",
                "path_template": "/items",
                "path_regex": "^/items$",
                "request_body": {
                    "contents": {"application/json": {"type": "object"}}
                }
            }]
        }),
    ];
    for config in cases {
        let error = config_error(config.clone());
        assert!(
            error.contains("unknown configuration key"),
            "unexpected error for {config}: {error}"
        );
    }
}

#[test]
fn non_media_type_map_keys_are_rejected() {
    // Free-form media maps cannot be key-enumerated, so a typo is caught by
    // shape. The object is also never treated as its own media map any more.
    let error = config_error(json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {"content": {"applicationjson": {"type": "object"}}}
        }]
    }));
    assert!(
        error.contains("not a media type or media range"),
        "unexpected error: {error}"
    );

    let error = config_error(json!({
        "operations": [{
            "method": "GET",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {"200": {"applicationjson": {"type": "object"}}}
        }]
    }));
    assert!(
        error.contains("not a media type or media range"),
        "unexpected error: {error}"
    );
}

#[test]
fn request_body_requires_one_of_the_two_documented_forms() {
    // Alternate single-schema form without its `content_type` partner.
    let error = config_error(json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {"schema": {"type": "object"}}
        }]
    }));
    assert!(error.contains("content_type"), "unexpected error: {error}");

    // Neither form.
    let error = config_error(json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {"description": "body"}
        }]
    }));
    assert!(
        error.contains("unknown configuration key"),
        "unexpected error: {error}"
    );

    let error = config_error(json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {"content": {}}
        }]
    }));
    assert!(
        error.contains("must not be empty"),
        "unexpected error: {error}"
    );
}

#[test]
fn response_status_keys_are_canonical_and_unambiguous() {
    for status in ["099", "600", "0200", "20", "2X0"] {
        let error = config_error(json!({
            "operations": [{
                "method": "GET",
                "path_template": "/items",
                "path_regex": "^/items$",
                "responses": {(status): {"application/json": {"type": "object"}}}
            }]
        }));
        assert!(
            error.contains("invalid status"),
            "unexpected error for {status}: {error}"
        );
    }

    for responses in [
        json!({
            "2XX": {"application/json": {"type": "object"}},
            "2xx": {"text/plain": {"type": "string"}}
        }),
        json!({
            "default": {"application/json": {"type": "object"}},
            "DEFAULT": {"text/plain": {"type": "string"}}
        }),
    ] {
        let error = config_error(json!({
            "operations": [{
                "method": "GET",
                "path_template": "/items",
                "path_regex": "^/items$",
                "responses": responses
            }]
        }));
        assert!(
            error.contains("duplicate"),
            "ambiguous status keys must fail: {error}"
        );
    }
}

#[test]
fn normalized_duplicate_media_types_are_rejected() {
    let error = config_error(json!({
        "operations": [{
            "method": "GET",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {
                "200": {
                    "Application/Json": {"type": "object"},
                    "application/json": {"type": "object"}
                }
            }
        }]
    }));
    assert!(
        error.contains("duplicate media type"),
        "unexpected error: {error}"
    );

    let error = config_error(json!({
        "error_response": {
            "content_type": "application/problem+json;\r\nx-injected: true"
        },
        "operations": [{
            "method": "GET",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    }));
    assert!(
        error.contains("valid HTTP header value"),
        "unexpected error: {error}"
    );
}

#[test]
fn multipart_header_object_rejects_unknown_fields() {
    let error = config_error(json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "properties": {"title": {"type": "string"}}
                        },
                        "encoding": {
                            "title": {
                                "headers": {
                                    "X-Part-Token": {
                                        "schema": {"type": "string"},
                                        "requred": true
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }]
    }));
    assert!(error.contains("requred"), "unexpected error: {error}");
}

#[test]
fn case_equivalent_duplicate_bypass_headers_are_rejected() {
    let error = config_error(json!({
        "bypass": {
            "header_present": {
                "X-Policy": "strict-token-0123456789",
                "x-policy": null
            }
        },
        "operations": [{
            "method": "GET",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    }));
    assert!(
        error.contains("bypass.header_present") && error.contains("duplicate"),
        "case-equivalent bypass headers must fail closed: {error}"
    );
    assert!(
        error.contains("x-policy"),
        "error must name the canonical duplicate: {error}"
    );
}

#[test]
fn case_equivalent_duplicate_multipart_encoding_headers_are_rejected() {
    let error = config_error(json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "properties": {"title": {"type": "string"}}
                        },
                        "encoding": {
                            "title": {
                                "headers": {
                                    "X-Part-Token": {
                                        "required": true,
                                        "schema": {"type": "string", "minLength": 8}
                                    },
                                    "x-part-token": {
                                        "schema": {"type": "string"}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }]
    }));
    assert!(
        error.contains("duplicate header name") && error.contains("x-part-token"),
        "case-equivalent multipart encoding headers must fail closed: {error}"
    );
}

#[tokio::test]
async fn bypass_header_matching_remains_case_insensitive() {
    let plugin = OpenapiValidator::new(&json!({
        "bypass": {"header_present": {"x-bypass-validator": "bypass-secret-0123456789"}},
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {
                "content": {"application/json": {"type": "object"}}
            },
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    }))
    .unwrap();

    let mut ctx = post_ctx("/items");
    ctx.headers.insert(
        "X-Bypass-Validator".to_string(),
        "bypass-secret-0123456789".to_string(),
    );
    let mut headers = ctx.headers.clone();

    assert!(!plugin.should_buffer_request_body(&ctx));
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.skip_reason")
            .map(String::as_str),
        Some("bypass_header")
    );
}

fn bypass_header_config(value: Value) -> Value {
    json!({
        "bypass": {"header_present": {"x-bypass-validator": value}},
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {
                "content": {"application/json": {"type": "object"}}
            },
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    })
}

#[test]
fn bypass_header_requires_a_secret_value() {
    // Presence alone is never a bypass: any client can send any header name.
    let error = config_error(bypass_header_config(Value::Null));
    assert!(
        error.contains("bypass.header_present") && error.contains("secret string"),
        "presence-only bypass must be rejected: {error}"
    );
    let error = config_error(bypass_header_config(json!("1")));
    assert!(
        error.contains("at least 16 bytes"),
        "a short bypass secret must be rejected: {error}"
    );
    for invalid in [
        " bypass-secret-0123456789",
        "bypass-secret 0123456789",
        "bypass-secret-0123456789\r\n",
        "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
    ] {
        let error = config_error(bypass_header_config(json!(invalid)));
        assert!(
            error.contains("visible ASCII"),
            "bypass secret {invalid:?} must be rejected: {error}"
        );
    }
    let error = config_error(bypass_header_config(json!("x".repeat(4097))));
    assert!(
        error.contains("at most 4096 bytes"),
        "an oversized bypass secret must be rejected: {error}"
    );
}

#[tokio::test]
async fn bypass_header_with_wrong_value_does_not_skip_validation() {
    const SECRET: &str = "bypass-secret-0123456789";
    let mut config = attestation_config("block");
    config["bypass"] = json!({"header_present": {"x-bypass-validator": SECRET}});
    let plugin = OpenapiValidator::new(&config).unwrap();
    // Missing `client_attestation`: violates the contract.
    let invalid_body: &[u8] = br#"{"id":"a"}"#;

    for presented in [
        "1",
        "",
        "bypass-secret-012345678",
        "bypass-secret-0123456780",
        "bypass-secret-01234567890",
        "BYPASS-SECRET-0123456789",
    ] {
        let mut headers = json_headers();
        headers.insert("x-bypass-validator".to_string(), presented.to_string());

        let mut ctx = orders_ctx();
        ctx.headers = headers.clone();
        assert!(
            plugin.should_buffer_request_body(&ctx),
            "value {presented:?} must not skip request buffering"
        );
        assert_reject(
            plugin
                .validate_client_request_body_contract(&mut ctx, &headers, invalid_body)
                .await,
            Some(400),
        );
        assert_ne!(skip_reason(&ctx), Some("bypass_header"));

        // The backend-final phase does not bypass on a wrong value either.
        let mut ctx = orders_ctx();
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &headers, invalid_body)
                .await,
            None,
        );
        assert_ne!(skip_reason(&ctx), Some("bypass_header"));
    }

    // The configured secret skips both phases.
    let mut headers = json_headers();
    headers.insert("x-bypass-validator".to_string(), SECRET.to_string());
    let mut ctx = orders_ctx();
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .validate_client_request_body_contract(&mut ctx, &headers, invalid_body)
            .await,
    );
    assert_eq!(skip_reason(&ctx), Some("bypass_header"));
    let mut ctx = orders_ctx();
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, invalid_body)
            .await,
    );
}

#[test]
fn bypass_header_names_are_redacted() {
    let plugin = OpenapiValidator::new(&json!({
        "bypass": {"header_present": {
            "X-Bypass-Validator": "bypass-secret-0123456789",
            "x-alt-bypass": "another-secret-0123456789"
        }},
        "operations": [{
            "method": "GET",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    }))
    .unwrap();
    assert_eq!(
        plugin.request_headers_to_redact(),
        &["x-alt-bypass", "x-bypass-validator"]
    );
}

#[test]
fn removed_config_aliases_are_unknown_keys() {
    for config in [
        json!({
            "json_schema_draft": "draft7",
            "operations": [{
                "method": "GET",
                "path_template": "/items",
                "path_regex": "^/items$",
                "responses": {"200": {"application/json": {"type": "object"}}}
            }]
        }),
        json!({
            "operations": [{
                "method": "POST",
                "path_template": "/items",
                "path_regex": "^/items$",
                "request_body_required": true,
                "request_body": {"content": {"application/json": {"type": "object"}}}
            }]
        }),
    ] {
        let error = config_error(config.clone());
        assert!(
            error.contains("unknown configuration key"),
            "unexpected error for {config}: {error}"
        );
    }
}

#[test]
fn undocumented_schema_draft_value_aliases_are_rejected() {
    for alias in ["draft-7", "draft202012", "2020-12"] {
        let error = config_error(json!({
            "schema_draft": alias,
            "operations": [{
                "method": "GET",
                "path_template": "/items",
                "path_regex": "^/items$",
                "responses": {"200": {"application/json": {"type": "object"}}}
            }]
        }));
        assert!(
            error.contains("must be auto, draft7, or draft2020-12"),
            "undocumented schema_draft alias {alias:?} must fail closed: {error}"
        );
    }
}

// ---------------------------------------------------------------------------
// Exact response contracts (GHSA-cjqx-p554-5rx9)
// ---------------------------------------------------------------------------

fn exact_status_and_default_config(strict: bool) -> Value {
    json!({
        "fail_on_missing_response_schema": strict,
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {
                "200": {"application/json": {"type": "object", "required": ["ok"]}},
                "default": {"text/plain": {"type": "string"}}
            }
        }]
    })
}

#[tokio::test]
async fn exact_status_precludes_default_response_on_media_miss() {
    // `default` covers status codes that are not otherwise declared, not
    // alternate media types for an already-declared exact response.
    let permissive = OpenapiValidator::new(&exact_status_and_default_config(false)).unwrap();
    let mut ctx = post_ctx("/items");
    assert_continue(
        permissive
            .on_final_response_body(&mut ctx, 200, &content_type_headers("text/plain"), b"free")
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.skip_reason")
            .map(String::as_str),
        Some("content_type"),
        "the exact response must not be validated against the default schema"
    );

    let strict = OpenapiValidator::new(&exact_status_and_default_config(true)).unwrap();
    let mut ctx = post_ctx("/items");
    assert_reject(
        strict
            .on_final_response_body(&mut ctx, 200, &content_type_headers("text/plain"), b"free")
            .await,
        Some(502),
    );

    // An undeclared status still reaches `default`.
    let mut ctx = post_ctx("/items");
    assert_continue(
        permissive
            .on_final_response_body(&mut ctx, 503, &content_type_headers("text/plain"), b"down")
            .await,
    );
}

#[tokio::test]
async fn empty_response_body_is_parsed_against_the_selected_schema() {
    let plugin = OpenapiValidator::new(&exact_status_and_default_config(false)).unwrap();
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), b"")
            .await,
        Some(502),
    );
    assert!(
        response_error(&ctx).is_some(),
        "an empty JSON body must record a response error: {:?}",
        ctx.metadata
    );
}

#[tokio::test]
async fn empty_synthetic_response_runs_the_shared_final_body_validator() {
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(
        OpenapiValidator::new(&exact_status_and_default_config(false)).unwrap(),
    )];
    let mut ctx = post_ctx("/items");
    let mut status = 200;
    let mut headers = json_headers();
    let mut body = bytes::Bytes::new();

    finalize_synthetic_response_for_test(&plugins, &mut ctx, &mut status, &mut headers, &mut body)
        .await;

    assert_eq!(status, 502);
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.action")
            .map(String::as_str),
        Some("rejected_response"),
        "the shared synthetic gate must not bypass zero-byte response validation"
    );
    assert!(
        !body.is_empty(),
        "the validator rejection must replace the invalid empty response"
    );
}

#[tokio::test]
async fn empty_synthetic_response_honors_an_explicit_no_content_contract() {
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(
        OpenapiValidator::new(&json!({
            "fail_on_missing_response_schema": true,
            "operations": [{
                "method": "POST",
                "path_template": "/items",
                "path_regex": "^/items$",
                "responses": {"200": {}}
            }]
        }))
        .unwrap(),
    )];
    let mut ctx = post_ctx("/items");
    let mut status = 200;
    let mut headers = HashMap::new();
    let mut body = bytes::Bytes::new();

    finalize_synthetic_response_for_test(&plugins, &mut ctx, &mut status, &mut headers, &mut body)
        .await;

    assert_eq!(status, 200);
    assert!(body.is_empty());
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.skip_reason")
            .map(String::as_str),
        Some("no_response_content"),
        "the strict synthetic response hook must run and accept declared no-content"
    );
}

#[tokio::test]
async fn statuses_without_body_semantics_are_skipped() {
    let plugin = OpenapiValidator::new(&json!({
        "fail_on_missing_response_schema": true,
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {"200": {"application/json": {"type": "object", "required": ["ok"]}}}
        }]
    }))
    .unwrap();
    for status in [204u16, 205, 304] {
        let mut ctx = post_ctx("/items");
        assert_continue(
            plugin
                .on_final_response_body(&mut ctx, status, &HashMap::new(), b"")
                .await,
        );
        assert_eq!(
            ctx.metadata
                .get("openapi_validator.skip_reason")
                .map(String::as_str),
            Some("no_body_expected")
        );
    }
}

#[tokio::test]
async fn strict_empty_response_contract_still_schedules_validation() {
    let plugin = OpenapiValidator::new(&json!({
        "fail_on_missing_response_schema": true,
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {"200": {}}
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/items");
    assert!(plugin.requires_response_body_buffering());
    assert!(plugin.should_buffer_response_body(&ctx));
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), b"unexpected")
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn strict_mode_covers_missing_and_out_of_scope_content_types() {
    let strict = OpenapiValidator::new(&json!({
        "fail_on_missing_response_schema": true,
        "response_content_types": ["application/json"],
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {
                "200": {
                    "application/json": {"type": "object"},
                    "text/plain": {"type": "string"}
                }
            }
        }]
    }))
    .unwrap();

    // No Content-Type at all: previously skipped before the strict policy ran.
    let mut ctx = post_ctx("/items");
    assert_reject(
        strict
            .on_final_response_body(&mut ctx, 200, &HashMap::new(), b"{}")
            .await,
        Some(502),
    );

    // Declared by the contract but configured out of validation scope.
    let mut ctx = post_ctx("/items");
    assert_reject(
        strict
            .on_final_response_body(&mut ctx, 200, &content_type_headers("text/plain"), b"hi")
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn structured_media_suffix_matching_is_ascii_case_insensitive() {
    let plugin = OpenapiValidator::new(&json!({
        "fail_on_missing_response_schema": true,
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {
                "200": {
                    "application/json": {
                        "type": "object",
                        "required": ["ok"]
                    }
                }
            }
        }]
    }))
    .unwrap();
    let mut ctx = post_ctx("/items");
    assert_continue(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &content_type_headers("Application/Vnd.Example+JSON"),
                br#"{"ok":true}"#,
            )
            .await,
    );
}

#[tokio::test]
async fn declared_status_without_content_rejects_a_body_in_strict_mode() {
    let strict = OpenapiValidator::new(&json!({
        "fail_on_missing_response_schema": true,
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {
                "200": {},
                "default": {"application/json": {"type": "object"}}
            }
        }]
    }))
    .unwrap();

    let mut ctx = post_ctx("/items");
    assert_reject(
        strict
            .on_final_response_body(&mut ctx, 200, &json_headers(), b"{}")
            .await,
        Some(502),
    );

    let mut ctx = post_ctx("/items");
    assert_continue(
        strict
            .on_final_response_body(&mut ctx, 200, &json_headers(), b"")
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.skip_reason")
            .map(String::as_str),
        Some("no_response_content")
    );
}

#[tokio::test]
async fn declared_media_ranges_are_matched_by_specificity() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {
                "200": {"application/*": {"type": "object", "required": ["ok"]}},
                "201": {"*/*": {"type": "string", "pattern": "^ok"}}
            }
        }]
    }))
    .unwrap();

    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), b"{}")
            .await,
        Some(502),
    );

    let mut ctx = post_ctx("/items");
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), br#"{"ok":true}"#)
            .await,
    );

    let mut ctx = post_ctx("/items");
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 201, &content_type_headers("text/plain"), b"ok!")
            .await,
    );
}

#[tokio::test]
async fn response_validation_errors_do_not_echo_backend_values() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {
                "200": {
                    "application/json": {
                        "type": "object",
                        "properties": {"ok": {"type": "boolean"}}
                    }
                }
            }
        }]
    }))
    .unwrap();

    let mut ctx = post_ctx("/items");
    let result = plugin
        .on_final_response_body(
            &mut ctx,
            200,
            &json_headers(),
            br#"{"ok":"leaked-backend-secret"}"#,
        )
        .await;
    let PluginResult::Reject { body, .. } = &result else {
        panic!("expected a blocked response: {result:?}");
    };
    assert!(
        !body.contains("leaked-backend-secret"),
        "backend response content must not cross the client boundary: {body}"
    );
    let detail = response_error(&ctx).expect("response error metadata must be recorded");
    assert!(
        !detail.contains("leaked-backend-secret"),
        "backend response content must not land in transaction logs: {detail}"
    );
    assert!(
        detail.contains("response body does not satisfy the response schema"),
        "unexpected detail: {detail}"
    );
    assert!(
        !detail.contains(" at /$") && !detail.contains(" at /properties"),
        "raw schema paths must not appear: {detail}"
    );
    assert!(
        detail.contains("properties") || detail.contains("type"),
        "allowlisted keyword evidence must remain: {detail}"
    );
}

#[tokio::test]
async fn response_schema_errors_do_not_echo_backend_property_names() {
    // JSON Pointer object-key segments are derived from backend property names,
    // so a sensitive or attacker-chosen key must never appear in the client
    // problem body or response-error metadata.
    const BACKEND_SECRET_PROPERTY: &str = "backend-secret-prop-r3-9f2a7c";
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {
                "200": {
                    "application/json": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {"ok": {"type": "boolean"}}
                    }
                }
            }
        }]
    }))
    .unwrap();

    let body_bytes = format!(r#"{{"{BACKEND_SECRET_PROPERTY}":true}}"#);
    let mut ctx = post_ctx("/items");
    let result = plugin
        .on_final_response_body(&mut ctx, 200, &json_headers(), body_bytes.as_bytes())
        .await;
    let PluginResult::Reject { body, .. } = &result else {
        panic!("expected a blocked response: {result:?}");
    };
    assert!(
        !body.contains(BACKEND_SECRET_PROPERTY),
        "backend JSON property names must not cross the client boundary: {body}"
    );
    let detail = response_error(&ctx).expect("response error metadata must be recorded");
    assert!(
        !detail.contains(BACKEND_SECRET_PROPERTY),
        "backend JSON property names must not land in transaction logs: {detail}"
    );
    assert!(
        detail.contains("response body does not satisfy the response schema"),
        "unexpected detail: {detail}"
    );
    assert!(
        detail.contains("additionalProperties"),
        "allowlisted keyword evidence must remain: {detail}"
    );
}

#[tokio::test]
async fn response_conversion_and_media_errors_do_not_echo_backend_values() {
    let plugin = OpenapiValidator::new(&json!({
        "fail_on_missing_response_schema": true,
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "responses": {"200": {"text/plain": {"type": "boolean"}}}
        }]
    }))
    .unwrap();

    let mut ctx = post_ctx("/items");
    let result = plugin
        .on_final_response_body(
            &mut ctx,
            200,
            &content_type_headers("text/plain"),
            b"backend-secret",
        )
        .await;
    let PluginResult::Reject { body, .. } = &result else {
        panic!("expected a blocked response: {result:?}");
    };
    let detail = response_error(&ctx).expect("response error metadata must be recorded");
    assert!(!body.contains("backend-secret"));
    assert!(!detail.contains("backend-secret"));

    let mut ctx = post_ctx("/items");
    let secret_content_type = "application/backend-secret";
    let result = plugin
        .on_final_response_body(
            &mut ctx,
            200,
            &content_type_headers(secret_content_type),
            b"value",
        )
        .await;
    let PluginResult::Reject { body, .. } = &result else {
        panic!("expected a blocked response: {result:?}");
    };
    let detail = response_error(&ctx).expect("response error metadata must be recorded");
    assert!(!body.contains(secret_content_type));
    assert!(!detail.contains(secret_content_type));
}

// ---------------------------------------------------------------------------
// GHSA-c78j-5w9p-cpq6 — duplicate JSON object member names
//
// `serde_json` collapses duplicate members to the LAST value while many other
// parsers keep the FIRST. This plugin validates the collapsed instance and
// forwards the ORIGINAL bytes, so a schema-passing document could still deliver
// a schema-forbidden value to a first-key-wins backend. Ambiguity is rejected
// before schema evaluation on both directions, in `block` mode; `log_only`
// observes without claiming enforcement.
// ---------------------------------------------------------------------------

/// A contract whose `role` may only be `safe`, on both request and response.
fn role_validator_config(mode: &str) -> serde_json::Value {
    json!({
        "enforcement_mode": mode,
        "schema_draft": "draft7",
        "operations": [{
            "method": "POST",
            "path_template": "/roles",
            "path_regex": "^/roles$",
            "request_required": true,
            "request_body": {
                "content": {
                    "application/json": {
                        "type": "object",
                        "required": ["role"],
                        "properties": { "role": {"type": "string", "enum": ["safe"]} }
                    }
                }
            },
            "responses": {
                "200": {
                    "application/json": {
                        "type": "object",
                        "required": ["role"],
                        "properties": { "role": {"type": "string", "enum": ["safe"]} }
                    }
                }
            }
        }]
    })
}

fn role_ctx() -> RequestContext {
    let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/roles".into());
    ctx.headers = json_headers();
    ctx
}

/// The advisory reproduction: `serde_json` validates the later, permitted
/// `role`, so schema validation alone would pass and forward bytes a
/// first-key-wins backend reads as `admin`.
#[tokio::test]
async fn duplicate_request_member_is_rejected_before_schema_evaluation() {
    let body = br#"{"role":"admin","role":"safe"}"#;

    // The collapsed instance really does satisfy the schema.
    let parsed: Value = serde_json::from_slice(body).expect("valid JSON");
    assert_eq!(parsed["role"], "safe");

    let plugin = OpenapiValidator::new(&role_validator_config("block")).unwrap();
    let mut ctx = role_ctx();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), body)
            .await,
        Some(400),
    );
    let detail = request_error(&ctx).expect("request error recorded");
    assert!(
        detail.contains("duplicate object member names"),
        "detail should name the duplicate-member cause: {detail}"
    );
    assert!(
        !detail.contains("admin"),
        "detail must not echo body bytes: {detail}"
    );
}

/// The reverse ordering is rejected identically.
#[tokio::test]
async fn duplicate_request_member_is_rejected_in_either_key_order() {
    let plugin = OpenapiValidator::new(&role_validator_config("block")).unwrap();
    let mut ctx = role_ctx();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &json_headers(),
                br#"{"role":"safe","role":"admin"}"#,
            )
            .await,
        Some(400),
    );
}

/// A `u`-escaped member name that decodes to an existing name is the same
/// member.
#[tokio::test]
async fn escaped_duplicate_request_member_is_rejected() {
    let escaped_r = format!("{}u0072", '\\');
    let body = format!(r#"{{"role":"admin","{escaped_r}ole":"safe"}}"#);
    let parsed: Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(parsed.as_object().expect("object").len(), 1);

    let plugin = OpenapiValidator::new(&role_validator_config("block")).unwrap();
    let mut ctx = role_ctx();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), body.as_bytes())
            .await,
        Some(400),
    );
}

/// Arbitrary nesting and array elements are covered.
#[tokio::test]
async fn duplicate_member_nested_anywhere_in_the_request_is_rejected() {
    let plugin = OpenapiValidator::new(&role_validator_config("block")).unwrap();
    for body in [
        r#"{"role":"safe","meta":{"role":"admin","role":"safe"}}"#,
        r#"{"role":"safe","items":[{"a":1},{"b":2,"b":3}]}"#,
        r#"{"role":"safe","deep":[[{"x":{"y":1,"y":2}}]]}"#,
    ] {
        let mut ctx = role_ctx();
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &json_headers(), body.as_bytes())
                .await,
            Some(400),
        );
    }
}

/// Unambiguous bodies still validate normally — no over-rejection.
#[tokio::test]
async fn unambiguous_request_bodies_still_validate() {
    let plugin = OpenapiValidator::new(&role_validator_config("block")).unwrap();
    let mut ctx = role_ctx();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &json_headers(),
                br#"{"role":"safe","items":[{"role":"safe"},{"role":"safe"}]}"#,
            )
            .await,
    );
}

/// `log_only` may pass, but only with the sanitized fixed reason and the
/// observational action — it must never record an enforcement action.
#[tokio::test]
async fn log_only_mode_observes_duplicate_members_without_claiming_enforcement() {
    let plugin = OpenapiValidator::new(&role_validator_config("log_only")).unwrap();
    let mut ctx = role_ctx();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &json_headers(),
                br#"{"role":"admin","role":"safe"}"#,
            )
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.action")
            .map(String::as_str),
        Some("logged_request_mismatch")
    );
    let detail = request_error(&ctx).expect("request error recorded");
    assert!(detail.contains("duplicate object member names"), "{detail}");
    assert!(
        !detail.contains("admin"),
        "detail echoed body bytes: {detail}"
    );
}

/// The response direction is the mirror image: the CLIENT is the first-key-wins
/// parser, so an ambiguous backend body fails closed with the response status
/// and a detail that never reflects backend bytes.
#[tokio::test]
async fn duplicate_response_member_is_rejected() {
    let plugin = OpenapiValidator::new(&role_validator_config("block")).unwrap();
    let mut ctx = role_ctx();
    assert_reject(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &json_headers(),
                br#"{"role":"admin","role":"safe"}"#,
            )
            .await,
        Some(502),
    );
    let detail = response_error(&ctx).expect("response error recorded");
    assert_eq!(detail, SAFE_RESPONSE_DECODE_ERROR);

    let mut clean_ctx = role_ctx();
    assert_continue(
        plugin
            .on_final_response_body(&mut clean_ctx, 200, &json_headers(), br#"{"role":"safe"}"#)
            .await,
    );
}

/// Form-derived embedded JSON: a multipart part declared `application/json` is
/// governed by the same schema and gets the same screen. Nothing else inspects
/// those bytes, so without the part-level screen the differential survives.
#[tokio::test]
async fn duplicate_member_in_multipart_json_part_is_rejected() {
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "block",
        "schema_draft": "draft7",
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_required": true,
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["meta"],
                            "properties": {
                                "meta": {
                                    "type": "object",
                                    "required": ["role"],
                                    "properties": {
                                        "role": {"type": "string", "enum": ["safe"]}
                                    }
                                }
                            }
                        },
                        "encoding": { "meta": { "contentType": "application/json" } }
                    }
                }
            }
        }]
    }))
    .unwrap();

    let multipart_headers = content_type_headers("multipart/form-data; boundary=BOUND");
    let build = |meta: &str| {
        format!(
            "--BOUND\r\nContent-Disposition: form-data; name=\"meta\"\r\n\
             Content-Type: application/json\r\n\r\n{meta}\r\n--BOUND--\r\n"
        )
        .into_bytes()
    };

    let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/upload".into());
    ctx.headers = multipart_headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &multipart_headers,
                &build(r#"{"role":"admin","role":"safe"}"#),
            )
            .await,
        Some(400),
    );

    let mut clean_ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/upload".into());
    clean_ctx.headers = multipart_headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut clean_ctx,
                &multipart_headers,
                &build(r#"{"role":"safe"}"#),
            )
            .await,
    );
}

/// An Encoding Object Header Object `content` value declared `application/json`
/// is a second form of form-derived embedded JSON: it is governed by its own
/// schema, the original header bytes are forwarded verbatim, and nothing else
/// screens them.
#[tokio::test]
async fn duplicate_member_in_multipart_header_content_json_is_rejected() {
    let plugin = multipart_header_content_plugin(json!({
        "required": true,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "required": ["role"],
                    "properties": {"role": {"type": "string", "enum": ["safe"]}},
                    "additionalProperties": false
                }
            }
        }
    }));
    let headers = content_type_headers("multipart/form-data; boundary=abc");
    let build = |meta: &str| {
        format!(
            "--abc\r\nContent-Disposition: form-data; name=\"title\"\r\n\
             X-Part-Meta: {meta}\r\n\r\nhello\r\n--abc--\r\n"
        )
        .into_bytes()
    };

    // The collapsed instance satisfies the schema, so schema validation alone
    // would forward bytes a first-key-wins backend reads as `admin`.
    let ambiguous = r#"{"role":"admin","role":"safe"}"#;
    let parsed: Value = serde_json::from_str(ambiguous).expect("valid JSON");
    assert_eq!(parsed["role"], "safe");

    let mut ctx = post_ctx("/header-content");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &build(ambiguous))
            .await,
        Some(400),
    );

    let mut clean_ctx = post_ctx("/header-content");
    clean_ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut clean_ctx,
                &headers,
                &build(r#"{"role":"safe"}"#),
            )
            .await,
    );
}

/// A compressed request body is screened AFTER decoding: the differential lives
/// in the decoded document the backend will parse.
#[tokio::test]
async fn duplicate_member_in_gzipped_request_body_is_rejected() {
    let plugin = OpenapiValidator::new(&role_validator_config("block")).unwrap();
    let mut headers = json_headers();
    headers.insert("content-encoding".to_string(), "gzip".to_string());

    let mut ctx = role_ctx();
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &headers,
                &gzip_bytes(br#"{"role":"admin","role":"safe"}"#),
            )
            .await,
        Some(400),
    );

    let mut clean_ctx = role_ctx();
    clean_ctx.headers = headers.clone();
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut clean_ctx,
                &headers,
                &gzip_bytes(br#"{"role":"safe"}"#),
            )
            .await,
    );
}

/// Malformed JSON keeps its existing "Invalid JSON body" handling; the screen
/// must not reclassify parse errors, and must never panic.
#[tokio::test]
async fn malformed_request_bodies_keep_invalid_json_handling() {
    let plugin = OpenapiValidator::new(&role_validator_config("block")).unwrap();
    for body in [
        &b"{"[..],
        &b"{\"role\":}"[..],
        &b"{\"role\":\"safe\"} trailing"[..],
        &b"\xff\xfe"[..],
    ] {
        let mut ctx = role_ctx();
        assert_reject(
            plugin
                .on_final_request_body_with_context(&mut ctx, &json_headers(), body)
                .await,
            Some(400),
        );
        let detail = request_error(&ctx).expect("request error recorded");
        assert!(
            !detail.contains("duplicate object member names"),
            "malformed body must not be reported as ambiguity: {detail}"
        );
    }
}

// ---------------------------------------------------------------------------
// Client request contract (GHSA-6p78-6x8c-9g9x, GHSA-896v-jx23-9g6p)
//
// Two invariants are under test here:
//   1. buffering and enforcement are selected from the matched operation, never
//      from a `Content-Type` the client can omit or mismatch;
//   2. the contract is decided over the ORIGINAL client body, in its own
//      lifecycle phase, before any request-body transformer runs.
// ---------------------------------------------------------------------------

use ferrum_edge::_test_support::{
    apply_client_request_contract_validation_for_test,
    client_request_contract_phase_selected_for_test,
};
use ferrum_edge::plugins::request_transformer::RequestTransformer;

/// Required `client_attestation` is exactly the advisory's reproduction: a
/// property a backend-compatibility transform is configured to inject.
fn attestation_config(mode: &str) -> Value {
    json!({
        "enforcement_mode": mode,
        "schema_draft": "draft7",
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_required": true,
            "request_body": {
                "content": {
                    "application/json": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "client_attestation"],
                        "properties": {
                            "id": {"type": "string"},
                            "client_attestation": {"type": "string"},
                            "count": {"type": "integer"}
                        }
                    }
                }
            }
        }]
    })
}

fn orders_ctx() -> RequestContext {
    let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/orders".into());
    ctx.headers = json_headers();
    ctx
}

fn attestation_transformer() -> RequestTransformer {
    RequestTransformer::new(&json!({
        "rules": [{
            "target": "body",
            "operation": "add",
            "key": "client_attestation",
            "value": "gateway-synthesized"
        }]
    }))
    .expect("transformer config")
}

fn contract_phase(ctx: &RequestContext) -> Option<&str> {
    ctx.metadata
        .get("openapi_validator.request_contract_phase")
        .map(String::as_str)
}

fn skip_reason(ctx: &RequestContext) -> Option<&str> {
    ctx.metadata
        .get("openapi_validator.skip_reason")
        .map(String::as_str)
}

struct UnselectedClientContract {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Plugin for UnselectedClientContract {
    fn name(&self) -> &str {
        "unselected_client_contract"
    }

    fn validates_client_request_body_contract(&self) -> bool {
        true
    }

    fn requires_request_body_before_before_proxy(&self) -> bool {
        true
    }

    fn should_buffer_request_body(&self, _ctx: &RequestContext) -> bool {
        false
    }

    async fn validate_client_request_body_contract(
        &self,
        _ctx: &mut RequestContext,
        _headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> PluginResult {
        self.calls.fetch_add(1, Ordering::Relaxed);
        PluginResult::Continue
    }
}

#[tokio::test]
async fn buffering_ignores_the_received_content_type() {
    let plugin = OpenapiValidator::new(&attestation_config("block")).unwrap();

    // Absent, misspelled, and undeclared content types all still buffer: the
    // matched operation is the only input to the decision.
    for headers in [
        HashMap::new(),
        content_type_headers("application/cbor"),
        content_type_headers("appliction/json"),
        content_type_headers("text/plain"),
        json_headers(),
    ] {
        let mut ctx = orders_ctx();
        ctx.headers = headers.clone();
        assert!(
            plugin.should_buffer_request_body(&ctx),
            "a matched operation with a request schema must buffer regardless of {headers:?}"
        );
    }
}

#[tokio::test]
async fn optional_body_without_a_content_type_is_no_longer_skipped() {
    // `request_required` is absent here: the pre-fix gate skipped buffering
    // whenever the received type did not resolve, which made every declared
    // constraint inert for a client that simply omitted Content-Type.
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "block",
        "schema_draft": "draft7",
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_body": {
                "content": {"application/json": {"type": "object", "required": ["id"]}}
            }
        }]
    }))
    .unwrap();
    let mut ctx = orders_ctx();
    ctx.headers.clear();
    assert!(plugin.should_buffer_request_body(&ctx));
    assert_reject(
        plugin
            .validate_client_request_body_contract(&mut ctx, &HashMap::new(), br#"{"nope":1}"#)
            .await,
        Some(415),
    );
}

#[tokio::test]
async fn unrecognized_nonempty_representation_fails_closed_with_415() {
    let plugin = OpenapiValidator::new(&attestation_config("block")).unwrap();

    for headers in [HashMap::new(), content_type_headers("application/cbor")] {
        let mut ctx = orders_ctx();
        ctx.headers = headers.clone();
        assert_reject(
            plugin
                .validate_client_request_body_contract(&mut ctx, &headers, b"\x01\x02\x03")
                .await,
            Some(415),
        );
        let detail = request_error(&ctx).expect("media refusal recorded");
        assert!(
            !detail.contains("cbor") && !detail.contains("\u{1}"),
            "media refusal must not echo the received type or body bytes: {detail}"
        );
    }
}

#[tokio::test]
async fn another_plugins_buffering_vote_cannot_silently_continue() {
    // No client-contract phase ran (the marker is unset), so this is exactly the
    // "some other plugin buffered the body" path. It must still fail closed
    // rather than record a skip and continue.
    let plugin = OpenapiValidator::new(&attestation_config("block")).unwrap();
    let headers = content_type_headers("application/cbor");
    let mut ctx = orders_ctx();
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, b"\x01\x02")
            .await,
        Some(415),
    );
    assert_eq!(contract_phase(&ctx), Some("backend_final"));
}

#[tokio::test]
async fn required_empty_body_fails_closed_in_the_client_phase() {
    let plugin = OpenapiValidator::new(&attestation_config("block")).unwrap();
    let mut ctx = orders_ctx();
    assert_reject(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), b"")
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Required request body is missing")
    );
    assert_eq!(contract_phase(&ctx), Some("client"));
}

#[tokio::test]
async fn malformed_json_fails_closed_in_the_client_phase() {
    let plugin = OpenapiValidator::new(&attestation_config("block")).unwrap();
    let mut ctx = orders_ctx();
    assert_reject(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), b"{\"id\":")
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn declared_wildcard_media_range_is_matched_and_validated() {
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "block",
        "schema_draft": "draft7",
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_required": true,
            "request_body": {
                "content": {
                    "application/*": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {"id": {"type": "string"}}
                    }
                }
            }
        }]
    }))
    .unwrap();

    // An exact `application/json` body has no exact declaration, so the declared
    // `application/*` range is what selects the schema.
    let mut ctx = orders_ctx();
    assert_continue(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), br#"{"id":"a"}"#)
            .await,
    );

    let mut ctx = orders_ctx();
    assert_reject(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), br#"{"id":7}"#)
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn exact_media_type_outranks_a_declared_wildcard() {
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "block",
        "schema_draft": "draft7",
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_required": true,
            "request_body": {
                "content": {
                    "application/json": {"type": "object", "required": ["exact"]},
                    "application/*": {"type": "object", "required": ["wildcard"]}
                }
            }
        }]
    }))
    .unwrap();

    let mut ctx = orders_ctx();
    assert_continue(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), br#"{"exact":1}"#)
            .await,
    );
    let mut ctx = orders_ctx();
    assert_reject(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), br#"{"wildcard":1}"#)
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn declared_media_excluded_from_scope_records_an_operator_opt_out() {
    // The document declares the media type but the operator narrowed
    // `request_content_types`. That is an explicit inspection opt-out, not a
    // client-selectable bypass, so it records a distinct skip reason.
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "block",
        "schema_draft": "draft7",
        "request_content_types": ["application/json"],
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_body": {
                "content": {"text/plain": {"type": "string", "maxLength": 1}}
            }
        }]
    }))
    .unwrap();
    let headers = content_type_headers("text/plain");
    let mut ctx = orders_ctx();
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .validate_client_request_body_contract(&mut ctx, &headers, b"far too long")
            .await,
    );
    assert_eq!(skip_reason(&ctx), Some("content_type_out_of_scope"));
}

#[tokio::test]
async fn body_bearing_get_with_a_declared_schema_is_enforced() {
    // Method handling follows the imported document: if it declares a request
    // body for an operation, Ferrum enforces that declaration rather than
    // exempting the method by name.
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "block",
        "schema_draft": "draft7",
        "operations": [{
            "method": "GET",
            "path_template": "/search",
            "path_regex": "^/search$",
            "request_required": true,
            "request_body": {
                "content": {"application/json": {"type": "object", "required": ["q"]}}
            }
        }]
    }))
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/search".into());
    ctx.headers = json_headers();
    assert!(plugin.should_buffer_request_body(&ctx));
    assert_reject(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), br#"{"other":1}"#)
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn unsupported_media_status_is_configurable_and_distinct() {
    let mut config = attestation_config("block");
    config["error_response"] = json!({
        "request_status_code": 422,
        "unsupported_media_type_status_code": 406
    });
    let plugin = OpenapiValidator::new(&config).unwrap();

    let headers = content_type_headers("application/cbor");
    let mut ctx = orders_ctx();
    assert_reject(
        plugin
            .validate_client_request_body_contract(&mut ctx, &headers, b"\x01")
            .await,
        Some(406),
    );

    let mut ctx = orders_ctx();
    assert_reject(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), b"")
            .await,
        Some(422),
    );
}

// --- Pre-transform ordering (GHSA-896v-jx23-9g6p) --------------------------

#[tokio::test]
async fn transform_injected_field_cannot_satisfy_the_client_contract() {
    let validator = OpenapiValidator::new(&attestation_config("block")).unwrap();
    let transformer = attestation_transformer();
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(validator), Arc::new(transformer)];

    let mut ctx = orders_ctx();
    assert!(
        client_request_contract_phase_selected_for_test(&plugins, &ctx),
        "the client-contract phase must be scheduled for this request"
    );

    // The client omitted `client_attestation`; the transform would add it.
    let client_body = br#"{"id":"a"}"#.to_vec();
    assert_reject(
        apply_client_request_contract_validation_for_test(&plugins, &mut ctx, &client_body).await,
        Some(400),
    );
    assert_eq!(contract_phase(&ctx), Some("client"));

    // Sanity: the transform really does produce a schema-satisfying body, so the
    // rejection above is the phase ordering and not a broken fixture.
    let headers = json_headers();
    let transformed =
        ferrum_edge::_test_support::apply_request_body_plugins(&plugins, &headers, client_body)
            .await;
    let transformed: Value = serde_json::from_slice(&transformed).expect("transformed json");
    assert_eq!(
        transformed
            .get("client_attestation")
            .and_then(Value::as_str),
        Some("gateway-synthesized")
    );
}

#[tokio::test]
async fn client_decision_is_not_re_taken_over_transformed_bytes() {
    let plugin = OpenapiValidator::new(&attestation_config("block")).unwrap();
    let mut ctx = orders_ctx();
    let client_body = br#"{"id":"a","client_attestation":"real"}"#;
    assert_continue(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), client_body)
            .await,
    );
    assert_eq!(contract_phase(&ctx), Some("client"));

    // A later transformer removed a required property and added a forbidden
    // one. The client contract was already satisfied and must not be recharged
    // against the backend representation.
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), br#"{"forbidden":true}"#)
            .await,
    );
    assert_eq!(
        contract_phase(&ctx),
        Some("client"),
        "the final hook must not restamp the phase for an instance that decided"
    );
    assert_eq!(
        ctx.metadata.get("openapi_validator.action"),
        None,
        "a satisfied client contract must not record a rejection later"
    );
}

#[tokio::test]
async fn a_rejected_client_contract_is_not_charged_twice() {
    let plugin = OpenapiValidator::new(&attestation_config("block")).unwrap();
    let mut ctx = orders_ctx();
    assert_reject(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), br#"{"id":"a"}"#)
            .await,
        Some(400),
    );
    ctx.metadata.remove("openapi_validator.action");
    assert_continue(
        plugin
            .on_final_request_body_with_context(&mut ctx, &json_headers(), br#"{"id":"a"}"#)
            .await,
    );
    assert_eq!(
        ctx.metadata.get("openapi_validator.action"),
        None,
        "the backend-final fallback must stay inert once this instance decided"
    );
}

#[tokio::test]
async fn sibling_instances_decide_independently() {
    // Two instances on one proxy. Only the first runs the client phase; the
    // second must still enforce its own contract in the fallback rather than
    // consuming the first instance's decision.
    let first = OpenapiValidator::new(&attestation_config("block")).unwrap();
    let second = OpenapiValidator::new(&attestation_config("block")).unwrap();
    let mut ctx = orders_ctx();
    let good = br#"{"id":"a","client_attestation":"real"}"#;
    assert_continue(
        first
            .validate_client_request_body_contract(&mut ctx, &json_headers(), good)
            .await,
    );
    assert_continue(
        first
            .on_final_request_body_with_context(&mut ctx, &json_headers(), br#"{"bad":1}"#)
            .await,
    );
    assert_reject(
        second
            .on_final_request_body_with_context(&mut ctx, &json_headers(), br#"{"bad":1}"#)
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn response_only_sibling_keeps_its_backend_final_fallback_after_route_rewrite() {
    let selected = Arc::new(OpenapiValidator::new(&attestation_config("block")).unwrap());
    let fallback = Arc::new(
        OpenapiValidator::new(&json!({
            "enforcement_mode": "block",
            "schema_draft": "draft7",
            "operations": [
                {
                    "method": "POST",
                    "path_template": "/orders",
                    "path_regex": "^/orders$",
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {"type": "object"}
                            }
                        }
                    }
                },
                {
                    "method": "POST",
                    "path_template": "/rewritten",
                    "path_regex": "^/rewritten$",
                    "request_required": true,
                    "request_body": {
                        "content": {
                            "application/json": {
                                "type": "object",
                                "required": ["rewritten_contract"]
                            }
                        }
                    }
                }
            ]
        }))
        .unwrap(),
    );
    let plugins: Vec<Arc<dyn Plugin>> = vec![selected, fallback.clone()];
    let mut ctx = orders_ctx();
    let headers = json_headers();

    assert_continue(
        apply_client_request_contract_validation_for_test(
            &plugins,
            &mut ctx,
            br#"{"id":"a","client_attestation":"real"}"#,
        )
        .await,
    );

    // The second instance matched a response-only operation above, so it did
    // not decide a client request contract. A later before_proxy route rewrite
    // can still select one of its request-contract operations, and the final
    // fallback must enforce that new match.
    ctx.path = "/rewritten".to_string();
    let mut rewritten_headers = headers.clone();
    assert_continue(
        fallback
            .before_proxy(&mut ctx, &mut rewritten_headers)
            .await,
    );
    assert_reject(
        fallback
            .on_final_request_body_with_context(
                &mut ctx,
                &rewritten_headers,
                br#"{"wrong":"shape"}"#,
            )
            .await,
        Some(400),
    );
    assert_eq!(contract_phase(&ctx), Some("backend_final"));
}

#[tokio::test]
async fn shared_runner_honors_each_instances_buffering_predicate() {
    let calls = Arc::new(AtomicUsize::new(0));
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(OpenapiValidator::new(&attestation_config("block")).unwrap()),
        Arc::new(UnselectedClientContract {
            calls: calls.clone(),
        }),
    ];
    let mut ctx = orders_ctx();

    assert_continue(
        apply_client_request_contract_validation_for_test(
            &plugins,
            &mut ctx,
            br#"{"id":"a","client_attestation":"real"}"#,
        )
        .await,
    );
    assert_eq!(
        calls.load(Ordering::Relaxed),
        0,
        "a sibling-selected phase must not invoke an instance whose own buffering predicate is false"
    );
}

#[tokio::test]
async fn log_only_records_the_client_decision_without_blocking() {
    let plugin = OpenapiValidator::new(&attestation_config("log_only")).unwrap();
    let mut ctx = orders_ctx();
    assert_continue(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), br#"{"id":"a"}"#)
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.action")
            .map(String::as_str),
        Some("logged_request_mismatch")
    );
    assert_eq!(contract_phase(&ctx), Some("client"));

    // Unsupported media is also log-only, not a 415.
    let headers = content_type_headers("application/cbor");
    let mut ctx = orders_ctx();
    assert_continue(
        plugin
            .validate_client_request_body_contract(&mut ctx, &headers, b"\x01")
            .await,
    );
}

#[tokio::test]
async fn disabled_mode_never_enters_the_client_phase() {
    let plugin = OpenapiValidator::new(&attestation_config("disabled")).unwrap();
    let mut ctx = orders_ctx();
    assert!(!plugin.validates_client_request_body_contract());
    assert!(!plugin.requires_request_body_before_before_proxy());
    assert!(!plugin.should_buffer_request_body(&ctx));
    assert_continue(
        plugin
            .validate_client_request_body_contract(&mut ctx, &json_headers(), br#"{"id":"a"}"#)
            .await,
    );
    assert_eq!(contract_phase(&ctx), None);
}

#[tokio::test]
async fn bypass_still_short_circuits_the_client_phase() {
    let mut config = attestation_config("block");
    config["bypass"] =
        json!({"header_present": {"x-bypass-validator": "bypass-secret-0123456789"}});
    let plugin = OpenapiValidator::new(&config).unwrap();
    let mut headers = json_headers();
    headers.insert(
        "x-bypass-validator".to_string(),
        "bypass-secret-0123456789".to_string(),
    );
    let mut ctx = orders_ctx();
    ctx.headers = headers.clone();
    assert!(!plugin.should_buffer_request_body(&ctx));
    assert_continue(
        plugin
            .validate_client_request_body_contract(&mut ctx, &headers, br#"{"id":"a"}"#)
            .await,
    );
    assert_eq!(skip_reason(&ctx), Some("bypass_header"));
}

#[tokio::test]
async fn client_phase_sees_decoded_bytes_for_an_encoded_body() {
    // The phase runs after gateway-owned normalization, and the validator still
    // performs its own bounded `Content-Encoding` decode when no normalizer is
    // configured. Neither is a general body transform.
    let plugin = OpenapiValidator::new(&attestation_config("block")).unwrap();
    let headers = encoding_headers("gzip");
    let mut ctx = orders_ctx();
    ctx.headers = headers.clone();
    assert_continue(
        plugin
            .validate_client_request_body_contract(
                &mut ctx,
                &headers,
                &gzip_bytes(br#"{"id":"a","client_attestation":"real"}"#),
            )
            .await,
    );
    let mut ctx = orders_ctx();
    assert_reject(
        plugin
            .validate_client_request_body_contract(
                &mut ctx,
                &headers,
                &gzip_bytes(br#"{"id":"a"}"#),
            )
            .await,
        Some(400),
    );
}

#[test]
fn h1_h2_and_h3_run_the_same_client_contract_phase() {
    // Behavioral coverage above drives the shared helper. Pin that both
    // production frontends reach it, in the same place, so the client contract
    // cannot silently apply to one protocol only.
    let h1_h2 = include_str!("../../../src/proxy/mod.rs");
    let h3 = include_str!("../../../src/http3/server.rs");
    for (name, source, before_proxy_anchor) in [
        ("H1/H2", h1_h2, "// before_proxy hooks — clone headers when"),
        (
            "native H3",
            h3,
            "// before_proxy hooks — only clone headers if at least one",
        ),
    ] {
        assert!(
            source.contains("apply_client_request_contract_validation("),
            "{name} must run the shared client-request-contract phase"
        );
        assert!(
            source.contains("before_proxy_body_requirements.validates_client_contract"),
            "{name} must gate the phase on the precomputed pre-before_proxy requirement"
        );
        // Use the last occurrence so the H1/H2 helper definition cannot make
        // this ordering assertion pass without a real dispatch-site call.
        let phase_at = source
            .rfind("apply_client_request_contract_validation(")
            .expect("client-contract phase call");
        let before_proxy_at = source
            .find(before_proxy_anchor)
            .expect("before_proxy hook phase");
        assert!(
            phase_at < before_proxy_at,
            "{name} must decide the client contract before the before_proxy hooks run"
        );
    }
}

// ---------------------------------------------------------------------------
// XML document nesting bounds (issue #4520)
//
// The depth screen runs over the raw bytes before `Document::parse` ever sees
// them (`roxmltree` before 0.21.2 recursed once per open element). These tests
// run under the default test profile's 2 MiB thread stack; the 199-level
// multipart case is the one roxmltree 0.21.1 overflowed (issue #6590).
// ---------------------------------------------------------------------------

const XML_DEPTH_ERROR: &str = "XML document nesting exceeds the supported depth";

/// `<root>` wrapping `levels` nested `<a>` elements.
fn nested_xml_document(levels: usize) -> String {
    format!(
        "<root>{}{}</root>",
        "<a>".repeat(levels),
        "</a>".repeat(levels)
    )
}

fn free_form_xml_request_plugin() -> OpenapiValidator {
    OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/xml",
            "path_regex": "^/xml$",
            "request_body": {
                "content": {
                    "application/xml": {
                        "type": "object",
                        "xml": {"name": "root"}
                    }
                }
            }
        }]
    }))
    .unwrap()
}

#[tokio::test]
async fn deeply_nested_xml_request_body_is_rejected_not_crashed() {
    let plugin = free_form_xml_request_plugin();
    let bomb = format!(
        "<root>{}{}</root>",
        "<a>".repeat(100_000),
        "</a>".repeat(100_000)
    );

    let mut ctx = post_ctx("/xml");
    ctx.headers = content_type_headers("application/xml");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/xml"),
                bomb.as_bytes(),
            )
            .await,
        Some(400),
    );
    assert!(
        request_error(&ctx).is_some_and(|error| error.contains(XML_DEPTH_ERROR)),
        "depth rejection must carry the payload-free depth reason, got {:?}",
        request_error(&ctx)
    );

    // The same bomb through the `Content-Encoding` decode path: a few KB of
    // gzip expands to the full document before conversion runs.
    let mut headers = content_type_headers("application/xml");
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let mut ctx = post_ctx("/xml");
    ctx.headers = headers.clone();
    assert_reject(
        plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &gzip_bytes(bomb.as_bytes()))
            .await,
        Some(400),
    );
}

#[tokio::test]
async fn xml_nesting_bound_accepts_legal_depth_and_rejects_beyond_it() {
    let plugin = free_form_xml_request_plugin();

    let mut ctx = post_ctx("/xml");
    ctx.headers = content_type_headers("application/xml");
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/xml"),
                nested_xml_document(199).as_bytes(),
            )
            .await,
    );

    let mut ctx = post_ctx("/xml");
    ctx.headers = content_type_headers("application/xml");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers("application/xml"),
                nested_xml_document(299).as_bytes(),
            )
            .await,
        Some(400),
    );
    assert!(
        request_error(&ctx).is_some_and(|error| error.contains(XML_DEPTH_ERROR)),
        "300-level document must be refused by the depth bound, got {:?}",
        request_error(&ctx)
    );
}

#[tokio::test]
async fn xml_depth_screen_does_not_false_reject_legal_constructs() {
    let plugin = free_form_xml_request_plugin();
    let self_closing = format!("<root>{}</root>", "<a/>".repeat(500));
    let bodies = [
        // A `>` inside a quoted attribute value does not close the tag.
        r#"<root attr="a>b"><a>x</a></root>"#.to_string(),
        r#"<root attr='a>b'><a>x</a></root>"#.to_string(),
        // Comment and CDATA payloads that look like deep nesting.
        "<root><!-- <a><b><c> --><a>x</a></root>".to_string(),
        "<root><a><![CDATA[<b><c><d>]]></a></root>".to_string(),
        // An XML declaration does not contribute to element nesting.
        r#"<?xml version="1.0"?><root><a>x</a></root>"#.to_string(),
        // Self-closing elements never accumulate depth.
        self_closing,
    ];

    for body in bodies {
        let mut ctx = post_ctx("/xml");
        ctx.headers = content_type_headers("application/xml");
        assert_continue(
            plugin
                .on_final_request_body_with_context(
                    &mut ctx,
                    &content_type_headers("application/xml"),
                    body.as_bytes(),
                )
                .await,
        );
    }
}

#[tokio::test]
async fn deeply_nested_xml_response_body_is_rejected() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/xml",
            "path_regex": "^/xml$",
            "responses": {
                "200": {
                    "application/xml": {"type": "object", "xml": {"name": "root"}}
                }
            }
        }]
    }))
    .unwrap();

    let mut ctx = post_ctx("/xml");
    assert_continue(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &content_type_headers("application/xml"),
                nested_xml_document(199).as_bytes(),
            )
            .await,
    );

    let mut ctx = post_ctx("/xml");
    assert_reject(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &content_type_headers("application/xml"),
                nested_xml_document(299).as_bytes(),
            )
            .await,
        Some(502),
    );
}

#[tokio::test]
async fn deeply_nested_xml_multipart_part_is_rejected() {
    let plugin = OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/upload",
            "path_regex": "^/upload$",
            "request_body": {
                "content": {
                    "multipart/form-data": {
                        "type": "object",
                        "required": ["doc"],
                        "properties": {
                            "doc": {"type": "object", "xml": {"name": "root"}}
                        }
                    }
                }
            }
        }]
    }))
    .unwrap();
    let multipart_type = "multipart/form-data; boundary=abc";
    let part = |document: &str| {
        format!(
            "--abc\r\nContent-Disposition: form-data; name=\"doc\"\r\nContent-Type: application/xml\r\n\r\n{document}\r\n--abc--\r\n"
        )
    };

    let mut ctx = post_ctx("/upload");
    ctx.headers = content_type_headers(multipart_type);
    assert_continue(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers(multipart_type),
                part(&nested_xml_document(199)).as_bytes(),
            )
            .await,
    );

    let mut ctx = post_ctx("/upload");
    ctx.headers = content_type_headers(multipart_type);
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &content_type_headers(multipart_type),
                part(&nested_xml_document(299)).as_bytes(),
            )
            .await,
        Some(400),
    );
    assert!(
        request_error(&ctx).is_some_and(|error| error.contains(XML_DEPTH_ERROR)),
        "multipart XML part must be refused by the depth bound, got {:?}",
        request_error(&ctx)
    );
}

fn unknown_key_diagnostic_config() -> Value {
    json!({
        "bypass": {},
        "error_response": {},
        "operations": [
            {
                "method": "GET",
                "path_template": "/first",
                "path_regex": "^/first$",
                "responses": {"200": {"application/json": {"type": "object"}}}
            },
            {
                "method": "POST",
                "path_template": "/CALLER_PATH_CANARY",
                "path_regex": "^/CALLER_PATH_CANARY$",
                "operation_label": "'CALLER_OPERATION_CANARY\"`\n\\payload",
                "request_body": {
                    "content": {"application/x-caller-media-canary": {"type": "object"}}
                },
                "responses": {
                    "418": {
                        "description": "CALLER_DESCRIPTION_CANARY",
                        "content": {"application/x-caller-media-canary": {"type": "object"}}
                    }
                }
            }
        ]
    })
}

fn insert_unknown_diagnostic_keys(value: &mut Value, typo: &str) {
    let canary = "'CALLER_QUOTED_CANARY\"`\n\\payload";
    let object = value.as_object_mut().unwrap();
    object.insert(
        typo.to_string(),
        json!({"CALLER_PAYLOAD_KEY_CANARY": [canary, 8675309]}),
    );
    object.insert(
        "CALLER_KEY_CANARY".to_string(),
        json!("CALLER_VALUE_CANARY"),
    );
    object.insert(
        "975318642".to_string(),
        json!(["CALLER_ARRAY_CANARY", {"CALLER_ARRAY_KEY_CANARY": canary}]),
    );
    object.insert(canary.to_string(), json!(canary));
}

fn assert_unknown_key_context(config: Value, paths: &[&str], typo: &str, suggestion: &str) {
    let error = config_error(config);
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
    for expected in [
        "openapi_validator:".to_string(),
        "unknown configuration key(s)".to_string(),
        format!("did you mean `{suggestion}`?"),
    ] {
        assert!(
            rendered.contains(&expected),
            "missing {expected:?}: {rendered}"
        );
    }
    for path in paths {
        assert!(
            rendered.contains(&format!("`{path}`")),
            "missing schema path {path:?}: {rendered}"
        );
    }
    for supplied in [
        typo,
        "CALLER_",
        "caller-",
        "8675309",
        "975318642",
        "864209753",
        "418",
        "payload",
        "multipart/form-data",
    ] {
        assert!(
            !rendered.contains(supplied),
            "leaked {supplied:?}: {rendered}"
        );
    }
}

#[test]
fn unknown_key_diagnostics_preserve_fixed_paths_and_second_operation() {
    for (pointer, path, typo, suggestion) in [
        ("", "config", "validate_requset", "validate_request"),
        ("/bypass", "config.bypass", "pahts", "paths"),
        (
            "/error_response",
            "config.error_response",
            "request_status_coed",
            "request_status_code",
        ),
        ("/operations/1", "config.operations[1]", "mehtod", "method"),
        (
            "/operations/1/responses/418",
            "config.operations[1].responses",
            "contnet",
            "content",
        ),
    ] {
        let mut config = unknown_key_diagnostic_config();
        let object = config.pointer_mut(pointer).unwrap();
        if pointer == "/operations/1" {
            object.as_object_mut().unwrap().remove("method");
        }
        insert_unknown_diagnostic_keys(object, typo);
        assert_unknown_key_context(config, &[path], typo, suggestion);
    }
}

#[test]
fn unknown_request_body_keys_preserve_second_operation_in_both_forms() {
    for (body, typo, suggestion) in [
        (
            json!({"content_type": "application/x-caller-media-canary"}),
            "scheam",
            "schema",
        ),
        (json!({}), "contnet", "content"),
    ] {
        let mut config = unknown_key_diagnostic_config();
        config["operations"][1]["request_body"] = body;
        // The required schema/content is absent; its typo carries an object.
        insert_unknown_diagnostic_keys(&mut config["operations"][1]["request_body"], typo);
        assert_unknown_key_context(
            config,
            &["config.operations[1].request_body"],
            typo,
            suggestion,
        );
    }
}

#[test]
fn unknown_encoding_keys_preserve_header_context_without_document_map_keys() {
    // Properties allow arbitrary strings. Headers and media types must remain
    // syntactically valid so their earlier shape checks reach unknown-key admission.
    for (property, header, media) in [
        (
            "CALLER_PROPERTY_CANARY",
            "X-Caller-Header-Canary",
            "application/x-caller-media-canary",
        ),
        ("975318642", "864209753", "application/975318642"),
        (
            "'CALLER_PROPERTY_CANARY\"`\n\\payload",
            "'x-caller-`header",
            "application/x-caller-media-canary",
        ),
    ] {
        for inline in [false, true] {
            for target in ["schema_header", "content_header", "content_media"] {
                let mut header_object = if target == "schema_header" {
                    json!({"schema": {"type": "string"}})
                } else {
                    json!({"content": {(media): {"schema": {"type": "string"}}}})
                };
                let (path, typo, suggestion) = if target == "content_media" {
                    insert_unknown_diagnostic_keys(&mut header_object["content"][media], "scheam");
                    ("encoding.headers.content", "scheam", "schema")
                } else {
                    insert_unknown_diagnostic_keys(&mut header_object, "requried");
                    ("encoding.headers", "requried", "required")
                };
                // A valid root/property schema must compile before encoding is parsed.
                let schema = json!({
                    "type": "object",
                    "properties": {(property): {"type": "string"}}
                });
                let encoding = json!({(property): {"headers": {(header): header_object}}});
                let body = if inline {
                    json!({
                        "content_type": "multipart/form-data",
                        "schema": schema,
                        "encoding": encoding
                    })
                } else {
                    json!({"content": {"multipart/form-data": {
                        "schema": schema,
                        "encoding": encoding
                    }}})
                };
                let mut config = unknown_key_diagnostic_config();
                config["operations"][1]["request_body"] = body;
                assert_unknown_key_context(
                    config,
                    &["operations[1].request_body", path],
                    typo,
                    suggestion,
                );
            }
        }
    }
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let canary = "'SECURITY_DIAGNOSTIC_CANARY\"`\n\\payload";
    let header = "'security-diagnostic-canary";
    let cases: &[(serde_json::Value, &[&str])] = &[
        (
            json!({"operations": [{
                "method": "POST",
                "path_template": "/",
                "path_regex": format!("{canary}[")
            }]}),
            &["`operations[0].path_regex`", "invalid or too complex"],
        ),
        (
            json!({"operations": [{
                "method": "POST",
                "path_template": "/",
                "path_regex": "/",
                "responses": {(canary): {}}
            }]}),
            &["`operations[0].responses`", "invalid status"],
        ),
        (
            json!({"operations": [{
                "method": "POST",
                "path_template": "/",
                "path_regex": "/",
                "request_body": {
                    "content_type": "application/x-www-form-urlencoded",
                    "schema": {"type": "object", "properties": {(header): {"type": "string"}}},
                    "encoding": {(header): {"style": canary}}
                }
            }]}),
            &[
                "`operations[0].request_body`",
                "encoding[",
                "style`",
                "unsupported for request bodies",
            ],
        ),
        (
            json!({"operations": [{
                "method": "POST",
                "path_template": "/",
                "path_regex": "/",
                "request_body": {
                    "content_type": "multipart/form-data",
                    "schema": {"type": "object", "properties": {"payload": {"type": "string"}}},
                    "encoding": {"payload": {"headers": {
                        (header): {"content": {(header): {"schema": {"type": "string"}}}}
                    }}}
                }
            }]}),
            &[
                "`operations[0].request_body`",
                "encoding[",
                "headers[",
                "content[",
                "must be a concrete media type",
            ],
        ),
    ];

    for (config, expected) in cases {
        let error = ferrum_edge::plugins::validate_plugin_config("openapi_validator", config)
            .expect_err("invalid configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        for &fragment in *expected {
            assert!(
                rendered.contains(fragment),
                "missing {fragment:?}: {rendered}"
            );
        }
        for supplied in [
            "SECURITY_DIAGNOSTIC_CANARY",
            "security-diagnostic-canary",
            "8675309",
            "54321",
            "16384",
            "true",
        ] {
            assert!(
                !rendered.contains(supplied),
                "leaked {supplied:?}: {rendered}"
            );
        }
    }
}

/// Issue #6612 sibling audit: `max_body_bytes` is also the per-layer decoded
/// ceiling with amplification checks off, so it carries a hard admission
/// ceiling instead of the whole u64 domain.
#[test]
fn max_body_bytes_has_a_hard_admission_ceiling() {
    let mut config = validator_config("block");
    config["max_body_bytes"] = json!(64 * 1024 * 1024);
    assert!(OpenapiValidator::new(&config).is_ok());
    for value in [64 * 1024 * 1024 + 1_u64, u64::MAX] {
        config["max_body_bytes"] = json!(value);
        let error = match OpenapiValidator::new(&config) {
            Ok(_) => panic!("max_body_bytes={value} must be rejected"),
            Err(error) => error,
        };
        assert!(error.contains("max_body_bytes"), "{error}");
    }
}

// ──────── PR6848-MUSE-1: gateway `zstd` (RFC 9659) is validated, not rejected ────────

fn zstd_bytes(body: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(body, 3).expect("zstd encode")
}

/// `compression` can now emit `zstd` responses and accept `zstd` uploads for an
/// instance that opts in. The validator must decode them (through the charged
/// strict decoder) and validate the decoded document in `block` mode — and
/// still reject a schema violation, proving validation ran over decoded bytes.
#[tokio::test]
async fn zstd_bodies_are_decoded_and_validated_in_block_mode() {
    let plugin = OpenapiValidator::new(&validator_config("block")).unwrap();

    for (body, accepted) in [
        (zstd_bytes(br#"{"name":"book"}"#), true),
        (zstd_bytes(br#"{"name":42}"#), false),
    ] {
        let headers = encoding_headers("zstd");
        let mut ctx = post_ctx("/items");
        ctx.headers = headers.clone();
        let client_phase = plugin
            .validate_client_request_body_contract(&mut ctx, &headers, &body)
            .await;
        let mut ctx = post_ctx("/items");
        let final_phase = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, &body)
            .await;
        if accepted {
            assert_continue(client_phase);
            assert_continue(final_phase);
        } else {
            assert_reject(client_phase, Some(400));
            assert_reject(final_phase, Some(400));
        }
    }

    for (body, accepted) in [
        (zstd_bytes(br#"{"ok":true}"#), true),
        (zstd_bytes(br#"{"ok":"not-a-boolean"}"#), false),
    ] {
        let mut ctx = post_ctx("/items");
        let result = plugin
            .on_final_response_body(&mut ctx, 200, &encoding_headers("zstd"), &body)
            .await;
        if accepted {
            assert_continue(result);
        } else {
            assert_reject(result, Some(502));
        }
    }

    // Stacked with gzip, decoded in reverse application order.
    let mut ctx = post_ctx("/items");
    assert_continue(
        plugin
            .on_final_response_body(
                &mut ctx,
                200,
                &encoding_headers("zstd, gzip"),
                &gzip_bytes(&zstd_bytes(br#"{"ok":true}"#)),
            )
            .await,
    );

    // Not a zstd frame: still the fixed, payload-free decode refusal.
    let mut ctx = post_ctx("/items");
    assert_reject(
        plugin
            .on_final_request_body_with_context(
                &mut ctx,
                &encoding_headers("zstd"),
                br#"{"name":"book"}"#,
            )
            .await,
        Some(400),
    );
    assert_eq!(
        request_error(&ctx),
        Some("Content-Encoding could not be decoded")
    );
}

/// PR6848-MUSE-1 composition: the bytes and headers `compression` actually
/// produces for an opted-in `zstd` client reach the validator's final response
/// hook (which runs after transport encoding) and are accepted.
#[tokio::test]
async fn gateway_zstd_compression_output_passes_response_validation() {
    use ferrum_edge::plugins::compression::CompressionPlugin;

    let compression = CompressionPlugin::new(&json!({
        "algorithms": ["zstd", "gzip"],
        "min_content_length": 1
    }))
    .unwrap();
    let validator = OpenapiValidator::new(&validator_config("block")).unwrap();

    let mut ctx = post_ctx("/items");
    ctx.max_response_body_size_bytes = 10 * 1024 * 1024;
    ctx.headers
        .insert("accept-encoding".to_string(), "zstd".to_string());
    let mut request_headers = ctx.headers.clone();
    compression
        .before_proxy(&mut ctx, &mut request_headers)
        .await;

    let plaintext = br#"{"ok":true}"#;
    let mut response_headers = json_headers();
    response_headers.insert("content-length".to_string(), plaintext.len().to_string());
    assert_continue(
        compression
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await,
    );
    assert_eq!(
        response_headers.get("content-encoding").map(String::as_str),
        Some("zstd")
    );
    let encoded = compression
        .transform_response_body_with_context(
            &mut ctx,
            plaintext,
            Some("application/json"),
            &response_headers,
        )
        .await
        .expect("committed zstd is produced");

    assert_continue(
        validator
            .on_final_response_body(&mut ctx, 200, &response_headers, &encoded)
            .await,
    );
}

/// GHSA-rxwj-x6c6-f4j5: `bypass.consumers` names mapped Consumers only. An
/// external principal whose identity equals a bypassed Consumer's username is
/// still validated.
#[tokio::test]
async fn bypass_consumers_match_mapped_consumers_only() {
    let config = json!({
        "schema_draft": "draft7",
        "bypass": {"consumers": ["security-scanner"]},
        "operations": [{
            "method": "POST",
            "path_template": "/items",
            "path_regex": "^/items$",
            "request_body": {"content": {"application/json": {"type": "object"}}}
        }]
    });
    let plugin = OpenapiValidator::new(&config).unwrap();
    let into_post = |mut ctx: RequestContext| {
        ctx.method = "POST".to_string();
        ctx.path = "/items".to_string();
        ctx.headers = json_headers();
        ctx
    };

    let external = into_post(super::plugin_utils::committed_external_identity_context(
        "security-scanner",
        "jwks_auth",
    ));
    assert!(
        plugin.should_buffer_request_body(&external),
        "an external identity must not inherit a Consumer bypass"
    );

    let mut consumer = into_post(super::plugin_utils::consumer_context("security-scanner"));
    assert!(!plugin.should_buffer_request_body(&consumer));
    let mut headers = consumer.headers.clone();
    assert_continue(plugin.before_proxy(&mut consumer, &mut headers).await);
    assert_eq!(
        consumer
            .metadata
            .get("openapi_validator.skip_reason")
            .map(String::as_str),
        Some("bypass_consumer")
    );
}

/// Issue #7655: in `log_only` with `fail_on_unknown_operation`, a request that
/// matches no operation is reported once, on the request side. The response
/// hook records `no_match` instead of re-reporting it as a response mismatch.
#[tokio::test]
async fn log_only_unknown_operation_is_reported_once_on_the_request_side() {
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "log_only",
        "fail_on_unknown_operation": true,
        "operations": [{
            "method": "POST",
            "path_template": "/ov/a",
            "path_regex": "^/ov/a$",
            "request_body": {"content": {"application/json": {"type": "object", "required": ["id"]}}},
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    }))
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/ov/zz".into());
    let mut headers = HashMap::new();

    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 404, &json_headers(), br#"{"error":"missing"}"#)
            .await,
    );

    let get = |key: &str| ctx.metadata.get(key).map(String::as_str);
    assert_eq!(
        get("openapi_validator.action"),
        Some("logged_request_mismatch")
    );
    assert_eq!(
        get("openapi_validator.request_error"),
        Some("No OpenAPI operation matched this request")
    );
    assert_eq!(
        get("openapi_validator.response_error"),
        None,
        "an unmatched request must not be reported as a response mismatch"
    );
    assert_eq!(get("openapi_validator.skip_reason"), Some("no_match"));
}

/// The response side still reports an unknown operation the request side did
/// not report (here no request hook ran for this instance).
#[tokio::test]
async fn unknown_operation_not_reported_on_request_is_reported_on_response() {
    let plugin = OpenapiValidator::new(&json!({
        "enforcement_mode": "log_only",
        "fail_on_unknown_operation": true,
        "operations": [{
            "method": "POST",
            "path_template": "/ov/a",
            "path_regex": "^/ov/a$",
            "responses": {"200": {"application/json": {"type": "object"}}}
        }]
    }))
    .unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/ov/zz".into());
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &json_headers(), br#"{}"#)
            .await,
    );
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.action")
            .map(String::as_str),
        Some("logged_response_mismatch")
    );
}

/// The request-side report is tracked per instance: a sibling `log_only`
/// instance having reported the unknown operation must not let a `block`
/// instance whose request side never ran (for example after a short-circuit)
/// accept the response.
#[tokio::test]
async fn sibling_request_report_does_not_suppress_another_instances_response_decision() {
    let config = |mode: &str| {
        json!({
            "enforcement_mode": mode,
            "fail_on_unknown_operation": true,
            "operations": [{
                "method": "POST",
                "path_template": "/ov/a",
                "path_regex": "^/ov/a$",
                "responses": {"200": {"application/json": {"type": "object"}}}
            }]
        })
    };
    let logger = OpenapiValidator::new(&config("log_only")).unwrap();
    let blocker = OpenapiValidator::new(&config("block")).unwrap();
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/ov/zz".into());
    let mut headers = HashMap::new();

    assert_continue(logger.before_proxy(&mut ctx, &mut headers).await);
    assert_eq!(
        ctx.metadata
            .get("openapi_validator.request_error")
            .map(String::as_str),
        Some("No OpenAPI operation matched this request")
    );
    assert_reject(
        blocker
            .on_final_response_body(&mut ctx, 200, &json_headers(), br#"{}"#)
            .await,
        Some(502),
    );
}
