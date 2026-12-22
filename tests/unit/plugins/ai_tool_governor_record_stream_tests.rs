//! `ai_tool_governor` over streams that are not server-sent events: newline-
//! delimited JSON (Ollama streams it by default) and one JSON array of frames
//! (Gemini `streamGenerateContent` without `alt=sse`).
//!
//! `ai_provider_response_shape_parity_tests.rs` checks that a denied call is
//! found in every provider's stream. These tests cover what happens to the rest
//! of the stream: what is delivered, what is refused, and what is recorded.

use ferrum_edge::plugins::{
    Plugin, PluginHttpClient, PluginResult, RequestContext, ResponseStreamAction,
    ai_tool_governor::AiToolGovernor,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::plugin_utils::{assert_continue, assert_reject, create_test_context};

const JSON: &str = "application/json";
const NDJSON: &str = "application/x-ndjson";
const UNINSPECTABLE_REASON: &str = "ai_tool_governor.uninspectable_reason";

fn make(config: Value) -> AiToolGovernor {
    AiToolGovernor::new(&config, PluginHttpClient::default()).expect("valid config")
}

/// `lookup` is allowed and everything else denied, on the one response surface
/// `inspect_key` names.
fn config(inspect_key: &str) -> Value {
    let mut config = json!({
        "default_action": "deny",
        "tools": {"lookup": {"action": "allow"}},
        "inspect": {"response_tool_calls": false, "streaming_response_tool_calls": false}
    });
    config["inspect"][inspect_key] = json!(true);
    config
}

const RESPONSE_SURFACES: [&str; 2] = ["response_tool_calls", "streaming_response_tool_calls"];

fn headers(content_type: &str) -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), content_type.to_string())])
}

fn ndjson(records: &[Value]) -> String {
    records.iter().map(|record| format!("{record}\n")).collect()
}

fn ollama_text(text: &str) -> Value {
    json!({"model": "llama3", "message": {"role": "assistant", "content": text}, "done": false})
}

fn ollama_call(tool: &str, arguments: Value) -> Value {
    json!({
        "model": "llama3",
        "message": {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"function": {"name": tool, "arguments": arguments}}]
        },
        "done": false
    })
}

fn ollama_done() -> Value {
    json!({"model": "llama3", "message": {"role": "assistant", "content": ""}, "done": true})
}

fn gemini_call(tool: &str) -> Value {
    json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": [
        {"functionCall": {"name": tool, "args": {"q": "x"}}}
    ]}}]})
}

/// Both response hooks, as the proxy runs them on a body no transform changes.
async fn govern(
    plugin: &AiToolGovernor,
    ctx: &mut RequestContext,
    content_type: &str,
    body: &str,
) -> PluginResult {
    let mut headers = headers(content_type);
    let first = plugin
        .on_response_body(ctx, 200, &mut headers, body.as_bytes())
        .await;
    if !matches!(first, PluginResult::Continue) {
        return first;
    }
    plugin
        .on_final_response_body(ctx, 200, &headers, body.as_bytes())
        .await
}

fn metadata<'a>(ctx: &'a RequestContext, key: &str) -> Option<&'a str> {
    ctx.metadata.get(key).map(String::as_str)
}

#[tokio::test]
async fn a_stream_of_permitted_calls_is_delivered() {
    let records = ndjson(&[
        ollama_text("Let me check."),
        ollama_call("lookup", json!({"city": "Oslo"})),
        ollama_done(),
    ]);
    let array = json!([gemini_call("lookup"), gemini_call("lookup")]).to_string();
    for inspect_key in RESPONSE_SURFACES {
        let plugin = make(config(inspect_key));
        for (content_type, body) in [(NDJSON, &records), (JSON, &array)] {
            let mut ctx = create_test_context();
            assert_continue(govern(&plugin, &mut ctx, content_type, body).await);
            assert_eq!(
                metadata(&ctx, "ai_tool_governor.decision"),
                Some("allow"),
                "{inspect_key} {content_type}"
            );
            // A stream cannot be rewritten, so nothing replaces it.
            assert!(
                plugin
                    .transform_response_body_with_context(
                        &mut ctx,
                        body.as_bytes(),
                        Some(content_type),
                        &headers(content_type)
                    )
                    .await
                    .is_none()
            );
        }
    }
}

/// The record stream decides, not its label: a backend may send it as plain JSON
/// or with no usable type at all.
#[tokio::test]
async fn a_denied_call_in_any_record_refuses_the_stream() {
    let denied = ollama_call("wire_transfer", json!({"amount": 5}));
    for inspect_key in RESPONSE_SURFACES {
        let plugin = make(config(inspect_key));
        for body in [
            ndjson(&[denied.clone(), ollama_done()]),
            ndjson(&[ollama_text("one moment"), denied.clone()]),
            ndjson(&[ollama_call("lookup", json!({})), denied.clone()]),
            json!([gemini_call("lookup"), gemini_call("wire_transfer")]).to_string(),
        ] {
            for content_type in [NDJSON, JSON, "text/plain"] {
                let mut ctx = create_test_context();
                assert_reject(
                    govern(&plugin, &mut ctx, content_type, &body).await,
                    Some(403),
                );
            }
        }
    }
}

/// An ordinary JSON response stays outside a streaming-only configuration.
#[tokio::test]
async fn one_json_document_is_not_a_stream() {
    let plugin = make(config("streaming_response_tool_calls"));
    let body = ollama_call("wire_transfer", json!({})).to_string();
    for body in [body.clone(), format!("{body}\n")] {
        let mut ctx = create_test_context();
        assert_continue(govern(&plugin, &mut ctx, JSON, &body).await);
        assert_eq!(metadata(&ctx, "ai_tool_governor.decision"), None);
    }
}

#[tokio::test]
async fn a_call_that_arrives_after_the_first_hook_is_still_governed() {
    let plugin = make(config("response_tool_calls"));
    let mut ctx = create_test_context();
    let clean = ndjson(&[ollama_text("hello"), ollama_done()]);
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers(NDJSON), clean.as_bytes())
            .await,
    );
    let changed = ndjson(&[
        ollama_text("hello"),
        ollama_call("wire_transfer", json!({})),
        ollama_done(),
    ]);
    assert_reject(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers(NDJSON), changed.as_bytes())
            .await,
        Some(403),
    );
}

fn redacting(inspect_key: &str) -> AiToolGovernor {
    let mut config = config(inspect_key);
    config["tools"]["lookup"] = json!({
        "action": "redact_args",
        "blocked_arg_patterns": [{"name": "key", "regex": "sk-[a-z]{8}"}]
    });
    make(config)
}

/// Redaction rewrites one JSON document. In a stream the match cannot be
/// rewritten, so the response is refused.
#[tokio::test]
async fn an_argument_to_redact_refuses_the_stream() {
    let secret = ollama_call("lookup", json!({"key": "sk-abcdefgh"}));
    let stream = ndjson(&[secret, ollama_done()]);
    let clean = ndjson(&[ollama_call("lookup", json!({"key": "none"})), ollama_done()]);
    for inspect_key in RESPONSE_SURFACES {
        let plugin = redacting(inspect_key);
        let mut ctx = create_test_context();
        assert_reject(govern(&plugin, &mut ctx, NDJSON, &stream).await, None);

        let mut ctx = create_test_context();
        assert_continue(govern(&plugin, &mut ctx, NDJSON, &clean).await);
    }
}

/// A labelled stream may hold a single record, which is also one JSON document.
/// The rewrite applies to it only where the plugin governs JSON documents. A
/// config that inspects streams alone never rewrites, so it has to refuse the
/// record instead of delivering the argument it matched.
#[tokio::test]
async fn an_argument_to_redact_in_a_stream_of_one_record_is_never_delivered() {
    let body = ndjson(&[ollama_call("lookup", json!({"key": "sk-abcdefgh"}))]);

    let plugin = redacting("streaming_response_tool_calls");
    let mut ctx = create_test_context();
    assert_reject(govern(&plugin, &mut ctx, NDJSON, &body).await, None);

    let plugin = redacting("response_tool_calls");
    let mut ctx = create_test_context();
    let mut headers = headers(NDJSON);
    assert_continue(
        plugin
            .on_response_body(&mut ctx, 200, &mut headers, body.as_bytes())
            .await,
    );
    let rewritten = plugin
        .transform_response_body_with_context(&mut ctx, body.as_bytes(), Some(NDJSON), &headers)
        .await
        .expect("the matched argument must be rewritten");
    let text = String::from_utf8(rewritten.clone()).expect("utf-8");
    assert!(!text.contains("sk-abcdefgh"), "{text}");
    assert!(text.contains("[REDACTED_TOOL_ARG:key]"), "{text}");
    assert_continue(
        plugin
            .on_final_response_body(&mut ctx, 200, &headers, &rewritten)
            .await,
    );
}

#[tokio::test]
async fn an_unreadable_record_stream_is_refused_in_enforce_and_delivered_in_dry_run() {
    let text = ollama_text("hello");
    for (label, content_type, body) in [
        (
            "a labelled stream cut short",
            NDJSON,
            format!("{text}\n{{\"message\": {{\"role\": \"assi"),
        ),
        (
            "an unlabelled stream cut short",
            JSON,
            format!("{text}\n{{\"message\": {{\"role\": \"assi"),
        ),
        (
            "a complete record after bytes that are not JSON",
            JSON,
            format!("{{oops\n{text}\n"),
        ),
        (
            "a labelled body with no record",
            NDJSON,
            "not json".to_string(),
        ),
        (
            "a record that repeats a member name",
            NDJSON,
            format!("{text}\n{{\"message\": {{\"content\": \"a\", \"content\": \"b\"}}}}\n"),
        ),
        (
            "a call with no name",
            NDJSON,
            ndjson(&[json!({"message": {"role": "assistant", "tool_calls": [
                {"function": {"arguments": {}}}
            ]}})]),
        ),
        (
            "a call in a shape the plugin does not read",
            "application/stream+json",
            ndjson(&[
                json!({"event_type": "stream-start", "generation_id": "g"}),
                json!({"event_type": "tool-calls-chunk", "tool_call_delta": {
                    "index": 0, "name": "lookup", "parameters": "{"
                }}),
            ]),
        ),
    ] {
        for inspect_key in RESPONSE_SURFACES {
            // Without the label nothing says that a body with fewer than two
            // readable documents is a stream, so only the setting for ordinary
            // responses covers it.
            if content_type == JSON
                && inspect_key == "streaming_response_tool_calls"
                && label.starts_with("a complete record")
            {
                continue;
            }
            let mut config = config(inspect_key);
            let mut ctx = create_test_context();
            let result = govern(&make(config.clone()), &mut ctx, content_type, &body).await;
            assert!(
                matches!(
                    result,
                    PluginResult::Reject {
                        status_code: 502,
                        ..
                    }
                ),
                "{label} under {inspect_key}: {result:?}"
            );

            config["mode"] = json!("dry_run");
            let mut ctx = create_test_context();
            let result = govern(&make(config), &mut ctx, content_type, &body).await;
            assert!(
                matches!(result, PluginResult::Continue),
                "{label} under {inspect_key} in dry run: {result:?}"
            );
        }
    }
}

/// Bytes that hold no JSON record carry no call a client could act on.
#[tokio::test]
async fn malformed_and_plain_text_bodies_are_still_delivered() {
    let plugin = make(config("response_tool_calls"));
    for (content_type, body) in [
        (JSON, "{\"message\": {\"role\": \"assi"),
        (JSON, "{not json}"),
        ("text/plain", "[1] See the reference below."),
        ("text/plain", "[notes]\nfirst line\n"),
    ] {
        let mut ctx = create_test_context();
        assert_continue(govern(&plugin, &mut ctx, content_type, body).await);
        assert_eq!(metadata(&ctx, "ai_tool_governor.decision"), None, "{body}");
    }
}

#[tokio::test]
async fn an_unknown_call_shape_in_a_record_follows_unknown_shape_action() {
    let body = ndjson(&[
        json!({"event_type": "stream-start", "generation_id": "g"}),
        json!({
            "event_type": "tool-calls-generation",
            "tool_calls": [{"name": "lookup", "parameters": {"q": "x"}}]
        }),
    ]);
    let mut config = config("response_tool_calls");
    let mut ctx = create_test_context();
    assert_reject(
        govern(&make(config.clone()), &mut ctx, NDJSON, &body).await,
        Some(502),
    );
    assert!(metadata(&ctx, UNINSPECTABLE_REASON).is_some());

    config["unknown_shape_action"] = json!("allow");
    let mut ctx = create_test_context();
    assert_continue(govern(&make(config), &mut ctx, NDJSON, &body).await);
    assert!(
        metadata(&ctx, UNINSPECTABLE_REASON).is_some(),
        "the opt-out still records the observation"
    );
}

/// The final re-check recognises the unchanged stream and does not ask for the
/// same approval twice.
#[tokio::test]
async fn an_approved_call_in_a_stream_is_approved_once() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/approve"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"decision": "allow"})))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = make(json!({
        "tools": {"deploy": {"action": "require_approval"}},
        "approval": {
            "endpoint_url": format!("{}/approve", server.uri()),
            "cache_ttl_seconds": 0
        }
    }));
    let body = ndjson(&[ollama_call("deploy", json!({"env": "prod"})), ollama_done()]);
    let mut ctx = create_test_context();
    assert_continue(govern(&plugin, &mut ctx, NDJSON, &body).await);
    server.verify().await;
}

// ─── The live inspector ──────────────────────────────────────────────

/// Drive `body` through the inspector a stream-marked request attaches, in
/// chunks that do not line up with the records.
async fn drive_live(config: Value, content_type: &str, body: &str) -> (Vec<u8>, bool) {
    let plugin = make(config);
    let mut ctx = create_test_context();
    ctx.metadata
        .insert("ai_request_streaming".to_string(), "true".to_string());
    let mut inspector = plugin
        .response_stream_inspector(&ctx, 200, Some(content_type))
        .expect("a stream-marked request attaches the inspector");
    let mut delivered = Vec::new();
    for chunk in body.as_bytes().chunks(11) {
        match inspector
            .on_chunk(&bytes::Bytes::copy_from_slice(chunk))
            .await
        {
            ResponseStreamAction::Forward(bytes) => delivered.extend_from_slice(&bytes),
            ResponseStreamAction::Terminate(bytes) => {
                delivered.extend_from_slice(&bytes.unwrap_or_default());
                return (delivered, true);
            }
        }
    }
    match inspector.on_end().await {
        ResponseStreamAction::Forward(bytes) => {
            delivered.extend_from_slice(&bytes);
            (delivered, false)
        }
        ResponseStreamAction::Terminate(bytes) => {
            delivered.extend_from_slice(&bytes.unwrap_or_default());
            (delivered, true)
        }
    }
}

#[tokio::test]
async fn the_live_inspector_governs_records_and_frame_arrays() {
    let streaming = || config("streaming_response_tool_calls");
    let permitted = [
        ndjson(&[
            ollama_text("Let me check."),
            ollama_call("lookup", json!({"city": "Oslo"})),
            ollama_done(),
        ]),
        json!([gemini_call("lookup"), gemini_call("lookup")]).to_string(),
        ndjson(&[ollama_text("hello"), ollama_done()]),
    ];
    let refused = [
        ndjson(&[
            ollama_text("Let me check."),
            ollama_call("wire_transfer", json!({"amount": 5})),
            ollama_done(),
        ]),
        json!([gemini_call("lookup"), gemini_call("wire_transfer")]).to_string(),
        format!("{}\n{{\"message\": ", ollama_text("wire_transfer")),
        format!(
            "{}\n{{\"note\": \"wire_transfer\", \"note\": \"b\"}}\n",
            ollama_text("hello")
        ),
    ];
    for content_type in [NDJSON, JSON] {
        for body in &permitted {
            let (delivered, cut) = drive_live(streaming(), content_type, body).await;
            assert!(!cut, "{content_type}: {body}");
            assert_eq!(delivered, body.as_bytes(), "{content_type}");
        }
        for body in &refused {
            let (delivered, cut) = drive_live(streaming(), content_type, body).await;
            assert!(cut, "{content_type}: {body}");
            assert!(
                !String::from_utf8_lossy(&delivered).contains("wire_transfer"),
                "{content_type}: held bytes were delivered: {body}"
            );

            let mut dry_run = streaming();
            dry_run["mode"] = json!("dry_run");
            let (delivered, cut) = drive_live(dry_run, content_type, body).await;
            assert!(!cut, "{content_type} in dry run: {body}");
            assert_eq!(delivered, body.as_bytes(), "{content_type} in dry run");
        }
    }
}
