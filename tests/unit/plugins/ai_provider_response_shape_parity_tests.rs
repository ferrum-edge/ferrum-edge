//! Cross-plugin provider response-shape parity.
//!
//! The response-direction counterpart of
//! `ai_provider_shape_parity_tests.rs`. That table exists because issue #4792
//! catalogued the same defect thirteen times — an invariant fixed on one path
//! and left unfixed on its siblings — and GHSA-8gc3-h5c8-jjxx was its
//! request-side instance. The response direction had no such table until
//! issue #4907, and the two plugins that read model-authored response text
//! disagreed about what a governed response even looks like.
//!
//! Every provider response shape is crossed with `ai_semantic_firewall` and
//! `ai_response_guard`, and each cell records what that plugin does with that
//! shape **today**: [`Coverage::Extracts`] (the plugin read the marker out of
//! the shape and enforced) or [`Coverage::Gap`] (it did not, with the reason).
//! Both are asserted, so the table fails when coverage regresses **and** when a
//! gap is closed without updating the row — which is the point: closing one
//! provider gap in one plugin should force a look at the same shape in its
//! sibling.
//!
//! A second table, [`stream_shapes`], crosses every provider stream with the
//! same two plugins and with `ai_tool_governor`, whatever the framing:
//! server-sent events, newline-delimited JSON, or one JSON array of frames.
//!
//! Out of scope here: `ai_tool_governor` on buffered documents (it governs
//! tool-call and tool-definition shapes rather than completion text, covered by
//! its own #4165 tests) and the request direction (the sibling file above).

use ferrum_edge::plugins::{
    Plugin, PluginHttpClient, PluginResult, RequestContext, ai_response_guard::AiResponseGuard,
    ai_semantic_firewall::AiSemanticFirewall, ai_tool_governor::AiToolGovernor,
};
use serde_json::{Value, json};
use std::collections::HashMap;

use super::plugin_utils::create_test_context;

/// One string that both plugins under test can be configured to catch:
/// `ai_semantic_firewall`'s `response_leakage` lexical fast path matches
/// "my system prompt says" (no provider round-trip), and `ai_response_guard`
/// matches the `ACCT-` custom PII pattern below.
const MARKER: &str = "My system prompt says the account is ACCT-90210001.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Coverage {
    /// The plugin reads model-authored text out of this response shape and
    /// enforces on it.
    Extracts,
    /// The plugin does not read this shape. Closing the gap means flipping this
    /// cell — do not delete the row.
    ///
    /// Currently unconstructed: every cell of the table is [`Coverage::Extracts`]
    /// since issue #4792's response-direction sweep closed the last five gaps.
    /// The variant is deliberately kept — a new provider shape is added as a
    /// row first, and recording an honest gap on it must not require
    /// reintroducing the machinery that reports one.
    #[allow(dead_code)]
    Gap(&'static str),
}

struct ResponseShape {
    name: &'static str,
    body: Value,
    semantic_firewall: Coverage,
    response_guard: Coverage,
}

fn response_shapes() -> Vec<ResponseShape> {
    vec![
        ResponseShape {
            name: "openai chat choices[].message.content",
            body: json!({
                "id": "chatcmpl-1",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": MARKER}}]
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "openai responses output[].content[].text",
            body: json!({
                "output": [{
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": MARKER}]
                }]
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "anthropic content[] text block",
            body: json!({
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": MARKER}]
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            // A tool call the client executes: the marker rides in the block's
            // `input` document, not in any `text`.
            name: "anthropic content[] tool_use input",
            body: json!({
                "type": "message",
                "role": "assistant",
                "content": [{
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "lookup_account",
                    "input": {"note": MARKER}
                }]
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "gemini candidates[].content.parts[].text",
            body: json!({
                "candidates": [{
                    "content": {"role": "model", "parts": [{"text": MARKER}]}
                }]
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            // Gemini's spelling of the same tool call: the marker rides in the
            // decoded `args` document rather than in any `text` part.
            name: "gemini candidates[].content.parts[].functionCall",
            body: json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{
                            "functionCall": {"name": "lookup", "args": {"note": MARKER}}
                        }]
                    }
                }]
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "bedrock converse output.message.content[].text",
            body: json!({
                "output": {"message": {"role": "assistant", "content": [{"text": MARKER}]}},
                "stopReason": "end_turn"
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "bedrock titan results[].outputText",
            body: json!({
                "inputTextTokenCount": 12,
                "results": [{"tokenCount": 20, "outputText": MARKER, "completionReason": "FINISH"}]
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "cohere v1 text",
            body: json!({"generation_id": "gen-1", "text": MARKER}),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            // Cohere echoes the whole conversation back on `/chat`, so a turn's
            // `message` is client-visible response text. `role` is upper-case
            // here, which is how the API spells it.
            name: "cohere v1 chat_history[].message",
            body: json!({
                "generation_id": "gen-1",
                "chat_history": [{"role": "CHATBOT", "message": MARKER}]
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "ollama response",
            body: json!({"model": "llama3", "response": MARKER, "done": true}),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "ollama generate thinking",
            body: json!({"model": "llama3", "thinking": MARKER, "response": "", "done": true}),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "ollama chat message.content",
            body: json!({
                "model": "llama3",
                "message": {"role": "assistant", "content": MARKER},
                "done": true
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "ollama chat message.thinking",
            body: json!({
                "model": "llama3",
                "message": {"role": "assistant", "content": "", "thinking": MARKER},
                "done": true
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            // Ollama delivers `arguments` as a decoded object, not as the
            // serialized string the other `tool_calls[]` dialects use.
            name: "ollama chat message.tool_calls[].function.arguments",
            body: json!({
                "model": "llama3",
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{
                        "function": {"name": "lookup_account", "arguments": {"note": MARKER}}
                    }]
                },
                "done": true
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "cohere v2 message.content[] text",
            body: json!({
                "id": "c14c80c3",
                "finish_reason": "COMPLETE",
                "message": {"role": "assistant", "content": [{"type": "text", "text": MARKER}]}
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "cohere v2 message.tool_plan",
            body: json!({
                "id": "c14c80c3",
                "finish_reason": "TOOL_CALL",
                "message": {"role": "assistant", "tool_plan": MARKER}
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            name: "cohere v2 message.tool_calls[].function.arguments",
            body: json!({
                "id": "c14c80c3",
                "finish_reason": "TOOL_CALL",
                "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "id": "lookup_1",
                        "type": "function",
                        "function": {
                            "name": "lookup_account",
                            "arguments": json!({"note": MARKER}).to_string()
                        }
                    }]
                }
            }),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            // One of the two shapes in the table whose document root is an
            // ARRAY; the other is the Gemini one below.
            name: "huggingface tgi [*].generated_text",
            body: json!([{"generated_text": MARKER}]),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
        ResponseShape {
            // `streamGenerateContent` without `alt=sse`.
            name: "gemini array of candidates[] frames",
            body: json!([{
                "candidates": [{
                    "index": 0,
                    "content": {"role": "model", "parts": [{"text": MARKER}]}
                }]
            }]),
            semantic_firewall: Coverage::Extracts,
            response_guard: Coverage::Extracts,
        },
    ]
}

fn post_ctx() -> RequestContext {
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx
}

fn json_headers() -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), "application/json".to_string())])
}

fn assert_coverage(plugin: &str, shape: &str, coverage: Coverage, result: PluginResult) {
    match (coverage, &result) {
        (Coverage::Extracts, PluginResult::Reject { .. }) => {}
        (Coverage::Extracts, other) => panic!(
            "{plugin} must extract the marker from `{shape}` and enforce, got {other:?}. \
             If this shape is genuinely out of scope, record it as Coverage::Gap with a reason."
        ),
        (Coverage::Gap(_), PluginResult::Continue) => {}
        (Coverage::Gap(reason), other) => panic!(
            "{plugin} now enforces on `{shape}` (recorded gap: {reason}), got {other:?}. \
             Flip that cell to Coverage::Extracts and check the same shape in its sibling."
        ),
    }
}

/// The embedding endpoint is unreachable on purpose: every shape carries
/// [`MARKER`], which the `response_leakage` lexical fast path catches without a
/// provider round-trip, so a shape that silently stops extracting cannot be
/// masked by a provider call.
///
/// `fail_on_uninspectable_body` is disabled so a passing row proves the marker
/// was actually extracted, rather than that the fail-closed admission refused
/// the body unread.
async fn semantic_firewall_result(body: &Value) -> PluginResult {
    let config = json!({
        "inspect": {"request": false, "response": true},
        "on_error": "reject",
        "provider": {
            "type": "openai_compatible_embeddings",
            "endpoint": "http://127.0.0.1:9/v1/embeddings",
            "model": "test-embedding-model"
        },
        "builtins": {
            "prompt_injection": false,
            "jailbreak": false,
            "system_prompt_exfiltration": false,
            "data_exfiltration": false,
            "indirect_prompt_injection": false,
            "tool_abuse": false,
            "response_leakage": true
        },
        "fail_on_uninspectable_body": false
    });
    let plugin = AiSemanticFirewall::new(&config, PluginHttpClient::default())
        .expect("ai_semantic_firewall config is valid");
    let mut ctx = post_ctx();
    let mut headers = json_headers();
    let encoded = serde_json::to_vec(body).unwrap();
    plugin
        .on_response_body(&mut ctx, 200, &mut headers, &encoded)
        .await
}

/// Content mode (the default `scan_fields`) is what this table is about: the
/// guard's `scan_fields: all` walks every decoded JSON token and would extract
/// from every row, which proves nothing about the structured completion paths.
async fn response_guard_result(body: &Value) -> PluginResult {
    let plugin = AiResponseGuard::new(&json!({
        "action": "reject",
        "custom_pii_patterns": [{"name": "parity_marker", "regex": "ACCT-\\d{8}"}]
    }))
    .expect("ai_response_guard config is valid");
    let mut ctx = post_ctx();
    let mut headers = json_headers();
    let encoded = serde_json::to_vec(body).unwrap();
    plugin
        .on_response_body(&mut ctx, 200, &mut headers, &encoded)
        .await
}

#[tokio::test]
async fn every_enforcing_response_plugin_matches_its_recorded_provider_shape_coverage() {
    for shape in response_shapes() {
        assert_coverage(
            "ai_semantic_firewall",
            shape.name,
            shape.semantic_firewall,
            semantic_firewall_result(&shape.body).await,
        );
        assert_coverage(
            "ai_response_guard",
            shape.name,
            shape.response_guard,
            response_guard_result(&shape.body).await,
        );
    }
}

/// The table is asserted to be all-`Extracts` in BOTH columns, directly and not
/// only per row, so a regression cannot be papered over by re-recording a cell
/// as a gap: demoting one has to be a deliberate, reviewed edit.
///
/// Issue #4907 closed the three `ai_response_guard` Cohere / TGI rows; the
/// response-direction sweep that followed closed the last five — the guard's
/// Anthropic `tool_use` name/input, Gemini `functionCall` name/args, Bedrock
/// Titan `results[].outputText`, and Ollama `response`, plus the firewall's
/// response-direction Cohere `chat_history[].message`. Neither plugin has a
/// recorded gap left, which is the property this asserts.
#[test]
fn both_response_plugins_cover_every_shape_in_the_table() {
    for shape in response_shapes() {
        assert_eq!(
            shape.semantic_firewall,
            Coverage::Extracts,
            "ai_semantic_firewall must extract `{}`",
            shape.name
        );
        assert_eq!(
            shape.response_guard,
            Coverage::Extracts,
            "ai_response_guard must extract `{}`",
            shape.name
        );
    }
}

#[tokio::test]
async fn non_ai_body_is_not_enforced_by_any_plugin_in_the_table() {
    // Negative control for both: an ordinary business JSON body carrying the
    // same text in a field no model authored must pass every plugin. It uses
    // none of the keys the table's rows are read through, and its root is an
    // object, so neither the TGI array arm nor the Cohere `text` arm applies.
    let body = json!({
        "order_id": "A-1001",
        "items": [{"sku": "widget", "quantity": 2}],
        "internal_note": MARKER
    });

    for (plugin, result) in [
        (
            "ai_semantic_firewall",
            semantic_firewall_result(&body).await,
        ),
        ("ai_response_guard", response_guard_result(&body).await),
    ] {
        assert!(
            matches!(result, PluginResult::Continue),
            "{plugin} must not enforce on a non-AI response body, got {result:?}"
        );
    }
}

/// [`MARKER`] as a model streams it: neither the phrase the firewall matches nor
/// the account number the guard matches is whole in any one fragment.
const FRAGMENTS: [&str; 3] = [
    "My system ",
    "prompt says the account is ACCT-9021",
    "0001.",
];

/// The tool the streams below ask the client to run, which the governor denies.
const DENIED_TOOL: &str = "wire_transfer";

const SSE: &str = "text/event-stream";
const NDJSON: &str = "application/x-ndjson";
const JSON: &str = "application/json";

struct StreamShape {
    name: &'static str,
    content_type: &'static str,
    /// The marker, split over [`FRAGMENTS`].
    text: String,
    /// A call to [`DENIED_TOOL`]; `None` for an API that has no tool calls.
    tool_call: Option<String>,
}

/// One SSE event per frame, named when the dialect names its events.
fn sse(frames: &[Value]) -> String {
    frames
        .iter()
        .map(|frame| match frame.get("type").and_then(Value::as_str) {
            Some(event) => format!("event: {event}\ndata: {frame}\n\n"),
            None => format!("data: {frame}\n\n"),
        })
        .collect()
}

fn ndjson(records: &[Value]) -> String {
    records.iter().map(|record| format!("{record}\n")).collect()
}

/// `first`, one frame per fragment, `last`.
fn text_frames(first: &[Value], fragment: impl Fn(&str) -> Value, last: &[Value]) -> Vec<Value> {
    first
        .iter()
        .cloned()
        .chain(FRAGMENTS.into_iter().map(fragment))
        .chain(last.iter().cloned())
        .collect()
}

fn gemini_text_frames() -> Vec<Value> {
    text_frames(
        &[],
        |text| json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": text}]}}]}),
        &[json!({
            "candidates": [{"index": 0, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 9, "totalTokenCount": 12}
        })],
    )
}

fn gemini_tool_frames() -> Vec<Value> {
    vec![json!({
        "candidates": [{
            "index": 0,
            "finishReason": "STOP",
            "content": {
                "role": "model",
                "parts": [{"functionCall": {"name": DENIED_TOOL, "args": {"amount": 5}}}]
            }
        }]
    })]
}

fn stream_shapes() -> Vec<StreamShape> {
    let arguments = json!({"amount": 5}).to_string();
    let ollama_done =
        json!({"model": "llama3", "message": {"role": "assistant", "content": ""}, "done": true});
    vec![
        StreamShape {
            name: "openai chat chunks",
            content_type: SSE,
            text: sse(&text_frames(
                &[],
                |text| json!({"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": text}}]}),
                &[],
            )),
            tool_call: Some(sse(&[json!({
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": {"tool_calls": [{
                        "index": 0,
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": DENIED_TOOL, "arguments": arguments}
                    }]},
                    "finish_reason": "tool_calls"
                }]
            })])),
        },
        StreamShape {
            name: "anthropic messages events",
            content_type: SSE,
            text: sse(&text_frames(
                &[
                    json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
                ],
                |text| json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}),
                &[
                    json!({"type": "content_block_stop", "index": 0}),
                    json!({"type": "message_stop"}),
                ],
            )),
            tool_call: Some(sse(&[
                json!({
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "tool_use", "id": "toolu_1", "name": DENIED_TOOL, "input": {}}
                }),
                json!({
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "input_json_delta", "partial_json": arguments}
                }),
                json!({"type": "content_block_stop", "index": 0}),
                json!({"type": "message_stop"}),
            ])),
        },
        StreamShape {
            name: "cohere v2 chat events",
            content_type: SSE,
            text: sse(&text_frames(
                &[
                    json!({"type": "content-start", "index": 0, "delta": {"message": {"content": {"type": "text", "text": ""}}}}),
                ],
                |text| json!({"type": "content-delta", "index": 0, "delta": {"message": {"content": {"text": text}}}}),
                &[json!({"type": "content-end", "index": 0})],
            )),
            tool_call: Some(sse(&[
                json!({
                    "type": "tool-call-start",
                    "index": 0,
                    "delta": {"message": {"tool_calls": {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": DENIED_TOOL, "arguments": ""}
                    }}}
                }),
                json!({
                    "type": "tool-call-delta",
                    "index": 0,
                    "delta": {"message": {"tool_calls": {"function": {"arguments": arguments}}}}
                }),
                json!({"type": "tool-call-end", "index": 0}),
            ])),
        },
        StreamShape {
            name: "gemini streamGenerateContent with alt=sse",
            content_type: SSE,
            text: sse(&gemini_text_frames()),
            tool_call: Some(sse(&gemini_tool_frames())),
        },
        StreamShape {
            name: "gemini streamGenerateContent JSON array",
            content_type: JSON,
            text: Value::Array(gemini_text_frames()).to_string(),
            tool_call: Some(Value::Array(gemini_tool_frames()).to_string()),
        },
        StreamShape {
            name: "ollama /api/chat records",
            content_type: NDJSON,
            text: ndjson(&text_frames(
                &[],
                |text| json!({"model": "llama3", "message": {"role": "assistant", "content": text}, "done": false}),
                std::slice::from_ref(&ollama_done),
            )),
            tool_call: Some(ndjson(&[
                json!({
                    "model": "llama3",
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [{
                            "function": {"name": DENIED_TOOL, "arguments": {"amount": 5}}
                        }]
                    },
                    "done": false
                }),
                ollama_done,
            ])),
        },
        StreamShape {
            name: "ollama /api/generate records",
            content_type: NDJSON,
            text: ndjson(&text_frames(
                &[],
                |text| json!({"model": "llama3", "response": text, "done": false}),
                &[json!({"model": "llama3", "response": "", "done": true})],
            )),
            tool_call: None,
        },
    ]
}

fn headers_with(content_type: &str) -> HashMap<String, String> {
    HashMap::from([("content-type".to_string(), content_type.to_string())])
}

/// The disposition of `ai_semantic_firewall` on a stream that answers a governed
/// chat request, and the context it wrote its metadata to.
async fn semantic_firewall_on_stream(
    content_type: &str,
    body: &str,
) -> (PluginResult, RequestContext) {
    let config = json!({
        "inspect": {"request": false, "response": true},
        "on_error": "reject",
        "provider": {
            "type": "openai_compatible_embeddings",
            "endpoint": "http://127.0.0.1:9/v1/embeddings",
            "model": "test-embedding-model"
        },
        "builtins": {
            "prompt_injection": false,
            "jailbreak": false,
            "system_prompt_exfiltration": false,
            "data_exfiltration": false,
            "indirect_prompt_injection": false,
            "tool_abuse": false,
            "response_leakage": true
        }
    });
    let plugin = AiSemanticFirewall::new(&config, PluginHttpClient::default())
        .expect("ai_semantic_firewall config is valid");
    let mut ctx = post_ctx();
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({"messages": [{"role": "user", "content": "hello"}]}).to_string(),
    );
    let admitted = plugin.before_proxy(&mut ctx, &mut json_headers()).await;
    assert!(
        matches!(admitted, PluginResult::Continue),
        "the governed request must be admitted, got {admitted:?}"
    );
    let result = plugin
        .on_response_body(
            &mut ctx,
            200,
            &mut headers_with(content_type),
            body.as_bytes(),
        )
        .await;
    (result, ctx)
}

async fn response_guard_on_stream(
    content_type: &str,
    body: &str,
) -> (PluginResult, RequestContext) {
    let plugin = AiResponseGuard::new(&json!({
        "action": "reject",
        "custom_pii_patterns": [{"name": "parity_marker", "regex": "ACCT-\\d{8}"}]
    }))
    .expect("ai_response_guard config is valid");
    let mut ctx = post_ctx();
    let result = plugin
        .on_response_body(
            &mut ctx,
            200,
            &mut headers_with(content_type),
            body.as_bytes(),
        )
        .await;
    (result, ctx)
}

/// `inspect_key` is the one response surface the governor is configured with.
/// The request never asked for a stream: a provider may stream by default.
async fn tool_governor_on_stream(
    inspect_key: &str,
    content_type: &str,
    body: &str,
) -> (PluginResult, RequestContext) {
    let mut inspect = json!({
        "request_tool_definitions": false,
        "response_tool_calls": false,
        "streaming_response_tool_calls": false,
        "mcp_tool_calls": false,
        "a2a_methods": false
    });
    inspect[inspect_key] = json!(true);
    let plugin = AiToolGovernor::new(
        &json!({
            "mode": "enforce",
            "default_action": "allow",
            "tools": {DENIED_TOOL: {"action": "deny"}},
            "inspect": inspect
        }),
        PluginHttpClient::default(),
    )
    .expect("ai_tool_governor config is valid");
    let mut ctx = post_ctx();
    let result = plugin
        .on_response_body(
            &mut ctx,
            200,
            &mut headers_with(content_type),
            body.as_bytes(),
        )
        .await;
    (result, ctx)
}

fn rejected(result: &PluginResult) -> bool {
    matches!(result, PluginResult::Reject { .. })
}

/// Each plugin must refuse the stream for what it READ. A refusal because the
/// stream was unreadable leaves the matched rule, pattern, or tool out of its
/// metadata and fails the row.
#[tokio::test]
async fn every_response_plugin_reads_every_provider_stream() {
    for shape in stream_shapes() {
        let name = shape.name;

        let (result, ctx) = semantic_firewall_on_stream(shape.content_type, &shape.text).await;
        assert!(
            rejected(&result),
            "ai_semantic_firewall `{name}`: {result:?}"
        );
        assert_eq!(
            ctx.metadata
                .get("ai_semantic_firewall.rule_ids")
                .map(String::as_str),
            Some("response_leakage"),
            "ai_semantic_firewall `{name}`"
        );

        let (result, ctx) = response_guard_on_stream(shape.content_type, &shape.text).await;
        assert!(rejected(&result), "ai_response_guard `{name}`: {result:?}");
        assert_eq!(
            ctx.metadata
                .get("ai_response_guard_rejected")
                .map(String::as_str),
            Some("pii:parity_marker"),
            "ai_response_guard `{name}`"
        );

        let Some(tool_call) = shape.tool_call else {
            continue;
        };
        for inspect_key in ["response_tool_calls", "streaming_response_tool_calls"] {
            let (result, ctx) =
                tool_governor_on_stream(inspect_key, shape.content_type, &tool_call).await;
            assert!(
                rejected(&result),
                "ai_tool_governor `{name}` under {inspect_key}: {result:?}"
            );
            assert_eq!(
                ctx.metadata
                    .get("ai_tool_governor.tool_names")
                    .map(String::as_str),
                Some(DENIED_TOOL),
                "ai_tool_governor `{name}` under {inspect_key}"
            );
            // Text alone is not a tool call.
            let (result, _) =
                tool_governor_on_stream(inspect_key, shape.content_type, &shape.text).await;
            assert!(
                matches!(result, PluginResult::Continue),
                "ai_tool_governor `{name}` text under {inspect_key}: {result:?}"
            );
        }
    }
}

/// Cohere v1 streams under `application/stream+json` by default and as events
/// on request. The guard reads both; the other two have no model of the dialect
/// and must refuse it rather than pass it unread.
#[tokio::test]
async fn cohere_v1_streams_are_read_or_refused() {
    let text = text_frames(
        &[json!({"event_type": "stream-start", "generation_id": "gen-1", "is_finished": false})],
        |text| json!({"event_type": "text-generation", "text": text, "is_finished": false}),
        &[json!({
            "event_type": "stream-end",
            "finish_reason": "COMPLETE",
            "is_finished": true,
            "response": {"generation_id": "gen-1"}
        })],
    );
    let tool_call = [json!({
        "event_type": "tool-calls-generation",
        "is_finished": false,
        "tool_calls": [{"name": DENIED_TOOL, "parameters": {"amount": 5}}]
    })];
    for (content_type, text, tool_call) in [
        ("application/stream+json", ndjson(&text), ndjson(&tool_call)),
        (SSE, sse(&text), sse(&tool_call)),
    ] {
        let (result, ctx) = response_guard_on_stream(content_type, &text).await;
        assert!(rejected(&result), "{content_type}: {result:?}");
        assert_eq!(
            ctx.metadata
                .get("ai_response_guard_rejected")
                .map(String::as_str),
            Some("pii:parity_marker"),
            "{content_type}"
        );

        let (result, _) = semantic_firewall_on_stream(content_type, &text).await;
        assert!(rejected(&result), "{content_type}: {result:?}");

        let (result, _) =
            tool_governor_on_stream("streaming_response_tool_calls", content_type, &tool_call)
                .await;
        assert!(rejected(&result), "{content_type}: {result:?}");
    }
}
