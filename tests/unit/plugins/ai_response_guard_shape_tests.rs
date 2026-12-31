//! `ai_response_guard` over the provider response shapes the shared module
//! `plugins::utils::ai_response_shapes` describes: whole documents, server-sent
//! events, newline-delimited JSON, and one JSON array of stream frames.
//!
//! What detection reads, redaction must rewrite or the response must be
//! refused. Every test here checks the disposition the client sees, so a field
//! that is detected but delivered unchanged fails.

use ferrum_edge::plugins::ai_response_guard::AiResponseGuard;
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext};
use serde_json::{Value, json};
use std::collections::HashMap;

const SSN: &str = "123-45-6789";
/// [`SSN`] in two fragments, neither of which matches.
const HALVES: [&str; 2] = ["ssn 123-", "45-6789"];

const JSON: &str = "application/json";
const NDJSON: &str = "application/x-ndjson";
const SSE: &str = "text/event-stream";

/// Run the inspection and, when it lets the response through, the redaction
/// producer on the same request.
///
/// `Ok` is the body the client receives, `Err` the recorded refusal reason.
async fn deliver(config: Value, content_type: &str, body: &str) -> Result<String, String> {
    let (result, _) = deliver_with_context(config, content_type, body).await;
    result
}

async fn deliver_with_context(
    config: Value,
    content_type: &str,
    body: &str,
) -> (Result<String, String>, RequestContext) {
    let plugin = AiResponseGuard::new(&config).expect("ai_response_guard config is valid");
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/chat".to_string(),
    );
    ctx.headers
        .insert("content-type".to_string(), JSON.to_string());
    let mut headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
    let inspected = plugin
        .on_response_body(&mut ctx, 200, &mut headers, body.as_bytes())
        .await;
    if let PluginResult::Reject { status_code, .. } = inspected {
        assert_eq!(status_code, 502);
        let reason = ctx
            .metadata
            .get("ai_response_guard_rejected")
            .cloned()
            .expect("a refusal records its reason");
        return (Err(reason), ctx);
    }
    assert!(
        matches!(inspected, PluginResult::Continue),
        "unexpected disposition {inspected:?}"
    );
    let rewritten = plugin
        .transform_response_body_with_context(
            &mut ctx,
            body.as_bytes(),
            Some(content_type),
            &headers,
        )
        .await;
    let delivered = match rewritten {
        Some(bytes) => String::from_utf8(bytes).expect("a rewritten body is UTF-8"),
        None => body.to_string(),
    };
    (Ok(delivered), ctx)
}

fn guard(action: &str) -> Value {
    json!({"pii_patterns": ["ssn"], "action": action})
}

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

fn gemini_frame(text: &str) -> Value {
    json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": text}]}}]})
}

/// Two Gemini candidates: an ordinary answer, and one whose `parts` is one bare
/// object in place of a list.
fn gemini_with_a_single_part(answer: &str, part: Value) -> Value {
    json!({"candidates": [
        {"index": 0, "content": {"role": "model", "parts": [{"text": answer}]}},
        {"index": 1, "content": {"role": "model", "parts": part}}
    ]})
}

fn ollama_chat(text: &str) -> Value {
    json!({"model": "llama3", "message": {"role": "assistant", "content": text}, "done": false})
}

// ─── Whole documents ─────────────────────────────────────────────────

fn documents() -> Vec<(&'static str, Value)> {
    let secret = format!("ssn {SSN}");
    let arguments = json!({"note": secret}).to_string();
    vec![
        (
            "choices[].message.audio.transcript",
            json!({"choices": [{"message": {"role": "assistant", "content": null, "audio": {"id": "a", "transcript": secret}}}]}),
        ),
        (
            "message.content string (ollama chat)",
            json!({"model": "llama3", "message": {"role": "assistant", "content": secret}, "done": true}),
        ),
        (
            "message.thinking (ollama chat)",
            json!({"model": "llama3", "message": {"role": "assistant", "content": "ok", "thinking": secret}, "done": true}),
        ),
        (
            "message.tool_calls[].function.arguments object (ollama chat)",
            json!({"model": "llama3", "message": {"role": "assistant", "content": "", "tool_calls": [
                {"function": {"name": "lookup", "arguments": {"note": secret}}}
            ]}, "done": true}),
        ),
        (
            "thinking (ollama generate)",
            json!({"model": "llama3", "thinking": secret, "response": "ok", "done": true}),
        ),
        (
            "message.content[] text (cohere v2)",
            json!({"id": "c", "message": {"role": "assistant", "content": [{"type": "text", "text": secret}]}}),
        ),
        (
            "message.content[] thinking (cohere v2)",
            json!({"id": "c", "message": {"role": "assistant", "content": [
                {"type": "thinking", "thinking": secret},
                {"type": "text", "text": "ok"}
            ]}}),
        ),
        (
            "message.tool_plan (cohere v2)",
            json!({"id": "c", "message": {"role": "assistant", "tool_plan": secret}}),
        ),
        (
            "message.tool_calls[].function.arguments string (cohere v2)",
            json!({"id": "c", "message": {"role": "assistant", "tool_calls": [
                {"id": "1", "type": "function", "function": {"name": "lookup", "arguments": arguments}}
            ]}}),
        ),
        (
            "message.citations[].sources (cohere v2)",
            json!({"id": "c", "message": {
                "role": "assistant",
                "content": [{"type": "text", "text": "ok"}],
                "citations": [{"start": 0, "end": 2, "text": "ok", "sources": [
                    {"type": "tool", "id": "t", "tool_output": {"note": secret}}
                ]}]
            }}),
        ),
        (
            "tool_calls[].parameters (cohere v1)",
            json!({"generation_id": "g", "text": "ok", "tool_calls": [
                {"name": "lookup", "parameters": {"note": secret}}
            ]}),
        ),
        (
            "generation (bedrock llama)",
            json!({"generation": secret, "stop_reason": "stop"}),
        ),
        (
            "outputs[].text (bedrock mistral)",
            json!({"outputs": [{"text": secret, "stop_reason": "stop"}]}),
        ),
        (
            "generations[].text (bedrock cohere)",
            json!({"generations": [{"id": "g", "text": secret}]}),
        ),
        (
            "generated_text at the root (huggingface tgi)",
            json!({"generated_text": secret}),
        ),
        (
            "candidates[].content.parts object, text (gemini)",
            gemini_with_a_single_part("ok", json!({"text": secret})),
        ),
        (
            "candidates[].content.parts object, functionCall.args (gemini)",
            gemini_with_a_single_part(
                "ok",
                json!({"functionCall": {"name": "lookup", "args": {"note": secret}}}),
            ),
        ),
        (
            "array of candidates[] frames (gemini)",
            json!([gemini_frame("ok "), gemini_frame(&secret)]),
        ),
        (
            "array of candidates[] frames, functionCall.args (gemini)",
            json!([{"candidates": [{"index": 0, "content": {"role": "model", "parts": [
                {"functionCall": {"name": "lookup", "args": {"note": secret}}}
            ]}}]}]),
        ),
    ]
}

#[tokio::test]
async fn every_document_field_is_detected_and_redacted() {
    for (label, document) in documents() {
        let body = document.to_string();
        assert_eq!(
            deliver(guard("reject"), JSON, &body).await,
            Err("pii:ssn".to_string()),
            "{label}"
        );

        let delivered = deliver(guard("redact"), JSON, &body)
            .await
            .unwrap_or_else(|reason| panic!("{label}: refused with {reason}"));
        assert!(!delivered.contains(SSN), "{label}: {delivered}");
        assert!(
            delivered.contains("[REDACTED:pii:ssn]"),
            "{label}: {delivered}"
        );
        serde_json::from_str::<Value>(&delivered)
            .unwrap_or_else(|error| panic!("{label}: {error} in {delivered}"));
    }
}

// ─── Values split across records or frames ───────────────────────────

/// Streams whose [`SSN`] is whole only in the text a client assembles.
fn split_streams() -> Vec<(&'static str, &'static str, String)> {
    let [head, tail] = HALVES;
    vec![
        (
            "ollama /api/chat",
            NDJSON,
            ndjson(&[ollama_chat(head), ollama_chat(tail)]),
        ),
        (
            "ollama /api/chat thinking",
            NDJSON,
            ndjson(&[
                json!({"message": {"role": "assistant", "content": "", "thinking": head}, "done": false}),
                json!({"message": {"role": "assistant", "content": "", "thinking": tail}, "done": true}),
            ]),
        ),
        (
            "ollama /api/generate",
            NDJSON,
            ndjson(&[
                json!({"response": head, "done": false}),
                json!({"response": tail, "done": true}),
            ]),
        ),
        (
            "gemini JSON array",
            JSON,
            json!([gemini_frame(head), gemini_frame(tail)]).to_string(),
        ),
        (
            "cohere v1 records",
            "application/stream+json",
            ndjson(&[
                json!({"event_type": "stream-start", "generation_id": "g"}),
                json!({"event_type": "text-generation", "text": head}),
                json!({"event_type": "text-generation", "text": tail}),
            ]),
        ),
        (
            "cohere v1 tool parameters",
            "application/stream+json",
            ndjson(&[
                json!({"event_type": "tool-calls-chunk", "tool_call_delta": {
                    "index": 0, "name": "lookup", "parameters": format!("{{\"note\": \"{head}")
                }}),
                json!({"event_type": "tool-calls-chunk", "tool_call_delta": {
                    "index": 0, "parameters": format!("{tail}\"}}")
                }}),
            ]),
        ),
        (
            "cohere v1 events",
            SSE,
            sse(&[
                json!({"event_type": "text-generation", "text": head}),
                json!({"event_type": "text-generation", "text": tail}),
            ]),
        ),
        (
            "cohere v2 events",
            SSE,
            sse(&[
                json!({"type": "content-start", "index": 0, "delta": {"message": {"content": {"type": "text", "text": ""}}}}),
                json!({"type": "content-delta", "index": 0, "delta": {"message": {"content": {"text": head}}}}),
                json!({"type": "content-delta", "index": 0, "delta": {"message": {"content": {"text": tail}}}}),
            ]),
        ),
        (
            "openai chat transcript",
            SSE,
            sse(&[
                json!({"choices": [{"index": 0, "delta": {"audio": {"transcript": head}}}]}),
                json!({"choices": [{"index": 0, "delta": {"audio": {"transcript": tail}}}]}),
            ]),
        ),
    ]
}

#[tokio::test]
async fn a_value_split_across_a_stream_is_detected_and_never_delivered() {
    for (label, content_type, body) in split_streams() {
        for action in ["reject", "redact"] {
            // No single frame holds the value, so there is nothing to rewrite
            // in place and `redact` refuses the stream.
            assert_eq!(
                deliver(guard(action), content_type, &body).await,
                Err("pii:ssn".to_string()),
                "{label} under {action}"
            );
        }

        let (delivered, ctx) = deliver_with_context(guard("warn"), content_type, &body).await;
        assert_eq!(delivered, Ok(body), "{label} under warn");
        assert_eq!(
            ctx.metadata
                .get("ai_response_guard_detected")
                .map(String::as_str),
            Some("pii:ssn"),
            "{label} under warn"
        );
    }
}

// ─── JSON record streams ─────────────────────────────────────────────

#[tokio::test]
async fn a_clean_record_stream_is_delivered_unchanged() {
    let body = ndjson(&[
        ollama_chat("Hello "),
        ollama_chat("there."),
        json!({"message": {"role": "assistant", "content": ""}, "done": true, "eval_count": 4}),
    ]);
    for action in ["reject", "redact", "warn"] {
        for scan_fields in ["content", "all"] {
            let mut config = guard(action);
            config["scan_fields"] = json!(scan_fields);
            for content_type in [NDJSON, "application/jsonl; charset=utf-8"] {
                assert_eq!(
                    deliver(config.clone(), content_type, &body).await,
                    Ok(body.clone()),
                    "{action}/{scan_fields}/{content_type}"
                );
            }
        }
    }
}

#[tokio::test]
async fn scan_all_redacts_a_value_that_lies_inside_one_record() {
    let body = ndjson(&[ollama_chat(&format!("ssn {SSN}")), ollama_chat("bye")]);
    let mut config = guard("redact");
    config["scan_fields"] = json!("all");
    let delivered = deliver(config.clone(), NDJSON, &body)
        .await
        .expect("a value inside one record can be rewritten");
    assert_eq!(
        delivered,
        body.replace(SSN, "[REDACTED:pii:ssn]"),
        "only the value changes"
    );

    // The raw rewrite cannot reach a value split over two records.
    let split = ndjson(&HALVES.map(ollama_chat));
    assert_eq!(
        deliver(config, NDJSON, &split).await,
        Err("pii:ssn".to_string())
    );
}

#[tokio::test]
async fn an_unreadable_record_stream_is_reported_or_refused() {
    let whole = ollama_chat("fine");
    for (label, body, reason) in [
        (
            "the last record is cut short",
            format!("{whole}\n{{\"message\": {{\"role\": \"assi"),
            "invalid_json",
        ),
        (
            "a record repeats a member name",
            format!("{whole}\n{{\"response\": \"one\", \"response\": \"two\"}}\n"),
            "ambiguous_json_document",
        ),
        (
            "no record is a completion",
            "{\"level\": \"info\"}\n{\"level\": \"warn\"}\n".to_string(),
            "unsupported_response_content_type",
        ),
        (
            "a fragment is not text",
            format!("{whole}\n{{\"message\": {{\"role\": \"assistant\", \"content\": 7}}}}\n"),
            "uninspectable_stream",
        ),
    ] {
        for action in ["reject", "redact"] {
            assert_eq!(
                deliver(guard(action), NDJSON, &body).await,
                Err(reason.to_string()),
                "{label} under {action}"
            );
        }
        let (delivered, ctx) = deliver_with_context(guard("warn"), NDJSON, &body).await;
        assert_eq!(delivered, Ok(body), "{label} under warn");
        assert_eq!(
            ctx.metadata
                .get("ai_response_guard_warning")
                .map(String::as_str),
            Some(reason),
            "{label} under warn"
        );
    }
}

#[tokio::test]
async fn completion_length_counts_the_assembled_text_of_a_stream() {
    let config = json!({"max_completion_length": 6, "action": "reject"});
    let long = [ollama_chat("abcd"), ollama_chat("efgh")];
    let short = [ollama_chat("abc"), ollama_chat("def")];
    assert!(
        deliver(config.clone(), NDJSON, &ndjson(&long))
            .await
            .is_err()
    );
    assert!(
        deliver(config.clone(), NDJSON, &ndjson(&short))
            .await
            .is_ok()
    );

    let long = json!([gemini_frame("abcd"), gemini_frame("efgh")]).to_string();
    let short = json!([gemini_frame("abc"), gemini_frame("def")]).to_string();
    assert!(deliver(config.clone(), JSON, &long).await.is_err());
    assert!(deliver(config, JSON, &short).await.is_ok());
}

// ─── Server-sent events ──────────────────────────────────────────────

/// An event that repeats finished output beside the fragments it was streamed
/// in is rewritten like the fragments are.
#[tokio::test]
async fn output_repeated_whole_by_an_event_is_redacted_with_its_fragments() {
    let secret = format!("ssn {SSN}");
    let arguments = json!({"note": secret}).to_string();
    let message = json!({
        "type": "message",
        "role": "assistant",
        "content": [{"type": "output_text", "text": secret}]
    });
    let call = json!({"type": "function_call", "name": "lookup", "arguments": arguments});
    let streams = [
        (
            "openai responses text",
            sse(&[
                json!({"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": secret}),
                json!({"type": "response.output_text.done", "output_index": 0, "content_index": 0, "text": secret}),
                json!({"type": "response.content_part.done", "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": secret}}),
                json!({"type": "response.output_item.done", "output_index": 0, "item": message}),
                json!({"type": "response.completed", "response": {"object": "response", "output": [message]}}),
            ]),
        ),
        (
            "openai responses function call",
            sse(&[
                json!({"type": "response.function_call_arguments.delta", "output_index": 0, "delta": arguments}),
                json!({"type": "response.function_call_arguments.done", "output_index": 0, "arguments": arguments}),
                json!({"type": "response.output_item.done", "output_index": 0, "item": call}),
                json!({"type": "response.completed", "response": {"object": "response", "output": [call]}}),
            ]),
        ),
        (
            "cohere v1 chat",
            sse(&[
                json!({"event_type": "text-generation", "text": secret}),
                json!({"event_type": "tool-calls-generation", "tool_calls": [{"name": "lookup", "parameters": {"note": secret}}]}),
                json!({"event_type": "stream-end", "response": {
                    "text": secret,
                    "chat_history": [{"role": "CHATBOT", "message": secret}]
                }}),
            ]),
        ),
        (
            "cohere v2 chat",
            sse(&[
                json!({"type": "tool-plan-delta", "delta": {"message": {"tool_plan": secret}}}),
                json!({"type": "tool-call-start", "index": 0, "delta": {"message": {"tool_calls": {
                    "id": "1", "type": "function", "function": {"name": "lookup", "arguments": arguments}
                }}}}),
                json!({"type": "content-start", "index": 0, "delta": {"message": {"content": {"type": "text", "text": secret}}}}),
                json!({"type": "content-delta", "index": 0, "delta": {"message": {"content": {"text": secret}}}}),
            ]),
        ),
        (
            "openai chat message in a chunk",
            sse(&[
                json!({"choices": [{"index": 0, "message": {"role": "assistant", "content": secret}}]}),
            ]),
        ),
    ];
    for (label, body) in streams {
        assert_eq!(
            deliver(guard("reject"), SSE, &body).await,
            Err("pii:ssn".to_string()),
            "{label}"
        );
        let delivered = deliver(guard("redact"), SSE, &body)
            .await
            .unwrap_or_else(|reason| panic!("{label}: refused with {reason}"));
        assert!(!delivered.contains(SSN), "{label}: {delivered}");
        assert_eq!(
            delivered.matches("[REDACTED:pii:ssn]").count(),
            body.matches(SSN).count(),
            "{label}: {delivered}"
        );
    }
}

/// Output items of a Responses API response, with `secret` where a tool call,
/// what the tool returned, or another text beside the answer carries it.
fn output_items(secret: &str) -> Vec<(&'static str, Value)> {
    vec![
        (
            "mcp output, a JSON document in a string",
            json!({"type": "mcp_call", "id": "m", "name": "lookup", "arguments": "{}", "output": json!({"note": secret}).to_string()}),
        ),
        (
            "mcp output, plain text",
            json!({"type": "mcp_call", "id": "m", "name": "lookup", "arguments": "{}", "output": secret}),
        ),
        (
            "mcp error",
            json!({"type": "mcp_call", "id": "m", "name": "lookup", "arguments": "{}", "output": null, "error": {
                "type": "mcp_tool_execution_error",
                "content": [{"type": "text", "text": secret}]
            }}),
        ),
        (
            "code interpreter logs",
            json!({"type": "code_interpreter_call", "id": "c", "code": "print(1)", "outputs": [{"type": "logs", "logs": secret}]}),
        ),
        (
            "file search result",
            json!({"type": "file_search_call", "id": "f", "queries": ["q"], "results": [{"file_id": "f1", "text": secret, "score": 0.5}]}),
        ),
        (
            "shell output",
            json!({"type": "shell_call_output", "call_id": "s", "output": [{"stdout": secret, "stderr": ""}]}),
        ),
        (
            "local shell action",
            json!({"type": "local_shell_call", "call_id": "s", "action": {"type": "exec", "command": ["echo", secret]}}),
        ),
        (
            "patch operation",
            json!({"type": "apply_patch_call", "call_id": "p", "operation": {"type": "update_file", "path": "a", "diff": secret}}),
        ),
        (
            "file search query",
            json!({"type": "file_search_call", "id": "f", "queries": [secret], "results": null}),
        ),
        (
            "image prompt",
            json!({"type": "image_generation_call", "id": "i", "result": "aGk=", "revised_prompt": secret}),
        ),
        (
            "safety check",
            json!({"type": "computer_call", "call_id": "c", "action": {"type": "wait"}, "pending_safety_checks": [
                {"id": "sc", "code": "malicious_instructions", "message": secret}
            ]}),
        ),
        (
            "tools of an mcp server",
            json!({"type": "mcp_list_tools", "id": "l", "server_label": "crm", "tools": [{
                "name": "lookup",
                "description": secret,
                "annotations": {"title": secret, "readOnlyHint": true},
                "input_schema": {"type": "object", "properties": {
                    "description": {"type": "string", "description": secret}
                }}
            }]}),
        ),
        (
            "tools that a search found",
            json!({"type": "tool_search_output", "call_id": "t", "tools": [{
                "type": "namespace",
                "name": "crm",
                "description": secret,
                "tools": [{"type": "function", "name": "lookup", "description": secret}]
            }]}),
        ),
        (
            "cited sources",
            json!({"type": "message", "role": "assistant", "content": [{
                "type": "output_text",
                "text": "ok",
                "annotations": [
                    {"type": "url_citation", "url": "https://example.com", "title": secret},
                    {"type": "file_citation", "file_id": "f", "filename": secret, "index": 0}
                ]
            }]}),
        ),
        (
            "one text in place of the parts",
            json!({"type": "message", "role": "assistant", "content": secret}),
        ),
    ]
}

/// `body` is refused under `action: reject`, and delivered with every occurrence
/// of the value replaced under `action: redact`.
async fn assert_every_occurrence_is_governed(label: &str, content_type: &str, body: &str) {
    assert_eq!(
        deliver(guard("reject"), content_type, body).await,
        Err("pii:ssn".to_string()),
        "{label}: {body}"
    );
    let delivered = deliver(guard("redact"), content_type, body)
        .await
        .unwrap_or_else(|reason| panic!("{label}: refused with {reason}: {body}"));
    assert!(!delivered.contains(SSN), "{label}: {delivered}");
    assert_eq!(
        delivered.matches("[REDACTED:pii:ssn]").count(),
        body.matches(SSN).count(),
        "{label}: {delivered}"
    );
}

/// A tool the provider runs returns its result in no fragments: it is in the
/// document, in the event that finishes the item, and in the closing event. So
/// are the other texts of an item beside the answer.
#[tokio::test]
async fn texts_of_an_output_item_are_redacted_wherever_they_arrive() {
    let answer = json!({
        "type": "message",
        "role": "assistant",
        "content": [{"type": "output_text", "text": "ok"}]
    });
    for (label, item) in output_items(&format!("ssn {SSN}")) {
        let document = json!({"object": "response", "output": [item, answer]});
        let item_done =
            json!({"type": "response.output_item.done", "output_index": 0, "item": item});
        let completed = json!({"type": "response.completed", "response": document});
        for (content_type, body) in [
            (JSON, document.to_string()),
            (SSE, sse(std::slice::from_ref(&item_done))),
            (SSE, sse(std::slice::from_ref(&completed))),
            (SSE, sse(&[item_done, completed])),
        ] {
            assert_every_occurrence_is_governed(label, content_type, &body).await;
        }
    }
}

/// The source of a citation also has an event of its own, and a failed response
/// has a message in place of an answer.
#[tokio::test]
async fn cited_sources_and_the_reason_of_a_failure_are_redacted() {
    let secret = format!("ssn {SSN}");
    let annotation = json!({"type": "url_citation", "url": "https://example.com", "title": secret});
    let failed = json!({
        "object": "response",
        "status": "failed",
        "error": {"code": "server_error", "message": secret},
        "output": []
    });
    for (label, content_type, body) in [
        ("failed response", JSON, failed.to_string()),
        (
            "response.failed",
            SSE,
            sse(&[json!({"type": "response.failed", "response": failed})]),
        ),
        (
            "error event",
            SSE,
            sse(&[
                json!({"type": "error", "code": "server_error", "message": secret, "param": null}),
            ]),
        ),
        (
            "response.output_text.annotation.added",
            SSE,
            sse(&[json!({
                "type": "response.output_text.annotation.added",
                "output_index": 0,
                "content_index": 0,
                "annotation_index": 0,
                "annotation": annotation
            })]),
        ),
        (
            "response.content_part.done",
            SSE,
            sse(&[json!({
                "type": "response.content_part.done",
                "output_index": 0,
                "content_index": 0,
                "part": {"type": "output_text", "text": "ok", "annotations": [annotation]}
            })]),
        ),
    ] {
        assert_every_occurrence_is_governed(label, content_type, &body).await;
    }
}

/// Nothing runs a tool result, so a match in one of its numbers is rewritten
/// like any other text. Tool input keeps its rule: it is refused, because the
/// rewritten document could not be run.
#[tokio::test]
async fn a_number_in_a_tool_result_is_redacted_and_one_in_tool_input_is_refused() {
    let config = json!({
        "custom_pii_patterns": [{"name": "account", "regex": "\\b\\d{10}\\b"}],
        "action": "redact"
    });
    let document = |arguments: &str, output: &str| {
        json!({"object": "response", "output": [{
            "type": "mcp_call", "id": "m", "name": "lookup", "arguments": arguments, "output": output
        }]})
        .to_string()
    };

    let number = json!({"account": 4_015_550_123_u64}).to_string();
    let delivered = deliver(config.clone(), JSON, &document("{}", &number))
        .await
        .expect("a tool result is redacted");
    assert!(!delivered.contains("4015550123"), "{delivered}");
    assert!(delivered.contains("[REDACTED:pii:account]"), "{delivered}");

    assert!(
        deliver(config, JSON, &document(&number, "ok"))
            .await
            .is_err()
    );
}

/// Identifiers and encoded media in a tool result are not text: a match there
/// would refuse or damage a response that shows a client nothing.
#[tokio::test]
async fn identifiers_and_encoded_media_in_a_tool_result_are_left_alone() {
    let body = json!({"object": "response", "output": [
        {"type": "image_generation_call", "id": "i", "status": "completed", "result": SSN},
        {"type": "computer_call_output", "call_id": SSN, "output": {
            "type": "computer_screenshot", "file_id": SSN, "image_url": SSN
        }},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok", "annotations": [
            {"type": "file_citation", "file_id": SSN, "filename": "a.txt", "index": 0}
        ]}]}
    ]})
    .to_string();
    for action in ["reject", "redact"] {
        assert_eq!(
            deliver(guard(action), JSON, &body).await,
            Ok(body.clone()),
            "{action}"
        );
    }
}

/// Responses of the providers that answer in blocks or parts: `answer`, and
/// `secret` in what a tool that the provider ran returned.
fn answers_with_a_tool_result(answer: &str, secret: &str) -> Vec<(&'static str, Value)> {
    let document = json!({"note": secret}).to_string();
    let anthropic = |block: Value| {
        json!({
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": answer}, block]
        })
    };
    let converse = |block: Value| {
        json!({
            "output": {"message": {"role": "assistant", "content": [{"text": answer}, block]}},
            "stopReason": "end_turn"
        })
    };
    let gemini = |part: Value| {
        json!({"candidates": [{
            "index": 0,
            "content": {"role": "model", "parts": [{"text": answer}, part]}
        }]})
    };
    vec![
        (
            "mcp_tool_result, plain text",
            anthropic(
                json!({"type": "mcp_tool_result", "tool_use_id": "m", "is_error": false, "content": [{"type": "text", "text": secret}]}),
            ),
        ),
        (
            "mcp_tool_result, a JSON document in a string",
            anthropic(
                json!({"type": "mcp_tool_result", "tool_use_id": "m", "is_error": false, "content": [{"type": "text", "text": document}]}),
            ),
        ),
        (
            "code_execution_tool_result",
            anthropic(
                json!({"type": "code_execution_tool_result", "tool_use_id": "s", "content": {
                    "type": "code_execution_result", "stdout": secret, "stderr": secret, "return_code": 0, "content": []
                }}),
            ),
        ),
        (
            "web_search_tool_result",
            anthropic(
                json!({"type": "web_search_tool_result", "tool_use_id": "s", "content": [{
                    "type": "web_search_result", "url": "https://example.com", "title": secret, "encrypted_content": "c2VjcmV0"
                }]}),
            ),
        ),
        (
            "web_fetch_tool_result",
            anthropic(
                json!({"type": "web_fetch_tool_result", "tool_use_id": "s", "content": {
                    "type": "web_fetch_result", "url": "https://example.com", "content": {
                        "type": "document", "title": secret, "source": {"type": "text", "media_type": "text/plain", "data": secret}
                    }
                }}),
            ),
        ),
        (
            "toolResult, text",
            converse(json!({"toolResult": {"toolUseId": "t", "content": [{"text": secret}]}})),
        ),
        (
            "toolResult, json",
            converse(
                json!({"toolResult": {"toolUseId": "t", "content": [{"json": {"rows": [secret]}}]}}),
            ),
        ),
        (
            "codeExecutionResult",
            gemini(json!({"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": secret}})),
        ),
        (
            "executableCode",
            gemini(json!({"executableCode": {"language": "PYTHON", "code": secret}})),
        ),
        (
            "functionResponse",
            gemini(
                json!({"functionResponse": {"name": "find", "response": {"rows": [{"note": secret}, document]}}}),
            ),
        ),
        (
            "toolResponse",
            gemini(
                json!({"toolResponse": {"id": "t", "toolType": "GOOGLE_SEARCH_WEB", "response": {"note": secret}}}),
            ),
        ),
        (
            "toolCall",
            gemini(
                json!({"toolCall": {"id": "t", "toolType": "GOOGLE_SEARCH_WEB", "args": {"queries": [secret]}}}),
            ),
        ),
        (
            "codeExecutionResult, one part without a list",
            gemini_with_a_single_part(
                answer,
                json!({"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": secret}}),
            ),
        ),
    ]
}

#[tokio::test]
async fn tool_results_in_content_blocks_are_redacted() {
    for (label, body) in answers_with_a_tool_result("ok", &format!("ssn {SSN}")) {
        assert_every_occurrence_is_governed(label, JSON, &body.to_string()).await;
    }
}

/// An Anthropic answer whose text block has `citations`.
fn anthropic_with_citations(answer: &str, citations: Value) -> Value {
    json!({
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": answer, "citations": citations}]
    })
}

/// A citation repeats a passage of its source, and names the source.
#[tokio::test]
async fn the_citations_of_an_anthropic_answer_are_redacted() {
    let secret = format!("ssn {SSN}");
    let body = anthropic_with_citations(
        "ok",
        json!([
            {"type": "char_location", "cited_text": secret, "document_index": 0,
                "document_title": secret, "start_char_index": 0, "end_char_index": 15},
            {"type": "web_search_result_location", "cited_text": secret, "title": secret,
                "url": "https://example.com", "encrypted_index": "c2VjcmV0"},
            {"type": "search_result_location", "cited_text": secret, "title": null,
                "source": secret, "search_result_index": 0, "start_block_index": 0, "end_block_index": 1}
        ]),
    )
    .to_string();
    assert_every_occurrence_is_governed("citations", JSON, &body).await;
}

/// The link and the opaque references of a citation are no text, and Anthropic
/// takes them back unchanged only.
#[tokio::test]
async fn the_references_of_a_citation_are_left_alone() {
    let link = format!("https://example.com/{SSN}");
    let body = anthropic_with_citations(
        "ok",
        json!([
            {"type": "page_location", "cited_text": "a line", "document_index": 0,
                "document_title": null, "file_id": SSN, "start_page_number": 1, "end_page_number": 2},
            {"type": "web_search_result_location", "cited_text": "a line", "title": null,
                "url": link, "encrypted_index": SSN}
        ]),
    )
    .to_string();
    for action in ["reject", "redact"] {
        assert_eq!(
            deliver(guard(action), JSON, &body).await,
            Ok(body.clone()),
            "{action}"
        );
    }
}

/// A Bedrock Converse answer, some parts of which cite a source.
fn converse_with(blocks: Value) -> String {
    json!({
        "output": {"message": {"role": "assistant", "content": blocks}},
        "stopReason": "end_turn"
    })
    .to_string()
}

#[tokio::test]
async fn the_cited_parts_and_the_sources_of_a_converse_answer_are_redacted() {
    let secret = format!("ssn {SSN}");
    let body = converse_with(json!([
        {"text": "ok"},
        {"citationsContent": {
            "content": [{"text": "ok"}, {"text": secret}],
            "citations": [
                {"title": secret, "source": secret, "sourceContent": [{"text": "ok"}, {"text": secret}],
                    "location": {"documentChar": {"documentIndex": 0, "start": 0, "end": 15}}},
                {"title": "a page", "location": {"web": {"url": "https://example.com"}}}
            ]
        }},
        {"text": secret, "citationsContent": {"content": [{"text": secret}]}}
    ]));
    assert_every_occurrence_is_governed("converse", JSON, &body).await;
}

/// A link is no text.
#[tokio::test]
async fn the_link_of_a_converse_citation_is_left_alone() {
    let body = converse_with(json!([{"citationsContent": {
        "content": [{"text": "ok"}],
        "citations": [{"title": "a page", "location": {"web": {"url": format!("https://example.com/{SSN}")}}}]
    }}]));
    for action in ["reject", "redact"] {
        assert_eq!(
            deliver(guard(action), JSON, &body).await,
            Ok(body.clone()),
            "{action}"
        );
    }
}

/// A client shows the plain and the cited parts of an answer as one text, so a
/// value can be split where the answer cites. No part can be rewritten alone.
#[tokio::test]
async fn a_value_split_across_the_cited_parts_of_an_answer_is_refused() {
    let [first, second] = HALVES;
    let cited = |parts: Value| json!({"citationsContent": {"content": parts, "citations": []}});
    for blocks in [
        json!([{"text": first}, cited(json!([{"text": second}]))]),
        json!([{"text": first}, {"text": null, "citationsContent": {"content": [{"text": second}]}}]),
        json!([cited(json!([{"text": first}])), {"text": second}]),
        json!([cited(json!([{"text": first}, {"text": second}]))]),
        json!([
            cited(json!([{"text": first}])),
            cited(json!([{"text": second}]))
        ]),
    ] {
        let body = converse_with(blocks);
        for action in ["reject", "redact"] {
            let delivered = deliver(guard(action), JSON, &body).await;
            assert_eq!(delivered, Err("pii:ssn".to_string()), "{action}: {body}");
        }
    }
}

#[tokio::test]
async fn completion_length_counts_the_cited_parts_of_a_converse_answer() {
    let config = json!({"max_completion_length": 6, "action": "reject"});
    for (cited, within) in [("ort", true), ("ort answer", false)] {
        let body = converse_with(json!([{"text": "sh"}, {"citationsContent": {
            "content": [{"text": cited}],
            "citations": [{"title": "a long title", "sourceContent": [{"text": "a long passage"}]}]
        }}]));
        assert_eq!(
            deliver(config.clone(), JSON, &body).await.is_ok(),
            within,
            "{body}"
        );
    }
}

/// Every member of a Gemini candidate that names a source, with `text` in each
/// text and `opaque` in each link and identifier.
fn gemini_sources(text: &str, opaque: &str) -> Value {
    json!({
        "groundingMetadata": {
            "webSearchQueries": [text],
            "imageSearchQueries": [text],
            "retrievalQueries": [text],
            "groundingChunks": [
                {"web": {"uri": opaque, "title": text, "domain": opaque}},
                {"image": {"sourceUri": opaque, "imageUri": opaque, "title": text, "domain": opaque}},
                {"retrievedContext": {
                    "uri": opaque, "title": text, "text": text, "documentName": opaque,
                    "fileSearchStore": opaque, "ragChunk": {"text": text},
                    "customMetadata": [{"key": opaque, "stringValue": text}]
                }},
                {"maps": {"uri": opaque, "title": text, "text": text, "placeId": opaque, "placeAnswerSources": {
                    "reviewSnippets": [{"reviewId": opaque, "googleMapsUri": opaque, "title": text}]
                }}}
            ],
            "groundingSupports": [
                {"segment": {"endIndex": 2, "text": text}, "groundingChunkIndices": [0], "confidenceScores": [0.9]}
            ],
            "googleMapsWidgetContextToken": opaque,
            "searchEntryPoint": {
                "renderedContent": format!("<style>.chip {{ }}</style><a class=\"chip\" href=\"{opaque}\">{text}</a>"),
                "sdkBlob": opaque
            }
        },
        "citationMetadata": {
            "citationSources": [{"startIndex": 0, "uri": opaque, "license": opaque}],
            "citations": [{"title": text, "uri": opaque, "license": opaque}]
        }
    })
}

/// A Gemini answer with `sources`, as a document and in both framings of a
/// stream, where the sources are in the last frame.
fn gemini_answers_from(sources: &Value) -> [(&'static str, String); 3] {
    let content = json!({"role": "model", "parts": [{"text": "ok"}]});
    let mut candidate = json!({"index": 0, "content": content, "finishReason": "STOP"});
    candidate
        .as_object_mut()
        .unwrap()
        .extend(sources.as_object().unwrap().clone());
    let frames = [
        json!({"candidates": [{"index": 0, "content": content}]}),
        json!({"candidates": [candidate]}),
    ];
    [
        (JSON, frames[1].to_string()),
        (SSE, sse(&frames)),
        (JSON, json!(frames).to_string()),
    ]
}

#[tokio::test]
async fn the_sources_of_a_gemini_answer_are_redacted() {
    let mut sources = gemini_sources(&format!("ssn {SSN}"), "https://example.com");
    let entry_point = sources["groundingMetadata"]["searchEntryPoint"].take();
    for (content_type, body) in gemini_answers_from(&sources) {
        assert_every_occurrence_is_governed("gemini sources", content_type, &body).await;
    }

    // HTML is not rewritten. A match in what it shows empties it.
    let answers = |entry_point: &Value| {
        gemini_answers_from(&json!({"groundingMetadata": {"searchEntryPoint": entry_point}}))
    };
    let mut emptied = entry_point.clone();
    emptied["renderedContent"] = json!("");
    for ((content_type, body), (_, expected)) in answers(&entry_point).iter().zip(answers(&emptied))
    {
        assert_eq!(
            deliver(guard("reject"), content_type, body).await,
            Err("pii:ssn".to_string()),
            "{content_type}"
        );
        assert_eq!(
            deliver(guard("redact"), content_type, body).await,
            Ok(expected),
            "{content_type}"
        );
    }
}

/// Search suggestions are emptied for the match itself: a placeholder is neither
/// built for them nor compared with them.
#[tokio::test]
async fn search_suggestions_that_match_are_emptied() {
    let answers = |markup: &str| {
        let rendered = json!({"searchEntryPoint": {"renderedContent": markup}});
        gemini_answers_from(&json!({"groundingMetadata": rendered}))
    };
    let redact = |scan: &str, phrase: &str, placeholder: &str| {
        json!({
            "blocked_phrases": [phrase],
            "action": "redact",
            "scan_fields": scan,
            "redaction_placeholder": placeholder
        })
    };
    let default = "[REDACTED:{type}]";
    let many = format!("<b>{}</b>", "x".repeat(5000));
    for (markup, config) in [
        // The placeholders for these matches are longer than an answer may grow.
        (many.as_str(), redact("content", "x", default)),
        // The match and its placeholder are the same text.
        ("<b>0</b>", redact("content", "0", "0")),
        ("<b>A &amp; B</b>", redact("content", "A & B", default)),
    ] {
        for ((content_type, body), (_, emptied)) in answers(markup).iter().zip(answers("")) {
            let delivered = deliver(config.clone(), content_type, body).await;
            assert_eq!(delivered, Ok(emptied), "{content_type} {config}");
        }
    }

    // The frames of a stream are put together for `scan_fields: all` too. A
    // document is not: it is read as HTML, so it does not match.
    let shown = "<b>A &amp; B</b>";
    let [document, events, frames] = answers(shown);
    let [_, emptied_events, emptied_frames] = answers("");
    for ((content_type, body), (_, expected)) in [
        (&document, &document),
        (&events, &emptied_events),
        (&frames, &emptied_frames),
    ] {
        let config = redact("all", "A & B", default);
        let delivered = deliver(config, content_type, body).await;
        assert_eq!(delivered.as_ref(), Ok(expected), "{content_type}");
    }
}

#[tokio::test]
async fn the_links_and_identifiers_of_gemini_sources_are_left_alone() {
    let sources = gemini_sources("a page", &format!("https://example.com/{SSN}"));
    for (content_type, body) in gemini_answers_from(&sources) {
        for action in ["reject", "redact"] {
            assert_eq!(
                deliver(guard(action), content_type, &body).await,
                Ok(body.clone()),
                "{action} as {content_type}"
            );
        }
    }
}

#[tokio::test]
async fn completion_length_leaves_the_sources_of_a_gemini_answer_out() {
    let config = json!({"max_completion_length": 6, "action": "reject"});
    for (content_type, body) in gemini_answers_from(&gemini_sources("a long text", "x")) {
        assert_eq!(
            deliver(config.clone(), content_type, &body).await,
            Ok(body.clone()),
            "{content_type}"
        );
    }
}

/// Google writes the search suggestions as a page with drawings and long links.
/// The numbers in them are no telephone or card numbers.
#[tokio::test]
async fn the_markup_of_search_suggestions_matches_no_built_in_pattern() {
    let markup = concat!(
        "<style>\n.container { border-radius: 8px; box-shadow: 0px 0px 0px 1px #0000000f; }\n",
        "@media (prefers-color-scheme: dark) { .chip { color: #1f1f1f; } }\n</style>\n",
        "<div class=\"container\">\n  <div class=\"headline\">\n",
        "    <svg class=\"logo\" width=\"18\" height=\"18\" viewBox=\"9 9 35 35\" xmlns=\"http://www.w3.org/2000/svg\">\n",
        "      <path fill-rule=\"evenodd\" d=\"M41.1234 27.5678C41.1234 25.4321 41.8765 24.2109 42.1010 23.2020",
        "H26.3030V30.4040H35.5050C35.6060 32.7070 33.8080 34.9090 32.1111 35.2222V39.3333H37.4444Z\" fill=\"#4285F4\"/>\n",
        "    </svg>\n    <div class=\"gradient-container\"><div class=\"gradient\"></div></div>\n  </div>\n",
        "  <div class=\"carousel\">\n",
        "    <a class=\"chip\" href=\"https://vertexaisearch.cloud.google.com/grounding-api-redirect/",
        "AbF9wXE4155550123456789012345678901234\">weather in Paris</a>\n  </div>\n</div>\n"
    );
    let sources = json!({"groundingMetadata": {"searchEntryPoint": {"renderedContent": markup}}});
    let config = |action: &str| {
        json!({
            "pii_patterns": ["ssn", "credit_card", "email", "phone_us", "api_key", "aws_key", "ip_address", "iban"],
            "action": action
        })
    };
    for (content_type, body) in gemini_answers_from(&sources) {
        for action in ["reject", "redact"] {
            assert_eq!(
                deliver(config(action), content_type, &body).await,
                Ok(body.clone()),
                "{action} as {content_type}"
            );
        }
    }
}

/// Answers in which one tool that the provider ran returned `parts` as a list.
fn answers_with_result_parts(parts: &Value) -> Vec<(&'static str, &'static str, String)> {
    let anthropic = |block: Value| {
        json!({
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "ok"}, block]
        })
        .to_string()
    };
    let converse = |content: Value| {
        json!({
            "output": {"message": {"role": "assistant", "content": [
                {"text": "ok"},
                {"toolResult": {"toolUseId": "t", "content": content}}
            ]}},
            "stopReason": "end_turn"
        })
        .to_string()
    };
    let item = json!({
        "type": "mcp_call",
        "id": "m",
        "name": "find",
        "arguments": "{}",
        "output": null,
        "error": {"type": "mcp_tool_execution_error", "content": parts}
    });
    let response = json!({"object": "response", "output": [item]});
    vec![
        (
            "mcp_tool_result",
            JSON,
            anthropic(
                json!({"type": "mcp_tool_result", "tool_use_id": "m", "is_error": false, "content": parts}),
            ),
        ),
        (
            "a document in a web_fetch_tool_result",
            JSON,
            anthropic(
                json!({"type": "web_fetch_tool_result", "tool_use_id": "s", "content": {
                    "type": "web_fetch_result", "url": "https://example.com", "content": {
                        "type": "document", "source": {"type": "content", "content": parts}
                    }
                }}),
            ),
        ),
        ("toolResult", JSON, converse(parts.clone())),
        (
            "a document in a toolResult",
            JSON,
            converse(json!([
                {"document": {"format": "txt", "name": "page", "source": {"content": parts}}}
            ])),
        ),
        (
            "a search result in a toolResult",
            JSON,
            converse(json!([
                {"searchResult": {"source": "https://example.com", "title": "page", "content": parts}}
            ])),
        ),
        ("Responses API document", JSON, response.to_string()),
        (
            "response.output_item.done",
            SSE,
            sse(&[json!({"type": "response.output_item.done", "output_index": 0, "item": item})]),
        ),
        (
            "response.completed",
            SSE,
            sse(&[json!({"type": "response.completed", "response": response})]),
        ),
    ]
}

/// The adjacent text parts of one tool result are one text, like those of an
/// answer. No single part holds the value, so `redact` refuses the response.
#[tokio::test]
async fn a_value_split_across_the_parts_of_a_tool_result_is_refused() {
    let typed = |text: &str| json!({"type": "text", "text": text});
    let untyped = |text: &str| json!({"text": text});
    for parts in [
        json!([typed(HALVES[0]), typed(HALVES[1])]),
        json!([untyped(HALVES[0]), untyped(HALVES[1])]),
        // One JSON document, in which only the decoded string holds the value.
        json!([typed(r#"{"note":"ssn 123\u002d"#), typed(r#"45-6789"}"#)]),
    ] {
        for (label, content_type, body) in answers_with_result_parts(&parts) {
            for action in ["reject", "redact"] {
                assert_eq!(
                    deliver(guard(action), content_type, &body).await,
                    Err("pii:ssn".to_string()),
                    "{label} under {action}: {body}"
                );
            }
        }
    }
}

/// A value that lies in one of two adjacent parts is still redacted in place.
#[tokio::test]
async fn a_value_in_one_part_of_a_tool_result_is_redacted() {
    let parts = json!([
        {"type": "text", "text": format!("ssn {SSN}")},
        {"type": "text", "text": "and more"}
    ]);
    for (label, content_type, body) in answers_with_result_parts(&parts) {
        assert_every_occurrence_is_governed(label, content_type, &body).await;
    }
}

/// A part of another kind separates two texts, and so does the end of a result.
/// The records in the tool's own JSON are no parts.
#[tokio::test]
async fn texts_that_are_not_adjacent_parts_of_one_tool_result_are_not_joined() {
    let [first, second] = HALVES.map(|text| json!({"type": "text", "text": text}));
    let image = json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGk="}});
    let mut answers = answers_with_result_parts(&json!([first, image, second]));

    let anthropic = |part: &Value| json!({"type": "mcp_tool_result", "tool_use_id": "m", "is_error": false, "content": [part]});
    let converse = |part: &Value| json!({"toolResult": {"toolUseId": "t", "content": [part]}});
    let hit = |id: &str, text: &str| json!({"file_id": id, "text": text, "score": 0.5});
    let list = json!([{"text": HALVES[0]}, {"text": HALVES[1]}]);
    let typed_records = json!({"type": "table", "json": list, "rows": list});
    let records = json!({"rows": list});
    let own_json = |content: Value| {
        json!({"output": {"message": {"role": "assistant", "content": [
            {"toolResult": {"toolUseId": "t", "content": [content]}}
        ]}}})
        .to_string()
    };
    answers.extend([
        (
            "two mcp_tool_result blocks",
            JSON,
            json!({"type": "message", "role": "assistant", "content": [anthropic(&first), anthropic(&second)]})
                .to_string(),
        ),
        (
            "two toolResult blocks",
            JSON,
            json!({"output": {"message": {"role": "assistant", "content": [converse(&first), converse(&second)]}}})
                .to_string(),
        ),
        (
            "two records in the wrapped JSON of a tool",
            JSON,
            own_json(json!({"json": records})),
        ),
        (
            "two records in the JSON of a tool that has a type",
            JSON,
            own_json(typed_records),
        ),
        (
            "two records in the JSON of a tool",
            JSON,
            own_json(records),
        ),
        (
            "two hits of a file search",
            JSON,
            json!({"object": "response", "output": [{
                "type": "file_search_call",
                "id": "f",
                "queries": ["q"],
                "results": [hit("a", HALVES[0]), hit("b", HALVES[1])]
            }]})
            .to_string(),
        ),
    ]);
    for (label, content_type, body) in answers {
        for action in ["reject", "redact"] {
            assert_eq!(
                deliver(guard(action), content_type, &body).await,
                Ok(body.clone()),
                "{label} under {action}"
            );
        }
    }
}

/// The stream reassembler reads no tool result, so a stream that holds one is
/// refused, also when a part has it beside its text.
#[tokio::test]
async fn a_tool_result_in_a_streamed_part_is_refused() {
    let result = json!({"outcome": "OUTCOME_OK", "output": format!("ssn {SSN}")});
    for part in [
        json!({"codeExecutionResult": result}),
        json!({"text": "ok", "codeExecutionResult": result}),
    ] {
        let body = sse(&[json!({"candidates": [{
            "index": 0, "content": {"role": "model", "parts": [part]}
        }]})]);
        for action in ["reject", "redact"] {
            assert_eq!(
                deliver(guard(action), SSE, &body).await,
                Err("uninspectable_sse".to_string()),
                "{action}: {body}"
            );
        }
    }
}

/// Identifiers, ciphertext and encoded media carry no text, and a client must
/// send some of them back unchanged.
#[tokio::test]
async fn identifiers_and_encoded_data_in_a_content_block_are_left_alone() {
    let body = json!({"type": "message", "role": "assistant", "content": [
        {"type": "text", "text": "ok"},
        {"type": "mcp_tool_result", "tool_use_id": SSN, "is_error": false, "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": SSN}}
        ]},
        {"type": "web_search_tool_result", "tool_use_id": SSN, "content": [
            {"type": "web_search_result", "url": "https://example.com", "title": "a page", "encrypted_content": SSN}
        ]},
        {"type": "web_fetch_tool_result", "tool_use_id": SSN, "content": {
            "type": "web_fetch_result", "url": "https://example.com", "content": {
                "type": "document",
                "source": {"type": "base64", "media_type": "application/pdf", "data": SSN}
            }
        }},
        {"type": "code_execution_tool_result", "tool_use_id": SSN, "content": {
            "type": "code_execution_result", "stdout": "", "stderr": "", "return_code": 0,
            "content": [{"type": "code_execution_output", "file_id": SSN}]
        }}
    ]})
    .to_string();
    for action in ["reject", "redact"] {
        assert_eq!(
            deliver(guard(action), JSON, &body).await,
            Ok(body.clone()),
            "{action}"
        );
    }
}

#[tokio::test]
async fn completion_length_leaves_tool_results_in_content_blocks_out() {
    let config = json!({"max_completion_length": 6, "action": "reject"});
    for (answer, within) in [("short", true), ("too long", false)] {
        for (label, body) in answers_with_a_tool_result(answer, "a long tool result") {
            assert_eq!(
                deliver(config.clone(), JSON, &body.to_string())
                    .await
                    .is_ok(),
                within,
                "{label}: {answer}"
            );
        }
    }
}

/// The passage that a citation repeats comes from its source.
#[tokio::test]
async fn completion_length_leaves_citations_out() {
    let config = json!({"max_completion_length": 6, "action": "reject"});
    for (answer, within) in [("short", true), ("too long", false)] {
        let body = anthropic_with_citations(
            answer,
            json!([{"type": "char_location", "cited_text": "a long passage", "document_title": "a long title"}]),
        )
        .to_string();
        assert_eq!(
            deliver(config.clone(), JSON, &body).await.is_ok(),
            within,
            "{answer}"
        );
    }
}

/// `max_completion_length` limits what the model wrote. A tool result, a tool
/// description and the title of a source are not part of it, although they are
/// scanned.
#[tokio::test]
async fn completion_length_leaves_the_texts_beside_the_answer_out() {
    let config = json!({"max_completion_length": 6, "action": "reject"});
    let response = |answer: &str| {
        json!({"object": "response", "output": [
            {"type": "mcp_call", "id": "m", "name": "find", "arguments": "{}", "output": "a long tool result"},
            {"type": "mcp_list_tools", "id": "l", "tools": [{"name": "find", "description": "a long tool description"}]},
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": answer, "annotations": [
                {"type": "url_citation", "url": "https://example.com", "title": "the long title of a page"}
            ]}]}
        ]})
    };
    for (answer, within) in [("short", true), ("too long", false)] {
        let document = response(answer);
        let event = json!({"type": "response.completed", "response": document});
        for (content_type, body) in [(JSON, document.to_string()), (SSE, sse(&[event]))] {
            assert_eq!(
                deliver(config.clone(), content_type, &body).await.is_ok(),
                within,
                "{content_type}: {body}"
            );
        }
        // The same stream as one JSON record per event.
        let records = [
            json!({"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": answer}),
            json!({"type": "response.output_text.annotation.added", "output_index": 0, "content_index": 0, "annotation_index": 0,
                "annotation": {"type": "url_citation", "url": "https://example.com", "title": "the long title of a page"}}),
        ];
        let body: String = records.iter().map(|record| format!("{record}\n")).collect();
        assert_eq!(
            deliver(config.clone(), "application/x-ndjson", &body)
                .await
                .is_ok(),
            within,
            "{body}"
        );
    }
}

/// A pattern may match the placeholder that stands for its own matches. The
/// placeholder is not redacted once more.
#[tokio::test]
async fn a_placeholder_is_not_redacted_again() {
    let config = json!({
        "blocked_patterns": [{"name": "draft", "regex": "draft"}],
        "action": "redact"
    });
    for text in [
        "a draft",
        "{\"note\":\"a draft\"}",
        // A member name is rewritten after the values are.
        "{\"draft\":\"a draft\",\"other\":\"draft draft\"}",
    ] {
        let body = json!({"object": "response", "output": [
            {"type": "image_generation_call", "id": "i", "result": "aGk=", "revised_prompt": text},
            {"type": "mcp_call", "id": "m", "name": "find", "arguments": "{}", "output": text}
        ]})
        .to_string();
        assert_eq!(
            deliver(config.clone(), JSON, &body).await,
            Ok(body.replace("draft", "[REDACTED:draft]")),
            "{text}"
        );
    }
}

/// Backends that serialize every member of a delta send `function_call: null`
/// on ordinary text chunks.
#[tokio::test]
async fn an_explicit_null_function_call_does_not_make_a_stream_unreadable() {
    let body = sse(&[
        json!({"choices": [{"index": 0, "delta": {"content": "Hi", "function_call": null, "tool_calls": null}}]}),
        json!({"choices": [{"index": 0, "delta": {"content": " there", "function_call": null}}]}),
    ]);
    assert_eq!(deliver(guard("reject"), SSE, &body).await, Ok(body.clone()));
}

// ─── Completions this guard cannot read ──────────────────────────────

#[tokio::test]
async fn a_completion_whose_text_is_in_an_unknown_shape_is_not_reported_clean() {
    let unread = json!({"id": "p", "status": "succeeded", "output": ["Hello", " there"]});
    for (content_type, body) in [
        (JSON, unread.to_string()),
        (SSE, sse(std::slice::from_ref(&unread))),
    ] {
        for action in ["reject", "redact"] {
            assert_eq!(
                deliver(guard(action), content_type, &body).await,
                Err("unrecognized_completion_shape".to_string()),
                "{content_type} under {action}"
            );
        }
        let (delivered, ctx) = deliver_with_context(guard("warn"), content_type, &body).await;
        assert_eq!(delivered, Ok(body), "{content_type}");
        assert_eq!(
            ctx.metadata
                .get("ai_response_guard_warning")
                .map(String::as_str),
            Some("unrecognized_completion_shape"),
            "{content_type}"
        );
    }

    // Completions that hold no text at all, and documents that are not
    // completions, stay out of it.
    for clean in [
        json!({"candidates": [{"finishReason": "SAFETY", "index": 0}]}),
        json!({"choices": [{"index": 0, "message": {"role": "assistant", "content": null}}]}),
        json!({"message": "not found"}),
        json!({"items": [{"text": "a note"}]}),
    ] {
        let body = clean.to_string();
        assert_eq!(
            deliver(guard("reject"), JSON, &body).await,
            Ok(body.clone())
        );
    }
}
