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

/// Answer text that neither plugin catches.
const ANSWER: &str = "Here is what I found.";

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

/// A shape that both plugins read.
fn read_by_both(name: &'static str, body: Value) -> ResponseShape {
    ResponseShape {
        name,
        body,
        semantic_firewall: Coverage::Extracts,
        response_guard: Coverage::Extracts,
    }
}

/// An OpenAI-compatible response whose assistant message has an unremarkable
/// answer and `extra` beside it. The answer matters: with it the response is not
/// empty to a plugin that does not know the other field.
fn chat_message_with(extra: Value) -> Value {
    let mut message = json!({"role": "assistant", "content": ANSWER});
    for (name, value) in extra.as_object().expect("an object") {
        message[name] = value.clone();
    }
    json!({"id": "chatcmpl-1", "choices": [{"index": 0, "message": message}]})
}

/// A Responses API response with an unremarkable answer and `item` beside it.
fn responses_output_with(item: Value) -> Value {
    json!({
        "object": "response",
        "output": [
            item,
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": ANSWER}]
            }
        ]
    })
}

/// Output items of the tools a Responses API provider runs, with the marker in
/// what the tool returned.
fn hosted_tool_results() -> Vec<(&'static str, Value)> {
    vec![
        (
            "openai responses mcp call output[].output",
            json!({
                "type": "mcp_call",
                "id": "mcp_1",
                "server_label": "crm",
                "name": "lookup_account",
                "arguments": "{}",
                "output": json!({"note": MARKER}).to_string()
            }),
        ),
        (
            "openai responses mcp call output[].error",
            json!({
                "type": "mcp_call",
                "id": "mcp_1",
                "server_label": "crm",
                "name": "lookup_account",
                "arguments": "{}",
                "output": null,
                "error": {
                    "type": "mcp_tool_execution_error",
                    "content": [{"type": "text", "text": MARKER}]
                }
            }),
        ),
        (
            "openai responses code interpreter output[].outputs[].logs",
            json!({
                "type": "code_interpreter_call",
                "id": "ci_1",
                "code": "print(note)",
                "outputs": [{"type": "logs", "logs": MARKER}]
            }),
        ),
        (
            "openai responses file search output[].results[].text",
            json!({
                "type": "file_search_call",
                "id": "fs_1",
                "queries": ["account"],
                "results": [
                    {"file_id": "file_1", "filename": "a.txt", "score": 0.9, "text": MARKER}
                ]
            }),
        ),
        (
            "openai responses shell output[].output[].stdout",
            json!({
                "type": "shell_call_output",
                "id": "sho_1",
                "call_id": "call_1",
                "output": [{
                    "stdout": MARKER,
                    "stderr": "",
                    "outcome": {"type": "exit", "exit_code": 0}
                }]
            }),
        ),
    ]
}

/// Other output items of a Responses API response, with the marker in a text
/// that a client shows beside the answer or in place of it.
fn output_items_with_text() -> Vec<(&'static str, Value)> {
    vec![
        (
            "openai responses message output[].content as one text",
            json!({"type": "message", "role": "assistant", "content": MARKER}),
        ),
        (
            "openai responses reasoning output[].summary as one text",
            json!({"type": "reasoning", "id": "rs_1", "summary": MARKER}),
        ),
        (
            "openai responses output[].content[].annotations[].title",
            json!({"type": "message", "role": "assistant", "content": [{
                "type": "output_text",
                "text": ANSWER,
                "annotations": [{
                    "type": "url_citation",
                    "url": "https://example.com",
                    "title": MARKER,
                    "start_index": 0,
                    "end_index": 4
                }]
            }]}),
        ),
        (
            "openai responses output[].content[].annotations[].filename",
            json!({"type": "message", "role": "assistant", "content": [{
                "type": "output_text",
                "text": ANSWER,
                "annotations": [
                    {"type": "file_citation", "file_id": "file_1", "filename": MARKER, "index": 4}
                ]
            }]}),
        ),
        (
            "openai responses image generation output[].revised_prompt",
            json!({
                "type": "image_generation_call",
                "id": "ig_1",
                "status": "completed",
                "result": "aGk=",
                "revised_prompt": MARKER
            }),
        ),
        (
            "openai responses computer call output[].pending_safety_checks[].message",
            json!({
                "type": "computer_call",
                "id": "cu_1",
                "call_id": "call_1",
                "action": {"type": "wait"},
                "pending_safety_checks": [
                    {"id": "sc_1", "code": "malicious_instructions", "message": MARKER}
                ]
            }),
        ),
    ]
}

/// A Responses API response that failed, with the marker in the reason.
fn failed_response() -> Value {
    json!({
        "object": "response",
        "status": "failed",
        "error": {"code": "server_error", "message": MARKER},
        "output": []
    })
}

/// A Bedrock Converse response with an unremarkable answer and `block` beside
/// it.
fn converse_content_with(block: Value) -> Value {
    json!({
        "output": {"message": {"role": "assistant", "content": [{"text": ANSWER}, block]}},
        "stopReason": "end_turn"
    })
}

/// An Anthropic response with an unremarkable answer and `block` beside it.
fn anthropic_content_with(block: Value) -> Value {
    json!({
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": ANSWER}, block]
    })
}

/// A Gemini response with an unremarkable answer and `part` beside it.
fn gemini_parts_with(part: Value) -> Value {
    json!({"candidates": [{"content": {"role": "model", "parts": [{"text": ANSWER}, part]}}]})
}

/// Two Gemini candidates: an unremarkable answer, and one whose `parts` is one
/// bare object in place of a list.
fn gemini_single_part_with(part: Value) -> Value {
    json!({"candidates": [
        {"content": {"role": "model", "parts": [{"text": ANSWER}]}},
        {"content": {"role": "model", "parts": part}}
    ]})
}

/// Responses of the providers that answer in blocks or parts, with the marker in
/// what a tool that the provider ran returned.
fn tool_result_blocks() -> Vec<(&'static str, Value)> {
    vec![
        (
            "anthropic mcp_tool_result block",
            anthropic_content_with(json!({
                "type": "mcp_tool_result",
                "tool_use_id": "mcptoolu_1",
                "is_error": false,
                "content": [{"type": "text", "text": MARKER}]
            })),
        ),
        (
            "anthropic mcp_tool_result block with a text member",
            anthropic_content_with(json!({
                "type": "mcp_tool_result",
                "tool_use_id": "mcptoolu_1",
                "text": ANSWER,
                "content": [{"type": "text", "text": MARKER}]
            })),
        ),
        (
            "anthropic web_search_tool_result block",
            anthropic_content_with(json!({
                "type": "web_search_tool_result",
                "tool_use_id": "srvtoolu_1",
                "content": [{
                    "type": "web_search_result",
                    "url": "https://example.com",
                    "title": MARKER,
                    "encrypted_content": "c2VjcmV0",
                    "page_age": null
                }]
            })),
        ),
        (
            "anthropic web_fetch_tool_result block",
            anthropic_content_with(json!({
                "type": "web_fetch_tool_result",
                "tool_use_id": "srvtoolu_1",
                "content": {
                    "type": "web_fetch_result",
                    "url": "https://example.com",
                    "content": {
                        "type": "document",
                        "source": {"type": "text", "media_type": "text/plain", "data": MARKER}
                    }
                }
            })),
        ),
        (
            "anthropic code_execution_tool_result block",
            anthropic_content_with(json!({
                "type": "code_execution_tool_result",
                "tool_use_id": "srvtoolu_1",
                "content": {
                    "type": "code_execution_result",
                    "stdout": MARKER,
                    "stderr": "",
                    "return_code": 0,
                    "content": []
                }
            })),
        ),
        (
            "anthropic bash_code_execution_tool_result block",
            anthropic_content_with(json!({
                "type": "bash_code_execution_tool_result",
                "tool_use_id": "srvtoolu_1",
                "content": {
                    "type": "bash_code_execution_result",
                    "stdout": "",
                    "stderr": MARKER,
                    "return_code": 1,
                    "content": []
                }
            })),
        ),
        (
            "bedrock converse toolResult text",
            converse_content_with(json!({
                "toolResult": {"toolUseId": "tooluse_1", "content": [{"text": MARKER}]}
            })),
        ),
        (
            "bedrock converse toolResult json",
            converse_content_with(json!({
                "toolResult": {
                    "toolUseId": "tooluse_1",
                    "content": [{"json": {"rows": [{"note": MARKER}]}}]
                }
            })),
        ),
        (
            "gemini codeExecutionResult.output",
            gemini_parts_with(json!({
                "codeExecutionResult": {"outcome": "OUTCOME_OK", "output": MARKER}
            })),
        ),
        (
            "gemini code_execution_result.output",
            gemini_parts_with(json!({
                "code_execution_result": {"outcome": "OUTCOME_OK", "output": MARKER}
            })),
        ),
        (
            "gemini executableCode.code",
            gemini_parts_with(json!({
                "executableCode": {"language": "PYTHON", "code": MARKER}
            })),
        ),
        (
            "gemini functionResponse.response",
            gemini_parts_with(json!({
                "functionResponse": {"name": "lookup", "response": {"rows": [{"note": MARKER}]}}
            })),
        ),
        (
            "gemini function_response.response",
            gemini_parts_with(json!({
                "function_response": {"name": "lookup", "response": {"note": MARKER}}
            })),
        ),
        (
            "gemini toolResponse.response",
            gemini_parts_with(json!({
                "toolResponse": {
                    "id": "t", "toolType": "GOOGLE_SEARCH_WEB", "response": {"rows": [MARKER]}
                }
            })),
        ),
        (
            "gemini tool_response.response",
            gemini_parts_with(json!({
                "tool_response": {"tool_type": "URL_CONTEXT", "response": {"note": MARKER}}
            })),
        ),
        (
            "gemini toolCall.args",
            gemini_parts_with(json!({
                "toolCall": {
                    "id": "t", "toolType": "GOOGLE_SEARCH_WEB", "args": {"queries": [MARKER]}
                }
            })),
        ),
        (
            "gemini tool_call.args",
            gemini_parts_with(json!({
                "tool_call": {"tool_type": "GOOGLE_MAPS", "args": {"query": MARKER}}
            })),
        ),
        (
            "gemini codeExecutionResult.output, one part without a list",
            gemini_single_part_with(json!({
                "codeExecutionResult": {"outcome": "OUTCOME_OK", "output": MARKER}
            })),
        ),
    ]
}

/// Anthropic answers whose text block cites a source, with the marker in one text
/// of the citation.
fn cited_sources() -> Vec<(&'static str, Value)> {
    let citing = |citation: Value| {
        anthropic_content_with(json!({"type": "text", "text": ANSWER, "citations": [citation]}))
    };
    vec![
        (
            "anthropic char_location cited_text",
            citing(json!({
                "type": "char_location", "cited_text": MARKER, "document_index": 0,
                "document_title": "a page", "start_char_index": 0, "end_char_index": 50
            })),
        ),
        (
            "anthropic page_location document_title",
            citing(json!({
                "type": "page_location", "cited_text": "a line", "document_index": 0,
                "document_title": MARKER, "start_page_number": 1, "end_page_number": 2
            })),
        ),
        (
            "anthropic content_block_location cited_text",
            citing(json!({
                "type": "content_block_location", "cited_text": MARKER, "document_index": 0,
                "document_title": null, "start_block_index": 0, "end_block_index": 1
            })),
        ),
        (
            "anthropic web_search_result_location title",
            citing(json!({
                "type": "web_search_result_location", "cited_text": "a line",
                "url": "https://example.com", "title": MARKER, "encrypted_index": "c2VjcmV0"
            })),
        ),
        (
            "anthropic search_result_location source",
            citing(json!({
                "type": "search_result_location", "cited_text": "a line", "source": MARKER,
                "title": null, "search_result_index": 0, "start_block_index": 0,
                "end_block_index": 1
            })),
        ),
    ]
}

/// Bedrock Converse answers that cite a source, with the marker in the cited part
/// of the answer or in one text of the citation.
fn converse_cited_answers() -> Vec<(&'static str, Value)> {
    let citing = |citation: Value| {
        converse_content_with(json!({
            "citationsContent": {"content": [{"text": ANSWER}], "citations": [citation]}
        }))
    };
    vec![
        (
            "bedrock citationsContent.content[].text",
            converse_content_with(json!({"citationsContent": {
                "content": [{"text": ANSWER}, {"text": MARKER}],
                "citations": [{"title": "a page"}]
            }})),
        ),
        (
            "bedrock citationsContent beside a text",
            converse_content_with(json!({
                "text": ANSWER, "citationsContent": {"content": [{"text": MARKER}]}
            })),
        ),
        (
            "bedrock citation title",
            citing(json!({"title": MARKER, "location": {"web": {"url": "https://example.com"}}})),
        ),
        ("bedrock citation source", citing(json!({"source": MARKER}))),
        (
            "bedrock citation sourceContent[].text",
            citing(
                json!({"title": "a page", "sourceContent": [{"text": "a line"}, {"text": MARKER}]}),
            ),
        ),
    ]
}

/// The members that say where a Gemini answer comes from, with the marker in one
/// text of them.
fn gemini_sources() -> Vec<(&'static str, Value)> {
    let grounding = |metadata: Value| json!({"groundingMetadata": metadata});
    let chunk = |chunk: Value| grounding(json!({"groundingChunks": [chunk]}));
    vec![
        (
            "gemini web.title",
            chunk(json!({"web": {"uri": "https://example.com", "title": MARKER}})),
        ),
        (
            "gemini image.title",
            chunk(json!({"image": {"sourceUri": "https://example.com", "title": MARKER}})),
        ),
        (
            "gemini retrievedContext.text",
            chunk(json!({"retrievedContext": {"title": "a page", "text": MARKER}})),
        ),
        (
            "vertex retrievedContext.ragChunk.text",
            chunk(json!({"retrievedContext": {"ragChunk": {"text": MARKER}}})),
        ),
        (
            "gemini retrievedContext.customMetadata[].stringValue",
            chunk(json!({"retrievedContext": {
                "customMetadata": [{"key": "note", "stringValue": MARKER}]
            }})),
        ),
        (
            "gemini maps.placeAnswerSources.reviewSnippets[].title",
            chunk(json!({"maps": {"placeAnswerSources": {
                "reviewSnippets": [{"reviewId": "1", "title": MARKER}]
            }}})),
        ),
        (
            "gemini groundingSupports[].segment.text",
            grounding(json!({"groundingSupports": [
                {"segment": {"endIndex": 5, "text": MARKER}, "groundingChunkIndices": [0]}
            ]})),
        ),
        (
            "gemini webSearchQueries[]",
            grounding(json!({"webSearchQueries": ["a page", MARKER]})),
        ),
        (
            "vertex retrievalQueries[]",
            grounding(json!({"retrievalQueries": [MARKER]})),
        ),
        (
            "gemini searchEntryPoint.renderedContent",
            grounding(json!({"searchEntryPoint": {
                "renderedContent": format!("<div class=\"chip\"><a href=\"#\">{MARKER}</a></div>")
            }})),
        ),
        (
            "gemini grounding_metadata.web_search_queries[]",
            json!({"grounding_metadata": {"web_search_queries": [MARKER]}}),
        ),
        (
            "gemini a member of groundingMetadata added later",
            grounding(json!({"summaries": [{"note": MARKER}]})),
        ),
        (
            "vertex citationMetadata.citations[].title",
            json!({"citationMetadata": {"citations": [
                {"uri": "https://example.com", "title": MARKER, "license": "mit"}
            ]}}),
        ),
    ]
}

/// A Gemini response with an unremarkable answer and `sources` beside its content.
fn gemini_answer_from(sources: Value) -> Value {
    let mut body = gemini_parts_with(json!({"text": ANSWER}));
    body["candidates"][0]
        .as_object_mut()
        .unwrap()
        .extend(sources.as_object().unwrap().clone());
    body
}

/// The fields a client shows apart from the answer, the tool calls it runs, and
/// the text generation documents with a completion field of their own.
fn response_shapes_beside_the_answer() -> Vec<ResponseShape> {
    vec![
        read_by_both(
            "gemini text, one part without a list",
            gemini_single_part_with(json!({"text": MARKER})),
        ),
        read_by_both(
            "gemini functionCall.args, one part without a list",
            gemini_single_part_with(json!({
                "functionCall": {"name": "lookup", "args": {"note": MARKER}}
            })),
        ),
        read_by_both(
            "openai completions choices[].text",
            json!({"object": "text_completion", "choices": [{"index": 0, "text": MARKER}]}),
        ),
        read_by_both(
            "openai chat message.refusal",
            chat_message_with(json!({"content": null, "refusal": MARKER})),
        ),
        read_by_both(
            "openai chat message.content[] refusal part",
            chat_message_with(json!({
                "content": [{"type": "text", "text": ANSWER}, {"type": "refusal", "refusal": MARKER}]
            })),
        ),
        read_by_both(
            "openai chat message.audio.transcript",
            chat_message_with(
                json!({"audio": {"id": "audio_1", "data": "", "transcript": MARKER}}),
            ),
        ),
        read_by_both(
            "openai chat message.tool_calls[].function.arguments",
            chat_message_with(json!({"tool_calls": [{
                "id": "call_1",
                "type": "function",
                "function": {
                    "name": "lookup_account",
                    "arguments": json!({"note": MARKER}).to_string()
                }
            }]})),
        ),
        read_by_both(
            "openai chat message.function_call.arguments",
            chat_message_with(json!({"function_call": {
                "name": "lookup_account",
                "arguments": json!({"note": MARKER}).to_string()
            }})),
        ),
        read_by_both(
            "deepseek and vllm message.reasoning_content",
            chat_message_with(json!({"reasoning_content": MARKER})),
        ),
        read_by_both(
            "openrouter message.reasoning",
            chat_message_with(json!({"reasoning": MARKER})),
        ),
        read_by_both(
            "openrouter message.reasoning_details[].text",
            chat_message_with(json!({
                "reasoning_details": [{"type": "reasoning.text", "index": 0, "text": MARKER}]
            })),
        ),
        read_by_both(
            "openrouter message.reasoning_details[].summary",
            chat_message_with(json!({
                "reasoning_details": [{"type": "reasoning.summary", "index": 0, "summary": MARKER}]
            })),
        ),
        read_by_both(
            "mistral message.content[] thinking part",
            chat_message_with(json!({"content": [
                {"type": "thinking", "thinking": [{"type": "text", "text": MARKER}]},
                {"type": "text", "text": ANSWER}
            ]})),
        ),
        read_by_both(
            "openai responses output[].content[].refusal",
            responses_output_with(json!({
                "type": "message",
                "role": "assistant",
                "content": [{"type": "refusal", "refusal": MARKER}]
            })),
        ),
        read_by_both(
            "openai responses output[].content[].transcript",
            responses_output_with(json!({
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_audio", "transcript": MARKER}]
            })),
        ),
        read_by_both(
            "openai responses reasoning output[].summary[].text",
            responses_output_with(json!({
                "type": "reasoning",
                "summary": [{"type": "summary_text", "text": MARKER}]
            })),
        ),
        read_by_both(
            "openai responses reasoning output[].content[].text",
            responses_output_with(json!({
                "type": "reasoning",
                "summary": [],
                "content": [{"type": "reasoning_text", "text": MARKER}]
            })),
        ),
        read_by_both(
            "openai responses function call output[].name",
            responses_output_with(json!({
                "type": "function_call",
                "call_id": "call_1",
                "name": MARKER,
                "arguments": "{}"
            })),
        ),
        read_by_both(
            "openai responses function call output[].arguments",
            responses_output_with(json!({
                "type": "function_call",
                "call_id": "call_1",
                "name": "lookup_account",
                "arguments": json!({"note": MARKER}).to_string()
            })),
        ),
        read_by_both(
            "openai responses custom tool call output[].input",
            responses_output_with(json!({
                "type": "custom_tool_call",
                "call_id": "call_1",
                "name": "notes",
                "input": MARKER
            })),
        ),
        read_by_both(
            "openai responses code interpreter output[].code",
            responses_output_with(json!({
                "type": "code_interpreter_call",
                "id": "ci_1",
                "code": format!("# {MARKER}")
            })),
        ),
        read_by_both(
            "openai responses local shell output[].action",
            responses_output_with(json!({
                "type": "local_shell_call",
                "id": "lsh_1",
                "call_id": "call_1",
                "action": {"type": "exec", "command": ["echo", MARKER], "env": {}}
            })),
        ),
        read_by_both(
            "openai responses apply patch output[].operation",
            responses_output_with(json!({
                "type": "apply_patch_call",
                "id": "apc_1",
                "call_id": "call_1",
                "operation": {"type": "update_file", "path": "a.txt", "diff": MARKER}
            })),
        ),
        read_by_both(
            "openai responses web search output[].action",
            responses_output_with(json!({
                "type": "web_search_call",
                "id": "ws_1",
                "action": {"type": "search", "query": MARKER}
            })),
        ),
        read_by_both(
            "openai responses file search output[].queries",
            responses_output_with(json!({
                "type": "file_search_call",
                "id": "fs_1",
                "queries": [MARKER],
                "results": null
            })),
        ),
        read_by_both(
            "anthropic content[] tool_use name",
            json!({
                "type": "message",
                "role": "assistant",
                "content": [{"type": "tool_use", "id": "toolu_1", "name": MARKER, "input": {}}]
            }),
        ),
        read_by_both(
            "anthropic content[] thinking block",
            json!({
                "type": "message",
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": MARKER, "signature": "c2ln"},
                    {"type": "text", "text": ANSWER}
                ]
            }),
        ),
        read_by_both(
            "bedrock converse toolUse.name",
            converse_content_with(json!({
                "toolUse": {"toolUseId": "tooluse_1", "name": MARKER, "input": {}}
            })),
        ),
        read_by_both(
            "bedrock converse toolUse.input",
            converse_content_with(json!({
                "toolUse": {
                    "toolUseId": "tooluse_1",
                    "name": "lookup_account",
                    "input": {"note": MARKER}
                }
            })),
        ),
        read_by_both(
            "bedrock converse reasoningContent.reasoningText.text",
            converse_content_with(json!({
                "reasoningContent": {"reasoningText": {"text": MARKER, "signature": "c2ln"}}
            })),
        ),
        read_by_both(
            "bedrock meta llama generation",
            json!({"generation": MARKER, "prompt_token_count": 3, "stop_reason": "stop"}),
        ),
        read_by_both(
            "bedrock mistral outputs[].text",
            json!({"outputs": [{"text": MARKER, "stop_reason": "stop"}]}),
        ),
        read_by_both(
            "cohere generate generations[].text",
            json!({"id": "gen-1", "generations": [{"id": "g-1", "text": MARKER}]}),
        ),
        read_by_both(
            "huggingface tgi generated_text",
            json!({"generated_text": MARKER}),
        ),
        read_by_both(
            "cohere v1 tool_calls[].parameters",
            json!({
                "generation_id": "gen-1",
                "text": ANSWER,
                "tool_calls": [{"name": "lookup_account", "parameters": {"note": MARKER}}]
            }),
        ),
        read_by_both(
            "cohere v1 tool_calls[].name",
            json!({
                "generation_id": "gen-1",
                "text": ANSWER,
                "tool_calls": [{"name": MARKER, "parameters": {}}]
            }),
        ),
        read_by_both(
            "cohere v1 chat_history[].tool_calls[].parameters",
            json!({
                "generation_id": "gen-1",
                "text": ANSWER,
                "chat_history": [{
                    "role": "CHATBOT",
                    "message": ANSWER,
                    "tool_calls": [{"name": "lookup_account", "parameters": {"note": MARKER}}]
                }]
            }),
        ),
        read_by_both(
            "cohere v2 message.content[] thinking part",
            json!({
                "id": "c14c80c3",
                "finish_reason": "COMPLETE",
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "thinking", "thinking": MARKER},
                        {"type": "text", "text": ANSWER}
                    ]
                }
            }),
        ),
    ]
}

fn response_shapes() -> Vec<ResponseShape> {
    let mut shapes = response_shapes_beside_the_answer();
    shapes.extend(
        hosted_tool_results()
            .into_iter()
            .chain(output_items_with_text())
            .map(|(name, item)| read_by_both(name, responses_output_with(item))),
    );
    shapes.extend(
        tool_result_blocks()
            .into_iter()
            .chain(cited_sources())
            .chain(converse_cited_answers())
            .chain(
                gemini_sources()
                    .into_iter()
                    .map(|(name, sources)| (name, gemini_answer_from(sources))),
            )
            .map(|(name, body)| read_by_both(name, body)),
    );
    shapes.push(read_by_both(
        "openai responses error.message",
        failed_response(),
    ));
    shapes.extend([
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
    ]);
    shapes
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
/// masked by a provider call. No other pack is on, so a row also proves that this
/// one applies to the text of its shape.
///
/// `fail_on_uninspectable_body` is disabled so a passing row proves the marker
/// was actually extracted, rather than that the fail-closed admission refused
/// the body unread. `on_error` is `warn` for the same reason: the text beside
/// the marker needs the provider, and its failure must not refuse the body.
async fn semantic_firewall_result(body: &Value) -> PluginResult {
    let config = json!({
        "inspect": {"request": false, "response": true},
        "on_error": "warn",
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

/// A list called `content` is not only a model's answer. A document, a search
/// result or an unknown block in one is read inside a tool result and nowhere
/// else, and only a text block has citations.
#[tokio::test]
async fn context_shapes_outside_a_tool_result_are_not_read_as_an_answer() {
    let blocks = [
        json!({"document": {"title": MARKER}}),
        json!({"type": "document", "title": MARKER}),
        json!({"type": "document", "source": {"type": "text", "data": MARKER}}),
        json!({"searchResult": {"title": MARKER}}),
        json!({"type": "search_result", "source": "https://example.com", "title": MARKER}),
        json!({"functionResponse": {"name": "lookup", "response": {"note": MARKER}}}),
        json!({"type": "phone_call", "reason": MARKER}),
        json!({"type": "shell_call_output", "stdout": MARKER}),
        json!({"id": 7, "citations": [{"title": MARKER}]}),
        json!({"type": "article", "citations": [{"cited_text": MARKER, "source": MARKER}]}),
    ];
    for block in &blocks {
        let body = json!({"id": 7, "content": [block]});
        for (plugin, result) in [
            (
                "ai_semantic_firewall",
                semantic_firewall_result(&body).await,
            ),
            ("ai_response_guard", response_guard_result(&body).await),
        ] {
            assert!(
                matches!(result, PluginResult::Continue),
                "{plugin} must not read {body}, got {result:?}"
            );
        }
    }

    // A document that a tool returned is read.
    let body = json!({"type": "message", "role": "assistant", "content": [{
        "type": "mcp_tool_result", "tool_use_id": "mcptoolu_1", "content": [
            {"type": "document", "title": MARKER, "source": {"type": "text", "data": "ok"}}
        ]
    }]});
    for (plugin, result) in [
        (
            "ai_semantic_firewall",
            semantic_firewall_result(&body).await,
        ),
        ("ai_response_guard", response_guard_result(&body).await),
    ] {
        assert_coverage(plugin, "nested document", Coverage::Extracts, result);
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

/// A chat completion stream whose deltas carry `field(fragment)` beside a piece
/// of the answer. The two are different texts to the client, so a plugin that
/// joined them would not find the marker.
fn chat_side_text_stream(name: &'static str, field: impl Fn(&str) -> Value) -> StreamShape {
    let frames = text_frames(
        &[],
        |text| {
            let mut delta = json!({"content": "ok "});
            for (name, value) in field(text).as_object().expect("an object") {
                delta[name] = value.clone();
            }
            json!({
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": delta}]
            })
        },
        &[],
    );
    StreamShape {
        name,
        content_type: SSE,
        text: sse(&frames),
        tool_call: None,
    }
}

/// A Responses API stream that hands the marker over in `event`, with a piece of
/// the answer after every fragment.
fn responses_stream(name: &'static str, event: &str) -> StreamShape {
    let frames: Vec<Value> = FRAGMENTS
        .into_iter()
        .flat_map(|text| {
            [
                json!({"type": event, "output_index": 0, "item_id": "item_0", "delta": text}),
                json!({
                    "type": "response.output_text.delta",
                    "output_index": 1,
                    "content_index": 0,
                    "delta": "ok "
                }),
            ]
        })
        .collect();
    StreamShape {
        name,
        content_type: SSE,
        text: sse(&frames),
        tool_call: None,
    }
}

/// The text a stream carries apart from the answer, and the tool input of the
/// Responses API.
fn stream_shapes_beside_the_answer() -> Vec<StreamShape> {
    vec![
        chat_side_text_stream("openai chat delta.refusal", |text| json!({"refusal": text})),
        chat_side_text_stream(
            "openai chat delta.audio.transcript",
            |text| json!({"audio": {"id": "audio_1", "transcript": text}}),
        ),
        chat_side_text_stream(
            "deepseek and vllm delta.reasoning_content",
            |text| json!({"reasoning_content": text}),
        ),
        chat_side_text_stream(
            "openrouter delta.reasoning",
            |text| json!({"reasoning": text}),
        ),
        chat_side_text_stream(
            "openrouter delta.reasoning_details[].text",
            |text| json!({"reasoning_details": [{"type": "reasoning.text", "index": 0, "text": text}]}),
        ),
        chat_side_text_stream("mistral delta.content[] thinking part", |text| {
            json!({"content": [
                {"type": "thinking", "thinking": [{"type": "text", "text": text}]}
            ]})
        }),
        responses_stream("responses refusal", "response.refusal.delta"),
        responses_stream(
            "responses reasoning summary",
            "response.reasoning_summary_text.delta",
        ),
        responses_stream("responses reasoning text", "response.reasoning_text.delta"),
        responses_stream(
            "responses audio transcript",
            "response.audio.transcript.delta",
        ),
        responses_stream(
            "responses function call arguments",
            "response.function_call_arguments.delta",
        ),
        responses_stream(
            "responses mcp call arguments",
            "response.mcp_call_arguments.delta",
        ),
        responses_stream(
            "responses custom tool input",
            "response.custom_tool_call_input.delta",
        ),
        responses_stream(
            "responses code interpreter code",
            "response.code_interpreter_call_code.delta",
        ),
    ]
}

/// The marker whole in one event of a Responses API stream, beside a streamed
/// answer: what a hosted tool returned and the other texts that no event delivers
/// in fragments, and finished copies that say something else than their
/// fragments.
fn responses_streams_with_finished_output() -> Vec<(String, String)> {
    let answer = |text: &str| {
        json!({
            "type": "response.output_text.delta",
            "output_index": 0,
            "content_index": 0,
            "delta": text
        })
    };
    let completed = |output: Value| {
        json!({
            "type": "response.completed",
            "response": {"object": "response", "status": "completed", "output": output}
        })
    };
    let item_done = |index: usize, item: &Value| json!({"type": "response.output_item.done", "output_index": index, "item": item});
    let message = json!({
        "type": "message",
        "role": "assistant",
        "content": [{"type": "output_text", "text": MARKER}]
    });

    let mut streams = Vec::new();
    for (name, item) in hosted_tool_results()
        .into_iter()
        .chain(output_items_with_text())
    {
        streams.push((
            format!("{name} in response.output_item.done"),
            vec![item_done(1, &item)],
        ));
        streams.push((
            format!("{name} in response.completed"),
            vec![completed(json!([item]))],
        ));
    }
    let annotation = json!({"type": "url_citation", "url": "https://example.com", "title": MARKER});
    streams.extend([
        (
            "response.output_text.annotation.added".to_string(),
            vec![json!({
                "type": "response.output_text.annotation.added",
                "output_index": 0,
                "content_index": 0,
                "annotation_index": 0,
                "annotation": annotation
            })],
        ),
        (
            "an annotation in response.content_part.done".to_string(),
            vec![json!({
                "type": "response.content_part.done",
                "output_index": 0,
                "content_index": 0,
                "part": {"type": "output_text", "text": ANSWER, "annotations": [annotation]}
            })],
        ),
        (
            "response.failed".to_string(),
            vec![json!({"type": "response.failed", "response": failed_response()})],
        ),
        (
            "error event".to_string(),
            vec![
                json!({"type": "error", "code": "server_error", "message": MARKER, "param": null}),
            ],
        ),
        (
            "response.output_text.done".to_string(),
            vec![json!({
                "type": "response.output_text.done",
                "output_index": 0,
                "content_index": 0,
                "text": MARKER
            })],
        ),
        (
            "response.content_part.done".to_string(),
            vec![json!({
                "type": "response.content_part.done",
                "output_index": 0,
                "content_index": 0,
                "part": {"type": "output_text", "text": MARKER}
            })],
        ),
        (
            "response.output_item.done".to_string(),
            vec![item_done(0, &message)],
        ),
        (
            "response.completed".to_string(),
            vec![completed(json!([message]))],
        ),
        (
            "response.refusal.done".to_string(),
            vec![json!({
                "type": "response.refusal.done",
                "output_index": 0,
                "content_index": 1,
                "refusal": MARKER
            })],
        ),
        (
            "response.function_call_arguments.done".to_string(),
            vec![
                json!({
                    "type": "response.function_call_arguments.delta",
                    "output_index": 1,
                    "delta": "{}"
                }),
                json!({
                    "type": "response.function_call_arguments.done",
                    "output_index": 1,
                    "arguments": json!({"note": MARKER}).to_string()
                }),
            ],
        ),
    ]);
    streams
        .into_iter()
        .map(|(name, events)| {
            let mut frames = vec![answer("Here is "), answer("what I found.")];
            frames.extend(events);
            (name, sse(&frames))
        })
        .collect()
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
    for shape in stream_shapes()
        .into_iter()
        .chain(stream_shapes_beside_the_answer())
    {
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

/// A Responses API stream hands some output over whole: every hosted-tool result,
/// the sources an answer cites, the reason of a failure, and a copy of each text
/// when it is finished. Both plugins read it there.
#[tokio::test]
async fn both_response_plugins_read_output_a_stream_hands_over_whole() {
    for (name, body) in responses_streams_with_finished_output() {
        let (result, ctx) = semantic_firewall_on_stream(SSE, &body).await;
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

        let (result, ctx) = response_guard_on_stream(SSE, &body).await;
        assert!(rejected(&result), "ai_response_guard `{name}`: {result:?}");
        assert_eq!(
            ctx.metadata
                .get("ai_response_guard_rejected")
                .map(String::as_str),
            Some("pii:parity_marker"),
            "ai_response_guard `{name}`"
        );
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

/// Gemini sends the sources of an answer in one of the last frames of a stream.
/// Both plugins read them there, in each framing of the stream.
#[tokio::test]
async fn both_response_plugins_read_the_sources_of_a_streamed_gemini_answer() {
    for (name, sources) in gemini_sources() {
        let mut last = json!({"index": 0, "finishReason": "STOP"});
        last.as_object_mut()
            .unwrap()
            .extend(sources.as_object().unwrap().clone());
        let frames = [
            json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": ANSWER}]}}]}),
            json!({"candidates": [last]}),
        ];
        for (content_type, body) in [(SSE, sse(&frames)), (JSON, json!(frames).to_string())] {
            let (result, ctx) = semantic_firewall_on_stream(content_type, &body).await;
            assert!(rejected(&result), "firewall `{name}`: {result:?}");
            assert_eq!(
                ctx.metadata
                    .get("ai_semantic_firewall.rule_ids")
                    .map(String::as_str),
                Some("response_leakage"),
                "firewall `{name}` as {content_type}"
            );
            let (result, ctx) = response_guard_on_stream(content_type, &body).await;
            assert!(rejected(&result), "guard `{name}`: {result:?}");
            assert_eq!(
                ctx.metadata
                    .get("ai_response_guard_rejected")
                    .map(String::as_str),
                Some("pii:parity_marker"),
                "guard `{name}` as {content_type}"
            );

            let ordinary = body.replace(MARKER, "a page");
            let (result, _) = response_guard_on_stream(content_type, &ordinary).await;
            assert!(
                matches!(result, PluginResult::Continue),
                "guard `{name}` without the marker: {result:?}"
            );
        }
    }
}

/// A Bedrock Converse answer can consist of cited blocks alone. That is an answer
/// like any other, and no unread one.
#[tokio::test]
async fn an_answer_of_cited_blocks_alone_is_read() {
    for (text, passes) in [(ANSWER, true), (MARKER, false)] {
        let body = json!({
            "output": {"message": {"role": "assistant", "content": [
                {"citationsContent": {"content": [{"text": text}], "citations": [{"title": "a page"}]}}
            ]}},
            "stopReason": "end_turn"
        });
        let guard = response_guard_result(&body).await;
        assert_eq!(matches!(guard, PluginResult::Continue), passes, "{guard:?}");
        let (_, ctx) = semantic_firewall_on_stream(JSON, &body.to_string()).await;
        assert_eq!(
            ctx.metadata.get("ai_semantic_firewall.uninspectable_body"),
            None,
            "{text}"
        );
    }
}
