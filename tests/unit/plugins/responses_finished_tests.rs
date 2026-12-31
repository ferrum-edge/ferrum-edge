//! `plugins::utils::responses_finished`: the texts a Responses API stream hands
//! over finished, and which of them only repeat what was already read.

use ferrum_edge::plugins::utils::responses_finished::visit_finished_texts;
use ferrum_edge::plugins::utils::sse::{
    MAX_OPENAI_STREAM_ACCUMULATORS, SseReassembler, SseTextKind,
};
use serde_json::{Value, json};

fn finished(frame: &Value) -> Vec<(SseTextKind, String, String)> {
    let mut texts = Vec::new();
    visit_finished_texts(frame, &mut |finished| {
        texts.push((
            finished.kind,
            finished.json_path(),
            finished.text.to_string(),
        ));
    });
    texts
}

fn owned(expected: &[(SseTextKind, &str, &str)]) -> Vec<(SseTextKind, String, String)> {
    expected
        .iter()
        .map(|(kind, path, text)| (*kind, (*path).to_string(), (*text).to_string()))
        .collect()
}

/// The root member of each `*.done` event, and the part of a part event, are
/// named by the path they have in the buffered document.
#[test]
fn the_text_of_a_done_event_has_its_document_path() {
    for (frame, kind, path) in [
        (
            json!({"type": "response.output_text.done", "output_index": 2, "content_index": 1, "text": "a"}),
            SseTextKind::ResponsesText,
            "$.output[2].content[1].text",
        ),
        (
            json!({"type": "response.refusal.done", "output_index": 0, "content_index": 0, "refusal": "a"}),
            SseTextKind::ResponsesRefusal,
            "$.output[0].content[0].refusal",
        ),
        (
            json!({"type": "response.audio.transcript.done", "transcript": "a"}),
            SseTextKind::ResponsesText,
            "$.output[0].content[0].transcript",
        ),
        (
            json!({"type": "response.reasoning_summary_text.done", "output_index": 0, "summary_index": 3, "text": "a"}),
            SseTextKind::ResponsesReasoningSummary,
            "$.output[0].summary[3].text",
        ),
        (
            json!({"type": "response.function_call_arguments.done", "output_index": 1, "arguments": "a"}),
            SseTextKind::ResponsesArguments,
            "$.output[1].arguments",
        ),
        (
            json!({"type": "response.function_call_arguments.done", "output_index": 1, "name": "a"}),
            SseTextKind::ResponsesToolName,
            "$.output[1].name",
        ),
        (
            json!({"type": "response.content_part.done", "output_index": 1, "content_index": 1, "part": {"type": "refusal", "refusal": "a"}}),
            SseTextKind::ResponsesRefusal,
            "$.output[1].content[1].refusal",
        ),
        (
            json!({"type": "response.output_text.annotation.added", "output_index": 1, "content_index": 2, "annotation_index": 3, "annotation": {"type": "url_citation", "url": "b", "title": "a"}}),
            SseTextKind::ResponsesToolResult,
            "$.output[1].content[2].annotations[3].title",
        ),
        // A title is the same one whatever white space surrounds it.
        (
            json!({"type": "response.output_text.annotation.added", "output_index": 1, "annotation": {"title": " a\n"}}),
            SseTextKind::ResponsesToolResult,
            "$.output[1].content[0].annotations[0].title",
        ),
        (
            json!({"type": "response.content_part.done", "output_index": 1, "part": {"type": "output_text", "annotations": [{"title": ""}, {"filename": "a"}]}}),
            SseTextKind::ResponsesToolResult,
            "$.output[1].content[0].annotations[1].filename",
        ),
        (
            json!({"type": "response.failed", "response": {"object": "response", "error": {"code": "b", "message": "a"}, "output": []}}),
            SseTextKind::ResponsesText,
            "$.error.message",
        ),
        (
            json!({"type": "error", "code": "b", "message": "a", "param": null, "sequence_number": 1}),
            SseTextKind::ResponsesText,
            "$.error.message",
        ),
        (
            json!({"type": "response.output_item.done", "output_index": 1, "item": {"type": "message", "content": "a"}}),
            SseTextKind::ResponsesText,
            "$.output[1].content",
        ),
        (
            json!({"type": "response.output_item.done", "output_index": 1, "item": {"type": "reasoning", "summary": "a"}}),
            SseTextKind::ResponsesReasoningSummary,
            "$.output[1].summary",
        ),
        (
            json!({"type": "response.output_item.done", "output_index": 1, "item": {"type": "image_generation_call", "result": "b", "revised_prompt": "a"}}),
            SseTextKind::ResponsesToolResult,
            "$.output[1].revised_prompt",
        ),
        // The names below the member can come from the document.
        (
            json!({"candidates": [{"content": {"parts": [{"text": "b"}]}}, {"groundingMetadata": {"b": [{"title": " a\n"}]}}]}),
            SseTextKind::GeminiSource,
            "$.candidates[1].groundingMetadata",
        ),
    ] {
        assert_eq!(finished(&frame), owned(&[(kind, path, "a")]), "{frame}");
    }
}

/// An item is read alike in the event that finishes it and in the closing
/// response, whose `output[]` position takes the place of `output_index`.
#[test]
fn an_item_is_read_alike_wherever_it_arrives() {
    let call = json!({
        "type": "mcp_call",
        "name": "lookup",
        "arguments": "{}",
        "output": "found",
        "error": {"message": "partly"}
    });
    let expected = owned(&[
        (SseTextKind::ResponsesToolName, "$.output[1].name", "lookup"),
        (
            SseTextKind::ResponsesArguments,
            "$.output[1].arguments",
            "{}",
        ),
        (
            SseTextKind::ResponsesToolResult,
            "$.output[1].output",
            "found",
        ),
        (
            SseTextKind::ResponsesToolResult,
            "$.output[1].error",
            "partly",
        ),
    ]);
    let done = json!({"type": "response.output_item.done", "output_index": 1, "item": call});
    assert_eq!(finished(&done), expected);
    let completed = json!({
        "type": "response.completed",
        "response": {"output": [{"type": "message", "content": []}, call]}
    });
    assert_eq!(finished(&completed), expected);
}

#[test]
fn fragments_and_other_dialects_hand_over_nothing_finished() {
    for frame in [
        json!({"type": "response.output_text.delta", "delta": "a"}),
        json!({"type": "response.output_text.done", "text": " "}),
        json!({"type": "content_block_delta", "delta": {"text": "a"}}),
        json!({"choices": [{"message": {"content": "a"}}], "text": "a"}),
        json!({"output": [{"type": "mcp_call", "output": "a"}]}),
    ] {
        assert!(finished(&frame).is_empty(), "{frame}");
    }
}

fn reassembler_of(frames: &[Value]) -> SseReassembler {
    let mut reassembler = SseReassembler::with_extended_provider_shapes();
    for frame in frames {
        reassembler.push_frame(frame);
    }
    reassembler
}

/// Only the joined fragments of one text count as read, and only as the kind
/// they were streamed as.
#[test]
fn joined_fragments_are_known() {
    let mut reassembler = reassembler_of(&[
        json!({"type": "response.output_text.delta", "output_index": 0, "delta": "on"}),
        json!({"type": "response.output_text.delta", "output_index": 1, "delta": "tw"}),
        json!({"type": "response.output_text.delta", "output_index": 0, "delta": "e"}),
        json!({"type": "response.refusal.delta", "output_index": 2, "delta": "no"}),
        json!({"type": "response.function_call_arguments.delta", "output_index": 3, "delta": "{}"}),
    ]);
    // A windowed reader drops text it has read. That does not make it unread.
    reassembler.drain_assistant_prefix(usize::MAX);
    let known = reassembler.known_texts();
    for (kind, text, expected) in [
        (SseTextKind::ResponsesText, "one", true),
        (SseTextKind::ResponsesText, "tw", true),
        (SseTextKind::ResponsesRefusal, "no", true),
        (SseTextKind::ResponsesArguments, "{}", true),
        (SseTextKind::ResponsesText, "on", false),
        (SseTextKind::ResponsesText, "One", false),
        (SseTextKind::ResponsesText, "onetw", false),
        (SseTextKind::ResponsesText, "no", false),
        (SseTextKind::ResponsesToolResult, "one", false),
    ] {
        assert_eq!(known.contains(kind, text), expected, "{kind:?} {text}");
    }
}

#[test]
fn finished_texts_are_known_until_they_are_forgotten() {
    let mut reassembler = reassembler_of(&[
        json!({"type": "response.output_text.delta", "output_index": 0, "delta": "one"}),
    ]);
    let known = reassembler.known_texts_mut();
    known.insert(SseTextKind::ResponsesToolResult, "found");
    assert!(known.contains(SseTextKind::ResponsesToolResult, "found"));
    assert!(!known.contains(SseTextKind::ResponsesText, "found"));

    known.clear();
    assert!(!known.contains(SseTextKind::ResponsesToolResult, "found"));
    assert!(!known.contains(SseTextKind::ResponsesText, "one"));

    // What arrives afterwards is only the end of the text.
    reassembler.push_frame(
        &json!({"type": "response.output_text.delta", "output_index": 0, "delta": "two"}),
    );
    let known = reassembler.known_texts();
    assert!(!known.contains(SseTextKind::ResponsesText, "onetwo"));
}

/// A backend chooses how many texts it streams. One beyond the bound is not
/// remembered, so its copy is read again rather than taken for a repetition.
#[test]
fn the_number_of_remembered_texts_is_bounded() {
    let frames: Vec<Value> = (0..=MAX_OPENAI_STREAM_ACCUMULATORS)
        .map(|index| {
            json!({
                "type": "response.output_text.delta",
                "output_index": index,
                "delta": format!("text {index}")
            })
        })
        .collect();
    let mut reassembler = reassembler_of(&frames);
    let last = format!("text {MAX_OPENAI_STREAM_ACCUMULATORS}");
    let known = reassembler.known_texts_mut();
    assert!(known.contains(SseTextKind::ResponsesText, "text 0"));
    assert!(!known.contains(SseTextKind::ResponsesText, &last));

    for index in 0..=MAX_OPENAI_STREAM_ACCUMULATORS {
        known.insert(SseTextKind::ResponsesToolResult, &format!("text {index}"));
    }
    assert!(known.contains(SseTextKind::ResponsesToolResult, "text 0"));
    assert!(!known.contains(SseTextKind::ResponsesToolResult, &last));
}
