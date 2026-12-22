//! `plugins::utils::ai_response_shapes`: framing and field knowledge shared by
//! the AI response plugins.

use ferrum_edge::plugins::utils::ai_response_shapes::{
    MessageField, MessageSideText, RecordField, RecordTextAssembler, carries_unread_text,
    is_json_record_stream, is_json_records_media_type, looks_like_json, parse_json_records,
    stream_frame_array, visit_message_fields, visit_message_fields_mut, visit_message_side_texts,
};
use serde_json::{Value, json};

#[test]
fn record_stream_media_types_ignore_case_and_parameters() {
    for labelled in [
        "application/x-ndjson",
        "application/x-ndjson; charset=utf-8",
        "Application/NDJSON",
        "application/jsonl",
        "application/x-jsonlines",
        "application/stream+json",
    ] {
        assert!(is_json_records_media_type(labelled), "{labelled}");
    }
    for other in [
        "",
        "application/json",
        "text/event-stream",
        "application/problem+json",
        "text/plain",
    ] {
        assert!(!is_json_records_media_type(other), "{other}");
    }
}

#[test]
fn records_are_read_whatever_separates_them() {
    for body in [
        "{\"a\":1}\n{\"a\":2}\n",
        "{\"a\":1}\r\n\r\n{\"a\":2}",
        "{\"a\":1}{\"a\":2}",
        "\u{feff}{\n  \"a\": 1\n}\n{\"a\":2}",
    ] {
        let parsed = parse_json_records(body.as_bytes(), false).expect(body);
        assert_eq!(parsed.records, [json!({"a": 1}), json!({"a": 2})], "{body}");
        assert!(parsed.complete, "{body}");
        assert!(!parsed.ambiguous, "{body}");
    }
}

#[test]
fn an_incomplete_or_ambiguous_record_stream_is_marked() {
    let cut = parse_json_records(b"{\"a\":1}\n{\"a\":", false).expect("holds a record");
    assert_eq!(cut.records.len(), 1);
    assert!(!cut.complete);

    // The unreadable part comes first: nothing parsed, yet a line-by-line
    // client still reads the record after it.
    let late = parse_json_records(b"{oops\n{\"a\":1}\n", false).expect("holds a record");
    assert!(!late.complete);

    let repeated = parse_json_records(b"{\"a\":1}\n{\"a\":1,\"a\":2}\n", false).expect("records");
    assert!(repeated.ambiguous);
    assert!(repeated.complete);
}

#[test]
fn a_body_with_no_record_is_a_stream_only_when_labelled() {
    for body in [
        "",
        "{\"a\":",
        "{not json}",
        "[1] See the reference below.",
        "{}\n",
        "plain text",
    ] {
        assert!(
            parse_json_records(body.as_bytes(), false).is_none(),
            "{body:?}"
        );
        assert!(
            parse_json_records(body.as_bytes(), true).is_some(),
            "{body:?}"
        );
    }
    assert!(!parse_json_records(b"plain text", true).unwrap().complete);
    assert!(parse_json_records(b"", true).unwrap().complete);
}

#[test]
fn a_record_stream_is_told_apart_from_one_document() {
    let frame = r#"{"candidates":[{"index":0,"content":{"parts":[{"text":"a"}]}}]}"#;
    for (body, expected) in [
        ("{\"a\":1}".to_string(), false),
        ("{\"a\":1}\n".to_string(), false),
        ("{\"a\":1} trailing".to_string(), false),
        ("[{\"a\":1},{\"a\":2}]".to_string(), false),
        ("{\"a\":1}\n{\"a\":".to_string(), true),
        ("{\"a\":1}{\"a\":2}".to_string(), true),
        (format!("[{frame}]"), true),
        (frame.to_string(), false),
    ] {
        assert_eq!(
            is_json_record_stream("application/json", body.as_bytes()),
            expected,
            "{body}"
        );
    }
    assert!(is_json_record_stream("application/x-ndjson", b"{\"a\":1}"));
}

#[test]
fn only_an_array_of_stream_frames_is_unfolded() {
    let frame = json!({"candidates": [{"index": 0}]});
    let error = json!({"error": {"code": 503}});
    let mixed = json!([frame, error]);
    assert_eq!(
        stream_frame_array(&mixed).map(<[Value]>::len),
        Some(2),
        "every element is kept, the unrecognised ones too"
    );
    for other in [
        frame,
        json!([]),
        json!([{"generated_text": "a"}]),
        json!([1, 2]),
    ] {
        assert!(stream_frame_array(&other).is_none(), "{other}");
    }
}

#[test]
fn json_is_recognised_by_its_first_byte() {
    for body in ["{}", " \n[1]", "\u{feff}{\"a\":1}"] {
        assert!(looks_like_json(body.as_bytes()), "{body:?}");
    }
    for body in ["", "  ", "data: {}", "\"text\"", "null"] {
        assert!(!looks_like_json(body.as_bytes()), "{body:?}");
    }
}

/// Reading and rewriting visit the same fields, or a match could be reported as
/// redacted and still be delivered.
#[test]
fn the_reading_and_rewriting_walks_visit_the_same_fields() {
    let mut message = json!({
        "role": "assistant",
        "content": "1",
        "refusal": "2",
        "reasoning_content": "3",
        "reasoning": "4",
        "thinking": "5",
        "tool_plan": "6",
        "reasoning_details": [
            {"type": "reasoning.text", "text": "15"},
            {"type": "reasoning.summary", "summary": "16"},
            {"type": "reasoning.encrypted", "data": "b3BhcXVl"}
        ],
        "audio": {"id": "a", "transcript": "7"},
        "citations": [{"text": "x", "sources": [{"tool_output": {"n": "8"}}]}],
        "function_call": {"name": "9", "arguments": "10"},
        "tool_calls": [
            {"id": "c", "function": {"name": "11", "arguments": {"n": "12"}}},
            {"id": "d", "function": {"name": "13", "arguments": "14"}}
        ]
    });
    let mut read: Vec<(MessageField, Value)> = Vec::new();
    visit_message_fields(&message, &mut |field, value| {
        read.push((field, value.clone()));
    });
    let mut rewritten: Vec<(MessageField, Value)> = Vec::new();
    visit_message_fields_mut(&mut message, &mut |field, value| {
        rewritten.push((field, value.take()));
    });
    assert_eq!(read, rewritten);
    assert_eq!(read.len(), 16);
}

#[test]
fn every_text_beside_the_answer_is_visited_with_what_and_where_it_is() {
    let message = json!({
        "role": "assistant",
        "content": [
            {"type": "text", "text": "the answer"},
            {"type": "refusal", "refusal": "a"},
            {"type": "thinking", "thinking": "b"},
            {"type": "thinking", "thinking": [{"type": "text", "text": "c"}, {"type": "text", "text": "d"}]}
        ],
        "refusal": "e",
        "reasoning_content": "f",
        "reasoning": "g",
        "thinking": "h",
        "tool_plan": "i",
        "reasoning_details": [{"text": "j"}, {"summary": "k"}],
        "audio": {"id": "a", "transcript": "l"},
        "tool_calls": [{"function": {"name": "lookup", "arguments": "{}"}}]
    });
    let mut visited: Vec<(MessageSideText, &str, &str)> = Vec::new();
    visit_message_side_texts(&message, &mut |kind, location, text| {
        visited.push((kind, location, text.as_str().expect("a string")));
    });
    visited.sort_unstable_by_key(|(_, _, text)| *text);
    let refusal = MessageSideText::Refusal;
    let reasoning = MessageSideText::Reasoning;
    assert_eq!(
        visited,
        [
            (refusal, "content[*].refusal", "a"),
            (reasoning, "content[*].thinking", "b"),
            (reasoning, "content[*].thinking[*].text", "c"),
            (reasoning, "content[*].thinking[*].text", "d"),
            (refusal, "refusal", "e"),
            (reasoning, "reasoning_content", "f"),
            (reasoning, "reasoning", "g"),
            (reasoning, "thinking", "h"),
            (reasoning, "tool_plan", "i"),
            (reasoning, "reasoning_details[*].text", "j"),
            (reasoning, "reasoning_details[*].summary", "k"),
            (MessageSideText::Transcript, "audio.transcript", "l"),
        ]
    );
}

#[test]
fn fragments_are_assembled_per_field() {
    let mut assembler = RecordTextAssembler::default();
    for record in [
        json!({"message": {"role": "assistant", "content": "Hel", "thinking": "a"}}),
        json!({"message": {"role": "assistant", "content": "lo", "thinking": "b"}}),
        json!({"response": "x"}),
        json!({"event_type": "text-generation", "text": "co"}),
        json!({"event_type": "text-generation", "text": "here"}),
        json!({"event_type": "tool-calls-chunk", "tool_call_delta": {"index": 1, "parameters": "{\"q\":"}}),
        json!({"event_type": "tool-calls-chunk", "tool_call_delta": {"index": 1, "parameters": "1}"}}),
        json!({"done": true, "eval_count": 3}),
    ] {
        assembler.push(&record);
    }
    assert!(assembler.complete());
    let texts: Vec<(RecordField, String)> = assembler.into_texts().collect();
    for (field, text) in [
        (RecordField::OllamaMessageContent, "Hello"),
        (RecordField::OllamaMessageThinking, "ab"),
        (RecordField::OllamaResponse, "x"),
        (RecordField::CohereText, "cohere"),
        (RecordField::CohereToolParameters(1), "{\"q\":1}"),
    ] {
        assert!(
            texts.contains(&(field, text.to_string())),
            "{field:?} in {texts:?}"
        );
    }
    assert_eq!(texts.len(), 5);
}

#[test]
fn a_fragment_that_is_not_text_leaves_the_stream_unread() {
    for record in [
        json!({"response": 7}),
        json!({"response": {"text": "a"}}),
        json!({"message": {"role": "assistant", "content": [{"type": "text", "text": "a"}]}}),
        json!({"event_type": "text-generation", "text": 7}),
    ] {
        let mut assembler = RecordTextAssembler::default();
        assembler.push(&record);
        assert!(!assembler.complete(), "{record}");
    }

    // A frame that names its event in `type` uses the same member names for
    // whole objects, which another reader covers.
    for frame in [
        json!({"type": "response.completed", "response": {"output": []}}),
        json!({"type": "message_start", "message": {"role": "assistant", "content": []}}),
    ] {
        let mut assembler = RecordTextAssembler::default();
        assembler.push_frame(&frame);
        assert!(assembler.complete(), "{frame}");
        assert_eq!(assembler.into_texts().count(), 0, "{frame}");
    }
}

/// The index is the provider's to choose, so it must not size the state.
#[test]
fn distinct_tool_indexes_are_bounded() {
    let mut assembler = RecordTextAssembler::default();
    for index in 0..1_000 {
        assembler.push(&json!({
            "event_type": "tool-calls-chunk",
            "tool_call_delta": {"index": index, "parameters": "{}"}
        }));
    }
    assert!(!assembler.complete());
    assert!(assembler.into_texts().count() <= 128);
}

#[test]
fn unread_text_is_reported_only_for_a_completion_that_holds_some() {
    for unread in [
        json!({"output": "Hello"}),
        json!({"output": ["Hello", " there"]}),
        json!({"choices": [{"message": {"content": {"text": "Hello"}}}]}),
    ] {
        assert!(carries_unread_text(&unread), "{unread}");
    }
    for silent in [
        json!({"output": ""}),
        json!({"candidates": [{"finishReason": "SAFETY"}]}),
        json!({"choices": [{"message": {"role": "assistant", "content": null}}]}),
        json!({"items": [{"text": "a note"}]}),
        json!({"message": "not found"}),
    ] {
        assert!(!carries_unread_text(&silent), "{silent}");
    }
}
