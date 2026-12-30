//! `plugins::utils::ai_response_shapes`: framing and field knowledge shared by
//! the AI response plugins.

use ferrum_edge::plugins::utils::ai_response_shapes::{
    MessageField, MessageSideText, OutputItemField, RecordField, RecordTextAssembler,
    block_citations, block_citations_mut, carries_unread_text, is_json_record_stream,
    is_json_records_media_type, looks_like_json, parse_json_records, response_error_message,
    response_error_message_mut, stream_error_message, stream_error_message_mut, stream_frame_array,
    visit_annotation_texts, visit_annotation_texts_mut, visit_citation_texts,
    visit_citation_texts_mut, visit_message_fields, visit_message_fields_mut,
    visit_message_side_texts, visit_output_item_fields, visit_output_item_fields_mut,
    visit_tool_descriptions, visit_tool_descriptions_mut, visit_tool_result_strings,
    visit_tool_result_strings_mut,
};
use serde_json::{Value, json};
use std::borrow::Cow;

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

/// The same for one item of the Responses API `output[]`, and for the strings of
/// a hosted-tool result in it.
#[test]
fn the_walks_over_an_output_item_visit_the_same_fields() {
    let mut item = json!({
        "type": "some_call",
        "id": "id",
        "name": "1",
        "arguments": "2",
        "input": "3",
        "code": "4",
        "action": {"command": ["5"]},
        "actions": [{"type": "type", "text": "6"}],
        "operation": {"diff": "7"},
        "queries": ["8"],
        "output": "9",
        "outputs": [{"type": "logs", "logs": "10"}],
        "results": [{"file_id": "f", "text": "11"}],
        "result": "12",
        "error": {"message": "13"},
        "content": [{"type": "output_text", "text": "14"}],
        "summary": [{"type": "summary_text", "text": "15"}],
        "revised_prompt": "16",
        "pending_safety_checks": [{"id": "id", "message": "17"}],
        "tools": [{"name": "a", "description": "18"}]
    });
    let mut read: Vec<(OutputItemField, &str, Value)> = Vec::new();
    visit_output_item_fields(&item, &mut |field, name, value| {
        read.push((field, name, value.clone()));
    });
    let mut rewritten: Vec<(OutputItemField, &str, Value)> = Vec::new();
    visit_output_item_fields_mut(&mut item, &mut |field, name, value| {
        rewritten.push((field, name, value.take()));
    });
    assert_eq!(read, rewritten);
    assert_eq!(read.len(), 18);

    let mut image = json!({"type": "image_generation_call", "result": "aGk="});
    visit_output_item_fields(&image, &mut |_, name, _| panic!("read {name}"));
    visit_output_item_fields_mut(&mut image, &mut |_, name, _| panic!("rewrote {name}"));
}

#[test]
fn a_tool_result_is_read_and_rewritten_string_by_string() {
    let mut result = json!([
        {"type": "text", "text": "a", "id": "x", "score": 0.5},
        {"type": "input_image", "image_url": "x", "file_id": "x"},
        {"type": "input_file", "file_data": "x", "text": "b"},
        {"stdout": "c", "nested": {"note": ["d", null, true]}, "encrypted_content": "x"},
        "e"
    ]);
    let mut read: Vec<String> = Vec::new();
    visit_tool_result_strings(&result, &mut |text| read.push(text.to_string()));
    read.sort_unstable();
    assert_eq!(read, ["a", "b", "c", "d", "e"]);

    let text = OutputItemField::ToolResult
        .text(&result)
        .map(Cow::into_owned);
    let mut lines: Vec<String> = text
        .iter()
        .flat_map(|text| text.lines())
        .map(str::to_string)
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, read);

    let mut rewritten: Vec<String> = Vec::new();
    visit_tool_result_strings_mut(&mut result, &mut |value| {
        rewritten.extend(value.take().as_str().map(str::to_string));
    });
    rewritten.sort_unstable();
    assert_eq!(rewritten, read);
}

/// Only the texts that explain a tool are read. The rest of a definition is
/// names and accepted values.
#[test]
fn the_walks_over_tool_definitions_visit_the_same_descriptions() {
    let mut tools = json!([
        {
            "name": "x",
            "description": "a",
            "annotations": {"title": "b", "readOnlyHint": true},
            "input_schema": {
                "type": "object",
                "properties": {
                    "description": {"type": "string", "description": "c", "enum": ["x"]},
                    "title": {"items": {"description": "d"}, "default": "x"},
                    "book": {"const": {"title": "x", "description": "x"}},
                    "shelf": {"enum": [{"title": "x"}, [{"description": "x"}]]},
                    "const": {"description": "f"},
                    "enum": {"title": "g"}
                }
            }
        },
        {"type": "namespace", "name": "x", "description": null, "tools": [
            {"type": "function", "name": "x", "description": "e"}
        ]}
    ]);
    let mut read: Vec<String> = Vec::new();
    visit_tool_descriptions(&tools, &mut |text| read.push(text.to_string()));
    let mut rewritten: Vec<String> = Vec::new();
    visit_tool_descriptions_mut(&mut tools, &mut |value| {
        rewritten.extend(value.take().as_str().map(str::to_string));
    });
    assert_eq!(rewritten, read);
    read.sort_unstable();
    assert_eq!(read, ["a", "b", "c", "d", "e", "f", "g"]);
}

#[test]
fn an_annotation_names_its_source() {
    let mut annotation = json!({
        "type": "url_citation", "url": "x", "file_id": "x", "title": "a", "filename": "b"
    });
    let mut read: Vec<(&str, String)> = Vec::new();
    visit_annotation_texts(&annotation, &mut |name, text| {
        read.push((name, text.to_string()));
    });
    assert_eq!(
        read,
        [("title", "a".to_string()), ("filename", "b".to_string())]
    );
    let mut rewritten: Vec<Value> = Vec::new();
    visit_annotation_texts_mut(&mut annotation, &mut |value| rewritten.push(value.take()));
    assert_eq!(rewritten, [json!("a"), json!("b")]);

    for none in [json!({"title": 1}), json!({"url": "x"}), json!("x")] {
        visit_annotation_texts(&none, &mut |_, text| panic!("{none}: {text}"));
    }
}

#[test]
fn a_citation_repeats_and_names_its_source() {
    let block = json!({"type": "text", "text": "x", "citations": [{
        "type": "char_location", "cited_text": "a", "document_title": "b", "title": "c",
        "source": "d", "url": "x", "encrypted_index": "x", "file_id": "x", "document_index": 0
    }]});
    let [citation] = block_citations(&block) else {
        panic!("one citation");
    };
    assert_eq!(
        block_citations_mut(&mut block.clone()),
        std::slice::from_ref(citation)
    );
    let mut read: Vec<(&str, &str)> = Vec::new();
    visit_citation_texts(citation, &mut |name, text| read.push((name, text)));
    assert_eq!(
        read,
        [
            ("cited_text", "a"),
            ("document_title", "b"),
            ("title", "c"),
            ("source", "d")
        ]
    );
    let mut citation = citation.clone();
    let mut rewritten: Vec<Value> = Vec::new();
    visit_citation_texts_mut(&mut citation, &mut |value| rewritten.push(value.take()));
    assert_eq!(rewritten, [json!("a"), json!("b"), json!("c"), json!("d")]);

    for none in [
        json!({"title": null, "cited_text": 1}),
        json!({"url": "x"}),
        json!("x"),
    ] {
        visit_citation_texts(&none, &mut |_, text| panic!("{none}: {text}"));
        visit_citation_texts_mut(&mut none.clone(), &mut |text| panic!("{none}: {text}"));
    }
    for none in [
        json!({"type": "text", "citations": null}),
        json!({"type": "text", "citations": "x"}),
        json!({"type": "text"}),
        // A list of anything else can be called `citations` too.
        json!({"citations": [{"title": "x"}]}),
        json!({"type": "article", "citations": [{"title": "x"}]}),
        json!("x"),
    ] {
        assert!(block_citations(&none).is_empty(), "{none}");
        assert!(block_citations_mut(&mut none.clone()).is_empty(), "{none}");
    }
}

/// Only a Responses API document has a message in place of an answer. An error
/// body is no answer.
#[test]
fn a_failed_response_says_why() {
    for (mut document, expected) in [
        (
            json!({"object": "response", "error": {"message": "a"}}),
            Some(json!("a")),
        ),
        (
            json!({"output": [], "error": {"code": "x", "message": "a"}}),
            Some(json!("a")),
        ),
        (
            json!({"object": "response", "error": null, "output": []}),
            None,
        ),
        (json!({"object": "response", "output": []}), None),
        (json!({"error": {"message": "a"}}), None),
        (json!({"output": "x", "error": {"message": "a"}}), None),
    ] {
        assert_eq!(response_error_message(&document), expected.as_ref());
        let rewritten = response_error_message_mut(&mut document).map(Value::take);
        assert_eq!(rewritten, expected);
    }
}

/// The `error` event of a Responses API stream has its message at the root. The
/// Anthropic event of the same name, and an error body, do not.
#[test]
fn a_broken_off_stream_says_why() {
    for (mut frame, expected) in [
        (
            json!({"type": "error", "code": "x", "message": "a", "param": null}),
            Some(json!("a")),
        ),
        (
            json!({"type": "error", "error": {"type": "overloaded_error", "message": "a"}}),
            None,
        ),
        (json!({"type": "error", "message": {"content": "a"}}), None),
        (json!({"message": "a"}), None),
    ] {
        assert_eq!(stream_error_message(&frame), expected.as_ref());
        let rewritten = stream_error_message_mut(&mut frame).map(Value::take);
        assert_eq!(rewritten, expected);
    }
}

/// What a tool is run with is evaluated as one text, whichever way it arrives.
#[test]
fn tool_input_is_a_string_or_a_serialized_document() {
    for (value, expected) in [
        (json!("ls -l"), Some("ls -l")),
        (json!({"command": ["ls"]}), Some(r#"{"command":["ls"]}"#)),
        (json!(["q"]), Some(r#"["q"]"#)),
        (json!(null), None),
        (json!(1), None),
    ] {
        assert_eq!(
            OutputItemField::ToolInput.text(&value).as_deref(),
            expected,
            "{value}"
        );
    }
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
