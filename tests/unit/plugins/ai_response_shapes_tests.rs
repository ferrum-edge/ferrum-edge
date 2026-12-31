//! `plugins::utils::ai_response_shapes`: framing and field knowledge shared by
//! the AI response plugins.

use std::cell::RefCell;

use ferrum_edge::plugins::utils::ai_response_shapes::{
    CandidateText, MessageField, MessageSideText, OutputItemField, RecordField,
    RecordTextAssembler, answer_parts, carries_unread_text, is_json_record_stream,
    is_json_records_media_type, looks_like_json, parse_json_records, response_error_message,
    response_error_message_mut, stream_error_message, stream_error_message_mut, stream_frame_array,
    visit_annotation_texts, visit_annotation_texts_mut, visit_block_citations,
    visit_block_citations_mut, visit_candidate_sources, visit_candidate_sources_mut,
    visit_message_fields, visit_message_fields_mut, visit_message_side_texts,
    visit_output_item_fields, visit_output_item_fields_mut, visit_tool_descriptions,
    visit_tool_descriptions_mut, visit_tool_result_strings, visit_tool_result_strings_mut,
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

/// The texts of the sources that `block` cites, with their paths. The rewriting
/// twin must be handed the same ones.
fn cited_texts(block: &Value) -> Vec<(String, String)> {
    let mut read = Vec::new();
    visit_block_citations(block, &mut |path, text| {
        read.push((path.to_string(), text.to_string()));
    });
    let mut rewritten = Vec::new();
    visit_block_citations_mut(&mut block.clone(), &mut |text| rewritten.push(text.take()));
    let texts: Vec<Value> = read.iter().map(|(_, text)| json!(text)).collect();
    assert_eq!(rewritten, texts, "{block}");
    read
}

fn with_paths(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(path, text)| (path.to_string(), text.to_string()))
        .collect()
}

#[test]
fn a_citation_repeats_and_names_its_source() {
    let anthropic = json!({"type": "text", "text": "x", "citations": [{"title": "z"}, {
        "type": "char_location", "cited_text": "a", "document_title": "b", "title": "c",
        "source": "d", "url": "x", "encrypted_index": "x", "file_id": "x", "document_index": 0
    }]});
    assert_eq!(
        cited_texts(&anthropic),
        with_paths(&[
            (".citations[0].title", "z"),
            (".citations[1].cited_text", "a"),
            (".citations[1].document_title", "b"),
            (".citations[1].title", "c"),
            (".citations[1].source", "d"),
        ])
    );
    // The part of the answer is no source.
    let converse = json!({"citationsContent": {"content": [{"text": "x"}], "citations": [{
        "title": "a", "source": "b", "sourceContent": [{"text": "c"}, {"other": "x"}, {"text": "d"}],
        "location": {"web": {"url": "x", "domain": "x"}}
    }]}});
    assert_eq!(
        cited_texts(&converse),
        with_paths(&[
            (".citationsContent.citations[0].title", "a"),
            (".citationsContent.citations[0].source", "b"),
            (".citationsContent.citations[0].sourceContent[0].text", "c"),
            (".citationsContent.citations[0].sourceContent[2].text", "d"),
        ])
    );

    for none in [
        json!({"type": "text", "citations": null}),
        json!({"type": "text", "citations": "x"}),
        json!({"type": "text", "citations": ["x", {"title": null, "cited_text": 1}, {"url": "x"}]}),
        json!({"type": "text"}),
        // A list of anything else can be called `citations` too.
        json!({"citations": [{"title": "x"}]}),
        json!({"type": "article", "citations": [{"title": "x"}]}),
        json!({"citationsContent": "x"}),
        json!({"citationsContent": {"citations": {"title": "x"}}}),
        json!("x"),
    ] {
        assert_eq!(cited_texts(&none), [], "{none}");
    }
}

/// A cited part continues the text of the part before it, and nothing else in its
/// block hides it or comes between.
#[test]
fn the_cited_parts_of_an_answer_are_among_its_other_parts() {
    let cited = |parts: Value| json!({"citationsContent": {"content": parts}});
    let mut both = cited(json!([{"text": "e"}]));
    both["text"] = json!("d");
    let mut unset = cited(json!([{"text": "g"}]));
    unset["text"] = Value::Null;
    let blocks = [
        json!({"text": "a"}),
        cited(json!([{"text": "b"}, {"text": "c"}])),
        both,
        json!({"toolUse": {}}),
        cited(json!([])),
        json!("f"),
        unset,
    ];
    let text = |part: &Value| {
        let text = part.get("text").unwrap_or(part).as_str();
        text.map(str::to_string)
    };
    let read: Vec<Option<String>> = answer_parts(&blocks, |part| text(part).is_some())
        .map(text)
        .collect();
    let texts: Vec<Option<&str>> = read.iter().map(Option::as_deref).collect();
    assert_eq!(
        texts,
        [
            Some("a"),
            Some("b"),
            Some("c"),
            Some("d"),
            Some("e"),
            None,
            None,
            Some("f"),
            Some("g")
        ]
    );
}

/// The texts that say where the answer of `candidate` comes from, with the member
/// of the candidate that holds them. The rewriting twin must be handed the same
/// ones.
fn source_texts(candidate: &Value) -> Vec<(CandidateText, &'static str, String)> {
    let mut read = Vec::new();
    visit_candidate_sources(candidate, &mut |member, kind, text| {
        read.push((kind, member, text.to_string()));
    });
    let rewritten = RefCell::new(Vec::new());
    let shown = |text: &str| {
        rewritten.borrow_mut().push(text.to_string());
        false
    };
    visit_candidate_sources_mut(&mut candidate.clone(), &shown, &mut |text| {
        let text = text.as_str().expect("a string").to_string();
        rewritten.borrow_mut().push(text);
    });
    let mut rewritten = rewritten.into_inner();
    let mut texts: Vec<&String> = read.iter().map(|(_, _, text)| text).collect();
    texts.sort();
    rewritten.sort();
    assert_eq!(rewritten.iter().collect::<Vec<_>>(), texts, "{candidate}");
    read
}

#[test]
fn a_gemini_candidate_names_its_sources() {
    use CandidateText::{AnswerCopy, Source};
    let candidate = json!({
        "content": {"parts": [{"text": "x"}, {"text": "Où est-ce ?"}]},
        "finishMessage": "x",
        "groundingMetadata": {
            "webSearchQueries": ["a"],
            "groundingChunks": [
                {"web": {"uri": "x", "title": "b", "domain": "x"}},
                {"image": {"sourceUri": "x", "imageUri": "x", "title": "c", "domain": "x"}},
                {"retrievedContext": {
                    "uri": "x", "title": "d", "text": "e", "fileSearchStore": "x", "documentName": "x",
                    "customMetadata": [{"key": "x", "stringListValue": {"values": ["f"]}}, {"key": "x", "numericValue": 1}]
                }},
                {"maps": {"uri": "x", "title": "g", "text": "h", "placeId": "x", "placeAnswerSources": {
                    "flagContentUri": "x",
                    "reviewSnippets": [{"reviewId": "x", "googleMapsUri": "x", "title": "i"}]
                }}}
            ],
            "googleMapsWidgetContextToken": "x",
            "retrievalMetadata": {"googleSearchDynamicRetrievalScore": 0.5},
            "searchEntryPoint": {"sdkBlob": "x", "renderedContent": "<a href=\"x\">j</a>"}
        },
        "citationMetadata": {"citationSources": [{"startIndex": 1, "uri": "x", "license": "x"}], "citations": [{"title": "k"}]}
    });
    let mut read = source_texts(&candidate);
    read.sort_by(|a, b| a.2.cmp(&b.2));
    let texts: String = read.iter().map(|(_, _, text)| text.as_str()).collect();
    assert_eq!(texts, "abcdefghijk");
    assert!(read.iter().all(|(kind, _, _)| *kind == Source));
    // A caller may report the member of the candidate, and no name below it.
    for (_, member, text) in &read {
        let expected = match text.as_str() {
            "k" => "citationMetadata",
            _ => "groundingMetadata",
        };
        assert_eq!(*member, expected, "{text}");
    }

    // Positions count bytes, and a zero is left out.
    let support = |segment: Value| {
        let mut candidate = candidate.clone();
        candidate["groundingMetadata"] = json!({"groundingSupports": [{"segment": segment}]});
        candidate["citationMetadata"] = Value::Null;
        source_texts(&candidate)
    };
    for (segment, kind) in [
        (
            json!({"partIndex": 1, "startIndex": 4, "endIndex": 12, "text": "est-ce ?"}),
            AnswerCopy,
        ),
        (
            json!({"partIndex": 1, "endIndex": 3, "text": "Où"}),
            AnswerCopy,
        ),
        (json!({"endIndex": 1, "text": "x"}), AnswerCopy),
        // Not what is there, or not there at all.
        (
            json!({"partIndex": 1, "startIndex": 4, "endIndex": 12, "text": "est-ce !"}),
            Source,
        ),
        (
            json!({"partIndex": 1, "startIndex": 3, "endIndex": 11, "text": "est-ce ?"}),
            Source,
        ),
        (
            json!({"partIndex": 1, "startIndex": 1, "endIndex": 99, "text": "est-ce ?"}),
            Source,
        ),
        (
            json!({"partIndex": 1, "startIndex": 9, "endIndex": 2, "text": "est-ce ?"}),
            Source,
        ),
        (json!({"partIndex": 7, "endIndex": 1, "text": "x"}), Source),
        (json!({"partIndex": -1, "endIndex": 1, "text": "x"}), Source),
        (
            json!({"startIndex": "0", "endIndex": 1, "text": "x"}),
            Source,
        ),
        (json!({"text": "x"}), Source),
    ] {
        let mut read = support(segment.clone());
        // Not a position given as a string.
        read.retain(|(_, _, text)| segment["text"] == **text);
        assert_eq!(read.len(), 1, "{segment}");
        assert_eq!(read[0].0, kind, "{segment}");
    }
    // Only the text of the segment repeats the answer.
    let mut candidate = candidate.clone();
    candidate["groundingMetadata"] = json!({"grounding_supports": [
        {"segment": {"end_index": 1, "text": "x"}, "note": "x"}
    ]});
    candidate["citationMetadata"] = Value::Null;
    let kinds: Vec<_> = source_texts(&candidate)
        .into_iter()
        .map(|(kind, _, _)| kind)
        .collect();
    assert_eq!(kinds.len(), 2);
    assert!(kinds.contains(&AnswerCopy) && kinds.contains(&Source));

    // Links, identifiers, and tokens of a member that Google may add.
    let added = json!({"groundingMetadata": {"added": [{
        "url": "x", "pageUrl": "x", "page_url": "x", "token": "x", "next_token": "x", "note": "a"
    }]}});
    assert_eq!(
        source_texts(&added),
        [(Source, "groundingMetadata", "a".to_string())]
    );

    for none in [
        json!({"groundingMetadata": null}),
        json!({"groundingMetadata": "x", "citationMetadata": ["x"]}),
        json!({"content": {"parts": [{"text": "x"}]}}),
        json!("x"),
    ] {
        assert_eq!(source_texts(&none), [], "{none}");
    }
}

/// The search suggestions are HTML. Only what a page shows is text, and no broken
/// markup hides any.
#[test]
fn the_text_of_search_suggestions_is_what_a_page_shows() {
    for (markup, texts) in [
        ("plain", &["plain"][..]),
        (
            "<style>\n.a > b { color: #123456 }\n</style>\n<a href=\"x\">one</a> <b>two</b>",
            &["one", "two"],
        ),
        ("<STYLE media=\"all\">x</STYLE>a", &["a"]),
        ("<styled>a</styled>", &["a"]),
        ("a <b", &["a ", "<b"]),
        ("<style>a", &["<style>a"]),
        ("1 < 2 > 0", &["1 < 2 > 0"]),
        ("<<b>é</b>< <<i>", &["<", "é", "< <"]),
        ("<!-- a -->é", &["é"]),
        ("é<br>ü", &["é", "ü"]),
        ("<svg><path d=\"M 1 2\"/></svg>\n", &[]),
        ("", &[]),
        // The name of a tag is all of it, and a drawing closes its `style` at once.
        ("<style-chip>a</style-chip>", &["a"]),
        ("<svg><style/><text>a</text></svg>", &["a"]),
        ("<style>x</styled>x</b>x</Style >a", &["a"]),
        // Only a quoted value can hold the end of a tag.
        ("<a title=\"1 > 0\" href = '>'>a</a>", &["a"]),
        ("<a b\"=x>a\"</a>", &["a\""]),
        ("<a b=c\">a\"</a>", &["a\""]),
        ("<a \"b>a\"</a>", &["a\""]),
        ("<a b='>a", &["<a b='>a"]),
        ("<br/>a", &["a"]),
        ("<!doctype html>a", &["a"]),
        // The ends of a comment.
        ("<!-- x > x -->a", &["a"]),
        ("<!-->a<!--->b<!---->c", &["a", "b", "c"]),
        ("<!-- x --!>a<!-- x -->", &["a"]),
        ("<!----!>a<!--!>x-->b", &["a", "b"]),
        ("<!-- a", &["<!-- a"]),
        ("a &amp; b&#33;", &["a & b!"]),
    ] {
        let candidate =
            json!({"groundingMetadata": {"searchEntryPoint": {"renderedContent": markup}}});
        let read: Vec<String> = source_texts(&candidate)
            .into_iter()
            .map(|(_, _, text)| text)
            .collect();
        assert_eq!(read, texts, "{markup}");
    }
}

/// HTML is delivered as it came, or not at all: no part of it is written anew.
#[test]
fn search_suggestions_go_if_a_text_in_them_matches() {
    let markup = "<b>a &amp; b&nbsp;</b><i>c &mdash; d</i>";
    // The member is read alike wherever it is.
    for holder in [None, Some("searchEntryPoint"), Some("added")] {
        let rendered = json!({"renderedContent": markup, "note": "e"});
        let metadata = match holder {
            None => rendered,
            Some(holder) => json!({holder: rendered}),
        };
        let mut candidate = json!({"groundingMetadata": metadata});

        let before = candidate.clone();
        let mut rewrite = |text: &mut Value| {
            if text == "e" {
                *text = json!("[seen]");
            }
        };
        visit_candidate_sources_mut(&mut candidate, &|_| false, &mut rewrite);
        let rewritten = before.to_string().replace("\"e\"", "\"[seen]\"");
        assert_eq!(candidate.to_string(), rewritten);

        let matches = |text: &str| text.starts_with("c ");
        visit_candidate_sources_mut(&mut candidate, &matches, &mut rewrite);
        let markup = json!(markup).to_string();
        assert_eq!(candidate.to_string(), rewritten.replace(&markup, "\"\""));
    }
}

/// Every byte of the markup is read a fixed number of times. With work that grows
/// with the square of the length, this test takes minutes.
#[test]
fn long_search_suggestions_are_read_in_one_pass() {
    for (piece, shows_text) in [
        ("<!-->", false),
        ("<!-- a -->", false),
        ("<!----!>", false),
        ("<!--", true),
        ("<", true),
        ("</", true),
        ("<b>", false),
        ("<a b='>", false),
        ("<style>", true),
        ("<style></b></style>", false),
        ("&amp;<b>", true),
        ("&", true),
    ] {
        let markup = piece.repeat(200_000);
        let candidate = json!({"groundingMetadata": {"renderedContent": markup}});
        assert_eq!(!source_texts(&candidate).is_empty(), shows_text, "{piece}");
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
