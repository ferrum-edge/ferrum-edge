//! `plugins::utils::ai_message_shapes`: the request shapes shared by the AI
//! plugins. What each plugin does with them is covered by
//! `ai_provider_shape_parity_tests`.

use ferrum_edge::plugins::utils::ai_message_shapes::{
    ContextKind, ContextValue, PromptSideText, TextPath, for_each_gemini_content,
    for_each_gemini_content_mut, for_each_request_document, for_each_request_document_mut,
    has_prompt_side_text, is_context_block, is_request_batch, one_or_many, request_batches,
    rewrite_cohere_tools, rewrite_context_block, rewrite_gemini_tool_json,
    rewrite_prompt_side_texts, rewrite_rag_document, rewrite_tool_output, visit_cohere_tools,
    visit_context_block, visit_context_block_parts, visit_gemini_tool_json,
    visit_prompt_side_texts, visit_rag_document, visit_tool_output,
};
use serde_json::{Value, json};

type Seen = Vec<(ContextKind, String, String)>;

fn record(seen: &mut Seen, kind: ContextKind, path: &TextPath<'_>, value: ContextValue<'_>) {
    seen.push((kind, path.to_string(), value.text().into_owned()));
}

fn context_texts(block: &Value) -> Seen {
    let mut seen = Vec::new();
    let recognized = visit_context_block(block, &mut |kind, path, value| {
        record(&mut seen, kind, path, value);
    });
    assert_eq!(recognized, is_context_block(block), "{block}");
    seen
}

fn seen(kind: ContextKind, path: &str, text: &str) -> (ContextKind, String, String) {
    (kind, path.to_string(), text.to_string())
}

/// The strings a reader visits, and those its rewriting twin visits. The two
/// must agree, or a value one plugin reports is not the value it redacts.
fn assert_twins(
    label: &str,
    value: &Value,
    read: impl FnOnce(&Value, &mut Vec<String>),
    rewrite: impl FnOnce(&mut Value, &mut dyn FnMut(&mut String)),
) {
    let mut read_strings = Vec::new();
    read(value, &mut read_strings);

    let mut rewritten_strings = Vec::new();
    let mut rewritten = value.clone();
    rewrite(&mut rewritten, &mut |text: &mut String| {
        rewritten_strings.push(std::mem::replace(text, "[seen]".to_string()));
    });
    assert_eq!(rewritten_strings, read_strings, "{label}");
    assert_eq!(
        rewritten.to_string().matches("[seen]").count(),
        read_strings.len(),
        "{label}: every visited string must be replaced in place"
    );
}

/// One block of every shape, with text, plumbing, and nesting.
fn context_blocks() -> Vec<Value> {
    vec![
        json!({
            "type": "document",
            "title": "title",
            "context": "context",
            "source": {"type": "text", "media_type": "text/plain", "data": "data"}
        }),
        json!({
            "type": "document",
            "source": {"type": "content", "content": ["one", {"type": "text", "text": "two"}]}
        }),
        json!({"type": "document", "source": {"type": "content", "content": "whole"}}),
        json!({"document": {
            "name": "name",
            "context": "context",
            "format": "txt",
            "source": {"text": "text"}
        }}),
        json!({"type": "document", "document": {"id": "1", "data": {"a": "x", "b": ["y"]}}}),
        json!({
            "type": "search_result",
            "source": "https://kb.example.com/1",
            "title": "title",
            "content": [{"type": "text", "text": "body"}]
        }),
        json!({"searchResult": {"source": "kb", "title": "t", "content": [{"text": "body"}]}}),
        json!({"type": "tool_result", "tool_use_id": "toolu_1", "content": "plain"}),
        json!({"type": "tool_result", "tool_use_id": "toolu_1", "content": [
            {"type": "text", "text": "text"},
            {"type": "image", "source": {"type": "base64", "data": "aGVsbG8="}},
            {"type": "document", "source": {"type": "text", "data": "doc"}},
            {"type": "search_result", "source": "s", "title": "t", "content": []}
        ]}),
        json!({"type": "web_search_tool_result", "tool_use_id": "srvtoolu_1", "content": [{
            "type": "web_search_result",
            "url": "https://example.com",
            "title": "title",
            "page_age": "1 day",
            "encrypted_content": "opaque"
        }]}),
        json!({"type": "web_fetch_tool_result", "tool_use_id": "srvtoolu_1", "content": {
            "type": "web_fetch_result",
            "content": {"type": "document", "source": {"type": "text", "data": "page"}},
            "url": "https://example.com"
        }}),
        json!({"toolResult": {"toolUseId": "tooluse_1", "status": "success", "content": [
            {"text": "text"},
            {"json": {"b": "first", "a": [1, true, null, "second"]}},
            {"document": {"name": "n", "source": {"text": "doc"}}},
            {"image": {"format": "png", "source": {"bytes": "aGVsbG8="}}}
        ]}}),
        json!({"functionResponse": {"name": "f", "response": {"k": {"n": "v"}}}}),
        json!({"function_response": {"name": "f", "response": {"k": "v"}}}),
        json!({"codeExecutionResult": {"outcome": "OUTCOME_OK", "output": "out"}}),
        json!({"executable_code": {"language": "PYTHON", "code": "print(1)"}}),
        json!({"type": "function_call", "name": "f", "arguments": "{\"k\":\"v\"}"}),
        json!({"type": "function_call_output", "call_id": "c", "output": [
            {"type": "input_text", "text": "text"},
            {"type": "input_image", "image_url": "data:image/png;base64,aGVsbG8="}
        ]}),
        json!({"type": "shell_call", "action": {"commands": ["ls", "pwd"], "timeout_ms": 5}}),
        json!({"type": "shell_call_output", "output": [
            {"stdout": "o", "stderr": "e", "outcome": {"type": "exit", "exit_code": 0}}
        ]}),
        json!({"type": "file_search_call", "queries": ["q1", "q2"], "results": [
            {"file_id": "file_1", "filename": "a.txt", "text": "hit"}
        ]}),
        json!({"type": "image_generation_call", "result": "aGVsbG8="}),
        json!({"type": "mcp_approval_response", "approve": false, "reason": "no"}),
    ]
}

#[test]
fn a_context_block_is_rewritten_exactly_where_it_is_read() {
    for block in context_blocks() {
        assert!(is_context_block(&block), "{block}");
        assert_twins(
            &block.to_string(),
            &block,
            |block, strings| {
                visit_context_block(block, &mut |_, _, value| {
                    value.each_string(&mut |text| strings.push(text.to_string()));
                });
            },
            |block, rewrite| {
                rewrite_context_block(block, rewrite);
            },
        );
    }
}

/// Of the same shapes, an answer is read for what a tool returned and for the
/// code that a model ran.
#[test]
fn a_tool_output_is_rewritten_exactly_where_it_is_read() {
    // The other members of the last block must not hide either of its results.
    let mut blocks = context_blocks();
    blocks.push(json!({
        "type": "mcp_tool_result",
        "content": "typed",
        "document": {"name": "outside"},
        "searchResult": {"title": "outside"},
        "toolResult": {"content": [{"text": "wrapped"}]}
    }));
    for block in &blocks {
        let mut strings = Vec::new();
        visit_tool_output(block, &mut |_, _, value| {
            value.each_string(&mut |text| strings.push(text.to_string()));
        });
        let is_tool_output = block["type"]
            .as_str()
            .is_some_and(|block_type| block_type.ends_with("tool_result"))
            || ["toolResult", "codeExecutionResult", "executable_code"]
                .iter()
                .any(|member| block.get(*member).is_some());
        assert_eq!(!strings.is_empty(), is_tool_output, "{block}");
        assert!(!strings.iter().any(|text| text == "outside"), "{block}");

        assert_twins(
            &block.to_string(),
            block,
            |block, strings| {
                visit_tool_output(block, &mut |_, _, value| {
                    value.each_string(&mut |text| strings.push(text.to_string()));
                });
            },
            rewrite_tool_output,
        );
    }
}

/// What a tool that Google ran was asked for and returned is read beside whatever
/// else a part is. It does not make a block of the part, and inside a tool result
/// the same names belong to the tool.
#[test]
fn hosted_gemini_tools_are_read_beside_the_rest_of_a_part() {
    for (part, is_block, expected) in [
        (
            json!({"toolCall": {"toolType": "x", "args": {"k": "v"}}}),
            false,
            vec![seen(ContextKind::ToolArguments, ".toolCall.args", "k\nv")],
        ),
        (
            json!({"text": "x", "tool_response": {"response": {"k": "v"}}}),
            false,
            vec![seen(
                ContextKind::ToolResult,
                ".tool_response.response",
                "k\nv",
            )],
        ),
        (
            json!({
                "toolResponse": {"response": "v"},
                "functionResponse": {"name": "x", "response": "w"}
            }),
            true,
            vec![
                seen(ContextKind::ToolResult, ".toolResponse.response", "v"),
                seen(ContextKind::ToolResult, ".functionResponse.response", "w"),
            ],
        ),
    ] {
        assert_eq!(is_context_block(&part), is_block, "{part}");
        assert_eq!(context_texts(&part), expected, "{part}");
        assert_twins(
            &part.to_string(),
            &part,
            |part, strings| {
                visit_context_block(part, &mut |_, _, value| {
                    value.each_string(&mut |text| strings.push(text.to_string()));
                });
            },
            |part, rewrite| {
                rewrite_context_block(part, rewrite);
            },
        );
    }
}

/// What a part of a Gemini answer says about its tools, apart from the function
/// call and the code, which have readers of their own.
#[test]
fn the_tool_json_of_a_gemini_part_is_rewritten_exactly_where_it_is_read() {
    for (part, expected) in [
        (
            json!({"functionResponse": {"id": "x", "name": "x", "response": {"k": {"n": ["v", 1]}}}}),
            Some((ContextKind::ToolResult, ".functionResponse.response")),
        ),
        (
            json!({"function_response": {"name": "x", "response": {"k": "v"}}}),
            Some((ContextKind::ToolResult, ".function_response.response")),
        ),
        (
            json!({"toolCall": {"id": "x", "toolType": "x", "args": {"queries": ["v"]}}}),
            Some((ContextKind::ToolArguments, ".toolCall.args")),
        ),
        (
            json!({"tool_call": {"tool_type": "x", "args": {"query": "v"}}}),
            Some((ContextKind::ToolArguments, ".tool_call.args")),
        ),
        (
            json!({"toolResponse": {"id": "x", "toolType": "x", "response": {"k": ["v"]}}}),
            Some((ContextKind::ToolResult, ".toolResponse.response")),
        ),
        (
            json!({"tool_response": {"tool_type": "x", "response": "v"}}),
            Some((ContextKind::ToolResult, ".tool_response.response")),
        ),
        (
            json!({"functionCall": {"name": "x", "args": {"k": "x"}}}),
            None,
        ),
        (json!({"codeExecutionResult": {"output": "x"}}), None),
        (
            json!({"toolResponse": {"toolType": "x"}, "text": "x"}),
            None,
        ),
        (json!("x"), None),
    ] {
        let mut read = Vec::new();
        visit_gemini_tool_json(&part, &mut |kind, path, value| {
            value.each_string(&mut |text| read.push((kind, path.to_string(), text.to_string())));
        });
        let expected: Vec<_> = expected
            .map(|(kind, path)| (kind, path.to_string(), "v".to_string()))
            .into_iter()
            .collect();
        assert_eq!(read, expected, "{part}");

        assert_twins(
            &part.to_string(),
            &part,
            |part, strings| {
                visit_gemini_tool_json(part, &mut |_, _, value| {
                    value.each_string(&mut |text| strings.push(text.to_string()));
                });
            },
            rewrite_gemini_tool_json,
        );
    }
}

#[test]
fn context_text_carries_its_kind_and_path() {
    let block = json!({"type": "tool_result", "tool_use_id": "toolu_1", "content": [
        {"type": "text", "text": "plain"},
        {"type": "document", "title": "title", "source": {
            "type": "content", "content": [{"type": "text", "text": "page"}]
        }}
    ]});
    assert_eq!(
        context_texts(&block),
        [
            seen(ContextKind::ToolResult, ".content[0]", "plain"),
            seen(ContextKind::Document, ".content[1].title", "title"),
            seen(
                ContextKind::Document,
                ".content[1].source.content[0]",
                "page"
            ),
        ]
    );

    let item = json!({
        "type": "mcp_call",
        "name": "lookup",
        "arguments": "{}",
        "output": "found"
    });
    assert_eq!(
        context_texts(&item),
        [
            seen(ContextKind::ToolArguments, ".arguments", "{}"),
            seen(ContextKind::ToolResult, ".output", "found"),
        ]
    );
}

#[test]
fn tool_json_is_one_text_with_member_names_and_no_escapes() {
    let block = json!({"toolResult": {"toolUseId": "t", "content": [
        {"json": {"note": "line \"one\"", "rows": [{"cell": "two"}], "count": 3}}
    ]}});
    let texts = context_texts(&block);
    assert_eq!(texts.len(), 1);
    let (kind, path, text) = &texts[0];
    assert_eq!(*kind, ContextKind::ToolResult);
    assert_eq!(path, ".toolResult.content[0].json");
    let mut lines: Vec<&str> = text.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        ["cell", "count", "line \"one\"", "note", "rows", "two"]
    );
}

/// Bedrock Converse and Gemini blocks carry no `type`, and a server may ignore
/// one it does not know. The member is read, and the caller still has to read
/// the rest of the block.
#[test]
fn an_unknown_type_does_not_hide_a_union_member() {
    for (block, kind, path) in [
        (
            json!({"type": "note", "toolResult": {"content": [{"text": "found"}]}}),
            ContextKind::ToolResult,
            ".toolResult.content[0]",
        ),
        (
            json!({"type": "text", "text": "hi", "document": {"source": {"text": "found"}}}),
            ContextKind::Document,
            ".document.source.text",
        ),
        (
            json!({"type": "note", "functionResponse": {"response": "found"}}),
            ContextKind::ToolResult,
            ".functionResponse.response",
        ),
    ] {
        assert!(!is_context_block(&block), "{block}");
        assert_eq!(
            context_texts(&block),
            [seen(kind, path, "found")],
            "{block}"
        );
        let mut rewritten = block.clone();
        assert!(!rewrite_context_block(&mut rewritten, &mut |text| {
            assert_eq!(text, "found");
            *text = "masked".to_string();
        }));
        assert_eq!(
            rewritten.to_string(),
            block.to_string().replace("found", "masked")
        );
    }

    let block = json!({"type": "note", "toolResult": {"content": [{"text": "a"}, {"text": "b"}]}});
    let mut runs = Vec::new();
    assert!(!visit_context_block_parts(&block, &mut |parts| runs.push(parts.len())));
    assert_eq!(runs, [2]);

    // Inside a tool result such an object is data: its other members are read.
    let block = json!({"type": "tool_result", "content": [
        {"type": "note", "document": {"name": "n"}, "title": "t"}
    ]});
    let mut texts = Vec::new();
    assert!(visit_context_block(&block, &mut |_, _, value| {
        value.each_string(&mut |text| texts.push(text));
    }));
    texts.sort_unstable();
    assert_eq!(texts, ["n", "t"]);
}

#[test]
fn encoded_content_and_references_are_not_text() {
    for block in [
        json!({"type": "document", "source": {
            "type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQ="
        }}),
        // An explicit non-text type wins over a text media type.
        json!({"type": "document", "source": {
            "type": "base64", "media_type": "text/plain", "data": "aGVsbG8="
        }}),
        json!({"type": "document", "source": {"type": "file", "file_id": "file_1"}}),
        json!({"type": "document", "source": {"type": "url", "url": "https://example.com/a"}}),
        json!({"document": {"format": "pdf", "source": {"bytes": "JVBERi0xLjQ="}}}),
        json!({"type": "tool_result", "content": [
            {"type": "image", "source": {"type": "base64", "data": "aGVsbG8="}}
        ]}),
        json!({"type": "web_search_tool_result", "content": [
            {"type": "web_search_result", "encrypted_content": "opaque"}
        ]}),
        json!({"type": "computer_call_output", "output": {
            "type": "computer_screenshot", "image_url": "data:image/png;base64,aGVsbG8="
        }}),
        json!({"type": "image_generation_call", "result": "aGVsbG8="}),
    ] {
        assert!(is_context_block(&block), "{block}");
        assert_eq!(context_texts(&block), Seen::new(), "{block}");
    }
}

#[test]
fn a_document_source_without_a_type_is_text_by_its_media_type() {
    let block = json!({"type": "document", "source": {"media_type": "Text/Markdown", "data": "d"}});
    assert_eq!(
        context_texts(&block),
        [seen(ContextKind::Document, ".source.data", "d")]
    );
    let block = json!({"type": "document", "source": {"media_type": "image/png", "data": "d"}});
    assert_eq!(context_texts(&block), Seen::new());
}

#[test]
fn blocks_a_plugin_attributes_itself_are_not_context_blocks() {
    for block in [
        json!({"type": "text", "text": "hello"}),
        json!({"text": "hello"}),
        json!({"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}),
        json!({"type": "tool_use", "name": "f", "input": {"k": "v"}}),
        json!({"toolUse": {"name": "f", "input": {"k": "v"}}}),
        json!({"functionCall": {"name": "f", "args": {"k": "v"}}}),
        json!({"role": "user", "content": "hello"}),
        // A member of the right name and the wrong type is not a block.
        json!({"document": "hello"}),
        json!("hello"),
        json!(null),
    ] {
        assert_eq!(context_texts(&block), Seen::new(), "{block}");
        assert!(!is_context_block(&block), "{block}");
        let mut rewritten = block.clone();
        assert!(!rewrite_context_block(&mut rewritten, &mut |text| {
            text.clear();
        }));
        assert_eq!(rewritten, block);
    }
}

#[test]
fn adjacent_text_parts_are_found_at_every_level() {
    let page = json!([{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]);
    let block = json!({"type": "tool_result", "content": [
        {"type": "text", "text": "c"},
        {"type": "document", "source": {"type": "content", "content": page}}
    ]});
    let mut lists = Vec::new();
    assert!(visit_context_block_parts(&block, &mut |parts| {
        lists.push(parts.to_vec());
    }));
    assert_eq!(lists.len(), 2);
    assert_eq!(Value::Array(lists[0].clone()), block["content"]);
    assert_eq!(Value::Array(lists[1].clone()), page);
}

fn batch_paths(json: &Value) -> Vec<(String, bool)> {
    request_batches(json)
        .flat_map(|batch| {
            batch
                .requests()
                .enumerate()
                .map(move |(index, request)| (batch.request_path(index), request.is_some()))
        })
        .collect()
}

#[test]
fn batch_layouts_are_recognized_by_their_request_member() {
    let anthropic = json!({"requests": [
        {"custom_id": "a", "params": {"model": "one"}},
        {"custom_id": "b"},
        {"custom_id": "c", "params": "not an object"}
    ]});
    assert_eq!(
        batch_paths(&anthropic),
        [
            ("$.requests[0].params".to_string(), true),
            ("$.requests[1].params".to_string(), false),
            ("$.requests[2].params".to_string(), false),
        ]
    );
    assert!(is_request_batch(&anthropic));

    for member in ["input_config", "inputConfig"] {
        let gemini = json!({"batch": {
            (member): {"requests": {"requests": [{"request": {"contents": []}}]}}
        }});
        assert_eq!(
            batch_paths(&gemini),
            [(
                format!("$.batch.{member}.requests.requests[0].request"),
                true
            )]
        );
        assert!(is_request_batch(&gemini));
    }

    for other in [
        json!({"requests": []}),
        json!({"requests": [{"id": 1}, {"id": 2}]}),
        json!({"requests": {"params": {}}}),
        // Gemini `batchEmbedContents` entries are not complete requests.
        json!({"requests": [{"model": "m", "content": {"parts": []}}]}),
        json!({"batch": {"input_config": {"file_name": "files/1"}}}),
        json!([{"params": {}}]),
    ] {
        assert!(batch_paths(&other).is_empty(), "{other}");
        assert!(!is_request_batch(&other), "{other}");
    }
    // An envelope whose only request members are unreadable is still a batch
    // layout, so a policy can refuse its entries, but not a batch of requests.
    let unreadable = json!({"requests": [{"params": "text"}]});
    assert_eq!(batch_paths(&unreadable).len(), 1);
    assert!(!is_request_batch(&unreadable));
}

#[test]
fn request_documents_are_the_body_or_the_entries_of_a_batch() {
    let documents = |json: &Value| {
        let mut read = Vec::new();
        for_each_request_document(json, &mut |document| read.push(document.clone()));

        let mut written = Vec::new();
        let mut copy = json.clone();
        for_each_request_document_mut(&mut copy, &mut |document| written.push(document.clone()));
        assert_eq!(written, read);
        assert_eq!(copy, *json);
        read
    };

    let plain = json!({"model": "one", "messages": []});
    assert_eq!(documents(&plain), vec![plain.clone()]);

    let first = json!({"model": "one"});
    let second = json!({"requests": [{"params": {"model": "nested"}}]});
    let batch = json!({"requests": [{"params": first}, {"custom_id": "x"}, {"params": second}]});
    assert_eq!(
        documents(&batch),
        [first.clone(), second],
        "a nested batch is not expanded"
    );

    // Another top-level member makes the envelope a document as well.
    let mixed = json!({"system": "s", "requests": [{"params": first}]});
    assert_eq!(documents(&mixed), [mixed.clone(), first]);
}

#[test]
fn gemini_contents_are_read_as_a_list_or_a_bare_object() {
    let contents = |json: &Value| {
        let mut read = Vec::new();
        for_each_gemini_content(json, &mut |path, content| {
            read.push((path.to_string(), content.clone()));
        });
        let mut written = Vec::new();
        for_each_gemini_content_mut(&mut json.clone(), &mut |content| {
            written.push(content.clone());
        });
        let read_values: Vec<Value> = read.iter().map(|(_, content)| content.clone()).collect();
        assert_eq!(written, read_values);
        read
    };
    let content = json!({"parts": [{"text": "hi"}]});
    for (json, path) in [
        (json!({"contents": [content]}), ".contents[0]"),
        (json!({"contents": content}), ".contents[0]"),
        (json!({"content": content}), ".content"),
        (
            json!({"requests": [{"content": content}]}),
            ".requests[0].content",
        ),
    ] {
        assert_eq!(contents(&json), [(path.to_string(), content.clone())]);
    }
    assert!(contents(&json!({"content": "text", "contents": "text"})).is_empty());

    assert_eq!(one_or_many(Some(&json!([1, 2]))).len(), 2);
    assert_eq!(one_or_many(Some(&json!({"text": "hi"}))).len(), 1);
    assert!(one_or_many(Some(&json!("text"))).is_empty());
    assert!(one_or_many(None).is_empty());
}

#[test]
fn cohere_tools_are_read_and_rewritten_alike() {
    let turn = json!({
        "tool_calls": [{"name": "f", "parameters": {"q": "one"}}],
        "tool_results": [
            {"call": {"name": "f", "parameters": {"q": "two"}}, "outputs": [{"k": "three"}]},
            {"content": "not a Cohere result"}
        ]
    });
    let mut seen_values = Vec::new();
    visit_cohere_tools(&turn, &mut |kind, path, value| {
        let mut strings = Vec::new();
        value.each_string(&mut |text| strings.push(text.to_string()));
        seen_values.push((kind, path.to_string(), strings.join(",")));
    });
    assert_eq!(
        seen_values,
        [
            seen(
                ContextKind::ToolArguments,
                ".tool_calls[0].parameters",
                "one"
            ),
            seen(
                ContextKind::ToolArguments,
                ".tool_results[0].call.parameters",
                "two"
            ),
            seen(ContextKind::ToolResult, ".tool_results[0].outputs", "three"),
        ]
    );
    assert_twins(
        "cohere tools",
        &turn,
        |turn, strings| {
            visit_cohere_tools(turn, &mut |_, _, value| {
                value.each_string(&mut |text| strings.push(text.to_string()));
            });
        },
        |turn, rewrite| rewrite_cohere_tools(turn, rewrite),
    );
}

#[test]
fn rag_documents_are_read_and_rewritten_alike() {
    for (document, expected) in [
        (json!("whole"), vec!["whole"]),
        (
            json!({"id": "1", "title": "t", "_excludes": ["url"], "url": "hidden"}),
            vec!["t"],
        ),
        (
            json!({"_excludes": "url", "url": "hidden", "snippet": "s"}),
            vec!["s"],
        ),
        // A flat map may have a member called `type`.
        (json!({"type": "memo"}), vec!["memo"]),
        (
            json!({"document": {"k": "v"}, "snippet": "s", "type": "memo"}),
            vec!["v", "s", "memo"],
        ),
        // Cohere v2 keeps the map under `data`.
        (
            json!({"id": "1", "data": {"snippet": "s", "tags": ["x"]}}),
            vec!["s", "x"],
        ),
        // Content parts are read as such.
        (
            json!({"type": "document", "source": {"type": "text", "data": "d"}}),
            vec!["d"],
        ),
        (
            json!({"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}),
            vec![],
        ),
    ] {
        let read = |document: &Value, strings: &mut Vec<String>| {
            visit_rag_document(document, &mut |kind, _, value| {
                assert_eq!(kind, ContextKind::Document);
                value.each_string(&mut |text| strings.push(text.to_string()));
            });
        };
        let mut strings = Vec::new();
        read(&document, &mut strings);
        assert_eq!(strings, expected, "{document}");
        assert_twins(
            &document.to_string(),
            &document,
            read,
            |document, rewrite| {
                rewrite_rag_document(document, rewrite);
            },
        );
    }
}

#[test]
fn prompt_side_texts_are_read_and_rewritten_alike() {
    use PromptSideText::{Insertion, Template};
    for (request, expected) in [
        (
            json!({"model": "m", "suffix": "s", "template": "t"}),
            vec![(Insertion, ".suffix", "s"), (Template, ".template", "t")],
        ),
        (
            json!({"prompt": "p", "suffix": "s"}),
            vec![(Insertion, ".suffix", "s")],
        ),
        (
            json!({"messages": [], "chat_template": "c"}),
            vec![(Template, ".chat_template", "c")],
        ),
        (
            json!({
                "input_prefix": "a",
                "input_suffix": [1, "b", 2],
                "input_extra": [{"filename": "f", "text": "t"}]
            }),
            vec![
                (Insertion, ".input_prefix", "a"),
                (Insertion, ".input_suffix[1]", "b"),
                (Insertion, ".input_extra[0].filename", "f"),
                (Insertion, ".input_extra[0].text", "t"),
            ],
        ),
        // Ordinary words count only as strings of a completion request.
        (json!({"suffix": "s", "template": "t"}), vec![]),
        (
            json!({"model": "m", "suffix": ["s"], "template": {"a": "t"}}),
            vec![],
        ),
        (
            json!({"model": "m", "suffix": "", "template": null}),
            vec![],
        ),
        (json!(["suffix"]), vec![]),
    ] {
        let mut seen = Vec::new();
        visit_prompt_side_texts(&request, &mut |kind, path, text| {
            seen.push((kind, path.to_string(), text));
        });
        let expected: Vec<_> = expected
            .into_iter()
            .map(|(kind, path, text)| (kind, path.to_string(), text))
            .collect();
        assert_eq!(seen, expected, "{request}");
        assert_eq!(has_prompt_side_text(&request), !expected.is_empty());
        assert_twins(
            &request.to_string(),
            &request,
            |request, strings| {
                visit_prompt_side_texts(request, &mut |_, _, text| strings.push(text.to_string()));
            },
            |request, rewrite| {
                rewrite_prompt_side_texts(request, &mut |_, text| rewrite(text));
            },
        );
    }
}
