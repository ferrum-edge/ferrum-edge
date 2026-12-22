//! `plugins::utils::ai_request_schemas`: the tool definitions, JSON schemas and
//! template arguments of an AI request. What each plugin does with them is
//! covered by `ai_provider_shape_parity_tests`.

use ferrum_edge::plugins::utils::ai_request_schemas::{
    REPLACED_REQUEST_MEMBER, ReplayedTools, StructuredKind, ToolPart, ToolShape, built_in_tools,
    is_cache_point, replaces_request_members, replayed_tool_lists, request_conflict,
    rewrite_structured_texts, rewrite_tool_texts, structured_members, visit_structured_texts,
    visit_tool_definitions, visit_tool_texts,
};
use ferrum_edge::plugins::utils::json_member_case::REQUEST_MEMBER_CASE;
use serde_json::{Value, json};

fn members(request: &Value) -> Vec<(StructuredKind, String)> {
    structured_members(request)
        .map(|member| (member.kind, member.json_path()))
        .collect()
}

fn lines(request: &Value) -> Vec<String> {
    structured_members(request)
        .map(|member| member.lines())
        .collect()
}

#[test]
fn every_place_of_an_answer_schema_is_known() {
    let schema = json!({"type": "object", "properties": {"b": {"type": "string"}}});
    for (path, request) in [
        (
            "$.response_format",
            json!({"response_format": {"type": "json_schema", "json_schema": {"schema": schema}}}),
        ),
        (
            "$.text.format",
            json!({"input": "hi", "text": {"format": {"type": "json_schema", "schema": schema}}}),
        ),
        ("$.format", json!({"model": "m", "format": schema})),
        (
            "$.output_config.format",
            json!({"messages": [], "output_config": {"format": {"schema": schema}}}),
        ),
        (
            "$.output_format",
            json!({"messages": [], "output_format": {"schema": schema}}),
        ),
        (
            "$.outputConfig.textFormat",
            json!({"messages": [], "outputConfig": {"textFormat": {"structure": {}}}}),
        ),
        (
            "$.generationConfig.responseSchema",
            json!({"generationConfig": {"responseSchema": schema}}),
        ),
        (
            "$.generationConfig.responseJsonSchema",
            json!({"generationConfig": {"responseJsonSchema": schema}}),
        ),
        (
            "$.generation_config.response_schema",
            json!({"generation_config": {"response_schema": schema}}),
        ),
        (
            "$.generation_config.response_json_schema",
            json!({"generation_config": {"response_json_schema": schema}}),
        ),
    ] {
        assert_eq!(
            members(&request),
            [(StructuredKind::AnswerSchema, path.to_string())],
            "{request}"
        );
    }
}

#[test]
fn a_plain_format_or_an_unrelated_member_is_no_schema() {
    for request in [
        json!({"model": "m", "format": "json"}),
        json!({"response_format": "json"}),
        json!({"response_format": null}),
        json!({"response_format": {}}),
        json!({"response_format": {"type": "json_object"}}),
        json!({"response_format": {"type": "json_object", "schema": null}}),
        json!({"model": "m", "text": "hello"}),
        json!({"model": "m", "text": {"verbosity": "low"}}),
        json!({"model": "m", "text": {"format": {"type": "text"}}}),
        json!({"model": "m", "output_config": {"effort": "low"}}),
        json!({"generationConfig": {"responseMimeType": "application/json"}}),
        json!({"chat_template_kwargs": "x"}),
        // An ordinary word counts only in an AI request.
        json!({"format": {"width": "a4"}}),
        json!({"text": {"format": {"bold": "yes"}}}),
        json!({"output_format": {"container": "mp4"}}),
        json!([{"response_format": {"schema": {}}}]),
    ] {
        assert!(members(&request).is_empty(), "{request}");
    }
}

#[test]
fn a_member_is_read_as_one_string_or_name_per_line() {
    let request = json!({
        "model": "m",
        "format": {
            "properties": {"unit": {"description": "One of:\ngram\r\n\"kg\"", "minimum": 3}}
        }
    });
    assert_eq!(
        lines(&request),
        ["properties\nunit\ndescription\nOne of: gram  \"kg\"\nminimum"]
    );

    // The names of the arguments are template variables.
    let request = json!({"chat_template_kwargs": {
        "enable_thinking": true,
        "persona": "brief",
        "documents": [{"title": "t", "text": "x"}]
    }});
    let mut found: Vec<String> = lines(&request)
        .iter()
        .flat_map(|lines| lines.lines())
        .map(str::to_string)
        .collect();
    found.sort();
    assert_eq!(found, ["brief", "t", "text", "title", "x"]);
    assert_eq!(
        lines(&json!({"chat_template_kwargs": {"enable_thinking": true}})),
        [""]
    );
}

/// Bedrock takes the schema as JSON text.
#[test]
fn a_schema_given_as_json_text_is_read_like_a_schema() {
    let with_text = |schema: &str| {
        json!({"messages": [], "outputConfig": {"textFormat": {
            "structure": {"jsonSchema": {"schema": schema}}
        }}})
    };
    let prefix = "structure\njsonSchema\nschema\n";
    for (schema, read) in [
        (
            r#"{"title":"caf\u00e9","type":"object"}"#,
            "title\ncaf\u{e9}\ntype\nobject",
        ),
        // Parsers disagree about this one, so its text is read as it is.
        (
            r#"{"title":"a","title":"b"}"#,
            r#"{"title":"a","title":"b"}"#,
        ),
        ("{not json", "{not json"),
    ] {
        assert_eq!(lines(&with_text(schema)), [format!("{prefix}{read}")]);
    }
}

/// Every text is visited, and only the ones that explain are rewritten.
#[test]
fn a_rewrite_keeps_what_a_schema_accepts() {
    let mut request = json!({
        "model": "m",
        "format": {
            "$comment": "x",
            "type": "object",
            "title": "x",
            "description": "x",
            "required": ["description"],
            "properties": {
                // Properties that are named like a keyword are properties.
                "description": {"type": "string", "description": "x"},
                "default": {"type": "string", "enum": ["a", "b"], "default": "x"},
                "enum": {"const": "a", "examples": ["x", {"title": "x"}]},
                "list": {"type": "array", "items": {"anyOf": [{"title": "x"}, {"pattern": "^a"}]}}
            },
            "$defs": {"title": {"format": "email", "example": "x"}}
        },
        "chat_template_kwargs": {"persona": "x", "documents": [{"text": "x"}], "limit": 3}
    });
    let before = request.clone();

    let mut read = Vec::new();
    visit_structured_texts(&before, &mut |text| read.push(text));
    for text in [
        "x",
        "a",
        "b",
        "^a",
        "email",
        "properties",
        "list",
        "persona",
    ] {
        assert!(read.contains(&text), "{text} is not visited");
    }

    let mut rewritten = 0;
    rewrite_structured_texts(&mut request, &mut |text| {
        assert_eq!(text, "x");
        rewritten += 1;
        *text = "y".to_string();
    });
    assert_eq!(rewritten, read.iter().filter(|text| **text == "x").count());
    let expected = before.to_string().replace("\"x\"", "\"y\"");
    assert_eq!(request.to_string(), expected);
}

#[test]
fn a_template_argument_can_replace_a_member() {
    for (arguments, replaces) in [
        (json!({"messages": []}), true),
        (json!({"tools": [{"name": "a"}]}), true),
        (json!({"chat_template": "x"}), true),
        (json!({"messages": null, "tools": null}), false),
        (json!({"documents": [], "enable_thinking": true}), false),
        // Template variables are exact names.
        (json!({"Messages": []}), false),
        (json!([{"messages": []}]), false),
    ] {
        let request = json!({"messages": [], "chat_template_kwargs": arguments});
        let batch = json!({"requests": [{"params": request}]});
        for body in [request, batch] {
            assert_eq!(replaces_request_members(&body), replaces, "{body}");
            assert_eq!(
                request_conflict(&body),
                replaces.then_some(REPLACED_REQUEST_MEMBER),
                "{body}"
            );
        }
    }
    assert!(!replaces_request_members(
        &json!({"messages": [], "tools": [], "chat_template": "x"})
    ));
    assert_eq!(
        request_conflict(&json!({"messages": [], "Chat_Template_Kwargs": {"messages": []}})),
        Some(REQUEST_MEMBER_CASE)
    );
}

fn definitions(request: &Value) -> Vec<(String, ToolShape, ToolPart)> {
    let mut definitions = Vec::new();
    visit_tool_definitions(request, &mut |path, member| {
        definitions.push((path.to_string(), member.shape, member.part));
    });
    definitions
}

#[test]
fn a_replayed_tool_list_has_the_kind_of_its_item() {
    let request = json!({"input": [
        {"type": "tool_search_output", "tools": [1]},
        {"type": "message", "tools": [2]},
        {"type": "mcp_list_tools"},
        {"type": "mcp_list_tools", "tools": null},
        "mcp_list_tools"
    ]});
    let lists: Vec<_> = replayed_tool_lists(&request).collect();
    assert_eq!(
        lists,
        [
            (0, ReplayedTools::SearchResult, &json!([1])),
            (3, ReplayedTools::McpListing, &Value::Null)
        ]
    );
    for request in [json!({"input": "x"}), json!({}), json!([])] {
        assert_eq!(replayed_tool_lists(&request).count(), 0, "{request}");
    }
}

#[test]
fn a_built_in_tool_has_one_name_in_both_spellings() {
    let names = |entry: Value| -> Vec<_> { built_in_tools(&entry).map(|tool| tool.name).collect() };
    for entry in [
        json!({"urlContext": {}, "functionDeclarations": [], "googleSearch": {}}),
        json!({"url_context": {}, "function_declarations": [], "google_search": {}}),
        json!({"url_context": {}, "urlContext": {}, "googleSearch": {}, "retrieval": null}),
    ] {
        assert_eq!(names(entry), ["googleSearch", "urlContext"]);
    }
    for entry in [
        json!({"type": "google_search"}),
        json!({"googlesearch": {}}),
        json!("googleSearch"),
        json!(["googleSearch"]),
    ] {
        assert!(names(entry.clone()).is_empty(), "{entry}");
    }
}

#[test]
fn a_cache_point_is_an_entry_with_nothing_else() {
    for (entry, expected) in [
        (json!({"cachePoint": {"type": "default"}}), true),
        (
            json!({"toolSpec": null, "cachePoint": {"type": "default"}}),
            true,
        ),
        (json!({"cachePoint": null}), false),
        (json!({"cachePoint": {}, "name": "a"}), false),
        (json!({"toolSpec": {}, "cachePoint": {}}), false),
        (json!({"name": "cachePoint"}), false),
        (json!({}), false),
        (json!("cachePoint"), false),
    ] {
        assert_eq!(is_cache_point(&entry), expected, "{entry}");
    }
}

#[test]
fn every_member_of_a_definition_has_a_shape_and_a_part() {
    use ToolPart::{Description, Name, Other, Parameters};
    use ToolShape::{BedrockSpec, Function, GeminiDeclaration, LegacyFunction};

    let request = json!({
        "model": "m",
        "tools": [
            {"type": "function", "function": {
                "name": "a", "description": "b", "parameters": {}, "strict": true, "returns": {}
            }},
            {"name": "a", "input_schema": {}, "cache_control": {"type": "ephemeral"}},
            {"type": "namespace", "name": "a", "tools": [{"type": "custom", "name": "b"}]},
            {"type": "mcp", "server_label": "a", "server_description": "b", "headers": {"c": "d"}},
            {"functionDeclarations": [{"name": "a", "response": {}}]}
        ],
        "toolConfig": {"tools": [{"toolSpec": {"name": "a", "inputSchema": {"json": {}}}}]},
        "functions": [{"name": "a", "parameters": {}}],
        "input": [
            {"type": "message", "tools": [{"name": "a"}]},
            {"type": "mcp_list_tools", "tools": [{"name": "a"}]}
        ]
    });
    let expected = [
        (".tools[0].function.name", Function, Name),
        (".tools[0].function.description", Function, Description),
        (".tools[0].function.parameters", Function, Parameters),
        (".tools[0].function.returns", Function, Other),
        (".tools[1].name", Function, Name),
        (".tools[1].input_schema", Function, Other),
        (".tools[2].name", Function, Name),
        (".tools[2].tools[0].name", Function, Name),
        (".tools[3].server_description", Function, Description),
        (
            ".tools[4].functionDeclarations[0].name",
            GeminiDeclaration,
            Name,
        ),
        (
            ".tools[4].functionDeclarations[0].response",
            GeminiDeclaration,
            Other,
        ),
        (".toolConfig.tools[0].toolSpec.name", BedrockSpec, Name),
        (
            ".toolConfig.tools[0].toolSpec.inputSchema",
            BedrockSpec,
            Other,
        ),
        (".functions[0].name", LegacyFunction, Name),
        (".functions[0].parameters", LegacyFunction, Parameters),
        (".input[1].tools[0].name", Function, Name),
    ]
    .map(|(path, shape, part)| (path.to_string(), shape, part));
    assert_eq!(definitions(&request), expected);
}

/// The request does not say which shape of an entry a backend reads.
#[test]
fn an_entry_is_read_in_every_shape_it_has() {
    let request = json!({"tools": [{
        "name": "a",
        "function": {"name": "b"},
        "toolSpec": {"name": "c"},
        "functionDeclarations": [{"name": "d"}],
        "function_declarations": {"name": "e"},
        "custom": {"name": "f"},
        "tools": [{"name": "g"}]
    }]});
    let mut names = Vec::new();
    visit_tool_texts(&request, &mut |text| names.push(text));
    names.sort_unstable();
    assert_eq!(names, ["a", "b", "c", "d", "e", "f", "g"]);
}

/// `functions` is an ordinary word, and only a list of objects lists tools.
#[test]
fn an_unrelated_member_is_no_tool_list() {
    for request in [
        json!({"functions": [{"name": "a", "description": "b"}]}),
        json!({"model": "m", "functions": ["a"]}),
        json!({"tools": "a"}),
        json!({"tools": ["a", 1, null]}),
        json!({"tools": null, "toolConfig": {"toolChoice": {"auto": {}}}}),
        json!({"input": "a", "toolConfig": "b"}),
    ] {
        assert!(definitions(&request).is_empty(), "{request}");
    }
}

#[test]
fn a_rewrite_keeps_what_a_tool_accepts() {
    let schema = json!({
        "type": "object",
        "title": "x",
        "properties": {
            "description": {"type": "string", "description": "x", "enum": ["x"], "default": "x"},
            "x": {"const": "x", "examples": ["x", {"x": "x"}]}
        },
        "required": ["x"]
    });
    let rewritten = json!({
        "type": "object",
        "title": "y",
        "properties": {
            "description": {"type": "string", "description": "y", "enum": ["x"], "default": "y"},
            "x": {"const": "x", "examples": ["y", {"x": "y"}]}
        },
        "required": ["x"]
    });
    let request = |schema: &Value, text: &str| {
        json!({
            "model": "m",
            "tools": [
                {"type": "function", "function": {
                    "name": "x", "description": text, "parameters": schema
                }},
                {"type": "namespace", "name": "x", "description": text, "tools": [
                    {"name": "x", "input_schema": schema, "input_examples": [{"x": text}]}
                ]},
                {"functionDeclarations": [{"name": "x", "response": schema}]},
                {"type": "mcp", "server_url": "x", "server_description": text}
            ],
            "toolConfig": {"tools": [{"toolSpec": {"name": "x", "inputSchema": {"json": schema}}}]},
            "functions": [{"name": "x", "parameters": schema}],
            "input": [
                {"type": "tool_search_output", "tools": [{"name": "x", "description": text}]},
                {"type": "message", "tools": [{"name": "x", "description": "x"}]}
            ]
        })
    };
    let mut actual = request(&schema, "x");
    rewrite_tool_texts(&mut actual, &mut |text| {
        if text == "x" {
            *text = "y".to_string();
        }
    });
    assert_eq!(actual, request(&rewritten, "y"));
}
