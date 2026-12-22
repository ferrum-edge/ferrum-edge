//! `plugins::utils::ai_request_schemas`: the JSON schemas and template arguments
//! of an AI request. What each plugin does with them is covered by
//! `ai_provider_shape_parity_tests`.

use ferrum_edge::plugins::utils::ai_request_schemas::{
    REPLACED_REQUEST_MEMBER, StructuredKind, replaces_request_members, request_conflict,
    rewrite_structured_texts, structured_members, visit_structured_texts,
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
