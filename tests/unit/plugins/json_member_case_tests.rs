//! Tests for `plugins::utils::json_member_case`, which finds member names in
//! another letter case. How each plugin handles such a body is tested with that
//! plugin.

use ferrum_edge::plugins::utils::ai_output_caps::OUTPUT_CAP_FIELDS;
use ferrum_edge::plugins::utils::json_member_case::{
    REQUEST_MEMBER_CASE, flag_in_any_case, is_any_case_of, is_case_variant_of,
    request_case_conflict,
};
use serde_json::{Value, json};

fn assert_conflict(body: Value) {
    assert_eq!(
        request_case_conflict(&body),
        Some(REQUEST_MEMBER_CASE),
        "{body}"
    );
}

fn assert_no_conflict(body: Value) {
    assert_eq!(request_case_conflict(&body), None, "{body}");
}

/// A chat request whose only message has `block` as its content block.
fn with_block(block: Value) -> Value {
    json!({"model": "m", "messages": [{"role": "user", "content": [block]}]})
}

/// A chat request with the member `name` beside its messages.
fn with_member(name: &str, value: Value) -> Value {
    let mut body = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
    body[name] = value;
    body
}

#[test]
fn names_are_compared_like_a_decoder_without_regard_to_letter_case() {
    for (key, name) in [
        ("Messages", "messages"),
        ("MESSAGES", "messages"),
        // U+017F and U+212A fold to `s` and `k`.
        ("me\u{17f}sages", "messages"),
        ("max_to\u{212a}ens", "max_tokens"),
        // A name may have capitals of its own.
        ("systeminstruction", "systemInstruction"),
        ("SystemInstruction", "systemInstruction"),
        ("\u{17f}ystemInstruction", "systemInstruction"),
    ] {
        assert!(is_case_variant_of(key, name), "{key}");
        assert!(is_any_case_of(key, name), "{key}");
    }
    for (key, name) in [
        ("message", "messages"),
        ("messages2", "messages"),
        ("system_instruction", "systemInstruction"),
        ("m\u{e9}ssages", "messages"),
        ("messages\u{17f}", "messages"),
        ("", "messages"),
    ] {
        assert!(!is_case_variant_of(key, name), "{key}");
        assert!(!is_any_case_of(key, name), "{key}");
    }
    assert!(!is_case_variant_of("messages", "messages"));
    assert!(is_any_case_of("messages", "messages"));
}

#[test]
fn a_flag_is_found_in_any_letter_case() {
    for body in [
        json!({"stream": true}),
        json!({"Stream": true}),
        json!({"stream": false, "Stream": true}),
        json!({"\u{17f}tream": true}),
    ] {
        assert!(flag_in_any_case(&body, "stream"), "{body}");
    }
    for body in [
        json!({"stream": false}),
        json!({"stream": "true"}),
        json!({"streams": true}),
        json!([true]),
        json!(true),
    ] {
        assert!(!flag_in_any_case(&body, "stream"), "{body}");
    }
}

#[test]
fn request_members_in_another_letter_case_are_a_conflict() {
    for body in [
        json!({"model": "m", "Messages": [{"role": "user", "content": "hi"}]}),
        // Beside the exact name, a decoder may use either.
        with_member("Messages", json!([])),
        with_member("Model", json!("other")),
        with_member("Stream", json!(true)),
        with_member("System", json!("Be brief.")),
        with_member("\u{17f}ystem", json!("Be brief.")),
        with_member("Tools", json!([])),
        with_member("Max_Tokens", json!(9000)),
        with_member("max_to\u{212a}ens", json!(9000)),
        json!({"contents": [], "systeminstruction": {"parts": [{"text": "x"}]}}),
        json!({"contents": [], "generationconfig": {"maxOutputTokens": 9}}),
        json!({"contents": [], "generationConfig": {"maxoutputtokens": 9}}),
        with_member("Response_Format", json!({"type": "json_schema"})),
        with_member("Text", json!({"format": {"type": "text"}})),
        with_member("text", json!({"Format": {"type": "text"}})),
        with_member("output_config", json!({"Format": {"type": "json_schema"}})),
        with_member("Chat_Template_Kwargs", json!({"tools": []})),
        json!({"contents": [], "generationConfig": {"responseschema": {}}}),
        json!({"model": "m", "Prompt": "hi"}),
        json!({"Prompt": "hi"}),
        json!({"model": "m", "prompt": "hi", "Suffix": "x"}),
        json!({"message": "hi", "Preamble": "x"}),
        json!({"Role": "user", "Content": "hi"}),
    ] {
        assert_conflict(body);
    }
}

#[test]
fn members_below_the_request_are_compared_too() {
    for body in [
        json!({"messages": [{"role": "user", "content": "hi", "Content": "other"}]}),
        json!({"messages": [{"Role": "system", "content": "hi"}]}),
        with_block(json!({"type": "text", "text": "hi", "Text": "other"})),
        with_block(json!({"type": "text", "Text": "other"})),
        with_block(json!({"type": "document", "Source": {"type": "text", "data": "x"}})),
        with_block(json!({"toolResult": {"toolUseId": "t", "Content": [{"text": "x"}]}})),
        json!({"contents": [{"role": "user", "Parts": [{"text": "hi"}]}]}),
        json!({"contents": [{"parts": [{"functionCall": {"Name": "a", "args": {}}}]}]}),
        json!({"input": [{"type": "function_call_output", "call_id": "c", "Output": "x"}]}),
        // A message with the role `tool` has ordinary content blocks.
        json!({"messages": [{
            "role": "tool",
            "tool_call_id": "c",
            "content": [{"type": "text", "Text": "x"}]
        }]}),
        json!({"messages": [{
            "role": "assistant",
            "tool_calls": [{"type": "function", "function": {"Name": "a", "arguments": "{}"}}]
        }]}),
        json!({"messages": [{
            "role": "assistant",
            "tool_calls": [{"type": "custom", "Custom": {"name": "a", "input": "x"}}]
        }]}),
        json!({"messages": [{
            "role": "assistant",
            "tool_calls": [{"type": "custom", "custom": {"name": "a", "Input": "x"}}]
        }]}),
        with_member(
            "tools",
            json!([{"type": "function", "function": {"name": "a", "Description": "x"}}]),
        ),
        with_member("tools", json!([{"FunctionDeclarations": [{"name": "a"}]}])),
        with_member(
            "tools",
            json!([{"type": "custom", "Custom": {"name": "a"}}]),
        ),
        with_member(
            "tools",
            json!([{"type": "custom", "custom": {"Name": "a"}}]),
        ),
        with_member(
            "tools",
            json!([{"type": "namespace", "name": "a", "tools": [{"Description": "x"}]}]),
        ),
        with_member("tools", json!([{"type": "mcp", "Server_Description": "x"}])),
        json!({"input": [{"type": "mcp_list_tools", "Tools": []}]}),
        json!({"input": [{"type": "mcp_list_tools", "tools": [{"Name": "a"}]}]}),
        with_member("toolConfig", json!({"Tools": []})),
        with_member("toolresults", json!([{"content": "x"}])),
        with_member("toolResults", json!([{"Content": "x"}])),
        with_member(
            "data_sources",
            json!([{"type": "azure_search", "parameters": {"Role_Information": "x"}}]),
        ),
    ] {
        assert_conflict(body);
    }
}

#[test]
fn batch_envelopes_are_compared_at_every_level() {
    let request = json!({"messages": [{"role": "user", "content": "hi"}]});
    for body in [
        json!({"Requests": [{"custom_id": "a", "params": request}]}),
        json!({"requests": [{"custom_id": "a", "Params": request}]}),
        json!({"requests": [{"custom_id": "a", "params": {"Messages": []}}]}),
        json!({"requests": [{"content": {"Parts": [{"text": "hi"}]}}]}),
        json!({"Batch": {"input_config": {"requests": {"requests": [{"request": request}]}}}}),
        json!({"batch": {"Input_Config": {"requests": {"requests": [{"request": request}]}}}}),
        json!({"batch": {"inputConfig": {"requests": {"requests": [{"Request": request}]}}}}),
        json!({"instances": [{"Prompt": "hi"}]}),
    ] {
        assert_conflict(body);
    }
}

/// `ai_request_guard` and `ai_rate_limiter` read every field of the shared list,
/// so a new entry is compared without another edit.
#[test]
fn every_output_cap_field_is_compared() {
    /// `name` with its first letter in the other case.
    fn respell(name: &str) -> String {
        let (first, rest) = name.split_at(1);
        format!("{}{rest}", first.to_ascii_uppercase())
    }

    for cap in OUTPUT_CAP_FIELDS {
        let field = cap.field();
        match cap.container() {
            None => {
                assert_no_conflict(with_member(field, json!(16)));
                assert_conflict(with_member(&respell(field), json!(16)));
            }
            Some(container) => {
                assert_no_conflict(with_member(container, json!({field: 16})));
                assert_conflict(with_member(&respell(container), json!({field: 16})));
                assert_conflict(with_member(container, json!({respell(field): 16})));
            }
        }
    }
}

#[test]
fn data_of_the_client_keeps_its_own_names() {
    for body in [
        // Tool schemas and arguments.
        with_member(
            "tools",
            json!([{"type": "function", "function": {
                "name": "a",
                "parameters": {"type": "object", "properties": {
                    "Name": {"type": "string"}, "Input": {"type": "string"}
                }}
            }}]),
        ),
        with_member(
            "tools",
            json!([{"name": "a", "input_schema": {"properties": {"Role": {"Type": "string"}}}}]),
        ),
        json!({"messages": [{
            "role": "assistant",
            "content": [{"type": "tool_use", "id": "t", "name": "a", "input": {"Name": "x"}}]
        }]}),
        json!({"messages": [{
            "role": "assistant",
            "tool_calls": [{"type": "function", "function": {
                "name": "a", "arguments": {"Content": "x"}
            }}]
        }]}),
        json!({"contents": [{"parts": [{"functionCall": {"name": "a", "args": {"Text": "x"}}}]}]}),
        // Answer schemas and template arguments.
        with_member(
            "response_format",
            json!({"type": "json_schema", "json_schema": {"schema": {
                "properties": {"Format": {"Type": "string"}}
            }}}),
        ),
        with_member(
            "format",
            json!({"properties": {"Text": {"type": "string"}}}),
        ),
        with_member(
            "chat_template_kwargs",
            json!({"Tools": "x", "Messages": []}),
        ),
        // What a tool returned.
        json!({"contents": [{"parts": [{
            "functionResponse": {"name": "a", "response": {"Name": "x", "Output": "y"}}
        }]}]}),
        with_block(json!({"toolResult": {
            "toolUseId": "t", "content": [{"json": {"Title": "x", "Text": "y"}}]
        }})),
        with_block(json!({
            "type": "tool_result",
            "tool_use_id": "t",
            "content": [{"Title": "x", "Data": {"Type": "y"}}]
        })),
        json!({"input": [{
            "type": "function_call_output", "call_id": "c", "output": [{"Name": "x", "Code": 1}]
        }]}),
        // Retrieval documents and maps.
        with_member("documents", json!([{"id": "1", "Title": "x", "Text": "y"}])),
        with_member("documents", json!([{"id": "1", "data": {"Title": "x"}}])),
        with_member("metadata", json!({"User": "u", "Model": "x"})),
        with_member("logit_bias", json!({"N": 1})),
        // A name that no plugin reads.
        with_member("Trace_Id", json!("x")),
    ] {
        assert_no_conflict(body);
    }
}

/// Tool results and documents are the client's own data, unless an object in
/// them is a content block. Then only the block's known members are read.
#[test]
fn content_blocks_in_tool_results_and_documents_are_compared() {
    for block in [
        json!({"type": "text", "text": "a", "Text": "b"}),
        json!({"type": "document", "Source": {"type": "text", "data": "b"}}),
        json!({"type": "web_fetch_result", "Content": {
            "type": "document", "source": {"type": "text", "Data": "b"}
        }}),
        json!({"type": "image", "Type": "text", "Text": "b"}),
    ] {
        assert_conflict(with_block(json!({
            "type": "tool_result", "tool_use_id": "t", "content": [block]
        })));
    }
    assert_conflict(with_member(
        "documents",
        json!([{"type": "document", "source": {"type": "text", "Data": "b"}}]),
    ));
}

#[test]
fn json_that_is_no_ai_request_keeps_its_own_names() {
    for body in [
        json!({"OrderId": 1, "Model": "T-100", "User": "a", "Items": [{"Name": "x"}]}),
        json!({"Message": "saved", "Type": "info"}),
        json!({"Requests": [{"Id": 1}]}),
        json!({"Content": {"Title": "x"}}),
        json!({"Suffix": "Jr.", "Name": "A"}),
        json!([{"Messages": []}]),
        json!("Messages"),
    ] {
        assert_no_conflict(body);
    }
    // One request member in two spellings has no single meaning.
    assert_conflict(json!({"model": "a", "Model": "b"}));
    assert_conflict(json!({"MODEL": "a", "Model": "b"}));
}
