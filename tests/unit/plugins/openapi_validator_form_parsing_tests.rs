//! How `openapi_validator` reads `multipart/form-data` and form-urlencoded
//! bodies that it validates and then forwards byte for byte.
//!
//! Multipart parsers disagree about loose framing, extended parameters, and
//! transfer encodings. The validator accepts only the form they all read alike,
//! which is also the form ordinary clients emit, and refuses the rest. The same
//! holds for an object property that a body supplies in two serializations.

use ferrum_edge::plugins::{
    Plugin, PluginResult, RequestContext, openapi_validator::OpenapiValidator,
};
use serde_json::{Value, json};
use std::collections::HashMap;

use super::plugin_utils::{assert_continue, assert_reject};

const FORM: &str = "application/x-www-form-urlencoded";
const MULTIPART: &str = "multipart/form-data; boundary=abc";

const FRAMING: &str = "outside an exact CRLF-delimited boundary line";
const OUTSIDE: &str = "text before the first part or after the closing boundary";
const BOUNDARY: &str = "exactly one unambiguous boundary";
const NAME: &str = "exactly one unambiguous name";
const TWICE: &str = "both as a single field and as separate member fields";
const MEMBER: &str = "does not name a member of its object property";

fn plugin(media_type: &str, media: Value) -> OpenapiValidator {
    OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/form",
            "path_regex": "^/form$",
            "request_required": true,
            "request_body": {"content": {media_type: media}}
        }]
    }))
    .expect("validator config")
}

/// Open root schema: undeclared fields are allowed, so a refusal can only come
/// from how the body is written, not from an unexpected field name.
fn note_and_role() -> OpenapiValidator {
    plugin(
        "multipart/form-data",
        json!({
            "type": "object",
            "properties": {
                "note": {"type": "string"},
                "role": {"type": "string", "enum": ["user"]},
                "meta": {
                    "type": "object",
                    "properties": {"role": {"type": "string", "enum": ["user"]}}
                }
            }
        }),
    )
}

/// Decide `body` on both request hooks: the client contract, and the final
/// body when no client-contract decision was made.
async fn decide(
    plugin: &OpenapiValidator,
    content_type: &str,
    body: &[u8],
) -> [(PluginResult, Option<String>); 2] {
    let headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
    let context = || {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/form".into());
        ctx.headers = headers.clone();
        ctx
    };
    let error = |ctx: &RequestContext| ctx.metadata.get("openapi_validator.request_error").cloned();
    let mut client = context();
    let client_result = plugin
        .validate_client_request_body_contract(&mut client, &headers, body)
        .await;
    let mut last = context();
    let last_result = plugin
        .on_final_request_body_with_context(&mut last, &headers, body)
        .await;
    [(client_result, error(&client)), (last_result, error(&last))]
}

async fn assert_accepted(plugin: &OpenapiValidator, label: &str, content_type: &str, body: &[u8]) {
    for (result, error) in decide(plugin, content_type, body).await {
        assert_eq!(error, None, "{label}");
        assert_continue(result);
    }
}

async fn assert_refused(
    plugin: &OpenapiValidator,
    label: &str,
    content_type: &str,
    body: &[u8],
    detail: &str,
) {
    for (result, error) in decide(plugin, content_type, body).await {
        let error = error.unwrap_or_else(|| panic!("{label}: expected a refusal"));
        assert!(error.contains(detail), "{label}: got {error}");
        assert_reject(result, Some(400));
    }
}

fn part(headers: &str, value: &str) -> String {
    format!("--abc\r\n{headers}\r\n\r\n{value}\r\n")
}

fn field(parameters: &str, value: &str) -> String {
    part(
        &format!("Content-Disposition: form-data; {parameters}"),
        value,
    )
}

fn body(parts: &[String]) -> String {
    format!("{}--abc--\r\n", parts.concat())
}

#[tokio::test]
async fn bodies_of_ordinary_clients_are_accepted_and_still_validated() {
    let plugin = note_and_role();
    // (client, Content-Type, body with the role value left as `{role}`)
    let clients: &[(&str, &str, &str)] = &[
        (
            "curl",
            "multipart/form-data; boundary=------------------------d74496d66958873e",
            concat!(
                "--------------------------d74496d66958873e\r\n",
                "Content-Disposition: form-data; name=\"note\"\r\n\r\n",
                "x--y\r\n",
                "--------------------------d74496d66958873e\r\n",
                "Content-Disposition: form-data; name=\"role\"\r\n\r\n",
                "{role}\r\n",
                "--------------------------d74496d66958873e\r\n",
                "Content-Disposition: form-data; name=\"meta\"\r\n",
                "Content-Type: application/json\r\n\r\n",
                "{\"role\":\"user\"}\r\n",
                "--------------------------d74496d66958873e--\r\n"
            ),
        ),
        (
            "Chrome with an unselected file input",
            "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
            concat!(
                "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n",
                "Content-Disposition: form-data; name=\"role\"\r\n\r\n",
                "{role}\r\n",
                "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n",
                "Content-Disposition: form-data; name=\"note\"\r\n\r\n",
                "line one\r\nline two\r\n",
                "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n",
                "Content-Disposition: form-data; name=\"upload\"; filename=\"\"\r\n",
                "Content-Type: application/octet-stream\r\n\r\n",
                "\r\n",
                "------WebKitFormBoundary7MA4YWxkTrZu0gW--\r\n"
            ),
        ),
        (
            "Firefox",
            "multipart/form-data; boundary=----geckoformboundary6f1c2b9a",
            concat!(
                "------geckoformboundary6f1c2b9a\r\n",
                "Content-Disposition: form-data; name=\"role\"\r\n\r\n",
                "{role}\r\n",
                "------geckoformboundary6f1c2b9a--\r\n"
            ),
        ),
        (
            "Python requests with a file",
            "multipart/form-data; boundary=2c1f9ecb0b2f4d0f9e4f0c1d2b3a4f5e",
            concat!(
                "--2c1f9ecb0b2f4d0f9e4f0c1d2b3a4f5e\r\n",
                "Content-Disposition: form-data; name=\"role\"\r\n\r\n",
                "{role}\r\n",
                "--2c1f9ecb0b2f4d0f9e4f0c1d2b3a4f5e\r\n",
                "Content-Disposition: form-data; name=\"upload\"; filename=\"r\u{e9}sum\u{e9}.txt\"\r\n\r\n",
                "hello\r\n",
                "--2c1f9ecb0b2f4d0f9e4f0c1d2b3a4f5e--\r\n"
            ),
        ),
        (
            "Go mime/multipart",
            "multipart/form-data; boundary=9f2c4b1e8a7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615",
            concat!(
                "--9f2c4b1e8a7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615\r\n",
                "Content-Disposition: form-data; name=\"role\"\r\n\r\n",
                "{role}\r\n",
                "--9f2c4b1e8a7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615\r\n",
                "Content-Disposition: form-data; name=\"upload\"; filename=\"a\\\"b.txt\"\r\n",
                "Content-Type: application/octet-stream\r\n\r\n",
                "hello\r\n",
                "--9f2c4b1e8a7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615--\r\n"
            ),
        ),
        (
            "client with unquoted names",
            "multipart/form-data; boundary=\"6f9619ff-8b86-d011-b42d-00cf4fc964ff\"",
            concat!(
                "--6f9619ff-8b86-d011-b42d-00cf4fc964ff\r\n",
                "Content-Type: text/plain; charset=utf-8\r\n",
                "Content-Disposition: form-data; name=role\r\n\r\n",
                "{role}\r\n",
                "--6f9619ff-8b86-d011-b42d-00cf4fc964ff--\r\n"
            ),
        ),
        (
            "Java client that labels its parts 8bit",
            "multipart/form-data; charset=UTF-8; boundary=\"----=_Part_0_17.42\"",
            concat!(
                "------=_Part_0_17.42\r\n",
                "Content-Disposition: form-data; name=\"role\"\r\n",
                "Content-Type: text/plain; charset=UTF-8\r\n",
                "Content-Transfer-Encoding: 8bit\r\n\r\n",
                "{role}\r\n",
                "------=_Part_0_17.42--"
            ),
        ),
        (
            "client with a stray line break around the parts",
            "multipart/form-data; boundary=abc",
            "\r\n--abc\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\n{role}\r\n--abc--\r\n\r\n",
        ),
    ];
    for (client, content_type, template) in clients {
        let allowed = template.replace("{role}", "user");
        assert_accepted(&plugin, client, content_type, allowed.as_bytes()).await;
        let forbidden = template.replace("{role}", "admin");
        assert_refused(
            &plugin,
            client,
            content_type,
            forbidden.as_bytes(),
            "at /role (keyword 'enum')",
        )
        .await;
    }
}

#[tokio::test]
async fn multipart_content_type_must_declare_one_boundary() {
    let plugin = note_and_role();
    let plain = body(&[field("name=\"role\"", "user")]);
    for parameters in [
        "boundary=abc; boundary*=UTF-8''def",
        "boundary*=UTF-8''def; boundary=abc",
        "boundary=abc; boundary*0=def",
        "boundary=abc; BOUNDARY*0*=UTF-8''def",
        "boundary*=UTF-8''abc",
        "x-boundary=def; boundary=abc",
        "boundary=abc; x=\"boundary=def\"",
        "boundary=\"a\\bc\"",
    ] {
        let content_type = format!("multipart/form-data; {parameters}");
        assert_refused(
            &plugin,
            parameters,
            &content_type,
            plain.as_bytes(),
            BOUNDARY,
        )
        .await;
    }
    assert_refused(
        &plugin,
        "comma in a quoted boundary",
        "multipart/form-data; boundary=\"abc,def\"",
        b"--abc,def\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nuser\r\n--abc,def--\r\n",
        "Invalid multipart boundary characters",
    )
    .await;
    // Other parameters stay ordinary.
    assert_accepted(
        &plugin,
        "charset parameter",
        "multipart/form-data; charset=utf-8; boundary=abc",
        plain.as_bytes(),
    )
    .await;
}

#[tokio::test]
async fn multipart_boundary_is_accepted_only_on_exact_delimiter_lines() {
    let plugin = note_and_role();
    let role = "Content-Disposition: form-data; name=\"role\"\r\n\r\nadmin";
    for (label, note) in [
        ("middle of a line", format!("x--abc\r\n{role}")),
        ("longer token", format!("x\r\n--abcd\r\n{role}")),
        ("padded delimiter", format!("x\r\n--abc \r\n{role}")),
        ("delimiter ended by LF", format!("x\r\n--abc\n{role}")),
        ("line opened by CR", format!("x\r--abc\r\n{role}")),
        ("line opened by LF", format!("x\n--abc\r\n{role}")),
        (
            "text after a closing delimiter",
            format!("x\r\n--abc--z\r\n{role}"),
        ),
        ("token alone", "hello--abcworld".to_string()),
    ] {
        let text = body(&[field("name=\"note\"", &note)]);
        assert_refused(&plugin, label, MULTIPART, text.as_bytes(), FRAMING).await;
    }
    let loose_preamble = format!("x--abc\r\n{role}\r\n{}", body(&[field("name=note", "x")]));
    assert_refused(
        &plugin,
        "token in the preamble",
        MULTIPART,
        loose_preamble.as_bytes(),
        FRAMING,
    )
    .await;
    assert_refused(
        &plugin,
        "LF-only body",
        MULTIPART,
        b"--abc\nContent-Disposition: form-data; name=\"role\"\n\nuser\n--abc--\n",
        FRAMING,
    )
    .await;
    // The same framing is content when it is not the declared boundary.
    let other = body(&[field("name=\"note\"", "x\r\n--abd\r\n--ab\r\ny")]);
    assert_accepted(&plugin, "another boundary", MULTIPART, other.as_bytes()).await;
}

#[tokio::test]
async fn multipart_text_outside_the_parts_is_refused() {
    let plugin = note_and_role();
    let role = "Content-Disposition: form-data; name=\"role\"\r\n\r\nadmin";
    let parts = body(&[field("name=\"note\"", "x")]);
    for (label, text) in [
        ("preamble", format!("{role}\r\n{parts}")),
        ("epilogue", format!("{parts}{role}")),
        ("prose preamble", format!("This is MIME.\r\n{parts}")),
    ] {
        assert_refused(&plugin, label, MULTIPART, text.as_bytes(), OUTSIDE).await;
    }
    let second_package = format!("{parts}{}", body(&[field("name=\"role\"", "admin")]));
    assert_refused(
        &plugin,
        "second package after the first",
        MULTIPART,
        second_package.as_bytes(),
        OUTSIDE,
    )
    .await;
}

#[tokio::test]
async fn multipart_part_must_declare_one_plain_name() {
    let plugin = note_and_role();
    for parameters in [
        "name=\"note\"; name*=UTF-8''role",
        "name*=UTF-8''role; name=\"note\"",
        "name=\"note\"; name*0=role",
        "name=\"note\"; NAME*0*=UTF-8''role",
        "name*=UTF-8''role",
        "name='role'",
        "name=\"ro\\le\"",
        "name=\"a\\\"b\"",
        "name=\"a%22b\"",
        "name=\"=?UTF-8?B?cm9sZQ==?=\"",
        "name=\"note\"; x=\"; name=role\"",
        "name=\"note; name=role\"",
    ] {
        let text = body(&[field(parameters, "admin")]);
        assert_refused(&plugin, parameters, MULTIPART, text.as_bytes(), NAME).await;
    }
    for (parameters, detail) in [
        ("name=\"role\"x\"; y=\"", "Unescaped quote"),
        ("name=\"note\"; x=a b", "illegal characters"),
        ("name=ro le", "illegal characters"),
    ] {
        let text = body(&[field(parameters, "admin")]);
        assert_refused(&plugin, parameters, MULTIPART, text.as_bytes(), detail).await;
    }
    let other_header = part(
        "X-Content-Disposition: form-data; name=\"role\"\r\n\
         Content-Disposition: form-data; name=\"note\"",
        "admin",
    );
    assert_refused(
        &plugin,
        "disposition text in another header",
        MULTIPART,
        body(&[other_header]).as_bytes(),
        NAME,
    )
    .await;
    let long = format!(
        "Content-Disposition: form-data; name=\"note\"; x=\"{}\"\r\nContent-ID: role",
        "p".repeat(1600)
    );
    assert_refused(
        &plugin,
        "Content-ID beside a very long disposition",
        MULTIPART,
        body(&[part(&long, "admin")]).as_bytes(),
        NAME,
    )
    .await;
}

#[tokio::test]
async fn multipart_part_headers_use_exact_lines() {
    let plugin = note_and_role();
    let note = "Content-Disposition: form-data; name=\"note\"";
    for (label, headers, detail) in [
        (
            "blank line made of bare LFs",
            format!("{note}\n\nX-Other: 1"),
            "bare CR or LF",
        ),
        (
            "blank line made of bare CRs",
            format!("{note}\r\r\nX-Other: 1"),
            "bare CR or LF",
        ),
        (
            "header line ended by LF",
            format!("{note}\nX-Other: 1"),
            "bare CR or LF",
        ),
        (
            "space before the colon",
            format!("{note}\r\nContent-Transfer-Encoding : base64"),
            "header name",
        ),
        (
            "folded line",
            format!("{note}\r\n x: 1"),
            "obsolete line folding",
        ),
    ] {
        let text = body(&[part(&headers, "x")]);
        assert_refused(&plugin, label, MULTIPART, text.as_bytes(), detail).await;
    }
}

#[tokio::test]
async fn multipart_content_must_not_be_transfer_encoded() {
    let plugin = note_and_role();
    for encoding in ["quoted-printable", "Base64", "x-custom", ""] {
        let headers = format!(
            "Content-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: {encoding}"
        );
        let text = body(&[part(&headers, "x=22")]);
        assert_refused(
            &plugin,
            encoding,
            MULTIPART,
            text.as_bytes(),
            "Content-Transfer-Encoding must be 7bit, 8bit or binary",
        )
        .await;
    }
    for encoding in ["7bit", "8BIT", "binary"] {
        let headers = format!(
            "Content-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: {encoding}"
        );
        let text = body(&[part(&headers, "x=22")]);
        assert_accepted(&plugin, encoding, MULTIPART, text.as_bytes()).await;
    }
}

#[tokio::test]
async fn multipart_filename_forms_that_change_the_part_kind_are_refused() {
    let plugin = note_and_role();
    let document = "{\"role\":\"admin\"}";
    let json_part = |parameters: &str| {
        body(&[part(
            &format!(
                "Content-Disposition: form-data; name=\"meta\"{parameters}\r\n\
                 Content-Type: application/json"
            ),
            document,
        )])
    };
    for (label, parameters, detail) in [
        ("no filename", "", "at /meta/role (keyword 'enum')"),
        ("empty filename", "; filename=\"\"", "empty filename"),
        (
            "empty extended filename",
            "; filename*=UTF-8''",
            "empty filename",
        ),
        (
            "extended filename on a JSON part",
            "; filename*=UTF-8''a.json",
            "filename* on a JSON or XML part",
        ),
    ] {
        assert_refused(
            &plugin,
            label,
            MULTIPART,
            json_part(parameters).as_bytes(),
            detail,
        )
        .await;
    }
}

#[tokio::test]
async fn multipart_filename_keeps_a_literal_backslash() {
    // Browsers and most HTTP libraries write a backslash in a file name as it
    // is, and servers keep it. Only `\"` and `\\` are escapes.
    let plugin = plugin(
        "multipart/form-data",
        json!({
            "type": "object",
            "required": ["file"],
            "properties": {"file": {
                "type": "object",
                "properties": {"filename": {"enum": ["a\\b.txt", "c\\d\"e.txt"]}}
            }}
        }),
    );
    for filename in ["a\\b.txt", "a\\\\b.txt", "c\\d\\\"e.txt"] {
        let text = body(&[field(
            &format!("name=\"file\"; filename=\"{filename}\""),
            "hello",
        )]);
        assert_accepted(&plugin, filename, MULTIPART, text.as_bytes()).await;
    }
    let text = body(&[field("name=\"file\"; filename=\"ab.txt\"", "hello")]);
    assert_refused(
        &plugin,
        "undeclared name",
        MULTIPART,
        text.as_bytes(),
        "enum",
    )
    .await;
}

/// `filter` as an object with one constrained member, in a body whose root
/// allows further fields.
fn filter_media(style: &str) -> Value {
    json!({
        "schema": {
            "type": "object",
            "properties": {
                "filter": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {"x": {"type": "string", "enum": ["ok"]}}
                }
            }
        },
        "encoding": {"filter": {"style": style, "explode": true}}
    })
}

#[tokio::test]
async fn an_object_property_supplied_in_two_serializations_is_refused() {
    for (style, member) in [("deepObject", "filter[x]"), ("form", "x")] {
        let form = plugin(FORM, filter_media(style));
        let multipart = plugin("multipart/form-data", filter_media(style));
        let member_part = field(&format!("name=\"{member}\""), "ok");
        assert_accepted(
            &form,
            style,
            FORM,
            format!("{member}=ok&other=1").as_bytes(),
        )
        .await;
        assert_accepted(
            &multipart,
            style,
            MULTIPART,
            body(std::slice::from_ref(&member_part)).as_bytes(),
        )
        .await;

        for value in ["admin", "x", ""] {
            for text in [
                format!("{member}=ok&filter={value}"),
                format!("filter={value}&{member}=ok"),
            ] {
                assert_refused(&form, &text, FORM, text.as_bytes(), TWICE).await;
            }
        }
        let plain = field("name=\"filter\"", "admin");
        for parts in [
            [member_part.clone(), plain.clone()],
            [plain, member_part.clone()],
        ] {
            assert_refused(&multipart, style, MULTIPART, body(&parts).as_bytes(), TWICE).await;
        }
        // The plain field alone is still judged by the property schema.
        assert_refused(
            &form,
            "plain field alone",
            FORM,
            b"filter=admin",
            "at /filter (keyword 'type')",
        )
        .await;
    }
}

#[tokio::test]
async fn a_structured_part_and_member_parts_for_one_property_are_refused() {
    let document = part(
        "Content-Disposition: form-data; name=\"filter\"\r\nContent-Type: application/json",
        "{\"x\":\"ok\"}",
    );
    for (style, member, detail) in [("deepObject", "filter[x]", MEMBER), ("form", "x", TWICE)] {
        let plugin = plugin("multipart/form-data", filter_media(style));
        let alone = body(std::slice::from_ref(&document));
        assert_accepted(&plugin, style, MULTIPART, alone.as_bytes()).await;
        let both = body(&[
            document.clone(),
            field(&format!("name=\"{member}\""), "admin"),
        ]);
        assert_refused(&plugin, style, MULTIPART, both.as_bytes(), detail).await;
    }
    // `contentType` makes the property one JSON part, so a root field that
    // happens to share a member's name is only an undeclared field.
    let mut media = filter_media("form");
    media["encoding"]["filter"] = json!({"contentType": "application/json"});
    let plugin = plugin("multipart/form-data", media);
    let both = body(&[document, field("name=\"x\"", "other")]);
    assert_accepted(&plugin, "contentType", MULTIPART, both.as_bytes()).await;
}

#[tokio::test]
async fn bracketed_fields_that_name_no_deep_object_member_are_refused() {
    let form = plugin(FORM, filter_media("deepObject"));
    let multipart = plugin("multipart/form-data", filter_media("deepObject"));
    for key in [
        "filter[]",
        "filter[x",
        "filter[x]y",
        "filter[x][]",
        "filter[x][y]",
    ] {
        let text = format!("filter[x]=ok&{key}=admin");
        assert_refused(&form, key, FORM, text.as_bytes(), MEMBER).await;
        let parts = body(&[
            field("name=\"filter[x]\"", "ok"),
            field(&format!("name=\"{key}\""), "admin"),
        ]);
        assert_refused(&multipart, key, MULTIPART, parts.as_bytes(), MEMBER).await;
    }
    // Brackets carry no meaning for a property without deepObject encoding.
    assert_accepted(&form, "other", FORM, b"filter[x]=ok&other[]=1").await;
}

const NOT_JSON: &str = "contains invalid JSON";
const NOT_AN_OBJECT: &str = "does not contain a JSON object";
const DUPLICATE: &str = "duplicate object member names";

/// An object with one constrained member, open to further members.
fn role_object() -> Value {
    json!({
        "type": "object",
        "properties": {"role": {"type": "string", "enum": ["user"]}}
    })
}

/// A multipart validator with one property, `field`, in an open root object.
fn field_plugin(schema: Value) -> OpenapiValidator {
    plugin(
        "multipart/form-data",
        json!({"type": "object", "properties": {"field": schema}}),
    )
}

/// A body whose only part is `field`, with extra disposition parameters and an
/// optional part content type.
fn field_body(parameters: &str, content_type: Option<&str>, value: &str) -> String {
    let content_type =
        content_type.map_or_else(String::new, |value| format!("\r\nContent-Type: {value}"));
    body(&[part(
        &format!("Content-Disposition: form-data; name=\"field\"{parameters}{content_type}"),
        value,
    )])
}

const PART_TYPES: [Option<&str>; 7] = [
    None,
    Some("application/json"),
    Some("text/plain"),
    Some("text/plain; charset=utf-8"),
    Some("application/octet-stream"),
    Some("application/x-www-form-urlencoded"),
    Some("image/png"),
];

#[tokio::test]
async fn an_object_field_is_validated_as_its_json_under_any_content_type() {
    let untyped = json!({"properties": {"role": {"enum": ["user"]}}});
    for schema in [role_object(), untyped] {
        let plugin = field_plugin(schema);
        // Browsers send a `Blob` with a file name, so it changes nothing here.
        for parameters in ["", "; filename=\"blob\""] {
            for content_type in PART_TYPES {
                let label = format!("{parameters} {content_type:?}");
                for value in ["{\"role\":\"user\"}", " {\"other\": 1}\r\n"] {
                    let text = field_body(parameters, content_type, value);
                    assert_accepted(&plugin, &label, MULTIPART, text.as_bytes()).await;
                }
                for (value, detail) in [
                    ("{\"role\":\"admin\"}", "at /field/role (keyword 'enum')"),
                    ("{\"role\":\"admin\",\"role\":\"user\"}", DUPLICATE),
                    ("{\"role\":\"user\"", NOT_JSON),
                    ("role=user", NOT_JSON),
                    ("[{\"role\":\"admin\"}]", NOT_AN_OBJECT),
                    ("\"user\"", NOT_AN_OBJECT),
                    ("null", NOT_AN_OBJECT),
                ] {
                    let text = field_body(parameters, content_type, value);
                    let label = format!("{label} {value}");
                    assert_refused(&plugin, &label, MULTIPART, text.as_bytes(), detail).await;
                }
            }
        }
    }
}

#[tokio::test]
async fn an_xml_object_field_is_validated_as_its_xml() {
    let plugin = field_plugin(role_object());
    for (value, accepted) in [("user", true), ("admin", false)] {
        let text = field_body(
            "",
            Some("application/xml"),
            &format!("<field><role>{value}</role></field>"),
        );
        if accepted {
            assert_accepted(&plugin, value, MULTIPART, text.as_bytes()).await;
        } else {
            assert_refused(&plugin, value, MULTIPART, text.as_bytes(), "'enum'").await;
        }
    }
}

#[tokio::test]
async fn an_object_field_still_honours_the_declared_part_content_type() {
    let plugin = plugin(
        "multipart/form-data",
        json!({
            "schema": {"type": "object", "properties": {"field": role_object()}},
            "encoding": {"field": {"contentType": "application/json"}}
        }),
    );
    let value = "{\"role\":\"user\"}";
    let declared = field_body("", Some("application/json"), value);
    assert_accepted(&plugin, "declared", MULTIPART, declared.as_bytes()).await;
    for content_type in [None, Some("text/plain")] {
        let other = field_body("", content_type, value);
        assert_refused(
            &plugin,
            "other",
            MULTIPART,
            other.as_bytes(),
            "does not match encoding contentType",
        )
        .await;
    }
}

#[tokio::test]
async fn a_file_part_is_validated_by_its_metadata_when_the_schema_names_only_that() {
    let by_size = json!({
        "type": "object",
        "required": ["filename"],
        "properties": {"size": {"type": "integer", "maximum": 20}}
    });
    let any_of = json!({"anyOf": [by_size, {"type": "null"}]});
    for schema in [by_size, any_of] {
        let plugin = field_plugin(schema);
        for content_type in PART_TYPES {
            // A JSON document is a file like any other here, so its own
            // members do not stand in for the metadata.
            for value in ["hello", "{\"size\": 99}", "[1, 2]"] {
                let text = field_body("; filename=\"a.txt\"", content_type, value);
                assert_accepted(&plugin, value, MULTIPART, text.as_bytes()).await;
            }
            let long = field_body(
                "; filename=\"a.txt\"",
                content_type,
                "{\"filename\": \"b.txt\", \"size\": 1}",
            );
            assert_refused(&plugin, "long file", MULTIPART, long.as_bytes(), "keyword").await;
            // Without a file name there is no file to describe.
            let field = field_body("", content_type, "hello");
            assert_refused(&plugin, "field", MULTIPART, field.as_bytes(), NOT_JSON).await;
        }
    }
}

#[tokio::test]
async fn a_file_part_is_validated_by_its_metadata_under_every_declared_encoding() {
    let by_size = json!({
        "type": "object",
        "required": ["filename"],
        "properties": {"size": {"type": "integer", "maximum": 20}}
    });
    for encoding in [
        json!({"contentType": "text/plain"}),
        json!({"style": "form", "explode": true}),
        json!({"style": "form", "explode": false}),
        json!({"style": "deepObject", "explode": true}),
    ] {
        let plugin = plugin(
            "multipart/form-data",
            json!({
                "schema": {"type": "object", "properties": {"field": by_size}},
                "encoding": {"field": encoding}
            }),
        );
        let file = |value| field_body("; filename=\"a.txt\"", Some("text/plain"), value);
        let label = encoding.to_string();
        assert_accepted(&plugin, &label, MULTIPART, file("hello").as_bytes()).await;
        let long = file("more than twenty bytes");
        assert_refused(&plugin, &label, MULTIPART, long.as_bytes(), "keyword").await;
    }
}

#[tokio::test]
async fn a_file_part_under_a_schema_that_names_no_member_is_read_by_its_content() {
    let plugin = field_plugin(json!({
        "type": "object",
        "patternProperties": {"^role$": {"enum": ["user"]}}
    }));
    for content_type in PART_TYPES {
        for value in ["hello", "[1, 2]", "{\"role\":\"user\"}"] {
            let text = field_body("; filename=\"a\"", content_type, value);
            assert_accepted(&plugin, value, MULTIPART, text.as_bytes()).await;
        }
        let text = field_body("; filename=\"a\"", content_type, "{\"role\":\"admin\"}");
        assert_refused(&plugin, "member", MULTIPART, text.as_bytes(), "'enum'").await;
    }

    // Bytes that are not text have no other reading than the file itself.
    let mut binary =
        b"--abc\r\nContent-Disposition: form-data; name=\"field\"; filename=\"a\"\r\n\r\n".to_vec();
    binary.extend_from_slice(&[0x89, b'P', b'N', b'G', 0xff]);
    binary.extend_from_slice(b"\r\n--abc--\r\n");
    assert_accepted(&plugin, "binary", MULTIPART, &binary).await;
    let described = field_plugin(role_object());
    assert_refused(&described, "binary", MULTIPART, &binary, "Multipart field").await;
}

#[tokio::test]
async fn an_object_field_inside_a_composed_or_nested_schema_is_validated_as_its_json() {
    let role = role_object();
    // (schema, value, accepted)
    let cases = [
        // One of several kinds the schema names.
        (
            json!({"anyOf": [{"enum": ["none"], "type": "string"}, role]}),
            "none",
            true,
        ),
        (
            json!({"anyOf": [{"enum": ["none"], "type": "string"}, role]}),
            "other",
            false,
        ),
        (
            json!({"anyOf": [{"type": "string"}, role]}),
            "plain text",
            true,
        ),
        (
            json!({"anyOf": [{"type": "string"}, role]}),
            "{\"role\":\"user\"}",
            true,
        ),
        (
            json!({"anyOf": [{"type": "string"}, role]}),
            "{\"role\":\"admin\"}",
            false,
        ),
        (json!({"anyOf": [{"type": "integer"}, role]}), "5", true),
        (json!({"anyOf": [{"type": "null"}, role]}), "null", true),
        (
            json!({"anyOf": [{"type": "null"}, role]}),
            "{\"role\":\"admin\"}",
            false,
        ),
        // A list of plain values, or one object.
        (
            json!({"anyOf": [{"type": "array", "items": {"type": "string"}}, role]}),
            "one",
            true,
        ),
        (
            json!({"anyOf": [{"type": "array", "items": {"type": "string"}}, role]}),
            "{\"role\":\"admin\"}",
            false,
        ),
        // A list of objects, one part per item.
        (
            json!({"type": "array", "items": role}),
            "{\"role\":\"user\"}",
            true,
        ),
        (
            json!({"type": "array", "items": role}),
            "{\"role\":\"admin\"}",
            false,
        ),
        (
            json!({"type": "array", "items": role}),
            "[{\"role\":\"admin\"}]",
            false,
        ),
    ];
    for (schema, value, accepted) in cases {
        let plain = field_plugin(schema.clone());
        // Neither does an encoding that names the type the part has anyway.
        let encoded = plugin(
            "multipart/form-data",
            json!({
                "schema": {"type": "object", "properties": {"field": schema}},
                "encoding": {"field": {"contentType": "text/plain"}}
            }),
        );
        // The schema names a member of the value, so a file name changes
        // nothing.
        for (plugin, file_name, content_type) in [
            (&plain, "", None),
            (&plain, "", Some("text/plain")),
            (&plain, "; filename=\"blob\"", None),
            (&plain, "; filename=\"blob\"", Some("text/plain")),
            (&encoded, "", Some("text/plain")),
            (&encoded, "; filename=\"blob\"", Some("text/plain")),
        ] {
            let label = format!("{schema} {value}{file_name}");
            let text = field_body(file_name, content_type, value);
            for (result, error) in decide(plugin, MULTIPART, text.as_bytes()).await {
                assert_eq!(error.is_none(), accepted, "{label}: got {error:?}");
                if accepted {
                    assert_continue(result);
                } else {
                    assert_reject(result, Some(400));
                }
            }
        }
    }
}

#[tokio::test]
async fn an_exploded_property_of_several_kinds_can_be_one_plain_field() {
    let media = json!({
        "schema": {"type": "object", "properties": {"field": {"anyOf": [
            {"type": "integer"},
            role_object()
        ]}}},
        "encoding": {"field": {"style": "form", "explode": true}}
    });
    let form = plugin(FORM, media.clone());
    let multipart = plugin("multipart/form-data", media);
    let parts = |fields: &[(&str, &str)]| {
        let fields: Vec<_> = fields
            .iter()
            .map(|(name, value)| field(&format!("name=\"{name}\""), value))
            .collect();
        body(&fields)
    };
    for fields in [&[("field", "5")][..], &[("role", "user")]] {
        let text: Vec<_> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let text = text.join("&");
        assert_accepted(&form, &text, FORM, text.as_bytes()).await;
        assert_accepted(&multipart, &text, MULTIPART, parts(fields).as_bytes()).await;
    }
    for (fields, detail) in [
        (
            &[("field", "x")][..],
            "No compatible composed-schema scalar conversion",
        ),
        (&[("role", "admin")], "at /field"),
        (&[("role", "user"), ("field", "5")], TWICE),
    ] {
        let text: Vec<_> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let text = text.join("&");
        assert_refused(&form, &text, FORM, text.as_bytes(), detail).await;
        assert_refused(
            &multipart,
            &text,
            MULTIPART,
            parts(fields).as_bytes(),
            detail,
        )
        .await;
    }
}

#[tokio::test]
async fn a_whole_object_in_one_field_is_validated_under_every_declared_style() {
    for encoding in [
        json!({"style": "form", "explode": true}),
        json!({"style": "form", "explode": false}),
        json!({"style": "deepObject", "explode": true}),
    ] {
        // Without a `type`, a value of another kind would satisfy the schema.
        let plugin = plugin(
            "multipart/form-data",
            json!({
                "schema": {
                    "type": "object",
                    "properties": {"field": {"properties": {
                        "role": {"enum": ["user"]},
                        "nested": role_object()
                    }}}
                },
                "encoding": {"field": encoding}
            }),
        );
        let label = encoding.to_string();
        for value in [
            "{\"role\":\"user\"}",
            "{\"role\":\"user\",\"nested\":{\"role\":\"user\"}}",
        ] {
            let text = field_body("", None, value);
            assert_accepted(&plugin, &label, MULTIPART, text.as_bytes()).await;
        }
        for value in [
            "{\"role\":\"admin\"}",
            "{\"role\":\"user\",\"nested\":{\"role\":\"admin\"}}",
        ] {
            let text = field_body("", None, value);
            assert_refused(&plugin, &label, MULTIPART, text.as_bytes(), "'enum'").await;
        }
    }

    // A member that is itself an object arrives as JSON in the member's field.
    let plugin = plugin(
        "multipart/form-data",
        json!({
            "schema": {
                "type": "object",
                "properties": {"field": {
                    "type": "object",
                    "properties": {"nested": role_object()}
                }}
            },
            "encoding": {"field": {"style": "deepObject", "explode": true}}
        }),
    );
    let nested = |role: &str| {
        body(&[field(
            "name=\"field[nested]\"",
            &format!("{{\"role\":\"{role}\"}}"),
        )])
    };
    assert_accepted(&plugin, "nested", MULTIPART, nested("user").as_bytes()).await;
    assert_refused(
        &plugin,
        "nested",
        MULTIPART,
        nested("admin").as_bytes(),
        "'enum'",
    )
    .await;
}
