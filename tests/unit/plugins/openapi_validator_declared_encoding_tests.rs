//! `openapi_validator` judges UTF-8 text and forwards the original bytes, so
//! text that declares an encoding with a different reading is refused, wherever
//! the declaration stands: the `Content-Type`, an XML declaration, a multipart
//! part, or a form's `_charset_` field.

use ferrum_edge::plugins::{
    Plugin, PluginResult, RequestContext, openapi_validator::OpenapiValidator,
};
use serde_json::{Value, json};
use std::collections::HashMap;

use super::plugin_utils::{assert_continue, assert_reject};

const FORM: &str = "application/x-www-form-urlencoded";
const MULTIPART: &str = "multipart/form-data; boundary=abc";
const CHARSET: &str = "Declared charset must be UTF-8";
const XML_ENCODING: &str = "Encoding in the XML declaration must be UTF-8";

fn plugin() -> OpenapiValidator {
    let object = json!({
        "type": "object",
        "xml": {"name": "order"},
        "properties": {
            "name": {"type": "string"},
            "meta": {
                "type": "object",
                "xml": {"name": "order"},
                "properties": {"name": {"type": "string"}}
            },
            "file": {"type": "string", "format": "binary"},
            "upload": {"type": "object"}
        }
    });
    let content: serde_json::Map<String, Value> = [
        "application/json",
        "application/xml",
        FORM,
        "multipart/form-data",
    ]
    .into_iter()
    .map(|media_type| (media_type.to_string(), object.clone()))
    .chain(
        ["text/plain", "application/octet-stream"]
            .into_iter()
            .map(|media_type| (media_type.to_string(), json!({"type": "string"}))),
    )
    .collect();
    OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_required": true,
            "request_body": {"content": content.clone()},
            "responses": {"200": content}
        }]
    }))
    .expect("validator config")
}

/// `[client contract, final request body]`, with the recorded request error.
async fn decide(content_type: &str, body: &[u8]) -> [(PluginResult, Option<String>); 2] {
    let plugin = plugin();
    let headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
    let context = || {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/orders".into());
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

async fn assert_accepted(content_type: &str, body: &[u8]) {
    for (result, error) in decide(content_type, body).await {
        assert_eq!(
            error,
            None,
            "{content_type}: {}",
            String::from_utf8_lossy(body)
        );
        assert_continue(result);
    }
}

async fn assert_refused(content_type: &str, body: &[u8], detail: &str) {
    for (result, error) in decide(content_type, body).await {
        let error = error.unwrap_or_else(|| {
            panic!(
                "{content_type}: expected a refusal of {}",
                String::from_utf8_lossy(body)
            )
        });
        assert!(error.contains(detail), "{content_type}: got {error}");
        assert_reject(result, Some(400));
    }
}

fn multipart(headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out =
        format!("--abc\r\nContent-Disposition: form-data; {headers}\r\n\r\n").into_bytes();
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n--abc--\r\n");
    out
}

#[tokio::test]
async fn a_declared_charset_must_read_the_same_as_utf8() {
    let form_data = multipart("name=\"name\"", b"a");
    for (media_type, body) in [
        ("application/json", br#"{"name":"a"}"#.as_slice()),
        ("application/xml", b"<order><name>a</name></order>"),
        (FORM, b"name=a&other=b%20c"),
        ("text/plain", b"a"),
        ("application/octet-stream", b"a"),
        (MULTIPART, &form_data),
    ] {
        assert_accepted(media_type, body).await;
        for charset in [
            "utf-8",
            "\"UTF-8\"",
            "us-ascii",
            "ISO-8859-1",
            "windows-1252",
        ] {
            assert_accepted(&format!("{media_type}; charset={charset}"), body).await;
        }
        for parameters in [
            "charset=utf-7",
            "charset=utf-16",
            "charset=iso-2022-jp",
            "charset=ibm037",
            "charset=utf-8; charset=utf-7",
            "charset*=us-ascii''utf-7",
            "x=1, charset=utf-7",
        ] {
            assert_refused(&format!("{media_type}; {parameters}"), body, CHARSET).await;
        }
    }
}

#[tokio::test]
async fn an_ascii_compatible_charset_is_accepted_only_for_ascii_text() {
    for (media_type, body) in [
        ("application/json", "{\"name\":\"é\"}"),
        ("text/plain", "é"),
        // The form text is ASCII, but the bytes it stands for are not.
        (FORM, "name=%C3%A9"),
    ] {
        assert_accepted(&format!("{media_type}; charset=utf-8"), body.as_bytes()).await;
        assert_refused(
            &format!("{media_type}; charset=iso-8859-1"),
            body.as_bytes(),
            CHARSET,
        )
        .await;
    }
}

#[tokio::test]
async fn an_xml_declaration_must_read_the_same_as_utf8() {
    let document = |encoding: &str| {
        format!("<?xml version=\"1.0\" encoding={encoding}?><order><name>a</name></order>")
    };
    for encoding in ["\"UTF-8\"", "'utf-8'", "\"US-ASCII\"", "\"ISO-8859-1\""] {
        let xml = document(encoding);
        assert_accepted("application/xml", xml.as_bytes()).await;
        let part = multipart(
            "name=\"meta\"\r\nContent-Type: application/xml",
            xml.as_bytes(),
        );
        assert_accepted(MULTIPART, &part).await;
    }
    for encoding in ["\"UTF-7\"", "'utf-7'", "\"UTF-16\"", "\"IBM037\""] {
        let xml = document(encoding);
        for content_type in ["application/xml", "application/xml; charset=utf-8"] {
            assert_refused(content_type, xml.as_bytes(), XML_ENCODING).await;
        }
        let part = multipart(
            "name=\"meta\"\r\nContent-Type: application/xml",
            xml.as_bytes(),
        );
        assert_refused(MULTIPART, &part, XML_ENCODING).await;
    }
}

#[tokio::test]
async fn a_multipart_part_declares_its_own_charset() {
    for (headers, body) in [
        ("name=\"name\"\r\nContent-Type: text/plain", b"a".as_slice()),
        (
            "name=\"meta\"\r\nContent-Type: application/json",
            br#"{"name":"a"}"#,
        ),
        (
            "name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain",
            b"a",
        ),
    ] {
        for charset in ["UTF-8", "ISO-8859-1", "US-ASCII"] {
            let form = multipart(&format!("{headers}; charset={charset}"), body);
            assert_accepted(MULTIPART, &form).await;
        }
        for charset in ["utf-7", "utf-16", "iso-2022-jp"] {
            let form = multipart(&format!("{headers}; charset={charset}"), body);
            assert_refused(MULTIPART, &form, CHARSET).await;
        }
    }
    // A file that is not UTF-8 is judged by its metadata, not as text, so its
    // charset does not matter.
    let latin1_file = multipart(
        "name=\"upload\"; filename=\"a.csv\"\r\nContent-Type: text/csv; charset=windows-1252",
        b"caf\xE9",
    );
    assert_accepted(MULTIPART, &latin1_file).await;
}

#[tokio::test]
async fn a_form_charset_field_must_name_a_charset_that_reads_the_same_as_utf8() {
    assert_accepted(FORM, b"_charset_=UTF-8&name=%C3%A9").await;
    assert_accepted(FORM, b"_charset_=windows-1252&name=a").await;
    assert_refused(FORM, b"_charset_=windows-1252&name=%C3%A9", CHARSET).await;
    assert_refused(FORM, b"name=a&_charset_=utf-7", CHARSET).await;

    let accepted = multipart("name=\"_charset_\"", b"UTF-8");
    assert_accepted(MULTIPART, &accepted).await;
    let refused = multipart("name=\"_charset_\"", b"iso-2022-jp");
    assert_refused(MULTIPART, &refused, CHARSET).await;
}

#[tokio::test]
async fn a_response_is_held_to_the_same_rule() {
    let plugin = plugin();
    for (content_type, accepted) in [
        ("application/json; charset=utf-8", true),
        ("application/json; charset=ISO-8859-1", true),
        ("application/json; charset=utf-7", false),
    ] {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/orders".into());
        let request = HashMap::from([("content-type".to_string(), "text/plain".to_string())]);
        ctx.headers = request.clone();
        assert_continue(
            plugin
                .on_final_request_body_with_context(&mut ctx, &request, b"a")
                .await,
        );
        let headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
        let result = plugin
            .on_final_response_body(&mut ctx, 200, &headers, br#"{"name":"a"}"#)
            .await;
        if accepted {
            assert_continue(result);
        } else {
            assert_reject(result, Some(502));
        }
    }
}
