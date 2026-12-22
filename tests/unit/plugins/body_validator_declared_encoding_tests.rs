//! `body_validator` judges UTF-8 text and forwards the original bytes, so a body
//! that declares an encoding with a different reading is refused, on the early
//! hook, the final request hook, and the response hook alike.

use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext, body_validator::BodyValidator};
use serde_json::json;
use std::collections::HashMap;

use super::plugin_utils::{assert_continue, assert_reject};

const JSON_BODY: &str = r#"{"name":"a"}"#;

fn plugin() -> BodyValidator {
    BodyValidator::new(&json!({
        "required_fields": ["name"],
        "validate_xml": true,
        "required_xml_elements": ["order"],
        "response_required_fields": ["name"],
        "response_validate_xml": true,
        "response_required_xml_elements": ["order"]
    }))
    .expect("body_validator config")
}

/// `[early request hook, final request hook, response hook]`
async fn decide(content_type: &str, body: &[u8]) -> [PluginResult; 3] {
    let plugin = plugin();
    let headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
    let context = || {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/orders".into());
        ctx.headers = headers.clone();
        ctx
    };
    let mut early = context();
    if let Ok(text) = std::str::from_utf8(body) {
        early
            .metadata
            .insert("request_body".to_string(), text.to_string());
    }
    early.request_body_bytes = Some(bytes::Bytes::copy_from_slice(body));
    let mut early_headers = headers.clone();
    [
        plugin.before_proxy(&mut early, &mut early_headers).await,
        plugin
            .on_final_request_body_with_context(&mut context(), &headers, body)
            .await,
        plugin
            .finalize_client_visible_response_body(&mut context(), 200, &headers, body)
            .await,
    ]
}

async fn assert_accepted(content_type: &str, body: &str) {
    for result in decide(content_type, body.as_bytes()).await {
        assert!(
            matches!(result, PluginResult::Continue),
            "{content_type} / {body}: {result:?}"
        );
        assert_continue(result);
    }
}

async fn assert_refused(content_type: &str, body: &str) {
    let statuses = [400, 400, 502];
    for (result, status) in decide(content_type, body.as_bytes())
        .await
        .into_iter()
        .zip(statuses)
    {
        assert!(
            matches!(result, PluginResult::Reject { .. }),
            "{content_type} / {body}: {result:?}"
        );
        assert_reject(result, Some(status));
    }
}

#[tokio::test]
async fn a_declared_charset_must_read_the_same_as_utf8() {
    let xml = "<order>a</order>";
    for (media_type, body) in [
        ("application/json", JSON_BODY),
        ("application/vnd.api+json", JSON_BODY),
        ("application/xml", xml),
        ("text/xml", xml),
    ] {
        assert_accepted(media_type, body).await;
        for charset in [
            "utf-8",
            "UTF-8",
            "\"UTF-8\"",
            "utf8",
            "us-ascii",
            "ISO-8859-1",
            "windows-1252",
            "GBK",
        ] {
            assert_accepted(&format!("{media_type}; charset={charset}"), body).await;
        }
        for parameters in [
            "charset=utf-7",
            "charset=\"UTF-7\"",
            "charset=utf-16",
            "charset=utf-16le",
            "charset=iso-2022-jp",
            "charset=ibm037",
            "charset=shift_jis",
            "charset=unknown",
            "charset=",
            "charset",
            "charset=utf-8; charset=utf-7",
            "charset*=us-ascii''utf-7",
            "charset=utf-8; charset*0=utf-7",
            "x=1, charset=utf-7",
            "charset=utf-8, charset=utf-7",
        ] {
            assert_refused(&format!("{media_type}; {parameters}"), body).await;
        }
    }
}

#[tokio::test]
async fn an_ascii_compatible_charset_is_accepted_only_for_ascii_text() {
    let json = r#"{"name":"é"}"#;
    let xml = "<order>é</order>";
    for (media_type, body) in [("application/json", json), ("application/xml", xml)] {
        assert_accepted(&format!("{media_type}; charset=utf-8"), body).await;
        assert_refused(&format!("{media_type}; charset=iso-8859-1"), body).await;
    }
    // An escape names the character whatever the charset is.
    assert_accepted(
        "application/json; charset=iso-8859-1",
        r#"{"name":"\u00e9"}"#,
    )
    .await;
}

#[tokio::test]
async fn an_xml_declaration_must_read_the_same_as_utf8() {
    for declaration in [
        "<?xml version=\"1.0\"?>",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n",
        "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<?xml version=\"1.0\" encoding=\"US-ASCII\"?>",
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>",
        "<?xml-stylesheet encoding=\"UTF-7\"?>",
    ] {
        assert_accepted("application/xml", &format!("{declaration}<order>a</order>")).await;
    }
    for declaration in [
        "<?xml version=\"1.0\" encoding=\"UTF-7\"?>",
        "<?xml version='1.0' encoding='utf-7'?>",
        "<?xml version=\"1.0\"\n  encoding = \"Utf-7\" ?>",
        "<?xml\tversion=\"1.0\" encoding=\"UTF-7\"?>",
        "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-7\"?>",
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>",
        "<?xml version=\"1.0\" encoding=\"ISO-2022-JP\"?>",
        "<?xml version=\"1.0\" encoding=\"IBM037\"?>",
    ] {
        // A correct `charset` parameter does not make up for the declaration:
        // some parsers read only one of the two.
        for content_type in ["application/xml", "text/xml; charset=utf-8"] {
            assert_refused(content_type, &format!("{declaration}<order>a</order>")).await;
        }
    }
    assert_refused(
        "application/xml",
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><order>é</order>",
    )
    .await;
}
