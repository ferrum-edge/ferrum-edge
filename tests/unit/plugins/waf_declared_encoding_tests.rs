//! `FE-ENCODING-001` reports a body in an encoding the WAF cannot read, wherever
//! the body declares it: the `Content-Type`, an XML declaration, a multipart
//! part, or a form's `_charset_` field.

use ferrum_edge::plugins::waf::Waf;
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext};
use serde_json::json;
use std::collections::HashMap;

const RULE: &str = "FE-ENCODING-001";

const UNREADABLE: &[&str] = &[
    "utf-7",
    "UTF7",
    "unicode-1-1-utf-7",
    "csunicode11utf7",
    "iso-2022-jp",
    "ISO-2022-JP-2",
    "iso-2022-kr",
    "iso-2022-cn",
    "csiso2022jp",
    "csiso2022kr",
    "hz-gb-2312",
    "ibm037",
    "cp037",
    "ibm500",
    "cp500",
    "ibm1047",
    "cp1047",
    "IBM01140",
    "ebcdic-cp-us",
];

const READABLE: &[&str] = &[
    "UTF-8",
    "utf-8",
    "US-ASCII",
    "ISO-8859-1",
    "windows-1252",
    "cp437",
    "Shift_JIS",
    "GBK",
    "Big5",
];

fn waf() -> Waf {
    Waf::new(&json!({
        "scan_budget_ms": 0,
        "inspect_multipart": true,
        "response_inspection": true,
        "response_body_inspection": true,
        "rule_modes": { RULE: "enforce" }
    }))
    .expect("WAF config")
}

fn hit(ctx: &RequestContext) -> bool {
    ctx.metadata
        .get("waf.rule_hits")
        .is_some_and(|hits| hits.contains(RULE))
}

async fn request(plugin: &Waf, content_type: &str, body: &[u8]) -> (PluginResult, bool) {
    let mut ctx = RequestContext::new("203.0.113.10".into(), "POST".into(), "/orders".into());
    let headers = HashMap::from([("content-type".to_string(), content_type.to_string())]);
    ctx.headers = headers.clone();
    let result = plugin
        .on_final_request_body_with_context(&mut ctx, &headers, body)
        .await;
    let hit = hit(&ctx);
    (result, hit)
}

async fn assert_reported(plugin: &Waf, content_type: &str, body: &[u8]) {
    let (result, hit) = request(plugin, content_type, body).await;
    let text = String::from_utf8_lossy(body);
    assert!(hit, "{content_type}: {text:?} must be reported");
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "{content_type}: {text:?} must be refused under enforce"
    );
}

async fn assert_clean(plugin: &Waf, content_type: &str, body: &[u8]) {
    let (result, hit) = request(plugin, content_type, body).await;
    let text = String::from_utf8_lossy(body);
    assert!(!hit, "{content_type}: {text:?} must not be reported");
    assert!(
        matches!(result, PluginResult::Continue),
        "{content_type}: {text:?} must be forwarded"
    );
}

/// `body` does not raise the encoding rule. Unlike [`assert_clean`] this says
/// nothing about other rules, which may judge the punctuation of a test body.
async fn assert_not_recorded(plugin: &Waf, content_type: &str, body: &[u8]) {
    let (_, hit) = request(plugin, content_type, body).await;
    let text = String::from_utf8_lossy(body);
    assert!(!hit, "{content_type}: {text:?} must not be recorded");
}

#[tokio::test]
async fn an_xml_declaration_is_read_like_the_content_type() {
    let plugin = waf();
    let documents = |label: &str| {
        [
            format!("<?xml version=\"1.0\" encoding=\"{label}\"?><order>a</order>"),
            format!("<?xml version='1.0' encoding='{label}' standalone='yes' ?><order>a</order>"),
            format!(
                "\u{feff}\r\n<?xml version=\"1.0\"\n  encoding = \"{label}\"?>\n<order>a</order>"
            ),
        ]
    };
    for label in UNREADABLE {
        for document in documents(label) {
            for content_type in ["application/xml", "text/xml; charset=utf-8", "text/plain"] {
                assert_reported(&plugin, content_type, document.as_bytes()).await;
            }
        }
        assert_reported(
            &plugin,
            &format!("application/xml; charset={label}"),
            b"<order>a</order>",
        )
        .await;
    }
    for label in READABLE {
        for document in documents(label) {
            assert_clean(&plugin, "application/xml", document.as_bytes()).await;
        }
        assert_clean(
            &plugin,
            &format!("application/xml; charset={label}"),
            b"<order>a</order>",
        )
        .await;
    }
}

#[tokio::test]
async fn an_xml_declaration_that_cannot_be_read_is_reported() {
    let plugin = waf();
    let padded = format!(
        "<?xml version=\"1.0\"{}encoding=\"UTF-7\"?><order>a</order>",
        " ".repeat(4096)
    );
    for document in [
        padded.as_str(),
        "<?xml version=\"1.0\" encoding=\"UTF-8\" encoding=\"UTF-7\"?><order>a</order>",
        "<?xml version=\"1.0\" encoding=UTF-7?><order>a</order>",
    ] {
        assert_reported(&plugin, "application/xml", document.as_bytes()).await;
    }
    // `<?xm` in EBCDIC names its encoding by its first bytes alone.
    assert_reported(&plugin, "application/xml", b"\x4C\x6F\xA7\x94\x93\x40").await;

    for text in [
        "<?xml-stylesheet href=\"a.css\"?><order>a</order>",
        "<order>a</order>",
        "a note about <?xml and nothing else",
        "{\"doc\":\"<?xml version=\\\"1.0\\\" encoding=\\\"UTF-8\\\"?><order/>\"}",
    ] {
        assert_clean(&plugin, "text/plain", text.as_bytes()).await;
    }
}

#[tokio::test]
async fn an_eight_bit_declaration_followed_by_wide_text_is_reported() {
    let plugin = waf();
    for (label, big_endian) in [("UTF-16LE", false), ("UTF-16", true), ("ucs-2", false)] {
        let declaration = format!("<?xml version=\"1.0\" encoding=\"{label}\"?>");
        let mut mixed = declaration.clone().into_bytes();
        for unit in "<order>a</order>".encode_utf16() {
            mixed.extend(if big_endian {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            });
        }
        assert_reported(&plugin, "application/xml", &mixed).await;
        // A mislabelled UTF-8 document, as string-based XML writers produce.
        let mislabelled = format!("{declaration}<order>a</order>");
        assert_clean(&plugin, "application/xml", mislabelled.as_bytes()).await;
    }
}

#[tokio::test]
async fn every_charset_parameter_counts() {
    let plugin = waf();
    for parameters in [
        "charset=utf-8; charset=utf-7",
        "charset=utf-7; charset=utf-8",
        "charset='utf-7'",
        "charset*=us-ascii''utf-7",
        "charset*=us-ascii''utf%2D7",
        "charset*0=utf-7",
        "x=1, charset=utf-7",
    ] {
        assert_reported(
            &plugin,
            &format!("application/json; {parameters}"),
            br#"{"a":"b"}"#,
        )
        .await;
    }
}

#[tokio::test]
async fn a_form_names_its_encoding_inside_the_body() {
    let plugin = waf();
    let multipart = "multipart/form-data; boundary=abc";
    let part = |headers: &str, value: &str| {
        format!("--abc\r\nContent-Disposition: form-data; {headers}\r\n\r\n{value}\r\n--abc--\r\n")
    };
    let xml = |label: &str| format!("<?xml version=\"1.0\" encoding=\"{label}\"?><order/>");
    for label in ["utf-7", "iso-2022-jp", "ibm037"] {
        for body in [
            part(
                &format!("name=\"a\"\r\nContent-Type: text/plain; charset={label}"),
                "b",
            ),
            part(
                &format!("name=\"a\"\r\ncontent-type: text/plain;\r\n charset=\"{label}\""),
                "b",
            ),
            part("name=\"_charset_\"", label),
            part("name=\"a\"\r\nContent-Type: text/xml", &xml(label)),
        ] {
            assert_reported(&plugin, multipart, body.as_bytes()).await;
        }
        assert_reported(
            &plugin,
            "application/x-www-form-urlencoded",
            format!("a=b&_charset_={label}").as_bytes(),
        )
        .await;
    }
    for label in ["utf-8", "ISO-8859-1"] {
        for body in [
            part(
                &format!("name=\"a\"\r\nContent-Type: text/plain; charset={label}"),
                "b",
            ),
            part("name=\"_charset_\"", label),
            part("name=\"a\"\r\nContent-Type: text/xml", &xml(label)),
        ] {
            assert_clean(&plugin, multipart, body.as_bytes()).await;
        }
        assert_clean(
            &plugin,
            "application/x-www-form-urlencoded",
            format!("a=b&_charset_={label}").as_bytes(),
        )
        .await;
    }
}

#[tokio::test]
async fn a_form_charset_field_is_read_form_decoded() {
    let plugin = waf();
    for (body, readable) in [
        ("a=b&%5Fcharset%5F=utf-7", "a=b&%5Fcharset%5F=utf-8"),
        ("a=b&_%63harset_=utf-7", "a=b&_%63harset_=utf-8"),
        ("a=b&_charset_=utf%2D7", "a=b&_charset_=utf%2D8"),
        ("%5fcharset%5f=%75tf%2d7&a=b", "%5fcharset%5f=%75tf%2d8&a=b"),
        (
            "_charset_=%69%62%6D%30%33%37&a=b",
            "_charset_=%69%62%6D%38%35%30&a=b",
        ),
        ("a=b;_charset_=+utf-7%20", "a=b;_charset_=+utf-8%20"),
        ("a=b\r\n_charset_=utf-7\r\n", "a=b\r\n_charset_=utf-8\r\n"),
        ("_charset_ = \"utf-7\"", "_charset_ = \"utf-8\""),
        (
            "a=b&_charset_=ISO%2d2022%2djp",
            "a=b&_charset_=ISO%2d8859%2d1",
        ),
    ] {
        for content_type in ["application/x-www-form-urlencoded", "text/plain"] {
            assert_reported(&plugin, content_type, body.as_bytes()).await;
            assert_not_recorded(&plugin, content_type, readable.as_bytes()).await;
        }
    }
    let padded = format!("_charset_={}utf-7{}&a=b", "+".repeat(300), " ".repeat(300));
    assert_reported(
        &plugin,
        "application/x-www-form-urlencoded",
        padded.as_bytes(),
    )
    .await;
}

#[tokio::test]
async fn text_that_only_resembles_a_form_charset_field_is_not_reported() {
    let plugin = waf();
    for body in [
        "a=b&charset=utf-7",
        "a=b&my_charset_=utf-7",
        "a=_charset_&b=utf-7",
        "a=b&_charset_=",
        "a=b&_charset_",
        "a=b&_charset_=utf-8&note=utf-7",
        "note=set+_charset_+to+utf-7",
        "_charset_=utf-7+is+an+encoding",
        "note=_charset_=utf-7",
        "_charset_=utf-7=extra",
        "%5F=utf-7",
        "_char+set_=utf-7",
        "_char%2Bset_=utf-7",
        "%2B_charset_=utf-7",
        "_charset_=%2Butf-7",
        "=utf-7",
        "=",
        "",
    ] {
        assert_not_recorded(
            &plugin,
            "application/x-www-form-urlencoded",
            body.as_bytes(),
        )
        .await;
    }
}

#[tokio::test]
async fn a_multipart_charset_field_is_read_wherever_its_value_stands() {
    let plugin = waf();
    let multipart = "multipart/form-data; boundary=abc";
    let form = |headers: &str, value: &str| {
        format!(
            "--abc\r\n{headers}\r\n\r\n{value}\r\n\
             --abc\r\nContent-Disposition: form-data; name=\"unit\"\r\n\r\nhz\r\n--abc--\r\n"
        )
    };
    for headers in [
        "Content-Disposition: form-data; name=\"_charset_\"",
        "Content-Disposition: form-data; name=\"_charset_\"\r\nContent-Type: text/plain",
        "Content-Disposition: form-data; name=\"_charset_\"\r\nContent-Type: text/plain\r\nX-A: b",
        "Content-Type: text/plain\r\ncontent-disposition:form-data;name=_charset_",
        "Content-Disposition: form-data;\r\n name=\"_charset_\"",
        "Content-Disposition: form-data; name=\"%5Fcharset%5F\"",
        "Content-Disposition: form-data; name=\"_char\\set_\"",
        "Content-Disposition: form-data; name*=utf-8''%5Fcharset_",
        "Content-Disposition: form-data; name*0=\"_char\"; name*1=\"set_\"",
        "Content-Disposition: form-data; name=\"=?utf-8?Q?=5Fcharset=5F?=\"",
        "Content-Disposition: form-data; name*=utf-7''+AF8-charset+AF8-",
        "Content-Disposition: form-data; filename=\"a.txt\"; NAME = '_charset_'",
        "Content-Disposition: form-data; name\r\n =\"_charset_\"",
        "Content-Disposition: form-data; name=\"_charset_\"\r\n--",
        "Content-Disposition: form-data; name=\"_charset_\"\r\n--abc",
        "Content-Disposition: form-data; name=\"_charset_\"\n\n--abc",
        "Content-Disposition: form-data; name=\r\n \"_charset_\"",
        "Content-Disposition: form-data; name=\"_charset_\"; filename=\r\n \"a.txt\"",
        "Content-Disposition: form-data; name=\" _charset_ \"",
        "Content-Disposition: form-data; name=\"_charset_",
        "Content-Disposition: form-data name=_charset_, filename=a.txt",
        // Where the quoted value ends depends on what a backslash means.
        "Content-Disposition: form-data; filename=\"a\\\"; name=_charset_; x=\"b\"",
        "Content-Disposition: form-data; filename=\"a\\\"b\"; name=\"_charset_\"",
        // No quoted value starts in the middle of a word or never ends.
        "Content-Disposition: form-data; filename=a\"b; name=_charset_; x=\"b\"",
        "Content-Disposition: form-data; filename=\"a; name=_charset_",
    ] {
        for label in ["utf-7", "utf%2D7", " ibm037 "] {
            assert_reported(&plugin, multipart, form(headers, label).as_bytes()).await;
        }
        for label in [
            "utf-8",
            "ISO-8859-1",
            "",
            "utf-7 is an encoding",
            "utf-8\r\nhz",
        ] {
            assert_not_recorded(&plugin, multipart, form(headers, label).as_bytes()).await;
        }
    }
    // The end of the body ends a value as well.
    let headers = "Content-Disposition: form-data; name=\"_charset_\"";
    let unfinished = format!("--abc\r\n{headers}\r\n\r\nutf-7\r\n");
    assert_reported(&plugin, multipart, unfinished.as_bytes()).await;
}

/// The label alone says nothing in a field of another name, whatever the file
/// name of the part looks like.
#[tokio::test]
async fn a_multipart_field_of_another_name_is_not_a_charset_field() {
    let plugin = waf();
    for disposition in [
        "name=\"encoding\"",
        "name=\"my_charset_\"",
        "name=\"_charset_2\"",
        "name=\"file\"; filename=\"my_charset_.txt\"",
        "name=\"file\"; filename=\"_charset_\"",
        "name=\"file\"; filename=\"=?UTF-8?B?cmVwb3J0LnR4dA==?=\"",
        "name=\"file\";\r\n filename=\"=?UTF-8?B?cmVwb3J0LnR4dA==?=\"",
        "name=\"file\"; filename*0=\"long_\"; filename*1=\"report.txt\"",
        "name=\"file\"; filename*=utf-8''r%C3%A9sum%C3%A9.txt",
        "name=\"file\"; filename=\r\n \"=?UTF-8?B?cmVwb3J0LnR4dA==?=\"",
        "name=\"file\"; filename=\"name=%5Fcharset%5F\"",
        "name=\"file\"; filename=\"a\\\"; name=b.txt\"",
        "name=\"_charset_ units\"",
        "name=\"_charset_;units\"",
        "name=\"_charset_, units\"",
        "name=\"product-name*\"",
    ] {
        for value in ["utf-7", "first\r\nhz\r\nlast"] {
            let body = format!(
                "--abc\r\nContent-Disposition: form-data; {disposition}\r\n\r\n{value}\r\n--abc--\r\n"
            );
            assert_not_recorded(
                &plugin,
                "multipart/form-data; boundary=abc",
                body.as_bytes(),
            )
            .await;
        }
    }
}

/// `:` is a legal boundary character, so such a boundary ends a `_charset_` part
/// like any other.
#[tokio::test]
async fn a_boundary_with_a_colon_ends_a_multipart_charset_field() {
    let plugin = waf();
    for (label, reported) in [("utf-7", true), ("utf-8", false), ("", false)] {
        let body = format!(
            "--form:1\r\nContent-Disposition: form-data; name=\"_charset_\"\r\n\r\n{label}\r\n\
             --form:1\r\nContent-Disposition: form-data; name=\"unit\"\r\n\r\nhz\r\n--form:1--\r\n"
        );
        let content_type = "multipart/form-data; boundary=\"form:1\"";
        if reported {
            assert_reported(&plugin, content_type, body.as_bytes()).await;
        } else {
            assert_not_recorded(&plugin, content_type, body.as_bytes()).await;
        }
    }
}

#[tokio::test]
async fn a_response_body_is_reported_the_same_way() {
    let plugin = waf();
    for (label, reported) in [("UTF-7", true), ("UTF-8", false)] {
        let mut ctx = RequestContext::new("203.0.113.10".into(), "GET".into(), "/orders".into());
        let headers = HashMap::from([("content-type".to_string(), "application/xml".to_string())]);
        let body = format!("<?xml version=\"1.0\" encoding=\"{label}\"?><order>a</order>");
        let _ = plugin
            .finalize_client_visible_response_body(&mut ctx, 200, &headers, body.as_bytes())
            .await;
        assert_eq!(hit(&ctx), reported, "{label}");
    }
}
