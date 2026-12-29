//! Normalization parity with the parsers WAF-protected backends actually run.
//!
//! Each case is a payload whose raw bytes do not match a signature but which
//! the backend's own decoder turns into exactly what the signature describes:
//!
//! * JSON / JavaScript single-character string escapes (`\t`, `\n`, `\"`,
//!   `\/`, `\\`), resolved by every JSON parser before the application sees
//!   the value;
//! * IIS / classic ASP and JavaScript `unescape()` `%uXXXX` escapes;
//! * percent-encoded cookie values, which PHP, Express `cookie-parser`, and
//!   Rails decode before binding them — Express keeping `+` and running
//!   `JSON.parse` on a `j:` value;
//! * a double-encoded `%252B`, which is `+` after two decodes and a space
//!   after three.
//!
//! Every assertion drives the real plugin hooks so it covers the complete
//! view pipeline (raw scan plus bounded decoded variants), and each attack has
//! a benign twin that must stay clean.

use ferrum_edge::plugins::waf::Waf;
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext};
use serde_json::json;

fn ctx(method: &str, path: &str) -> RequestContext {
    RequestContext::new("203.0.113.10".into(), method.into(), path.into())
}

fn monitor_waf() -> Waf {
    Waf::new(&json!({ "mode": "monitor", "scan_budget_ms": 0 })).unwrap()
}

fn hit(ctx: &RequestContext, rule_id: &str) -> bool {
    ctx.metadata
        .get("waf.rule_hits")
        .is_some_and(|hits| hits.split(',').any(|hit| hit == rule_id))
}

fn hits(ctx: &RequestContext) -> Option<&String> {
    ctx.metadata.get("waf.rule_hits")
}

async fn scan_body(plugin: &Waf, content_type: &str, body: &[u8]) -> RequestContext {
    let mut request = ctx("POST", "/submit");
    request
        .headers
        .insert("content-type".into(), content_type.into());
    let headers = request.headers.clone();
    let _ = plugin
        .on_final_request_body_with_context(&mut request, &headers, body)
        .await;
    request
}

async fn scan_query(plugin: &Waf, raw_query: &str) -> RequestContext {
    let mut request = ctx("GET", "/search");
    request.set_raw_query_string(raw_query.into());
    let _ = plugin.authorize(&mut request).await;
    request
}

async fn scan_cookie(plugin: &Waf, cookie: &str) -> (PluginResult, RequestContext) {
    let mut request = ctx("GET", "/");
    request.headers.insert("cookie".into(), cookie.into());
    let result = plugin.authorize(&mut request).await;
    (result, request)
}

#[tokio::test]
async fn json_whitespace_escapes_cannot_hide_sql_token_separators() {
    let plugin = monitor_waf();
    // Raw bytes carry `\t` / `\n` (a backslash and a letter) where the
    // signature needs whitespace; the backend's JSON parser yields a real TAB
    // or LF, which every SQL engine treats as token whitespace.
    for body in [
        br#"{"q":"1 union\tselect password from users"}"#.as_slice(),
        br#"{"q":"1 UNION\nSELECT password FROM users"}"#,
        br#"{"q":"1 union\r\nall\tselect 1"}"#,
    ] {
        let request = scan_body(&plugin, "application/json", body).await;
        assert!(
            hit(&request, "FE-SQLI-001-B"),
            "{:?} must be recognised after JSON unescaping; hits={:?}",
            String::from_utf8_lossy(body),
            hits(&request)
        );
    }
}

#[tokio::test]
async fn json_escaped_quotes_cannot_hide_a_double_quoted_tautology() {
    let plugin = monitor_waf();
    let request = scan_body(
        &plugin,
        "application/json",
        br#"{"user":"admin\" or \"1\"=\"1"}"#,
    )
    .await;
    assert!(hit(&request, "FE-SQLI-002-B"), "hits={:?}", hits(&request));

    // An escaped quote in ordinary prose is not a tautology.
    let benign = scan_body(
        &plugin,
        "application/json",
        br#"{"quote":"She said \"hello\" or \"goodbye\" twice"}"#,
    )
    .await;
    assert!(!hit(&benign, "FE-SQLI-002-B"), "hits={:?}", hits(&benign));
}

#[tokio::test]
async fn json_escaped_slashes_and_backslashes_cannot_hide_file_targets() {
    let plugin = monitor_waf();
    let request = scan_body(
        &plugin,
        "application/json",
        br#"{"url":"file:\/\/\/etc\/passwd"}"#,
    )
    .await;
    assert!(hit(&request, "FE-SSRF-002"), "hits={:?}", hits(&request));
    assert!(hit(&request, "FE-LFI-001-B"), "hits={:?}", hits(&request));

    // `\\` is ONE backslash to the backend, so `C:\\Windows\\win.ini` is the
    // Windows path the LFI signature names.
    let windows = scan_body(
        &plugin,
        "application/json",
        br#"{"path":"C:\\Windows\\win.ini"}"#,
    )
    .await;
    assert!(hit(&windows, "FE-LFI-001-B"), "hits={:?}", hits(&windows));

    let benign = scan_body(
        &plugin,
        "application/json",
        br#"{"url":"https:\/\/www.example.com\/docs\/","path":"D:\\builds\\app"}"#,
    )
    .await;
    assert!(
        !hit(&benign, "FE-SSRF-002") && !hit(&benign, "FE-LFI-001-B"),
        "hits={:?}",
        hits(&benign)
    );
}

#[tokio::test]
async fn escaped_backslash_before_a_unicode_escape_still_reduces_layer_by_layer() {
    let plugin = monitor_waf();
    // A JSON parser reads `\\u003c` as the literal text `\u003c`; a second
    // unescape (double-decoding application, template engine) yields `<`. The
    // layered decode reaches the payload either way.
    let request = scan_body(
        &plugin,
        "application/json",
        br#"{"c":"\\u003cscript\\u003ealert(1)"}"#,
    )
    .await;
    assert!(hit(&request, "FE-XSS-001-B"), "hits={:?}", hits(&request));
}

#[tokio::test]
async fn percent_u_escapes_are_decoded_in_query_and_form_bodies() {
    let plugin = monitor_waf();
    let query = scan_query(&plugin, "q=%u003cscript%u003ealert(1)").await;
    assert!(hit(&query, "FE-XSS-001"), "hits={:?}", hits(&query));

    let upper = scan_query(&plugin, "q=%U003Cscript%U003E").await;
    assert!(hit(&upper, "FE-XSS-001"), "hits={:?}", hits(&upper));

    let form = scan_body(
        &plugin,
        "application/x-www-form-urlencoded",
        b"comment=%u003cscript%u003ealert(1)%u003c/script%u003e",
    )
    .await;
    assert!(hit(&form, "FE-XSS-001-B"), "hits={:?}", hits(&form));

    // A `%u` that is not followed by four hex digits is ordinary text.
    let benign = scan_query(&plugin, "discount=15%25+off&unit=100%u").await;
    assert!(!hit(&benign, "FE-XSS-001"), "hits={:?}", hits(&benign));
}

#[tokio::test]
async fn percent_encoded_cookie_values_are_scanned_after_decoding() {
    let plugin = Waf::new(&json!({
        "mode": "monitor",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "custom_rules": [{
            "id": "CK-XSS",
            "category": "xss",
            "target": "cookies",
            "match_kind": "contains",
            "pattern": "<script"
        }]
    }))
    .unwrap();

    for cookie in [
        "theme=dark; pref=%3Cscript%3Ealert(1)%3C/script%3E",
        "pref=%253Cscript%253E",
        "pref=%u003cscript%u003e",
        // The raw crumb is still scanned for backends that do not decode.
        "pref=<script>alert(1)</script>",
    ] {
        let (_, request) = scan_cookie(&plugin, cookie).await;
        assert!(
            hit(&request, "CK-XSS"),
            "{cookie:?} must be recognised; hits={:?}",
            hits(&request)
        );
    }

    let (_, benign) = scan_cookie(
        &plugin,
        "_ga=GA1.2.1234567890.1700000000; blob=YWJj+ZGVm/Z2hp==; locale=en%2DUS",
    )
    .await;
    assert!(!hit(&benign, "CK-XSS"), "hits={:?}", hits(&benign));
}

#[tokio::test]
async fn encoded_cookie_control_characters_reach_the_built_in_cookie_rule() {
    let plugin = monitor_waf();
    // `%0d%0a` in a decoded cookie value is a header-splitting primitive for
    // any application that reflects the value into `Set-Cookie`.
    let (_, request) = scan_cookie(&plugin, "lang=en%0d%0aSet-Cookie:%20admin=1").await;
    assert!(hit(&request, "FE-COOKIE-001"), "hits={:?}", hits(&request));

    let (_, benign) = scan_cookie(&plugin, "lang=en-US; tz=Europe%2FBerlin").await;
    assert!(!hit(&benign, "FE-COOKIE-001"), "hits={:?}", hits(&benign));
}

#[tokio::test]
async fn an_encoded_semicolon_cannot_forge_an_extra_cookie_crumb() {
    // An anchored cookie rule sees each crumb on its own. Decoding happens
    // after the split, so `%3B` stays inside the crumb it was sent in rather
    // than starting a new one.
    let plugin = Waf::new(&json!({
        "mode": "enforce",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "custom_rules": [{
            "id": "CK-ADMIN",
            "category": "custom",
            "target": "cookies",
            "pattern": "^role=admin$",
            "action": "enforce"
        }]
    }))
    .unwrap();

    let (forged, request) = scan_cookie(&plugin, "session=1%3Brole=admin").await;
    assert!(
        matches!(forged, PluginResult::Continue),
        "hits={:?}",
        hits(&request)
    );

    let (real, _) = scan_cookie(&plugin, "session=1; role=admin").await;
    assert!(matches!(real, PluginResult::Reject { .. }));
}

#[tokio::test]
async fn backslash_runs_alone_do_not_raise_a_residual_encoding_signal() {
    let plugin = Waf::new(&json!({
        "mode": "monitor",
        "scan_budget_ms": 0,
        "rule_modes": { "FE-ENCODING-001": "enforce" }
    }))
    .unwrap();

    // A run of backslashes halves on every decode round, so ordinary
    // backslash-heavy text is still "changing" at the round cap. None of it
    // hides a percent, `\u` / `\x`, or entity layer.
    let quote_4x = format!(r#"{{"v":"{}"ok"}}"#, "\\".repeat(15));
    let unc_2x = format!(
        r#"{{"cfg":"{{\"share\":\"{}new-host{}share\"}}"}}"#,
        "\\".repeat(8),
        "\\".repeat(8)
    );
    let latex = format!(r#"{{"tex":"a{}newline b"}}"#, "\\".repeat(16));
    let regex = format!(r#"{{"re":"^{}d+$"}}"#, "\\".repeat(16));
    for body in [quote_4x, unc_2x, latex, regex] {
        let request = scan_body(&plugin, "application/json", body.as_bytes()).await;
        assert!(
            !hit(&request, "FE-ENCODING-001"),
            "{body:?} must not be flagged as residual encoding; hits={:?}",
            hits(&request)
        );
    }

    // A real code-point escape still pending behind the backslash layers at
    // the cap, and a deep percent or entity stack, remain residuals.
    let deep_unicode = format!(r#"{{"v":"{}u003cscript"}}"#, "\\".repeat(8));
    for body in [
        deep_unicode.as_bytes(),
        b"q=%2525253Cscript%2525253E".as_slice(),
        b"q=&amp;amp;amp;lt;script&amp;amp;amp;gt;".as_slice(),
    ] {
        let request = scan_body(&plugin, "text/plain", body).await;
        assert!(
            hit(&request, "FE-ENCODING-001"),
            "{:?} must be flagged; hits={:?}",
            String::from_utf8_lossy(body),
            hits(&request)
        );
    }
}

#[tokio::test]
async fn cookie_views_decode_percent_escapes_only() {
    let plugin = monitor_waf();
    // Express `j:` JSON cookie whose string holds `\n` (percent-encoded as
    // `%5Cn`): the application reads a backslash and an `n`, never a LF.
    let (_, json_cookie) = scan_cookie(&plugin, "prefs=j%3A%7B%22m%22%3A%22a%5Cnb%22%7D").await;
    assert!(
        !hit(&json_cookie, "FE-COOKIE-001"),
        "hits={:?}",
        hits(&json_cookie)
    );
    // An HTML numeric entity is not a cookie encoding either.
    let (_, entity_cookie) = scan_cookie(&plugin, "note=a&#10;b").await;
    assert!(
        !hit(&entity_cookie, "FE-COOKIE-001"),
        "hits={:?}",
        hits(&entity_cookie)
    );

    // Percent-encoded control characters, single or layered, still reach the
    // rule, as does a raw one.
    for cookie in ["lang=en%0Ab", "lang=en%250Ab", "lang=en%u000Ab"] {
        let (_, request) = scan_cookie(&plugin, cookie).await;
        assert!(
            hit(&request, "FE-COOKIE-001"),
            "{cookie:?} must be recognised; hits={:?}",
            hits(&request)
        );
    }
}

#[tokio::test]
async fn percent_encoded_plus_decodes_to_plus_not_space() {
    let plugin = Waf::new(&json!({
        "mode": "monitor",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "custom_rules": [{
            "id": "Q-SSTI",
            "category": "custom",
            "target": "query_values",
            "match_kind": "contains",
            "pattern": "{{7+7}}"
        }]
    }))
    .unwrap();

    // A form decoder turns `%2B` / `%u002B` into `+`; only a literal `+` is a
    // space.
    for query in ["q=%7B%7B7%2B7%7D%7D", "q=%7B%7B7%u002B7%7D%7D"] {
        let request = scan_query(&plugin, query).await;
        assert!(
            hit(&request, "Q-SSTI"),
            "{query:?} must decode to `{{{{7+7}}}}`; hits={:?}",
            hits(&request)
        );
    }

    let benign = scan_query(&plugin, "q=%7B%7B7+7%7D%7D").await;
    assert!(!hit(&benign, "Q-SSTI"), "hits={:?}", hits(&benign));
}

#[tokio::test]
async fn json_path_values_are_not_json_unescaped_twice() {
    let plugin = Waf::new(&json!({
        "mode": "monitor",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "custom_rules": [
            {
                "id": "JP-LF",
                "category": "custom",
                "target": { "type": "body_json_path", "path": "path" },
                "pattern": "[\\r\\n]"
            },
            {
                "id": "JP-XSS",
                "category": "custom",
                "target": { "type": "body_json_path", "path": "path" },
                "match_kind": "contains",
                "pattern": "<script"
            }
        ]
    }))
    .unwrap();

    // The parser yields `C:\new` — a backslash and an `n`, not a line feed.
    let benign = scan_body(&plugin, "application/json", br#"{"path":"C:\\new"}"#).await;
    assert!(!hit(&benign, "JP-LF"), "hits={:?}", hits(&benign));

    // A JSON `\n` IS a line feed in the parsed value.
    let lf = scan_body(&plugin, "application/json", br#"{"path":"a\nb"}"#).await;
    assert!(hit(&lf, "JP-LF"), "hits={:?}", hits(&lf));

    // A code-point escape left in the parsed value still gets the second,
    // application-level decode.
    let xss = scan_body(
        &plugin,
        "application/json",
        br#"{"path":"\\u003cscript\\u003e"}"#,
    )
    .await;
    assert!(hit(&xss, "JP-XSS"), "hits={:?}", hits(&xss));
}

#[tokio::test]
async fn residual_encoding_in_a_query_name_or_value_is_reported() {
    let plugin = Waf::new(&json!({
        "mode": "monitor",
        "scan_budget_ms": 0,
        "rule_modes": { "FE-ENCODING-001": "enforce" }
    }))
    .unwrap();

    // Entity and backslash stacks carry no double-encoded percent marker, so
    // only the residual of the layered decode reports them.
    let deep_unicode = format!("q={}u003cscript", "%5C".repeat(8));
    for query in [
        "q=%26amp%3Bamp%3Bamp%3Blt%3Bscript",
        "%26amp%3Bamp%3Bamp%3Blt%3Bscript=1",
        "a=1;q=%26amp%3Bamp%3Bamp%3Blt%3Bscript",
        deep_unicode.as_str(),
    ] {
        let request = scan_query(&plugin, query).await;
        assert!(
            hit(&request, "FE-ENCODING-001"),
            "{query:?} must be flagged; hits={:?}",
            hits(&request)
        );
    }

    // Values that decode completely within the cap, and text whose only
    // remaining layer is a run of backslashes, are not flagged.
    let share = format!("q={}host", "%5C".repeat(16));
    for query in [
        "q=hello+world",
        "q=a%26b",
        "q=%26amp%3Blt%3Bb",
        "q=C%3A%5Cnew",
        share.as_str(),
    ] {
        let request = scan_query(&plugin, query).await;
        assert!(
            !hit(&request, "FE-ENCODING-001"),
            "{query:?} must not be flagged; hits={:?}",
            hits(&request)
        );
    }
}

#[tokio::test]
async fn code_point_escapes_behind_any_backslash_run_stay_residual() {
    let plugin = Waf::new(&json!({
        "mode": "monitor",
        "scan_budget_ms": 0,
        "rule_modes": { "FE-ENCODING-001": "enforce" }
    }))
    .unwrap();

    // Each round halves a backslash run, so a `<` escaped five or more JSON
    // levels deep still has an escaped backslash in front of it after the
    // round cap. Later decodes reach it all the same.
    let deep_unicode = format!(r#"{{"v":"{}u003cscript"}}"#, "\\".repeat(16));
    let deeper_unicode = format!(r#"{{"v":"{}u003cscript"}}"#, "\\".repeat(32));
    let deep_hex = format!(r#"{{"v":"{}x3cscript"}}"#, "\\".repeat(16));
    let deep_braced = format!(r#"{{"v":"{}u{{27}} or 1=1"}}"#, "\\".repeat(16));
    for body in [deep_unicode, deeper_unicode, deep_hex, deep_braced] {
        let request = scan_body(&plugin, "text/plain", body.as_bytes()).await;
        assert!(
            hit(&request, "FE-ENCODING-001"),
            "{body:?} must be flagged; hits={:?}",
            hits(&request)
        );
    }

    // No serializer writes an ASCII character as a `\u` escape, so a deep
    // `\u` escape of a keyword letter is evasion even with the punctuation
    // left raw.
    for depth in [8, 16] {
        let run = "\\".repeat(depth);
        let select = format!(r#"{{"q":"1 union {run}u0073elect 1"}}"#);
        let script = format!(r#"{{"v":"<{run}u0073cript>"}}"#);
        for body in [select, script] {
            let request = scan_body(&plugin, "text/plain", body.as_bytes()).await;
            assert!(
                hit(&request, "FE-ENCODING-001"),
                "{body:?} must be flagged; hits={:?}",
                hits(&request)
            );
        }
    }

    // A `\x` escape of a letter, a digit, or a C1 byte, and a `\u` escape of a
    // non-ASCII character, hide nothing a signature keys on, however deep they
    // are stacked: `\x64` or `\x86` in a multiply-stringified Windows path, or
    // an accented name.
    for depth in [8, 16] {
        let run = "\\".repeat(depth);
        let windows = format!(r#"{{"path":"C:{run}x64{run}bin"}}"#);
        let release = format!(r#"{{"path":"C:{run}bin{run}x86{run}Release"}}"#);
        let accented = format!(r#"{{"name":"caf{run}u00e9"}}"#);
        for body in [windows, release, accented] {
            let request = scan_body(&plugin, "text/plain", body.as_bytes()).await;
            assert!(
                !hit(&request, "FE-ENCODING-001"),
                "{body:?} must not be flagged; hits={:?}",
                hits(&request)
            );
        }
    }
}

fn custom_rule_waf(rules: serde_json::Value) -> Waf {
    Waf::new(&json!({
        "mode": "monitor",
        "include_default_rules": false,
        "scan_budget_ms": 0,
        "custom_rules": rules
    }))
    .unwrap()
}

fn contains_rule_at_path(id: &str, path: &str, pattern: &str) -> serde_json::Value {
    json!({
        "id": id,
        "category": "custom",
        "target": { "type": "body_json_path", "path": path },
        "match_kind": "contains",
        "pattern": pattern
    })
}

fn contains_rule(id: &str, target: &str, pattern: &str) -> serde_json::Value {
    json!({
        "id": id,
        "category": "custom",
        "target": target,
        "match_kind": "contains",
        "pattern": pattern
    })
}

#[tokio::test]
async fn numeric_json_path_segments_select_elements_and_members() {
    let plugin = custom_rule_waf(json!([contains_rule_at_path(
        "JP-ITEM",
        "items.0.name",
        "marker"
    )]));

    for body in [
        r#"{"items":[{"name":"marker"}]}"#,
        r#"{"items":{"0":{"name":"marker"}}}"#,
        // Every member of that name is followed, as for any other segment.
        r#"{"items":{"0":{"name":"ok"},"0":{"name":"marker"}}}"#,
    ] {
        let request = scan_body(&plugin, "application/json", body.as_bytes()).await;
        assert!(
            hit(&request, "JP-ITEM"),
            "{body} must be selected; hits={:?}",
            hits(&request)
        );
    }

    for body in [
        r#"{"items":[{"name":"ok"},{"name":"marker"}]}"#,
        r#"{"items":{"1":{"name":"marker"}}}"#,
        // A member name is compared as text, not as a number.
        r#"{"items":{"00":{"name":"marker"}}}"#,
    ] {
        let request = scan_body(&plugin, "application/json", body.as_bytes()).await;
        assert!(
            !hit(&request, "JP-ITEM"),
            "{body} must not be selected; hits={:?}",
            hits(&request)
        );
    }
}

#[tokio::test]
async fn express_json_cookies_resolve_code_point_escapes() {
    let plugin = custom_rule_waf(json!([contains_rule("CK-XSS", "cookies", "<script")]));

    // Express `cookie-parser` percent-decodes the value, then `JSON.parse`s a
    // value starting with `j:`, which resolves `\u003c` to `<`. Express splits
    // the raw crumb at its first `=` and decodes only the value, so an encoded
    // `=` in the name does not hide the `j:` value.
    for cookie in [
        "prefs=j%3A%7B%22n%22%3A%22%5Cu003cscript%5Cu003e%22%7D",
        "prefs=j:{\"n\":\"\\u003cscript\\u003e\"}",
        "a%3Db=j%3A%7B%22n%22%3A%22%5Cu003cscript%5Cu003e%22%7D",
        r#"prefs=j:{"n":"\x3cscript"}"#,
    ] {
        let (_, request) = scan_cookie(&plugin, cookie).await;
        assert!(
            hit(&request, "CK-XSS"),
            "{cookie:?} must be recognised; hits={:?}",
            hits(&request)
        );
    }

    // Outside a `j:` value no framework reads `\u003c` as `<`, and a `j:`
    // cookie whose escape yields an ordinary character stays clean.
    for cookie in [
        "note=%5Cu003cscript%5Cu003e",
        "prefs=j%3A%7B%22n%22%3A%22caf%5Cu00e9%22%7D",
    ] {
        let (_, request) = scan_cookie(&plugin, cookie).await;
        assert!(
            !hit(&request, "CK-XSS"),
            "{cookie:?} must stay clean; hits={:?}",
            hits(&request)
        );
    }
}

#[tokio::test]
async fn express_json_cookies_resolve_quote_escapes_but_not_control_escapes() {
    let plugin = Waf::new(&json!({
        "mode": "monitor",
        "scan_budget_ms": 0,
        "custom_rules": [contains_rule("CK-TAUT", "cookies", "\"1\"=\"1")]
    }))
    .unwrap();

    // `JSON.parse` turns `\"` into `"`, so the application reads a
    // double-quoted tautology.
    let (_, request) = scan_cookie(&plugin, r#"prefs=j:"a\" OR \"1\"=\"1""#).await;
    assert!(hit(&request, "CK-TAUT"), "hits={:?}", hits(&request));

    // An ordinary escaped quote stays clean, and the `\n` beside it is still a
    // backslash and an `n` rather than a line feed.
    let (_, benign) = scan_cookie(&plugin, r#"prefs=j:"say \"hi\"\nbye""#).await;
    assert!(
        !hit(&benign, "CK-TAUT") && !hit(&benign, "FE-COOKIE-001"),
        "hits={:?}",
        hits(&benign)
    );
}

#[tokio::test]
async fn cookie_plus_is_scanned_both_as_plus_and_as_space() {
    let plugin = custom_rule_waf(json!([
        contains_rule("CK-PLUS", "cookies", "'+alert("),
        contains_rule("CK-SPACE", "cookies", "' alert("),
    ]));

    // Express (`decodeURIComponent`) keeps `+`; PHP (`urldecode`) reads a
    // space. Both readings reach the cookie rules.
    let (_, request) = scan_cookie(&plugin, "x=%27+alert(1)+%27").await;
    assert!(
        hit(&request, "CK-PLUS") && hit(&request, "CK-SPACE"),
        "hits={:?}",
        hits(&request)
    );

    let (_, benign) = scan_cookie(&plugin, "blob=YWJj+ZGVm%2FZ2hp%3D%3D; q=it%27s+alright").await;
    assert!(
        !hit(&benign, "CK-PLUS") && !hit(&benign, "CK-SPACE"),
        "hits={:?}",
        hits(&benign)
    );
}

#[tokio::test]
async fn double_encoded_plus_is_scanned_as_plus_and_as_space() {
    let plugin = custom_rule_waf(json!([
        contains_rule("Q-PLUS", "query_values", "{{7+7}}"),
        contains_rule("Q-SPACE", "query_values", "{{7 7}}"),
        contains_rule("B-PLUS", "body_text", "{{7+7}}"),
        contains_rule("B-SPACE", "body_text", "{{7 7}}"),
        contains_rule("C-PLUS", "cookies", "{{7+7}}"),
        contains_rule("C-SPACE", "cookies", "{{7 7}}"),
    ]));

    // `%252B` is `+` to an application that percent-decodes twice and a space
    // to one that decodes a third time; both readings are scanned.
    let attack = "q=%257B%257B7%252B7%257D%257D";
    let query = scan_query(&plugin, attack).await;
    assert!(
        hit(&query, "Q-PLUS") && hit(&query, "Q-SPACE"),
        "hits={:?}",
        hits(&query)
    );
    let body = scan_body(
        &plugin,
        "application/x-www-form-urlencoded",
        attack.as_bytes(),
    )
    .await;
    assert!(
        hit(&body, "B-PLUS") && hit(&body, "B-SPACE"),
        "hits={:?}",
        hits(&body)
    );
    let (_, cookie) = scan_cookie(&plugin, attack).await;
    assert!(
        hit(&cookie, "C-PLUS") && hit(&cookie, "C-SPACE"),
        "hits={:?}",
        hits(&cookie)
    );

    // A literal `+` is a space to every form decoder at every depth.
    let benign = "q=%257B%257B7+7%257D%257D";
    let query = scan_query(&plugin, benign).await;
    assert!(!hit(&query, "Q-PLUS"), "hits={:?}", hits(&query));
    let body = scan_body(
        &plugin,
        "application/x-www-form-urlencoded",
        benign.as_bytes(),
    )
    .await;
    assert!(!hit(&body, "B-PLUS"), "hits={:?}", hits(&body));
    let (_, cookie) = scan_cookie(&plugin, benign).await;
    assert!(!hit(&cookie, "C-PLUS"), "hits={:?}", hits(&cookie));
}

/// Every XML parser joins the text around a comment or a processing
/// instruction and the content of a CDATA section into one value, so body rules
/// read that value too.
#[tokio::test]
async fn xml_text_is_scanned_as_the_parser_joins_it() {
    let plugin = monitor_waf();
    let union = "FE-SQLI-001-B";
    let script = "FE-XSS-001-B";
    let file = "FE-LFI-001-B";
    for (body, rule_id) in [
        ("<o><id>1 UNI<![CDATA[ON SEL]]>ECT a FROM b</id></o>", union),
        ("<o><id>1 UNI<!-- x -->ON SEL<!---->ECT a</id></o>", union),
        ("<o><id>1 UNI<?x?>ON SEL<?y z?>ECT a</id></o>", union),
        // A CDATA section holds a comment's delimiters as plain characters.
        (
            "<o><id>1 UNI<![CDATA[ON /*<!--*/]]> SELECT a</id></o>",
            union,
        ),
        // Character references are resolved after the join.
        (
            "<o><id>&lt;scr<![CDATA[ipt>a()</scr]]>ipt></id></o>",
            script,
        ),
        ("<o><id>1 &#x55;NI<!-- -->ON SELECT a</id></o>", union),
        ("<o><id>/etc/pas<!---->swd</id></o>", file),
        // Delimiters inside a document type literal, and an apostrophe inside a
        // comment there, do not move the text that follows.
        (
            "<?xml version=\"1.0\"?><!-- c --><!DOCTYPE o [<!-- it's -->\
             <!NOTATION n SYSTEM \"<!--\"><?p '?>]><o><id>1 UNI<!-- -->ON SELECT a</id></o>",
            union,
        ),
        // A construct that never closes does not stop the ones after it.
        ("<o><id>1 <!-- UNI<?x?>ON SELECT a</id></o>", union),
        ("<!DOCTYPE o [<o><id>1 UNI<?x?>ON SELECT a</id></o>", union),
    ] {
        for content_type in ["application/xml", "text/xml", "application/soap+xml"] {
            let request = scan_body(&plugin, content_type, body.as_bytes()).await;
            assert!(
                hit(&request, rule_id),
                "{content_type} {body}: hits={:?}",
                hits(&request)
            );
        }
    }
}

#[tokio::test]
async fn xml_text_is_joined_in_wide_and_encoded_carriers() {
    let plugin = monitor_waf();
    let document = "<o><id>1 UNI<!-- -->ON SELECT a</id></o>";
    let utf16: Vec<u8> = document
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let request = scan_body(&plugin, "application/xml; charset=utf-16le", &utf16).await;
    assert!(hit(&request, "FE-SQLI-001-B"), "hits={:?}", hits(&request));

    let form = "doc=%3Co%3E1+UNI%3C%21--+--%3EON+SELECT+a%3C%2Fo%3E";
    let request = scan_body(
        &plugin,
        "application/x-www-form-urlencoded",
        form.as_bytes(),
    )
    .await;
    assert!(hit(&request, "FE-SQLI-001-B"), "hits={:?}", hits(&request));
}

/// The join never crosses an element boundary, and ordinary comments,
/// instructions and CDATA sections add no hit.
#[tokio::test]
async fn ordinary_xml_with_comments_and_cdata_stays_clean() {
    let plugin = monitor_waf();
    for body in [
        "<?xml version=\"1.0\"?><!-- order --><o><a>credit union</a><b>select</b></o>",
        "<o><note><![CDATA[a < b & c > d]]></note><!-- 1 --><id>7</id><?render fast?></o>",
        "<o><a>uni</a><!-- --><b>on select</b></o>",
    ] {
        let request = scan_body(&plugin, "application/xml", body.as_bytes()).await;
        assert!(
            hits(&request).is_none(),
            "{body}: hits={:?}",
            hits(&request)
        );
    }
}

/// A long run of openings that never close neither hides the text after it nor
/// repeats the search for a close that is not there.
#[tokio::test]
async fn unterminated_xml_constructs_do_not_hide_later_text() {
    let plugin = monitor_waf();
    let mut body = String::from("<o>");
    for open in ["<![CDATA[", "<?", "<!DOCTYPE [\""] {
        body.push_str(&open.repeat(20_000));
    }
    body.push_str("1 UNI<!-- -->ON SELECT a</o>");
    let request = scan_body(&plugin, "application/xml", body.as_bytes()).await;
    assert!(hit(&request, "FE-SQLI-001-B"), "hits={:?}", hits(&request));
}
