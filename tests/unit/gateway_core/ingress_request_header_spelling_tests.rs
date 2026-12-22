//! Request fields the gateway normalizes to one spelling at ingress, before the
//! client header block is stored on the request context.
//!
//! - `Content-Type` and `Content-Encoding` describe the request body. A
//!   CGI-style backend reads `content_type` as the same variable as
//!   `Content-Type`, while the gateway reads only the canonical name, so the
//!   alternate spellings are dropped
//!   (`proxy::headers::drop_request_representation_header_aliases`).
//! - `Early-Data` marks a request an upstream proxy received in TLS 0-RTT. RFC
//!   8470 section 5.1 gives it one valid value and tells a server to read
//!   several instances, or an invalid one, as that value
//!   (`proxy::headers::own_upstream_early_data_request_header`).
//!
//! The call sites of both frontends are pinned in
//! `shared_invariant_parity_tests.rs`.

use ferrum_edge::_test_support::request_header_passthrough_probe_for_test;
use ferrum_edge::plugins::RequestContext;
use ferrum_edge::proxy::headers::{
    REQUEST_REPRESENTATION_HEADER_NAMES, confine_connection_nominated_request_headers,
    drop_request_representation_header_aliases, field_names_equivalent_for_backends,
    is_early_data_request_header, is_request_representation_header,
    is_request_representation_header_alias, own_upstream_early_data_request_header,
};
use http::{HeaderMap, HeaderName, HeaderValue};

type Field<'a> = (&'a str, &'a [u8]);

fn header_map(fields: &[Field<'_>]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        headers.append(
            HeaderName::from_bytes(name.as_bytes()).expect("valid test header name"),
            HeaderValue::from_bytes(value).expect("valid test header value"),
        );
    }
    headers
}

fn values<'a>(headers: &'a HeaderMap, name: &str) -> Vec<&'a [u8]> {
    headers
        .get_all(name)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect()
}

/// Every name in `headers` a folding backend reads as a representation field.
fn representation_names(headers: &HeaderMap) -> Vec<&str> {
    let mut names: Vec<&str> = headers
        .keys()
        .map(HeaderName::as_str)
        .filter(|name| {
            REQUEST_REPRESENTATION_HEADER_NAMES
                .iter()
                .any(|canonical| field_names_equivalent_for_backends(name, canonical))
        })
        .collect();
    names.sort_unstable();
    names
}

// ---------------------------------------------------------------------------
// Content-Type / Content-Encoding
// ---------------------------------------------------------------------------

#[test]
fn alternate_representation_spellings_are_dropped_beside_the_canonical_fields() {
    let mut headers = header_map(&[
        ("content_type", b"text/plain"),
        ("Content_Type", b"application/xml"),
        ("content-type", b"application/json"),
        ("CONTENT_ENCODING", b"gzip"),
        ("content-encoding", b"identity"),
        ("content_encoding", b"br"),
        ("x-request-id", b"req-1"),
    ]);

    drop_request_representation_header_aliases(&mut headers);

    assert_eq!(
        representation_names(&headers),
        vec!["content-encoding", "content-type"]
    );
    assert_eq!(
        values(&headers, "content-type"),
        vec![&b"application/json"[..]]
    );
    assert_eq!(values(&headers, "content-encoding"), vec![&b"identity"[..]]);
    assert_eq!(values(&headers, "x-request-id"), vec![&b"req-1"[..]]);
}

/// An alternate spelling is never promoted to the canonical field: with no
/// canonical field, the request declares neither to the gateway nor to the
/// backend.
#[test]
fn an_alternate_spelling_alone_leaves_the_field_undeclared() {
    let mut headers = header_map(&[
        ("host", b"api.example.test"),
        ("content_type", b"application/json"),
        ("content_encoding", b"gzip"),
    ]);

    drop_request_representation_header_aliases(&mut headers);

    assert!(representation_names(&headers).is_empty(), "{headers:?}");
    assert_eq!(headers.len(), 1);
}

/// A list of content codings may span several field lines. The lines and their
/// order are part of the client's declaration and stay as they were sent.
#[test]
fn canonical_representation_fields_keep_every_line() {
    let mut headers = header_map(&[
        ("content-encoding", b"gzip"),
        ("content_encoding", b"identity"),
        ("content-encoding", b"br"),
        ("content-type", b"application/json; charset=utf-8"),
    ]);

    drop_request_representation_header_aliases(&mut headers);

    assert_eq!(
        values(&headers, "content-encoding"),
        vec![&b"gzip"[..], &b"br"[..]]
    );
    assert_eq!(
        values(&headers, "content-type"),
        vec![&b"application/json; charset=utf-8"[..]]
    );
}

#[test]
fn unrelated_fields_are_left_unchanged() {
    let mut headers = header_map(&[
        ("host", b"api.example.test"),
        ("content-type", b"application/json"),
        ("content-length", b"2"),
        ("accept-encoding", b"gzip"),
        ("content_types", b"a"),
        ("content_kind", b"b"),
        ("x_content_type", b"c"),
        ("content_digest", b"d"),
        ("content_encodings", b"e"),
        ("x_request_id", b"f"),
        ("x_request_id", b"g"),
        ("tenant_id", b"h"),
    ]);
    let before = headers.clone();

    drop_request_representation_header_aliases(&mut headers);

    assert_eq!(headers, before);
}

#[test]
fn representation_predicates_separate_the_canonical_name_from_its_aliases() {
    for name in [
        "content-type",
        "Content-Type",
        "CONTENT-ENCODING",
        "content-encoding",
    ] {
        assert!(is_request_representation_header(name), "{name}");
        assert!(!is_request_representation_header_alias(name), "{name}");
    }
    for name in [
        "content_type",
        "Content_Type",
        "CONTENT_TYPE",
        "content_encoding",
        "Content_Encoding",
        "CONTENT_ENCODING",
    ] {
        assert!(is_request_representation_header(name), "{name}");
        assert!(is_request_representation_header_alias(name), "{name}");
    }
    for name in ["", "content", "contenttype", "content.type", "content_typ"] {
        assert!(!is_request_representation_header(name), "{name:?}");
        assert!(!is_request_representation_header_alias(name), "{name:?}");
    }
}

/// The plugin-facing map and the passthrough lane are both built from the stored
/// block, so neither can hold an alternate spelling.
#[test]
fn plugin_map_and_passthrough_lane_hold_only_the_canonical_fields() {
    let mut raw = header_map(&[
        ("host", b"api.example.test"),
        ("content-type", b"application/json"),
        ("content_type", b"text/plain"),
        ("content_encoding", b"gzip"),
        ("x_request_id", b"req-1"),
    ]);
    drop_request_representation_header_aliases(&mut raw);

    let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), "/".into());
    ctx.set_raw_headers(raw.clone());
    ctx.materialize_headers();
    let mut names: Vec<&str> = ctx.headers.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["content-type", "host", "x_request_id"]);
    assert_eq!(
        ctx.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );

    let probe = request_header_passthrough_probe_for_test(
        raw,
        None,
        None,
        &["content-encoding", "content_type"],
    )
    .expect("the normalized block stays eligible for the lane");
    assert!(probe.lookups_match);
    let mut outbound: Vec<&str> = probe
        .view_outbound
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| *name != "host")
        .collect();
    outbound.sort_unstable();
    assert_eq!(outbound, vec!["content-type", "x_request_id"]);
}

// ---------------------------------------------------------------------------
// Early-Data relayed by an upstream proxy
// ---------------------------------------------------------------------------

#[test]
fn any_early_data_field_marks_the_request_and_collapses_to_one_value() {
    let cases: &[(&str, &[Field<'_>])] = &[
        ("the one valid value", &[("early-data", b"1")]),
        ("a lone zero", &[("early-data", b"0")]),
        ("an empty value", &[("early-data", b"")]),
        ("an unknown token", &[("early-data", b"true")]),
        ("a value that is not UTF-8", &[("early-data", b"\xff")]),
        ("a joined list, valid first", &[("early-data", b"1, 0")]),
        ("a joined list, valid last", &[("early-data", b"0,1")]),
        (
            "repeated lines, valid last",
            &[("early-data", b"0"), ("early-data", b"1")],
        ),
        (
            "repeated lines, valid first",
            &[("early-data", b"1"), ("early-data", b"0")],
        ),
        (
            "repeated lines without the valid value",
            &[("early-data", b"0"), ("early-data", b"0")],
        ),
        ("an underscore spelling", &[("early_data", b"1")]),
        ("an underscore zero", &[("Early_Data", b"0")]),
        (
            "both spellings",
            &[("early-data", b"0"), ("early_data", b"1")],
        ),
    ];
    for (label, fields) in cases {
        let mut headers = header_map(fields);
        headers.insert("x_request_id", HeaderValue::from_static("keep-me"));

        assert!(
            own_upstream_early_data_request_header(&mut headers),
            "{label}: the field marks early data"
        );

        assert_eq!(headers.len(), 2, "{label}: {headers:?}");
        assert_eq!(
            values(&headers, "early-data"),
            vec![&b"1"[..]],
            "{label}: exactly one normalized field"
        );
        assert_eq!(
            values(&headers, "x_request_id"),
            vec![&b"keep-me"[..]],
            "{label}"
        );
    }
}

#[test]
fn a_request_without_the_field_is_not_early_data_and_is_unchanged() {
    let mut headers = header_map(&[
        ("host", b"api.example.test"),
        ("x-early-data", b"1"),
        ("early-date", b"1"),
        ("earlydata", b"1"),
    ]);
    let before = headers.clone();

    assert!(!own_upstream_early_data_request_header(&mut headers));

    assert_eq!(headers, before);
}

/// RFC 8470 section 5.1: the field must not be listed in `Connection`, and an
/// intermediary must not remove it. A client nomination that an upstream proxy
/// relays beside its own marker does not take the marker away.
#[test]
fn an_early_data_field_survives_a_connection_nomination() {
    for nomination in ["early-data", "Early-Data", "early_data"] {
        for field in ["early-data", "early_data"] {
            let mut headers = header_map(&[
                ("connection", format!("x-hop, {nomination}").as_bytes()),
                ("x-hop", b"removed"),
                (field, b"1"),
            ]);

            confine_connection_nominated_request_headers(&mut headers, None);

            assert!(!headers.contains_key("x-hop"));
            assert!(!headers.contains_key("connection"));
            assert!(
                headers
                    .keys()
                    .any(|name| is_early_data_request_header(name.as_str())),
                "`{field}` must survive `Connection: {nomination}`"
            );
            assert!(own_upstream_early_data_request_header(&mut headers));
        }
    }
}
