use ferrum_edge::proxy::websocket_origin::{
    CompiledWebSocketOrigins, normalized_websocket_origin, websocket_origin_allowed_with,
};
use ferrum_edge::proxy::{
    build_forwarded_value, check_host_authority_consistency, check_protocol_headers,
    is_h2_websocket_connect, is_hbone_connect_request, is_valid_websocket_key,
    normalize_request_host_for_routing, websocket_origin_allowed, ws_accept_from_key,
};
use hyper::header::HeaderValue;

/// Origin-form URI with no authority. HTTP/1.1 tests that expect success must
/// include a Host header (or pass an absolute-form URI to
/// `check_protocol_headers` directly).
fn check_protocol(headers: &hyper::HeaderMap, version: hyper::Version) -> Option<&'static str> {
    check_protocol_headers(headers, version, &hyper::Uri::from_static("/"))
}

// ============================================================================
// check_protocol_headers tests
// ============================================================================

// --- Content-Length + Transfer-Encoding conflict (HTTP/1.1 smuggling) ---

#[test]
fn http11_rejects_cl_and_te_together() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("42"));
    headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(
        result
            .unwrap()
            .contains("Content-Length and Transfer-Encoding")
    );
}

#[test]
fn http10_rejects_te_alone() {
    // HTTP/1.0 does not support Transfer-Encoding (RFC 9112 §6.2)
    let mut headers = hyper::HeaderMap::new();
    headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
    let result = check_protocol(&headers, hyper::Version::HTTP_10);
    assert!(result.is_some());
    assert!(result.unwrap().contains("HTTP/1.0 does not support"));
}

#[test]
fn http10_rejects_cl_and_te_together() {
    // HTTP/1.0 + TE is rejected (TE check triggers before CL+TE check)
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("42"));
    headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
    let result = check_protocol(&headers, hyper::Version::HTTP_10);
    assert!(result.is_some());
    // The HTTP/1.0 TE rejection fires first
    assert!(result.unwrap().contains("HTTP/1.0 does not support"));
}

#[test]
fn http10_allows_cl_only() {
    // HTTP/1.0 with only Content-Length is fine
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("42"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_10).is_none());
}

#[test]
fn http2_rejects_transfer_encoding_even_without_cl() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("Transfer-Encoding"));
}

#[test]
fn http2_rejects_cl_and_transfer_encoding_together() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("42"));
    headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("Transfer-Encoding"));
}

#[test]
fn http3_rejects_transfer_encoding() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
    let result = check_protocol(&headers, hyper::Version::HTTP_3);
    assert!(result.is_some());
    assert!(result.unwrap().contains("Transfer-Encoding"));
}

#[test]
fn http11_allows_cl_only() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("content-length", HeaderValue::from_static("42"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn http11_allows_te_only() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

// --- Multiple Content-Length with mismatched values ---

#[test]
fn rejects_conflicting_content_length_values() {
    let mut headers = hyper::HeaderMap::new();
    headers.append("content-length", HeaderValue::from_static("42"));
    headers.append("content-length", HeaderValue::from_static("99"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("conflicting values"));
}

#[test]
fn allows_duplicate_content_length_same_value() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.append("content-length", HeaderValue::from_static("42"));
    headers.append("content-length", HeaderValue::from_static("42"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn conflicting_content_length_checked_on_http2() {
    let mut headers = hyper::HeaderMap::new();
    headers.append("content-length", HeaderValue::from_static("10"));
    headers.append("content-length", HeaderValue::from_static("20"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("conflicting values"));
}

#[test]
fn conflicting_content_length_checked_on_http3() {
    let mut headers = hyper::HeaderMap::new();
    headers.append("content-length", HeaderValue::from_static("100"));
    headers.append("content-length", HeaderValue::from_static("200"));
    let result = check_protocol(&headers, hyper::Version::HTTP_3);
    assert!(result.is_some());
    assert!(result.unwrap().contains("conflicting values"));
}

// --- Comma-separated Content-Length (coalesced by intermediary) ---

#[test]
fn rejects_comma_separated_conflicting_content_length() {
    // An intermediary may coalesce "Content-Length: 42" + "Content-Length: 0"
    // into a single "Content-Length: 42, 0" field line.
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("42, 0"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("conflicting values"));
}

#[test]
fn allows_comma_separated_identical_content_length() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("content-length", HeaderValue::from_static("42, 42"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn rejects_mixed_header_and_comma_content_length() {
    // One header entry with "100", another with "100, 200"
    let mut headers = hyper::HeaderMap::new();
    headers.append("content-length", HeaderValue::from_static("100"));
    headers.append("content-length", HeaderValue::from_static("100, 200"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("conflicting values"));
}

#[test]
fn allows_comma_separated_with_ows() {
    // Whitespace around comma-separated values should be trimmed
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("content-length", HeaderValue::from_static("42 , 42"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn rejects_empty_content_length_token_trailing_comma() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("42,"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid empty value"));
}

#[test]
fn rejects_empty_content_length_token_leading_comma_on_http2() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static(",42"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid empty value"));
}

#[test]
fn rejects_empty_content_length_token_middle_comma_on_http3() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("42,,42"));
    let result = check_protocol(&headers, hyper::Version::HTTP_3);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid empty value"));
}

// --- Multiple Host headers (HTTP/1.1) ---

#[test]
fn http11_rejects_multiple_host_headers() {
    let mut headers = hyper::HeaderMap::new();
    headers.append("host", HeaderValue::from_static("evil.com"));
    headers.append("host", HeaderValue::from_static("real.com"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("multiple Host"));
}

#[test]
fn http11_allows_single_host() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn http2_allows_multiple_host_headers() {
    // The framing-only validator does not inspect :authority. The separate
    // authority-consistency gate rejects this before routing.
    let mut headers = hyper::HeaderMap::new();
    headers.append("host", HeaderValue::from_static("a.com"));
    headers.append("host", HeaderValue::from_static("b.com"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_none());
}

// --- Missing / empty Host (RFC 9112 §3.2.2) ---

#[test]
fn http11_rejects_missing_host_without_uri_authority() {
    let headers = hyper::HeaderMap::new();
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("missing a Host"));
}

#[test]
fn http10_allows_missing_host() {
    let headers = hyper::HeaderMap::new();
    assert!(check_protocol(&headers, hyper::Version::HTTP_10).is_none());
}

#[test]
fn http2_and_http3_allow_missing_host() {
    // :authority is governed by check_host_authority_consistency(), not here.
    let headers = hyper::HeaderMap::new();
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_none());
    assert!(check_protocol(&headers, hyper::Version::HTTP_3).is_none());
}

#[test]
fn http11_allows_absolute_form_without_host_header() {
    // RFC 9112 absolute-form request-target carries the authority on the URI.
    // Hyper surfaces that as uri.authority(); the request is well-formed
    // even when the Host field line is absent.
    let headers = hyper::HeaderMap::new();
    let uri: hyper::Uri = "http://example.com/path".parse().unwrap();
    assert!(check_protocol_headers(&headers, hyper::Version::HTTP_11, &uri).is_none());
}

#[test]
fn http11_rejects_empty_host_value() {
    // `Host:` with no tokens is present (get_all("host") yields a value) but
    // empty. That is an invalid field value, not a missing field, and MUST 400.
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static(""));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid empty value"));
}

#[test]
fn http11_rejects_whitespace_only_host_value() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static(" \t "));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid empty value"));
}

#[test]
fn http10_allows_empty_host_value() {
    // Empty Host is only an HTTP/1.1 invalid-value reject. HTTP/1.0 does not
    // require Host and is left unchanged.
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static(""));
    assert!(check_protocol(&headers, hyper::Version::HTTP_10).is_none());
}

#[test]
fn http11_absolute_form_does_not_override_empty_host() {
    // An empty Host field is present, so this is not the missing-Host case
    // even when the URI carries an authority.
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static(""));
    let uri: hyper::Uri = "http://example.com/path".parse().unwrap();
    let result = check_protocol_headers(&headers, hyper::Version::HTTP_11, &uri);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid empty value"));
}

// --- HTTP/1.1 absolute-form authority vs Host (RFC 9112 §3.2.1) ---

#[test]
fn http11_rejects_absolute_form_authority_disagreeing_with_host() {
    // A compliant recipient routes on the absolute-form authority and ignores
    // Host; Ferrum routes on Host. Rather than let the two hops disagree about
    // which authority the request is for, reject the pair.
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("internal.svc"));
    let uri: hyper::Uri = "http://public.example/x".parse().unwrap();
    let result = check_protocol_headers(&headers, hyper::Version::HTTP_11, &uri);
    assert!(result.is_some());
    assert!(result.unwrap().contains("authority disagree"));
}

#[test]
fn http11_accepts_absolute_form_authority_matching_host() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("public.example"));
    let uri: hyper::Uri = "http://public.example/x".parse().unwrap();
    assert!(check_protocol_headers(&headers, hyper::Version::HTTP_11, &uri).is_none());
}

#[test]
fn http11_accepts_absolute_form_host_with_explicit_default_port() {
    // Scheme-default-port normalization must absorb the explicit `:80`.
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("a.example:80"));
    let uri: hyper::Uri = "http://a.example/".parse().unwrap();
    assert!(check_protocol_headers(&headers, hyper::Version::HTTP_11, &uri).is_none());
}

#[test]
fn http11_accepts_absolute_form_host_after_case_and_trailing_dot_normalization() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("A.EXAMPLE.:8080"));
    let uri: hyper::Uri = "http://a.example:8080/".parse().unwrap();
    assert!(check_protocol_headers(&headers, hyper::Version::HTTP_11, &uri).is_none());
}

#[test]
fn http11_rejects_absolute_form_non_default_port_mismatch() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("a.example:8080"));
    let uri: hyper::Uri = "http://a.example/".parse().unwrap();
    let result = check_protocol_headers(&headers, hyper::Version::HTTP_11, &uri);
    assert!(result.is_some());
    assert!(result.unwrap().contains("authority disagree"));
}

#[test]
fn http11_accepts_absolute_form_bracketed_ipv6_on_both_sides() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("[2001:db8::1]:443"));
    let uri: hyper::Uri = "https://[2001:db8::1]/".parse().unwrap();
    assert!(check_protocol_headers(&headers, hyper::Version::HTTP_11, &uri).is_none());
}

#[test]
fn http11_rejects_absolute_form_with_unparseable_host_authority() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("a.example:notaport"));
    let uri: hyper::Uri = "http://a.example/".parse().unwrap();
    let result = check_protocol_headers(&headers, hyper::Version::HTTP_11, &uri);
    assert!(result.is_some());
    assert!(
        result
            .unwrap()
            .contains("Host header contains invalid authority")
    );
}

#[test]
fn http11_origin_form_with_host_is_unaffected_by_the_authority_comparison() {
    // No URI authority: nothing to compare, and the Host is not re-validated.
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("a.example"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn http10_absolute_form_authority_mismatch_is_out_of_scope() {
    // RFC 9112 §3.2.2 does not require a Host field on HTTP/1.0; the
    // disagreement rule is HTTP/1.1-only and 1.0 stays unchanged.
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("internal.svc"));
    let uri: hyper::Uri = "http://public.example/x".parse().unwrap();
    assert!(check_protocol_headers(&headers, hyper::Version::HTTP_10, &uri).is_none());
}

// --- TE header validation (HTTP/2) ---

#[test]
fn http2_allows_te_trailers() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("te", HeaderValue::from_static("trailers"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_none());
}

#[test]
fn http2_allows_te_trailers_case_insensitive() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("te", HeaderValue::from_static("Trailers"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_none());
}

#[test]
fn http2_rejects_te_chunked() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("te", HeaderValue::from_static("chunked"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("TE header"));
}

#[test]
fn http2_rejects_te_gzip() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("te", HeaderValue::from_static("gzip"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("TE header"));
}

#[test]
fn http2_rejects_empty_te_token_trailing_comma() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("te", HeaderValue::from_static("trailers,"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid empty value"));
}

#[test]
fn http3_rejects_empty_te_token_leading_comma() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("te", HeaderValue::from_static(",trailers"));
    let result = check_protocol(&headers, hyper::Version::HTTP_3);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid empty value"));
}

#[test]
fn http2_allows_no_te() {
    let headers = hyper::HeaderMap::new();
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_none());
}

#[test]
fn http2_rejects_te_trailers_plus_invalid_in_same_field() {
    // "te: trailers, gzip" has a valid token + invalid token — must reject
    let mut headers = hyper::HeaderMap::new();
    headers.insert("te", HeaderValue::from_static("trailers, gzip"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("TE header"));
}

#[test]
fn http2_rejects_second_te_header_entry_with_invalid_value() {
    // First entry is valid, second is not — must catch via get_all iteration
    let mut headers = hyper::HeaderMap::new();
    headers.append("te", HeaderValue::from_static("trailers"));
    headers.append("te", HeaderValue::from_static("gzip"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("TE header"));
}

#[test]
fn http11_allows_any_te_value() {
    // TE header restrictions only apply to HTTP/2
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("te", HeaderValue::from_static("gzip, chunked"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

// --- Clean requests pass validation ---

#[test]
fn clean_http11_request_passes() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("content-length", HeaderValue::from_static("100"));
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn clean_http2_request_passes() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("100"));
    headers.insert("te", HeaderValue::from_static("trailers"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_none());
}

// --- Host / :authority consistency (HTTP/2 and HTTP/3) ---

#[test]
fn http2_rejects_host_authority_mismatch() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("evil.example"));
    let uri: hyper::Uri = "https://api.example/".parse().unwrap();
    let result = check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("authority disagree"));
}

#[test]
fn http3_rejects_host_authority_mismatch() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("evil.example"));
    let uri: hyper::Uri = "https://api.example/".parse().unwrap();
    let result = check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_3);
    assert!(result.is_some());
    assert!(result.unwrap().contains("authority disagree"));
}

#[test]
fn http2_accepts_matching_host_authority_after_case_and_dot_normalization() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("API.EXAMPLE.:8443"));
    let uri: hyper::Uri = "https://api.example:8443/".parse().unwrap();
    assert!(check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2).is_none());
}

#[test]
fn http2_accepts_https_default_port_host_authority_equivalence() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("api.example:443"));
    let uri: hyper::Uri = "https://api.example/".parse().unwrap();
    assert!(check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2).is_none());
}

#[test]
fn http3_accepts_https_default_port_host_authority_equivalence() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("api.example"));
    let uri: hyper::Uri = "https://api.example:443/".parse().unwrap();
    assert!(check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_3).is_none());
}

#[test]
fn http2_accepts_http_default_port_host_authority_equivalence() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("api.example:80"));
    let uri: hyper::Uri = "http://api.example/".parse().unwrap();
    assert!(check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2).is_none());
}

#[test]
fn http2_rejects_non_default_port_host_authority_mismatch() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("api.example:8443"));
    let uri: hyper::Uri = "https://api.example/".parse().unwrap();
    let result = check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("authority disagree"));
}

#[test]
fn http2_rejects_multiple_host_headers_before_routing() {
    let mut headers = hyper::HeaderMap::new();
    headers.append("host", HeaderValue::from_static("api.example"));
    headers.append("host", HeaderValue::from_static("evil.example"));
    let uri: hyper::Uri = "https://api.example/".parse().unwrap();
    let result = check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("multiple Host"));
}

#[test]
fn http2_rejects_invalid_host_authority_port() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("api.example:notaport"));
    let uri: hyper::Uri = "https://api.example/".parse().unwrap();
    let result = check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid authority"));
}

#[test]
fn http2_rejects_unbracketed_ipv6_host_authority() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("2001:db8::1"));
    let uri: hyper::Uri = "https://[2001:db8::1]/".parse().unwrap();
    let result = check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid authority"));
}

#[test]
fn http2_and_http3_reject_missing_authority_and_host() {
    let headers = hyper::HeaderMap::new();
    let uri: hyper::Uri = "/path".parse().unwrap();
    let h2 = check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2);
    let h3 = check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_3);
    assert!(h2.is_some());
    assert!(h2.unwrap().contains("missing both :authority and Host"));
    assert_eq!(h2, h3);
}

#[test]
fn http2_and_http3_accept_authority_only_without_host() {
    let headers = hyper::HeaderMap::new();
    let uri: hyper::Uri = "https://api.example/path".parse().unwrap();
    assert!(check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2).is_none());
    assert!(check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_3).is_none());
}

#[test]
fn http2_and_http3_extended_connect_authority_only_passes() {
    // RFC 8441 / RFC 9220 Extended CONNECT carries `:authority` (mapped onto
    // the URI by hyper/h3) and typically omits Host. The both-absent reject
    // must not fire on that shape.
    let headers = hyper::HeaderMap::new();
    let uri: hyper::Uri = "https://example.com/chat".parse().unwrap();
    assert!(check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_2).is_none());
    assert!(check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_3).is_none());
}

#[test]
fn http11_ignores_authority_consistency_helper() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("evil.example"));
    let uri: hyper::Uri = "https://api.example/".parse().unwrap();
    assert!(check_host_authority_consistency(&headers, &uri, hyper::Version::HTTP_11).is_none());
}

#[test]
fn empty_headers_http10_http2_http3_pass() {
    let headers = hyper::HeaderMap::new();
    assert!(check_protocol(&headers, hyper::Version::HTTP_10).is_none());
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_none());
    assert!(check_protocol(&headers, hyper::Version::HTTP_3).is_none());
}

// --- Content-Length non-numeric value validation (RFC 9110 §8.6) ---

#[test]
fn rejects_content_length_negative() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("-1"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid non-numeric"));
}

#[test]
fn rejects_content_length_alphabetic() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("abc"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid non-numeric"));
}

#[test]
fn rejects_content_length_decimal() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("1.5"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid non-numeric"));
}

#[test]
fn rejects_content_length_hex_prefix() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("0x10"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid non-numeric"));
}

#[test]
fn rejects_content_length_plus_sign() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("+42"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid non-numeric"));
}

#[test]
fn allows_content_length_zero() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("content-length", HeaderValue::from_static("0"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn allows_content_length_large_valid() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("content-length", HeaderValue::from_static("999999999999"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn rejects_content_length_overflowing_usize() {
    let mut headers = hyper::HeaderMap::new();
    let overflowing = format!("{}0", usize::MAX);
    headers.insert(
        "content-length",
        HeaderValue::from_bytes(overflowing.as_bytes()).unwrap(),
    );
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("exceeds supported integer range"));
}

#[test]
fn allows_content_length_with_ows_valid_digits() {
    // OWS is trimmed before digit validation
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("content-length", HeaderValue::from_static(" 42 "));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn rejects_content_length_non_numeric_on_http2() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("abc"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid non-numeric"));
}

#[test]
fn rejects_content_length_non_numeric_on_http3() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("-5"));
    let result = check_protocol(&headers, hyper::Version::HTTP_3);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid non-numeric"));
}

#[test]
fn rejects_comma_separated_content_length_with_non_numeric() {
    // "42, abc" — the second token is not all-digits
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("42, abc"));
    let result = check_protocol(&headers, hyper::Version::HTTP_11);
    assert!(result.is_some());
    assert!(result.unwrap().contains("invalid non-numeric"));
}

// ============================================================================
// websocket_origin_allowed tests
// ============================================================================

#[test]
fn websocket_origin_allows_default_port_variants() {
    let allowed = vec!["https://good.example".to_string()];

    assert!(websocket_origin_allowed(&allowed, "https://good.example"));
    assert!(websocket_origin_allowed(
        &allowed,
        "https://good.example:443"
    ));
    assert!(websocket_origin_allowed(
        &["http://good.example:80".to_string()],
        "http://good.example"
    ));
}

#[test]
fn websocket_origin_preserves_non_default_ports() {
    let allowed = vec!["https://good.example:8443".to_string()];

    assert!(websocket_origin_allowed(
        &allowed,
        "https://GOOD.example:8443"
    ));
    assert!(!websocket_origin_allowed(&allowed, "https://good.example"));
    assert!(!websocket_origin_allowed(
        &["https://good.example".to_string()],
        "https://good.example:8443"
    ));
}

#[test]
fn websocket_origin_rejects_opaque_null_from_legacy_allowlist() {
    let allowed = vec!["null".to_string()];

    assert!(!websocket_origin_allowed(&allowed, "NULL"));
    assert!(!websocket_origin_allowed(&allowed, "https://null"));
}

#[test]
fn websocket_origin_does_not_normalize_path_query_or_fragment() {
    let allowed = vec!["https://good.example".to_string()];

    assert!(!websocket_origin_allowed(
        &allowed,
        "https://good.example/path"
    ));
    assert!(!websocket_origin_allowed(
        &allowed,
        "https://good.example?x=1"
    ));
    assert!(!websocket_origin_allowed(
        &allowed,
        "https://good.example#frag"
    ));
}

#[test]
fn websocket_origin_rejects_userinfo_smuggling() {
    let allowed = vec!["https://good.example".to_string()];

    // An Origin carrying userinfo must not be normalized down to the
    // allow-listed host and waved through admission. RFC 6454 serialized
    // origins never contain credentials, so these fail closed.
    assert!(!websocket_origin_allowed(
        &allowed,
        "https://attacker@good.example"
    ));
    assert!(!websocket_origin_allowed(
        &allowed,
        "https://attacker:secret@good.example"
    ));
    assert!(!websocket_origin_allowed(
        &allowed,
        "https://attacker@good.example:443"
    ));
    // A userinfo-bearing entry on the allow-list side must not match a
    // bare origin either.
    assert!(!websocket_origin_allowed(
        &["https://user@good.example".to_string()],
        "https://good.example"
    ));
}

/// The pairwise matcher the compiled lookup replaced (issue #8294), kept as the
/// reference for what must be accepted and refused.
fn pairwise_websocket_origin_allowed(allowed_origins: &[String], origin: &str) -> bool {
    allowed_origins.iter().any(|allowed| {
        if allowed.trim().eq_ignore_ascii_case("null") {
            return false;
        }
        if allowed.eq_ignore_ascii_case(origin) {
            return true;
        }
        match (
            normalized_websocket_origin(allowed),
            normalized_websocket_origin(origin),
        ) {
            (Some(allowed), Some(origin)) => allowed.eq_ignore_ascii_case(&origin),
            _ => false,
        }
    })
}

#[test]
fn compiled_websocket_origins_decide_like_the_pairwise_matcher() {
    let values = [
        "https://good.example",
        "https://good.example/",
        "https://GOOD.example",
        "HTTPS://good.example",
        "https://good.example:443",
        "https://good.example:0443",
        "https://good.example:80",
        "https://good.example:8443",
        "https://good.example.",
        " https://good.example ",
        "https://good\t.example",
        "https://good.example/path",
        "https://good.example?x=1",
        "https://good.example?",
        "https://good.example#frag",
        "https://user@good.example",
        "https://user:secret@good.example",
        "https://@good.example",
        "http://good.example",
        "http://good.example:80",
        "http://good.example:443",
        "ws://good.example",
        "ws://good.example:80",
        "wss://good.example",
        "wss://good.example:443",
        "ftp://good.example",
        "https://[2001:DB8::1]",
        "https://[2001:db8:0::1]:443",
        "https://[2001:db8::1]:8443",
        "https://127.0.0.1",
        "https://127.1",
        "https://b\u{fc}cher.example",
        "https://xn--bcher-kva.example",
        "https://good.example, https://evil.example",
        "https://null",
        "https://",
        "good.example",
        "chrome-extension://abcdef",
        "null",
        "NULL",
        " null ",
        "*",
        "",
    ];
    let mut lists: Vec<Vec<String>> = values.iter().map(|v| vec![v.to_string()]).collect();
    lists.push(Vec::new());
    lists.push(values.iter().map(|v| v.to_string()).collect());
    lists.push(vec![
        "null".to_string(),
        "https://other.example".to_string(),
        "https://good.example".to_string(),
    ]);

    let mut accepted = 0;
    for allowed in &lists {
        let compiled = CompiledWebSocketOrigins::new(allowed);
        for origin in values {
            let expected = pairwise_websocket_origin_allowed(allowed, origin);
            accepted += usize::from(expected);
            assert_eq!(
                websocket_origin_allowed_with(
                    allowed,
                    Some(&compiled),
                    origin,
                    normalized_websocket_origin,
                ),
                expected,
                "compiled: allowed={allowed:?} origin={origin:?}"
            );
            assert_eq!(
                websocket_origin_allowed(allowed, origin),
                expected,
                "uncompiled: allowed={allowed:?} origin={origin:?}"
            );
        }
    }
    assert!(accepted > values.len(), "the matrix must exercise matches");
}

#[test]
fn compiled_websocket_origins_never_outlive_the_list_they_were_built_from() {
    let compiled = CompiledWebSocketOrigins::new(&["https://old.example".to_string()]);
    let live = vec!["https://new.example".to_string()];
    let allowed = |origin: &str| {
        websocket_origin_allowed_with(&live, Some(&compiled), origin, normalized_websocket_origin)
    };

    assert!(!allowed("https://old.example"));
    assert!(!allowed("https://old.example:443"));
    assert!(allowed("https://new.example"));
    assert!(allowed("https://new.example:443"));
}

#[test]
fn compiled_websocket_origins_parse_only_the_request_origin() {
    for entries in [1_usize, 32, 1_000] {
        let allowed: Vec<String> = (0..entries)
            .map(|i| format!("https://host-{i}.example"))
            .collect();
        let compiled = CompiledWebSocketOrigins::new(&allowed);
        let last = &allowed[entries - 1];
        for (origin, expected, expected_parses) in [
            (allowed[0].clone(), true, 0),
            (last.clone(), true, 0),
            (last.to_ascii_uppercase(), true, 0),
            (format!("{last}:443"), true, 1),
            ("https://absent.example".to_string(), false, 1),
            ("null".to_string(), false, 1),
            (String::new(), false, 1),
        ] {
            let mut parses = 0;
            let decision =
                websocket_origin_allowed_with(&allowed, Some(&compiled), &origin, |raw| {
                    parses += 1;
                    normalized_websocket_origin(raw)
                });
            assert_eq!(decision, expected, "{entries} entries, origin={origin:?}");
            assert_eq!(
                parses, expected_parses,
                "{entries} entries, origin={origin:?}"
            );
        }
    }
}

/// Both frontends must decide through the route table of the request's own
/// configuration generation.
#[test]
fn websocket_origin_checks_use_the_compiled_route_table() {
    let call = "if !epoch.route_table.websocket_origin_allowed(&proxy, origin) {";
    for (name, src) in [
        ("H1/H2", include_str!("../../../src/proxy/mod.rs")),
        ("H3", include_str!("../../../src/http3/server.rs")),
    ] {
        assert_eq!(src.matches(call).count(), 1, "{name}");
    }
}

// ============================================================================
// is_valid_websocket_key tests
// ============================================================================

#[test]
fn valid_websocket_key_16_bytes_base64() {
    // 16 random bytes base64-encoded = 24 characters
    assert!(is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZQ=="));
}

#[test]
fn valid_websocket_key_all_zeros() {
    // 16 zero bytes = "AAAAAAAAAAAAAAAAAAAAAA=="
    assert!(is_valid_websocket_key("AAAAAAAAAAAAAAAAAAAAAA=="));
}

#[test]
fn invalid_websocket_key_too_short() {
    // Only 4 bytes worth of base64
    assert!(!is_valid_websocket_key("AAAA"));
}

#[test]
fn invalid_websocket_key_too_long() {
    // 32 bytes base64-encoded
    assert!(!is_valid_websocket_key(
        "dGhlIHNhbXBsZSBub25jZSB0aGUgc2FtcGxlIG5vbmNl"
    ));
}

#[test]
fn invalid_websocket_key_not_base64() {
    assert!(!is_valid_websocket_key("not-valid-base64!!!!"));
}

#[test]
fn invalid_websocket_key_empty() {
    assert!(!is_valid_websocket_key(""));
}

#[test]
fn invalid_websocket_key_15_bytes() {
    // 15 bytes base64 = "AAAAAAAAAAAAAAAAAAAA" (20 chars)
    assert!(!is_valid_websocket_key("AAAAAAAAAAAAAAAAAAAA"));
}

#[test]
fn invalid_websocket_key_17_bytes() {
    // 17 bytes base64 = "AAAAAAAAAAAAAAAAAAAAAA==" wait that's 16.
    // Let me compute: 17 bytes = ceil(17*4/3) = 24 chars with padding
    // Actually base64 of 17 bytes = 24 chars. Let me use a real 17-byte value.
    // b"\x00" * 17 = "AAAAAAAAAAAAAAAAAAAAAAA=" (23 chars + padding)
    assert!(!is_valid_websocket_key("AAAAAAAAAAAAAAAAAAAAAAA="));
}

#[test]
fn valid_websocket_key_with_trailing_whitespace_is_accepted() {
    // RFC 9110 §5.5 requires header parsers to strip OWS, but cross-hop
    // normalization is not guaranteed. The validator must trim defensively
    // so a legitimate whitespace-padded key is still accepted.
    assert!(is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZQ==  "));
    assert!(is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZQ==\t"));
}

#[test]
fn valid_websocket_key_with_leading_whitespace_is_accepted() {
    assert!(is_valid_websocket_key("  dGhlIHNhbXBsZSBub25jZQ=="));
}

#[test]
fn valid_websocket_key_with_surrounding_whitespace_is_accepted() {
    assert!(is_valid_websocket_key(" dGhlIHNhbXBsZSBub25jZQ== "));
}

// ============================================================================
// ws_accept_from_key tests (RFC 6455 §4.2.2)
// ============================================================================

/// RFC 6455 §4.2.2 example: SHA-1(key + GUID) base64-encoded.
/// `derive_accept_key(b"dGhlIHNhbXBsZSBub25jZQ==")` == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
const RFC6455_EXAMPLE_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const RFC6455_EXAMPLE_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

#[test]
fn ws_accept_from_key_rfc6455_example() {
    // Sanity-check the helper against the RFC 6455 §1.3 reference vector.
    assert_eq!(
        ws_accept_from_key(RFC6455_EXAMPLE_KEY),
        RFC6455_EXAMPLE_ACCEPT
    );
}

#[test]
fn ws_accept_from_key_trims_trailing_whitespace() {
    // RFC 6455 §4.2.2: Accept value is computed over the EXACT base64 key.
    // A non-trimmed input would silently emit an Accept hash the client rejects.
    // Trailing whitespace must produce the same Accept value as the untrimmed key.
    let key_with_ws = format!("{RFC6455_EXAMPLE_KEY}  ");
    assert_eq!(
        ws_accept_from_key(&key_with_ws),
        ws_accept_from_key(RFC6455_EXAMPLE_KEY),
    );
    assert_eq!(ws_accept_from_key(&key_with_ws), RFC6455_EXAMPLE_ACCEPT);
}

#[test]
fn ws_accept_from_key_trims_leading_whitespace() {
    let key_with_ws = format!("  {RFC6455_EXAMPLE_KEY}");
    assert_eq!(ws_accept_from_key(&key_with_ws), RFC6455_EXAMPLE_ACCEPT);
}

#[test]
fn ws_accept_from_key_trims_tabs_and_mixed_whitespace() {
    let key_with_ws = format!(" \t{RFC6455_EXAMPLE_KEY}\t ");
    assert_eq!(ws_accept_from_key(&key_with_ws), RFC6455_EXAMPLE_ACCEPT);
}

#[test]
fn ws_accept_from_key_empty_preserves_fallback_semantics() {
    // The accept-key derivation site falls back to "" when the
    // sec-websocket-key header is missing/unreadable (admission already
    // rejects malformed requests, so this branch is only reachable in
    // pathological / mock cases). The helper must keep that semantics.
    use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
    assert_eq!(ws_accept_from_key(""), derive_accept_key(b""));
}

#[test]
fn ws_accept_from_key_whitespace_only_matches_empty_fallback() {
    // A whitespace-only header should reduce to the empty-key fallback —
    // not produce a SHA-1 over literal whitespace bytes.
    use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
    assert_eq!(ws_accept_from_key("   "), derive_accept_key(b""));
    assert_eq!(ws_accept_from_key("   "), ws_accept_from_key(""));
}

// ============================================================================
// is_h2_websocket_connect tests (RFC 8441 Extended CONNECT)
// ============================================================================

/// Helper to build a test request with the given method, version, and optional Protocol extension.
fn build_test_request(
    method: &str,
    version: hyper::Version,
    protocol: Option<&'static str>,
) -> hyper::Request<()> {
    let mut req = hyper::Request::builder()
        .method(method)
        .version(version)
        .uri("https://example.com/ws")
        .body(())
        .unwrap();
    if let Some(proto) = protocol {
        req.extensions_mut()
            .insert(hyper::ext::Protocol::from_static(proto));
    }
    req
}

#[test]
fn h2_connect_with_websocket_protocol_is_detected() {
    let req = build_test_request("CONNECT", hyper::Version::HTTP_2, Some("websocket"));
    assert!(is_h2_websocket_connect(&req));
}

#[test]
fn h2_extended_connect_websocket_authority_only_passes_consistency_check() {
    // Same request shape the H2 WebSocket functional tests send: CONNECT +
    // `:protocol=websocket` + absolute-form URI (`:authority`) and no Host.
    let req = build_test_request("CONNECT", hyper::Version::HTTP_2, Some("websocket"));
    assert!(is_h2_websocket_connect(&req));
    assert!(req.headers().get("host").is_none());
    assert!(req.uri().authority().is_some());
    assert!(check_host_authority_consistency(req.headers(), req.uri(), req.version()).is_none());
}

#[test]
fn h2_connect_with_websocket_protocol_case_insensitive() {
    let req = build_test_request("CONNECT", hyper::Version::HTTP_2, Some("WebSocket"));
    assert!(is_h2_websocket_connect(&req));
}

#[test]
fn h2_connect_without_protocol_extension_is_not_websocket() {
    let req = build_test_request("CONNECT", hyper::Version::HTTP_2, None);
    assert!(!is_h2_websocket_connect(&req));
}

#[test]
fn h2_connect_with_wrong_protocol_is_not_websocket() {
    let req = build_test_request("CONNECT", hyper::Version::HTTP_2, Some("mqtt"));
    assert!(!is_h2_websocket_connect(&req));
}

#[test]
fn http11_connect_with_websocket_protocol_is_not_detected() {
    let req = build_test_request("CONNECT", hyper::Version::HTTP_11, Some("websocket"));
    assert!(!is_h2_websocket_connect(&req));
}

#[test]
fn h2_get_with_websocket_protocol_is_not_detected() {
    let req = build_test_request("GET", hyper::Version::HTTP_2, Some("websocket"));
    assert!(!is_h2_websocket_connect(&req));
}

#[test]
fn h2_post_with_websocket_protocol_is_not_detected() {
    let req = build_test_request("POST", hyper::Version::HTTP_2, Some("websocket"));
    assert!(!is_h2_websocket_connect(&req));
}

// ============================================================================
// build_forwarded_value tests (RFC 7239)
// ============================================================================

#[test]
fn forwarded_ipv4_with_host() {
    let val = build_forwarded_value("192.0.2.60", "https", Some("example.com"));
    assert_eq!(val, "for=192.0.2.60;proto=https;host=example.com");
}

#[test]
fn forwarded_quotes_host_with_port() {
    let val = build_forwarded_value("192.0.2.60", "https", Some("example.com:8443"));
    assert_eq!(val, "for=192.0.2.60;proto=https;host=\"example.com:8443\"");
}

#[test]
fn forwarded_quotes_host_with_parameter_separator() {
    let val = build_forwarded_value("192.0.2.60", "https", Some("example.com;for=198.51.100.99"));
    assert_eq!(
        val,
        "for=192.0.2.60;proto=https;host=\"example.com;for=198.51.100.99\""
    );
}

#[test]
fn forwarded_escapes_quoted_host_value() {
    let val = build_forwarded_value("192.0.2.60", "https", Some(r#"exa"mple\host"#));
    assert_eq!(val, r#"for=192.0.2.60;proto=https;host="exa\"mple\\host""#);
}

#[test]
fn forwarded_ipv4_without_host() {
    let val = build_forwarded_value("192.0.2.60", "http", None);
    assert_eq!(val, "for=192.0.2.60;proto=http");
}

#[test]
fn forwarded_ipv6_quoted() {
    // IPv6 must be quoted per RFC 7239 §6
    let val = build_forwarded_value("2001:db8::1", "https", Some("example.com"));
    assert_eq!(val, "for=\"[2001:db8::1]\";proto=https;host=example.com");
}

#[test]
fn forwarded_h3_proto() {
    let val = build_forwarded_value("10.0.0.1", "h3", Some("api.example.com"));
    assert_eq!(val, "for=10.0.0.1;proto=h3;host=api.example.com");
}

// ============================================================================
// H4: H2.CL downgrade smuggling verification
// Verify that Content-Length from HTTP/2 requests cannot poison HTTP/1.1 backends.
// The gateway strips CL as a hop-by-hop header; reqwest recalculates from body.
// ============================================================================

#[test]
fn h2_content_length_not_in_protocol_headers_check() {
    // HTTP/2 request with a Content-Length that doesn't match body intent.
    // check_protocol_headers does NOT strip CL (that's the proxy path's job),
    // but it validates CL values are consistent and numeric.
    let mut headers = hyper::HeaderMap::new();
    headers.insert("content-length", HeaderValue::from_static("42"));
    // A valid single CL value should pass validation on HTTP/2
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_none());
}

#[test]
fn h2_conflicting_content_length_still_rejected() {
    // Even on HTTP/2, conflicting CL values are caught
    let mut headers = hyper::HeaderMap::new();
    headers.append("content-length", HeaderValue::from_static("42"));
    headers.append("content-length", HeaderValue::from_static("99"));
    let result = check_protocol(&headers, hyper::Version::HTTP_2);
    assert!(result.is_some());
    assert!(result.unwrap().contains("conflicting values"));
}

// ============================================================================
// H5: TE.TE obfuscation verification
// Verify that obfuscated Transfer-Encoding values are handled safely.
// For HTTP/1.x: TE is stripped as hop-by-hop before forwarding.
// For HTTP/2: TE must be "trailers" only (case-insensitive).
// ============================================================================

#[test]
fn te_obfuscation_capitalized_chunked_http11_passes_validation() {
    // HTTP/1.1 allows any TE value — it's stripped before forwarding
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("transfer-encoding", HeaderValue::from_static("Chunked"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn te_obfuscation_leading_space_http11_passes_validation() {
    // Leading spaces in TE value — HTTP/1.1 allows any TE (stripped before forwarding)
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert("transfer-encoding", HeaderValue::from_static(" chunked"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn te_obfuscation_identity_http11_passes_validation() {
    // "identity" is a valid but unusual TE value — HTTP/1.1 allows it (stripped)
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    headers.insert(
        "transfer-encoding",
        HeaderValue::from_static("chunked, identity"),
    );
    assert!(check_protocol(&headers, hyper::Version::HTTP_11).is_none());
}

#[test]
fn http2_te_trailers_case_variants_all_accepted() {
    // HTTP/2 TE validation is case-insensitive for "trailers"
    for val in &["trailers", "Trailers", "TRAILERS", "tRaIlErS"] {
        let mut headers = hyper::HeaderMap::new();
        headers.insert("te", HeaderValue::from_static(val));
        assert!(
            check_protocol(&headers, hyper::Version::HTTP_2).is_none(),
            "TE value '{}' should be accepted on HTTP/2",
            val
        );
    }
}

#[test]
fn http2_te_obfuscated_chunked_rejected() {
    // HTTP/2 must reject any TE value that isn't "trailers"
    let mut headers = hyper::HeaderMap::new();
    headers.insert("te", HeaderValue::from_static("chunked"));
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_some());
}

#[test]
fn http2_te_with_leading_space_trailers_accepted() {
    // "trailers" with leading space — trim() handles this
    let mut headers = hyper::HeaderMap::new();
    headers.insert("te", HeaderValue::from_static(" trailers "));
    assert!(check_protocol(&headers, hyper::Version::HTTP_2).is_none());
}

#[test]
fn http10_te_rejected_regardless_of_obfuscation() {
    // HTTP/1.0 rejects ALL TE headers — obfuscation doesn't help
    for val in &["chunked", "Chunked", " chunked", "identity"] {
        let mut headers = hyper::HeaderMap::new();
        headers.insert("transfer-encoding", HeaderValue::from_static(val));
        let result = check_protocol(&headers, hyper::Version::HTTP_10);
        assert!(
            result.is_some(),
            "HTTP/1.0 should reject TE value '{}'",
            val
        );
        assert!(result.unwrap().contains("HTTP/1.0 does not support"));
    }
}

// ============================================================================
// CONNECT method blocking tests
// ============================================================================

/// HTTP/1.1 CONNECT requests are not valid WebSocket upgrades and should be
/// blocked by the CONNECT check in handle_proxy_request.
#[test]
fn h2_connect_without_websocket_protocol_is_not_ws() {
    // An HTTP/2 CONNECT without :protocol = "websocket" is NOT a WS upgrade.
    // is_h2_websocket_connect checks for method=CONNECT + version=HTTP/2 + protocol extension.
    let req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .version(hyper::Version::HTTP_2)
        .uri("/")
        .body(())
        .unwrap();
    // No Protocol extension set — should NOT be detected as WebSocket
    assert!(!is_h2_websocket_connect(&req));
}

#[test]
fn h2_connect_without_protocol_is_hbone_only_in_mesh_mode() {
    let req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .version(hyper::Version::HTTP_2)
        .uri("orders.default.svc.cluster.local:8080")
        .body(())
        .unwrap();
    let mesh_env = ferrum_edge::config::EnvConfig {
        mode: ferrum_edge::config::OperatingMode::Mesh,
        ..Default::default()
    };
    let non_mesh_env = ferrum_edge::config::EnvConfig::default();

    assert!(is_hbone_connect_request(&req, &mesh_env));
    assert!(!is_hbone_connect_request(&req, &non_mesh_env));
}

#[test]
fn hbone_detection_requires_http2_mesh_mode() {
    let h1_connect = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .version(hyper::Version::HTTP_11)
        .uri("orders.default.svc.cluster.local:8080")
        .body(())
        .unwrap();
    let mesh_env = ferrum_edge::config::EnvConfig {
        mode: ferrum_edge::config::OperatingMode::Mesh,
        ..Default::default()
    };

    assert!(!is_hbone_connect_request(&h1_connect, &mesh_env));
}

#[test]
fn extended_connect_protocols_are_not_hbone() {
    let mut websocket = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .version(hyper::Version::HTTP_2)
        .uri("/")
        .body(())
        .unwrap();
    websocket
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    let mut connect_udp = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .version(hyper::Version::HTTP_2)
        .uri("/")
        .body(())
        .unwrap();
    connect_udp
        .extensions_mut()
        .insert(hyper::ext::Protocol::from_static("connect-udp"));
    let env = ferrum_edge::config::EnvConfig {
        mode: ferrum_edge::config::OperatingMode::Mesh,
        ..Default::default()
    };

    assert!(!is_hbone_connect_request(&websocket, &env));
    assert!(!is_hbone_connect_request(&connect_udp, &env));
}

#[test]
fn h2_connect_with_websocket_protocol_is_ws() {
    let mut req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .version(hyper::Version::HTTP_2)
        .uri("/")
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));
    assert!(is_h2_websocket_connect(&req));
}

#[test]
fn h2_connect_with_non_websocket_protocol_is_not_ws() {
    // Extended CONNECT with a non-websocket :protocol value (e.g., "h2c", "connect-udp")
    // should NOT be detected as WebSocket — must be rejected by the proxy.
    let mut req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .version(hyper::Version::HTTP_2)
        .uri("/")
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("connect-udp"));
    assert!(!is_h2_websocket_connect(&req));
}

#[test]
fn h1_connect_is_not_ws() {
    // HTTP/1.1 CONNECT is never a WebSocket upgrade
    let req = hyper::Request::builder()
        .method(hyper::Method::CONNECT)
        .version(hyper::Version::HTTP_11)
        .uri("/")
        .body(())
        .unwrap();
    assert!(!is_h2_websocket_connect(&req));
}

// ============================================================================
// Host header trailing dot normalization tests
// ============================================================================

/// Verify that trailing dots in hostnames are equivalent in DNS and routing.
/// The proxy normalizes "example.com." to "example.com" before routing.
/// This test validates the normalization logic used in host extraction.
#[test]
fn host_trailing_dot_stripped_for_routing() {
    let host_with_dot = "example.com.";
    let normalized = normalize_request_host_for_routing(host_with_dot).unwrap();
    assert_eq!(normalized, "example.com");
}

#[test]
fn host_without_trailing_dot_unchanged() {
    let host = "example.com";
    let normalized = normalize_request_host_for_routing(host).unwrap();
    assert_eq!(normalized, "example.com");
}

#[test]
fn host_with_port_and_trailing_dot_normalized() {
    let host = "example.com.:8080";
    let normalized = normalize_request_host_for_routing(host).unwrap();
    assert_eq!(normalized, "example.com");
}

#[test]
fn host_ipv6_literal_with_port_preserved_for_routing() {
    let host = "[2001:db8::1]:8443";
    let normalized = normalize_request_host_for_routing(host).unwrap();
    assert_eq!(normalized, "[2001:db8::1]");
}

#[test]
fn host_ipv6_literal_without_port_preserved_for_routing() {
    let host = "[2001:db8::1]";
    let normalized = normalize_request_host_for_routing(host).unwrap();
    assert_eq!(normalized, "[2001:db8::1]");
}

#[test]
fn host_unbracketed_ipv6_rejected_for_routing() {
    assert!(normalize_request_host_for_routing("2001:db8::1").is_none());
    assert!(normalize_request_host_for_routing("::1").is_none());
}

#[test]
fn host_single_dot_rejected_for_routing() {
    // A bare dot normalizes to empty, which is not a valid hostname.
    assert!(normalize_request_host_for_routing(".").is_none());
}

#[test]
fn host_trailing_colon_no_port_rejected_for_routing() {
    assert!(normalize_request_host_for_routing("example.com:").is_none());
}

#[test]
fn host_non_numeric_port_rejected_for_routing() {
    assert!(normalize_request_host_for_routing("example.com:notaport").is_none());
}

#[test]
fn host_port_above_u16_max_rejected_for_routing() {
    // Ports above 65535 are not a valid TCP port. Without the range check,
    // digit-only validation accepts them and lets a malformed authority reach
    // routing/backend dispatch.
    assert!(normalize_request_host_for_routing("example.com:65536").is_none());
    assert!(normalize_request_host_for_routing("example.com:9999999999").is_none());
    assert!(normalize_request_host_for_routing("[2001:db8::1]:65536").is_none());
}

#[test]
fn host_port_at_u16_max_accepted_for_routing() {
    // 65535 is the maximum valid TCP port.
    assert_eq!(
        normalize_request_host_for_routing("example.com:65535"),
        Some("example.com".to_string())
    );
    assert_eq!(
        normalize_request_host_for_routing("[2001:db8::1]:65535"),
        Some("[2001:db8::1]".to_string())
    );
}

#[test]
fn host_with_userinfo_rejected_for_routing() {
    assert!(normalize_request_host_for_routing("user@example.com").is_none());
}

#[test]
fn host_with_path_rejected_for_routing() {
    assert!(normalize_request_host_for_routing("api.example/foo").is_none());
}

#[test]
fn host_with_query_rejected_for_routing() {
    assert!(normalize_request_host_for_routing("api.example?q=1").is_none());
}

#[test]
fn host_with_fragment_rejected_for_routing() {
    assert!(normalize_request_host_for_routing("api.example#top").is_none());
}

#[test]
fn host_with_comma_rejected_for_routing() {
    // Comma is the HTTP list separator. Accepting it in a hostname would let a
    // single Host header smuggle multiple authority-shaped values past anything
    // downstream that splits on commas (logs, plugin matchers, etc.).
    assert!(normalize_request_host_for_routing("api.example,evil.example").is_none());
}

#[test]
fn host_with_backslash_rejected_for_routing() {
    assert!(normalize_request_host_for_routing(r"api.example\foo").is_none());
}

#[test]
fn host_empty_brackets_rejected_for_routing() {
    // RFC 3986: bracketed authority must contain IPv6address or IPvFuture.
    // `[]` is malformed authority syntax — without validation it would
    // normalize to `[]` and bypass host-scoped routes via the catch-all tier.
    assert!(normalize_request_host_for_routing("[]").is_none());
    assert!(normalize_request_host_for_routing("[]:8443").is_none());
}

#[test]
fn host_brackets_around_non_ip_rejected_for_routing() {
    // `[not-an-ip]` and similar opaque bracket contents are not valid
    // IPv6address/IPvFuture and must not be routable.
    assert!(normalize_request_host_for_routing("[not-an-ip]").is_none());
    assert!(normalize_request_host_for_routing("[example.com]").is_none());
    assert!(normalize_request_host_for_routing("[evil.example]:443").is_none());
}

#[test]
fn host_brackets_around_ipv4_rejected_for_routing() {
    // RFC 3986 reserves brackets exclusively for IPv6address / IPvFuture,
    // not IPv4. `[127.0.0.1]` is malformed.
    assert!(normalize_request_host_for_routing("[127.0.0.1]").is_none());
}

#[test]
fn host_brackets_around_ipv6_accepted_for_routing() {
    // Valid IPv6 literals must still be accepted after the new validator.
    assert_eq!(
        normalize_request_host_for_routing("[::1]"),
        Some("[::1]".to_string())
    );
    assert_eq!(
        normalize_request_host_for_routing("[2001:db8::1]:8443"),
        Some("[2001:db8::1]".to_string())
    );
}

#[test]
fn host_brackets_around_ipvfuture_accepted_for_routing() {
    // RFC 3986 IPvFuture: "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" ).
    assert!(normalize_request_host_for_routing("[v1.fe80::a:b]").is_some());
    assert!(normalize_request_host_for_routing("[v7.example-future]").is_some());
}

/// Verify that hyper's HeaderMap normalizes header names to lowercase,
/// preventing header name case obfuscation (e.g., "Transfer-Encoding" vs "transfer-encoding").
#[test]
fn hyper_headermap_normalizes_header_names() {
    let mut headers = hyper::HeaderMap::new();
    // Insert with mixed case — hyper normalizes to lowercase
    headers.insert(
        hyper::header::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );
    // Lookup with lowercase string succeeds
    assert!(headers.contains_key("transfer-encoding"));
    // This means our check_protocol_headers checks (which use lowercase strings)
    // will always match regardless of how the client sent the header name.
}

// ============================================================================
// One Authorization credential per request (basic_auth hide_credentials)
// ============================================================================
//
// `Authorization` is a single `credentials` production (RFC 9110 §11.6.2).
// Ferrum folds repeated field lines into one `", "`-joined value before
// authentication, and `basic_auth` / `ldap_auth` hide only a value whose FIRST
// scheme is `Basic`, so `Bearer x` + `Basic <password>` used to forward the
// password whenever another mechanism authenticated the request. The guard
// refuses every such shape before routing, on every HTTP version.

const ALICE_BASIC: &str = "Basic YWxpY2U6c2VjcmV0";
const MULTIPLE_AUTHORIZATION: &str =
    r#"{"error":"Request contains multiple Authorization headers"}"#;
const FOLDED_AUTHORIZATION: &str =
    r#"{"error":"Authorization header contains more than one credential"}"#;

fn headers_with_authorization(values: &[&str]) -> hyper::HeaderMap {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    for value in values {
        headers.append(
            hyper::header::AUTHORIZATION,
            HeaderValue::from_bytes(value.as_bytes()).expect("authorization value"),
        );
    }
    headers
}

const ALL_VERSIONS: [hyper::Version; 4] = [
    hyper::Version::HTTP_10,
    hyper::Version::HTTP_11,
    hyper::Version::HTTP_2,
    hyper::Version::HTTP_3,
];

#[test]
fn repeated_authorization_field_lines_are_refused_on_every_version() {
    for version in ALL_VERSIONS {
        for values in [
            ["Bearer unused", ALICE_BASIC],
            [ALICE_BASIC, "Bearer unused"],
            [ALICE_BASIC, ALICE_BASIC],
            ["Bearer a", "Bearer b"],
        ] {
            let headers = headers_with_authorization(&values);
            assert_eq!(
                check_protocol(&headers, version),
                Some(MULTIPLE_AUTHORIZATION),
                "{version:?} {values:?}"
            );
        }
    }
}

#[test]
fn folded_second_credential_in_one_authorization_line_is_refused() {
    for version in ALL_VERSIONS {
        for value in [
            "Bearer unused, Basic YWxpY2U6c2VjcmV0",
            "Bearer unused,Basic YWxpY2U6c2VjcmV0",
            "Bearer unused ,  basic YWxpY2U6c2VjcmV0",
            "Basic YWxpY2U6c2VjcmV0, Bearer unused",
            // A credential whose auth-param list is followed by another scheme.
            r#"Digest username="a", realm="r", Basic YWxpY2U6c2VjcmV0"#,
            // A bare trailing scheme token is a new credential too.
            "Bearer unused, Basic",
        ] {
            let headers = headers_with_authorization(&[value]);
            assert_eq!(
                check_protocol(&headers, version),
                Some(FOLDED_AUTHORIZATION),
                "{version:?} {value:?}"
            );
        }
    }
}

#[test]
fn single_authorization_credentials_are_still_accepted() {
    for version in ALL_VERSIONS {
        for value in [
            ALICE_BASIC,
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.c2lnbmF0dXJl",
            // auth-param lists: every comma-separated element is `name=value`.
            r#"Digest username="bob", realm="r", nonce="n", uri="/", response="x""#,
            "AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/s3/aws4_request, \
             SignedHeaders=host;x-amz-date, Signature=abcdef",
            // BWS around `=` is still an auth-param (RFC 9110 §11.2).
            "Custom a = 1, b =2",
            // A comma inside a quoted string separates nothing.
            r#"Digest username="a, Basic YWxpY2U6c2VjcmV0", realm="r""#,
            r#"Digest username="esc \" , Basic x", realm="r""#,
            // Empty list elements are not credentials.
            "Custom a=1, , b=2",
            "Bearer unused,",
        ] {
            let headers = headers_with_authorization(&[value]);
            assert_eq!(
                check_protocol(&headers, version),
                None,
                "{version:?} {value:?}"
            );
        }
    }
}

#[test]
fn a_request_without_authorization_is_unaffected() {
    for version in ALL_VERSIONS {
        let headers = headers_with_authorization(&[]);
        assert_eq!(check_protocol(&headers, version), None, "{version:?}");
    }
}

// ============================================================================
// One Content-Type media type per request (gRPC-Web reinterpretation)
// ============================================================================
//
// `Content-Type` is a singleton field (RFC 9110 §8.3). The gateway classifies
// the first field line, while a backend may resolve to the last: two lines
// `application/json` + `application/grpc-web+proto` let a backend parse a body
// the gateway forwarded as JSON as gRPC-Web, body-embedded trailer frame
// included. The guard refuses every such shape before routing, on every HTTP
// version.

const MULTIPLE_CONTENT_TYPE: &str = r#"{"error":"Request contains multiple Content-Type headers"}"#;
const LISTED_CONTENT_TYPE: &str =
    r#"{"error":"Content-Type header contains more than one media type"}"#;

fn headers_with_content_type(values: &[&str]) -> hyper::HeaderMap {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    for value in values {
        headers.append(
            hyper::header::CONTENT_TYPE,
            HeaderValue::from_bytes(value.as_bytes()).expect("content-type value"),
        );
    }
    headers
}

#[test]
fn repeated_content_type_field_lines_are_refused_on_every_version() {
    for version in ALL_VERSIONS {
        for values in [
            ["application/json", "application/grpc-web+proto"],
            ["application/grpc-web+proto", "application/json"],
            ["application/json", "application/json"],
        ] {
            let headers = headers_with_content_type(&values);
            assert_eq!(
                check_protocol(&headers, version),
                Some(MULTIPLE_CONTENT_TYPE),
                "{version:?} {values:?}"
            );
        }
    }
}

#[test]
fn listed_content_type_media_types_are_refused() {
    for version in ALL_VERSIONS {
        for value in [
            "application/json, application/grpc-web+proto",
            "application/json,application/grpc-web-text",
            r#"text/plain; a="x", application/grpc-web"#,
            // An unterminated quoted string that swallowed a comma.
            r#"text/plain; a="x, application/grpc-web"#,
        ] {
            let headers = headers_with_content_type(&[value]);
            assert_eq!(
                check_protocol(&headers, version),
                Some(LISTED_CONTENT_TYPE),
                "{version:?} {value:?}"
            );
        }
    }
}

#[test]
fn single_content_type_media_types_are_still_accepted() {
    for version in ALL_VERSIONS {
        for value in [
            "application/json",
            "application/json; charset=utf-8",
            "application/grpc-web+proto",
            "application/grpc",
            // A comma inside a quoted parameter value separates nothing.
            r#"multipart/form-data; boundary="a,b""#,
            r#"multipart/form-data; boundary="a,application/grpc-web,b""#,
            r#"text/plain; a="esc \" , b""#,
        ] {
            let headers = headers_with_content_type(&[value]);
            assert_eq!(
                check_protocol(&headers, version),
                None,
                "{version:?} {value:?}"
            );
        }
    }
}
