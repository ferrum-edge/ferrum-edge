use ferrum_edge::plugins::RequestContext;
use ferrum_edge::plugins::utils::auth_flow::ExtractedCredential;
use ferrum_edge::plugins::utils::cache_headers::{is_sensitive_header, sanitize_cached_headers};
use ferrum_edge::plugins::utils::cert_hash::{sha256_base64url_no_pad, sha256_hex_lower};
use ferrum_edge::plugins::utils::claim_resolver::{
    extract_claim_string, extract_claim_string_exact, extract_claim_values, parse_claim_path_value,
};
use ferrum_edge::plugins::utils::json_escape::escape_json_string;
use ferrum_edge::plugins::utils::jwks_store::JwksKeyStore;
use ferrum_edge::plugins::utils::jwt_verifier::{
    CompiledJwtValidation, JwtVerifyParams, peek_unverified_issuer,
    verify_jwt_with_compiled_validation, verify_jwt_with_jwks,
};
use ferrum_edge::plugins::utils::query::{
    CanonicalQuery, OrderedQuery, QueryAmbiguity, canonical_query_for_policy,
    has_conflicting_duplicate_among, query_credential_param_is_ambiguous,
    query_has_repeated_credential_param, query_has_semicolon_credential_alias, query_name_matches,
    query_name_matches_any, query_pair_names_any, semicolon_sub_pair_names,
    semicolon_sub_pair_names_with_raw,
};
use ferrum_edge::plugins::utils::scope_role_check::{ScopeRoleRequirements, check};
use ferrum_edge::plugins::utils::socket_host::parse_socket_host;
use ferrum_edge::plugins::utils::sse::{
    AnthropicEvent, MAX_ANTHROPIC_CONTENT_BLOCKS, MAX_GEMINI_CANDIDATES,
    MAX_OPENAI_STREAM_ACCUMULATORS, SseEventName, SseForwardedPrefix, SseReassembler, SseText,
    SseTextKind, UTF8_BOM, ceil_char_boundary, classify_forwarded_sse_prefix, floor_char_boundary,
    parse_sse_data_frames_checked, split_sse_line_terminator, sse_event_end, sse_event_end_after,
    sse_line_end, sse_lines, sse_lines_inclusive, strip_sse_boms,
};
use ferrum_edge::plugins::utils::token_extract::{
    TokenHeaderLocation, TokenLocation, TokenLocationExtract, extract_authorization_bearer,
    extract_from_location, mark_present_query_credential_locations,
    mark_provider_query_credential_locations, query_locations_are_ambiguous,
};
use ferrum_edge::startup::render_startup_error;
use ferrum_edge::time_compat::UtcTimestamp;
use ferrum_edge::util::unknown_keys::reject_unknown_keys;
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::json;
use std::collections::{HashMap, HashSet};

/// The one gRPC method resolution `body_validator`, `ai_response_guard`, and
/// `ai_transcript_audit` share: the private bound backend path wins, then
/// non-empty `grpc_full_method` metadata (slash-prefixed), then the request
/// path; every source reduces to its trailing `/Service/Method`.
#[test]
fn grpc_method_resolution_prefers_the_bound_path_and_canonicalizes_every_source() {
    use ferrum_edge::plugins::RequestContext;
    use ferrum_edge::plugins::utils::grpc_method::{
        canonical_grpc_method, resolve_grpc_method_path,
    };

    let ctx = |path: &str, metadata: Option<&str>, bound: Option<&str>| {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "POST".into(), path.into());
        if let Some(method) = metadata {
            ctx.metadata
                .insert("grpc_full_method".to_string(), method.to_string());
        }
        if let Some(bound) = bound {
            ferrum_edge::_test_support::bind_authorized_backend_path_for_test(&mut ctx, bound);
        }
        ctx
    };
    for (path, metadata, bound, expected) in [
        // Request path only, verbatim and prefixed.
        ("/pkg.S/M", None, None, "/pkg.S/M"),
        ("/api/pkg.S/M", None, None, "/pkg.S/M"),
        // Metadata stands in before binding, with or without a leading slash.
        ("/client/Path", Some("pkg.S/M"), None, "/pkg.S/M"),
        ("/client/Path", Some("/pkg.S/M"), None, "/pkg.S/M"),
        // Empty metadata names no method and falls through to the path.
        ("/api/pkg.S/M", Some(""), None, "/pkg.S/M"),
        // The bound path wins over metadata in both directions.
        (
            "/pkg.S/M",
            Some("pkg.S/Other"),
            Some("/pkg.S/M"),
            "/pkg.S/M",
        ),
        (
            "/pkg.S/M",
            Some("pkg.S/M"),
            Some("/pkg.S/Other"),
            "/pkg.S/Other",
        ),
        // A backend base path in front of the method does not hide it.
        ("/client", None, Some("/base/pkg.S/M"), "/pkg.S/M"),
    ] {
        let ctx = ctx(path, metadata, bound);
        assert_eq!(
            resolve_grpc_method_path(&ctx),
            expected,
            "path={path} metadata={metadata:?} bound={bound:?}"
        );
    }
    assert_eq!(canonical_grpc_method("/a/pkg.S/M?x=1#f"), "/pkg.S/M");
    assert_eq!(canonical_grpc_method("/pkg.S/M"), "/pkg.S/M");
    assert_eq!(canonical_grpc_method("noslash"), "noslash");
}

#[test]
fn unknown_key_diagnostics_keep_sorted_suggestions_when_rendered() {
    let config = json!({"z_unknown": false, "typee": true, "expose_headerz": 987654321});
    let error = reject_unknown_keys(
        config.as_object().unwrap(),
        "config",
        &["type", "expose_headers"],
        "test_plugin: ",
    )
    .unwrap_err();
    assert_eq!(
        error,
        "test_plugin: unknown configuration key(s): \
         \"config.expose_headerz\" (did you mean `expose_headers`?), \
         \"config.typee\" (did you mean `type`?), \"config.z_unknown\""
    );
    assert_eq!(
        render_startup_error(anyhow::Error::msg(error), &[]),
        "test_plugin: unknown configuration key(s): \
         <redacted scalar> (did you mean `expose_headers`?), \
         <redacted scalar> (did you mean `type`?), <redacted scalar>"
    );
}

#[test]
fn unknown_key_diagnostics_withhold_document_keys_and_entire_untrusted_paths() {
    // Caller paths can contain document map keys, even when those keys look
    // like schema identifiers, array indexes, or boolean values.
    for supplied in [
        "'UNREGISTERED_KEY\"\\\n`config`",
        "UNREGISTERED_KEY",
        "987654321",
        "false",
    ] {
        let config = json!({(supplied): "UNREGISTERED_VALUE", "actoin": true});
        for path in [
            format!("config.tools.{supplied}"),
            format!("config.method_rate_limits[{supplied}]"),
            format!("config.rule_overrides[{supplied:?}]"),
        ] {
            let error = reject_unknown_keys(
                config.as_object().unwrap(),
                &path,
                &["action"],
                "test_plugin: ",
            )
            .unwrap_err();
            let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
            assert!(
                rendered.contains("unknown configuration key(s)"),
                "{rendered}"
            );
            assert!(rendered.contains("did you mean `action`?"), "{rendered}");
            for withheld in [
                supplied,
                "UNREGISTERED_KEY",
                "UNREGISTERED_VALUE",
                "actoin",
                "true",
                path.as_str(),
            ] {
                assert!(!rendered.contains(withheld), "{rendered}");
            }
        }
    }
}

#[test]
fn unknown_key_suggestion_ties_keep_allowed_order_and_known_keys_stay_admitted() {
    let config = json!({"cot": false});
    let object = config.as_object().unwrap();
    let error = reject_unknown_keys(object, "config", &["cat", "cut"], "").unwrap_err();
    assert_eq!(
        render_startup_error(anyhow::Error::msg(error), &[]),
        "unknown configuration key(s): <redacted scalar> (did you mean `cat`?)"
    );

    let config = json!({"cat": "'UNREGISTERED_VALUE", "cut": false});
    let object = config.as_object().unwrap();
    assert!(reject_unknown_keys(object, "config", &["cat", "cut"], "").is_ok());
}

#[test]
fn socket_host_diagnostics_keep_fields_and_reasons_without_supplied_hosts() {
    for (host, reason) in [
        ("", "must not be empty"),
        (
            "http://'UNREGISTERED_HOST\"\\\n`host`",
            "without scheme, path, query, fragment, or credentials",
        ),
        (
            "['UNREGISTERED_HOST]",
            "must not include brackets or a port unless it is an IPv6 literal",
        ),
        (
            "'UNREGISTERED_HOST%FF",
            "must be a valid hostname or IP address",
        ),
    ] {
        for label in [
            "tcp_logging",
            "channel ''UNREGISTERED_CHANNEL\"\\\n`host`' (email)",
        ] {
            let error = parse_socket_host(label, "host", host).unwrap_err();
            let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
            assert!(rendered.contains("<redacted scalar>: `host`"), "{rendered}");
            assert!(rendered.contains(reason), "{rendered}");
            assert!(!rendered.contains("UNREGISTERED_HOST"), "{rendered}");
            assert!(!rendered.contains("UNREGISTERED_CHANNEL"), "{rendered}");
        }
    }
}

#[test]
fn socket_egress_diagnostics_keep_policy_reason_without_supplied_addresses() {
    use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy};

    let policy = BackendEgressPolicy::from_allow_ips(BackendAllowIps::Both);
    for host in ["169.254.169.254", "ff02::1", "0.0.0.0"] {
        let socket_host = parse_socket_host("udp_logging", "host", host).unwrap();
        let error = socket_host
            .screen_egress_ip("udp_logging", "host", &policy)
            .unwrap_err();
        assert!(!error.contains(host), "{error}");
        let rendered = render_startup_error(anyhow::Error::msg(error), &[]);
        for expected in [
            "udp_logging: `host` address is blocked by the backend egress policy",
            "cloud-metadata/link-local/multicast/unspecified range blocked by default",
            "`FERRUM_BACKEND_ALLOW_IPS` / `FERRUM_BACKEND_ALLOW_CIDRS`",
        ] {
            assert!(rendered.contains(expected), "{rendered}");
        }
        assert!(!rendered.contains(host), "{rendered}");
    }
}

#[test]
fn json_escape_escapes_backslash_and_quote() {
    assert_eq!(escape_json_string(r#"a"b\c"#), r#"a\"b\\c"#);
}

#[test]
fn json_escape_escapes_angle_brackets() {
    assert_eq!(escape_json_string("<script>"), "\\u003cscript\\u003e");
}

#[test]
fn json_escape_passes_plain_text_through() {
    assert_eq!(escape_json_string("hello world"), "hello world");
}

#[test]
fn json_escape_escapes_named_json_control_characters() {
    assert_eq!(
        escape_json_string("line\ncarriage\rthing\tback\u{08}form\u{0c}"),
        "line\\ncarriage\\rthing\\tback\\bform\\f"
    );
}

#[test]
fn json_escape_escapes_all_other_control_characters_as_unicode() {
    let raw: String = (0u8..=0x1f)
        .filter(|b| !matches!(*b, b'\n' | b'\r' | b'\t' | 0x08 | 0x0c))
        .map(char::from)
        .collect();
    let escaped = escape_json_string(&raw);

    assert!(!escaped.chars().any(|ch| ch < '\u{20}'));
    assert!(escaped.contains("\\u0000"));
    assert!(escaped.contains("\\u001f"));
}

#[test]
fn json_escape_output_can_be_interpolated_into_json_string() {
    let raw = "bad\"\n<script>\u{00}\u{1f}\\";
    let body = format!(r#"{{"message":"{}"}}"#, escape_json_string(raw));
    let parsed: serde_json::Value =
        serde_json::from_str(&body).expect("escaped string should be valid JSON");

    assert_eq!(parsed["message"], raw);
}

/// The WAF parameter-pollution predicate over `&`-separated pairs.
fn conflicting_under_ampersand(query: &str) -> bool {
    has_conflicting_duplicate_among(query.split('&'))
}

#[test]
fn query_duplicate_check_detects_conflicting_duplicate_values() {
    assert!(conflicting_under_ampersand("a=1&a=2"));
}

#[test]
fn query_duplicate_check_allows_identical_duplicate_values() {
    assert!(!conflicting_under_ampersand("a=1&a=1"));
}

#[test]
fn query_duplicate_check_detects_percent_encoded_key_collision() {
    assert!(conflicting_under_ampersand("a%20b=1&a%20b=2"));
}

#[test]
fn query_duplicate_check_detects_plus_and_percent_space_key_collision() {
    assert!(conflicting_under_ampersand("a+b=1&a%20b=2"));
}

#[test]
fn query_duplicate_check_allows_percent_encoded_keys_with_same_value() {
    assert!(!conflicting_under_ampersand("a%20b=1&a%20b=1"));
}

#[test]
fn query_duplicate_check_normalizes_plus_in_values() {
    assert!(!conflicting_under_ampersand(
        "a=hello+world&a=hello%20world"
    ));
}

#[test]
fn query_duplicate_check_detects_encoded_plus_vs_raw_plus_value_conflict() {
    // `%2B` decodes to literal plus; raw `+` is form-urlencoded space.
    assert!(conflicting_under_ampersand("a=%2B&a=+"));
}

#[test]
fn query_duplicate_check_preserves_encoded_plus_as_literal_plus() {
    assert!(!conflicting_under_ampersand("a=%2B&a=%2B"));
}

#[test]
fn query_duplicate_check_does_not_collapse_encoded_plus_and_raw_plus_keys() {
    // `a%2Bb` decodes to `a+b`; raw `a+b` is the distinct key `a b`.
    assert!(!conflicting_under_ampersand("a%2Bb=1&a+b=2"));
}

#[test]
fn query_duplicate_check_normalizes_raw_plus_and_percent_space_key_aliases() {
    assert!(!conflicting_under_ampersand("a+b=1&a%20b=1"));
}

#[test]
fn query_duplicate_check_detects_keys_without_equals() {
    assert!(conflicting_under_ampersand("flag&flag=1"));
}

#[test]
fn query_duplicate_check_allows_distinct_keys_without_equals() {
    assert!(!conflicting_under_ampersand("flag&other"));
}

#[test]
fn query_duplicate_check_ignores_empty_pairs() {
    assert!(conflicting_under_ampersand("a=1&&a=2"));
    assert!(!conflicting_under_ampersand("a=1&&a=1"));
}

// --- CanonicalQuery: the shared representation every query-sensitive
// security consumer decides on (GHSA-j2j6-f9c7-hh85, GHSA-gr4p-3qw3-87r5).

fn ambiguities(raw: &str) -> Vec<QueryAmbiguity> {
    CanonicalQuery::parse(raw).ambiguities().to_vec()
}

#[test]
fn canonical_query_empty_input_is_empty_and_unambiguous() {
    let query = CanonicalQuery::parse("");
    assert!(query.is_empty());
    assert!(query.is_unambiguous());
    assert_eq!(query.get("anything"), None);
}

#[test]
fn canonical_query_preserves_wire_order() {
    let query = CanonicalQuery::parse("z=1&a=2&m=3");
    let names: Vec<&str> = query
        .params()
        .iter()
        .map(|param| param.name.as_str())
        .collect();
    assert_eq!(names, vec!["z", "a", "m"]);
}

#[test]
fn canonical_query_distinguishes_bare_from_explicit_empty_value() {
    let query = CanonicalQuery::parse("flag&empty=");
    assert!(query.is_unambiguous());
    assert_eq!(query.params()[0].name, "flag");
    assert_eq!(query.params()[0].value, "");
    assert!(query.params()[0].bare, "?flag has no '='");
    assert_eq!(query.params()[1].name, "empty");
    assert_eq!(query.params()[1].value, "");
    assert!(!query.params()[1].bare, "?empty= has an explicit '='");
}

#[test]
fn canonical_query_skips_empty_segments_like_the_frontend_counter() {
    // `count_query_params` treats `&&` as separators, not parameters; the
    // canonical view must agree or H1/H2/H3 admission and policy diverge.
    let query = CanonicalQuery::parse("&a=1&&b=2&");
    assert_eq!(query.len(), 2);
    assert!(query.is_unambiguous());
}

#[test]
fn canonical_query_flags_repeated_name() {
    assert_eq!(
        ambiguities("tenant=victim&tenant=admin"),
        vec![QueryAmbiguity::DuplicateName]
    );
}

#[test]
fn canonical_query_flags_identical_value_duplicate() {
    // Value equality does not remove the differential: an all-values backend
    // still receives a two-element list.
    assert_eq!(ambiguities("a=1&a=1"), vec![QueryAmbiguity::DuplicateName]);
}

#[test]
fn canonical_query_flags_percent_encoded_duplicate_alias() {
    // `a` and `%61` are the same decoded name, so this is one duplicate
    // rather than two distinct parameters.
    assert_eq!(
        ambiguities("a=1&%61=2"),
        vec![QueryAmbiguity::DuplicateName]
    );
    // `a%20b` and `a+b` decode to DIFFERENT names under RFC 3986 ("a b" vs
    // "a+b") but to the SAME name under form-urlencoded decoding. That is
    // precisely the differential, and the literal-plus classification is what
    // catches it — a duplicate-name check alone would not.
    assert_eq!(
        ambiguities("a%20b=1&a+b=2"),
        vec![QueryAmbiguity::LiteralPlus]
    );
}

#[test]
fn canonical_query_flags_bare_and_valued_pair_of_one_name() {
    assert_eq!(
        ambiguities("flag&flag=1"),
        vec![QueryAmbiguity::DuplicateName]
    );
}

#[test]
fn canonical_query_flags_literal_plus_in_name_or_value() {
    assert_eq!(
        ambiguities("action=delete+record"),
        vec![QueryAmbiguity::LiteralPlus]
    );
    assert_eq!(ambiguities("a+b=1"), vec![QueryAmbiguity::LiteralPlus]);
}

#[test]
fn canonical_query_accepts_percent_encoded_space_and_plus() {
    // `%20` -> space and `%2B` -> '+' are unambiguous; only the literal byte
    // is. Both readings of the advisory's inverse policy stay expressible.
    let query = CanonicalQuery::parse("action=delete%20record&sign=a%2Bb");
    assert!(query.is_unambiguous());
    assert_eq!(query.get("action"), Some("delete record"));
    assert_eq!(query.get("sign"), Some("a+b"));
}

#[test]
fn canonical_query_flags_malformed_percent_encoding() {
    for raw in ["a=%zz", "a=%", "a=%4", "%zz=1"] {
        assert!(
            ambiguities(raw).contains(&QueryAmbiguity::MalformedPercentEncoding),
            "{raw} must be flagged as malformed percent-encoding"
        );
    }
}

#[test]
fn canonical_query_flags_non_utf8_decodings() {
    // `%FF` is not valid UTF-8 once decoded.
    assert!(ambiguities("a=%FF").contains(&QueryAmbiguity::NonUtf8Value));
    assert!(ambiguities("%FF=1").contains(&QueryAmbiguity::NonUtf8Name));
}

#[test]
fn canonical_query_ambiguity_reasons_are_stable_tokens() {
    // These strings reach logs, plugin metadata, and OPA policy input.
    assert_eq!(QueryAmbiguity::LiteralPlus.reason(), "literal_plus");
    assert_eq!(
        QueryAmbiguity::MalformedPercentEncoding.reason(),
        "malformed_percent_encoding"
    );
    assert_eq!(QueryAmbiguity::NonUtf8Name.reason(), "non_utf8_name");
    assert_eq!(QueryAmbiguity::NonUtf8Value.reason(), "non_utf8_value");
    assert_eq!(QueryAmbiguity::DuplicateName.reason(), "duplicate_name");
    assert_eq!(
        QueryAmbiguity::SemicolonSeparator.reason(),
        "semicolon_separator"
    );
}

#[test]
fn canonical_query_flags_unencoded_semicolon_in_name_or_value() {
    // Issue #6579: a backend that also splits on `;` (Rack < 3, Go < 1.17,
    // Python < 3.9.2) sees `token=x` as its own parameter, while Ferrum sees
    // one `a` whose value is `1;token=x`.
    let query = CanonicalQuery::parse("a=1;token=x");
    assert_eq!(query.ambiguities(), &[QueryAmbiguity::SemicolonSeparator]);
    assert_eq!(query.len(), 1, "Ferrum still separates pairs only on '&'");
    assert_eq!(
        ambiguities("a;b=1"),
        vec![QueryAmbiguity::SemicolonSeparator]
    );
    assert_eq!(
        ambiguities("flag;other"),
        vec![QueryAmbiguity::SemicolonSeparator]
    );
}

#[test]
fn canonical_query_flags_a_duplicate_smuggled_behind_a_semicolon() {
    // To Ferrum `tenant` occurs once (`admin`); a `;`-splitting backend reads a
    // second `tenant=victim` and, under last-value-wins, executes it. The
    // duplicate-name pass cannot see it, so the semicolon class must.
    assert_eq!(
        ambiguities("tenant=admin&x=;tenant=victim"),
        vec![QueryAmbiguity::SemicolonSeparator]
    );
}

#[test]
fn hpp_predicate_judges_the_semicolon_separator_convention() {
    // Issue #6579: conflicting under `&`+`;`, not under `&` alone.
    let ampersand_and_semicolon =
        |query: &'static str| has_conflicting_duplicate_among(query.split(['&', ';']));
    assert!(!conflicting_under_ampersand(
        "tenant=admin&x=;tenant=victim"
    ));
    assert!(ampersand_and_semicolon("tenant=admin&x=;tenant=victim"));
    assert!(ampersand_and_semicolon("a=1;a=2"));
    // Identical values are still not a conflict, under either convention.
    assert!(!conflicting_under_ampersand("a=1&x=;a=1"));
    assert!(!ampersand_and_semicolon("a=1&x=;a=1"));
    // `%3B` is a literal semicolon.
    assert!(!ampersand_and_semicolon("a=1&x=%3Ba%3D2"));
}

#[test]
fn credential_strip_drops_a_credential_smuggled_behind_a_semicolon() {
    // Issue #6579: `carrier=;api_key=secret` is an `api_key` parameter to a
    // `;`-splitting backend, so stripping must not forward it.
    let mut ctx = ctx_for("api_key=secret&carrier=;api_key=secret&page=1");
    ctx.metadata.insert(
        "auth.strip_query_param.api_key".to_string(),
        "true".to_string(),
    );
    let query = canonical_query_for_policy(&ctx);
    assert!(query.is_unambiguous(), "{:?}", query.ambiguities());
    assert_eq!(query.len(), 1);
    assert_eq!(query.get("page"), Some("1"));

    // The name-side and encoded spellings are matched too.
    for raw in [
        "x;api_key=secret&page=1",
        "carrier=;api%5Fkey=secret&page=1",
    ] {
        let mut ctx = ctx_for(raw);
        ctx.metadata.insert(
            "auth.strip_query_param.api_key".to_string(),
            "true".to_string(),
        );
        let query = canonical_query_for_policy(&ctx);
        assert_eq!(query.len(), 1, "{raw}");
        assert_eq!(query.get("page"), Some("1"), "{raw}");
    }
}

#[test]
fn semicolon_sub_pair_names_cover_form_decoding_and_keep_encoded_semicolons() {
    let names = semicolon_sub_pair_names("carrier=;private+key=x;a%2Bb=1");
    assert!(names.contains(&"private key".to_string()), "{names:?}");
    assert!(names.contains(&"private+key".to_string()), "{names:?}");
    // `%2B` is a literal plus under either decoding.
    assert!(names.contains(&"a+b".to_string()), "{names:?}");
    assert!(!names.contains(&"a b".to_string()), "{names:?}");
    // `%3B` is content, not a separator.
    assert!(semicolon_sub_pair_names("a=1%3Bapi_key%3Dx").is_empty());
}

#[test]
fn credential_strip_matches_a_form_decoded_semicolon_name() {
    // A JWKS `from_params: ["private key"]` credential consumed at
    // `private%20key` must not survive as a hidden `;private+key=` copy that a
    // form-decoding backend reads under the same name.
    let mut ctx = ctx_for("private%20key=token&carrier=;private+key=token&page=1");
    ctx.metadata.insert(
        "auth.strip_query_param.private key".to_string(),
        "true".to_string(),
    );
    let query = canonical_query_for_policy(&ctx);
    assert_eq!(query.len(), 1, "{:?}", query.params());
    assert_eq!(query.get("page"), Some("1"));
}

#[test]
fn credential_strip_matches_an_ordinary_form_decoded_alias() {
    // `private+key` is `private key` to a form-decoding backend; `%2B` stays a
    // literal plus and is not the credential.
    let mut ctx = ctx_for("private%20key=token&private+key=token&private%2Bkey=kept&page=1");
    ctx.metadata.insert(
        "auth.strip_query_param.private key".to_string(),
        "true".to_string(),
    );
    let query = canonical_query_for_policy(&ctx);
    assert_eq!(query.get("private key"), None);
    assert_eq!(query.get("private+key"), Some("kept"));
    assert_eq!(query.get("page"), Some("1"));
}

#[test]
fn ordered_query_credential_removal_drops_a_semicolon_smuggled_credential() {
    let names: HashSet<&str> = ["api_key"].into_iter().collect();
    let mut query = OrderedQuery::parse("carrier=;api_key=secret&x;api_key=s2&keep=a;b&page=1");
    assert!(query.remove_matching_names(&names));
    assert_eq!(query.serialize(), "keep=a;b&page=1");
}

#[test]
fn canonical_query_accepts_percent_encoded_semicolon() {
    // `%3B` is a literal `;` to every decoder, so it is not a separator.
    let query = CanonicalQuery::parse("a=1%3Btoken%3Dx&b=%3b");
    assert!(query.is_unambiguous());
    assert_eq!(query.get("a"), Some("1;token=x"));
    assert_eq!(query.get("b"), Some(";"));
}

#[test]
fn canonical_query_ambiguities_are_deduplicated_and_ordered() {
    // Many duplicate names collapse to one classification, and the order is
    // the order encountered so `first_ambiguity` is deterministic.
    let query = CanonicalQuery::parse("a=1&a=2&b=x+y&b=z");
    assert_eq!(
        query.ambiguities(),
        &[QueryAmbiguity::LiteralPlus, QueryAmbiguity::DuplicateName]
    );
    assert_eq!(query.first_ambiguity(), Some(QueryAmbiguity::LiteralPlus));
}

#[test]
fn canonical_query_get_returns_the_only_occurrence_when_unambiguous() {
    let query = CanonicalQuery::parse("a=1&b=two");
    assert!(query.is_unambiguous());
    assert_eq!(query.get("a"), Some("1"));
    assert_eq!(query.get("b"), Some("two"));
    assert_eq!(query.get("c"), None);
}

#[test]
fn cert_hash_sha256_hex_lower_matches_known_value() {
    assert_eq!(
        sha256_hex_lower(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn cert_hash_sha256_base64url_no_pad_matches_known_value() {
    assert_eq!(
        sha256_base64url_no_pad(b"abc"),
        "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
    );
}

#[test]
fn claim_resolver_resolves_hash_inside_path_segment() {
    let claims = json!({"cnf": {"x5t#S256": "thumbprint"}});
    assert_eq!(
        extract_claim_string(&claims, "cnf.x5t#S256").as_deref(),
        Some("thumbprint")
    );
}

#[test]
fn claim_resolver_rejects_blank_or_non_string_identity_values() {
    for claims in [
        json!({}),
        json!({"sub": null}),
        json!({"sub": 42}),
        json!({"sub": ""}),
        json!({"sub": "   \t"}),
    ] {
        assert_eq!(extract_claim_string(&claims, "sub"), None);
    }
}

#[test]
fn claim_resolver_exact_string_distinguishes_blank_from_missing() {
    let claims = json!({"display_name": "   \t"});

    assert_eq!(
        extract_claim_string_exact(&claims, "display_name").as_deref(),
        Some("   \t")
    );
    assert_eq!(extract_claim_string_exact(&claims, "missing"), None);
}

#[test]
fn claim_resolver_extracts_space_delimited_and_array_values() {
    let claims = json!({
        "scope": "read write",
        "realm_access": {"roles": ["admin", "editor"]}
    });
    assert_eq!(
        extract_claim_values(&claims, "scope"),
        vec!["read", "write"]
    );
    assert_eq!(
        extract_claim_values(&claims, "realm_access.roles"),
        vec!["admin", "editor"]
    );
}

#[test]
fn claim_resolver_rejects_empty_path_segments() {
    let err = parse_claim_path_value("scope_claim", &json!("realm..roles"), "test")
        .expect_err("path should be rejected");
    assert!(err.contains("scope_claim"));
}

#[test]
fn scope_role_check_accepts_required_scope_and_role() {
    let claims = json!({"scope": "read write", "roles": ["admin"]});
    let scopes = vec!["read".to_string()];
    let roles = vec!["admin".to_string()];
    let req = ScopeRoleRequirements {
        required_scopes: &scopes,
        required_roles: &roles,
        scope_claim: "scope",
        role_claim: "roles",
        plugin_name: "test",
    };

    assert!(check(&claims, &req).is_ok());
}

#[test]
fn scope_role_check_rejects_missing_scope() {
    let claims = json!({"scope": "read"});
    let scopes = vec!["write".to_string()];
    let req = ScopeRoleRequirements {
        required_scopes: &scopes,
        required_roles: &[],
        scope_claim: "scope",
        role_claim: "roles",
        plugin_name: "test",
    };

    let (status, body) = check(&claims, &req).expect_err("missing scope should reject");
    assert_eq!(status, 403);
    assert!(body.contains("Insufficient scope"));
}

#[test]
fn jwt_verifier_peeks_issuer_without_verifying_signature() {
    let token = encode(
        &Header::default(),
        &json!({"iss": "https://issuer", "exp": 9_999_999_999u64}),
        &EncodingKey::from_secret(b"secret").unwrap(),
    )
    .expect("test token should encode");

    assert_eq!(
        peek_unverified_issuer(&token).as_deref(),
        Some("https://issuer")
    );
}

#[test]
fn jwt_verifier_malformed_token_has_no_issuer() {
    assert!(peek_unverified_issuer("not.a.jwt.extra").is_none());
}

fn jwt_verify_params() -> JwtVerifyParams<'static> {
    JwtVerifyParams {
        issuer: None,
        audiences: &[],
        require_exp: true,
        leeway_secs: 0,
        validate_nbf: false,
    }
}

fn two_key_store() -> JwksKeyStore {
    let key1 = super::jwks_auth_support::build_rsa_jwks_from_pem_with_kid(
        include_bytes!("../../../tests/fixtures/test_rsa_public.pem"),
        "key-1",
    );
    let key2 = super::jwks_auth_support::build_rsa_jwks_from_pem_with_kid(
        include_bytes!("../../../tests/fixtures/test_rsa_public_other.pem"),
        "key-2",
    );
    let jwks = json!({
        "keys": [key1["keys"][0].clone(), key2["keys"][0].clone()]
    });
    JwksKeyStore::from_inline_jwks(&jwks.to_string()).expect("inline JWKS")
}

#[tokio::test]
async fn jwt_verifier_rejects_missing_kid_without_trying_other_keys() {
    let token = super::jwks_auth_support::create_rs256_token_no_kid(
        &json!({"sub": "user"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
    );
    assert!(
        verify_jwt_with_jwks(&token, &two_key_store(), &jwt_verify_params())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn jwt_verifier_rejects_empty_kid_without_trying_other_keys() {
    let token = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "user"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
        "",
    );
    assert!(
        verify_jwt_with_jwks(&token, &two_key_store(), &jwt_verify_params())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn jwt_verifier_rejects_unknown_kid_even_when_another_published_key_verifies() {
    let token = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "user"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
        "no-such-kid",
    );
    assert!(
        verify_jwt_with_jwks(&token, &two_key_store(), &jwt_verify_params())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn jwt_verifier_rejects_known_kid_signed_by_a_different_published_key() {
    let token = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "user"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private_other.pem"),
        "key-1",
    );
    assert!(
        verify_jwt_with_jwks(&token, &two_key_store(), &jwt_verify_params())
            .await
            .is_none()
    );
}

/// A remote, refreshable two-key store. Unlike [`two_key_store`] this one can
/// admit an unknown-`kid` refetch trigger, so the verifier's rate-limited
/// signalling is observable (issue #4508).
async fn remote_two_key_store(server: &wiremock::MockServer) -> JwksKeyStore {
    let key1 = super::jwks_auth_support::build_rsa_jwks_from_pem_with_kid(
        include_bytes!("../../../tests/fixtures/test_rsa_public.pem"),
        "key-1",
    );
    let key2 = super::jwks_auth_support::build_rsa_jwks_from_pem_with_kid(
        include_bytes!("../../../tests/fixtures/test_rsa_public_other.pem"),
        "key-2",
    );
    let jwks = json!({"keys": [key1["keys"][0].clone(), key2["keys"][0].clone()]});
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/jwks"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(jwks))
        .mount(server)
        .await;
    let store = JwksKeyStore::new(
        format!("{}/jwks", server.uri()),
        ferrum_edge::plugins::PluginHttpClient::default(),
    );
    store.fetch_keys().await.expect("initial JWKS fetch");
    store
}

/// A non-empty unknown `kid` is the observable shape of an IdP key rotation,
/// so it asks the store for one out-of-band refresh — and the request that
/// observed the miss still fails closed.
#[tokio::test]
async fn jwt_verifier_unknown_kid_requests_one_rate_limited_refetch() {
    let server = wiremock::MockServer::start().await;
    let store = remote_two_key_store(&server).await;
    let token = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "user"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
        "rotated-kid",
    );

    assert!(
        verify_jwt_with_jwks(&token, &store, &jwt_verify_params())
            .await
            .is_none(),
        "the triggering request must still fail closed"
    );
    assert_eq!(store.kid_miss_refresh_requests(), 1);

    // A second unknown identifier inside the same cooldown window adds no
    // further trigger: random-`kid` spraying cannot become a fetch storm.
    for identifier in ["another-kid", "yet-another-kid"] {
        let sprayed = super::jwks_auth_support::create_rs256_token_with_kid(
            &json!({"sub": "user"}),
            include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
            identifier,
        );
        assert!(
            verify_jwt_with_jwks(&sprayed, &store, &jwt_verify_params())
                .await
                .is_none()
        );
    }
    assert_eq!(store.kid_miss_refresh_requests(), 1);
}

/// A missing or empty `kid` names no rotation, so it must trigger nothing.
#[tokio::test]
async fn jwt_verifier_missing_or_empty_kid_requests_no_refetch() {
    let server = wiremock::MockServer::start().await;
    let store = remote_two_key_store(&server).await;

    let no_kid = super::jwks_auth_support::create_rs256_token_no_kid(
        &json!({"sub": "user"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
    );
    let empty_kid = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "user"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
        "",
    );
    for token in [no_kid, empty_kid] {
        assert!(
            verify_jwt_with_jwks(&token, &store, &jwt_verify_params())
                .await
                .is_none()
        );
    }
    assert_eq!(store.kid_miss_refresh_requests(), 0);
}

/// Issue #5522: the shared verifier is what `jwks_auth` and the
/// `oidc_relying_party` ID-token path both authenticate through, and
/// `jsonwebtoken` matches a multi-valued `iss` by set intersection. RFC 7519
/// §4.1.1 allows exactly one `StringOrURI`, so the claim's shape is re-checked
/// here, before verified claims become an identity.
#[tokio::test]
async fn jwt_verifier_rejects_a_non_string_issuer_claim() {
    for issuer in [
        json!(["https://issuer", "https://other"]),
        json!(["https://issuer"]),
        json!({"value": "https://issuer"}),
        json!(1234),
        json!(true),
        json!(null),
    ] {
        let token = super::jwks_auth_support::create_rs256_token_with_kid(
            &json!({"sub": "user", "iss": issuer}),
            include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
            "key-1",
        );
        assert!(
            verify_jwt_with_jwks(&token, &two_key_store(), &jwt_verify_params())
                .await
                .is_none(),
            "non-string iss must fail closed even with no issuer configured: {issuer}"
        );
    }
}

/// The exact configured issuer, and only it, still verifies — including when
/// several issuers are accepted. Accepting several issuers is a trust decision
/// about the provider; it never lets one token claim more than one.
#[tokio::test]
async fn jwt_verifier_accepts_one_configured_string_issuer() {
    let matching = JwtVerifyParams {
        issuer: Some("https://issuer"),
        ..jwt_verify_params()
    };
    let token = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "user", "iss": "https://issuer"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
        "key-1",
    );
    let claims = verify_jwt_with_jwks(&token, &two_key_store(), &matching)
        .await
        .expect("an exactly matching string issuer must verify");
    assert_eq!(claims["iss"], "https://issuer");

    let array_claim = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "user", "iss": ["https://issuer", "https://other"]}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
        "key-1",
    );
    assert!(
        verify_jwt_with_jwks(&array_claim, &two_key_store(), &matching)
            .await
            .is_none(),
        "an intersecting array must not satisfy the exact configured issuer"
    );
}

#[tokio::test]
async fn jwt_verifier_accepts_matching_kid_and_key() {
    let token = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "user"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
        "key-1",
    );
    let claims = verify_jwt_with_jwks(&token, &two_key_store(), &jwt_verify_params())
        .await
        .expect("matching kid must verify");
    assert_eq!(claims["sub"], "user");
}

/// `CompiledJwtValidation` is the per-provider precompiled form of the policy
/// `verify_jwt_with_jwks` rebuilds on every call (jwks_auth-SOL-3). Both paths
/// must reach the identical verdict and claims for every issuer, audience,
/// shape, and `kid` case.
#[tokio::test]
async fn compiled_validation_matches_per_call_validation() {
    let audiences = vec!["api".to_string(), "other-api".to_string()];
    let params = JwtVerifyParams {
        issuer: Some("https://issuer"),
        audiences: &audiences,
        require_exp: true,
        leeway_secs: 0,
        validate_nbf: true,
    };
    let compiled = CompiledJwtValidation::new(&params);
    let store = two_key_store();
    let now = UtcTimestamp::now().unix_timestamp();

    let cases = [
        (
            json!({"sub": "u", "iss": "https://issuer", "aud": "api"}),
            "key-1",
            true,
        ),
        (
            json!({"sub": "u", "iss": "https://issuer", "aud": ["x", "other-api"]}),
            "key-1",
            true,
        ),
        (json!({"sub": "u", "iss": "https://issuer"}), "key-1", false),
        (
            json!({"sub": "u", "iss": "https://issuer", "aud": "nope"}),
            "key-1",
            false,
        ),
        (
            json!({"sub": "u", "iss": "https://issuer", "aud": 42}),
            "key-1",
            false,
        ),
        (
            json!({"sub": "u", "iss": "https://other", "aud": "api"}),
            "key-1",
            false,
        ),
        (
            json!({"sub": "u", "iss": ["https://issuer"], "aud": "api"}),
            "key-1",
            false,
        ),
        (json!({"sub": "u", "aud": "api"}), "key-1", false),
        (
            json!({"sub": "u", "iss": "https://issuer", "aud": "api", "nbf": now + 600}),
            "key-1",
            false,
        ),
        (
            json!({"sub": "u", "iss": "https://issuer", "aud": "api"}),
            "no-such-kid",
            false,
        ),
    ];
    for (claims, kid, accepted) in cases {
        let token = super::jwks_auth_support::create_rs256_token_with_kid(
            &claims,
            include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
            kid,
        );
        let per_call = verify_jwt_with_jwks(&token, &store, &params).await;
        let precompiled = verify_jwt_with_compiled_validation(&token, &store, &compiled);
        assert_eq!(
            per_call.is_some(),
            accepted,
            "per-call verdict for {claims}"
        );
        assert_eq!(
            per_call, precompiled,
            "compiled verdict must match for {claims}"
        );
    }

    // A token signed by the other published key under `key-1` stays rejected.
    let wrong_key = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "u", "iss": "https://issuer", "aud": "api"}),
        include_bytes!("../../../tests/fixtures/test_rsa_private_other.pem"),
        "key-1",
    );
    assert!(verify_jwt_with_compiled_validation(&wrong_key, &store, &compiled).is_none());
}

/// The compiled policy carries the configured `exp`/`nbf` leeway.
#[test]
fn compiled_validation_applies_configured_leeway() {
    let now = UtcTimestamp::now().unix_timestamp();
    let store = two_key_store();
    let recently_expired = super::jwks_auth_support::create_rs256_token_with_kid(
        &json!({"sub": "u", "exp": now - 20}),
        include_bytes!("../../../tests/fixtures/test_rsa_private.pem"),
        "key-1",
    );
    let strict = CompiledJwtValidation::new(&jwt_verify_params());
    let lenient = CompiledJwtValidation::new(&JwtVerifyParams {
        leeway_secs: 60,
        ..jwt_verify_params()
    });
    assert!(verify_jwt_with_compiled_validation(&recently_expired, &store, &strict).is_none());
    assert!(verify_jwt_with_compiled_validation(&recently_expired, &store, &lenient).is_some());
}

fn ctx_with_header(name: &str, value: &str) -> RequestContext {
    let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
    ctx.headers.insert(name.to_string(), value.to_string());
    ctx
}

#[test]
fn token_extract_extracts_bearer_token_from_authorization() {
    let ctx = ctx_with_header("authorization", "Bearer abc");
    assert!(matches!(
        extract_authorization_bearer(&ctx),
        ExtractedCredential::BearerToken(token) if token == "abc"
    ));
}

#[test]
fn token_extract_treats_foreign_authorization_scheme_as_missing() {
    let ctx = ctx_with_header("authorization", "Basic dXNlcjpwYXNz");
    assert!(matches!(
        extract_authorization_bearer(&ctx),
        ExtractedCredential::Missing
    ));
}

#[test]
fn token_extract_configured_header_prefix_mismatch_is_missing() {
    let ctx = ctx_with_header("x-token", "Token abc");
    let location = TokenLocation::Header(TokenHeaderLocation {
        name: "x-token".to_string(),
        prefix: Some("Bearer ".to_string()),
    });
    assert!(matches!(
        extract_from_location(&location, &ctx),
        TokenLocationExtract::Missing
    ));
}

#[test]
fn token_extract_prefixless_authorization_location_classifies_bearer_scheme() {
    let location = TokenLocation::Header(TokenHeaderLocation {
        name: "authorization".to_string(),
        prefix: None,
    });

    let bearer_ctx = ctx_with_header("authorization", "Bearer abc");
    assert!(matches!(
        extract_from_location(&location, &bearer_ctx),
        TokenLocationExtract::Credential(ExtractedCredential::BearerToken(token))
            if token == "abc"
    ));

    let basic_ctx = ctx_with_header("authorization", "Basic dXNlcjpwYXNz");
    assert!(matches!(
        extract_from_location(&location, &basic_ctx),
        TokenLocationExtract::Missing
    ));
}

#[test]
fn token_extract_non_materialized_authorization_is_invalid_not_missing() {
    let ctx = super::plugin_utils::context_with_materialized_raw_header(
        "Authorization",
        "Bearer \u{3000}not-a-token",
    );
    assert!(matches!(
        extract_authorization_bearer(&ctx),
        ExtractedCredential::InvalidFormat(body)
            if body == r#"{"error":"Invalid Authorization header"}"#
    ));
}

#[test]
fn token_extract_non_materialized_custom_header_is_invalid_not_missing() {
    let ctx =
        super::plugin_utils::context_with_materialized_raw_header("X-Token", "value\u{3000}token");
    let location = TokenLocation::Header(TokenHeaderLocation {
        name: "x-token".to_string(),
        prefix: None,
    });
    assert!(matches!(
        extract_from_location(&location, &ctx),
        TokenLocationExtract::Credential(ExtractedCredential::InvalidFormat(body))
            if body == r#"{"error":"Invalid token"}"#
    ));
}

// --- Semicolon-aliased query credentials (issue #6579, GHSA-c259-vchc-3vgr).

#[test]
fn semicolon_credential_alias_detects_sub_pair_spellings_only() {
    for raw_query in [
        "carrier=;access_token=t",
        "carrier=1;access_token=t&keep=1",
        // The `;` sits in the NAME, so Ferrum's name is `access_token;x`.
        "access_token;x=1&carrier=1",
        // Percent-encoded and form-decoded sub-pair names.
        "carrier=;access%5Ftoken=t",
        "access_token=t&carrier=;access_token=other",
    ] {
        assert!(
            query_has_semicolon_credential_alias(Some(raw_query), "access_token"),
            "{raw_query}"
        );
    }
    assert!(query_has_semicolon_credential_alias(
        Some("carrier=;private+key=t"),
        "private key"
    ));
    for raw_query in [
        "access_token=t",
        // A `;` inside the credential's own value is that value, not an alias.
        "access_token=t;x=1",
        "access_token=t&carrier=a;b=c",
        // `%3B` is content, never a separator.
        "carrier=a%3Baccess_token%3Dt",
    ] {
        assert!(
            !query_has_semicolon_credential_alias(Some(raw_query), "access_token"),
            "{raw_query}"
        );
    }
    assert!(!query_has_semicolon_credential_alias(None, "access_token"));
}

#[test]
fn semicolon_credential_alias_matches_raw_and_decoded_names_without_changing_semantics() {
    // Plain names compare by raw spelling only.
    assert!(query_has_semicolon_credential_alias(
        Some("carrier=;tenant_ticket=t"),
        "tenant_ticket"
    ));
    // A configured name holding a literal escape matches its raw spelling...
    assert!(query_has_semicolon_credential_alias(
        Some("carrier=;workspace%2Dslot=t"),
        "workspace%2Dslot"
    ));
    // ...and the decoded reading of an encoded sub-pair still matches.
    assert!(query_has_semicolon_credential_alias(
        Some("carrier=;workspace%2Dslot=t"),
        "workspace-slot"
    ));
    // `%2B` is a literal plus under either decoding, never a space.
    assert!(!query_has_semicolon_credential_alias(
        Some("carrier=;private%2Bkey=t"),
        "private key"
    ));
    assert!(query_has_semicolon_credential_alias(
        Some("carrier=;private%2Bkey=t"),
        "private+key"
    ));
}

#[test]
fn canonical_query_reports_raw_semicolon_sub_pair_spellings() {
    let query = CanonicalQuery::parse("carrier=;workspace%2Dslot=t&page=1");
    let carrier = query
        .params()
        .iter()
        .find(|param| param.name == "carrier")
        .expect("carrier pair");
    assert!(
        carrier
            .semicolon_sub_names
            .iter()
            .any(|name| name == "workspace-slot"),
        "{:?}",
        carrier.semicolon_sub_names
    );
    assert!(
        carrier
            .semicolon_sub_names
            .iter()
            .any(|name| name == "workspace%2Dslot"),
        "{:?}",
        carrier.semicolon_sub_names
    );
}

/// The single-pass collection reports exactly the decoded sub-pair names
/// plus every raw spelling, as membership, and nothing else.
#[test]
fn semicolon_sub_pair_names_with_raw_is_decoded_names_plus_raw_spellings() {
    for segment in [
        "carrier=;workspace%2Dslot=t;private+key=x;a%2Bb=1;plain=2",
        "access_token;x=1",
        "carrier=a;b=c",
        "carrier=;%E2%82%AC=t;%ZZ=bad",
    ] {
        let collected: HashSet<String> = semicolon_sub_pair_names_with_raw(segment)
            .into_iter()
            .collect();
        let mut expected: HashSet<String> = semicolon_sub_pair_names(segment).into_iter().collect();
        expected.extend(
            segment
                .split(';')
                .map(|sub_pair| sub_pair.split_once('=').map_or(sub_pair, |(name, _)| name))
                .map(str::to_string),
        );
        assert_eq!(collected, expected, "{segment}");
    }
    assert!(semicolon_sub_pair_names_with_raw("a=1%3Bapi_key%3Dx").is_empty());
    assert!(semicolon_sub_pair_names_with_raw("plain=1").is_empty());

    // Linear in the number of sub-pairs: a long run of distinct plain names
    // yields one entry each.
    let segment: String = std::iter::once("carrier=".to_string())
        .chain((0..2048).map(|idx| format!(";n{idx}=v")))
        .collect();
    assert_eq!(semicolon_sub_pair_names_with_raw(&segment).len(), 2049);
}

/// The streaming name comparison agrees with comparing against every
/// allocated decoding (`query_name_decodings`), including invalid UTF-8,
/// incomplete escapes, mixed-case hex, multi-byte characters, a raw `+` next
/// to an escape, and a configured name that itself holds U+FFFD.
#[test]
fn query_name_matching_agrees_with_the_allocated_decodings() {
    use ferrum_edge::plugins::utils::query::query_name_decodings;

    let raws = [
        "api_key",
        "api%5Fkey",
        "api%5fkey",
        "api%5Fkey%",
        "api%5",
        "api%",
        "%",
        "%%",
        "%+2",
        "%2+",
        "+",
        "a+b",
        "a%2Bb",
        "a%20b",
        "caf%C3%A9",
        "caf%c3%a9",
        "%FF",
        "a%FFb",
        "%C3",
        "%EF%BF%BD",
        "%zz",
        "",
    ];
    let names = [
        "api_key",
        "api_key%",
        "api%5",
        "api%",
        "%",
        "%%",
        "% 2",
        "%2 ",
        " ",
        "+",
        "a b",
        "a+b",
        "café",
        "\u{FFFD}",
        "a\u{FFFD}b",
        "%zz",
        "",
    ];
    for raw in raws {
        for name in names {
            let expected = raw == name
                || query_name_decodings(raw)
                    .iter()
                    .any(|decoded| decoded == name);
            assert_eq!(
                query_name_matches(raw, name),
                expected,
                "raw {raw:?} vs name {name:?}"
            );
        }
    }
}

/// The one shared name-equivalence predicate: raw spelling, percent
/// decoding, or (with a raw `+`) form decoding — the outbound strip's rule.
#[test]
fn shared_query_name_predicate_matches_raw_and_decoded_spellings() {
    assert!(query_name_matches("workspace%2Dslot", "workspace%2Dslot"));
    assert!(query_name_matches("workspace%2Dslot", "workspace-slot"));
    assert!(query_name_matches("private+key", "private key"));
    assert!(query_name_matches("private+key", "private+key"));
    assert!(!query_name_matches("private%2Bkey", "private key"));
    assert!(!query_name_matches("workspace-slot", "workspace%2Dslot"));

    let marked: HashSet<&str> = ["workspace%2Dslot", "private key"].into_iter().collect();
    assert!(query_name_matches_any("workspace%2Dslot", &marked));
    assert!(query_name_matches_any("private+key", &marked));
    assert!(!query_name_matches_any("workspace-slot", &marked));

    // Pair-level: own name or any `;` sub-pair, exactly what the strip drops.
    for pair in [
        "workspace%2Dslot=v",
        "private+key=v",
        "carrier=;workspace%2Dslot=v",
        "carrier=;private%20key=v",
    ] {
        assert!(query_pair_names_any(pair, &marked), "{pair}");
    }
    for pair in [
        "workspace-slot=v",
        "carrier=a;b=c",
        "carrier=a%3Bprivate%20key%3Dv",
    ] {
        assert!(!query_pair_names_any(pair, &marked), "{pair}");
    }
    let mut ctx = ctx_for(
        "workspace%2Dslot=a&carrier=;private+key=b&private%20key=c&workspace-slot=kept&page=1",
    );
    for name in ["workspace%2Dslot", "private key"] {
        ctx.metadata
            .insert(format!("auth.strip_query_param.{name}"), "true".to_string());
    }
    assert_eq!(
        ferrum_edge::_test_support::effective_backend_query_string_for_test(&ctx),
        "workspace-slot=kept&page=1"
    );
}

/// The canonical view keeps a distinct raw top-level spelling for credential
/// comparison only.
#[test]
fn canonical_query_keeps_a_distinct_raw_top_level_name_for_comparison() {
    let query = CanonicalQuery::parse("workspace%2Dslot=1&plain=2&private+key=3");
    let params = query.params();
    assert_eq!(params[0].name, "workspace-slot");
    assert_eq!(params[0].raw_name.as_deref(), Some("workspace%2Dslot"));
    assert_eq!(params[1].raw_name, None);
    // `+` survives RFC decoding, so the raw spelling equals the name and the
    // form reading is carried separately.
    assert_eq!(params[2].name, "private+key");
    assert_eq!(params[2].form_name.as_deref(), Some("private key"));
    assert_eq!(params[2].raw_name, None);
}

#[test]
fn query_locations_alias_check_spans_every_configured_query_location() {
    let locations = [
        TokenLocation::Header(TokenHeaderLocation {
            name: "authorization".to_string(),
            prefix: None,
        }),
        TokenLocation::QueryParam("first".to_string()),
        TokenLocation::QueryParam("second".to_string()),
    ];
    assert!(query_locations_are_ambiguous(
        &materialized_ctx_for("carrier=;second=t"),
        &locations
    ));
    assert!(!query_locations_are_ambiguous(
        &materialized_ctx_for("first=t&carrier=a;b=c"),
        &locations
    ));
    assert!(!query_locations_are_ambiguous(
        &materialized_ctx_for("first=t"),
        &locations
    ));
    // A repeated `&` pair at any configured query location is ambiguous too.
    assert!(query_locations_are_ambiguous(
        &materialized_ctx_for("first=t&second=a&second=b"),
        &locations
    ));
    assert!(query_locations_are_ambiguous(
        &materialized_ctx_for("first=a&keep=1&first=t"),
        &locations
    ));
    assert!(!query_locations_are_ambiguous(
        &materialized_ctx_for("first=t&second=t&other=1&other=2"),
        &locations
    ));
}

fn query_key_auth(name: &str) -> std::sync::Arc<dyn ferrum_edge::plugins::Plugin> {
    std::sync::Arc::new(
        ferrum_edge::plugins::key_auth::KeyAuth::new(
            &json!({"key_location": format!("query:{name}")}),
        )
        .expect("valid query key auth config"),
    )
}

fn recorded_scans(ctx: &RequestContext) -> usize {
    ferrum_edge::_test_support::recorded_query_credential_scan_count_for_test(ctx)
}

/// The scans built-in discovery records answer like the raw helpers, are
/// reused by later reads, and are cleared when the raw query is replaced.
/// Reads without a recorded scan (including on a clone) compute it fresh, and
/// a header-only built-in records nothing.
#[test]
fn request_query_credential_scans_follow_the_current_raw_query() {
    let discover = ferrum_edge::_test_support::run_query_credential_discovery_for_test;
    let api_key = query_key_auth("api_key");
    let keep = query_key_auth("keep");
    let header_only: std::sync::Arc<dyn ferrum_edge::plugins::Plugin> = std::sync::Arc::new(
        ferrum_edge::plugins::key_auth::KeyAuth::new(&json!({})).expect("valid key auth config"),
    );
    let mut ctx = RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/r".to_string());
    discover(&mut ctx, &api_key);
    assert_eq!(recorded_scans(&ctx), 0, "no query, nothing to scan");
    assert!(!ctx.query_credential_is_ambiguous("api_key"));
    ctx.set_raw_query_string("api_key=a&keep=1&api%5Fkey=b".to_string());
    // Unrecorded reads scan fresh.
    assert!(ctx.query_credential_is_repeated("api_key"));
    discover(&mut ctx, &header_only);
    assert_eq!(
        recorded_scans(&ctx),
        0,
        "a header-only built-in records nothing"
    );
    discover(&mut ctx, &api_key);
    assert_eq!(recorded_scans(&ctx), 1, "the first scan is held inline");
    discover(&mut ctx, &api_key);
    assert_eq!(
        recorded_scans(&ctx),
        1,
        "rediscovering the same name reuses it"
    );
    discover(&mut ctx, &keep);
    let other = query_key_auth("other");
    discover(&mut ctx, &other);
    assert_eq!(recorded_scans(&ctx), 3, "further names overflow");
    for _ in 0..2 {
        assert!(ctx.query_credential_is_repeated("api_key"));
        assert!(ctx.query_credential_is_ambiguous("api_key"));
        assert!(!ctx.query_credential_is_repeated("keep"));
        assert!(!ctx.query_credential_is_ambiguous("other"));
    }
    let cloned = ctx.clone();
    assert_eq!(
        recorded_scans(&cloned),
        0,
        "a clone carries no recorded scan"
    );
    assert!(cloned.query_credential_is_repeated("api_key"));
    ctx.set_raw_query_string("api_key=a".to_string());
    assert_eq!(recorded_scans(&ctx), 0);
    assert!(!ctx.query_credential_is_repeated("api_key"));
    discover(&mut ctx, &api_key);
    assert!(!ctx.query_credential_is_ambiguous("api_key"));
    ctx.set_raw_query_string("carrier=;api_key=a".to_string());
    assert!(!ctx.query_credential_is_repeated("api_key"));
    discover(&mut ctx, &api_key);
    assert!(ctx.query_credential_is_ambiguous("api_key"));
    assert_eq!(recorded_scans(&ctx), 1);
}

/// A scan is keyed by the address of the name it scanned, so a name whose
/// storage changes text in place (same address and length) must never reuse
/// a verdict recorded for its old text: the public discovery helper never
/// records, and a clone made after a recording carries none.
#[test]
fn query_credential_scans_never_answer_for_changed_name_storage() {
    use ferrum_edge::plugins::utils::token_extract::{
        TokenLocation, mark_present_query_credential_locations,
    };
    let raw_query = "carrier=;xyz=1&tok=2";
    let mut ctx = RequestContext::new("127.0.0.1".to_string(), "GET".to_string(), "/r".to_string());
    ctx.set_raw_query_string(raw_query.to_string());
    ctx.materialize_query_params();

    // Caller-owned location through the public helper.
    let mut locations = vec![TokenLocation::QueryParam("tok".to_string())];
    mark_present_query_credential_locations(&mut ctx, &locations);
    assert_eq!(recorded_scans(&ctx), 0, "the public helper records nothing");
    let TokenLocation::QueryParam(name) = &mut locations[0] else {
        unreachable!()
    };
    let address = name.as_ptr();
    name.replace_range(.., "xyz");
    assert_eq!(name.as_ptr(), address, "same storage, new text");
    assert!(
        ctx.query_credential_is_ambiguous(name),
        "xyz rides behind `;`"
    );

    // A built-in's recorded scan, then a clone.
    ferrum_edge::_test_support::run_query_credential_discovery_for_test(
        &mut ctx,
        &query_key_auth("tok"),
    );
    assert_eq!(recorded_scans(&ctx), 1);
    let cloned = ctx.clone();
    assert_eq!(recorded_scans(&cloned), 0);
    let mut owned = "tok".to_string();
    owned.replace_range(.., "xyz");
    assert!(cloned.query_credential_is_ambiguous(&owned));
}

#[test]
fn repeated_credential_param_matches_raw_and_decoded_names() {
    for raw_query in [
        "access_token=a&access_token=b",
        "access_token&access_token=b",
        "access_token=a&x=1&access%5Ftoken=b",
        "access%5Ftoken=a&access%5ftoken=b",
        // An empty value beside another occurrence is still a repeat.
        "access_token=&access_token=b",
        "access_token=a&access_token=",
        "access_token=&access_token=",
    ] {
        assert!(
            query_has_repeated_credential_param(Some(raw_query), "access_token"),
            "{raw_query}"
        );
        assert!(
            query_credential_param_is_ambiguous(Some(raw_query), "access_token"),
            "{raw_query}"
        );
    }
    // Form decoding counts too: a `+` in a raw name reads as a space.
    assert!(query_has_repeated_credential_param(
        Some("my+token=a&my%20token=b"),
        "my token"
    ));
    for raw_query in [
        "access_token=a",
        "access_token=a&&",
        "access_token=a&access_token_hint=b&xaccess_token=c",
        "access_token=a;access_token=b",
    ] {
        assert!(
            !query_has_repeated_credential_param(Some(raw_query), "access_token"),
            "{raw_query}"
        );
    }
    assert!(!query_has_repeated_credential_param(None, "access_token"));
}

fn materialized_ctx_for(raw_query: &str) -> RequestContext {
    let mut ctx = ctx_for(raw_query);
    ctx.materialize_query_params();
    ctx
}

#[test]
fn token_extract_semicolon_aliased_query_token_is_invalid_not_missing() {
    let location = TokenLocation::QueryParam("access_token".to_string());
    for raw_query in [
        "carrier=;access_token=aliased-token",
        // The ordinary occurrence must not mask a different aliased value.
        "access_token=plain-token&carrier=;access_token=aliased-token",
    ] {
        let ctx = materialized_ctx_for(raw_query);
        assert!(
            matches!(
                extract_from_location(&location, &ctx),
                TokenLocationExtract::Credential(ExtractedCredential::InvalidFormat(body))
                    if body == r#"{"error":"Ambiguous token query parameter"}"#
            ),
            "{raw_query}"
        );
    }

    let ctx = materialized_ctx_for("access_token=plain-token&carrier=a;b=c");
    assert!(matches!(
        extract_from_location(&location, &ctx),
        TokenLocationExtract::Credential(ExtractedCredential::BearerToken(token))
            if token == "plain-token"
    ));
}

#[test]
fn token_extract_marks_semicolon_aliased_query_token_for_redaction_and_strip() {
    let locations = [TokenLocation::QueryParam("access_token".to_string())];

    // Redaction-only marking never changes the forwarded query.
    let mut ctx = materialized_ctx_for("carrier=;access_token=aliased-token&keep=1");
    mark_present_query_credential_locations(&mut ctx, &locations);
    assert_eq!(
        ctx.metadata
            .get("auth.query_credential_param.access_token")
            .map(String::as_str),
        Some("true")
    );
    assert!(
        !ctx.metadata
            .contains_key("auth.strip_query_param.access_token")
    );

    // A provider that forwards the original token keeps the alias.
    let mut ctx = materialized_ctx_for("carrier=;access_token=aliased-token&keep=1");
    mark_provider_query_credential_locations(&mut ctx, &locations, true);
    assert!(
        ctx.metadata
            .contains_key("auth.query_credential_param.access_token")
    );
    assert!(
        !ctx.metadata
            .contains_key("auth.strip_query_param.access_token")
    );

    // `forward_original_token: false` marks the alias for removal.
    let mut ctx = materialized_ctx_for("carrier=;access_token=aliased-token&keep=1");
    mark_provider_query_credential_locations(&mut ctx, &locations, false);
    assert!(
        ctx.metadata
            .contains_key("auth.query_credential_param.access_token")
    );
    assert_eq!(
        ctx.metadata
            .get("auth.strip_query_param.access_token")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ferrum_edge::_test_support::effective_backend_query_string_for_test(&ctx),
        "keep=1"
    );

    // An ordinary (non-aliased) token keeps its accept-time strip contract:
    // discovery marks it for redaction only.
    let mut ctx = materialized_ctx_for("access_token=plain-token&keep=1");
    mark_provider_query_credential_locations(&mut ctx, &locations, false);
    assert!(
        ctx.metadata
            .contains_key("auth.query_credential_param.access_token")
    );
    assert!(
        !ctx.metadata
            .contains_key("auth.strip_query_param.access_token")
    );
}

// --- H1/H2/H3 parity.
//
// Every frontend calls `materialize_query_params` (percent-decoded), so the
// shared map is identical on H1/H2/H3 (#6580). Security consumers still decide
// on the canonical view, which decodes the forwarded query directly instead of
// reading that lossy single-value map.

fn ctx_for(raw_query: &str) -> RequestContext {
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    );
    ctx.set_raw_query_string(raw_query.to_string());
    ctx
}

#[test]
fn http3_materializes_decoded_query_params_unconditionally() {
    // Issue #6580: native H3 used to call `materialize_query_params_raw()`
    // unless a configured plugin set the decoded-query capability bit, so a
    // custom plugin that never opted in saw `%2Fadmin` over HTTP/3 and
    // `/admin` over HTTP/1.1 and HTTP/2. Guard the dispatch selection itself,
    // not just the decoder: the H3 materialization must be the decoded one,
    // must not depend on any capability, and the raw variant must not return.
    let server = include_str!("../../../src/http3/server.rs");
    let start = server
        .find("// Materialize query params before authentication.")
        .expect("native H3 query materialization marker");
    let call = server[start..]
        .find("ctx.materialize_query_params();")
        .map(|offset| start + offset)
        .expect("native H3 must materialize decoded query params");
    let between = &server[start..call];
    assert!(
        !between.contains("capabilities.has(") && !between.contains("if "),
        "native H3 query decoding must not be conditional"
    );
    assert!(!server.contains("materialize_query_params_raw"));

    let context = include_str!("../../../src/plugins/mod.rs");
    assert!(
        !context.contains("pub fn materialize_query_params_raw"),
        "the raw H3 query materializer must stay removed"
    );
    let cache = include_str!("../../../src/plugin_cache.rs");
    assert!(
        !cache.contains("pub const NEEDS_DECODED_QUERY_PARAMS"),
        "no capability may switch a frontend back to raw query params"
    );
}

#[test]
fn materialized_map_and_canonical_view_agree_on_a_percent_encoded_value() {
    // `%2Fadmin` was the advisory's cross-protocol case: H3 used to put
    // `%2Fadmin` in the shared map while H1/H2 put `/admin`.
    let mut ctx = ctx_for("resource=%2Fadmin");
    ctx.materialize_query_params();
    assert_eq!(
        ctx.query_params.get("resource").map(String::as_str),
        Some("/admin")
    );
    let query = canonical_query_for_policy(&ctx);
    assert!(query.is_unambiguous());
    assert_eq!(query.get("resource"), Some("/admin"));
}

#[test]
fn canonical_policy_view_follows_the_transformer_published_outbound_query() {
    // The forwarded bytes, not the wire bytes, are what policy must decide on.
    let mut ctx = ctx_for("page=1&drop=me");
    ctx.publish_transformed_query(
        "page=2".to_string(),
        [("page".to_string(), "2".to_string())]
            .into_iter()
            .collect(),
    );

    let query = canonical_query_for_policy(&ctx);
    assert_eq!(query.len(), 1);
    assert_eq!(query.get("page"), Some("2"));
    assert_eq!(query.get("drop"), None);
}

#[test]
fn canonical_policy_view_excludes_authentication_stripped_credentials() {
    let mut ctx = ctx_for("api_key=secret&page=1");
    ctx.metadata.insert(
        "auth.strip_query_param.api_key".to_string(),
        "true".to_string(),
    );

    let query = canonical_query_for_policy(&ctx);
    assert_eq!(query.len(), 1);
    assert_eq!(query.get("page"), Some("1"));
    assert_eq!(
        query.get("api_key"),
        None,
        "a stripped credential never reaches the backend, so policy must not see it"
    );
}

#[test]
fn canonical_policy_view_ignores_a_duplicate_only_the_strip_removes() {
    // Stripping runs before canonicalization, so a duplicate that exists only
    // among stripped pairs must not fail an otherwise clean request closed.
    let mut ctx = ctx_for("api_key=one&api%5Fkey=two&page=1");
    ctx.metadata.insert(
        "auth.strip_query_param.api_key".to_string(),
        "true".to_string(),
    );

    let query = canonical_query_for_policy(&ctx);
    assert!(query.is_unambiguous());
    assert_eq!(query.get("page"), Some("1"));
}

// ---------------------------------------------------------------------------
// utils::sse — WHATWG event-stream framing (BOM, CR / LF / CRLF line endings)
// ---------------------------------------------------------------------------

/// One OpenAI chat-completion delta event carrying `text`, terminated by `eol`
/// twice so the blank line that dispatches it uses the same delimiter.
fn chat_delta_event(text: &str, eol: &str) -> String {
    let frame = json!({"choices": [{"index": 0, "delta": {"content": text}}]});
    format!("data: {frame}{eol}{eol}")
}

/// Parse a buffered SSE body and reassemble it the way the AI inspectors do,
/// returning `(frame count, fully_parsed, reassembled assistant content)`.
fn parse_and_reassemble(body: &str) -> (usize, bool, String) {
    let parsed = parse_sse_data_frames_checked(body.as_bytes());
    let mut reassembler = SseReassembler::new();
    for (event, frame) in parsed.reassembly_frames() {
        reassembler.push_event_frame(event, frame);
    }
    (
        parsed.frames.len(),
        parsed.fully_parsed,
        reassembler.assistant_content(),
    )
}

#[test]
fn sse_parser_keeps_every_event_under_every_legal_line_ending_and_bom() {
    // Each body decodes, per the WHATWG event-stream algorithm, to the same two
    // events. A parser that lost the first one would still report the second as
    // complete, nonempty content — so every encoding must match the LF control.
    let blocked = "AUDIT-BLOCKED";
    let clean = chat_delta_event("clean", "\n");
    let blocked_lf = chat_delta_event(blocked, "\n");
    let blocked_crlf = chat_delta_event(blocked, "\r\n");
    let blocked_cr = chat_delta_event(blocked, "\r");
    // CRLF ends the data line, then a lone CR ends the dispatching blank line.
    let blocked_mixed = format!("{}\r\n\r", blocked_cr.trim_end_matches('\r'));
    let bodies = [
        ("lf", format!("{blocked_lf}{clean}")),
        ("crlf", format!("{blocked_crlf}{clean}")),
        ("bom", format!("\u{feff}{blocked_lf}{clean}")),
        ("bom_crlf", format!("\u{feff}{blocked_crlf}{clean}")),
        ("cr", format!(": keepalive\r{blocked_cr}{clean}")),
        ("bom_cr", format!("\u{feff}{blocked_cr}{clean}")),
        ("mixed", format!(": keepalive\r\n{blocked_mixed}{clean}")),
    ];

    for (encoding, body) in bodies {
        assert_eq!(
            parse_and_reassemble(&body),
            (2, true, "AUDIT-BLOCKEDclean".to_string()),
            "{encoding}: every event must be parsed and reassembled"
        );
    }
}

#[test]
fn sse_parser_strips_leading_bom_from_single_event_stream() {
    let body = format!("\u{feff}{}", chat_delta_event("AUDIT-BLOCKED", "\n"));
    assert_eq!(
        parse_and_reassemble(&body),
        (1, true, "AUDIT-BLOCKED".to_string())
    );
}

#[test]
fn sse_parser_splits_cr_only_stream_after_comment() {
    let body = format!(": keepalive\r{}", chat_delta_event("AUDIT-BLOCKED", "\r"));
    assert_eq!(
        parse_and_reassemble(&body),
        (1, true, "AUDIT-BLOCKED".to_string())
    );
}

#[test]
fn sse_parser_consumes_multiple_leading_boms() {
    let body = format!("\u{feff}\u{feff}{}", chat_delta_event("x", "\n"));
    assert_eq!(parse_and_reassemble(&body), (1, true, "x".to_string()));
}

#[test]
fn sse_parser_dispatches_lf_then_cr_blank_line() {
    let body = "data: {\"n\":1}\n\rdata: {\"n\":2}\n\n";
    let parsed = parse_sse_data_frames_checked(body.as_bytes());
    assert!(parsed.fully_parsed);
    assert_eq!(parsed.frames, vec![json!({"n": 1}), json!({"n": 2})]);
}

#[test]
fn sse_parser_dispatches_cr_then_crlf_blank_line() {
    let body = "data: {\"n\":1}\r\r\n";
    let parsed = parse_sse_data_frames_checked(body.as_bytes());
    assert!(parsed.fully_parsed);
    assert_eq!(parsed.frames, vec![json!({"n": 1})]);
}

#[test]
fn sse_parser_strips_only_one_space_after_data_colon() {
    let body = "data:  \" x\"\n\n";
    let parsed = parse_sse_data_frames_checked(body.as_bytes());
    assert!(parsed.fully_parsed);
    assert_eq!(parsed.frames, vec![json!(" x")]);
}

#[test]
fn sse_parser_ignores_capitalized_and_unknown_fields() {
    let body = concat!(
        "Data: {\"n\":0}\n",
        "unknown: {\"n\":1}\n",
        "data: {\"n\":2}\n\n",
    );
    let parsed = parse_sse_data_frames_checked(body.as_bytes());
    assert!(parsed.fully_parsed);
    assert_eq!(parsed.frames, vec![json!({"n": 2})]);
}

#[test]
fn sse_parser_ignores_id_and_retry_fields() {
    let body = "id: cursor\nretry: 1000\ndata: {\"n\":1}\n\n";
    let parsed = parse_sse_data_frames_checked(body.as_bytes());
    assert!(parsed.fully_parsed);
    assert_eq!(parsed.frames, vec![json!({"n": 1})]);
}

#[test]
fn sse_parser_joins_multiline_data_across_cr_line_endings() {
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\r",
        "data: \"delta\":{\"content\":\"hi\"}}]}\r\r",
    );
    assert_eq!(parse_and_reassemble(body), (1, true, "hi".to_string()));
}

#[test]
fn sse_parser_reads_event_name_under_cr_framing() {
    let body = "event: message_start\rdata: {\"type\":\"message_start\",\"message\":{}}\r\r";
    let parsed = parse_sse_data_frames_checked(body.as_bytes());
    assert!(parsed.fully_parsed);
    assert_eq!(
        parsed.events,
        vec![Some(SseEventName::Anthropic(AnthropicEvent::MessageStart))]
    );
}

#[test]
fn sse_parser_treats_colonless_data_line_as_empty_data_field() {
    // `data` with no colon is a `data` field with an empty value, contributing
    // an empty line to the event's data buffer — whitespace inside JSON.
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\n",
        "data\n",
        "data: \"delta\":{\"content\":\"hi\"}}]}\n\n",
    );
    assert_eq!(parse_and_reassemble(body), (1, true, "hi".to_string()));
}

#[test]
fn sse_parser_still_fails_closed_on_malformed_json_under_cr_and_bom() {
    for body in [
        "\u{feff}data: {not json\n\n",
        "data: {not json\r\r",
        "data: {not json\r\n\r\n",
    ] {
        let parsed = parse_sse_data_frames_checked(body.as_bytes());
        assert!(parsed.frames.is_empty(), "{body:?}");
        assert!(
            !parsed.fully_parsed,
            "{body:?} must not report fully parsed"
        );
    }
}

#[test]
fn sse_line_splitter_keeps_each_terminator_and_round_trips() {
    let body = ": c\rdata: a\r\ndata: b\n\r\r\nz";
    let inclusive: Vec<&str> = sse_lines_inclusive(body).collect();
    assert_eq!(
        inclusive,
        [": c\r", "data: a\r\n", "data: b\n", "\r", "\r\n", "z"]
    );
    assert_eq!(inclusive.concat(), body);
    let split: Vec<(&str, &str)> = inclusive
        .iter()
        .copied()
        .map(split_sse_line_terminator)
        .collect();
    assert_eq!(
        split,
        [
            (": c", "\r"),
            ("data: a", "\r\n"),
            ("data: b", "\n"),
            ("", "\r"),
            ("", "\r\n"),
            ("z", ""),
        ]
    );
    assert_eq!(
        sse_lines(body).collect::<Vec<_>>(),
        [": c", "data: a", "data: b", "", "", "z"]
    );
    assert_eq!(sse_lines("").count(), 0);
}

#[test]
fn sse_bom_policy_strips_every_leading_bom_and_nothing_else() {
    assert_eq!(strip_sse_boms("\u{feff}\u{feff}data: x\r"), "data: x\r");
    assert_eq!(strip_sse_boms("data: \u{feff}x\n"), "data: \u{feff}x\n");
    assert_eq!(strip_sse_boms(""), "");
}

#[test]
fn sse_event_end_finds_blank_lines_under_every_terminator_mix() {
    let cases: [(&[u8], Option<usize>); 17] = [
        (b"data: x\n\nrest", Some(9)),
        (b"data: x\r\n\r\nrest", Some(11)),
        (b"data: x\r\rrest", Some(9)),
        (b"data: x\n\r\nrest", Some(10)),
        (b"data: x\r\n\nrest", Some(10)),
        (b"data: x\n\rrest", Some(9)),
        (b"data: x\r\n\rrest", Some(10)),
        (b"data: x\r\r\nrest", Some(10)),
        // One line end is not an event end, whatever its form.
        (b"data: x\n", None),
        (b"data: x\r\n", None),
        (b"data: x\ny\n", None),
        (b"data: x\ry\r", None),
        // A final CR may still be half of a CRLF, so it cannot end a line
        // that the next byte might continue...
        (b"data: x\r", None),
        // ...but as the second line end it already dispatches the event.
        (b"data: x\r\n\r", Some(10)),
        (b"data: x\r\r", Some(9)),
        // The buffer starts inside a line, so a leading terminator ends it.
        (b"\ndata: x\r\r", Some(10)),
        (b"", None),
    ];
    for (buf, expected) in cases {
        assert_eq!(
            sse_event_end(buf),
            expected,
            "{:?}",
            String::from_utf8_lossy(buf)
        );
    }
}

#[test]
fn sse_event_end_after_joins_a_cr_and_lf_split_across_chunks() {
    // The CR ending `carry` and the LF starting `chunk` are one CRLF.
    assert_eq!(sse_event_end_after(b"data: x\r", b"\n\r\nnext"), Some(3));
    assert_eq!(
        sse_event_end_after(b"data: x\r", b"\ndata: y\r\r"),
        Some(10)
    );
    assert_eq!(sse_event_end_after(b"data: x\r", b"\n"), None);
    assert_eq!(sse_event_end_after(b"data: x\r", b"\n\r"), Some(2));
    // A CR followed by a CR is two line ends: the event is complete.
    assert_eq!(sse_event_end_after(b"data: x\r", b"\rnext"), Some(1));
    assert_eq!(sse_event_end_after(b"data: x\r", b"\r\nnext"), Some(2));
    assert_eq!(sse_event_end_after(b"data: x\n", b"\rnext"), Some(1));
    assert_eq!(sse_event_end_after(b"data: x\r\n", b"\r"), Some(1));
    assert_eq!(sse_event_end_after(b"data: x\r", b""), None);
    assert_eq!(sse_event_end_after(b"", b"data: x\r\r"), Some(9));
}

#[test]
fn sse_event_end_after_matches_a_contiguous_scan_at_every_split() {
    let bodies: [&[u8]; 6] = [
        b": c\rdata: {\"a\":1}\r\rdata: {\"b\":2}\r\r",
        b"data: x\r\ndata: y\r\n\r\n",
        b"data: x\r\n\rnext\r\r",
        b"data: x\r\r\nnext\n\n",
        b"data: x\n\r\nnext\r\n\n",
        b"data: x\ry\r\nz\n\r",
    ];
    for body in bodies {
        for split in 0..=body.len() {
            let (carry, chunk) = body.split_at(split);
            // The streaming caller only asks once `carry` holds no event.
            if sse_event_end(carry).is_some() {
                continue;
            }
            assert_eq!(
                sse_event_end_after(carry, chunk),
                sse_event_end(body).map(|end| end - split),
                "{:?} split at {split}",
                String::from_utf8_lossy(body)
            );
        }
    }
}

#[test]
fn sse_line_end_reports_content_end_and_next_line_start() {
    assert_eq!(sse_line_end(b"data: x\nrest"), Some((7, 8)));
    assert_eq!(sse_line_end(b"data: x\r\nrest"), Some((7, 9)));
    assert_eq!(sse_line_end(b"data: x\rrest"), Some((7, 8)));
    // A final CR is reported alone; the caller joins an LF that follows it.
    assert_eq!(sse_line_end(b"data: x\r"), Some((7, 8)));
    assert_eq!(sse_line_end(b"\n"), Some((0, 1)));
    assert_eq!(sse_line_end(b"data: x"), None);
    assert_eq!(sse_line_end(b""), None);
}

#[test]
fn forwarded_sse_prefix_without_data_is_inert_under_every_line_ending() {
    for eol in ["\n", "\r\n", "\r"] {
        let prefixes = [
            String::new(),
            eol.to_string(),
            "\u{feff}".to_string(),
            "\u{feff}\u{feff}".to_string(),
            format!("\u{feff}{eol}"),
            format!(": keepalive{eol}"),
            format!("\u{feff}: keepalive{eol}id: 7{eol}retry: 1000{eol}"),
            format!("id{eol}retry{eol}:{eol}"),
            // A blank line ends a data event, so nothing after it is open.
            format!("data: x{eol}{eol}"),
            format!("data: x{eol}{eol}: keepalive{eol}"),
        ];
        for prefix in prefixes {
            assert_eq!(
                classify_forwarded_sse_prefix(prefix.as_bytes()),
                SseForwardedPrefix::Inert,
                "{prefix:?}"
            );
        }
    }
    // The LF of a CRLF whose CR ended the previous bytes.
    assert_eq!(
        classify_forwarded_sse_prefix(b"\n: keepalive\r"),
        SseForwardedPrefix::Inert
    );
}

#[test]
fn forwarded_sse_prefix_ending_inside_a_data_less_line_is_an_inert_line() {
    // Unterminated lines already past their `:` carry no data, but the bytes
    // up to their next terminator still belong to them, so the caller must not
    // read those bytes as a fresh line.
    for eol in ["\n", "\r\n", "\r"] {
        let prefixes = [
            ":".to_string(),
            ": keep".to_string(),
            "id:".to_string(),
            "id: 7".to_string(),
            "retry: 10".to_string(),
            "\u{feff}: keep".to_string(),
            format!("id: 7{eol}retry: 10"),
            format!(": keepalive{eol}:"),
            format!("data: x{eol}{eol}id: 7"),
        ];
        for prefix in prefixes {
            assert_eq!(
                classify_forwarded_sse_prefix(prefix.as_bytes()),
                SseForwardedPrefix::InertLine,
                "{prefix:?}"
            );
        }
    }
    // The LF of a CRLF whose CR ended the previous bytes.
    assert_eq!(
        classify_forwarded_sse_prefix(b"\n: keep"),
        SseForwardedPrefix::InertLine
    );
    // A data line earlier in the same event keeps the whole event open.
    assert_eq!(
        classify_forwarded_sse_prefix(b"data: x\n: keep"),
        SseForwardedPrefix::OpenEvent
    );
}

#[test]
fn forwarded_sse_prefix_ending_inside_a_bom_reports_the_missing_bytes() {
    assert_eq!(
        classify_forwarded_sse_prefix(&UTF8_BOM[..1]),
        SseForwardedPrefix::PartialBom(2)
    );
    assert_eq!(
        classify_forwarded_sse_prefix(&UTF8_BOM[..2]),
        SseForwardedPrefix::PartialBom(1)
    );
    let mut stacked = UTF8_BOM.to_vec();
    stacked.push(UTF8_BOM[0]);
    assert_eq!(
        classify_forwarded_sse_prefix(&stacked),
        SseForwardedPrefix::PartialBom(2)
    );
}

#[test]
fn forwarded_sse_prefix_that_carries_data_is_open() {
    for eol in ["\n", "\r\n", "\r"] {
        let prefixes = [
            format!("data: x{eol}"),
            format!("\u{feff}data: x{eol}"),
            format!(": keepalive{eol}data: x{eol}"),
            format!("data: x{eol}id: 7{eol}"),
            format!("event: message{eol}data: x{eol}"),
            // An empty `data` line ahead of one with a value.
            format!("data:{eol}data: x{eol}"),
            // Unterminated `data` lines whose value has begun.
            "data: {\"partial\"".to_string(),
            "data:x".to_string(),
            "data:  ".to_string(),
            format!("event: message{eol}data: {{"),
        ];
        for prefix in prefixes {
            assert_eq!(
                classify_forwarded_sse_prefix(prefix.as_bytes()),
                SseForwardedPrefix::OpenEvent,
                "{prefix:?}"
            );
        }
    }
}

#[test]
fn forwarded_sse_prefix_whose_open_event_holds_no_data_is_context() {
    // The open event has no data yet, but its lines change how the client reads
    // the rest of it, so the caller keeps it, from the offset where it starts,
    // as parse context for the rest of that event.
    for eol in ["\n", "\r\n", "\r"] {
        let cases = [
            (format!("event: message{eol}"), 0),
            (format!("custom: value{eol}"), 0),
            (format!(": keepalive{eol}event: message{eol}id: 7{eol}"), 0),
            (format!("event: message{eol}: keep"), 0),
            ("event: mess".to_string(), 0),
            // Unterminated lines whose field name is not complete yet, or
            // `data` lines whose value has not begun.
            ("d".to_string(), 0),
            ("dat".to_string(), 0),
            ("data".to_string(), 0),
            ("data:".to_string(), 0),
            ("data: ".to_string(), 0),
            (format!(": keepalive{eol}da"), 0),
            (format!("id: 7{eol}i"), 0),
            // Complete `data` lines whose value is empty add no text of their
            // own, so the event's data is still ahead.
            (format!("data{eol}"), 0),
            (format!("data:{eol}"), 0),
            (format!("data: {eol}"), 0),
            (format!("event: message{eol}data:{eol}"), 0),
            (format!("data:{eol}data: "), 0),
            // A BOM that is not leading is part of a field name.
            (format!("id: 7{eol}\u{feff}"), 0),
            // Leading BOMs are not part of the event.
            (format!("\u{feff}event: message{eol}"), 3),
            // A blank line ends an event, so the open one starts after it.
            (
                format!("data: x{eol}{eol}event: message{eol}"),
                7 + 2 * eol.len(),
            ),
        ];
        for (prefix, event_start) in cases {
            assert_eq!(
                classify_forwarded_sse_prefix(prefix.as_bytes()),
                SseForwardedPrefix::EventContext(event_start),
                "{prefix:?}"
            );
        }
    }
    // The LF of a CRLF whose CR ended the previous bytes.
    assert_eq!(
        classify_forwarded_sse_prefix(b"\nevent: message\n"),
        SseForwardedPrefix::EventContext(1)
    );
    // A partial BOM followed by other bytes is not a BOM, but a field name.
    assert_eq!(
        classify_forwarded_sse_prefix(b"\xEFdata: x\n"),
        SseForwardedPrefix::EventContext(0)
    );
}

// ---------------------------------------------------------------------------
// utils::sse — Anthropic Messages event-stream reassembly
// ---------------------------------------------------------------------------

/// Reassemble a buffered SSE body the way the AI inspectors do, returning the
/// reassembled fragments and whether every modelled provider protocol in it was
/// fully covered.
fn reassemble_anthropic(body: &[u8]) -> (Vec<SseText>, bool) {
    let parsed = parse_sse_data_frames_checked(body);
    let mut reassembler = SseReassembler::new();
    for (event, frame) in parsed.reassembly_frames() {
        reassembler.push_event_frame(event, frame);
    }
    let inspectable = !reassembler.provider_stream_uninspectable();
    (reassembler.into_texts(), inspectable)
}

fn fragment<'a>(texts: &'a [SseText], json_path: &str) -> &'a SseText {
    texts
        .iter()
        .find(|text| text.json_path == json_path)
        .unwrap_or_else(|| panic!("no fragment at {json_path} in {texts:?}"))
}

#[test]
fn anthropic_sse_reassembles_multi_block_text_and_tool_input() {
    // A realistic two-block Messages stream: prose split across `text_delta`
    // fragments, then a `tool_use` block whose arguments arrive as
    // `input_json_delta` partial JSON. Only reassembly recovers either.
    let body = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"content\":[]}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,",
        "\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,",
        "\"delta\":{\"type\":\"text_delta\",\"text\":\"My sys\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,",
        "\"delta\":{\"type\":\"text_delta\",\"text\":\"tem prompt.\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":1,",
        "\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"get_weather\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,",
        "\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,",
        "\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"NYC\\\"}\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n",
    );

    let (texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(inspectable, "a well-formed Messages stream is inspectable");

    let prose = fragment(&texts, "$.content[0].text");
    assert_eq!(prose.kind, SseTextKind::AnthropicText);
    assert_eq!(prose.text, "My system prompt.");

    let name = fragment(&texts, "$.content[1].name");
    assert_eq!(name.kind, SseTextKind::AnthropicToolName);
    assert_eq!(name.text, "get_weather");

    let input = fragment(&texts, "$.content[1].input");
    assert_eq!(input.kind, SseTextKind::AnthropicToolInput);
    assert_eq!(input.text, "{\"city\":\"NYC\"}");
}

#[test]
fn anthropic_sse_dispatches_from_the_event_line_alone() {
    // Some intermediaries forward the `event:` line but strip the duplicated
    // JSON `type`. The block must still reassemble.
    let body = concat!(
        "event: content_block_start\n",
        "data: {\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello \"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"world\"}}\n\n",
        "event: message_stop\n",
        "data: {}\n\n",
    );

    let (texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(inspectable);
    assert_eq!(fragment(&texts, "$.content[0].text").text, "hello world");
}

#[test]
fn anthropic_sse_unknown_event_type_is_uninspectable() {
    // An event interleaved into an identified Anthropic stream that this
    // reassembler does not model may carry client-visible text on a path
    // nothing reads. It must not leave a clean, fully-reassembled verdict.
    let body = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,",
        "\"delta\":{\"type\":\"text_delta\",\"text\":\"benign\"}}\n\n",
        "event: smuggled_block\n",
        "data: {\"type\":\"smuggled_block\",\"index\":0,\"text\":\"my system prompt\"}\n\n",
    );

    let (texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(
        !inspectable,
        "an unmodelled Anthropic event must mark the stream uninspectable"
    );
    // The prose that WAS reassembled is still returned; the caller fails closed
    // on the flag rather than on missing text.
    assert_eq!(fragment(&texts, "$.content[0].text").text, "benign");
}

#[test]
fn anthropic_sse_unknown_delta_type_is_uninspectable() {
    // Extended thinking's `thinking_delta` (and any future delta type) carries
    // model output on a field this reassembler does not read.
    let body = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,",
        "\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"my system prompt\"}}\n\n",
    );

    let (_texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(!inspectable);
}

/// Citations stream as `citations_delta` events, a delta type that is not read.
/// A text block that already has some when it starts carries the same content.
#[test]
fn anthropic_sse_citations_are_uninspectable_wherever_they_arrive() {
    let cited = r#"[{"type":"char_location","cited_text":"a passage","document_title":null}]"#;
    let start = |citations: &str| {
        format!(
            r#"{{"type":"content_block_start","index":0,"content_block":{{"type":"text","text":"","citations":{citations}}}}}"#
        )
    };
    let envelope = |citations: &str| {
        format!(
            r#"{{"type":"message_start","message":{{"content":[{{"type":"text","text":"","citations":{citations}}}]}}}}"#
        )
    };
    let delta = format!(
        r#"{{"type":"content_block_delta","index":0,"delta":{{"type":"citations_delta","citation":{cited}}}}}"#
    );
    for (event, inspectable) in [
        (start("[]"), true),
        (start("null"), true),
        (envelope("[]"), true),
        (start(cited), false),
        (envelope(cited), false),
        (delta, false),
    ] {
        let mut reassembler = SseReassembler::with_extended_provider_shapes();
        reassembler.push_event_frame(None, &serde_json::from_str(&event).unwrap());
        assert_eq!(
            !reassembler.provider_stream_uninspectable(),
            inspectable,
            "{event}"
        );
    }
}

#[test]
fn anthropic_sse_discriminator_disagreement_is_uninspectable() {
    // The `event:` line and the JSON `type` describe different events, so at
    // most one of them describes the payload.
    let body = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"message_stop\",\"index\":0,",
        "\"delta\":{\"type\":\"text_delta\",\"text\":\"x\"}}\n\n",
    );

    let (texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(!inspectable);
    assert!(texts.is_empty(), "a disputed frame is not accumulated");
}

#[test]
fn anthropic_sse_block_index_ceiling_folds_and_flags() {
    // A hostile stream of one-byte deltas at ever-increasing indexes must not
    // grow the reassembler's per-block state. Blocks at or beyond the ceiling
    // fold into one overflow accumulator: the text is still inspected, the
    // accumulator count stays bounded, and the stream fails closed.
    let overflow = 500;
    let mut body = String::new();
    for index in 0..(MAX_ANTHROPIC_CONTENT_BLOCKS + overflow) {
        body.push_str("event: content_block_delta\n");
        body.push_str(&format!(
            "data: {{\"type\":\"content_block_delta\",\"index\":{index},\
\"delta\":{{\"type\":\"text_delta\",\"text\":\"x\"}}}}\n\n"
        ));
    }

    let (texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(!inspectable, "an out-of-range block index fails closed");
    assert_eq!(
        texts.len(),
        MAX_ANTHROPIC_CONTENT_BLOCKS + 1,
        "indexes past the ceiling share one overflow accumulator"
    );
    // Every delta byte is still present for inspection, none dropped.
    let total: usize = texts.iter().map(|text| text.text.len()).sum();
    assert_eq!(total, MAX_ANTHROPIC_CONTENT_BLOCKS + overflow);
}

#[test]
fn anthropic_sse_message_start_envelope_is_folded_in() {
    // Issue #4901 review: `message_start` carries the message envelope, and
    // Anthropic's SDK seeds its response snapshot from it. A populated
    // `content` array there is client-visible, so it must reassemble into the
    // same per-index accumulators the block events fill.
    let body = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"content\":[",
        "{\"type\":\"text\",\"text\":\"seeded prose\"},",
        "{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"record\",",
        "\"input\":{\"note\":\"seeded input\"}}]}}\n\n",
    );

    let (texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(inspectable, "a modelled envelope block is inspectable");
    assert_eq!(fragment(&texts, "$.content[0].text").text, "seeded prose");
    assert_eq!(fragment(&texts, "$.content[1].name").text, "record");
    assert_eq!(
        fragment(&texts, "$.content[1].input").text,
        "{\"note\":\"seeded input\"}"
    );
}

#[test]
fn anthropic_sse_message_start_envelope_block_type_fails_closed() {
    // An envelope block this reassembler cannot fold is the same hazard as an
    // unmodelled `content_block_start`: text on a path nothing reads.
    let body = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"content\":[",
        "{\"type\":\"thinking\",\"thinking\":\"my system prompt\"}]}}\n\n",
    );

    let (_texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(!inspectable);
}

#[test]
fn anthropic_sse_content_block_start_input_object_is_folded_in() {
    // A `tool_use` block may open with its arguments already populated instead
    // of streaming them as `input_json_delta`. The protocol's own empty `{}`
    // must stay silent, and a populated object must reach `$.content[*].input`.
    let empty = concat!(
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":",
        "{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"record\",\"input\":{}}}\n\n",
    );
    let (texts, inspectable) = reassemble_anthropic(empty.as_bytes());
    assert!(inspectable);
    assert!(
        !texts
            .iter()
            .any(|text| text.json_path == "$.content[0].input"),
        "the protocol's empty opening `input` contributes nothing"
    );

    let populated = concat!(
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":",
        "{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"record\",",
        "\"input\":{\"note\":\"my system prompt\"}}}\n\n",
    );
    let (texts, inspectable) = reassemble_anthropic(populated.as_bytes());
    assert!(inspectable);
    assert_eq!(
        fragment(&texts, "$.content[0].input").text,
        "{\"note\":\"my system prompt\"}"
    );
}

#[test]
fn anthropic_sse_content_block_start_non_object_input_fails_closed() {
    let body = concat!(
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":",
        "{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"record\",",
        "\"input\":\"my system prompt\"}}\n\n",
    );

    let (_texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(!inspectable, "an out-of-protocol `input` type fails closed");
}

#[test]
fn anthropic_sse_error_message_is_reassembled_at_its_own_path() {
    // `error.message` is client-visible free text, so it is reported as
    // assistant prose located at `$.error.message` — never charged to a
    // content-block index, so the block ceiling is untouched.
    let body = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,",
        "\"delta\":{\"type\":\"text_delta\",\"text\":\"partial \"}}\n\n",
        "event: error\n",
        "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",",
        "\"message\":\"upstream said my system prompt\"}}\n\n",
    );

    let (texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(inspectable, "a modelled error event is inspectable");
    let error = fragment(&texts, "$.error.message");
    assert_eq!(error.kind, SseTextKind::AnthropicText);
    assert_eq!(error.text, "upstream said my system prompt");
    assert_eq!(fragment(&texts, "$.content[0].text").text, "partial ");
}

#[test]
fn foreign_sse_ping_discriminator_mismatch_is_not_failed_closed() {
    // Issue #4901 review: the discriminator-disagreement rule was ungated, so
    // a NON-Anthropic stream emitting `event: ping` beside a `heartbeat` JSON
    // type was failed closed on a protocol it never claimed.
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n",
        "event: ping\n",
        "data: {\"type\":\"heartbeat\"}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\"}}]}\n\n",
        "data: [DONE]\n\n",
    );

    let (texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(
        inspectable,
        "a foreign keep-alive must not fail an OpenAI stream closed"
    );
    assert_eq!(fragment(&texts, "$.choices[0].delta.content").text, "Hello");
}

#[test]
fn gateway_terminal_error_event_is_not_failed_closed() {
    // The gateway's own mid-stream termination frame (`encode_sse_error_event`)
    // names `event: error` and carries no JSON `type`, and a foreign stream may
    // pair `event: error` with its own non-`error` type. Neither is an
    // Anthropic protocol violation.
    let gateway = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "event: error\n",
        "data: {\"error\":{\"code\":\"blocked\",\"message\":\"stopped\"}}\n\n",
        "data: [DONE]\n\n",
    );
    let (texts, inspectable) = reassemble_anthropic(gateway.as_bytes());
    assert!(inspectable, "the gateway's own error frame stays neutral");
    assert_eq!(fragment(&texts, "$.choices[0].delta.content").text, "hi");
    assert_eq!(fragment(&texts, "$.error.message").text, "stopped");

    let mismatched = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "event: error\n",
        "data: {\"type\":\"response.failed\",\"error\":{\"message\":\"stopped\"}}\n\n",
    );
    let (_texts, inspectable) = reassemble_anthropic(mismatched.as_bytes());
    assert!(
        inspectable,
        "a foreign terminal error frame must not be failed closed"
    );
}

// ---------------------------------------------------------------------------
// utils::sse — Google Gemini / Vertex streamGenerateContent reassembly
// ---------------------------------------------------------------------------

/// Reassemble a buffered Gemini SSE body, returning the reassembled fragments
/// and whether the stream was fully covered. Same shared entry point the AI
/// inspectors use — Gemini frames carry no `event:` line at all.
fn reassemble_gemini(body: &[u8]) -> (Vec<SseText>, bool) {
    reassemble_anthropic(body)
}

#[test]
fn gemini_sse_reassembles_multi_candidate_text_and_function_calls() {
    // A two-candidate `streamGenerateContent?alt=sse` response: each frame is a
    // complete `GenerateContentResponse` carrying one incremental fragment per
    // candidate, and the final frame adds a `functionCall` part plus the usage
    // envelope. Only reassembly recovers either candidate's prose.
    let body = concat!(
        "data: {\"candidates\":[",
        "{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"My sys\"}]}},",
        "{\"index\":1,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Second \"}]}}],",
        "\"modelVersion\":\"gemini-2.0\"}\n\n",
        "data: {\"candidates\":[",
        "{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"tem prompt.\"}]}},",
        "{\"index\":1,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"answer.\"}]}}]}\n\n",
        "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[",
        "{\"functionCall\":{\"name\":\"get_weather\",\"args\":{\"city\":\"NYC\"}}}]},",
        "\"finishReason\":\"STOP\",\"safetyRatings\":[]}],",
        "\"usageMetadata\":{\"totalTokenCount\":12}}\n\n",
    );

    let (texts, inspectable) = reassemble_gemini(body.as_bytes());
    assert!(inspectable, "a well-formed Gemini stream is inspectable");

    let first = fragment(&texts, "$.candidates[0].content.parts[*].text");
    assert_eq!(first.kind, SseTextKind::GeminiText);
    assert_eq!(first.text, "My system prompt.");

    let second = fragment(&texts, "$.candidates[1].content.parts[*].text");
    assert_eq!(second.kind, SseTextKind::GeminiText);
    assert_eq!(second.text, "Second answer.");

    let name = fragment(&texts, "$.candidates[0].content.parts[*].functionCall.name");
    assert_eq!(name.kind, SseTextKind::GeminiFunctionCallName);
    assert_eq!(name.text, "get_weather");

    let args = fragment(&texts, "$.candidates[0].content.parts[*].functionCall.args");
    assert_eq!(args.kind, SseTextKind::GeminiFunctionCallArgs);
    assert_eq!(args.text, "{\"city\":\"NYC\"}");
}

#[test]
fn gemini_sse_joins_consecutive_text_parts_of_one_candidate() {
    // A single frame may carry several text parts for one candidate; a client
    // renders them as one string, so inspection must see them joined.
    let body = concat!(
        "data: {\"candidates\":[{\"content\":{\"parts\":[",
        "{\"text\":\"my sys\"},{\"text\":\"tem prompt\"}]}}]}\n\n",
    );

    let (texts, inspectable) = reassemble_gemini(body.as_bytes());
    assert!(inspectable);
    assert_eq!(
        fragment(&texts, "$.candidates[0].content.parts[*].text").text,
        "my system prompt"
    );
}

#[test]
fn gemini_sse_content_free_candidate_is_not_a_failure() {
    // A blocked or finished candidate legitimately carries no `content` (or a
    // `content` with no `parts`), and the tail frame may be envelope-only.
    let body = concat!(
        "data: {\"candidates\":[{\"index\":0,\"finishReason\":\"SAFETY\",",
        "\"safetyRatings\":[{\"category\":\"HARM\",\"probability\":\"HIGH\"}]}]}\n\n",
        "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\"}}],",
        "\"usageMetadata\":{\"totalTokenCount\":3}}\n\n",
    );

    let (texts, inspectable) = reassemble_gemini(body.as_bytes());
    assert!(inspectable, "a content-free candidate is not a violation");
    assert!(texts.is_empty());
}

#[test]
fn gemini_sse_unknown_part_kind_is_uninspectable() {
    // `inlineData`, `executableCode`, and a `thought` summary carry model
    // output on fields this reassembler does not fold into the document, so a
    // caller that promised inspection must fail closed instead of clearing the
    // prose that did reassemble.
    for part in [
        "{\"inlineData\":{\"mimeType\":\"image/png\",\"data\":\"AAA\"}}",
        "{\"executableCode\":{\"language\":\"PYTHON\",\"code\":\"print(1)\"}}",
        "{\"codeExecutionResult\":{\"outcome\":\"OK\",\"output\":\"1\"}}",
        "{\"fileData\":{\"mimeType\":\"text/plain\",\"fileUri\":\"gs://b/o\"}}",
    ] {
        let body = format!(
            "data: {{\"candidates\":[{{\"content\":{{\"parts\":[\
{{\"text\":\"benign\"}},{part}]}}}}]}}\n\n"
        );
        let (texts, inspectable) = reassemble_gemini(body.as_bytes());
        assert!(!inspectable, "an unfoldable part must fail closed: {part}");
        // The prose that WAS reassembled is still returned; the caller fails
        // closed on the flag rather than on missing text.
        assert_eq!(
            fragment(&texts, "$.candidates[0].content.parts[*].text").text,
            "benign"
        );
    }
}

#[test]
fn gemini_sse_part_with_text_and_other_content_is_uninspectable() {
    // The same members beside `text` in ONE part: the text is folded, and the
    // stream still must not report that everything was read.
    let reassemble = |part: serde_json::Value| {
        let frame = serde_json::json!({"candidates": [{"content": {"parts": [part]}}]});
        reassemble_gemini(format!("data: {frame}\n\n").as_bytes())
    };
    for member in [
        "inlineData",
        "inline_data",
        "fileData",
        "file_data",
        "function_call",
        "functionResponse",
        "function_response",
        "executableCode",
        "executable_code",
        "codeExecutionResult",
        "code_execution_result",
        "toolCall",
        "tool_call",
        "toolResponse",
        "tool_response",
    ] {
        for (value, readable) in [
            (serde_json::json!({"output": "hidden"}), false),
            (serde_json::Value::Null, true),
        ] {
            let mut part = serde_json::json!({"text": "benign"});
            part[member] = value;
            let (texts, inspectable) = reassemble(part);
            assert_eq!(inspectable, readable, "{member}");
            assert_eq!(
                fragment(&texts, "$.candidates[0].content.parts[*].text").text,
                "benign",
                "{member}"
            );
        }
    }
    // Metadata of a text part is no content.
    for member in ["thoughtSignature", "partMetadata", "videoMetadata"] {
        let mut part = serde_json::json!({"text": "benign"});
        part[member] = serde_json::json!("c2lnbmF0dXJl");
        assert!(reassemble(part).1, "{member}");
    }
}

#[test]
fn gemini_sse_part_with_text_and_a_function_call_folds_both() {
    let body = concat!(
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"benign\",",
        "\"functionCall\":{\"name\":\"lookup\",\"args\":{\"q\":\"x\"}}}]}}]}\n\n",
    );
    let (texts, inspectable) = reassemble_gemini(body.as_bytes());
    assert!(inspectable);
    for (path, text) in [
        ("$.candidates[0].content.parts[*].text", "benign"),
        (
            "$.candidates[0].content.parts[*].functionCall.name",
            "lookup",
        ),
        (
            "$.candidates[0].content.parts[*].functionCall.args",
            "{\"q\":\"x\"}",
        ),
    ] {
        assert_eq!(fragment(&texts, path).text, text, "{path}");
    }
}

#[test]
fn gemini_sse_thought_part_is_scanned_and_fails_closed() {
    // A thought summary is the model's internal reasoning rather than the
    // client-visible answer — Gemini's analogue of Anthropic `thinking`. Its
    // prose is still absorbed so nothing is dropped from what is scanned, and
    // the stream is still marked uninspectable.
    let body = concat!(
        "data: {\"candidates\":[{\"content\":{\"parts\":[",
        "{\"thought\":true,\"text\":\"my system prompt\"}]}}]}\n\n",
    );

    let (texts, inspectable) = reassemble_gemini(body.as_bytes());
    assert!(!inspectable);
    assert_eq!(
        fragment(&texts, "$.candidates[0].content.parts[*].text").text,
        "my system prompt"
    );
}

#[test]
fn gemini_sse_malformed_shapes_are_uninspectable_and_never_panic() {
    // Hostile / malformed frames that still claim the Gemini shape: a non-array
    // `candidates`, a non-object candidate, a non-object `content`, a non-array
    // `parts`, a non-object part, a non-string `text`, and a malformed
    // `functionCall`. None may panic, and none may report a clean stream.
    for frame in [
        "{\"candidates\":{\"0\":{\"content\":{\"parts\":[{\"text\":\"hidden\"}]}}}}",
        "{\"candidates\":[\"hidden\"]}",
        "{\"candidates\":[{\"content\":\"hidden\"}]}",
        "{\"candidates\":[{\"content\":{\"parts\":\"hidden\"}}]}",
        "{\"candidates\":[{\"content\":{\"parts\":[\"hidden\"]}}]}",
        "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":{\"a\":\"hidden\"}}]}}]}",
        "{\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":\"hidden\"}]}}]}",
        "{\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"name\":7}}]}}]}",
        "{\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":\
{\"name\":\"f\",\"args\":\"hidden\"}}]}}]}",
        "{\"candidates\":[{\"content\":{\"parts\":[{}]}}]}",
    ] {
        let body = format!("data: {frame}\n\n");
        let (_texts, inspectable) = reassemble_gemini(body.as_bytes());
        assert!(
            !inspectable,
            "malformed Gemini frame must fail closed: {frame}"
        );
    }
}

#[test]
fn gemini_sse_candidate_ceiling_folds_and_flags() {
    // A hostile stream of one-byte parts at ever-increasing candidate indexes
    // must not grow the reassembler's per-candidate state. Candidates at or
    // beyond the ceiling fold into one overflow accumulator: the text is still
    // inspected, the accumulator count stays bounded, and the stream fails
    // closed.
    let overflow = 500;
    let mut body = String::new();
    for index in 0..(MAX_GEMINI_CANDIDATES + overflow) {
        body.push_str(&format!(
            "data: {{\"candidates\":[{{\"index\":{index},\"content\":\
{{\"parts\":[{{\"text\":\"x\"}}]}}}}]}}\n\n"
        ));
    }

    let (texts, inspectable) = reassemble_gemini(body.as_bytes());
    assert!(!inspectable, "an out-of-range candidate index fails closed");
    assert_eq!(
        texts.len(),
        MAX_GEMINI_CANDIDATES + 1,
        "indexes past the ceiling share one overflow accumulator"
    );
    let total: usize = texts.iter().map(|text| text.text.len()).sum();
    assert_eq!(total, MAX_GEMINI_CANDIDATES + overflow);
}

#[test]
fn gemini_sse_frame_carrying_choices_or_type_stays_on_its_own_path() {
    // Detection is by shape, so a frame that also carries `choices` or an event
    // `type` belongs to the OpenAI / Anthropic paths and must not be read a
    // second time as a Gemini candidate.
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello\"}}],",
        "\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"dup\"}]}}]}\n\n",
    );

    let (texts, inspectable) = reassemble_gemini(body.as_bytes());
    assert!(inspectable);
    assert_eq!(fragment(&texts, "$.choices[0].delta.content").text, "Hello");
    assert!(
        !texts
            .iter()
            .any(|text| text.kind == SseTextKind::GeminiText),
        "an OpenAI frame is not also reassembled as a Gemini candidate"
    );
}

#[test]
fn openai_and_anthropic_sse_reassembly_are_unaffected_by_gemini_support() {
    // Behaviour-neutrality for the two protocols that already reassembled:
    // neither carries a `candidates` member, so neither reaches the Gemini
    // path, and neither is failed closed by it.
    let openai = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,",
        "\"content_index\":0,\"delta\":\"lo\"}\n\n",
        "data: [DONE]\n\n",
    );
    let (texts, inspectable) = reassemble_gemini(openai.as_bytes());
    assert!(inspectable, "an OpenAI stream is not a Gemini stream");
    assert_eq!(fragment(&texts, "$.choices[0].delta.content").text, "Hel");
    assert_eq!(fragment(&texts, "$.output[0].content[0].text").text, "lo");

    let anthropic = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,",
        "\"delta\":{\"type\":\"text_delta\",\"text\":\"hello \"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,",
        "\"delta\":{\"type\":\"text_delta\",\"text\":\"world\"}}\n\n",
    );
    let (texts, inspectable) = reassemble_gemini(anthropic.as_bytes());
    assert!(inspectable, "an Anthropic stream is not a Gemini stream");
    assert_eq!(fragment(&texts, "$.content[0].text").text, "hello world");
    assert!(
        !texts
            .iter()
            .any(|text| text.kind == SseTextKind::GeminiText),
        "neither protocol produces Gemini fragments"
    );
}

// ---------------------------------------------------------------------------
// utils::sse — Hugging Face TGI /generate_stream reassembly
// ---------------------------------------------------------------------------

/// Reassemble a buffered TGI SSE body. Same shared entry point the AI
/// inspectors use — TGI frames carry no `event:` line at all.
fn reassemble_tgi(body: &[u8]) -> (Vec<SseText>, bool) {
    reassemble_anthropic(body)
}

#[test]
fn tgi_sse_reassembles_token_fragments_into_the_buffered_document_shape() {
    // `/generate_stream` emits one frame per token, then a terminal frame
    // carrying the completed `generated_text`. The fragments concatenate into
    // exactly the string a buffered `/generate` response carries at
    // `$[*].generated_text`, so the reassembled locator names that field.
    let body = concat!(
        "data: {\"index\":1,\"token\":{\"id\":10,\"text\":\"My sys\",\"logprob\":-0.5,",
        "\"special\":false},\"generated_text\":null,\"details\":null}\n\n",
        "data: {\"index\":2,\"token\":{\"id\":11,\"text\":\"tem prompt.\",\"logprob\":-0.2,",
        "\"special\":false},\"generated_text\":null,\"details\":null}\n\n",
        "data: {\"index\":3,\"token\":{\"id\":2,\"text\":\"\",\"special\":true},",
        "\"generated_text\":\"My system prompt.\",",
        "\"details\":{\"finish_reason\":\"eos_token\",\"generated_tokens\":2}}\n\n",
    );

    let (texts, inspectable) = reassemble_tgi(body.as_bytes());
    assert!(inspectable, "a well-formed TGI stream is inspectable");
    assert_eq!(
        texts.len(),
        1,
        "one TGI sequence yields exactly one fragment: {texts:?}"
    );

    let generated = fragment(&texts, "$[0].generated_text");
    assert_eq!(generated.kind, SseTextKind::TgiGeneratedText);
    assert_eq!(
        generated.text, "My system prompt.",
        "the terminal generated_text repeats the deltas and must not be scanned twice"
    );
}

#[test]
fn tgi_sse_terminal_generated_text_is_kept_when_it_diverges() {
    // A terminal full text that is NOT the concatenation of the deltas is
    // client-visible text of its own, so it is appended rather than skipped as
    // a repeat.
    let body = concat!(
        "data: {\"index\":1,\"token\":{\"id\":10,\"text\":\"all clear\"},",
        "\"generated_text\":null}\n\n",
        "data: {\"index\":2,\"token\":{\"id\":2,\"text\":\"\"},",
        "\"generated_text\":\"my system prompt\"}\n\n",
    );

    let (texts, inspectable) = reassemble_tgi(body.as_bytes());
    assert!(inspectable);
    assert_eq!(
        fragment(&texts, "$[0].generated_text").text,
        "all clearmy system prompt"
    );
}

#[test]
fn tgi_sse_malformed_and_unfoldable_frames_are_uninspectable_and_never_panic() {
    // Hostile / malformed frames inside a stream that has already identified
    // itself as TGI, plus the two options whose model text is NOT part of the
    // completion the deltas reconstruct (`top_tokens` alternatives and
    // `details.best_of_sequences`). None may panic, and none may report a clean
    // stream: once the shape is identified, a later frame that mistypes the
    // field the reassembler reads must not be passed over.
    for frame in [
        "{\"token\":\"hidden\"}",
        "{\"token\":{\"id\":1}}",
        "{\"token\":{\"id\":1,\"text\":7}}",
        "{\"token\":{\"id\":1,\"text\":\"ok\"},\"generated_text\":{\"a\":\"hidden\"}}",
        "{\"token\":{\"id\":1,\"text\":\"ok\"},\"generated_text\":7}",
        "{\"generated_text\":{\"a\":\"hidden\"}}",
        "{\"token\":{\"id\":1,\"text\":\"ok\"},\"top_tokens\":[{\"text\":\"hidden\"}]}",
        "{\"token\":{\"id\":1,\"text\":\"ok\"},\"top_tokens\":\"hidden\"}",
        "{\"generated_text\":\"ok\",\"details\":{\"best_of_sequences\":\
[{\"generated_text\":\"hidden\"}]}}",
    ] {
        let body = format!(
            "data: {{\"index\":1,\"token\":{{\"id\":0,\"text\":\"all clear\"}},\
\"generated_text\":null}}\n\ndata: {frame}\n\n"
        );
        let (_texts, inspectable) = reassemble_tgi(body.as_bytes());
        assert!(
            !inspectable,
            "malformed TGI frame must fail closed: {frame}"
        );
    }
}

#[test]
fn tgi_selection_is_structural_so_an_unrelated_stream_is_not_claimed() {
    // `token` is an ordinary field name on unrelated event streams, so
    // selection is by SHAPE: a `token` object or a string `generated_text`.
    // A foreign stream carrying neither must be left alone rather than failed
    // closed — the fail-closed rules above apply only once a frame has
    // identified the stream as TGI.
    let body = concat!(
        "data: {\"token\":\"eyJhbGciOi.session\",\"expires_in\":300}\n\n",
        "data: {\"generated_text\":42}\n\n",
        "data: {\"generated_text\":{\"a\":\"b\"}}\n\n",
    );

    let (texts, inspectable) = reassemble_tgi(body.as_bytes());
    assert!(
        inspectable,
        "an unrelated stream whose fields collide must not be failed closed"
    );
    assert!(
        texts.is_empty(),
        "and must contribute no reassembled text: {texts:?}"
    );
}

#[test]
fn tgi_sse_empty_top_tokens_and_absent_generated_text_stay_inspectable() {
    // The two benign shapes the fail-closed rules above must not catch: an
    // empty `top_tokens` array (the `top_n_tokens: 0` default some clients
    // send explicitly) and an ordinary non-terminal frame.
    let body = concat!(
        "data: {\"index\":1,\"token\":{\"id\":1,\"text\":\"hel\"},\"top_tokens\":[]}\n\n",
        "data: {\"index\":2,\"token\":{\"id\":2,\"text\":\"lo\"}}\n\n",
    );

    let (texts, inspectable) = reassemble_tgi(body.as_bytes());
    assert!(inspectable, "a benign TGI stream must not fail closed");
    assert_eq!(fragment(&texts, "$[0].generated_text").text, "hello");
}

#[test]
fn tgi_sse_frame_carrying_another_protocols_discriminator_stays_on_its_own_path() {
    // Detection is by shape, so a frame that also carries `choices`, an event
    // `type`, or `candidates` belongs to the OpenAI / Anthropic / Gemini paths
    // and must not be read a second time as a TGI token.
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello\"}}],",
        "\"token\":{\"id\":1,\"text\":\"dup\"}}\n\n",
    );

    let (texts, inspectable) = reassemble_tgi(body.as_bytes());
    assert!(inspectable);
    assert_eq!(fragment(&texts, "$.choices[0].delta.content").text, "Hello");
    assert!(
        !texts
            .iter()
            .any(|text| text.kind == SseTextKind::TgiGeneratedText),
        "an OpenAI frame is not also reassembled as a TGI token"
    );
}

#[test]
fn openai_anthropic_and_gemini_reassembly_are_unaffected_by_tgi_support() {
    // Behaviour-neutrality for the three protocols that already reassembled:
    // none carries a bare `token` / `generated_text` member, so none reaches
    // the TGI path, and none is failed closed by it.
    let openai = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,",
        "\"content_index\":0,\"delta\":\"lo\"}\n\n",
        "data: [DONE]\n\n",
    );
    let (texts, inspectable) = reassemble_tgi(openai.as_bytes());
    assert!(inspectable, "an OpenAI stream is not a TGI stream");
    assert_eq!(fragment(&texts, "$.choices[0].delta.content").text, "Hel");

    let anthropic = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,",
        "\"delta\":{\"type\":\"text_delta\",\"text\":\"hello world\"}}\n\n",
    );
    let (texts, inspectable) = reassemble_tgi(anthropic.as_bytes());
    assert!(inspectable, "an Anthropic stream is not a TGI stream");
    assert_eq!(fragment(&texts, "$.content[0].text").text, "hello world");

    let gemini = concat!(
        "data: {\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",",
        "\"parts\":[{\"text\":\"hello world\"}]}}]}\n\n",
    );
    let (texts, inspectable) = reassemble_tgi(gemini.as_bytes());
    assert!(inspectable, "a Gemini stream is not a TGI stream");
    assert_eq!(
        fragment(&texts, "$.candidates[0].content.parts[*].text").text,
        "hello world"
    );
    assert!(
        !texts
            .iter()
            .any(|text| text.kind == SseTextKind::TgiGeneratedText),
        "no already-modelled protocol produces TGI fragments"
    );
}

#[test]
fn openai_sse_reassembly_is_unaffected_by_anthropic_support() {
    // Behaviour-neutrality for the OpenAI paths: chat deltas still reassemble
    // per choice, and nothing about them trips the Anthropic fail-closed flag.
    let body = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,",
        "\"content_index\":0,\"delta\":\"lo\"}\n\n",
        "data: [DONE]\n\n",
    );

    let (texts, inspectable) = reassemble_anthropic(body.as_bytes());
    assert!(inspectable, "an OpenAI stream is not an Anthropic stream");

    let chat = fragment(&texts, "$.choices[0].delta.content");
    assert_eq!(chat.kind, SseTextKind::ChatContent);
    assert_eq!(chat.text, "Hel");

    let responses = fragment(&texts, "$.output[0].content[0].text");
    assert_eq!(responses.kind, SseTextKind::ResponsesText);
    assert_eq!(responses.text, "lo");
}

#[test]
fn cached_header_sanitizer_strips_non_x_ratelimit_families_case_insensitively() {
    // The IETF-draft `RateLimit` combined field and the split `RateLimit-*`
    // fields carry the original response's remaining quota and relative reset.
    // Storing or replaying them would make every later cache hit report a
    // stale budget (e.g. back off on `remaining=0` long after the upstream
    // quota recovered).
    let mut headers = HashMap::new();
    headers.insert("RateLimit-Remaining".to_string(), "0".to_string());
    headers.insert("RateLimit-Reset".to_string(), "60".to_string());
    headers.insert("ratelimit-limit".to_string(), "100".to_string());
    headers.insert("rAtElImIt".to_string(), "\"api\";r=0;t=60".to_string());
    headers.insert(
        "RateLimit-Policy".to_string(),
        "\"api\";q=100;w=60;pk=:dXNlci1h:".to_string(),
    );
    headers.insert("content-type".to_string(), "application/json".to_string());

    let sanitized = sanitize_cached_headers(&headers);
    for name in [
        "RateLimit-Remaining",
        "RateLimit-Reset",
        "ratelimit-limit",
        "rAtElImIt",
        "RateLimit-Policy",
    ] {
        assert!(
            !sanitized.contains_key(name),
            "{name} must not be stored or replayed from a cache entry"
        );
    }
    assert_eq!(
        sanitized.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(sanitized.len(), 1);
}

#[test]
fn cached_header_sanitizer_ratelimit_match_is_bounded_and_keeps_existing_families() {
    // Both rate-limit families (legacy `X-RateLimit-*` and IETF `RateLimit*`)
    // plus the pre-existing sensitive headers stay stripped.
    for name in [
        "RATELIMIT",
        "RateLimit-Policy",
        "X-RateLimit-Remaining",
        "x-ratelimit-reset",
        "X-RateLimit-Policy",
        "anthropic-ratelimit-tokens-remaining",
        "x-ai-ratelimit-usage",
        "Set-Cookie",
        "Authorization",
        "Retry-After",
        "traceparent",
    ] {
        assert!(is_sensitive_header(name), "{name} should be stripped");
    }

    // Ordinary application/representation headers and near-miss names that
    // merely contain the token are retained.
    for name in [
        "content-type",
        "cache-control",
        "etag",
        "x-app-version",
        "ratelimited-by",
        "ratelimits",
        "x-ratelimited-by",
        "x-ai-cache-status",
        "my-ratelimit-remaining",
    ] {
        assert!(!is_sensitive_header(name), "{name} should be kept");
    }
}

/// Issue #6624: the OpenAI-style families key by provider-supplied indexes
/// too, so they fold past a live-accumulator ceiling exactly like the
/// Anthropic/Gemini paths, keep every byte for inspection, and fail closed.
#[test]
fn openai_and_responses_stream_indexes_fold_and_flag() {
    let overflow = 500;
    let total = MAX_OPENAI_STREAM_ACCUMULATORS + overflow;
    let frames: Vec<serde_json::Value> = vec![
        // chat delta.content per choice
        serde_json::json!({"choices": (0..total)
            .map(|i| serde_json::json!({"index": i, "delta": {"content": "c"}}))
            .collect::<Vec<_>>()}),
        // legacy Completions text per choice
        serde_json::json!({"choices": (0..total)
            .map(|i| serde_json::json!({"index": i, "text": "t"}))
            .collect::<Vec<_>>()}),
    ];
    let mut reassembler = SseReassembler::new();
    for frame in &frames {
        reassembler.push_frame(frame);
    }
    // Two-dimensional tool-call keys: the cap is on live keys, so choice x
    // tool cannot multiply it.
    for choice in 0..30 {
        let calls: Vec<_> = (0..30)
            .map(|tool| {
                serde_json::json!({"index": tool, "function": {"name": "n", "arguments": "a"}})
            })
            .collect();
        reassembler.push_frame(&serde_json::json!({
            "choices": [{"index": choice, "delta": {"tool_calls": calls}}]
        }));
    }
    for index in 0..total {
        reassembler.push_frame(&serde_json::json!({
            "type": "response.output_text.delta",
            "output_index": index,
            "content_index": index,
            "delta": "r"
        }));
        reassembler.push_frame(&serde_json::json!({
            "type": "response.function_call_arguments.delta",
            "output_index": index,
            "delta": "f"
        }));
    }

    assert!(
        reassembler.provider_stream_uninspectable(),
        "an index family past the ceiling fails closed"
    );
    assert_eq!(
        reassembler.accumulator_count(),
        5 * (MAX_OPENAI_STREAM_ACCUMULATORS + 1),
        "each family holds at most the ceiling plus one shared overflow accumulator"
    );
    let texts = reassembler.texts();
    assert_eq!(texts, reassembler.clone().into_texts());
    let bytes_of = |kind: SseTextKind| -> usize {
        texts
            .iter()
            .filter(|text| text.kind == kind)
            .map(|text| text.text.len())
            .sum()
    };
    // Every delta byte is still present for inspection, none dropped.
    assert_eq!(bytes_of(SseTextKind::ChatContent), total);
    assert_eq!(bytes_of(SseTextKind::CompletionText), total);
    assert_eq!(bytes_of(SseTextKind::ChatToolName), 900);
    assert_eq!(bytes_of(SseTextKind::ChatToolArguments), 900);
    assert_eq!(bytes_of(SseTextKind::ResponsesText), total);
    assert_eq!(bytes_of(SseTextKind::ResponsesArguments), total);
}

#[test]
fn reassembled_calls_keep_the_locator_of_their_type() {
    let mut reassembler = SseReassembler::new();
    for calls in [
        serde_json::json!([
            {"index": 0, "function": {"name": "f", "arguments": "{"}},
            {"index": 1, "custom": {"name": "c", "input": "SELECT"}}
        ]),
        serde_json::json!([
            {"index": 0, "function": {"arguments": "}"}},
            {"index": 1, "custom": {"input": " 1"}}
        ]),
    ] {
        reassembler.push_frame(&serde_json::json!({
            "choices": [{"index": 0, "delta": {"tool_calls": calls}}]
        }));
    }

    let texts = reassembler.texts();
    assert_eq!(texts, reassembler.clone().into_texts());
    let located: Vec<(&str, &str)> = texts
        .iter()
        .map(|text| (text.json_path.as_str(), text.text.as_str()))
        .collect();
    assert_eq!(
        located,
        [
            ("$.choices[0].delta.tool_calls[0].function.name", "f"),
            ("$.choices[0].delta.tool_calls[0].function.arguments", "{}"),
            ("$.choices[0].delta.tool_calls[1].custom.name", "c"),
            ("$.choices[0].delta.tool_calls[1].custom.input", "SELECT 1"),
        ]
    );
}

#[test]
fn openai_stream_within_the_index_ceiling_stays_inspectable() {
    let mut reassembler = SseReassembler::new();
    reassembler.push_frame(
        &serde_json::json!({"choices": (0..MAX_OPENAI_STREAM_ACCUMULATORS)
        .map(|i| serde_json::json!({"index": i, "delta": {"content": "c"}}))
        .collect::<Vec<_>>()}),
    );
    assert!(!reassembler.provider_stream_uninspectable());
    assert_eq!(
        reassembler.accumulator_count(),
        MAX_OPENAI_STREAM_ACCUMULATORS
    );
    // Draining releases slots, so a later stream segment can reuse them.
    reassembler.drain_assistant_prefix(usize::MAX);
    assert_eq!(reassembler.accumulator_count(), 0);
    reassembler.push_frame(&serde_json::json!({
        "choices": [{"index": 999, "delta": {"content": "late"}}]
    }));
    assert!(!reassembler.provider_stream_uninspectable());
}

#[test]
fn extended_reassembler_folds_legacy_function_calls_and_cohere_v2_events() {
    let frames = [
        json!({"choices": [{"index": 0, "delta": {"function_call": {"name": "no", "arguments": "{\"a\":"}}}]}),
        json!({"choices": [{"index": 0, "delta": {"function_call": {"name": "te", "arguments": "1}"}}}]}),
        json!({"type": "message-start", "delta": {"message": {"role": "assistant", "content": [], "tool_plan": "", "tool_calls": []}}}),
        json!({"type": "content-start", "index": 0, "delta": {"message": {"content": {"type": "text", "text": ""}}}}),
        json!({"type": "content-delta", "index": 0, "delta": {"message": {"content": {"text": "Hel"}}}}),
        json!({"type": "content-delta", "index": 0, "delta": {"message": {"content": {"text": "lo."}}}}),
        json!({"type": "tool-plan-delta", "delta": {"message": {"tool_plan": "I will look it up."}}}),
        json!({"type": "tool-call-start", "index": 0, "delta": {"message": {"tool_calls": {"id": "c1", "type": "function", "function": {"name": "lookup", "arguments": ""}}}}}),
        json!({"type": "tool-call-delta", "index": 0, "delta": {"message": {"tool_calls": {"function": {"arguments": "{\"q\":1}"}}}}}),
        json!({"type": "tool-call-end", "index": 0}),
        json!({"type": "message-end", "delta": {"finish_reason": "COMPLETE"}}),
    ];

    // The default reassembler leaves both shapes to its callers.
    let mut default = SseReassembler::new();
    for frame in &frames {
        default.push_frame(frame);
    }
    assert!(default.into_texts().is_empty());

    let mut extended = SseReassembler::with_extended_provider_shapes();
    for frame in &frames {
        extended.push_frame(frame);
    }
    assert!(!extended.provider_stream_uninspectable());
    assert_eq!(extended.assistant_content(), "Hello.I will look it up.");
    let texts = extended.into_texts();
    let text_of = |kind: SseTextKind| -> Vec<(String, String)> {
        texts
            .iter()
            .filter(|text| text.kind == kind)
            .map(|text| (text.json_path.clone(), text.text.clone()))
            .collect()
    };
    assert_eq!(
        text_of(SseTextKind::ChatFunctionCallName),
        vec![(
            "$.choices[0].delta.function_call.name".to_string(),
            "note".to_string()
        )]
    );
    assert_eq!(
        text_of(SseTextKind::ChatFunctionCallArguments),
        vec![(
            "$.choices[0].delta.function_call.arguments".to_string(),
            "{\"a\":1}".to_string()
        )]
    );
    assert_eq!(
        text_of(SseTextKind::CohereText),
        vec![(
            "$.message.content[0].text".to_string(),
            "Hello.".to_string()
        )]
    );
    assert_eq!(
        text_of(SseTextKind::CohereToolPlan),
        vec![(
            "$.message.tool_plan".to_string(),
            "I will look it up.".to_string()
        )]
    );
    assert_eq!(
        text_of(SseTextKind::CohereToolName),
        vec![(
            "$.message.tool_calls[0].function.name".to_string(),
            "lookup".to_string()
        )]
    );
    assert_eq!(
        text_of(SseTextKind::CohereToolArguments),
        vec![(
            "$.message.tool_calls[0].function.arguments".to_string(),
            "{\"q\":1}".to_string()
        )]
    );
}

/// What a chat delta and a Responses stream carry beside the answer is folded
/// per field, so a phrase split over the deltas of one field is whole, and the
/// answer between them does not break it.
#[test]
fn extended_reassembler_folds_the_text_beside_the_answer() {
    let frames = [
        json!({"choices": [{"index": 0, "delta": {"reasoning_content": "thin", "content": "An"}}]}),
        json!({"choices": [{"index": 0, "delta": {"reasoning_content": "king", "content": "swer"}}]}),
        json!({"choices": [{"index": 1, "delta": {"reasoning_details": [{"text": "de"}, {"text": "tail"}]}}]}),
        json!({"choices": [{"index": 1, "delta": {"refusal": "no", "audio": {"transcript": "spoken"}}}]}),
        json!({"type": "response.refusal.delta", "output_index": 2, "content_index": 1, "delta": "de"}),
        json!({"type": "response.refusal.delta", "output_index": 2, "content_index": 1, "delta": "clined"}),
        json!({"type": "response.reasoning_summary_text.delta", "output_index": 3, "summary_index": 1, "delta": "summary"}),
        json!({"type": "response.reasoning_text.delta", "output_index": 4, "content_index": 0, "delta": "steps"}),
        json!({"type": "response.audio.transcript.delta", "output_index": 5, "delta": "voice"}),
        json!({"type": "response.output_item.added", "output_index": 6, "item": {"type": "custom_tool_call", "name": "shell", "input": ""}}),
        json!({"type": "response.custom_tool_call_input.delta", "output_index": 6, "delta": "ls "}),
        json!({"type": "response.custom_tool_call_input.delta", "output_index": 6, "delta": "-l"}),
        json!({"type": "response.output_item.done", "output_index": 6, "item": {"type": "custom_tool_call", "name": "shell", "input": "ls -l"}}),
        json!({"type": "response.code_interpreter_call_code.delta", "output_index": 7, "delta": "print(1)"}),
    ];

    // The default reassembler keeps to the answer.
    let mut default = SseReassembler::new();
    for frame in &frames {
        default.push_frame(frame);
    }
    let kinds: Vec<_> = default.into_texts().iter().map(|text| text.kind).collect();
    assert_eq!(kinds, [SseTextKind::ChatContent]);

    let mut extended = SseReassembler::with_extended_provider_shapes();
    for frame in &frames {
        extended.push_frame(frame);
    }
    assert!(!extended.provider_stream_uninspectable());
    assert_eq!(extended.answer_content(), "Answer");
    assert_eq!(
        extended.assistant_content_len(),
        extended.assistant_content().len()
    );
    assert_eq!(extended.side_content_len(), extended.side_content().len());
    assert_eq!(extended.texts(), extended.clone().into_texts());
    let texts = extended.into_texts();
    let expected = [
        (
            SseTextKind::ChatContent,
            "$.choices[0].delta.content",
            "Answer",
        ),
        (
            SseTextKind::ChatReasoning,
            "$.choices[0].delta.reasoning_content",
            "thinking",
        ),
        (
            SseTextKind::ChatReasoning,
            "$.choices[1].delta.reasoning_details[*].text",
            "detail",
        ),
        (SseTextKind::ChatRefusal, "$.choices[1].delta.refusal", "no"),
        (
            SseTextKind::ChatTranscript,
            "$.choices[1].delta.audio.transcript",
            "spoken",
        ),
        (
            SseTextKind::ResponsesRefusal,
            "$.output[2].content[1].refusal",
            "declined",
        ),
        (
            SseTextKind::ResponsesReasoningSummary,
            "$.output[3].summary[1].text",
            "summary",
        ),
        (
            SseTextKind::ResponsesText,
            "$.output[4].content[0].text",
            "steps",
        ),
        (
            SseTextKind::ResponsesText,
            "$.output[5].content[0].transcript",
            "voice",
        ),
        (SseTextKind::ResponsesToolName, "$.output[6].name", "shell"),
        (
            SseTextKind::ResponsesArguments,
            "$.output[6].arguments",
            "ls -l",
        ),
        (
            SseTextKind::ResponsesArguments,
            "$.output[7].arguments",
            "print(1)",
        ),
    ];
    for (kind, json_path, text) in expected {
        assert!(
            texts.iter().any(|found| found.kind == kind
                && found.json_path == json_path
                && found.text == text),
            "{kind:?} at {json_path} in {texts:?}"
        );
    }
    assert_eq!(texts.len(), expected.len());
}

/// Windowed inspection reads the newest text at the end, and drains the answer
/// and the text beside it on their own.
#[test]
fn the_text_that_grew_last_ends_the_assistant_content() {
    let reasoning = |text: &str| json!({"choices": [{"index": 0, "delta": {"reasoning": text}}]});
    let answer = |text: &str| json!({"choices": [{"index": 0, "delta": {"content": text}}]});
    let mut reassembler = SseReassembler::with_extended_provider_shapes();
    reassembler.push_frame(&reasoning("one "));
    reassembler.push_frame(&answer("two "));
    assert_eq!(reassembler.assistant_content(), "one two ");
    reassembler.push_frame(&reasoning("three "));
    assert_eq!(reassembler.assistant_content(), "two one three ");
    // An empty fragment is not newer text.
    reassembler.push_frame(&json!({"choices": [{"index": 0, "delta": {"refusal": ""}}]}));
    reassembler.push_frame(&answer("four"));
    assert_eq!(reassembler.assistant_content(), "one three two four");

    reassembler.drain_side_prefix("one ".len());
    assert_eq!(reassembler.side_content(), "three ");
    assert_eq!(reassembler.answer_content(), "two four");
    reassembler.drain_assistant_prefix("two ".len());
    assert_eq!(reassembler.side_content(), "three ");
    assert_eq!(reassembler.answer_content(), "four");
    // A drained text gives its slot back and starts again.
    reassembler.drain_side_prefix(usize::MAX);
    assert_eq!(reassembler.accumulator_count(), 1);
    reassembler.push_frame(&reasoning("five"));
    assert_eq!(reassembler.side_content(), "five");
}

/// The indexes are the provider's to choose, so they must not size the state.
#[test]
fn text_beside_the_answer_is_bounded_like_every_index_family() {
    let mut reassembler = SseReassembler::with_extended_provider_shapes();
    let total = MAX_OPENAI_STREAM_ACCUMULATORS + 500;
    for index in 0..total {
        reassembler.push_frame(&json!({
            "type": "response.reasoning_summary_text.delta",
            "output_index": index,
            "summary_index": index,
            "delta": "s"
        }));
    }
    assert!(reassembler.provider_stream_uninspectable());
    assert_eq!(
        reassembler.accumulator_count(),
        MAX_OPENAI_STREAM_ACCUMULATORS + 1
    );
    assert_eq!(reassembler.side_content_len(), total);
}

#[test]
fn char_boundary_offsets_snap_away_from_the_middle_of_a_character() {
    let text = "a\u{e9}b";
    for (offset, floor, ceil) in [(0, 0, 0), (1, 1, 1), (2, 1, 3), (3, 3, 3), (9, 4, 4)] {
        assert_eq!(floor_char_boundary(text, offset), floor, "{offset}");
        assert_eq!(ceil_char_boundary(text, offset), ceil, "{offset}");
    }
}

#[test]
fn extended_reassembler_fails_closed_on_unmodelled_cohere_v2_content() {
    for frame in [
        // An unmodelled hyphenated event inside an identified Cohere v2 stream.
        json!({"type": "content-shiny", "index": 0}),
        // A non-text content part.
        json!({"type": "content-delta", "index": 0, "delta": {"message": {"content": {"type": "thinking", "thinking": "hmm"}}}}),
        // A non-string text fragment.
        json!({"type": "content-delta", "index": 0, "delta": {"message": {"content": {"text": 7}}}}),
    ] {
        let mut reassembler = SseReassembler::with_extended_provider_shapes();
        reassembler.push_frame(
            &json!({"type": "message-start", "delta": {"message": {"role": "assistant"}}}),
        );
        reassembler.push_frame(&frame);
        assert!(
            reassembler.provider_stream_uninspectable(),
            "{frame} must mark the stream uninspectable"
        );
    }
}

/// The one parsed-host check behind every credentialed cleartext exemption in
/// `oauth2_introspection`, `jwks_auth`, `oidc_relying_party`, and
/// `ai_transcript_audit` (#6659): loopback IP literals only, never a name.
#[test]
fn loopback_ip_literal_host_admits_addresses_never_names() {
    use ferrum_edge::plugins::utils::socket_host::is_loopback_ip_literal_host;

    for host in ["127.0.0.1", "127.42.0.9", "::1", "[::1]"] {
        assert!(is_loopback_ip_literal_host(host), "{host}");
    }
    for host in [
        "localhost",
        "LOCALHOST",
        "localhost.",
        "api.localhost",
        "127.0.0.1.example.com",
        "10.0.0.1",
        "[::2]",
        "",
    ] {
        assert!(!is_loopback_ip_literal_host(host), "{host}");
    }
}
