use ferrum_edge::config::db_backend::FullConfigLoadPurpose;
use ferrum_edge::config::types::{
    Consumer, GatewayConfig, PluginConfig, PluginScope, anchor_regex_pattern, hosts_overlap,
    redact_consumer_credentials, validate_host_entry,
};
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::json;
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

fn make_consumer(id: &str, username: &str) -> Consumer {
    Consumer {
        labels: Default::default(),
        id: id.into(),
        namespace: ferrum_edge::config::types::default_namespace(),
        username: username.into(),
        custom_id: None,
        credentials: HashMap::new(),
        acl_groups: Vec::new(),
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

// ===========================================================================
// validate_host_entry — additional coverage
// ===========================================================================

#[test]
fn test_validate_host_entry_whitespace_only_rejected() {
    let err = validate_host_entry("   ").unwrap_err();
    assert!(
        err.contains("whitespace"),
        "whitespace-only host should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_ipv4_address() {
    // The HOST_REGEX allows digits and dots, so a valid IPv4 like 127.0.0.1
    // passes the regex (it looks syntactically like a hostname with numeric
    // labels). This test documents the current behaviour.
    assert!(
        validate_host_entry("127.0.0.1").is_ok(),
        "numeric IPv4-like hostname is accepted by the current regex"
    );
}

#[test]
fn test_validate_host_entry_ipv6_rejected() {
    // IPv6 literal contains colons — rejected by the "must not contain a port"
    // check (or by the host regex if bare).
    assert!(
        validate_host_entry("::1").is_err(),
        "IPv6 literal should be rejected"
    );
}

#[test]
fn test_validate_host_entry_double_dots_rejected() {
    let err = validate_host_entry("example..com").unwrap_err();
    assert!(
        err.contains("empty labels"),
        "double-dot hostname should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_trailing_dot_rejected() {
    // DNS FQDNs end with a dot, but the HOST_REGEX requires the last char to
    // be alphanumeric, so trailing dots are rejected.
    let err = validate_host_entry("example.com.").unwrap_err();
    assert!(
        err.contains("invalid"),
        "trailing-dot hostname should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_very_long_hostname_rejected() {
    let long = format!("{}.example.com", "a".repeat(240));
    let err = validate_host_entry(&long).unwrap_err();
    assert!(err.contains("label longer than 63"), "got {err}");
}

#[test]
fn test_validate_host_entry_single_label() {
    assert!(
        validate_host_entry("localhost").is_ok(),
        "single-label hostname should pass"
    );
    assert!(
        validate_host_entry("a").is_ok(),
        "single-char hostname should pass"
    );
}

#[test]
fn test_validate_host_entry_leading_hyphen_rejected() {
    let err = validate_host_entry("-example.com").unwrap_err();
    assert!(
        err.contains("invalid"),
        "leading-hyphen hostname should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_label_trailing_hyphen_rejected() {
    let err = validate_host_entry("example-.com").unwrap_err();
    assert!(
        err.contains("start and end"),
        "label ending in hyphen should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_underscore_rejected() {
    let err = validate_host_entry("my_host.example.com").unwrap_err();
    assert!(
        err.contains("invalid"),
        "underscore in hostname should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_space_rejected() {
    let err = validate_host_entry("my host.com").unwrap_err();
    assert!(
        err.contains("invalid"),
        "space in hostname should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_wildcard_bare_star_rejected() {
    let err = validate_host_entry("*").unwrap_err();
    assert!(
        err.contains("wildcard"),
        "bare '*' should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_wildcard_mid_position_rejected() {
    let err = validate_host_entry("api.*.com").unwrap_err();
    assert!(
        err.contains("wildcard"),
        "mid-position wildcard should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_wildcard_without_dot_rejected() {
    let err = validate_host_entry("*example.com").unwrap_err();
    assert!(
        err.contains("wildcard"),
        "'*example.com' (no dot after star) should be rejected: {err}"
    );
}

#[test]
fn test_validate_host_entry_scheme_https_rejected() {
    let err = validate_host_entry("https://example.com").unwrap_err();
    assert!(
        err.contains("scheme"),
        "HTTPS scheme should be rejected: {err}"
    );
}

// ===========================================================================
// hosts_overlap — additional coverage
// ===========================================================================

#[test]
fn test_hosts_overlap_case_sensitivity() {
    // The function operates on raw strings. Hosts are normalised (lowercased)
    // before reaching this function in production, so exact-case comparison
    // is correct. Verify that mixed-case entries do NOT overlap by default.
    let a = vec!["API.example.com".to_string()];
    let b = vec!["api.example.com".to_string()];
    assert!(
        !hosts_overlap(&a, &b),
        "hosts_overlap is case-sensitive; mixed case should NOT overlap"
    );
}

#[test]
fn test_hosts_overlap_wildcard_vs_wildcard_same_domain() {
    let a = vec!["*.example.com".to_string()];
    let b = vec!["*.example.com".to_string()];
    assert!(
        hosts_overlap(&a, &b),
        "identical wildcard hosts should overlap"
    );
}

#[test]
fn test_hosts_overlap_wildcard_vs_wildcard_different_domain() {
    let a = vec!["*.example.com".to_string()];
    let b = vec!["*.other.org".to_string()];
    assert!(
        !hosts_overlap(&a, &b),
        "wildcards on different domains should not overlap"
    );
}

#[test]
fn test_hosts_overlap_multiple_hosts_partial_overlap() {
    let a = vec!["x.example.com".to_string(), "y.example.com".to_string()];
    let b = vec!["y.example.com".to_string(), "z.example.com".to_string()];
    assert!(
        hosts_overlap(&a, &b),
        "partial overlap (y.example.com) should be detected"
    );
}

#[test]
fn test_hosts_overlap_wildcard_does_not_match_base_domain() {
    let a = vec!["*.example.com".to_string()];
    let b = vec!["example.com".to_string()];
    assert!(
        !hosts_overlap(&a, &b),
        "*.example.com should NOT match the bare base domain"
    );
}

#[test]
fn test_hosts_overlap_wildcard_matches_multi_level() {
    let a = vec!["*.example.com".to_string()];
    let b = vec!["a.b.example.com".to_string()];
    assert!(
        hosts_overlap(&a, &b),
        "*.example.com should match multi-level subdomains"
    );
}

// ===========================================================================
// anchor_regex_pattern — additional coverage
// ===========================================================================

#[test]
fn test_anchor_regex_pattern_empty_string() {
    assert_eq!(anchor_regex_pattern(""), "^(?:)$");
}

#[test]
fn test_anchor_regex_pattern_special_regex_chars() {
    // Pattern with groups, quantifiers, alternation should be grouped, not altered.
    assert_eq!(
        anchor_regex_pattern("/api/(v1|v2)/users"),
        "^(?:/api/(v1|v2)/users)$"
    );
}

#[test]
fn test_anchor_regex_pattern_dot_star_at_end() {
    // Operators use .* to opt out of strict end-anchoring
    assert_eq!(anchor_regex_pattern("/api/.*"), "^(?:/api/.*)$");
}

#[test]
fn test_anchor_regex_pattern_only_caret() {
    // Pattern that starts with ^ but doesn't end with $
    assert_eq!(anchor_regex_pattern("^/foo"), "^(?:/foo)$");
}

#[test]
fn test_anchor_regex_pattern_only_dollar() {
    // Pattern that ends with $ but doesn't start with ^
    assert_eq!(anchor_regex_pattern("/foo$"), "^(?:/foo)$");
}

#[test]
fn test_anchor_regex_pattern_dollar_inside_not_at_end() {
    // A $ in a character class is NOT an end anchor
    assert_eq!(anchor_regex_pattern("/price/[$]"), "^(?:/price/[$])$");
}

#[test]
fn test_anchor_regex_pattern_caret_inside_not_at_start() {
    // A ^ that isn't the first character is NOT a start anchor
    assert_eq!(anchor_regex_pattern("/path/[^a]"), "^(?:/path/[^a])$");
}

// ===========================================================================
// redact_consumer_credentials
// ===========================================================================

#[test]
fn test_redact_consumer_no_credentials() {
    let consumer = make_consumer("c1", "alice");
    let redacted = redact_consumer_credentials(&consumer);
    assert!(redacted.credentials.is_empty());
    assert_eq!(redacted.username, "alice");
}

#[test]
fn test_redact_consumer_keyauth_key_redacted() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "my-api-key-123-0123456789"}]),
    );
    let redacted = redact_consumer_credentials(&consumer);
    let keyauth = redacted.credentials.get("keyauth").unwrap();
    assert_eq!(keyauth[0]["key"].as_str().unwrap(), "[REDACTED]");
}

#[test]
fn test_redact_consumer_basicauth_password_hash_omitted() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hmac_sha256:abc123def456"}]),
    );
    let redacted = redact_consumer_credentials(&consumer);
    assert!(!redacted.credentials.contains_key("basicauth"));
}

#[test]
fn test_redact_consumer_basicauth_plaintext_and_unknown_fields_omitted() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password": "plaintext", "unexpected": "also-sensitive"}]),
    );
    let redacted = redact_consumer_credentials(&consumer);
    assert!(!redacted.credentials.contains_key("basicauth"));
}

#[test]
fn test_redact_consumer_basicauth_malformed_values_omitted() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "basicauth".into(),
        serde_json::json!(["must-not-escape", 42, null]),
    );
    let redacted = redact_consumer_credentials(&consumer);
    assert!(!redacted.credentials.contains_key("basicauth"));

    consumer
        .credentials
        .insert("basicauth".into(), serde_json::json!("must-not-escape"));
    let redacted = redact_consumer_credentials(&consumer);
    assert!(!redacted.credentials.contains_key("basicauth"));
}

#[test]
fn test_redact_consumer_jwt_secret_redacted() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "jwt".into(),
        serde_json::json!([{"secret": "super-secret-jwt-key-that-is-long-enough-32ch"}]),
    );
    let redacted = redact_consumer_credentials(&consumer);
    let jwt = redacted.credentials.get("jwt").unwrap();
    assert_eq!(jwt[0]["secret"].as_str().unwrap(), "[REDACTED]");
}

#[test]
fn test_redact_consumer_hmac_secret_redacted() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "hmac_auth".into(),
        serde_json::json!([{"secret": "hmac-secret-value-here"}]),
    );
    let redacted = redact_consumer_credentials(&consumer);
    let hmac = redacted.credentials.get("hmac_auth").unwrap();
    assert_eq!(hmac[0]["secret"].as_str().unwrap(), "[REDACTED]");
}

#[test]
fn test_redact_consumer_mtls_identity_unchanged() {
    // mtls_auth has no secret field — identity is not sensitive
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "mtls_auth".into(),
        serde_json::json!([{"identity": "CN=client1,O=Acme"}]),
    );
    let redacted = redact_consumer_credentials(&consumer);
    let mtls = redacted.credentials.get("mtls_auth").unwrap();
    assert_eq!(
        mtls[0]["identity"].as_str().unwrap(),
        "CN=client1,O=Acme",
        "mtls identity should NOT be redacted"
    );
}

#[test]
fn test_redact_consumer_multiple_credential_types_all_redacted() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "basicauth".into(),
        serde_json::json!([{"password_hash": "hmac_sha256:secret1"}]),
    );
    consumer.credentials.insert(
        "jwt".into(),
        serde_json::json!([{"secret": "jwt-secret-value-long-enough-32chars!!"}]),
    );
    consumer.credentials.insert(
        "hmac_auth".into(),
        serde_json::json!([{"secret": "hmac-secret"}]),
    );
    consumer.credentials.insert(
        "keyauth".into(),
        serde_json::json!([{"key": "my-key-0123456789"}]),
    );

    let redacted = redact_consumer_credentials(&consumer);

    // basicauth is redacted by omitting the credential type.
    assert!(!redacted.credentials.contains_key("basicauth"));
    // jwt secret redacted
    assert_eq!(
        redacted.credentials["jwt"][0]["secret"].as_str().unwrap(),
        "[REDACTED]"
    );
    // hmac_auth secret redacted
    assert_eq!(
        redacted.credentials["hmac_auth"][0]["secret"]
            .as_str()
            .unwrap(),
        "[REDACTED]"
    );
    // keyauth key redacted
    assert_eq!(
        redacted.credentials["keyauth"][0]["key"].as_str().unwrap(),
        "[REDACTED]"
    );
}

#[test]
fn test_redact_consumer_multi_entry_array_all_entries_redacted() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "jwt".into(),
        serde_json::json!([
            {"secret": "first-secret-value-long-enough-32characters"},
            {"secret": "second-secret-value-long-enough-32characters"}
        ]),
    );
    let redacted = redact_consumer_credentials(&consumer);
    let jwt = redacted.credentials.get("jwt").unwrap();
    let arr = jwt.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["secret"].as_str().unwrap(), "[REDACTED]");
    assert_eq!(arr[1]["secret"].as_str().unwrap(), "[REDACTED]");
}

#[test]
fn test_redact_consumer_does_not_mutate_original() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "jwt".into(),
        serde_json::json!([{"secret": "original-secret-must-survive-32chars!!!"}]),
    );
    let _ = redact_consumer_credentials(&consumer);
    // Original consumer must be untouched
    assert_eq!(
        consumer.credentials["jwt"][0]["secret"].as_str().unwrap(),
        "original-secret-must-survive-32chars!!!"
    );
}

#[test]
fn test_redact_consumer_preserves_non_credential_fields() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.custom_id = Some("custom-123".into());
    consumer.acl_groups = vec!["admin".to_string(), "users".to_string()];
    consumer.credentials.insert(
        "jwt".into(),
        serde_json::json!([{"secret": "jwt-secret-value-long-enough-32chars!!"}]),
    );

    let redacted = redact_consumer_credentials(&consumer);
    assert_eq!(redacted.id, "c1");
    assert_eq!(redacted.username, "alice");
    assert_eq!(redacted.custom_id, Some("custom-123".to_string()));
    assert_eq!(redacted.acl_groups, vec!["admin", "users"]);
}

#[test]
fn test_redact_consumer_object_format_basicauth_omitted() {
    // The old single-object format is omitted just like the canonical array.
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "basicauth".into(),
        serde_json::json!({"password_hash": "hmac_sha256:oldhash"}),
    );
    let redacted = redact_consumer_credentials(&consumer);
    assert!(!redacted.credentials.contains_key("basicauth"));
}

#[test]
fn test_redact_consumer_legacy_jwt_entry_is_canonicalized() {
    // Legacy JWT fields are never echoed into the closed ordinary-response
    // projection, even when the old entry has no secret field.
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "jwt".into(),
        serde_json::json!([{"algorithm": "HS256", "issuer": "example.com"}]),
    );
    let redacted = redact_consumer_credentials(&consumer);
    let jwt = redacted.credentials.get("jwt").unwrap();
    let entry = jwt[0].as_object().unwrap();
    assert_eq!(entry.len(), 1);
    assert_eq!(entry.get("secret"), Some(&serde_json::json!("[REDACTED]")));
    assert!(!entry.contains_key("algorithm"));
    assert!(!entry.contains_key("issuer"));
}

#[test]
fn test_redact_consumer_omits_unknown_credential_values() {
    let mut consumer = make_consumer("c1", "alice");
    consumer.credentials.insert(
        "custom_auth".into(),
        serde_json::json!([{
            "api_token": "must-not-cross-the-ordinary-response-boundary",
            "metadata": {"nested_secret": "also-must-not-cross"}
        }]),
    );

    let redacted = redact_consumer_credentials(&consumer);
    assert!(!redacted.credentials.contains_key("custom_auth"));
    assert!(consumer.credentials.contains_key("custom_auth"));
}

#[test]
fn cp_full_and_incremental_rejection_share_plugin_security_composition_validation() {
    let shared = include_str!("../../../src/config/validation_pipeline.rs");
    assert!(
        shared.contains("validate_plugin_security_composition_candidate("),
        "the shared rejecting contract must include plugin security composition"
    );
    let rejecting_fn = shared
        .find("pub(crate) fn collect_rejecting_runtime_config_errors(")
        .expect("shared rejecting contract function");
    let rejecting_body = &shared[rejecting_fn..];
    assert!(
        rejecting_body.contains("config.validate_resource_ids()"),
        "shared rejecting contract must fail closed on malformed IDs/namespaces"
    );
    assert!(
        rejecting_body.contains("crate::fips::policy::check_gateway_config(config)"),
        "shared rejecting contract must apply FIPS document admission to CP full and delta candidates"
    );

    let control_plane = include_str!("../../../src/modes/control_plane.rs");
    let full_start = control_plane
        .find("fn reject_invalid_cp_full_snapshot(")
        .expect("CP full rejection function");
    let incremental_start = control_plane
        .find("fn collect_rejecting_cp_incremental_errors(")
        .expect("CP incremental rejection function");
    let tracker_start = control_plane[incremental_start..]
        .find("struct CpRejectedDeltaTracker")
        .map(|offset| incremental_start + offset)
        .expect("CP rejected-delta tracker after incremental validation");
    assert!(
        control_plane[full_start..incremental_start]
            .contains("collect_rejecting_runtime_config_errors(config)"),
        "CP full snapshots must use the shared rejecting contract"
    );
    assert!(
        control_plane[incremental_start..tracker_start]
            .contains("collect_rejecting_runtime_config_errors"),
        "CP incremental snapshots must use the shared rejecting contract"
    );
}

#[test]
fn duplicate_resource_ids_are_refused_before_publication_and_apply() {
    // CP: full and incremental admission share one rejecting contract, and it
    // refuses two resources sharing one `(namespace, id)`.
    let shared = include_str!("../../../src/config/validation_pipeline.rs");
    let rejecting_start = shared
        .find("pub(crate) fn collect_rejecting_runtime_config_errors_with_cluster_domain(")
        .expect("shared rejecting contract function");
    let rejecting_end = shared[rejecting_start..]
        .find("\n}\n")
        .map(|offset| rejecting_start + offset)
        .expect("shared rejecting contract body terminates");
    assert!(
        shared[rejecting_start..rejecting_end]
            .contains("errors.extend(collect_duplicate_resource_id_errors(config));"),
        "the shared CP rejecting contract must refuse duplicate resource ids"
    );

    // CP: every namespace a Kubernetes translation changes is held to that
    // contract before the overlay is retained or broadcast, so duplicate ids
    // hold back the namespace they are in.
    let reconciler = include_str!("../../../src/k8s_controller/reconciler.rs");
    let publish = reconciler
        .find("pub fn publish_k8s_reconcile(")
        .expect("Kubernetes publication entry point");
    let admission = reconciler[publish..]
        .find("admit_k8s_overlay_for_data_planes(")
        .map(|offset| publish + offset)
        .expect("Kubernetes publication admits each namespace");
    let store = reconciler[publish..]
        .find("store_accepted_k8s_overlay(")
        .map(|offset| publish + offset)
        .expect("overlay retention");
    assert!(
        admission < store,
        "namespaces must be admitted before the overlay is retained or published"
    );
    let view_errors = reconciler
        .find("fn k8s_namespace_view_errors(")
        .expect("namespace view contract");
    let view_errors_end = reconciler[view_errors..]
        .find("\n}\n")
        .map(|offset| view_errors + offset)
        .expect("namespace view contract body terminates");
    assert!(
        reconciler[view_errors..view_errors_end]
            .contains("collect_rejecting_runtime_config_errors_with_cluster_domain("),
        "the namespace view contract must include the shared CP rejecting contract"
    );

    // DP: a FULL_SNAPSHOT with duplicate ids is refused and the last accepted
    // configuration keeps serving.
    let dp_client = include_str!("../../../src/grpc/dp_client.rs");
    let gate = dp_client
        .find("if let Err(errors) = config.validate_unique_resource_ids() {")
        .expect("DP full-snapshot duplicate-id gate");
    let refusal = dp_client[gate..]
        .find("return Ok(refuse_unusable_snapshot(subscription.base_applied));")
        .map(|offset| gate + offset)
        .expect("the duplicate-id gate refuses the snapshot");
    let apply = dp_client
        .find("update_config_off_thread_with_gateway_trust(config, gateway_trust_commit)")
        .expect("DP full-snapshot apply");
    assert!(
        !dp_client[gate..refusal].contains("update_config"),
        "the duplicate-id gate must refuse without applying anything"
    );
    assert!(
        refusal < apply,
        "the duplicate-id refusal must precede the snapshot apply"
    );
}

#[test]
fn non_runtime_full_loads_skip_node_local_plugin_files() {
    assert!(FullConfigLoadPurpose::Runtime.loads_node_local_plugin_files());
    assert!(!FullConfigLoadPurpose::ControlPlane.loads_node_local_plugin_files());
    assert!(!FullConfigLoadPurpose::BackupExport.loads_node_local_plugin_files());

    let control_plane = include_str!("../../../src/modes/control_plane.rs");
    // Two call sites: the single-namespace fast path and the per-namespace
    // isolation loop that also covers the multi-namespace seed (#2983 folded
    // the former "first namespace" seed into that loop).
    assert_eq!(
        control_plane
            .matches("FullConfigLoadPurpose::ControlPlane")
            .count(),
        2,
        "single- and multi-namespace CP full loads must use the non-serving purpose"
    );
    assert!(!control_plane.contains("CountryMmdbLoadSession"));

    let admin = include_str!("../../../src/admin/mod.rs");
    let backup_start = admin
        .find("async fn handle_backup(")
        .expect("backup handler");
    let restore_start = admin[backup_start..]
        .find("async fn handle_restore(")
        .map(|offset| backup_start + offset)
        .expect("restore handler after backup");
    assert!(
        admin[backup_start..restore_start].contains("FullConfigLoadPurpose::BackupExport"),
        "backup export must not create a runtime MMDB validation handoff"
    );

    for source in [
        include_str!("../../../src/config/db_loader.rs"),
        include_str!("../../../src/config/mongo_store.rs"),
    ] {
        assert!(source.contains("if purpose.loads_node_local_plugin_files() {"));
    }
}

#[test]
fn runtime_plugin_file_dependency_validation_runs_off_async_workers() {
    let validation = include_str!("../../../src/config/validation_pipeline.rs");
    assert!(validation.contains("validate_plugin_file_dependencies_off_thread"));
    assert!(validation.contains("tokio::task::spawn_blocking"));
    // Geo shape validation must stay MMDB-free at admission. Since issue #4526
    // the pipeline reaches it through the shared plugin construction gate
    // rather than a per-plugin match, so pin both halves of that route: the
    // pipeline calls the gate, and the gate routes `geo_restriction` to the
    // shape-only `validate_config` before any constructor that would open the
    // node-local database.
    assert!(validation.contains("collect_rejecting_plugin_config_errors"));
    assert!(validation.contains("validate_plugin_config_with_http_client("));
    let plugins = include_str!("../../../src/plugins/mod.rs");
    let gate_start = plugins
        .find("pub(crate) fn validate_plugin_config_with_http_client(")
        .expect("shared plugin construction gate");
    let geo_route = plugins[gate_start..]
        .find("geo_restriction::GeoRestriction::validate_config(config)")
        .expect("gate routes geo_restriction to the shape-only validator");
    assert!(
        !plugins[gate_start..gate_start + geo_route].contains("GeoRestriction::new("),
        "admission must never open the node-local MMDB"
    );

    for source in [
        include_str!("../../../src/config/db_loader.rs"),
        include_str!("../../../src/config/mongo_store.rs"),
    ] {
        assert!(source.contains("validate_plugin_file_dependencies_off_thread("));
        assert!(source.contains("ValidationAction::Warn"));
        assert!(source.contains(".await?"));
    }

    // The DP FULL_SNAPSHOT apply stays on an off-thread entry point. Since
    // issue #3727 it carries the CP gateway-trust decision WITH the snapshot,
    // so the awaited call is the `_with_gateway_trust` variant rather than the
    // bare one; applying the config and the trust side channel separately would
    // publish the accepted snapshot beside the previous trust roots.
    let dp_client = include_str!("../../../src/grpc/dp_client.rs");
    let dp_apply = "update_config_off_thread_with_gateway_trust(config, gateway_trust_commit)";
    assert!(
        dp_client.contains(dp_apply),
        "DP full-snapshot apply must go through the off-thread gateway-trust entry point"
    );

    let proxy = include_str!("../../../src/proxy/mod.rs");
    // ...and that entry point is what actually hands the blocking plugin-file
    // validation to the blocking pool, so the guard above is not satisfied by a
    // name alone.
    let off_thread_start = proxy
        .find("pub async fn update_config_off_thread_with_gateway_trust(")
        .expect("off-thread gateway-trust apply entry point");
    let off_thread_end = proxy[off_thread_start..]
        .find("\n    }\n")
        .map(|offset| off_thread_start + offset)
        .expect("off-thread entry point body terminates");
    assert!(
        proxy[off_thread_start..off_thread_end].contains("tokio::task::spawn_blocking"),
        "the DP apply entry point must run the snapshot apply on the blocking pool"
    );
    let plugin_cache = include_str!("../../../src/plugin_cache.rs");
    // One precheck decides every plugin kind with node-local files against the
    // exact expanded delta-build scope (issue #8268).
    assert_eq!(
        proxy
            .matches("self.plugin_cache.plugin_file_preload_scope(")
            .count(),
        1,
        "the incremental apply must decide all file preloads in one pass"
    );
    assert!(proxy.contains("if file_preload.required() {"));
    assert!(proxy.contains("validate_plugin_file_dependencies_off_thread("));
    let preload_scope = plugin_cache
        .split("pub(crate) fn plugin_file_preload_scope(")
        .nth(1)
        .expect("file preload scope")
        .split("pub(crate) fn build_delta_inner(")
        .next()
        .expect("bounded file preload scope body");
    assert_eq!(
        preload_scope
            .matches("include_adaptive_concurrency_route_rebuilds(")
            .count(),
        1,
        "MMDB and protobuf descriptor preloads must share the exact expanded delta-build scope"
    );
    for decision in [
        "country_mmdb_preload_required_for_scope(",
        "body_validator_descriptor_preload_required_for_scope(",
        "ai_response_guard_descriptor_preload_required_for_scope(",
        "ai_transcript_audit_descriptor_preload_required_for_scope(",
    ] {
        assert!(preload_scope.contains(decision), "missing {decision}");
    }

    let file_loader = include_str!("../../../src/config/file_loader.rs");
    let file_mode = include_str!("../../../src/modes/file.rs");
    assert!(file_loader.contains("load_config_from_file_off_thread"));
    assert!(file_loader.contains("reload_config_from_file_off_thread"));
    assert!(file_mode.contains("load_config_from_file_off_thread("));
    assert!(file_mode.contains("reload_config_from_file_off_thread("));
}

#[test]
fn runtime_plugin_composition_validation_treats_globals_as_gateway_wide() {
    let global_correlation = |id: &str, namespace: &str| PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        plugin_name: "correlation_id".to_string(),
        namespace: namespace.to_string(),
        config: json!({}),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let config = GatewayConfig {
        plugin_configs: vec![
            global_correlation("tenant-a-correlation", "tenant-a"),
            global_correlation("tenant-b-correlation", "tenant-b"),
        ],
        ..GatewayConfig::default()
    };

    let errors =
        ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(&config);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("duplicate effective header_name")),
        "global correlation owners are installed gateway-wide and must conflict: {errors:?}"
    );
}

#[test]
fn runtime_config_rejection_includes_tcp_throttle_attachment_validation() {
    let shared = include_str!("../../../src/config/validation_pipeline.rs");
    assert!(
        shared.contains("validate_tcp_connection_throttle_attachments(config)"),
        "database and CP snapshots must reject unsupported TCP-throttle attachments"
    );
}

// ===========================================================================
// CP admission parity: the shared rejecting contract runs the real plugin
// construction gate over every enabled plugin config (issue #4526)
// ===========================================================================

fn plugin_config_for_gate(id: &str, plugin_name: &str, config: serde_json::Value) -> PluginConfig {
    PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        plugin_name: plugin_name.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        config,
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

#[test]
fn cp_admission_rejects_request_size_limiting_with_an_unknown_key() {
    // Exactly the manual reproduction from issue #4526: a stored row whose
    // config carries a typo'd key. Construction — not the JSON schema — is the
    // gate, so before #4526 this passed CP admission and was broadcast to a
    // fleet that could not construct it.
    let config = GatewayConfig {
        plugin_configs: vec![plugin_config_for_gate(
            "rsl-typo",
            "request_size_limiting",
            json!({"max_bytes": 1024, "max_bytez": 1}),
        )],
        ..GatewayConfig::default()
    };

    let errors =
        ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(&config);
    assert!(
        errors
            .iter()
            .any(|error| error.contains("request_size_limiting") && error.contains("rsl-typo")),
        "CP admission must reject an unconstructible plugin config naming the plugin and \
         its config id: {errors:?}"
    );
}

#[test]
fn cp_admission_accepts_a_constructible_plugin_config() {
    let config = GatewayConfig {
        plugin_configs: vec![plugin_config_for_gate(
            "rsl-ok",
            "request_size_limiting",
            json!({"max_bytes": 1024}),
        )],
        ..GatewayConfig::default()
    };

    assert!(
        ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(&config)
            .is_empty(),
        "a constructible plugin config must still be admitted"
    );
}

#[test]
fn cp_admission_skips_disabled_and_optional_fail_open_plugin_configs() {
    // Mirrors `plugin_cache::try_create_plugin`: an OptionalFailOpen plugin is
    // omitted with a warning by every serving mode, so it must not reject a
    // snapshot the whole fleet would otherwise accept. A disabled row is never
    // constructed at all.
    let mut disabled = plugin_config_for_gate(
        "rsl-disabled",
        "request_size_limiting",
        json!({"max_bytez": 1}),
    );
    disabled.enabled = false;

    let config = GatewayConfig {
        plugin_configs: vec![
            disabled,
            plugin_config_for_gate(
                "debugger-typo",
                "transaction_debugger",
                json!({"filtr": {}}),
            ),
        ],
        ..GatewayConfig::default()
    };

    assert!(
        ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(&config)
            .is_empty(),
        "disabled rows and OptionalFailOpen plugins must not reject a CP snapshot"
    );
}

#[test]
fn cp_admission_rejects_an_unknown_plugin_name() {
    let config = GatewayConfig {
        plugin_configs: vec![plugin_config_for_gate(
            "ghost",
            "not_a_real_plugin",
            json!({}),
        )],
        ..GatewayConfig::default()
    };

    let errors =
        ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(&config);
    assert!(
        errors.iter().any(|error| error.contains("ghost")),
        "an unknown plugin name fails closed on every serving mode and must not be \
         broadcast: {errors:?}"
    );
}

#[test]
fn serving_mode_quarantine_drops_only_unconstructible_optional_plugins() {
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    // `database` mode may omit broken optional instrumentation for in-band
    // repair, but must retain broken fail-closed controls so shared validation
    // rejects the candidate rather than serving without them.
    let mut config = GatewayConfig {
        plugin_configs: vec![
            plugin_config_for_gate(
                "rsl-ok",
                "request_size_limiting",
                json!({"max_bytes": 1024}),
            ),
            plugin_config_for_gate(
                "rsl-typo",
                "request_size_limiting",
                json!({"max_bytes": 1024, "max_bytez": 1}),
            ),
            plugin_config_for_gate(
                "debugger-typo",
                "transaction_debugger",
                json!({"filtr": {}}),
            ),
            plugin_config_for_gate("cid", "correlation_id", json!({})),
        ],
        ..GatewayConfig::default()
    };

    let quarantined =
        ferrum_edge::_test_support::quarantine_unconstructible_plugin_configs_for_test(&mut config);

    assert_eq!(quarantined.len(), 1, "only the bad row is quarantined");
    assert!(
        quarantined[0].contains("debugger-typo"),
        "the quarantine message names the offending plugin config: {quarantined:?}"
    );
    let surviving: Vec<&str> = config
        .plugin_configs
        .iter()
        .map(|pc| pc.id.as_str())
        .collect();
    assert_eq!(surviving, vec!["rsl-ok", "rsl-typo", "cid"]);
    assert!(
        ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(&config)
            .iter()
            .any(|error| error.contains("rsl-typo")),
        "the retained FailClosed plugin must still reject runtime publication"
    );
}

#[test]
fn serving_mode_quarantine_keeps_rows_that_a_proxy_association_references() {
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    // Every association must resolve, so removing the row a proxy lists would
    // make the rejecting contract refuse the snapshot the quarantine is meant
    // to save. The plugin cache omits the retained rows instead.
    let proxy = |id: &str, plugin_config_id: &str| -> ferrum_edge::config::types::Proxy {
        serde_json::from_value(json!({
            "id": id,
            "listen_path": format!("/{id}"),
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": 8080,
            "plugins": [{"plugin_config_id": plugin_config_id}],
        }))
        .expect("proxy fixture")
    };
    let malformed = |id: &str, scope: PluginScope, proxy_id: Option<&str>| {
        let mut row = plugin_config_for_gate(id, "transaction_debugger", json!({"filtr": {}}));
        row.scope = scope;
        row.proxy_id = proxy_id.map(str::to_string);
        row
    };
    let mut config = GatewayConfig {
        proxies: vec![proxy("one", "scoped-typo"), proxy("two", "group-typo")],
        plugin_configs: vec![
            malformed("global-typo", PluginScope::Global, None),
            malformed("scoped-typo", PluginScope::Proxy, Some("one")),
            malformed("group-typo", PluginScope::ProxyGroup, None),
            malformed("unattached-group-typo", PluginScope::ProxyGroup, None),
        ],
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let quarantined =
        ferrum_edge::_test_support::quarantine_unconstructible_plugin_configs_for_test(&mut config);

    let expected = [
        "global-typo",
        "scoped-typo",
        "group-typo",
        "unattached-group-typo",
    ];
    assert_eq!(quarantined.len(), expected.len(), "{quarantined:?}");
    for (message, id) in quarantined.iter().zip(expected) {
        assert!(
            message.contains(&format!("{id:?}")),
            "every refused row is reported, in snapshot order: {quarantined:?}"
        );
    }
    let surviving: Vec<&str> = config
        .plugin_configs
        .iter()
        .map(|pc| pc.id.as_str())
        .collect();
    assert_eq!(surviving, vec!["scoped-typo", "group-typo"]);
    let errors =
        ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(&config);
    assert!(
        errors.is_empty(),
        "a quarantined row must not reject the snapshot: {errors:?}"
    );
}

#[test]
fn serving_mode_quarantine_covers_schema_ref_plugins() {
    let _env = crate::unit::env_lock::EnvGuard::new(&[]);
    // A plugin with a `schema_ref` is constructed in the staged schema graph,
    // so a refusal there must reach the quarantine too. A reference that does
    // not resolve is a graph error and still rejects the snapshot.
    let mut config = GatewayConfig {
        plugin_configs: vec![
            plugin_config_for_gate(
                "schemas",
                "transaction_log_schema",
                json!({"schemas": {"audit": {}}}),
            ),
            plugin_config_for_gate(
                "referrer-typo",
                "transaction_debugger",
                json!({"schema_ref": "audit", "filtr": {}}),
            ),
            plugin_config_for_gate(
                "dangling",
                "transaction_debugger",
                json!({"schema_ref": "missing"}),
            ),
        ],
        ..GatewayConfig::default()
    };
    config.normalize_fields();

    let quarantined =
        ferrum_edge::_test_support::quarantine_unconstructible_plugin_configs_for_test(&mut config);

    assert_eq!(quarantined.len(), 1, "{quarantined:?}");
    assert!(
        quarantined[0].contains("referrer-typo"),
        "the message names the refused row: {quarantined:?}"
    );
    let surviving: Vec<&str> = config
        .plugin_configs
        .iter()
        .map(|pc| pc.id.as_str())
        .collect();
    assert_eq!(surviving, vec!["schemas", "dangling"]);
    let errors =
        ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test(&config);
    assert!(
        errors.len() == 1 && errors[0].contains("dangling"),
        "only the dangling reference rejects the snapshot: {errors:?}"
    );
}

#[test]
fn database_mode_quarantines_instead_of_exiting_before_the_admin_listener() {
    // The defect was an ordering one: `ProxyState::new` ran before the admin
    // listener bound, so a row no serving mode could construct exited the
    // process with no in-band repair path. Serving-mode full loads now
    // quarantine; CP loads never do.
    let db_loader = include_str!("../../../src/config/db_loader.rs");
    let mongo = include_str!("../../../src/config/mongo_store.rs");
    for (label, source) in [("sqlx", db_loader), ("mongo", mongo)] {
        let quarantine = source
            .find("quarantine_unconstructible_plugin_configs(")
            .unwrap_or_else(|| panic!("{label} full load must quarantine plugin configs"));
        let rejecting = source
            .find("collect_rejecting_runtime_config_errors(&config)")
            .unwrap_or_else(|| panic!("{label} full load must keep the rejecting contract"));
        assert!(
            quarantine < rejecting,
            "{label}: quarantine must run BEFORE the rejecting contract, or the load still \
             fails and the admin listener never binds"
        );
        assert!(
            source.contains("matches!(purpose, FullConfigLoadPurpose::Runtime)"),
            "{label}: only serving-mode loads may quarantine"
        );
    }

    let database_mode = include_str!("../../../src/modes/database.rs");
    assert!(
        database_mode.contains("cfg.quarantined_plugin_configs.is_empty()"),
        "database startup must raise config_rejected when the load quarantined a row"
    );
    assert!(
        database_mode.contains("quarantined_plugin_configs: usize"),
        "the poll-loop commit must know a reload quarantined a row so it does not clear \
         config_rejected"
    );
}
