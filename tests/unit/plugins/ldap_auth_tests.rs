//! Tests for ldap_auth plugin — config validation and credential extraction.
//!
//! The protocol-mock tests below also exercise bind, search-then-bind, and
//! group-authorization behavior through the public plugin interface. Live
//! directory behavior is covered by the LDAP service-integration suite.

use ferrum_edge::config::{BackendAllowIps, BackendEgressPolicy, PoolConfig};
use ferrum_edge::consumer_index::ConsumerIndex;
use ferrum_edge::dns::{DnsCache, DnsConfig};
use ferrum_edge::plugins::{
    HTTP_FAMILY_PROTOCOLS, Plugin, PluginHttpClient, PluginResult, RequestContext,
    ldap_auth::{LDAP_AUTH_MAX_CACHE_TTL_SECONDS, LdapAuth},
    priority,
};
use hickory_resolver::proto::{
    op::Message,
    rr::{RData, Record, RecordType},
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use super::plugin_utils::{
    assert_continue, assert_reject, assert_reject_body, context_with_materialized_raw_header,
};

fn http_client() -> PluginHttpClient {
    PluginHttpClient::default()
}

fn production_egress_policy() -> BackendEgressPolicy {
    BackendEgressPolicy::from_allow_ips(BackendAllowIps::Both)
}

fn http_client_with_dns(
    resolver_addr: SocketAddr,
    policy: BackendEgressPolicy,
    ca_bundle_path: Option<&str>,
) -> PluginHttpClient {
    http_client_with_dns_config(
        DnsConfig {
            resolver_addresses: Some(resolver_addr.to_string()),
            try_tcp_on_error: false,
            ..DnsConfig::default()
        },
        policy,
        ca_bundle_path,
    )
}

fn http_client_with_dns_config(
    mut config: DnsConfig,
    policy: BackendEgressPolicy,
    ca_bundle_path: Option<&str>,
) -> PluginHttpClient {
    config.backend_allow_ips = policy.clone();
    let dns_cache = DnsCache::new(config);
    PluginHttpClient::new(
        &PoolConfig::default(),
        dns_cache,
        1_000,
        0,
        100,
        false,
        ca_bundle_path,
        Arc::new(Vec::new()),
        "default",
        policy,
        Arc::new(Vec::new()),
        0,
    )
}

fn make_ctx() -> RequestContext {
    RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/test".to_string(),
    )
}

fn basic_header(user: &str, pass: &str) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", user, pass));
    format!("Basic {}", encoded)
}

// ─── Config validation tests ─────────────────────────────────────────────

#[test]
fn test_missing_ldap_url_rejected() {
    let result = LdapAuth::new(&json!({}), http_client());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("ldap_url"));
}

#[test]
fn test_empty_ldap_url_rejected() {
    let result = LdapAuth::new(&json!({ "ldap_url": "" }), http_client());
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("ldap_url"));
}

#[test]
fn test_invalid_config_types_rejected() {
    let invalid_configs = [
        json!(null),
        json!(""),
        json!({
            "ldap_url": 123,
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": 123
        }),
        json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "starttls": "yes"
        }),
        json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "required_groups": "admins"
        }),
        json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "connect_timeout_seconds": 0
        }),
        json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "max_cache_entries": 0
        }),
    ];

    for config in invalid_configs {
        assert!(
            LdapAuth::new(&config, http_client()).is_err(),
            "config should be rejected: {config}"
        );
    }
}

#[test]
fn test_invalid_ldap_url_scheme_rejected() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "http://ldap.example.com",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    );
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("ldap://"));
}

#[test]
fn test_malformed_ldap_url_rejected() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://[not-ipv6",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    );
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("valid URL"));
}

#[test]
fn test_ldap_url_empty_authority_rejected() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldap:///dc=example,dc=com",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    );
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("hostname"));
}

#[test]
fn rendered_ldap_missing_hostname_keeps_field_after_url_normalization() {
    // URL parsing removes the embedded tab; the raw authority is nonempty,
    // so this reaches the parsed-host check rather than the raw-authority guard.
    let error = LdapAuth::new(
        &json!({"ldap_url": "ldap://\t/LDAP_RESIDUAL_SECRET"}),
        http_client(),
    )
    .err()
    .expect("a URL without a parsed hostname must reject construction");
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
    assert_eq!(rendered, "ldap_auth: `ldap_url` must include a hostname");
    assert!(!rendered.contains("LDAP_RESIDUAL_SECRET"), "{rendered}");
}

#[test]
fn test_no_bind_mode_rejected() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636"
        }),
        http_client(),
    );
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("bind_dn_template"));
}

#[test]
fn test_direct_bind_valid() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    );
    assert!(result.is_ok());
}

#[test]
fn test_ldaps_url_valid() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    );
    assert!(result.is_ok());
}

#[test]
fn test_bind_dn_template_missing_placeholder_rejected() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid=admin,ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    );
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("{username}"));
}

#[test]
fn test_search_then_bind_valid() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(&(objectClass=person)(uid={username}))",
            "canonical_identity_attribute": "uid",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "admin_password"
        }),
        http_client(),
    );
    assert!(result.is_ok());
}

#[test]
fn test_search_bind_without_service_account_rejected() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(&(objectClass=person)(uid={username}))"
        }),
        http_client(),
    );
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("service_account_dn"));
}

#[test]
fn test_search_filter_missing_placeholder_rejected() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(&(objectClass=person)(uid=admin))",
            "canonical_identity_attribute": "uid",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "admin_password"
        }),
        http_client(),
    );
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("{username}"));
}

#[test]
fn test_starttls_with_ldaps_rejected() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "starttls": true
        }),
        http_client(),
    );
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("starttls"));
}

#[test]
fn test_starttls_with_ldap_valid() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://ldap.example.com:389",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "starttls": true
        }),
        http_client(),
    );
    assert!(result.is_ok());
}

#[test]
fn test_required_groups_without_group_base_dn_rejected() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "required_groups": ["admins"]
        }),
        http_client(),
    );
    assert!(result.is_err());
    assert!(result.err().unwrap().contains("group_base_dn"));
}

#[test]
fn test_required_groups_with_group_base_dn_valid() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "required_groups": ["admins", "developers"],
            "group_base_dn": "ou=groups,dc=example,dc=com"
        }),
        http_client(),
    );
    assert!(result.is_ok());
}

#[test]
fn test_required_groups_direct_bind_without_service_account_accepted() {
    // Finding #33: direct-bind + required_groups with no service account is a
    // footgun (the group search falls back to an ANONYMOUS bind, which many
    // directories restrict). The plugin emits a startup warning but does NOT
    // reject the config — anonymous group search is legitimate on directories
    // that permit it, so failing construction would break valid deployments.
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "required_groups": ["admins"],
            "group_base_dn": "ou=groups,dc=example,dc=com"
        }),
        http_client(),
    );
    assert!(
        result.is_ok(),
        "direct-bind + required_groups without a service account must remain a \
         valid (warned) config, not a hard error"
    );
}

#[test]
fn test_required_groups_with_service_account_accepted() {
    // The recommended configuration: a service account is supplied for the
    // group-membership search, so no anonymous bind is used.
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "required_groups": ["admins"],
            "group_base_dn": "ou=groups,dc=example,dc=com",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "admin_password"
        }),
        http_client(),
    );
    assert!(result.is_ok());
}

#[test]
fn test_custom_group_attribute() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "required_groups": ["admins"],
            "group_base_dn": "ou=groups,dc=example,dc=com",
            "group_attribute": "sAMAccountName"
        }),
        http_client(),
    );
    assert!(plugin.is_ok());
}

#[test]
fn test_cache_ttl_config() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "cache_ttl_seconds": 300
        }),
        http_client(),
    );
    assert!(plugin.is_ok());
}

/// `consumer_mapping` is an ordinary unknown key (no dedicated removed-key
/// diagnostic, issue #7113).
#[test]
fn test_consumer_mapping_is_an_unknown_key() {
    let error = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "consumer_mapping": false
        }),
        http_client(),
    )
    .err()
    .expect("consumer_mapping must be rejected");
    assert!(
        error.contains("unknown configuration key(s): \"config.consumer_mapping\""),
        "{error}"
    );
}

#[test]
fn test_unknown_config_key_rejected() {
    let error = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "required_group": ["admins"]
        }),
        http_client(),
    )
    .err()
    .expect("misspelled authorization key must fail closed");

    assert!(
        error.contains(
            "unknown configuration key(s): \"config.required_group\" (did you mean `required_groups`?)"
        ),
        "{error}"
    );
}

#[test]
fn test_static_custom_group_filter_rejected() {
    let error = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "group_base_dn": "ou=groups,dc=example,dc=com",
            "group_filter": "(cn=admins)",
            "required_groups": ["admins"]
        }),
        http_client(),
    )
    .err()
    .expect("static group filter must not authorize every bound user");

    assert!(
        error.contains("{user_dn}") && error.contains("{username}"),
        "{error}"
    );
}

#[test]
fn test_user_specific_custom_group_filters_accepted() {
    for group_filter in [
        "(&(objectClass=group)(member={user_dn}))",
        "(&(objectClass=posixGroup)(memberUid={username}))",
    ] {
        let result = LdapAuth::new(
            &json!({
                "ldap_url": "ldaps://ldap.example.com:636",
                "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
                "canonical_identity_attribute": "uid",
                "group_base_dn": "ou=groups,dc=example,dc=com",
                "group_filter": group_filter,
                "required_groups": ["admins"]
            }),
            http_client(),
        );
        assert!(
            result.is_ok(),
            "user-specific filter should be valid: {:?}",
            result.err()
        );
    }
}

#[test]
fn test_search_bind_requires_canonical_identity_attribute() {
    let error = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(uid={username})",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "admin-password"
        }),
        http_client(),
    )
    .err()
    .expect("search bind without a canonical identity must fail closed");

    assert!(error.contains("canonical_identity_attribute"), "{error}");
}

#[test]
fn test_cache_ttl_maximum_boundary() {
    let at_max = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "cache_ttl_seconds": LDAP_AUTH_MAX_CACHE_TTL_SECONDS
        }),
        http_client(),
    );
    assert!(
        at_max.is_ok(),
        "documented maximum should be accepted: {:?}",
        at_max.err()
    );

    let above_max = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "cache_ttl_seconds": LDAP_AUTH_MAX_CACHE_TTL_SECONDS + 1
        }),
        http_client(),
    )
    .err()
    .expect("TTL above maximum must be rejected");
    assert!(above_max.contains("cache_ttl_seconds"), "{above_max}");

    let hostile = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "cache_ttl_seconds": u64::MAX
        }),
        http_client(),
    )
    .err()
    .expect("unrepresentable cache expiry must be rejected at construction");
    assert!(hostile.contains("cache_ttl_seconds"), "{hostile}");
}

#[test]
fn test_ldap_resource_boundaries_rejected() {
    for (field, value) in [
        ("connect_timeout_seconds", json!(301)),
        ("request_timeout_seconds", json!(0)),
        ("request_timeout_seconds", json!(301)),
        ("max_concurrent_requests", json!(0)),
        ("max_concurrent_requests", json!(1025)),
    ] {
        let mut config = json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        });
        config[field] = value;
        let error = LdapAuth::new(&config, http_client())
            .err()
            .expect("out-of-range resource bound must be rejected");
        assert!(error.contains(field), "{field}: {error}");
    }
}

#[test]
fn test_remote_plaintext_ldap_requires_explicit_opt_in() {
    let config = json!({
        "ldap_url": "ldap://directory.example.test:389",
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=test",
        "canonical_identity_attribute": "uid"
    });
    let error = LdapAuth::new(&config, http_client())
        .err()
        .expect("remote plaintext LDAP must be rejected by default");
    assert!(
        error.contains("STARTTLS") && error.contains("allow_plaintext"),
        "{error}"
    );

    let mut opted_in = config;
    opted_in["allow_plaintext"] = json!(true);
    assert!(LdapAuth::new(&opted_in, http_client()).is_ok());
}

#[test]
fn test_loopback_plaintext_ldap_remains_available_for_local_testing() {
    for ldap_url in [
        "ldap://127.0.0.1:389",
        "ldap://[::1]:389",
        "ldap://localhost:389",
    ] {
        let result = LdapAuth::new(
            &json!({
                "ldap_url": ldap_url,
                "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
                "canonical_identity_attribute": "uid"
            }),
            http_client(),
        );
        assert!(
            result.is_ok(),
            "loopback URL should be accepted: {ldap_url}"
        );
    }
}

#[test]
fn test_embedded_ldap_url_credentials_rejected() {
    let error = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://admin:secret@ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .err()
    .expect("embedded URL credentials must be rejected");
    assert!(error.contains("embedded credentials"), "{error}");
    assert!(
        !error.contains("secret@"),
        "secret leaked in error: {error}"
    );
}

#[test]
fn test_malformed_service_account_password_errors_are_redacted() {
    for malformed in [
        json!({"value": "never-log-object-secret"}),
        json!(["never-log-array-secret"]),
        json!(123456789),
        json!(null),
    ] {
        let error = LdapAuth::new(
            &json!({
                "ldap_url": "ldaps://ldap.example.com:636",
                "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
                "canonical_identity_attribute": "uid",
                "service_account_password": malformed
            }),
            http_client(),
        )
        .err()
        .expect("non-string service account password must be rejected");

        assert!(error.contains("service_account_password"), "{error}");
        assert!(
            !error.contains("never-log"),
            "secret leaked in error: {error}"
        );
        assert!(
            !error.contains("123456789"),
            "secret-like value leaked in error: {error}"
        );
    }
}

// ─── Plugin trait tests ──────────────────────────────────────────────────

#[test]
fn test_plugin_name() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();
    assert_eq!(plugin.name(), "ldap_auth");
}

#[test]
fn test_is_auth_plugin() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();
    assert!(plugin.is_auth_plugin());
}

#[test]
fn test_priority() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();
    assert_eq!(plugin.priority(), priority::LDAP_AUTH);
    assert_eq!(plugin.priority(), 1250);
}

#[test]
fn test_ldap_auth_plugin_contract() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();

    assert_eq!(plugin.supported_protocols(), HTTP_FAMILY_PROTOCOLS);
    assert!(plugin.is_auth_plugin());
    // `hide_credentials` defaults to true, so the Basic credential is removed
    // from the backend request in `before_proxy`.
    assert!(plugin.modifies_request_headers());
    assert!(!plugin.modifies_request_body());
    assert!(!plugin.requires_request_body_before_before_proxy());
    assert!(!plugin.requires_request_body_before_authenticate());
    assert!(!plugin.needs_request_body_bytes());
    assert!(!plugin.requires_request_body_buffering());
    assert!(!plugin.requires_response_body_buffering());
    assert!(!plugin.applies_after_proxy_on_reject());
}

#[test]
fn test_warmup_hostnames_ldap() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://ldap.example.com:389",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "allow_plaintext": true
        }),
        http_client(),
    )
    .unwrap();
    assert_eq!(plugin.warmup_hostnames(), vec!["ldap.example.com"]);
}

#[test]
fn test_warmup_hostnames_ldaps() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://secure-ldap.corp.internal:636",
            "bind_dn_template": "uid={username},ou=users,dc=corp,dc=internal",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();
    assert_eq!(plugin.warmup_hostnames(), vec!["secure-ldap.corp.internal"]);
}

#[test]
fn test_warmup_hostnames_unbrackets_ipv6_ldap_url() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://[2001:db8::50]:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();

    assert_eq!(plugin.warmup_hostnames(), vec!["2001:db8::50"]);
}

// ─── Authenticate credential extraction tests ────────────────────────────
// These test the credential parsing path without requiring an LDAP server.
// The LDAP connection will fail, but we can verify header parsing rejects.

#[tokio::test]
async fn test_missing_authorization_header() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    let consumer_index = ConsumerIndex::new(&[]);

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_continue(result);
    assert!(ctx.identified_consumer.is_none());
    assert!(ctx.authenticated_identity.is_none());
    assert!(ctx.authenticated_identity_header.is_none());
}

#[tokio::test]
async fn test_non_basic_auth_scheme_rejected() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    ctx.headers
        .insert("authorization".to_string(), "Bearer some-token".to_string());
    let consumer_index = ConsumerIndex::new(&[]);

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject(result, Some(401));
}

#[tokio::test]
async fn test_invalid_base64_rejected() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        "Basic !!!invalid!!!".to_string(),
    );
    let consumer_index = ConsumerIndex::new(&[]);

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject(result, Some(401));
}

#[tokio::test]
async fn test_missing_colon_in_credentials_rejected() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    // Encode "nocolon" without a colon separator
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode("nocolon");
    ctx.headers
        .insert("authorization".to_string(), format!("Basic {}", encoded));
    let consumer_index = ConsumerIndex::new(&[]);

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject(result, Some(401));
}

#[tokio::test]
async fn test_empty_username_rejected() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    ctx.headers
        .insert("authorization".to_string(), basic_header("", "password"));
    let consumer_index = ConsumerIndex::new(&[]);

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject(result, Some(401));
}

#[tokio::test]
async fn test_empty_password_rejected_without_contacting_ldap() {
    // RFC 4513 §5.1.2: simple bind with empty password is treated as an
    // unauthenticated bind by many directories (notably Active Directory),
    // and would silently succeed for any username. The plugin must reject
    // empty passwords up front, before they reach the server.
    //
    // Point at a guaranteed-closed loopback port rather than a public DNS
    // name — sandboxed CI runners may have no DNS, and a slow resolver
    // could make this test flaky even when the short-circuit works. A
    // closed loopback port gives immediate connection refusal if the
    // plugin ever regressed and actually attempted a bind.
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://127.0.0.1:1",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    ctx.headers
        .insert("authorization".to_string(), basic_header("alice", ""));
    let consumer_index = ConsumerIndex::new(&[]);

    // The test should complete quickly (no LDAP roundtrip).
    let start = std::time::Instant::now();
    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject(result, Some(401));
    assert!(
        start.elapsed() < std::time::Duration::from_millis(500),
        "Empty-password rejection must short-circuit before contacting LDAP"
    );
}

/// Canonical identity the direct-bind mock servers report for the bound entry.
/// Direct bind never exports the presented login, so successful mock flows land
/// on this value regardless of how the client spelled its username.
const DIRECT_BIND_CANONICAL_IDENTITY: &str = "canonical-alice";

/// Answer the base-scope search that direct bind issues on the bound DN to read
/// `canonical_identity_attribute`. ldap3 numbers it message ID 2 on a
/// connection whose bind was message ID 1.
async fn answer_canonical_identity_search<S>(stream: &mut S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    if try_read_ldap_message_bytes(stream).await.is_err() {
        return;
    }
    let _ = stream
        .write_all(&search_result_entry(
            2,
            "uid=canonical-alice,ou=users,dc=example,dc=com",
            &[("uid", &[DIRECT_BIND_CANONICAL_IDENTITY])],
        ))
        .await;
    let _ = stream.write_all(&search_result_done(2, 0)).await;
    let _ = stream.flush().await;
}

/// Minimal mock LDAP server: accepts one TCP connection, reads the client's
/// first request (the simple bind), and replies with a `bindResponse` carrying
/// the provided `resultCode`. ldap3 assigns message ID 1 to the first operation
/// on a fresh connection, so the response is encoded at message ID 1.
///
/// LDAPMessage ::= SEQUENCE { messageID INTEGER (1), BindResponse }
/// BindResponse ::= [APPLICATION 1] SEQUENCE { resultCode ENUMERATED,
///                                             matchedDN "", diagnosticMessage "" }
async fn spawn_bind_response_ldap_server(result_code: u8) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock LDAP server");
    let port = listener.local_addr().expect("mock LDAP local addr").port();

    let task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            // Drain the bind request so ldap3 doesn't see a half-open peer.
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;

            // bindResponse, messageID 1, caller-provided resultCode.
            let response: [u8; 14] = [
                0x30,
                0x0c, // LDAPMessage SEQUENCE, len 12
                0x02,
                0x01,
                0x01, // messageID INTEGER 1
                0x61,
                0x07, // [APPLICATION 1] BindResponse, len 7
                0x0a,
                0x01,
                result_code, // resultCode ENUMERATED
                0x04,
                0x00, // matchedDN ""
                0x04,
                0x00, // diagnosticMessage ""
            ];
            let _ = stream.write_all(&response).await;
            let _ = stream.flush().await;
            if result_code == 0 {
                answer_canonical_identity_search(&mut stream).await;
            }
            // Hold the connection briefly so the client reads the response
            // before the socket is torn down.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    });

    (port, task)
}

#[derive(Clone)]
enum TestDnsAnswers {
    Addresses(Vec<IpAddr>),
    DropQueries,
}

struct TestDnsServer {
    addr: SocketAddr,
    answers: Arc<RwLock<TestDnsAnswers>>,
    query_count: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl TestDnsServer {
    async fn spawn(initial_answers: Vec<IpAddr>) -> Self {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind test DNS server");
        let addr = socket.local_addr().expect("test DNS server address");
        let answers = Arc::new(RwLock::new(TestDnsAnswers::Addresses(initial_answers)));
        let query_count = Arc::new(AtomicUsize::new(0));
        let task_answers = Arc::clone(&answers);
        let task_query_count = Arc::clone(&query_count);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 2_048];
            loop {
                let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                    break;
                };
                let Ok(request) = Message::from_vec(&buffer[..length]) else {
                    continue;
                };
                let Some(query) = request.queries.first().cloned() else {
                    continue;
                };
                task_query_count.fetch_add(1, Ordering::Relaxed);
                let current_answers = task_answers.read().expect("read test DNS answers").clone();
                let TestDnsAnswers::Addresses(addresses) = current_answers else {
                    continue;
                };

                let mut response = request.into_response();
                for address in addresses {
                    let data = match (query.query_type(), address) {
                        (RecordType::A, IpAddr::V4(address)) => RData::A(address.into()),
                        (RecordType::AAAA, IpAddr::V6(address)) => RData::AAAA(address.into()),
                        _ => continue,
                    };
                    response.add_answer(Record::from_rdata(query.name().clone(), 1, data));
                }
                let Ok(encoded) = response.to_vec() else {
                    continue;
                };
                let _ = socket.send_to(&encoded, peer).await;
            }
        });

        Self {
            addr,
            answers,
            query_count,
            task,
        }
    }

    fn set_answers(&self, answers: TestDnsAnswers) {
        *self.answers.write().expect("write test DNS answers") = answers;
    }

    fn queries(&self) -> usize {
        self.query_count.load(Ordering::Relaxed)
    }
}

impl Drop for TestDnsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_bind_response_ldap_server_at(
    bind_addr: SocketAddr,
    result_code: u8,
) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(bind_addr)
        .await
        .expect("bind address-specific LDAP server");
    let port = listener
        .local_addr()
        .expect("address-specific LDAP local addr")
        .port();
    let task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0u8; 1_024];
            let _ = stream.read(&mut buffer).await;
            let _ = stream.write_all(&bind_response(1, result_code)).await;
            if result_code == 0 {
                answer_canonical_identity_search(&mut stream).await;
            }
        }
    });
    (port, task)
}

fn assert_backend_rejection_hides_credentials(result: PluginResult, credentials: &[&str]) {
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 500);
            assert_eq!(
                body,
                r#"{"error":"LDAP authentication temporarily unavailable"}"#
            );
            for credential in credentials {
                assert!(
                    !body.contains(credential),
                    "LDAP backend response exposed a bind credential"
                );
            }
        }
        other => panic!("expected LDAP backend rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn test_direct_bind_dials_fresh_screened_ipv4_answer() {
    let (port, ldap_task) = spawn_bind_response_ldap_server(0).await;
    let dns = TestDnsServer::spawn(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]).await;
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://directory.test:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "allow_plaintext": true,
        }),
        http_client_with_dns(dns.addr, production_egress_policy(), None),
    )
    .expect("valid hostname direct-bind config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);
    assert!(dns.queries() >= 2, "dial lookup must query A and AAAA");
    ldap_task.await.expect("IPv4 LDAP bind server");
}

#[tokio::test]
async fn test_direct_bind_dials_fresh_screened_ipv6_answer() {
    let (port, ldap_task) =
        spawn_bind_response_ldap_server_at(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0), 0)
            .await;
    let dns = TestDnsServer::spawn(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]).await;
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://directory.test:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "allow_plaintext": true,
        }),
        http_client_with_dns(dns.addr, production_egress_policy(), None),
    )
    .expect("valid IPv6 hostname direct-bind config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);
    ldap_task.await.expect("IPv6 LDAP bind server");
}

#[tokio::test]
async fn test_mixed_ipv4_ipv6_answer_fails_before_any_starttls_dial() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mixed-answer LDAP sentinel");
    let port = listener
        .local_addr()
        .expect("mixed-answer LDAP addr")
        .port();
    let dns = TestDnsServer::spawn(vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "fe80::1".parse().expect("link-local IPv6"),
    ])
    .await;
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://directory.test:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "starttls": true,
            "connect_timeout_seconds": 1
        }),
        http_client_with_dns(dns.addr, production_egress_policy(), None),
    )
    .expect("valid STARTTLS config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_backend_rejection_hides_credentials(result, &["user-secret"]);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "an allowed decoy must not be dialed when any answer is denied"
    );
}

#[tokio::test]
async fn test_search_bind_re_resolves_and_blocks_denied_rebind() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind rebinding LDAP server");
    let port = listener.local_addr().expect("rebinding LDAP addr").port();
    let dns = TestDnsServer::spawn(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]).await;
    let answer_state = Arc::clone(&dns.answers);
    let ldap_task = tokio::spawn(async move {
        let (mut service_stream, _) = listener.accept().await.expect("accept service bind");
        read_ldap_message(&mut service_stream).await;
        service_stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write service bind response");
        read_ldap_message(&mut service_stream).await;
        service_stream
            .write_all(&search_result_entry(
                2,
                "uid=alice,ou=users,dc=example,dc=com",
                &[("uid", &["alice"])],
            ))
            .await
            .expect("write search entry");
        *answer_state.write().expect("write rebound DNS answer") =
            TestDnsAnswers::Addresses(vec!["169.254.169.254".parse().expect("metadata IP")]);
        service_stream
            .write_all(&search_result_done(2, 0))
            .await
            .expect("write search completion");
        drop(service_stream);

        assert!(
            tokio::time::timeout(Duration::from_millis(500), listener.accept())
                .await
                .is_err(),
            "the post-search user bind must not reach the original LDAP listener"
        );
    });
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://directory.test:{port}"),
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(uid={username})",
            "canonical_identity_attribute": "uid",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "service-secret",
            "allow_plaintext": true,
            "connect_timeout_seconds": 1
        }),
        http_client_with_dns(dns.addr, production_egress_policy(), None),
    )
    .expect("valid rebinding search-bind config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_backend_rejection_hides_credentials(result, &["service-secret", "user-secret"]);
    assert!(
        dns.queries() >= 4,
        "service and user connections must each issue fresh A/AAAA lookups"
    );
    ldap_task.await.expect("rebinding LDAP server");
}

#[tokio::test]
async fn test_literal_denial_is_enforced_at_dial_time() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://169.254.169.254:389",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "allow_plaintext": true,
            "connect_timeout_seconds": 1
        }),
        PluginHttpClient::default_with_backend_allow_ips(production_egress_policy()),
    )
    .expect("literal endpoint reaches runtime policy backstop");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "literal-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_backend_rejection_hides_credentials(result, &["literal-secret"]);
}

#[tokio::test]
async fn test_plaintext_localhost_exception_rejects_non_loopback_override() {
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plaintext-loopback sentinel");
    let port = listener
        .local_addr()
        .expect("plaintext-loopback sentinel addr")
        .port();
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://localhost:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "connect_timeout_seconds": 1
        }),
        http_client_with_dns_config(
            DnsConfig {
                global_overrides: HashMap::from([("localhost".to_string(), "0.0.0.0".to_string())]),
                ..DnsConfig::default()
            },
            BackendEgressPolicy::unrestricted(),
            None,
        ),
    )
    .expect("localhost keeps the development loopback exception");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "loopback-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_backend_rejection_hides_credentials(result, &["loopback-secret"]);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "the plaintext localhost exception must not follow a non-loopback override"
    );
}

#[tokio::test]
async fn test_dial_resolution_timeout_is_bounded() {
    let dns = TestDnsServer::spawn(Vec::new()).await;
    dns.set_answers(TestDnsAnswers::DropQueries);
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://directory.test:389",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "allow_plaintext": true,
            "connect_timeout_seconds": 1
        }),
        http_client_with_dns(dns.addr, production_egress_policy(), None),
    )
    .expect("valid bounded resolver config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "timeout-secret"),
    );
    let started = std::time::Instant::now();

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_backend_rejection_hides_credentials(result, &["timeout-secret"]);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "DNS and connection establishment must share the configured bound"
    );
    assert!(dns.queries() >= 1, "the test resolver was not queried");
}

#[tokio::test]
async fn test_dial_resolver_empty_response_fails_closed() {
    let dns = TestDnsServer::spawn(Vec::new()).await;
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://missing.directory.test:389",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "allow_plaintext": true,
            "connect_timeout_seconds": 1
        }),
        http_client_with_dns(dns.addr, production_egress_policy(), None),
    )
    .expect("valid resolver-error config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "resolver-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_backend_rejection_hides_credentials(result, &["resolver-secret"]);
    assert!(dns.queries() >= 2, "both address families must be queried");
}

#[tokio::test]
async fn test_ldaps_keeps_configured_hostname_for_certificate_verification() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
    use std::io::Write;
    use tempfile::NamedTempFile;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let ca_key =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate LDAP test CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("LDAP test CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .expect("self-sign LDAP test CA");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate LDAP leaf key");
    let leaf_params =
        CertificateParams::new(vec!["directory.test".to_string()]).expect("LDAP leaf params");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign LDAP leaf");

    let mut ca_file = NamedTempFile::new().expect("create LDAP CA bundle");
    ca_file
        .write_all(ca_cert.pem().as_bytes())
        .expect("write LDAP CA bundle");
    let certs = CertificateDer::pem_slice_iter(leaf_cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse LDAP leaf certificate");
    let key = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes())
        .expect("parse LDAP leaf key");
    let server_config =
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
            .with_safe_default_protocol_versions()
            .expect("LDAP TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("LDAP TLS server config");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind LDAPS server");
    let port = listener.local_addr().expect("LDAPS server addr").port();
    let tls_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept LDAPS connection");
        let mut stream = TlsAcceptor::from(Arc::new(server_config))
            .accept(stream)
            .await
            .expect("accept hostname-verified TLS");
        let _request = try_read_ldap_message_bytes(&mut stream)
            .await
            .expect("read LDAPS bind");
        stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write LDAPS bind response");
        answer_canonical_identity_search(&mut stream).await;
    });
    let dns = TestDnsServer::spawn(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]).await;
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldaps://directory.test:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "connect_timeout_seconds": 2
        }),
        http_client_with_dns(
            dns.addr,
            production_egress_policy(),
            ca_file.path().to_str(),
        ),
    )
    .expect("valid hostname-verified LDAPS config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "tls-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);
    tls_task.await.expect("LDAPS server");
}

fn ber_tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(contents.len() + 4);
    encoded.push(tag);
    if contents.len() < 128 {
        encoded.push(contents.len() as u8);
    } else if contents.len() <= u8::MAX as usize {
        encoded.extend_from_slice(&[0x81, contents.len() as u8]);
    } else {
        encoded.push(0x82);
        encoded.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    }
    encoded.extend_from_slice(contents);
    encoded
}

fn ldap_message(message_id: u8, protocol_op: &[u8]) -> Vec<u8> {
    let mut contents = ber_tlv(0x02, &[message_id]);
    contents.extend_from_slice(protocol_op);
    ber_tlv(0x30, &contents)
}

fn bind_response(message_id: u8, result_code: u8) -> Vec<u8> {
    ldap_message(
        message_id,
        &ber_tlv(0x61, &[0x0a, 0x01, result_code, 0x04, 0x00, 0x04, 0x00]),
    )
}

fn search_result_entry(message_id: u8, dn: &str, attributes: &[(&str, &[&str])]) -> Vec<u8> {
    let mut attribute_list = Vec::new();
    for (name, values) in attributes {
        let mut partial_attribute = ber_tlv(0x04, name.as_bytes());
        let mut encoded_values = Vec::new();
        for value in *values {
            encoded_values.extend_from_slice(&ber_tlv(0x04, value.as_bytes()));
        }
        partial_attribute.extend_from_slice(&ber_tlv(0x31, &encoded_values));
        attribute_list.extend_from_slice(&ber_tlv(0x30, &partial_attribute));
    }

    let mut entry = ber_tlv(0x04, dn.as_bytes());
    entry.extend_from_slice(&ber_tlv(0x30, &attribute_list));
    ldap_message(message_id, &ber_tlv(0x64, &entry))
}

fn search_result_done(message_id: u8, result_code: u8) -> Vec<u8> {
    ldap_message(
        message_id,
        &ber_tlv(0x65, &[0x0a, 0x01, result_code, 0x04, 0x00, 0x04, 0x00]),
    )
}

async fn try_read_ldap_message_bytes<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    assert_eq!(header[0], 0x30, "LDAP message must be a BER sequence");
    let body_len = if header[1] & 0x80 == 0 {
        usize::from(header[1])
    } else {
        let length_octets = usize::from(header[1] & 0x7f);
        let mut encoded_len = vec![0u8; length_octets];
        stream.read_exact(&mut encoded_len).await?;
        encoded_len
            .into_iter()
            .fold(0usize, |length, octet| (length << 8) | usize::from(octet))
    };
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn read_ldap_message_bytes(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    try_read_ldap_message_bytes(stream)
        .await
        .expect("read LDAP message")
}

async fn read_ldap_message(stream: &mut tokio::net::TcpStream) {
    let _ = read_ldap_message_bytes(stream).await;
}

fn ldap_message_contains(message: &[u8], value: &str) -> bool {
    message
        .windows(value.len())
        .any(|window| window == value.as_bytes())
}

async fn spawn_search_bind_server(
    entries: Vec<(String, String, String)>,
    accept_user_bind: bool,
) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind search-bind LDAP server");
    let port = listener
        .local_addr()
        .expect("search-bind LDAP local addr")
        .port();
    let task = tokio::spawn(async move {
        let (mut service_stream, _) = listener.accept().await.expect("accept service bind");
        read_ldap_message(&mut service_stream).await;
        service_stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write service bind success");

        read_ldap_message(&mut service_stream).await;
        for (dn, attribute_name, attribute_value) in entries {
            service_stream
                .write_all(&search_result_entry(
                    2,
                    &dn,
                    &[(attribute_name.as_str(), &[attribute_value.as_str()])],
                ))
                .await
                .expect("write user search entry");
        }
        service_stream
            .write_all(&search_result_done(2, 0))
            .await
            .expect("write user search done");
        drop(service_stream);

        if accept_user_bind {
            let (mut user_stream, _) = listener.accept().await.expect("accept user bind");
            read_ldap_message(&mut user_stream).await;
            user_stream
                .write_all(&bind_response(1, 0))
                .await
                .expect("write user bind success");
        }
    });
    (port, task)
}

#[tokio::test]
async fn test_search_bind_uses_canonical_entry_identity() {
    let (port, task) = spawn_search_bind_server(
        vec![(
            "uid=canonical-alice,ou=users,dc=example,dc=com".to_string(),
            "UID".to_string(),
            "canonical-alice".to_string(),
        )],
        true,
    )
    .await;
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(uid={username})",
            "canonical_identity_attribute": "uid",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "service-secret",
        }),
        http_client(),
    )
    .expect("valid search-bind config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("presented-alias", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);
    assert_eq!(
        ctx.authenticated_identity.as_deref(),
        Some("canonical-alice")
    );
    assert_eq!(
        ctx.authenticated_identity_header.as_deref(),
        Some("canonical-alice")
    );
    task.abort();
}

/// Mock direct-bind directory that serves `connections` sequential
/// authentications. Every bind succeeds and every canonical-identity search
/// answers with the same entry, mirroring a real directory that matches the
/// login attribute case- and whitespace-insensitively.
async fn spawn_direct_bind_server(connections: usize) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind direct-bind LDAP server");
    let port = listener
        .local_addr()
        .expect("direct-bind LDAP local addr")
        .port();
    let task = tokio::spawn(async move {
        for _ in 0..connections {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            if try_read_ldap_message_bytes(&mut stream).await.is_err() {
                return;
            }
            if stream.write_all(&bind_response(1, 0)).await.is_err() {
                return;
            }
            answer_canonical_identity_search(&mut stream).await;
        }
    });
    (port, task)
}

/// Directories fold case and insignificant whitespace when matching a login
/// attribute, so `alice`, `ALICE`, and `alice ` all bind to one account. Direct
/// bind must therefore export the directory entry's canonical value, or one
/// account would mint an unbounded set of Ferrum principals — each with its own
/// per-consumer rate-limit budget and each missing an `access_control`
/// `disallowed_consumers` entry that names the real identity.
#[tokio::test]
async fn test_direct_bind_login_variants_share_one_canonical_identity() {
    use ferrum_edge::plugins::rate_limiting::RateLimiting;

    let logins = ["alice", "ALICE", "alice "];
    let (port, task) = spawn_direct_bind_server(logins.len()).await;
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
        }),
        http_client(),
    )
    .expect("valid direct-bind config");

    // One request per window: a second admitted request proves the variants
    // were keyed as separate consumers.
    let limiter = RateLimiting::new(
        &json!({
            "limit_by": "consumer",
            "limits": [{ "scope": "default", "window_seconds": 60, "max_requests": 1 }]
        }),
        http_client(),
    )
    .expect("valid consumer rate limit");

    let mut admitted = 0usize;
    for login in logins {
        let mut ctx = make_ctx();
        ctx.headers.insert(
            "authorization".to_string(),
            basic_header(login, "user-secret"),
        );

        let result = plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await;
        assert_continue(result);
        assert_eq!(
            ctx.authenticated_identity.as_deref(),
            Some(DIRECT_BIND_CANONICAL_IDENTITY),
            "login '{login}' must not become the Ferrum identity"
        );
        assert_eq!(
            ctx.effective_identity(),
            Some(DIRECT_BIND_CANONICAL_IDENTITY),
            "login '{login}' must resolve to the directory entry's identity"
        );

        if matches!(limiter.authorize(&mut ctx).await, PluginResult::Continue) {
            admitted += 1;
        }
    }

    assert_eq!(
        admitted, 1,
        "case and whitespace variants of one login must share a single rate-limiting key"
    );
    task.await.expect("direct-bind LDAP server");
}

/// A bind that succeeds but whose entry cannot yield exactly one canonical
/// value fails closed as a backend error rather than falling back to the
/// client-presented login.
#[tokio::test]
async fn test_direct_bind_without_a_canonical_value_fails_closed() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind canonical-less LDAP server");
    let port = listener
        .local_addr()
        .expect("canonical-less LDAP local addr")
        .port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept direct bind");
        read_ldap_message(&mut stream).await;
        stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write bind success");
        read_ldap_message(&mut stream).await;
        stream
            .write_all(&search_result_entry(
                2,
                "uid=alice,ou=users,dc=example,dc=com",
                &[],
            ))
            .await
            .expect("write attribute-less entry");
        stream
            .write_all(&search_result_done(2, 0))
            .await
            .expect("write canonical search done");
    });
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
        }),
        http_client(),
    )
    .expect("valid direct-bind config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_reject(result, Some(500));
    assert!(ctx.authenticated_identity.is_none());
    task.abort();
}

#[tokio::test]
async fn test_search_bind_rejects_ambiguous_results() {
    let (port, task) = spawn_search_bind_server(
        vec![
            (
                "uid=victim,ou=users,dc=example,dc=com".to_string(),
                "uid".to_string(),
                "victim".to_string(),
            ),
            (
                "uid=attacker,ou=users,dc=example,dc=com".to_string(),
                "uid".to_string(),
                "attacker".to_string(),
            ),
        ],
        false,
    )
    .await;
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(uid={username})",
            "canonical_identity_attribute": "uid",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "service-secret"
        }),
        http_client(),
    )
    .expect("valid search-bind config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("victim", "attacker-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_reject(result, Some(401));
    assert!(ctx.authenticated_identity.is_none());
    task.abort();
}

async fn assert_search_bind_group_checks_use_canonical_identity(
    custom_group_filter: Option<&str>,
    canonical_identity_is_member: bool,
) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    const PRESENTED_ALIAS: &str = "alice@example.com";
    const CANONICAL_IDENTITY: &str = "immutable-alice-id";
    const USER_DN: &str = "uid=alice,ou=users,dc=example,dc=com";
    const GROUP_DN: &str = "cn=gateway-admins,ou=groups,dc=example,dc=com";

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind canonical group-check LDAP server");
    let port = listener
        .local_addr()
        .expect("canonical group-check LDAP local addr")
        .port();
    let expects_exact_group_proof = custom_group_filter.is_some();
    let task = tokio::spawn(async move {
        let (mut service_stream, _) = listener.accept().await.expect("accept service bind");
        read_ldap_message(&mut service_stream).await;
        service_stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write service bind success");

        let user_search = read_ldap_message_bytes(&mut service_stream).await;
        assert!(
            ldap_message_contains(&user_search, PRESENTED_ALIAS),
            "the presented login must remain the user-search input"
        );
        service_stream
            .write_all(&search_result_entry(
                2,
                USER_DN,
                &[("entryUUID", &[CANONICAL_IDENTITY])],
            ))
            .await
            .expect("write canonical user search entry");
        service_stream
            .write_all(&search_result_done(2, 0))
            .await
            .expect("write canonical user search done");
        drop(service_stream);

        let (mut user_stream, _) = listener.accept().await.expect("accept selected user bind");
        read_ldap_message(&mut user_stream).await;
        user_stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write selected user bind success");
        drop(user_stream);

        let (mut group_stream, _) = listener.accept().await.expect("accept group service bind");
        read_ldap_message(&mut group_stream).await;
        group_stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write group service bind success");

        let group_search = read_ldap_message_bytes(&mut group_stream).await;
        assert!(
            ldap_message_contains(&group_search, CANONICAL_IDENTITY),
            "group search did not use the authenticated canonical identity"
        );
        assert!(
            ldap_message_contains(&group_search, "memberUid"),
            "group search did not carry the username-based membership predicate"
        );
        assert!(
            !ldap_message_contains(&group_search, PRESENTED_ALIAS),
            "group search reused the client-presented alias"
        );
        if canonical_identity_is_member {
            group_stream
                .write_all(&search_result_entry(
                    2,
                    GROUP_DN,
                    &[("cn", &["gateway-admins"])],
                ))
                .await
                .expect("write required group search entry");
        }
        group_stream
            .write_all(&search_result_done(2, 0))
            .await
            .expect("write required group search done");

        if expects_exact_group_proof && canonical_identity_is_member {
            let exact_group_proof = read_ldap_message_bytes(&mut group_stream).await;
            assert!(
                ldap_message_contains(&exact_group_proof, CANONICAL_IDENTITY),
                "exact returned-group proof did not use the canonical identity"
            );
            assert!(
                ldap_message_contains(&exact_group_proof, "memberUid"),
                "exact returned-group proof did not carry the memberUid predicate"
            );
            assert!(
                !ldap_message_contains(&exact_group_proof, PRESENTED_ALIAS),
                "exact returned-group proof reused the client-presented alias"
            );
            group_stream
                .write_all(&search_result_entry(3, GROUP_DN, &[]))
                .await
                .expect("write exact returned-group proof");
            group_stream
                .write_all(&search_result_done(3, 0))
                .await
                .expect("write exact returned-group proof done");
        }

        if !canonical_identity_is_member {
            let trailing_request = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                try_read_ldap_message_bytes(&mut group_stream),
            )
            .await;
            match trailing_request {
                Ok(Ok(request)) => assert!(
                    !ldap_message_contains(&request, PRESENTED_ALIAS),
                    "group denial triggered a fallback request using the presented alias"
                ),
                Ok(Err(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) => {}
                Ok(Err(error)) => panic!("read trailing group-check request: {error}"),
                Err(_) => {}
            }
        }
    });

    let mut config = json!({
        "ldap_url": format!("ldap://127.0.0.1:{port}"),
        "search_base_dn": "ou=users,dc=example,dc=com",
        "search_filter": "(mail={username})",
        "canonical_identity_attribute": "entryUUID",
        "service_account_dn": "cn=admin,dc=example,dc=com",
        "service_account_password": "service-secret",
        "group_base_dn": "ou=groups,dc=example,dc=com",
        "required_groups": ["gateway-admins"],
    });
    if let Some(group_filter) = custom_group_filter {
        config["group_filter"] = json!(group_filter);
    }
    let plugin = LdapAuth::new(&config, http_client()).expect("valid canonical group-check config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header(PRESENTED_ALIAS, "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    if canonical_identity_is_member {
        assert_continue(result);
        assert_eq!(
            ctx.authenticated_identity.as_deref(),
            Some(CANONICAL_IDENTITY)
        );
    } else {
        assert_reject(result, Some(403));
        assert!(ctx.authenticated_identity.is_none());
    }
    task.await.expect("canonical group-check LDAP server");
}

#[tokio::test]
async fn test_search_bind_default_member_uid_uses_canonical_identity() {
    assert_search_bind_group_checks_use_canonical_identity(None, true).await;
}

#[tokio::test]
async fn test_search_bind_custom_username_and_exact_proof_use_canonical_identity() {
    assert_search_bind_group_checks_use_canonical_identity(Some("(memberUid={username})"), true)
        .await;
}

#[tokio::test]
async fn test_search_bind_denies_alias_only_group_membership_without_fallback() {
    // Model the advisory shape: the presented alias is a memberUid value, but
    // the authenticated entry's immutable identity is not. The canonical query
    // therefore returns no groups, and any alias-bearing retry is a bypass.
    assert_search_bind_group_checks_use_canonical_identity(Some("(memberUid={username})"), false)
        .await;
}

async fn assert_group_search_result(
    result_code: u8,
    returned_group: &'static str,
    group_filter: &'static str,
    returned_user_is_member: bool,
    expected_rejection_status: Option<u16>,
) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind group LDAP server");
    let port = listener.local_addr().expect("group LDAP local addr").port();
    let task = tokio::spawn(async move {
        let (mut user_stream, _) = listener.accept().await.expect("accept direct bind");
        read_ldap_message(&mut user_stream).await;
        user_stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write direct bind success");
        // Direct bind reads the canonical identity off the bound entry before
        // any group lookup; answer it on the same connection.
        answer_canonical_identity_search(&mut user_stream).await;
        drop(user_stream);

        let (mut group_stream, _) = listener.accept().await.expect("accept group search");
        read_ldap_message(&mut group_stream).await;
        let group_dn = "CN=unrelated-cn,OU=Groups,DC=example,DC=com";
        group_stream
            .write_all(&search_result_entry(
                1,
                group_dn,
                &[("samaccountname", &[returned_group])],
            ))
            .await
            .expect("write group search entry");
        group_stream
            .write_all(&search_result_done(1, result_code))
            .await
            .expect("write group search done");

        // A custom-filter match against a required group must trigger a
        // base-scope membership proof on that exact returned entry. Simulate
        // the LDAP server evaluating the member/uniqueMember/memberUid filter.
        read_ldap_message(&mut group_stream).await;
        if returned_user_is_member {
            group_stream
                .write_all(&search_result_entry(2, group_dn, &[]))
                .await
                .expect("write returned-group membership proof");
        }
        group_stream
            .write_all(&search_result_done(2, 0))
            .await
            .expect("write returned-group membership proof done");
    });

    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "group_base_dn": "ou=groups,dc=example,dc=com",
            "group_filter": group_filter,
            "group_attribute": "sAMAccountName",
            "required_groups": ["gateway-admins"]
        }),
        http_client(),
    )
    .expect("valid direct-bind group config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    if let Some(status) = expected_rejection_status {
        assert_reject(result, Some(status));
    } else {
        assert_continue(result);
    }
    task.abort();
}

#[tokio::test]
async fn test_group_attribute_lookup_is_case_insensitive() {
    assert_group_search_result(0, "gateway-admins", "(member={user_dn})", true, None).await;
}

#[tokio::test]
async fn test_size_limited_group_search_accepts_a_proven_required_match() {
    assert_group_search_result(4, "gateway-admins", "(member={user_dn})", true, None).await;
}

#[tokio::test]
async fn test_size_limited_group_search_without_a_match_fails_closed() {
    assert_group_search_result(4, "unrelated-group", "(member={user_dn})", false, Some(500)).await;
}

#[tokio::test]
async fn test_static_allow_branch_does_not_authorize_non_member() {
    assert_group_search_result(
        0,
        "gateway-admins",
        "(|(member={user_dn})(cn=gateway-admins))",
        false,
        Some(403),
    )
    .await;
}

#[tokio::test]
async fn test_placeholder_only_group_filter_authorizes_real_member() {
    assert_group_search_result(0, "gateway-admins", "(member={user_dn})", true, None).await;
}

#[tokio::test]
async fn test_complete_flow_wall_clock_timeout() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalling LDAP server");
    let port = listener.local_addr().expect("stall LDAP local addr").port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept stalled bind");
        read_ldap_message(&mut stream).await;
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    });
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "connect_timeout_seconds": 5,
            "request_timeout_seconds": 1
        }),
        http_client(),
    )
    .expect("valid bounded LDAP config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );
    let started = std::time::Instant::now();
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_reject(result, Some(500));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "overall authentication deadline was not enforced"
    );
    task.abort();
}

#[tokio::test]
async fn test_operation_timeout_is_reapplied_after_service_bind() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind post-bind stall server");
    let port = listener.local_addr().expect("stall LDAP local addr").port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept service bind");
        read_ldap_message(&mut stream).await;
        stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write service bind success");
        read_ldap_message(&mut stream).await;
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    });
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(uid={username})",
            "canonical_identity_attribute": "uid",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "service-secret",
            "connect_timeout_seconds": 1,
            "request_timeout_seconds": 5
        }),
        http_client(),
    )
    .expect("valid bounded search-bind config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );
    let started = std::time::Instant::now();
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_reject(result, Some(500));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "search should use a fresh per-operation timeout after service bind"
    );
    task.abort();
}

#[tokio::test]
async fn test_concurrency_limit_rejects_excess_without_new_connection() {
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind concurrency LDAP server");
    let port = listener.local_addr().expect("concurrency LDAP addr").port();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept first bind");
        read_ldap_message(&mut stream).await;
        let _ = accepted_tx.send(());
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    });
    let plugin = Arc::new(
        LdapAuth::new(
            &json!({
                "ldap_url": format!("ldap://127.0.0.1:{port}"),
                "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
                "canonical_identity_attribute": "uid",
                "connect_timeout_seconds": 5,
                "request_timeout_seconds": 5,
                "max_concurrent_requests": 1
            }),
            http_client(),
        )
        .expect("valid concurrency-bounded LDAP config"),
    );
    let consumer_index = Arc::new(ConsumerIndex::new(&[]));
    let first_plugin = Arc::clone(&plugin);
    let first_consumers = Arc::clone(&consumer_index);
    let first = tokio::spawn(async move {
        let mut ctx = make_ctx();
        ctx.headers.insert(
            "authorization".to_string(),
            basic_header("first", "user-secret"),
        );
        first_plugin.authenticate(&mut ctx, &first_consumers).await
    });
    accepted_rx
        .await
        .expect("first request reached LDAP server");

    let mut second_ctx = make_ctx();
    second_ctx.headers.insert(
        "authorization".to_string(),
        basic_header("second", "user-secret"),
    );
    let started = std::time::Instant::now();
    let second = plugin.authenticate(&mut second_ctx, &consumer_index).await;
    assert_reject(second, Some(500));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "excess LDAP work should be rejected immediately"
    );

    first.abort();
    server.abort();
}

async fn spawn_invalid_credentials_ldap_server() -> (u16, tokio::task::JoinHandle<()>) {
    spawn_bind_response_ldap_server(49).await
}

#[tokio::test]
async fn test_ldap_invalid_credentials_returns_401() {
    // Finding #32: a directory that accepts the connection but REJECTS the bind
    // (resultCode 49, invalidCredentials) is the genuine wrong-password case and
    // must map to 401 — not the 500 reserved for backend/config failures.
    let (port, task) = spawn_invalid_credentials_ldap_server().await;

    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "connect_timeout_seconds": 5
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "wrong-password"),
    );
    let consumer_index = ConsumerIndex::new(&[]);

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject(result, Some(401));

    task.abort();
}

#[tokio::test]
async fn test_ldap_busy_bind_result_returns_500() {
    // A directory can report operational failures as LDAP result codes after
    // accepting the TCP connection. Only rc=49 is a credential failure; rc=51
    // (`busy`) must surface as backend trouble.
    let (port, task) = spawn_bind_response_ldap_server(51).await;

    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "connect_timeout_seconds": 5
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "password"),
    );
    let consumer_index = ConsumerIndex::new(&[]);

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject(result, Some(500));

    task.abort();
}

#[tokio::test]
async fn test_ldap_connection_failure_returns_500() {
    // Finding #32: an unreachable LDAP server is a backend/infrastructure
    // failure, not a credential failure. It must surface as a 500 so the client
    // is not falsely told its credentials are wrong (which would prompt useless
    // credential re-submission and mask the outage). Point at a closed loopback
    // port so the connection is refused immediately.
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://127.0.0.1:19",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "connect_timeout_seconds": 1
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("testuser", "password"),
    );
    let consumer_index = ConsumerIndex::new(&[]);

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject(result, Some(500));
}

#[tokio::test]
async fn test_ldap_connection_failure_search_bind_returns_500() {
    // Finding #32: the same backend-vs-credential distinction must hold in
    // search-then-bind mode. An unreachable directory (refused connection on a
    // closed loopback port) is a 500, not a 401 — the service-account bind never
    // even runs, so this is unambiguously infrastructure, not bad credentials.
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://127.0.0.1:19",
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(&(objectClass=person)(uid={username}))",
            "canonical_identity_attribute": "uid",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "admin_password",
            "connect_timeout_seconds": 1
        }),
        http_client(),
    )
    .unwrap();

    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("testuser", "password"),
    );
    let consumer_index = ConsumerIndex::new(&[]);

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject(result, Some(500));
}

// ─── AD config combination tests ─────────────────────────────────────────

#[test]
fn test_full_ad_config() {
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://dc.contoso.com:636",
            "search_base_dn": "OU=Users,DC=contoso,DC=com",
            "search_filter": "(&(objectClass=user)(sAMAccountName={username}))",
            "canonical_identity_attribute": "sAMAccountName",
            "service_account_dn": "CN=svc-proxy,OU=ServiceAccounts,DC=contoso,DC=com",
            "service_account_password": "S3cret!",
            "group_base_dn": "OU=Groups,DC=contoso,DC=com",
            "group_filter": "(&(objectClass=group)(member={user_dn}))",
            "required_groups": ["Domain Admins", "Proxy Users"],
            "group_attribute": "cn",
            "cache_ttl_seconds": 300,
            "connect_timeout_seconds": 3,
        }),
        http_client(),
    );
    assert!(result.is_ok());
}

#[test]
fn test_both_bind_modes_rejected() {
    // Direct bind and search-then-bind are alternatives, not layers. Accepting
    // both and silently taking the direct-bind branch would leave the search
    // keys inert while an operator believes they are in force.
    for extra_key in ["search_base_dn", "search_filter"] {
        let mut config = json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "admin_password"
        });
        let value = if extra_key == "search_base_dn" {
            "ou=users,dc=example,dc=com"
        } else {
            "(&(objectClass=person)(uid={username}))"
        };
        config[extra_key] = json!(value);

        let error = LdapAuth::new(&config, http_client())
            .err()
            .unwrap_or_else(|| panic!("'{extra_key}' beside 'bind_dn_template' must be refused"));
        assert!(error.contains("bind_dn_template"), "{error}");
        assert!(error.contains(extra_key), "{error}");
    }
}

#[test]
fn test_direct_bind_requires_canonical_identity_attribute() {
    let error = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com"
        }),
        http_client(),
    )
    .err()
    .expect("direct bind without a canonical identity must fail closed");

    assert!(error.contains("canonical_identity_attribute"), "{error}");
}

// ─── Cache bounding config tests ─────────────────────────────────────────

#[test]
fn test_ldap_auth_max_cache_entries_default() {
    // Create a valid config without max_cache_entries — default is 10000
    let config = json!({
        "ldap_url": "ldaps://ldap.example.com:636",
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
        "canonical_identity_attribute": "uid"
    });
    let plugin = LdapAuth::new(&config, http_client()).unwrap();
    assert_eq!(plugin.name(), "ldap_auth");
}

#[test]
fn test_ldap_auth_max_cache_entries_custom() {
    let config = json!({
        "ldap_url": "ldaps://ldap.example.com:636",
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
        "canonical_identity_attribute": "uid",
        "max_cache_entries": 500
    });
    let plugin = LdapAuth::new(&config, http_client()).unwrap();
    assert_eq!(plugin.name(), "ldap_auth");
}

// ─── Security plugin registration test ───────────────────────────────────

#[test]
fn test_ldap_auth_is_security_plugin() {
    assert_eq!(
        ferrum_edge::plugins::plugin_failure_policy("ldap_auth"),
        Some(ferrum_edge::plugins::PluginFailurePolicy::FailClosed)
    );
}

#[test]
fn test_ldap_auth_in_available_plugins() {
    let plugins = ferrum_edge::plugins::available_plugins();
    assert!(plugins.contains(&"ldap_auth"));
}

// ─── LDAP escaping tests ─────────────────────────────────────────────────

use ferrum_edge::plugins::ldap_auth::{escape_dn_value, escape_filter_value};

// ── DN escaping (RFC 4514) ──────────────────────────────────────────

#[test]
fn test_dn_escape_plain_username() {
    assert_eq!(escape_dn_value("alice"), "alice");
}

#[test]
fn test_dn_escape_special_chars() {
    assert_eq!(escape_dn_value("a,b+c\"d"), "a\\,b\\+c\\\"d");
}

#[test]
fn test_dn_escape_backslash_angle_semi() {
    assert_eq!(escape_dn_value("a\\b<c>d;e"), "a\\\\b\\<c\\>d\\;e");
}

#[test]
fn test_dn_escape_nul_is_hex_escaped() {
    // RFC 4514 §2.4: NUL must be escaped as `\00`; a raw NUL from a decoded
    // Basic username would otherwise produce a malformed bind DN.
    assert_eq!(escape_dn_value("a\0b"), "a\\00b");
    assert_eq!(escape_dn_value("\0"), "\\00");
}

#[test]
fn test_dn_escape_leading_space() {
    assert_eq!(escape_dn_value(" alice"), "\\ alice");
}

#[test]
fn test_dn_escape_trailing_space() {
    assert_eq!(escape_dn_value("alice "), "alice\\ ");
}

#[test]
fn test_dn_escape_trailing_space_after_multibyte() {
    // `é` is 2 UTF-8 bytes — the old enumerate()-vs-input.len() comparison
    // would never flag the trailing space as the last character for any
    // input containing multi-byte UTF-8.
    assert_eq!(escape_dn_value("héllo "), "héllo\\ ");
}

#[test]
fn test_dn_escape_leading_space_with_multibyte() {
    assert_eq!(escape_dn_value(" héllo"), "\\ héllo");
}

#[test]
fn test_dn_escape_no_change_for_unicode_without_trailing_space() {
    assert_eq!(escape_dn_value("héllo"), "héllo");
}

#[test]
fn test_dn_escape_leading_hash() {
    assert_eq!(escape_dn_value("#alice"), "\\#alice");
}

// ── Filter escaping (RFC 4515) ──────────────────────────────────────

#[test]
fn test_filter_escape_plain_username() {
    assert_eq!(escape_filter_value("alice"), "alice");
}

#[test]
fn test_filter_escape_special_chars() {
    assert_eq!(escape_filter_value("a*b(c)d\\e"), "a\\2ab\\28c\\29d\\5ce");
}

#[test]
fn test_filter_escape_nul() {
    assert_eq!(escape_filter_value("a\0b"), "a\\00b");
}

#[test]
fn test_filter_escape_injection_attempt() {
    // Attacker tries: username = "admin)(objectClass=*"
    let escaped = escape_filter_value("admin)(objectClass=*");
    assert_eq!(escaped, "admin\\29\\28objectClass=\\2a");
}

#[test]
fn test_filter_escape_preserves_utf8() {
    // A non-ASCII filter value (e.g. an accented username/group) must keep its
    // real UTF-8 bytes — only the five RFC 4515 metacharacters are escaped.
    // Iterating bytes and doing `byte as char` re-encodes each UTF-8 byte as a
    // separate code point, corrupting the value so the directory search never
    // matches the entry (a non-ASCII user in search-then-bind / group lookup is
    // wrongly denied). `escape_dn_value` already handles this correctly; the
    // filter path must match.
    assert_eq!(escape_filter_value("café"), "café");
    assert_eq!(escape_filter_value("café").into_bytes(), "café".as_bytes());
    // Multi-byte characters and the metacharacter escaping must coexist.
    assert_eq!(escape_filter_value("café*"), "café\\2a");
    assert_eq!(escape_filter_value("naïve(user)"), "naïve\\28user\\29");
}

#[tokio::test]
async fn test_ldap_auth_non_ascii_authorization_returns_invalid_not_missing() {
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": "ldap://127.0.0.1:389",
            "bind_dn_template": "uid={username},dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        http_client(),
    )
    .unwrap();
    let consumer_index = ConsumerIndex::new(&[]);
    let mut ctx =
        context_with_materialized_raw_header("Authorization", "Basic dXNlcjpwYXNz\u{3000}");

    let result = plugin.authenticate(&mut ctx, &consumer_index).await;
    assert_reject_body(result, r#"{"error":"Invalid Authorization header"}"#);
    assert!(ctx.identified_consumer.is_none());
}

// ─── Shared fixtures for the sections below ──────────────────────────────

fn direct_bind_config_with(extra: serde_json::Value) -> serde_json::Value {
    let mut config = json!({
        "ldap_url": "ldaps://ldap.example.com:636",
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
        "canonical_identity_attribute": "uid"
    });
    let object = config.as_object_mut().expect("config object");
    for (key, value) in extra.as_object().expect("extra object") {
        object.insert(key.clone(), value.clone());
    }
    config
}

fn direct_bind_plugin(extra: serde_json::Value) -> LdapAuth {
    let config = direct_bind_config_with(extra);
    LdapAuth::new(&config, http_client()).expect("valid direct-bind config")
}

fn search_bind_config_with(search_filter: &str) -> serde_json::Value {
    json!({
        "ldap_url": "ldaps://ldap.example.com:636",
        "search_base_dn": "ou=users,dc=example,dc=com",
        "search_filter": search_filter,
        "canonical_identity_attribute": "uid",
        "service_account_dn": "cn=admin,dc=example,dc=com",
        "service_account_password": "service-secret"
    })
}

// ─── Filter syntax admission (issue #5036) ───────────────────────────────

#[test]
fn test_unbalanced_search_filter_rejected_at_admission() {
    let config = search_bind_config_with("(uid={username}");
    let Err(error) = LdapAuth::new(&config, http_client()) else {
        panic!("unbalanced search_filter must be rejected");
    };
    assert!(
        error.contains("`search_filter`") && error.contains("RFC 4515"),
        "unexpected error: {error}"
    );
}

#[test]
fn test_empty_filter_branch_in_search_filter_rejected_at_admission() {
    let config = search_bind_config_with("(&(uid={username})())");
    let Err(error) = LdapAuth::new(&config, http_client()) else {
        panic!("an empty filter branch must be rejected");
    };
    assert!(error.contains("`search_filter`"), "unexpected: {error}");
}

#[test]
fn test_valid_search_filter_accepted_at_admission() {
    let config = search_bind_config_with("(&(objectClass=person)(uid={username}))");
    LdapAuth::new(&config, http_client()).expect("well-formed search_filter is admitted");
}

#[test]
fn test_unbalanced_group_filter_rejected_at_admission() {
    let config = direct_bind_config_with(json!({
        "group_base_dn": "ou=groups,dc=example,dc=com",
        "group_filter": "(member={user_dn}",
        "required_groups": ["admins"]
    }));
    let Err(error) = LdapAuth::new(&config, http_client()) else {
        panic!("unbalanced group_filter must be rejected");
    };
    assert!(
        error.contains("`group_filter`") && error.contains("RFC 4515"),
        "unexpected error: {error}"
    );
}

#[test]
fn test_valid_group_filter_accepted_at_admission() {
    let config = direct_bind_config_with(json!({
        "group_base_dn": "ou=groups,dc=example,dc=com",
        "group_filter": "(&(objectClass=group)(member={user_dn}))",
        "required_groups": ["admins"]
    }));
    LdapAuth::new(&config, http_client()).expect("well-formed group_filter is admitted");
}

// ─── Basic authentication challenge (issue #5037) ────────────────────────

#[test]
fn test_ldap_auth_advertises_the_basic_challenge() {
    let plugin = direct_bind_plugin(json!({}));
    assert_eq!(
        plugin.authentication_challenge(),
        Some(r#"Basic realm="ferrum-edge", charset="UTF-8""#)
    );
}

#[tokio::test]
async fn test_invalid_credential_rejection_carries_the_basic_challenge() {
    let plugin = direct_bind_plugin(json!({}));
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        "Basic !!!not-base64".to_string(),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    let PluginResult::Reject {
        status_code,
        headers,
        ..
    } = result
    else {
        panic!("expected a rejection");
    };
    assert_eq!(status_code, 401);
    assert_eq!(
        headers.get("WWW-Authenticate").map(String::as_str),
        Some(r#"Basic realm="ferrum-edge", charset="UTF-8""#)
    );
}

// ─── max_cache_entries upper bound ───────────────────────────────────────

#[test]
fn test_max_cache_entries_upper_bound_enforced() {
    direct_bind_plugin(json!({"max_cache_entries": 1_000_000}));
    let config = direct_bind_config_with(json!({"max_cache_entries": 1_000_001}));
    let Err(error) = LdapAuth::new(&config, http_client()) else {
        panic!("above the documented maximum must be rejected");
    };
    assert!(error.contains("`max_cache_entries`"), "unexpected: {error}");
}

// ─── hide_credentials (advisory GHSA-wprm-pc37-r867) ─────────────────────

async fn backend_headers_after_before_proxy(
    extra: serde_json::Value,
    authorization: &str,
) -> std::collections::HashMap<String, String> {
    let plugin = direct_bind_plugin(extra);
    let mut ctx = make_ctx();
    let mut headers = std::collections::HashMap::new();
    headers.insert("authorization".to_string(), authorization.to_string());
    headers.insert("x-trace".to_string(), "keep-me".to_string());
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    headers
}

#[tokio::test]
async fn test_basic_credentials_are_hidden_from_the_backend_by_default() {
    let authorization = basic_header("alice", "user-secret");
    let headers = backend_headers_after_before_proxy(json!({}), &authorization).await;
    assert!(
        !headers.contains_key("authorization"),
        "the Basic credential must not reach the backend: {headers:?}"
    );
    assert_eq!(headers.get("x-trace").map(String::as_str), Some("keep-me"));
}

#[tokio::test]
async fn test_mixed_case_authorization_field_name_is_also_hidden() {
    let plugin = direct_bind_plugin(json!({}));
    let mut ctx = make_ctx();
    let mut headers = std::collections::HashMap::new();
    headers.insert(
        "Authorization".to_string(),
        basic_header("alice", "user-secret"),
    );
    assert_continue(plugin.before_proxy(&mut ctx, &mut headers).await);
    assert!(headers.is_empty(), "unexpected headers: {headers:?}");
}

#[tokio::test]
async fn test_hide_credentials_leaves_other_authorization_schemes_intact() {
    let headers = backend_headers_after_before_proxy(json!({}), "Bearer some.jwt.token").await;
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some("Bearer some.jwt.token"),
        "another mechanism's credential must reach the backend unchanged"
    );
}

#[tokio::test]
async fn test_hide_credentials_can_be_disabled() {
    let authorization = basic_header("alice", "user-secret");
    let extra = json!({"hide_credentials": false});
    let headers = backend_headers_after_before_proxy(extra, &authorization).await;
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some(authorization.as_str())
    );
}

#[test]
fn test_authorization_is_always_redacted_from_diagnostics() {
    for hide_credentials in [true, false] {
        let plugin = direct_bind_plugin(json!({"hide_credentials": hide_credentials}));
        let redacted: Vec<&str> = plugin
            .request_headers_to_redact()
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(redacted, ["authorization"]);
        assert_eq!(plugin.modifies_request_headers(), hide_credentials);
    }
}

#[test]
fn test_hide_credentials_must_be_a_boolean() {
    let config = direct_bind_config_with(json!({"hide_credentials": "yes"}));
    let Err(error) = LdapAuth::new(&config, http_client()) else {
        panic!("non-boolean hide_credentials must be rejected");
    };
    assert!(
        error.contains("`hide_credentials` must be a boolean"),
        "unexpected: {error}"
    );
}

// ─── Service-account password is never trimmed (issue #5039) ─────────────

/// Mock directory that records every request message it receives and then
/// rejects the bind, so a test can assert exactly what reached the wire.
async fn spawn_bind_recording_ldap_server(
    recorded: Arc<RwLock<Vec<Vec<u8>>>>,
) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind recording LDAP server");
    let port = listener
        .local_addr()
        .expect("recording LDAP local addr")
        .port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept service bind");
        let bind = read_ldap_message_bytes(&mut stream).await;
        recorded.write().expect("record bind message").push(bind);
        let _ = stream.write_all(&bind_response(1, 49)).await;
    });
    (port, task)
}

#[test]
fn test_service_account_password_keeps_surrounding_whitespace() {
    let config = json!({
        "ldap_url": "ldaps://ldap.example.com:636",
        "search_base_dn": "ou=users,dc=example,dc=com",
        "search_filter": "(uid={username})",
        "canonical_identity_attribute": "uid",
        "service_account_dn": "cn=admin,dc=example,dc=com",
        "service_account_password": "  padded-secret  "
    });
    LdapAuth::new(&config, http_client()).expect("a padded password is a valid secret");
}

#[test]
fn test_empty_service_account_password_still_rejected() {
    let config = json!({
        "ldap_url": "ldaps://ldap.example.com:636",
        "search_base_dn": "ou=users,dc=example,dc=com",
        "search_filter": "(uid={username})",
        "canonical_identity_attribute": "uid",
        "service_account_dn": "cn=admin,dc=example,dc=com",
        "service_account_password": ""
    });
    let Err(error) = LdapAuth::new(&config, http_client()) else {
        panic!("an empty password must be rejected");
    };
    assert!(
        error.contains("`service_account_password`"),
        "unexpected: {error}"
    );
}

#[tokio::test]
async fn test_service_account_bind_carries_the_configured_password_verbatim() {
    let recorded = Arc::new(RwLock::new(Vec::new()));
    let (port, task) = spawn_bind_recording_ldap_server(Arc::clone(&recorded)).await;
    let config = json!({
        "ldap_url": format!("ldap://127.0.0.1:{port}"),
        "search_base_dn": "ou=users,dc=example,dc=com",
        "search_filter": "(uid={username})",
        "canonical_identity_attribute": "uid",
        "service_account_dn": "cn=admin,dc=example,dc=com",
        "service_account_password": "  padded-secret  ",
    });
    let plugin = LdapAuth::new(&config, http_client()).expect("valid search-bind config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    // A rejected service-account bind is an operator problem, not the client's.
    assert_reject(result, Some(500));

    let recorded = recorded.read().expect("read recorded messages");
    let bind = recorded.first().expect("service bind was recorded");
    assert!(
        ldap_message_contains(bind, "  padded-secret  "),
        "the service bind must carry the configured password verbatim"
    );
    task.abort();
}

// ─── Required-group DN matching (advisory GHSA-96v4-fqx6-rm3f) ───────────

/// Direct-bind authentication whose anonymous group search returns exactly one
/// entry, `entry_dn` carrying `attributes`, under the given `group_attribute`
/// (default `cn` when `None`). No custom `group_filter` is configured, so the
/// built-in membership filter is itself the membership proof and only the
/// required-group NAME decision is exercised.
async fn assert_returned_group_entry_result(
    group_attribute: Option<&'static str>,
    entry_dn: &'static str,
    attributes: Vec<(&'static str, Vec<&'static str>)>,
    required_group: &'static str,
    expect_authorized: bool,
) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind group LDAP server");
    let port = listener.local_addr().expect("group LDAP local addr").port();
    let task = tokio::spawn(async move {
        let (mut user_stream, _) = listener.accept().await.expect("accept direct bind");
        read_ldap_message(&mut user_stream).await;
        user_stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write direct bind success");
        answer_canonical_identity_search(&mut user_stream).await;
        drop(user_stream);

        let (mut group_stream, _) = listener.accept().await.expect("accept group search");
        read_ldap_message(&mut group_stream).await;
        let encoded_attributes: Vec<(&str, &[&str])> = attributes
            .iter()
            .map(|(name, values)| (*name, values.as_slice()))
            .collect();
        group_stream
            .write_all(&search_result_entry(1, entry_dn, &encoded_attributes))
            .await
            .expect("write group search entry");
        group_stream
            .write_all(&search_result_done(1, 0))
            .await
            .expect("write group search done");
    });

    let mut config = json!({
        "ldap_url": format!("ldap://127.0.0.1:{port}"),
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
        "canonical_identity_attribute": "uid",
        "group_base_dn": "ou=groups,dc=example,dc=com",
        "required_groups": [required_group],
    });
    if let Some(group_attribute) = group_attribute {
        config["group_attribute"] = json!(group_attribute);
    }
    let plugin = LdapAuth::new(&config, http_client()).expect("valid direct-bind group config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    if expect_authorized {
        assert_continue(result);
    } else {
        assert_reject(result, Some(403));
    }
    task.abort();
}

/// The directory omits the default `cn` group attribute, so only the entry's
/// own DN can decide the required-group gate.
async fn assert_dn_fallback_group_result(
    entry_dn: &'static str,
    required_group: &'static str,
    expect_authorized: bool,
) {
    assert_returned_group_entry_result(
        None,
        entry_dn,
        Vec::new(),
        required_group,
        expect_authorized,
    )
    .await;
}

#[tokio::test]
async fn test_group_dn_fallback_matches_the_entry_own_cn_rdn() {
    assert_dn_fallback_group_result("cn=admins,ou=groups,dc=example,dc=com", "admins", true).await;
}

/// The RDN fallback stands in only for an omitted `cn`, so only a `cn`-typed
/// RDN component counts.
#[tokio::test]
async fn test_group_dn_fallback_ignores_a_non_cn_rdn_type() {
    assert_dn_fallback_group_result(
        "sAMAccountName=admins,ou=groups,dc=example,dc=com",
        "admins",
        false,
    )
    .await;
}

#[tokio::test]
async fn test_group_dn_fallback_matches_a_multi_valued_rdn_component() {
    assert_dn_fallback_group_result(
        "cn=admins+ou=engineering,ou=groups,dc=example,dc=com",
        "admins",
        true,
    )
    .await;
}

#[tokio::test]
async fn test_entry_nested_under_a_required_group_is_not_that_group() {
    assert_dn_fallback_group_result(
        "uid=visitors,cn=admins,ou=groups,dc=example,dc=com",
        "admins",
        false,
    )
    .await;
}

#[tokio::test]
async fn test_escaped_comma_rdn_cannot_impersonate_a_required_group() {
    assert_dn_fallback_group_result(
        "ou=visitors\\,cn=admins,ou=groups,dc=example,dc=com",
        "admins",
        false,
    )
    .await;
}

#[tokio::test]
async fn test_escaped_comma_inside_a_legitimate_group_rdn_still_matches() {
    assert_dn_fallback_group_result("cn=ad\\,mins,ou=groups,dc=example,dc=com", "ad,mins", true)
        .await;
}

#[tokio::test]
async fn test_hex_escaped_rdn_value_is_decoded_before_matching() {
    assert_dn_fallback_group_result("cn=ad\\2Cmins,ou=groups,dc=example,dc=com", "ad,mins", true)
        .await;
}

#[tokio::test]
async fn test_unparsable_group_dn_fails_closed() {
    assert_dn_fallback_group_result("not-a-distinguished-name", "admins", false).await;
}

// ─── Authoritative group attribute (ldap_auth-SOL-1) ─────────────────────

/// Active Directory permits a second `CN=gateway-admins` in any OU whose
/// writer can create groups, while `sAMAccountName` is unique in the domain.
/// A look-alike group the caller controls must not satisfy the gate through
/// its CN once the directory returned its non-matching `sAMAccountName`.
#[tokio::test]
async fn test_delegated_look_alike_cn_does_not_satisfy_authoritative_sam_account_name() {
    assert_returned_group_entry_result(
        Some("sAMAccountName"),
        "CN=gateway-admins,OU=Delegated,OU=Groups,DC=example,DC=com",
        vec![("sAMAccountName", vec!["tenant-team"])],
        "gateway-admins",
        false,
    )
    .await;
}

/// The protected group is admitted by its `sAMAccountName` whatever its CN.
#[tokio::test]
async fn test_ad_group_with_matching_sam_account_name_is_authorized() {
    assert_returned_group_entry_result(
        Some("sAMAccountName"),
        "CN=Gateway Admins (Production),OU=Groups,DC=example,DC=com",
        vec![("sAMAccountName", vec!["gateway-admins"])],
        "gateway-admins",
        true,
    )
    .await;
}

/// A configured non-`cn` attribute the directory omits fails closed; the CN
/// RDN is never a substitute for it.
#[tokio::test]
async fn test_omitted_sam_account_name_does_not_fall_back_to_the_cn_rdn() {
    assert_returned_group_entry_result(
        Some("sAMAccountName"),
        "CN=gateway-admins,OU=Groups,DC=example,DC=com",
        Vec::new(),
        "gateway-admins",
        false,
    )
    .await;
}

/// With the default `cn`, a returned non-matching `cn` value is just as
/// authoritative as any other attribute.
#[tokio::test]
async fn test_returned_cn_attribute_is_authoritative_over_the_rdn() {
    assert_returned_group_entry_result(
        None,
        "cn=gateway-admins,ou=groups,dc=example,dc=com",
        vec![("cn", vec!["other-team"])],
        "gateway-admins",
        false,
    )
    .await;
}

#[tokio::test]
async fn test_returned_cn_attribute_value_authorizes() {
    assert_returned_group_entry_result(
        None,
        "cn=renamed-container,ou=groups,dc=example,dc=com",
        vec![("cn", vec!["gateway-admins"])],
        "gateway-admins",
        true,
    )
    .await;
}

#[tokio::test]
async fn test_custom_group_attribute_value_authorizes() {
    assert_returned_group_entry_result(
        Some("ferrumGatewayRole"),
        "cn=team-a,ou=groups,dc=example,dc=com",
        vec![("ferrumGatewayRole", vec!["gateway-admins"])],
        "gateway-admins",
        true,
    )
    .await;
}

#[tokio::test]
async fn test_custom_group_attribute_mismatch_is_not_rescued_by_the_cn_rdn() {
    assert_returned_group_entry_result(
        Some("ferrumGatewayRole"),
        "cn=gateway-admins,ou=groups,dc=example,dc=com",
        vec![("ferrumGatewayRole", vec!["viewer"])],
        "gateway-admins",
        false,
    )
    .await;
}

#[tokio::test]
async fn test_omitted_custom_group_attribute_fails_closed() {
    assert_returned_group_entry_result(
        Some("ferrumGatewayRole"),
        "cn=gateway-admins,ou=groups,dc=example,dc=com",
        Vec::new(),
        "gateway-admins",
        false,
    )
    .await;
}

// ─── Group-name preparation (ldap_auth-CLAUDE-8) ─────────────────────────

/// Group names compare like LDAP `caseIgnoreMatch`: surrounding whitespace is
/// insignificant and interior runs collapse, on both sides.
#[tokio::test]
async fn test_group_names_compare_with_ldap_whitespace_preparation() {
    assert_returned_group_entry_result(
        None,
        "cn=domain-admins,ou=groups,dc=example,dc=com",
        vec![("cn", vec!["  Domain   ADMINS "])],
        "Domain  Admins",
        true,
    )
    .await;
}

#[tokio::test]
async fn test_group_name_preparation_keeps_distinct_names_distinct() {
    assert_returned_group_entry_result(
        None,
        "cn=domain-admins,ou=groups,dc=example,dc=com",
        vec![("cn", vec!["Domain Admin"])],
        "Domain Admins",
        false,
    )
    .await;
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let canary = "'SECURITY_DIAGNOSTIC_CANARY\"`\n\\payload";
    let cases: &[(serde_json::Value, &[&str])] = &[
        (
            json!({(canary): true}),
            &["unknown configuration key(s)", "`config`"],
        ),
        (
            json!({"ldap_url": 8675309}),
            &["`ldap_url`", "must be a string"],
        ),
    ];

    for (config, expected) in cases {
        let error = ferrum_edge::plugins::validate_plugin_config("ldap_auth", config)
            .expect_err("invalid configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        for &fragment in *expected {
            assert!(
                rendered.contains(fragment),
                "missing {fragment:?}: {rendered}"
            );
        }
        for supplied in [
            "SECURITY_DIAGNOSTIC_CANARY",
            "security-diagnostic-canary",
            "8675309",
            "54321",
            "16384",
            "true",
        ] {
            assert!(
                !rendered.contains(supplied),
                "leaked {supplied:?}: {rendered}"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn successful_ca_bundle_load_log_withholds_source_path() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("'LDAP_CA_LOG_CANARY`-ca.pem");
    std::fs::write(&path, ca_cert.pem()).unwrap();
    let client = http_client_with_dns_config(
        DnsConfig::default(),
        production_egress_policy(),
        Some(path.to_str().unwrap()),
    );

    let (logs, _guard) = super::plugin_utils::capture_debug_logs();
    let result = LdapAuth::new(
        &json!({
            "ldap_url": "ldaps://localhost:636",
            "bind_dn_template": "uid={username},dc=example,dc=com",
            "canonical_identity_attribute": "uid"
        }),
        client,
    );
    assert!(result.is_ok(), "valid custom CA must still be admitted");

    let output = logs.contents();
    let event = output
        .lines()
        .find(|line| line.contains("ldap_auth: loaded "))
        .expect("successful CA load must emit its debug diagnostic");
    assert!(event.trim_start().starts_with("DEBUG "), "{output}");
    assert!(
        event.contains(
            "ldap_auth: loaded 1 CA certificate(s) from <redacted scalar> (CA exclusivity enforced)"
        ),
        "{output}"
    );
    assert!(!output.contains("LDAP_CA_LOG_CANARY"), "{output}");
    assert!(!output.contains(path.to_str().unwrap()), "{output}");
}

#[tokio::test]
async fn ca_bundle_admission_diagnostics_withhold_source_and_parser_payloads() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("'LDAP_DIAGNOSTIC_CANARY-missing.pem");
    let malformed = directory
        .path()
        .join("'LDAP_DIAGNOSTIC_CANARY-malformed.pem");
    std::fs::write(
        &malformed,
        b"-----BEGIN CERTIFICATE-----\nLDAP_DIAGNOSTIC_CANARY!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    for (path, reason) in [
        (missing, "failed to load CA bundle"),
        (malformed, "CA bundle failed trust-store admission"),
    ] {
        let client = http_client_with_dns_config(
            DnsConfig::default(),
            production_egress_policy(),
            Some(path.to_str().unwrap()),
        );
        let error = LdapAuth::new(
            &json!({
                "ldap_url": "ldaps://localhost:636",
                "bind_dn_template": "uid={username},dc=example,dc=com",
                "canonical_identity_attribute": "uid"
            }),
            client,
        )
        .err()
        .expect("invalid CA source must still reject admission");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
        assert!(
            rendered.contains("`FERRUM_TLS_CA_BUNDLE_PATH`"),
            "{rendered}"
        );
        assert!(rendered.contains(reason), "{rendered}");
        assert!(!rendered.contains("LDAP_DIAGNOSTIC_CANARY"), "{rendered}");
    }
}

/// The directory, bind/search base, and identity attribute that vouch for an
/// LDAP login are its realm: the same username from a different directory is a
/// different external principal.
#[test]
fn ldap_identity_realm_binds_the_directory_and_identity_attribute() {
    use ferrum_edge::plugins::utils::auth_flow::AuthMechanism;
    let realm = |extra: serde_json::Value| {
        direct_bind_plugin(extra)
            .identity_realm_authority()
            .expect("ldap_auth stages a realm authority")
    };
    let base = realm(json!({}));
    assert_eq!(base, realm(json!({})), "one directory is one realm");
    for extra in [
        json!({ "ldap_url": "ldaps://ldap-b.example.com:636" }),
        json!({ "bind_dn_template": "uid={username},ou=staff,dc=example,dc=com" }),
        json!({ "canonical_identity_attribute": "mail" }),
    ] {
        assert_ne!(base, realm(extra.clone()), "{extra}");
    }
}

/// A mechanism's staged realm authority reaches the request with the identity
/// through the shared external-identity runner `ldap_auth` uses.
#[tokio::test]
async fn external_identity_runner_commits_the_mechanism_realm() {
    use ferrum_edge::plugins::utils::auth_flow::{
        AuthMechanism, ExternalIdentityRealm, ExtractedCredential, VerifyOutcome,
        run_auth_external_identity,
    };

    struct RealmProbe;

    #[async_trait::async_trait]
    impl AuthMechanism for RealmProbe {
        fn mechanism_name(&self) -> &'static str {
            "realm_probe"
        }

        fn authentication_challenge(&self) -> &'static str {
            "Bearer"
        }

        fn extract(&self, _ctx: &ferrum_edge::plugins::RequestContext) -> ExtractedCredential {
            ExtractedCredential::BearerToken("probe".to_string())
        }

        fn identity_realm_authority(&self) -> Option<[u8; 32]> {
            Some([7; 32])
        }

        async fn verify(
            &self,
            _credential: ExtractedCredential,
            _consumer_index: &ConsumerIndex,
        ) -> VerifyOutcome {
            VerifyOutcome::success(None, Some("alice".to_string()), None)
        }
    }

    let mut ctx = ferrum_edge::plugins::RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/".to_string(),
    );
    let result = run_auth_external_identity(&RealmProbe, &mut ctx, &ConsumerIndex::new(&[])).await;
    assert!(matches!(
        result,
        ferrum_edge::plugins::PluginResult::Continue
    ));
    assert_eq!(ctx.authenticated_identity.as_deref(), Some("alice"));
    assert_eq!(
        ctx.authenticated_identity_realm(),
        Some(ExternalIdentityRealm::new("realm_probe", Some([7; 32])))
    );
}

// ─── Issue #6609: cached credentials re-check required_groups ────────────

/// Direct-bind + `required_groups` plugin with the credential cache enabled.
fn cached_group_plugin(port: u16, group_cache_ttl_seconds: u64) -> LdapAuth {
    LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "group_base_dn": "ou=groups,dc=example,dc=com",
            "required_groups": ["gateway-admins"],
            "cache_ttl_seconds": 300,
            "group_cache_ttl_seconds": group_cache_ttl_seconds
        }),
        http_client(),
    )
    .expect("valid cached direct-bind group config")
}

async fn authenticate_alice(plugin: &LdapAuth) -> PluginResult {
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );
    plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await
}

/// Answer one anonymous group search (message ID 1 on a fresh connection),
/// returning the required group when `member` is true and no entry otherwise.
async fn answer_group_search(stream: &mut tokio::net::TcpStream, member: bool) {
    use tokio::io::AsyncWriteExt;

    read_ldap_message(stream).await;
    if member {
        stream
            .write_all(&search_result_entry(
                1,
                "cn=gateway-admins,ou=groups,dc=example,dc=com",
                &[("cn", &["gateway-admins"])],
            ))
            .await
            .expect("write group entry");
    }
    stream
        .write_all(&search_result_done(1, 0))
        .await
        .expect("write group search done");
    stream.flush().await.expect("flush group search");
}

/// Removing a user from every required group takes effect on the next cache
/// hit once `group_cache_ttl_seconds` has elapsed, instead of after the whole
/// `cache_ttl_seconds`. The refused entry is evicted, so the following request
/// binds again.
#[tokio::test]
async fn cached_credential_is_refused_after_group_removal() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind group-revalidation LDAP server");
    let port = listener.local_addr().expect("local addr").port();
    let task = tokio::spawn(async move {
        // 1. Uncached authentication: bind + canonical identity search.
        let (mut stream, _) = listener.accept().await.expect("accept bind");
        read_ldap_message(&mut stream).await;
        stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write bind success");
        answer_canonical_identity_search(&mut stream).await;
        drop(stream);
        // 2. Group check for the uncached authentication: still a member.
        let (mut stream, _) = listener.accept().await.expect("accept group check");
        answer_group_search(&mut stream, true).await;
        drop(stream);
        // 3. Cache hit re-check: removed from the group.
        let (mut stream, _) = listener.accept().await.expect("accept group re-check");
        answer_group_search(&mut stream, false).await;
        drop(stream);
        // 4. The evicted credential binds again; the directory now refuses it.
        let (mut stream, _) = listener.accept().await.expect("accept re-bind");
        read_ldap_message(&mut stream).await;
        stream
            .write_all(&bind_response(1, 49))
            .await
            .expect("write bind rejection");
    });

    // group_cache_ttl_seconds = 0 re-checks groups on every cache hit.
    let plugin = cached_group_plugin(port, 0);
    assert_continue(authenticate_alice(&plugin).await);
    assert_reject(authenticate_alice(&plugin).await, Some(403));
    assert_reject(authenticate_alice(&plugin).await, Some(401));
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("every scripted LDAP exchange ran")
        .expect("group-revalidation LDAP server");
}

/// Inside `group_cache_ttl_seconds` a cache hit is served without contacting
/// the directory at all.
#[tokio::test]
async fn cached_credential_inside_group_window_skips_the_directory() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind cached LDAP server");
    let port = listener.local_addr().expect("local addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let task = tokio::spawn({
        let accepted = Arc::clone(&accepted);
        async move {
            let (mut stream, _) = listener.accept().await.expect("accept bind");
            accepted.fetch_add(1, Ordering::SeqCst);
            read_ldap_message(&mut stream).await;
            stream
                .write_all(&bind_response(1, 0))
                .await
                .expect("write bind success");
            answer_canonical_identity_search(&mut stream).await;
            drop(stream);
            let (mut stream, _) = listener.accept().await.expect("accept group check");
            accepted.fetch_add(1, Ordering::SeqCst);
            answer_group_search(&mut stream, true).await;
            drop(stream);
            // Any further connection is a regression; count it and hold it.
            while let Ok((_stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    let plugin = cached_group_plugin(port, 300);
    assert_continue(authenticate_alice(&plugin).await);
    assert_continue(authenticate_alice(&plugin).await);
    assert_continue(authenticate_alice(&plugin).await);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "cache hits inside the group window must not contact the directory"
    );
    task.abort();
}

#[test]
fn test_group_cache_ttl_bounds() {
    let base = || {
        json!({
            "ldap_url": "ldaps://ldap.example.com:636",
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "cache_ttl_seconds": 300
        })
    };
    for accepted in [0, 60, LDAP_AUTH_MAX_CACHE_TTL_SECONDS] {
        let mut config = base();
        config["group_cache_ttl_seconds"] = json!(accepted);
        LdapAuth::new(&config, http_client())
            .unwrap_or_else(|error| panic!("group_cache_ttl_seconds={accepted}: {error}"));
    }
    let mut config = base();
    config["group_cache_ttl_seconds"] = json!(LDAP_AUTH_MAX_CACHE_TTL_SECONDS + 1);
    let error = LdapAuth::new(&config, http_client())
        .err()
        .expect("over-maximum group_cache_ttl_seconds must be refused");
    assert!(error.contains("group_cache_ttl_seconds"), "{error}");
}

/// What the directory does on the connection after a search-then-bind user
/// search: the real user bind for a found user, the equalizing bind otherwise.
#[derive(Clone, Copy)]
enum SecondBindLeg {
    /// Answer the bind with this LDAP result code.
    Respond(u8),
    /// Stop listening: the second connection cannot be established.
    Refuse,
}

/// Run one search-then-bind authentication against a mock directory whose
/// user search finds `alice` when `found`, and return the status plus the
/// second leg's bind request bytes.
async fn search_bind_exchange(found: bool, leg: SecondBindLeg) -> (Option<u16>, Option<Vec<u8>>) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind search-bind LDAP server");
    let port = listener.local_addr().expect("local addr").port();
    let task = tokio::spawn(async move {
        let (mut service_stream, _) = listener.accept().await.expect("accept service bind");
        read_ldap_message(&mut service_stream).await;
        service_stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write service bind success");
        read_ldap_message(&mut service_stream).await;
        if found {
            service_stream
                .write_all(&search_result_entry(
                    2,
                    "uid=alice,ou=users,dc=example,dc=com",
                    &[("uid", &["alice"])],
                ))
                .await
                .expect("write user entry");
        }
        service_stream
            .write_all(&search_result_done(2, 0))
            .await
            .expect("write user search done");
        service_stream.flush().await.expect("flush user search");

        match leg {
            SecondBindLeg::Refuse => {
                drop(listener);
                None
            }
            SecondBindLeg::Respond(code) => {
                let (mut stream, _) = listener.accept().await.expect("accept second bind");
                let bind = read_ldap_message_bytes(&mut stream).await;
                stream
                    .write_all(&bind_response(1, code))
                    .await
                    .expect("write second bind response");
                Some(bind)
            }
        }
    });

    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "search_base_dn": "ou=users,dc=example,dc=com",
            "search_filter": "(uid={username})",
            "canonical_identity_attribute": "uid",
            "service_account_dn": "cn=admin,dc=example,dc=com",
            "service_account_password": "service-secret"
        }),
        http_client(),
    )
    .expect("valid search-bind config");
    let mut ctx = make_ctx();
    let username = if found { "alice" } else { "nobody-here" };
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header(username, "client-password-123"),
    );
    let status = match plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await
    {
        PluginResult::Reject { status_code, .. } => Some(status_code),
        _ => None,
    };
    let bind = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("mock directory finished")
        .expect("mock directory task");
    (status, bind)
}

/// Search-then-bind answers an unknown username with the same directory round
/// trips a known user's bind costs: a fresh connection and one bind. The bind
/// targets a fresh random RDN under `search_base_dn` and never carries the
/// client's password or username.
#[tokio::test]
async fn search_bind_unknown_user_performs_an_equalizing_bind() {
    const PREFIX: &str = "cn=ferrum-edge-unknown-";
    const SUFFIX: &str = ",ou=users,dc=example,dc=com";

    let mut dns = Vec::new();
    for _ in 0..2 {
        let (status, bind) = search_bind_exchange(false, SecondBindLeg::Respond(49)).await;
        assert_eq!(status, Some(401));
        let bind = bind.expect("unknown user must still cost one bind");
        assert!(!ldap_message_contains(&bind, "client-password-123"));
        assert!(!ldap_message_contains(&bind, "nobody-here"));
        let text = String::from_utf8_lossy(&bind).into_owned();
        let start = text.find(PREFIX).expect("equalizer RDN prefix");
        let end = text[start..]
            .find(SUFFIX)
            .expect("equalizer DN under search_base_dn");
        let rdn = text[start..start + end].to_string();
        assert_eq!(
            rdn.len(),
            PREFIX.len() + 32,
            "128 random bits in hex: {rdn}"
        );
        dns.push(rdn);
    }
    assert_ne!(dns[0], dns[1], "each equalizing bind targets a fresh RDN");

    // A known user's wrong password answers the same way.
    let (status, _) = search_bind_exchange(true, SecondBindLeg::Respond(49)).await;
    assert_eq!(status, Some(401));
}

/// Infrastructure failures on the second leg answer an unknown and a known
/// username identically (500), so status codes do not enumerate usernames.
#[tokio::test]
async fn search_bind_second_leg_failures_do_not_distinguish_unknown_users() {
    for leg in [SecondBindLeg::Respond(52), SecondBindLeg::Refuse] {
        let (unknown, _) = search_bind_exchange(false, leg).await;
        let (known, _) = search_bind_exchange(true, leg).await;
        assert_eq!(unknown, Some(500));
        assert_eq!(known, unknown);
    }
}

/// One scripted LDAP connection for the group re-check tests.
#[derive(Clone, Copy, Debug)]
enum LdapStep {
    /// Direct bind succeeds and the canonical identity search answers.
    Bind,
    /// Anonymous group search; `true` returns the required group.
    Group(bool),
    /// Anonymous group search returning one entry: DN, name attribute, value.
    GroupEntry(&'static str, &'static str, &'static str),
    /// Anonymous group search fails with `operationsError`.
    GroupError,
    /// Anonymous group search never answers.
    GroupStall,
    /// Direct bind never answers.
    BindStall,
}

/// Serve `steps` on successive connections and count every accepted
/// connection, including any beyond the script.
async fn spawn_scripted_ldap_server(steps: Vec<LdapStep>) -> (u16, Arc<AtomicUsize>) {
    let (port, accepted, _stalled) = spawn_scripted_ldap_server_with_signal(steps).await;
    (port, accepted)
}

/// As [`spawn_scripted_ldap_server`], also notifying once a stalled step has
/// received its request.
async fn spawn_scripted_ldap_server_with_signal(
    steps: Vec<LdapStep>,
) -> (u16, Arc<AtomicUsize>, Arc<tokio::sync::Notify>) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind scripted LDAP server");
    let port = listener.local_addr().expect("local addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    let stalled = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&stalled);
    tokio::spawn(async move {
        let mut steps = steps.into_iter();
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let Some(step) = steps.next() else {
                continue;
            };
            let signal = Arc::clone(&signal);
            tokio::spawn(async move {
                match step {
                    LdapStep::Bind => {
                        read_ldap_message(&mut stream).await;
                        let _ = stream.write_all(&bind_response(1, 0)).await;
                        answer_canonical_identity_search(&mut stream).await;
                    }
                    LdapStep::Group(member) => answer_group_search(&mut stream, member).await,
                    LdapStep::GroupEntry(dn, attribute, value) => {
                        read_ldap_message(&mut stream).await;
                        let _ = stream
                            .write_all(&search_result_entry(1, dn, &[(attribute, &[value])]))
                            .await;
                        let _ = stream.write_all(&search_result_done(1, 0)).await;
                        let _ = stream.flush().await;
                    }
                    LdapStep::GroupError => {
                        read_ldap_message(&mut stream).await;
                        let _ = stream.write_all(&search_result_done(1, 1)).await;
                        let _ = stream.flush().await;
                    }
                    LdapStep::GroupStall | LdapStep::BindStall => {
                        read_ldap_message(&mut stream).await;
                        signal.notify_one();
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                }
            });
        }
    });
    (port, accepted, stalled)
}

fn group_window_plugin(
    port: u16,
    group_cache_ttl_seconds: u64,
    extra: serde_json::Value,
) -> LdapAuth {
    let mut config = json!({
        "ldap_url": format!("ldap://127.0.0.1:{port}"),
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
        "canonical_identity_attribute": "uid",
        "group_base_dn": "ou=groups,dc=example,dc=com",
        "required_groups": ["gateway-admins"],
        "cache_ttl_seconds": 300,
        "group_cache_ttl_seconds": group_cache_ttl_seconds
    });
    for (key, value) in extra.as_object().expect("extra object") {
        config[key] = value.clone();
    }
    LdapAuth::new(&config, http_client()).expect("valid cached group config")
}

/// A nonzero group window really expires: inside it a hit makes no directory
/// call, after it the hit re-checks and refreshes the window, and the next
/// expiry after a removal refuses the user.
#[tokio::test]
async fn nonzero_group_window_expires_refreshes_and_then_refuses() {
    let (port, accepted) = spawn_scripted_ldap_server(vec![
        LdapStep::Bind,
        LdapStep::Group(true),
        LdapStep::Group(true),
        LdapStep::Group(false),
    ])
    .await;
    let plugin = group_window_plugin(port, 1, json!({}));

    assert_continue(authenticate_alice(&plugin).await);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "uncached bind + group check"
    );
    assert_continue(authenticate_alice(&plugin).await);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "inside the window: no directory call"
    );

    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_continue(authenticate_alice(&plugin).await);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        3,
        "window expired: one group re-check"
    );
    assert_continue(authenticate_alice(&plugin).await);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        3,
        "re-check refreshed the window"
    );

    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_reject(authenticate_alice(&plugin).await, Some(403));
    assert_eq!(accepted.load(Ordering::SeqCst), 4);
}

/// A directory error during a re-check fails closed and keeps the entry, so
/// the next request re-checks again instead of being admitted.
#[tokio::test]
async fn group_recheck_error_fails_closed_and_retries() {
    let (port, accepted) = spawn_scripted_ldap_server(vec![
        LdapStep::Bind,
        LdapStep::Group(true),
        LdapStep::GroupError,
        LdapStep::Group(true),
    ])
    .await;
    let plugin = group_window_plugin(port, 0, json!({}));

    assert_continue(authenticate_alice(&plugin).await);
    assert_reject(authenticate_alice(&plugin).await, Some(500));
    assert_continue(authenticate_alice(&plugin).await);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        4,
        "the retry re-checked groups on the kept entry rather than binding again"
    );
}

/// A stalled re-check is bounded by `request_timeout_seconds` and fails closed.
#[tokio::test]
async fn group_recheck_deadline_fails_closed() {
    let (port, _accepted) = spawn_scripted_ldap_server(vec![
        LdapStep::Bind,
        LdapStep::Group(true),
        LdapStep::GroupStall,
    ])
    .await;
    let plugin = group_window_plugin(
        port,
        0,
        json!({"connect_timeout_seconds": 5, "request_timeout_seconds": 1}),
    );

    assert_continue(authenticate_alice(&plugin).await);
    let started = std::time::Instant::now();
    assert_reject(authenticate_alice(&plugin).await, Some(500));
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the re-check must stop at request_timeout_seconds"
    );
}

/// A re-check needs a concurrency permit like an uncached flow; without one it
/// fails closed immediately and opens no directory connection.
#[tokio::test]
async fn group_recheck_without_a_permit_fails_closed() {
    let (port, accepted, stalled) = spawn_scripted_ldap_server_with_signal(vec![
        LdapStep::Bind,
        LdapStep::Group(true),
        LdapStep::GroupStall,
    ])
    .await;
    let plugin = Arc::new(group_window_plugin(
        port,
        0,
        json!({"max_concurrent_requests": 1, "request_timeout_seconds": 5}),
    ));

    assert_continue(authenticate_alice(&plugin).await);
    // The first re-check holds the only permit while its search stalls.
    let holder = tokio::spawn({
        let plugin = Arc::clone(&plugin);
        async move { authenticate_alice(&plugin).await }
    });
    tokio::time::timeout(Duration::from_secs(5), stalled.notified())
        .await
        .expect("the holder's group search reached the directory");
    let connections_before = accepted.load(Ordering::SeqCst);

    let started = std::time::Instant::now();
    assert_reject(authenticate_alice(&plugin).await, Some(500));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "a re-check without a permit must fail immediately"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        connections_before,
        "a re-check without a permit must not contact the directory"
    );
    holder.abort();
}

/// A re-check and the uncached fallback after it share one
/// `request_timeout_seconds` budget: an entry that expires during a stalled
/// re-check does not grant the fallback bind a fresh deadline.
#[tokio::test]
async fn stale_recheck_fallback_shares_the_request_deadline() {
    let (port, _accepted) = spawn_scripted_ldap_server(vec![
        LdapStep::Bind,
        LdapStep::Group(true),
        LdapStep::GroupStall,
        LdapStep::BindStall,
    ])
    .await;
    let plugin = group_window_plugin(
        port,
        0,
        json!({"cache_ttl_seconds": 1, "request_timeout_seconds": 3}),
    );

    assert_continue(authenticate_alice(&plugin).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The re-check stalls until the entry expires (~0.8 s), then the
    // fallback bind stalls; together they must stop at ~3 s, not ~3.8 s.
    let started = std::time::Instant::now();
    assert_reject(authenticate_alice(&plugin).await, Some(500));
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(3_500),
        "re-check plus fallback exceeded one request deadline: {elapsed:?}"
    );
}

/// A due cached group re-check applies the same authoritative-attribute rule
/// as an uncached flow: a look-alike CN returned on the re-check refuses the
/// cached credential (ldap_auth-SOL-1).
#[tokio::test]
async fn cached_group_recheck_does_not_accept_a_look_alike_cn() {
    let (port, _accepted) = spawn_scripted_ldap_server(vec![
        LdapStep::Bind,
        LdapStep::GroupEntry(
            "CN=gateway-admins,OU=Groups,DC=example,DC=com",
            "sAMAccountName",
            "gateway-admins",
        ),
        LdapStep::GroupEntry(
            "CN=gateway-admins,OU=Delegated,OU=Groups,DC=example,DC=com",
            "sAMAccountName",
            "tenant-team",
        ),
    ])
    .await;
    let plugin = group_window_plugin(port, 0, json!({"group_attribute": "sAMAccountName"}));

    assert_continue(authenticate_alice(&plugin).await);
    assert_reject(authenticate_alice(&plugin).await, Some(403));
}

// ─── Membership predicate: custom attribute and AD nesting (SOL-3) ───────

/// The in-chain matching rule the AD nested-membership mode must send.
const AD_IN_CHAIN_OID: &str = "1.2.840.113556.1.4.1941";
const NESTED_TEST_GROUP_DN: &str = "cn=api-users,ou=groups,dc=example,dc=com";

/// Message ID and protocol-op tag of an LDAP request body read by
/// [`try_read_ldap_message_bytes`] (small message IDs only).
fn ldap_request_id_and_op(body: &[u8]) -> (u8, u8) {
    assert_eq!(body[0], 0x02, "LDAP message must start with its message ID");
    let id_length = usize::from(body[1]);
    (body[1 + id_length], body[2 + id_length])
}

const LDAP_OP_BIND_REQUEST: u8 = 0x60;
const LDAP_OP_UNBIND_REQUEST: u8 = 0x42;
const LDAP_OP_SEARCH_REQUEST: u8 = 0x63;

/// Direct-bind authentication against `api-users` whose anonymous group
/// connection is answered by `directory_returns_group`: it sees every group
/// search request (and whether it is the initial subtree search rather than
/// the base-scope membership recheck) and decides whether the directory
/// returns the group, modelling how a real directory would evaluate it.
async fn assert_group_membership_predicate(
    extra: serde_json::Value,
    directory_returns_group: fn(&[u8], bool) -> bool,
    expect_authorized: bool,
) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind membership-predicate LDAP server");
    let port = listener.local_addr().expect("local addr").port();
    let task = tokio::spawn(async move {
        let (mut user_stream, _) = listener.accept().await.expect("accept direct bind");
        read_ldap_message(&mut user_stream).await;
        user_stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write direct bind success");
        answer_canonical_identity_search(&mut user_stream).await;
        drop(user_stream);

        let (mut group_stream, _) = listener.accept().await.expect("accept group search");
        let mut initial = true;
        while let Ok(request) = try_read_ldap_message_bytes(&mut group_stream).await {
            let (message_id, op) = ldap_request_id_and_op(&request);
            if op == LDAP_OP_UNBIND_REQUEST {
                break;
            }
            assert_eq!(op, LDAP_OP_SEARCH_REQUEST, "unexpected group-check request");
            if directory_returns_group(&request, initial) {
                let _ = group_stream
                    .write_all(&search_result_entry(
                        message_id,
                        NESTED_TEST_GROUP_DN,
                        &[("cn", &["api-users"])],
                    ))
                    .await;
            }
            let _ = group_stream
                .write_all(&search_result_done(message_id, 0))
                .await;
            initial = false;
        }
    });

    let mut config = json!({
        "ldap_url": format!("ldap://127.0.0.1:{port}"),
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
        "canonical_identity_attribute": "uid",
        "group_base_dn": "ou=groups,dc=example,dc=com",
        "required_groups": ["api-users"],
    });
    for (key, value) in extra.as_object().expect("extra object") {
        config[key] = value.clone();
    }
    let plugin = LdapAuth::new(&config, http_client()).expect("valid membership config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );

    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    if expect_authorized {
        assert_continue(result);
    } else {
        assert_reject(result, Some(403));
    }
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("membership-predicate exchange finished")
        .expect("membership-predicate LDAP server");
}

/// Alice reaches `api-users` only through a nested group: the directory
/// returns the group only for an in-chain query.
fn transitive_member_only(request: &[u8], _initial: bool) -> bool {
    ldap_message_contains(request, AD_IN_CHAIN_OID)
}

/// Alice is in no group at all; only a static filter branch naming the group
/// returns it.
fn static_branch_only(request: &[u8], initial: bool) -> bool {
    initial && ldap_message_contains(request, "api-users")
}

/// The directory links members through a custom `appMember` attribute.
fn app_member_link_only(request: &[u8], _initial: bool) -> bool {
    ldap_message_contains(request, "appMember")
}

#[tokio::test]
async fn test_direct_mode_does_not_admit_nested_only_membership() {
    assert_group_membership_predicate(json!({}), transitive_member_only, false).await;
}

#[tokio::test]
async fn test_ad_in_chain_mode_admits_nested_membership() {
    assert_group_membership_predicate(
        json!({"group_membership_mode": "ad_in_chain"}),
        |request, _initial| {
            // The default in-chain search names the DN-valued link attribute
            // and carries no POSIX memberUid branch.
            assert!(ldap_message_contains(request, "member"));
            assert!(!ldap_message_contains(request, "memberUid"));
            assert!(ldap_message_contains(
                request,
                "uid=alice,ou=users,dc=example,dc=com"
            ));
            ldap_message_contains(request, AD_IN_CHAIN_OID)
        },
        true,
    )
    .await;
}

#[tokio::test]
async fn test_ad_in_chain_mode_still_denies_a_non_member() {
    assert_group_membership_predicate(
        json!({"group_membership_mode": "ad_in_chain"}),
        |_request, _initial| false,
        false,
    )
    .await;
}

/// A custom in-chain filter returns the nested group; the base-scope recheck
/// must use the same in-chain predicate or it rejects the entitled user.
#[tokio::test]
async fn test_ad_in_chain_mode_rechecks_a_custom_filter_with_the_in_chain_rule() {
    assert_group_membership_predicate(
        json!({
            "group_membership_mode": "ad_in_chain",
            "group_filter": "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={user_dn}))"
        }),
        transitive_member_only,
        true,
    )
    .await;
}

/// Without the opt-in, the recheck stays the direct-membership predicate, so a
/// custom in-chain filter alone cannot authorize a nested-only member.
#[tokio::test]
async fn test_direct_mode_rechecks_a_custom_in_chain_filter_directly() {
    assert_group_membership_predicate(
        json!({"group_filter": "(member:1.2.840.113556.1.4.1941:={user_dn})"}),
        transitive_member_only,
        false,
    )
    .await;
}

/// In-chain mode keeps the static-branch protection: a branch that returns the
/// group for everyone is still disproved by the in-chain recheck.
#[tokio::test]
async fn test_ad_in_chain_mode_does_not_trust_a_static_filter_branch() {
    assert_group_membership_predicate(
        json!({
            "group_membership_mode": "ad_in_chain",
            "group_filter": "(|(member:1.2.840.113556.1.4.1941:={user_dn})(cn=api-users))"
        }),
        static_branch_only,
        false,
    )
    .await;
}

#[tokio::test]
async fn test_custom_group_member_attribute_drives_the_default_search() {
    assert_group_membership_predicate(
        json!({"group_member_attribute": "appMember"}),
        |request, initial| {
            assert!(!ldap_message_contains(request, "uniqueMember"));
            app_member_link_only(request, initial)
        },
        true,
    )
    .await;
}

#[tokio::test]
async fn test_default_predicate_does_not_see_a_custom_member_attribute() {
    assert_group_membership_predicate(json!({}), app_member_link_only, false).await;
}

/// A custom filter's recheck uses the configured member attribute too.
#[tokio::test]
async fn test_custom_group_member_attribute_drives_the_recheck() {
    assert_group_membership_predicate(
        json!({
            "group_member_attribute": "appMember",
            "group_filter": "(&(objectClass=groupOfNames)(appMember={user_dn}))"
        }),
        app_member_link_only,
        true,
    )
    .await;
}

#[test]
fn test_group_membership_options_are_validated() {
    for extra in [
        json!({"group_membership_mode": "nested"}),
        json!({"group_membership_mode": true}),
        json!({"group_member_attribute": "app member"}),
        json!({"group_member_attribute": "member)(uid=*"}),
        json!({"group_member_attribute": "1.1"}),
    ] {
        let config = direct_bind_config_with(extra.clone());
        assert!(
            LdapAuth::new(&config, http_client()).is_err(),
            "must reject {extra}"
        );
    }
    for extra in [
        json!({"group_membership_mode": "direct"}),
        json!({"group_membership_mode": "ad_in_chain"}),
        json!({"group_member_attribute": "member", "group_membership_mode": "ad_in_chain"}),
        json!({"group_member_attribute": "1.3.6.1.4.1.99999.1"}),
    ] {
        let config = direct_bind_config_with(extra.clone());
        assert!(
            LdapAuth::new(&config, http_client()).is_ok(),
            "must accept {extra}"
        );
    }
}

// ─── DN and attribute admission (ldap_auth-CLAUDE-1) ─────────────────────

#[test]
fn test_malformed_distinguished_names_are_rejected_at_admission() {
    let search_bind = |extra: serde_json::Value| {
        let mut config = search_bind_config_with("(uid={username})");
        for (key, value) in extra.as_object().expect("extra object") {
            config[key] = value.clone();
        }
        config
    };
    for (config, field) in [
        // A missing comma leaves an unescaped `=` inside a value.
        (
            search_bind(json!({"search_base_dn": "ou=users dc=example,dc=com"})),
            "search_base_dn",
        ),
        (
            search_bind(json!({"search_base_dn": "ou=users,,dc=example,dc=com"})),
            "search_base_dn",
        ),
        (
            search_bind(json!({"service_account_dn": "cn=admin,dc=exa<mple,dc=com"})),
            "service_account_dn",
        ),
        (
            direct_bind_config_with(json!({
                "bind_dn_template": "uid={username},ou=users,dc=example,dc=com\\"
            })),
            "bind_dn_template",
        ),
        (
            direct_bind_config_with(json!({
                "bind_dn_template": "uid={username};ou,dc=example,dc=com"
            })),
            "bind_dn_template",
        ),
        (
            direct_bind_config_with(json!({
                "group_base_dn": "ou=groups,dc=#zz",
                "required_groups": ["admins"]
            })),
            "group_base_dn",
        ),
        (
            direct_bind_config_with(json!({
                "group_base_dn": "ou groups,dc=example,dc=com",
                "required_groups": ["admins"]
            })),
            "group_base_dn",
        ),
    ] {
        let error = LdapAuth::new(&config, http_client())
            .err()
            .unwrap_or_else(|| panic!("malformed {field} must be rejected: {config}"));
        assert!(error.contains(field), "{error}");
        assert!(error.contains("RFC 4514"), "{error}");
    }
}

#[test]
fn test_well_formed_distinguished_names_and_ad_bind_names_are_accepted() {
    for extra in [
        json!({"bind_dn_template": "cn={username}\\, Jr.,ou=users,dc=example,dc=com"}),
        json!({"bind_dn_template": "uid={username}, OU=Users, DC=example, DC=com"}),
        json!({"bind_dn_template": "2.5.4.3={username},dc=example,dc=com"}),
        // Active Directory userPrincipalName and down-level logon names.
        json!({"bind_dn_template": "{username}@corp.example.com"}),
        json!({"bind_dn_template": "CORP\\{username}"}),
        json!({
            "group_base_dn": "cn=ad\\2Cmins,ou=g,dc=e",
            "required_groups": ["admins"]
        }),
        json!({
            "group_base_dn": "cn=#04024869,dc=example",
            "required_groups": ["admins"]
        }),
        json!({
            "service_account_dn": "svc-proxy@corp.example.com",
            "service_account_password": "service-secret"
        }),
    ] {
        let config = direct_bind_config_with(extra.clone());
        assert!(
            LdapAuth::new(&config, http_client()).is_ok(),
            "must accept {extra}"
        );
    }
}

#[test]
fn test_attribute_descriptions_are_validated_at_admission() {
    for (field, value) in [
        ("canonical_identity_attribute", "sAM Account Name"),
        ("canonical_identity_attribute", "1.1"),
        ("canonical_identity_attribute", "-uid"),
        ("canonical_identity_attribute", "uid,"),
        ("canonical_identity_attribute", "01.2"),
        ("canonical_identity_attribute", "1."),
        ("group_attribute", "group name"),
        ("group_attribute", "cn;"),
    ] {
        let config = direct_bind_config_with(json!({ (field): value }));
        let error = LdapAuth::new(&config, http_client())
            .err()
            .unwrap_or_else(|| panic!("{field} {value:?} must be rejected"));
        assert!(error.contains(field), "{error}");
    }
    for (field, value) in [
        ("canonical_identity_attribute", "sAMAccountName"),
        ("canonical_identity_attribute", "entryUUID"),
        ("canonical_identity_attribute", "2.5.4.3"),
        ("canonical_identity_attribute", "cn;lang-en"),
        ("group_attribute", "x-ferrum-role"),
    ] {
        let config = direct_bind_config_with(json!({ (field): value }));
        assert!(
            LdapAuth::new(&config, http_client()).is_ok(),
            "{field} {value:?} must be accepted"
        );
    }
}

#[test]
fn test_ldap_url_port_zero_is_rejected() {
    for extra in [
        json!({"ldap_url": "ldaps://ldap.example.com:0"}),
        json!({"failover_ldap_urls": ["ldaps://ldap2.example.com:0"]}),
    ] {
        let error = LdapAuth::new(&direct_bind_config_with(extra.clone()), http_client())
            .err()
            .unwrap_or_else(|| panic!("port 0 must be rejected: {extra}"));
        assert!(error.contains("port"), "{error}");
    }
}

// ─── Directory failover (ldap_auth-SOL-2 / ldap_auth-CLAUDE-5) ───────────

#[test]
fn test_failover_ldap_urls_validation() {
    for (extra, fragment) in [
        (
            json!({"failover_ldap_urls": "ldaps://ldap2.example.com"}),
            "array",
        ),
        (json!({"failover_ldap_urls": []}), "empty"),
        (json!({"failover_ldap_urls": [7]}), "failover_ldap_urls[0]"),
        (
            json!({"failover_ldap_urls": ["ldap://127.0.0.1:389"]}),
            "same scheme",
        ),
        (
            json!({"failover_ldap_urls": ["ldaps://a.example.com", "ldaps://a.example.com"]}),
            "repeats",
        ),
        (
            json!({"failover_ldap_urls": ["ldaps://admin:secret@ldap2.example.com"]}),
            "embedded credentials",
        ),
        (
            json!({"failover_ldap_urls": [
                "ldaps://r1.example.com", "ldaps://r2.example.com", "ldaps://r3.example.com",
                "ldaps://r4.example.com", "ldaps://r5.example.com", "ldaps://r6.example.com",
                "ldaps://r7.example.com", "ldaps://r8.example.com", "ldaps://r9.example.com"
            ]}),
            "more than 8",
        ),
        (
            json!({
                "ldap_url": "ldap://127.0.0.1:389",
                "failover_ldap_urls": ["ldap://directory.example.test:389"]
            }),
            "failover_ldap_urls[0]",
        ),
    ] {
        let error = LdapAuth::new(&direct_bind_config_with(extra.clone()), http_client())
            .err()
            .unwrap_or_else(|| panic!("must reject {extra}"));
        assert!(error.contains(fragment), "{fragment:?} missing: {error}");
        assert!(!error.contains("secret@"), "{error}");
    }

    let plugin = direct_bind_plugin(json!({
        "failover_ldap_urls": ["ldaps://ldap2.example.com:636", "ldaps://[2001:db8::7]"]
    }));
    assert_eq!(
        plugin.warmup_hostnames(),
        vec![
            "ldap.example.com".to_string(),
            "ldap2.example.com".to_string(),
            "2001:db8::7".to_string()
        ]
    );
}

#[test]
fn test_failover_replicas_join_the_identity_realm() {
    use ferrum_edge::plugins::utils::auth_flow::AuthMechanism;
    let realm = |extra: serde_json::Value| {
        direct_bind_plugin(extra)
            .identity_realm_authority()
            .expect("ldap_auth stages a realm authority")
    };
    let single = realm(json!({}));
    let replicated = realm(json!({
        "failover_ldap_urls": ["ldaps://ldap2.example.com", "ldaps://ldap3.example.com"]
    }));
    assert_ne!(single, replicated);
    assert_eq!(
        replicated,
        realm(json!({
            "failover_ldap_urls": ["ldaps://ldap3.example.com", "ldaps://ldap2.example.com"]
        })),
        "replica order does not change the realm"
    );
}

async fn authenticate_with_endpoints(primary_port: u16, failover_ports: &[u16]) -> PluginResult {
    let failover: Vec<String> = failover_ports
        .iter()
        .map(|port| format!("ldap://127.0.0.1:{port}"))
        .collect();
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{primary_port}"),
            "failover_ldap_urls": failover,
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "connect_timeout_seconds": 2
        }),
        http_client(),
    )
    .expect("valid failover config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "user-secret"),
    );
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    if matches!(result, PluginResult::Continue) {
        assert_eq!(
            ctx.authenticated_identity.as_deref(),
            Some(DIRECT_BIND_CANONICAL_IDENTITY)
        );
    }
    result
}

/// A TCP port on this host that refuses connections: bound but never put in
/// the listening state, so no other test can take it while the returned
/// socket is held.
fn refused_port() -> (tokio::net::TcpSocket, u16) {
    let socket = tokio::net::TcpSocket::new_v4().expect("create reserved socket");
    socket
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("reserve a refusing port");
    let port = socket.local_addr().expect("reserved addr").port();
    (socket, port)
}

#[tokio::test]
async fn test_failover_endpoint_answers_when_the_primary_is_unavailable() {
    let (primary, _primary_task) = spawn_bind_response_ldap_server(52).await;
    let (replica, replica_task) = spawn_bind_response_ldap_server(0).await;
    assert_continue(authenticate_with_endpoints(primary, &[replica]).await);
    replica_task.await.expect("replica LDAP server");
}

#[tokio::test]
async fn test_failover_endpoint_answers_when_the_primary_is_busy() {
    let (primary, _primary_task) = spawn_bind_response_ldap_server(51).await;
    let (replica, replica_task) = spawn_bind_response_ldap_server(0).await;
    assert_continue(authenticate_with_endpoints(primary, &[replica]).await);
    replica_task.await.expect("replica LDAP server");
}

#[tokio::test]
async fn test_failover_endpoint_answers_when_the_primary_refuses_connections() {
    let (_reserved, primary) = refused_port();
    let (replica, replica_task) = spawn_bind_response_ldap_server(0).await;
    assert_continue(authenticate_with_endpoints(primary, &[replica]).await);
    replica_task.await.expect("replica LDAP server");
}

/// A credential rejection is final: the replica is never asked to judge the
/// same password again.
#[tokio::test]
async fn test_credential_rejection_never_fails_over() {
    let (primary, _primary_task) = spawn_bind_response_ldap_server(49).await;
    let replica = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind replica sentinel");
    let replica_port = replica.local_addr().expect("replica addr").port();
    assert_reject(
        authenticate_with_endpoints(primary, &[replica_port]).await,
        Some(401),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), replica.accept())
            .await
            .is_err(),
        "a credential rejection must not fail over"
    );
}

/// A non-transient directory error (here `operationsError`) is final too.
#[tokio::test]
async fn test_non_transient_directory_error_never_fails_over() {
    let (primary, _primary_task) = spawn_bind_response_ldap_server(1).await;
    let replica = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind replica sentinel");
    let replica_port = replica.local_addr().expect("replica addr").port();
    assert_backend_rejection_hides_credentials(
        authenticate_with_endpoints(primary, &[replica_port]).await,
        &["user-secret"],
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), replica.accept())
            .await
            .is_err(),
        "a non-transient directory error must not fail over"
    );
}

#[tokio::test]
async fn test_every_endpoint_unavailable_fails_closed() {
    let (primary, _primary_task) = spawn_bind_response_ldap_server(52).await;
    let (_reserved, replica) = refused_port();
    assert_backend_rejection_hides_credentials(
        authenticate_with_endpoints(primary, &[replica]).await,
        &["user-secret"],
    );
}

/// The group check fails over on its own: authentication succeeds on the
/// primary, whose group search then answers `unavailable`.
#[tokio::test]
async fn test_group_check_fails_over_independently() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let primary = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind primary LDAP server");
    let primary_port = primary.local_addr().expect("primary addr").port();
    let primary_task = tokio::spawn(async move {
        let (mut stream, _) = primary.accept().await.expect("accept primary bind");
        read_ldap_message(&mut stream).await;
        stream
            .write_all(&bind_response(1, 0))
            .await
            .expect("write primary bind");
        answer_canonical_identity_search(&mut stream).await;
        drop(stream);
        let (mut stream, _) = primary.accept().await.expect("accept primary group search");
        read_ldap_message(&mut stream).await;
        stream
            .write_all(&search_result_done(1, 52))
            .await
            .expect("write primary group unavailable");
    });
    let replica = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind replica LDAP server");
    let replica_port = replica.local_addr().expect("replica addr").port();
    let replica_task = tokio::spawn(async move {
        let (mut stream, _) = replica.accept().await.expect("accept replica group search");
        answer_group_search(&mut stream, true).await;
    });

    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{primary_port}"),
            "failover_ldap_urls": [format!("ldap://127.0.0.1:{replica_port}")],
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "group_base_dn": "ou=groups,dc=example,dc=com",
            "required_groups": ["gateway-admins"],
        }),
        http_client(),
    )
    .expect("valid failover group config");
    assert_continue(authenticate_alice(&plugin).await);
    primary_task.await.expect("primary LDAP server");
    replica_task.await.expect("replica LDAP server");
}

/// LDAPS material for `hostname`: a CA bundle file trusting a fresh CA and a
/// server config presenting a leaf for `hostname` signed by it.
fn ldaps_test_server_material(
    hostname: &str,
) -> (tempfile::NamedTempFile, Arc<rustls::ServerConfig>) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
    use std::io::Write;

    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate leaf key");
    let leaf_cert = CertificateParams::new(vec![hostname.to_string()])
        .expect("leaf params")
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf");

    let mut ca_file = tempfile::NamedTempFile::new().expect("create CA bundle");
    ca_file
        .write_all(ca_cert.pem().as_bytes())
        .expect("write CA bundle");
    let certs = CertificateDer::pem_slice_iter(leaf_cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse leaf certificate");
    let key =
        PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).expect("parse leaf key");
    let server_config =
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::ring_provider::provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("TLS server config");
    (ca_file, Arc::new(server_config))
}

/// One port bound on both 127.0.0.1 and ::1. The IPv4-assigned port can be
/// taken on IPv6 by a parallel test, so retry with a fresh port.
async fn bind_dual_family_listeners() -> (tokio::net::TcpListener, tokio::net::TcpListener, u16) {
    use tokio::net::TcpListener;

    for _ in 0..32 {
        let v4 = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind IPv4 LDAPS listener");
        let port = v4.local_addr().expect("IPv4 LDAPS addr").port();
        if let Ok(v6) =
            TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)).await
        {
            return (v4, v6, port);
        }
    }
    panic!("could not reserve one port on both loopback families");
}

/// How the first dialed candidate of a two-address answer misbehaves.
#[derive(Clone, Copy)]
enum FirstCandidate {
    /// Accepts TCP and never answers the TLS ClientHello.
    StallsTls,
    /// Completes TCP and presents a certificate from an untrusted CA.
    FailsTls,
}

/// `directory.test` resolves to 127.0.0.1 and ::1 on one port. Whichever
/// address the client dials first misbehaves; the other serves LDAPS. The
/// flow must reach the healthy address within `connect_timeout_seconds`.
async fn assert_second_candidate_serves_after_first(first: FirstCandidate) {
    use std::sync::atomic::AtomicBool;
    use tokio::io::AsyncWriteExt;
    use tokio_rustls::TlsAcceptor;

    let (ca_file, trusted_config) = ldaps_test_server_material("directory.test");
    let (_untrusted_ca, untrusted_config) = ldaps_test_server_material("directory.test");
    let (v4, v6, port) = bind_dual_family_listeners().await;
    let first_claimed = Arc::new(AtomicBool::new(false));
    let accepted = Arc::new(AtomicUsize::new(0));
    let mut listener_tasks = Vec::new();
    for listener in [v4, v6] {
        let first_claimed = Arc::clone(&first_claimed);
        let accepted = Arc::clone(&accepted);
        let trusted_config = Arc::clone(&trusted_config);
        let untrusted_config = Arc::clone(&untrusted_config);
        listener_tasks.push(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                let misbehave = !first_claimed.swap(true, Ordering::SeqCst);
                let trusted_config = Arc::clone(&trusted_config);
                let untrusted_config = Arc::clone(&untrusted_config);
                tokio::spawn(async move {
                    match (misbehave, first) {
                        (true, FirstCandidate::StallsTls) => {
                            let _held = stream;
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                        (true, FirstCandidate::FailsTls) => {
                            let _ = TlsAcceptor::from(untrusted_config).accept(stream).await;
                        }
                        (false, _) => {
                            let Ok(mut tls) =
                                TlsAcceptor::from(trusted_config).accept(stream).await
                            else {
                                return;
                            };
                            if try_read_ldap_message_bytes(&mut tls).await.is_err() {
                                return;
                            }
                            let _ = tls.write_all(&bind_response(1, 0)).await;
                            answer_canonical_identity_search(&mut tls).await;
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                });
            }
        }));
    }
    let dns = TestDnsServer::spawn(vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ])
    .await;
    let plugin = LdapAuth::new(
        &json!({
            "ldap_url": format!("ldaps://directory.test:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "connect_timeout_seconds": 4
        }),
        http_client_with_dns(
            dns.addr,
            production_egress_policy(),
            ca_file.path().to_str(),
        ),
    )
    .expect("valid two-candidate LDAPS config");
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header("alice", "tls-secret"),
    );

    let started = std::time::Instant::now();
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    assert_continue(result);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the healthy candidate must be reached within one connection budget"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "both screened candidates must have been dialed"
    );
    for task in listener_tasks {
        task.abort();
    }
}

#[tokio::test]
async fn test_stalled_tls_candidate_does_not_starve_the_next_address() {
    assert_second_candidate_serves_after_first(FirstCandidate::StallsTls).await;
}

#[tokio::test]
async fn test_tls_failure_on_one_candidate_tries_the_next_address() {
    assert_second_candidate_serves_after_first(FirstCandidate::FailsTls).await;
}

// ─── Counting directory for reuse, caching, and backoff tests ────────────

/// Canonical identity of the `Alice` principal the counting directory keeps
/// apart from `alice`.
const CASE_EXACT_PRIVILEGED_IDENTITY: &str = "privileged-alice-id";

/// Passwords [`spawn_counting_directory`] accepts on a bind.
const COUNTING_DIRECTORY_PASSWORDS: &[&str] = &["good-secret", "service-secret"];

/// A protocol-level mock directory serving any number of connections and
/// operations: binds succeed only for [`COUNTING_DIRECTORY_PASSWORDS`]; a
/// search under `ou=groups` returns `gateway-admins`, any other search returns
/// Alice's entry. Counts accepted connections.
async fn spawn_counting_directory() -> (u16, Arc<AtomicUsize>) {
    spawn_counting_directory_with(false).await
}

/// [`spawn_counting_directory`]; with `stall_first_connection_searches` the
/// first accepted connection never answers a search.
async fn spawn_counting_directory_with(
    stall_first_connection_searches: bool,
) -> (u16, Arc<AtomicUsize>) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind counting LDAP server");
    let port = listener.local_addr().expect("counting addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let connection_index = counter.fetch_add(1, Ordering::SeqCst);
            let stall_searches = stall_first_connection_searches && connection_index == 0;
            tokio::spawn(async move {
                while let Ok(request) = try_read_ldap_message_bytes(&mut stream).await {
                    let (message_id, op) = ldap_request_id_and_op(&request);
                    match op {
                        LDAP_OP_SEARCH_REQUEST if stall_searches => continue,
                        LDAP_OP_BIND_REQUEST => {
                            let accepted_password = COUNTING_DIRECTORY_PASSWORDS
                                .iter()
                                .any(|password| ldap_message_contains(&request, password));
                            let code = if accepted_password { 0 } else { 49 };
                            let _ = stream.write_all(&bind_response(message_id, code)).await;
                        }
                        LDAP_OP_SEARCH_REQUEST => {
                            let entry = if ldap_message_contains(&request, "ou=groups") {
                                search_result_entry(
                                    message_id,
                                    "cn=gateway-admins,ou=groups,dc=example,dc=com",
                                    &[("cn", &["gateway-admins"])],
                                )
                            } else if ldap_message_contains(&request, "Alice") {
                                // A distinct principal whose login differs only
                                // by case (a `caseExactMatch` login attribute).
                                search_result_entry(
                                    message_id,
                                    "uid=Alice,ou=users,dc=example,dc=com",
                                    &[("uid", &[CASE_EXACT_PRIVILEGED_IDENTITY])],
                                )
                            } else {
                                search_result_entry(
                                    message_id,
                                    "uid=alice,ou=users,dc=example,dc=com",
                                    &[("uid", &[DIRECT_BIND_CANONICAL_IDENTITY])],
                                )
                            };
                            let _ = stream.write_all(&entry).await;
                            let _ = stream.write_all(&search_result_done(message_id, 0)).await;
                        }
                        LDAP_OP_UNBIND_REQUEST => break,
                        _ => {}
                    }
                    let _ = stream.flush().await;
                }
            });
        }
    });
    (port, accepted)
}

async fn authenticate_as(plugin: &LdapAuth, username: &str, password: &str) -> PluginResult {
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header(username, password),
    );
    plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await
}

fn counting_direct_bind_plugin(port: u16, extra: serde_json::Value) -> LdapAuth {
    let mut config = json!({
        "ldap_url": format!("ldap://127.0.0.1:{port}"),
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
        "canonical_identity_attribute": "uid",
    });
    for (key, value) in extra.as_object().expect("extra object") {
        config[key] = value.clone();
    }
    LdapAuth::new(&config, http_client()).expect("valid counting direct-bind config")
}

fn counting_search_bind_plugin(port: u16, extra: serde_json::Value) -> LdapAuth {
    let mut config = json!({
        "ldap_url": format!("ldap://127.0.0.1:{port}"),
        "search_base_dn": "ou=users,dc=example,dc=com",
        "search_filter": "(uid={username})",
        "canonical_identity_attribute": "uid",
        "service_account_dn": "cn=admin,dc=example,dc=com",
        "service_account_password": "service-secret",
        "group_base_dn": "ou=groups,dc=example,dc=com",
        "required_groups": ["gateway-admins"],
    });
    for (key, value) in extra.as_object().expect("extra object") {
        config[key] = value.clone();
    }
    LdapAuth::new(&config, http_client()).expect("valid counting search-bind config")
}

// ─── Service-account connection reuse (ldap_auth-CLAUDE-2) ───────────────

/// By default each search-then-bind flow with a group check opens three
/// connections (service search, user bind, group search).
#[tokio::test]
async fn test_service_connections_are_fresh_per_flow_by_default() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin = counting_search_bind_plugin(port, json!({}));
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_eq!(accepted.load(Ordering::SeqCst), 6);
}

/// With reuse enabled the user search and the group search of both flows share
/// one service-account connection; each end-user bind still gets its own.
#[tokio::test]
async fn test_service_connection_reuse_shares_one_bound_connection() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin =
        counting_search_bind_plugin(port, json!({"service_connection_max_age_seconds": 60}));
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        3,
        "one shared service connection plus one connection per end-user bind"
    );
}

/// A wrong end-user password over a shared service connection is still a 401
/// and leaves the shared connection usable.
#[tokio::test]
async fn test_service_connection_reuse_keeps_end_user_binds_separate() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin =
        counting_search_bind_plugin(port, json!({"service_connection_max_age_seconds": 60}));
    assert_reject(
        authenticate_as(&plugin, "alice", "wrong-secret").await,
        Some(401),
    );
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

#[test]
fn test_service_connection_reuse_bounds() {
    assert!(
        LdapAuth::new(
            &direct_bind_config_with(json!({"service_connection_max_age_seconds": 30})),
            http_client(),
        )
        .is_err(),
        "connection reuse needs a service account"
    );
    let search_bind = |age: u64| {
        let mut config = search_bind_config_with("(uid={username})");
        config["service_connection_max_age_seconds"] = json!(age);
        config
    };
    assert!(LdapAuth::new(&search_bind(0), http_client()).is_ok());
    assert!(LdapAuth::new(&search_bind(300), http_client()).is_ok());
    assert!(LdapAuth::new(&search_bind(301), http_client()).is_err());
}

// ─── Rejected credentials and per-username backoff (ldap_auth-CLAUDE-4) ──

#[tokio::test]
async fn test_negative_cache_refuses_a_repeated_bad_credential_locally() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin = counting_direct_bind_plugin(port, json!({"negative_cache_ttl_seconds": 30}));
    assert_reject(
        authenticate_as(&plugin, "alice", "bad-secret").await,
        Some(401),
    );
    assert_reject(
        authenticate_as(&plugin, "alice", "bad-secret").await,
        Some(401),
    );
    assert_reject(
        authenticate_as(&plugin, "alice", "bad-secret").await,
        Some(401),
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "a remembered rejection must not reach the directory again"
    );
    // A different password is always checked.
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_reject(
        authenticate_as(&plugin, "alice", "other-bad").await,
        Some(401),
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn test_negative_cache_is_off_by_default() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin = counting_direct_bind_plugin(port, json!({}));
    assert_reject(
        authenticate_as(&plugin, "alice", "bad-secret").await,
        Some(401),
    );
    assert_reject(
        authenticate_as(&plugin, "alice", "bad-secret").await,
        Some(401),
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn test_failed_attempt_backoff_stops_a_username_from_reaching_the_directory() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin = counting_direct_bind_plugin(
        port,
        json!({"max_failed_attempts_per_user": 2, "failed_attempt_backoff_seconds": 60}),
    );
    assert_reject(authenticate_as(&plugin, "alice", "bad-1").await, Some(401));
    assert_reject(authenticate_as(&plugin, "alice", "bad-2").await, Some(401));
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    // Inside the backoff even the right password, and every folded spelling
    // of the username, is refused without a directory round trip.
    assert_reject(
        authenticate_as(&plugin, "alice", "good-secret").await,
        Some(401),
    );
    assert_reject(
        authenticate_as(&plugin, " Alice ", "bad-3").await,
        Some(401),
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    // Other usernames are unaffected.
    assert_continue(authenticate_as(&plugin, "bob", "good-secret").await);
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn test_successful_bind_resets_the_failed_attempt_count() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin = counting_direct_bind_plugin(port, json!({"max_failed_attempts_per_user": 2}));
    assert_reject(authenticate_as(&plugin, "alice", "bad-1").await, Some(401));
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_reject(authenticate_as(&plugin, "alice", "bad-2").await, Some(401));
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_eq!(accepted.load(Ordering::SeqCst), 4);
}

#[test]
fn test_rejected_credential_bounds() {
    for (extra, valid) in [
        (json!({"negative_cache_ttl_seconds": 300}), true),
        (json!({"negative_cache_ttl_seconds": 301}), false),
        (json!({"max_failed_attempts_per_user": 1000}), true),
        (json!({"max_failed_attempts_per_user": 1001}), false),
        (json!({"failed_attempt_backoff_seconds": 1}), true),
        (json!({"failed_attempt_backoff_seconds": 3600}), true),
        (json!({"failed_attempt_backoff_seconds": 0}), false),
        (json!({"failed_attempt_backoff_seconds": 3601}), false),
        (json!({"negative_cache_ttl_seconds": "30"}), false),
    ] {
        assert_eq!(
            LdapAuth::new(&direct_bind_config_with(extra.clone()), http_client()).is_ok(),
            valid,
            "{extra}"
        );
    }
}

// ─── Exact cache keys (PR6846-SOL-1) ─────────────────────────────────────

async fn authenticate_identity(
    plugin: &LdapAuth,
    username: &str,
    password: &str,
) -> (PluginResult, Option<String>) {
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header(username, password),
    );
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    (result, ctx.authenticated_identity.clone())
}

/// `Alice` and `alice` are different principals in a directory whose login
/// attribute is `caseExactMatch`, and here they share a password. Warming the
/// cache with one must never authenticate the other as it.
#[tokio::test]
async fn test_cache_never_merges_case_variant_principals() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin = counting_direct_bind_plugin(port, json!({"cache_ttl_seconds": 60}));

    let (result, identity) = authenticate_identity(&plugin, "Alice", "good-secret").await;
    assert_continue(result);
    assert_eq!(identity.as_deref(), Some(CASE_EXACT_PRIVILEGED_IDENTITY));

    let (result, identity) = authenticate_identity(&plugin, "alice", "good-secret").await;
    assert_continue(result);
    assert_eq!(
        identity.as_deref(),
        Some(DIRECT_BIND_CANONICAL_IDENTITY),
        "a case variant must bind as itself, not reuse another principal's cache entry"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    // Each exact spelling still hits its own entry.
    let (result, identity) = authenticate_identity(&plugin, "Alice", "good-secret").await;
    assert_continue(result);
    assert_eq!(identity.as_deref(), Some(CASE_EXACT_PRIVILEGED_IDENTITY));
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// A remembered rejection for one spelling never suppresses another
/// principal's credential check.
#[tokio::test]
async fn test_negative_cache_never_merges_case_variant_principals() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin = counting_direct_bind_plugin(port, json!({"negative_cache_ttl_seconds": 30}));
    assert_reject(
        authenticate_as(&plugin, "Alice", "bad-secret").await,
        Some(401),
    );
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_reject(
        authenticate_as(&plugin, "alice", "bad-secret").await,
        Some(401),
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        3,
        "each exact login is checked by the directory"
    );
}

// ─── Fix round 1: failure-tracker integrity (PR6846-SOL-2 / SOL-3) ───────

/// A full tracker never evicts a live block to admit a new username; the new
/// username is refused instead of getting untracked attempts.
#[tokio::test]
async fn test_full_failure_tracker_keeps_live_blocks() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin = counting_direct_bind_plugin(
        port,
        json!({
            "max_cache_entries": 1,
            "max_failed_attempts_per_user": 2,
            "failed_attempt_backoff_seconds": 60
        }),
    );
    assert_reject(authenticate_as(&plugin, "alice", "bad-1").await, Some(401));
    assert_reject(authenticate_as(&plugin, "alice", "bad-2").await, Some(401));
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    assert_reject(authenticate_as(&plugin, "bob", "bad-1").await, Some(500));
    assert_reject(
        authenticate_as(&plugin, "alice", "good-secret").await,
        Some(401),
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "neither the untracked username nor the blocked one may reach the directory"
    );
}

/// State that no longer constrains anyone is reclaimed for a new username.
#[tokio::test]
async fn test_full_failure_tracker_reclaims_quiet_state() {
    let (port, accepted) = spawn_counting_directory().await;
    let plugin = counting_direct_bind_plugin(
        port,
        json!({
            "max_cache_entries": 1,
            "max_failed_attempts_per_user": 2,
            "failed_attempt_backoff_seconds": 1
        }),
    );
    assert_reject(authenticate_as(&plugin, "alice", "bad-1").await, Some(401));
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_reject(authenticate_as(&plugin, "bob", "bad-1").await, Some(401));
    assert_reject(authenticate_as(&plugin, "bob", "bad-2").await, Some(401));
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
    // Bob's run reached the threshold in the reclaimed slot.
    assert_reject(
        authenticate_as(&plugin, "bob", "good-secret").await,
        Some(401),
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

/// Two first failures for one username that complete together both count:
/// neither overwrites the other's state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_first_failures_both_count() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind concurrent-failure LDAP server");
    let port = listener.local_addr().expect("local addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                read_ldap_message(&mut stream).await;
                // Release both rejections only once both binds arrived.
                barrier.wait().await;
                let _ = stream.write_all(&bind_response(1, 49)).await;
                let _ = stream.flush().await;
            });
        }
    });
    let plugin = Arc::new(counting_direct_bind_plugin(
        port,
        json!({
            "max_failed_attempts_per_user": 2,
            "failed_attempt_backoff_seconds": 60,
            "request_timeout_seconds": 2
        }),
    ));
    let first = {
        let plugin = Arc::clone(&plugin);
        tokio::spawn(async move { authenticate_as(&plugin, "alice", "bad-1").await })
    };
    let second = {
        let plugin = Arc::clone(&plugin);
        tokio::spawn(async move { authenticate_as(&plugin, "alice", "bad-2").await })
    };
    assert_reject(first.await.expect("first failure task"), Some(401));
    assert_reject(second.await.expect("second failure task"), Some(401));
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    assert_reject(
        authenticate_as(&plugin, "alice", "good-secret").await,
        Some(401),
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "two completed first failures must reach the threshold"
    );
}

// ─── Fix round 1: cancelled pooled loans (PR6846-SOL-4) ──────────────────

/// A flow cancelled by its request deadline while a search is outstanding on
/// the shared service connection retires that connection, so the next flow
/// gets a fresh one instead of queueing behind the abandoned operation.
#[tokio::test]
async fn test_cancelled_pooled_search_retires_the_shared_connection() {
    let (port, accepted) = spawn_counting_directory_with(true).await;
    let plugin = counting_search_bind_plugin(
        port,
        json!({
            "service_connection_max_age_seconds": 300,
            "request_timeout_seconds": 1,
            "connect_timeout_seconds": 5
        }),
    );
    assert_reject(
        authenticate_as(&plugin, "alice", "good-secret").await,
        Some(500),
    );
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        3,
        "stalled shared connection, its replacement, and one end-user bind"
    );
}

// ─── Fix round 1: state across compatible reloads (PR6846-SOL-5) ─────────

fn ldap_policy(port: u16, config_id: &str, threshold: u64) -> Arc<dyn Plugin> {
    ferrum_edge::plugins::create_plugin_with_http_client_and_config_id(
        "ldap_auth",
        &json!({
            "ldap_url": format!("ldap://127.0.0.1:{port}"),
            "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
            "canonical_identity_attribute": "uid",
            "max_failed_attempts_per_user": threshold,
            "failed_attempt_backoff_seconds": 60
        }),
        http_client(),
        Some(config_id),
    )
    .expect("valid ldap_auth policy")
    .expect("ldap_auth is a built-in plugin")
}

async fn authenticate_policy_as(
    plugin: &dyn Plugin,
    username: &str,
    password: &str,
) -> PluginResult {
    let mut ctx = make_ctx();
    ctx.headers.insert(
        "authorization".to_string(),
        basic_header(username, password),
    );
    plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await
}

/// Rebuilding an unchanged policy (a config reload) keeps an active backoff;
/// a changed bound or another policy starts from fresh state.
#[tokio::test]
async fn test_compatible_rebuild_keeps_the_failed_attempt_backoff() {
    let (port, accepted) = spawn_counting_directory().await;
    let previous = ldap_policy(port, "ldap-sol5-reload-policy", 2);
    assert_reject(
        authenticate_policy_as(previous.as_ref(), "alice", "bad-1").await,
        Some(401),
    );
    assert_reject(
        authenticate_policy_as(previous.as_ref(), "alice", "bad-2").await,
        Some(401),
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    let rebuilt = ldap_policy(port, "ldap-sol5-reload-policy", 2);
    assert_reject(
        authenticate_policy_as(rebuilt.as_ref(), "alice", "good-secret").await,
        Some(401),
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "the rebuilt generation must inherit the active backoff"
    );

    let other_policy = ldap_policy(port, "ldap-sol5-reload-other-policy", 2);
    assert_continue(authenticate_policy_as(other_policy.as_ref(), "alice", "good-secret").await);
    let changed = ldap_policy(port, "ldap-sol5-reload-policy", 3);
    assert_continue(authenticate_policy_as(changed.as_ref(), "alice", "good-secret").await);
    assert_eq!(accepted.load(Ordering::SeqCst), 4);
    drop(previous);
}

// ─── Fix round 1: reverse membership (PR6846-SOL-6) ──────────────────────

const MEMBER_OF_REAL_GROUP_DN: &str = "cn=gateway-admins,ou=groups,dc=example,dc=com";
const MEMBER_OF_LOOK_ALIKE_DN: &str = "cn=gateway-admins,ou=delegated,ou=groups,dc=example,dc=com";

const CASE_EXACT_PRIVILEGED_GROUP_DN: &str = "appGroupId=Admins,ou=groups,dc=example,dc=com";
const CASE_EXACT_UNPRIVILEGED_GROUP_DN: &str = "appGroupId=admins,ou=groups,dc=example,dc=com";

/// Directory for `member_of` mode. Binds succeed. A `memberOf` equality
/// search on Alice's entry returns it when one of the current `member_of`
/// values equals the asserted DN under the schema's DN matching: case
/// -insensitively for `cn`/`ou`/`dc` DNs, exactly for DNs named by the
/// `caseExactMatch` attribute `appGroupId`. A search under `ou=groups`
/// returns the real group (`sAMAccountName=gateway-admins`), a delegated
/// look-alike with the same CN (`sAMAccountName=tenant-team`), and two
/// `appGroupId` groups differing only by case, of which only `Admins` carries
/// `ferrumRole=gateway-admins`. Any other search returns Alice.
async fn spawn_member_of_directory(
    member_of: Arc<std::sync::Mutex<Vec<String>>>,
) -> (u16, Arc<AtomicUsize>) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind memberOf LDAP server");
    let port = listener.local_addr().expect("memberOf addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let member_of = Arc::clone(&member_of);
            tokio::spawn(async move {
                while let Ok(request) = try_read_ldap_message_bytes(&mut stream).await {
                    let (message_id, op) = ldap_request_id_and_op(&request);
                    match op {
                        LDAP_OP_BIND_REQUEST => {
                            let _ = stream.write_all(&bind_response(message_id, 0)).await;
                        }
                        LDAP_OP_SEARCH_REQUEST => {
                            let mut response = Vec::new();
                            if ldap_message_contains(&request, "memberOf") {
                                let values = member_of.lock().expect("memberOf values").clone();
                                let lowered_request = request.to_ascii_lowercase();
                                let listed = values.iter().any(|value| {
                                    if value.contains("appGroupId") {
                                        ldap_message_contains(&request, value)
                                    } else {
                                        ldap_message_contains(
                                            &lowered_request,
                                            &value.to_ascii_lowercase(),
                                        )
                                    }
                                });
                                if listed {
                                    response.extend(search_result_entry(
                                        message_id,
                                        "uid=alice,ou=users,dc=example,dc=com",
                                        &[],
                                    ));
                                }
                            } else if ldap_message_contains(&request, "ou=groups") {
                                response.extend(search_result_entry(
                                    message_id,
                                    MEMBER_OF_REAL_GROUP_DN,
                                    &[
                                        ("cn", &["gateway-admins"]),
                                        ("sAMAccountName", &["gateway-admins"]),
                                    ],
                                ));
                                response.extend(search_result_entry(
                                    message_id,
                                    MEMBER_OF_LOOK_ALIKE_DN,
                                    &[
                                        ("cn", &["gateway-admins"]),
                                        ("sAMAccountName", &["tenant-team"]),
                                    ],
                                ));
                                response.extend(search_result_entry(
                                    message_id,
                                    CASE_EXACT_PRIVILEGED_GROUP_DN,
                                    &[("ferrumRole", &["gateway-admins"])],
                                ));
                                response.extend(search_result_entry(
                                    message_id,
                                    CASE_EXACT_UNPRIVILEGED_GROUP_DN,
                                    &[("ferrumRole", &["viewer"])],
                                ));
                            } else {
                                response.extend(search_result_entry(
                                    message_id,
                                    "uid=alice,ou=users,dc=example,dc=com",
                                    &[("uid", &[DIRECT_BIND_CANONICAL_IDENTITY])],
                                ));
                            }
                            response.extend(search_result_done(message_id, 0));
                            let _ = stream.write_all(&response).await;
                        }
                        LDAP_OP_UNBIND_REQUEST => break,
                        _ => {}
                    }
                    let _ = stream.flush().await;
                }
            });
        }
    });
    (port, accepted)
}

fn member_of_plugin(port: u16, extra: serde_json::Value) -> LdapAuth {
    let mut config = json!({
        "ldap_url": format!("ldap://127.0.0.1:{port}"),
        "bind_dn_template": "uid={username},ou=users,dc=example,dc=com",
        "canonical_identity_attribute": "uid",
        "group_base_dn": "ou=groups,dc=example,dc=com",
        "required_groups": ["gateway-admins"],
        "group_membership_mode": "member_of",
    });
    for (key, value) in extra.as_object().expect("extra object") {
        config[key] = value.clone();
    }
    LdapAuth::new(&config, http_client()).expect("valid member_of config")
}

async fn assert_member_of_result(values: &[&str], extra: serde_json::Value, status: Option<u16>) {
    let member_of = Arc::new(std::sync::Mutex::new(
        values
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>(),
    ));
    let (port, _accepted) = spawn_member_of_directory(member_of).await;
    let plugin = member_of_plugin(port, extra);
    let result = authenticate_as(&plugin, "alice", "good-secret").await;
    match status {
        None => assert_continue(result),
        Some(status) => assert_reject(result, Some(status)),
    }
}

#[tokio::test]
async fn test_member_of_mode_admits_a_listed_required_group() {
    // DN comparison is per RDN and case-insensitive.
    assert_member_of_result(
        &["CN=Gateway-Admins,OU=Groups,DC=example,DC=com"],
        json!({}),
        None,
    )
    .await;
}

#[tokio::test]
async fn test_member_of_mode_denies_an_unlisted_group() {
    assert_member_of_result(
        &["cn=other-team,ou=groups,dc=example,dc=com"],
        json!({}),
        Some(403),
    )
    .await;
}

/// The user's entry lists only the delegated look-alike; with the unique
/// `sAMAccountName` authoritative, the real group's DN is not in that list.
#[tokio::test]
async fn test_member_of_mode_denies_a_look_alike_group() {
    assert_member_of_result(
        &[MEMBER_OF_LOOK_ALIKE_DN],
        json!({"group_attribute": "sAMAccountName"}),
        Some(403),
    )
    .await;
}

/// DN equality is the directory's: with a `caseExactMatch` naming attribute,
/// membership in `appGroupId=admins` is not membership in the privileged
/// `appGroupId=Admins` (PR6846-SOL-9).
#[tokio::test]
async fn test_member_of_mode_keeps_case_exact_naming_attributes_distinct() {
    assert_member_of_result(
        &[CASE_EXACT_UNPRIVILEGED_GROUP_DN],
        json!({"group_attribute": "ferrumRole"}),
        Some(403),
    )
    .await;
    assert_member_of_result(
        &[CASE_EXACT_PRIVILEGED_GROUP_DN],
        json!({"group_attribute": "ferrumRole"}),
        None,
    )
    .await;
}

#[tokio::test]
async fn test_member_of_mode_denies_missing_or_malformed_values() {
    assert_member_of_result(&[], json!({}), Some(403)).await;
    assert_member_of_result(&["not a distinguished name"], json!({}), Some(403)).await;
}

/// A due cached group re-check re-reads the user's `memberOf` values.
#[tokio::test]
async fn test_member_of_mode_cached_recheck_sees_removal() {
    let member_of = Arc::new(std::sync::Mutex::new(vec![
        MEMBER_OF_REAL_GROUP_DN.to_string(),
    ]));
    let (port, _accepted) = spawn_member_of_directory(Arc::clone(&member_of)).await;
    let plugin = member_of_plugin(
        port,
        json!({"cache_ttl_seconds": 300, "group_cache_ttl_seconds": 0}),
    );
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    member_of.lock().expect("memberOf values").clear();
    assert_reject(
        authenticate_as(&plugin, "alice", "good-secret").await,
        Some(403),
    );
}

#[test]
fn test_member_of_mode_configuration() {
    assert!(
        LdapAuth::new(
            &direct_bind_config_with(json!({
                "group_base_dn": "ou=groups,dc=example,dc=com",
                "required_groups": ["admins"],
                "group_membership_mode": "member_of",
                "group_filter": "(member={user_dn})"
            })),
            http_client(),
        )
        .is_err(),
        "member_of cannot be combined with a custom group filter"
    );
    assert!(
        LdapAuth::new(
            &direct_bind_config_with(json!({
                "group_base_dn": "ou=groups,dc=example,dc=com",
                "required_groups": ["admins", "ops)(cn=*"],
                "group_membership_mode": "member_of",
                "group_member_attribute": "isMemberOf"
            })),
            http_client(),
        )
        .is_ok()
    );
}

// Each inner script is one group search, followed by one reply per candidate.
#[derive(Clone, Copy)]
enum BudgetProofReply {
    Absent,
    Listed,
    Unavailable,
    PausedListed,
}

struct MemberOfBudgetDirectory {
    port: u16,
    proofs: AtomicUsize,
    group_searches: AtomicUsize,
    paused: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

async fn spawn_member_of_budget_directory(
    checks: Vec<Vec<BudgetProofReply>>,
) -> Arc<MemberOfBudgetDirectory> {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proof-budget directory");
    let directory = Arc::new(MemberOfBudgetDirectory {
        port: listener.local_addr().expect("proof-budget addr").port(),
        proofs: AtomicUsize::new(0),
        group_searches: AtomicUsize::new(0),
        paused: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let state = Arc::clone(&directory);
    let checks = Arc::new(std::sync::Mutex::new(checks.into_iter()));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let state = Arc::clone(&state);
            let checks = Arc::clone(&checks);
            tokio::spawn(async move {
                let mut replies = Vec::new().into_iter();
                while let Ok(request) = try_read_ldap_message_bytes(&mut stream).await {
                    let (message_id, op) = ldap_request_id_and_op(&request);
                    let mut response = Vec::new();
                    match op {
                        LDAP_OP_BIND_REQUEST => response.extend(bind_response(message_id, 0)),
                        LDAP_OP_SEARCH_REQUEST => {
                            let mut result_code = 0;
                            if ldap_message_contains(&request, "memberOf") {
                                state.proofs.fetch_add(1, Ordering::SeqCst);
                                let reply = replies.next().expect("scripted membership proof");
                                if matches!(reply, BudgetProofReply::PausedListed) {
                                    state.paused.notify_one();
                                    state.resume.notified().await;
                                }
                                match reply {
                                    BudgetProofReply::Listed | BudgetProofReply::PausedListed => {
                                        response.extend(search_result_entry(
                                            message_id,
                                            "uid=alice,ou=users,dc=example,dc=com",
                                            &[],
                                        ));
                                    }
                                    BudgetProofReply::Unavailable => result_code = 52,
                                    BudgetProofReply::Absent => {}
                                }
                            } else if ldap_message_contains(&request, "ou=groups") {
                                state.group_searches.fetch_add(1, Ordering::SeqCst);
                                let check = checks
                                    .lock()
                                    .expect("group-check scripts")
                                    .next()
                                    .expect("scripted group check");
                                for index in 0..check.len() {
                                    response.extend(search_result_entry(
                                        message_id,
                                        &format!("cn=gateway-admins,ou={index},ou=groups,dc=example,dc=com"),
                                        &[("cn", &["gateway-admins"])],
                                    ));
                                }
                                replies = check.into_iter();
                            } else {
                                response.extend(search_result_entry(
                                    message_id,
                                    "uid=alice,ou=users,dc=example,dc=com",
                                    &[("uid", &[DIRECT_BIND_CANONICAL_IDENTITY])],
                                ));
                            }
                            response.extend(search_result_done(message_id, result_code));
                        }
                        LDAP_OP_UNBIND_REQUEST => break,
                        _ => panic!("unexpected LDAP operation in proof-budget directory"),
                    }
                    stream.write_all(&response).await.expect("directory reply");
                    stream.flush().await.expect("flush directory reply");
                }
            });
        }
    });
    directory
}

/// Failed proof attempts count too. The replica can spend only what the
/// primary left, and a separate authentication starts with a fresh budget.
#[tokio::test]
async fn test_member_of_proof_budget_spans_failover_endpoints() {
    for (primary_attempts, replica_candidates, allowed) in
        [(8, 8, true), (8, 9, false), (16, 1, false)]
    {
        let mut primary_check = vec![BudgetProofReply::Absent; primary_attempts - 1];
        primary_check.push(BudgetProofReply::Unavailable);
        let mut replica_check = vec![BudgetProofReply::Absent; replica_candidates - 1];
        replica_check.push(BudgetProofReply::Listed);
        let primary =
            spawn_member_of_budget_directory(vec![primary_check.clone(), primary_check]).await;
        let replica =
            spawn_member_of_budget_directory(vec![replica_check.clone(), replica_check]).await;
        let plugin = member_of_plugin(
            primary.port,
            json!({"failover_ldap_urls": [format!("ldap://127.0.0.1:{}", replica.port)]}),
        );
        for request in 1..=2 {
            let result = authenticate_as(&plugin, "alice", "good-secret").await;
            if allowed {
                assert_continue(result);
            } else {
                assert_reject(result, Some(500));
            }
            assert_eq!(primary.group_searches.load(Ordering::SeqCst), request);
            assert_eq!(replica.group_searches.load(Ordering::SeqCst), request);
            assert_eq!(
                primary.proofs.load(Ordering::SeqCst),
                primary_attempts * request
            );
            assert_eq!(
                replica.proofs.load(Ordering::SeqCst),
                (16 - primary_attempts) * request,
                "the replica must use only the remaining per-request proofs"
            );
        }
    }
}

/// Evict the observed cache entry while its last re-check proof is held by
/// a barrier. The stale check must fall back to a bind without refilling the
/// proof budget. No clock expiry or timer race is needed.
#[tokio::test]
async fn test_member_of_proof_budget_spans_stale_cache_fallback() {
    let mut recheck = vec![BudgetProofReply::Absent; 14];
    recheck.push(BudgetProofReply::PausedListed);
    let directory = spawn_member_of_budget_directory(vec![
        vec![BudgetProofReply::Listed], // Warm Alice's cache entry.
        recheck,                        // Spend 15 proofs re-checking Alice.
        vec![BudgetProofReply::Listed], // Bob evicts Alice while the re-check waits.
        vec![BudgetProofReply::Absent, BudgetProofReply::Listed], // Fallback needs two more.
    ])
    .await;
    let plugin = Arc::new(member_of_plugin(
        directory.port,
        json!({"cache_ttl_seconds": 300, "group_cache_ttl_seconds": 0, "max_cache_entries": 1}),
    ));
    assert_continue(authenticate_as(&plugin, "alice", "good-secret").await);
    let rechecking = tokio::spawn({
        let plugin = Arc::clone(&plugin);
        async move { authenticate_as(&plugin, "alice", "good-secret").await }
    });
    tokio::time::timeout(Duration::from_secs(10), directory.paused.notified())
        .await
        .expect("Alice's re-check reached its last proof");
    assert_continue(authenticate_as(&plugin, "bob", "good-secret").await);
    directory.resume.notify_one();
    assert_reject(rechecking.await.expect("cached re-check task"), Some(500));
    assert_eq!(
        directory.group_searches.load(Ordering::SeqCst),
        4,
        "the stale re-check must reach the uncached fallback"
    );
    assert_eq!(
        directory.proofs.load(Ordering::SeqCst),
        18,
        "one warm-up proof, one eviction proof, and 16 across the re-check and fallback"
    );
}

/// Issue #7140: every refusal on the request path (wrong password, unknown
/// user, non-membership, saturation, deadline, directory failover) must log
/// through `warn_sampled!`, so neither an unauthenticated client nor plain
/// overload controls the WARN rate. A bare `warn!` in one of these functions
/// would log once per request.
#[test]
fn request_path_refusals_log_through_the_warning_sampler() {
    let src = include_str!("../../../src/plugins/ldap_auth.rs");
    for signature in [
        "async fn verify(",
        "async fn verify_uncached(",
        "async fn revalidate_cached_groups(",
        "async fn authenticate_user_with_failover(",
        "async fn check_group_membership_with_failover(",
        "async fn search_required_groups(",
        "async fn search_member_of_groups(",
    ] {
        let start = src
            .find(signature)
            .unwrap_or_else(|| panic!("`{signature}` not found in ldap_auth.rs"));
        let rest = &src[start + signature.len()..];
        let end = ["\n    fn ", "\n    async fn ", "\n    pub ", "\n}\n"]
            .iter()
            .filter_map(|boundary| rest.find(boundary))
            .min()
            .unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            !body.contains("warn!("),
            "`{signature}` logs a request-path refusal with an unsampled `warn!`"
        );
    }
}
