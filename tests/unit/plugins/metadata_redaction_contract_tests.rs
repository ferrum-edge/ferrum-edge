//! GHSA-c95h-874g-fq5x: credential redaction + internal-only dedup metadata.
//!
//! Covers ordinary and schema-shaped log views, the four legacy dedup lifecycle
//! fields, API-key / API-token spellings, operator-extra keys, and non-secret
//! counter controls. All projections must share one sensitivity decision.

use ferrum_edge::_test_support::clone_log_metadata;
use ferrum_edge::plugins::prometheus_metrics::MetricsRegistry;
use ferrum_edge::plugins::utils::log_schema::{SchemaCapabilities, SchemaView, SummarySchema};
use ferrum_edge::plugins::utils::metadata_redaction::{
    INTERNAL_ONLY_METADATA_KEY_PREFIX, REDACTED_PLACEHOLDER, is_dedup_internal_metadata_key,
    is_internal_only_metadata_key, is_mesh_metrics_internal_metadata_key, is_sensitive_header_name,
    is_sensitive_metadata_key_with_extras, metadata_value_is_redacted, parse_extras_list,
    parse_safe_metadata_keys, strip_dedup_internal_metadata,
};
use ferrum_edge::plugins::{RequestContext, TransactionSummary};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

const LEGACY_DEDUP_FIELDS: &[&str] = &[
    "_dedup_key",
    "_dedup_fingerprint",
    "_dedup_local_inflight_token",
    "_dedup_redis_lock_token",
    "_DEDUP_REDIS_LOCK_TOKEN",
    "_DeDuP_Local_Inflight_Token",
    "_dedup-redis-lock-token",
    "_DedupRedisLockToken",
];

const NON_INTERNAL_DEDUP_CONTROLS: &[&str] = &[
    "dedup_key",
    "request_dedup_key",
    "_deduplication",
    "cache_key",
];

const API_CREDENTIAL_KEYS: &[&str] = &[
    "api_key",
    "api-key",
    "apikey",
    "APIKey",
    "APIToken",
    "openaiToken",
    "vendor_token",
];

const NON_SECRET_COUNTERS: &[&str] = &[
    "ai_total_tokens",
    "ai_prompt_tokens",
    "ai_completion_tokens",
    "grpc_status",
    "route_request_timeout",
];

const MESH_METRICS_DISABLED_METADATA: &str = "mesh.metrics.disabled";
const MESH_REQUEST_COUNT_OVERRIDES_METADATA: &str = "mesh.metrics.request_count.tag_overrides";

const MESH_METRICS_COORDINATION_KEYS: &[&str] = &[
    MESH_METRICS_DISABLED_METADATA,
    "mesh.metrics.prometheus_metrics_observed",
    MESH_REQUEST_COUNT_OVERRIDES_METADATA,
    "mesh.metrics.cel.request_host",
    "mesh.metrics.cel.request_method",
    "mesh.metrics.cel.destination_port",
    "Mesh.Metrics.Request_Duration.Tag_Overrides",
];

fn planted_metadata() -> HashMap<String, String> {
    let mut metadata = HashMap::new();
    for (idx, key) in LEGACY_DEDUP_FIELDS.iter().enumerate() {
        metadata.insert(
            (*key).to_string(),
            format!("dedup-lifecycle-sentinel-{idx}"),
        );
    }
    for (idx, key) in API_CREDENTIAL_KEYS.iter().enumerate() {
        metadata.insert((*key).to_string(), format!("api-credential-sentinel-{idx}"));
    }
    for (idx, key) in NON_SECRET_COUNTERS.iter().enumerate() {
        metadata.insert((*key).to_string(), format!("counter-{idx}"));
    }
    metadata.insert("trace_id".to_string(), "trace-visible".to_string());
    metadata.insert("operator_canary".to_string(), "operator-secret".to_string());
    metadata
}

fn summary_with(metadata: HashMap<String, String>) -> TransactionSummary {
    TransactionSummary {
        metadata: metadata.into_iter().collect(),
        ..TransactionSummary::default()
    }
}

fn serialize_native(summary: &TransactionSummary) -> Value {
    serde_json::to_value(summary).expect("native summary serializes")
}

fn serialize_schema(summary: &TransactionSummary, raw_schema: Value) -> Value {
    let schema = SummarySchema::compile(&raw_schema, "test", SchemaCapabilities::BASE)
        .expect("schema compiles");
    let view = SchemaView {
        summary,
        schema: &schema,
    };
    serde_json::to_value(view).expect("schema view serializes")
}

fn assert_no_lifecycle_leak(json: &str, parsed: &Value) {
    for key in LEGACY_DEDUP_FIELDS {
        assert!(
            parsed.pointer(&format!("/metadata/{key}")).is_none()
                && parsed.get(key).is_none()
                && parsed.get(format!("meta_{key}")).is_none(),
            "lifecycle key {key} must be omitted from projection: {json}"
        );
    }
    for idx in 0..LEGACY_DEDUP_FIELDS.len() {
        let sentinel = format!("dedup-lifecycle-sentinel-{idx}");
        assert!(
            !json.contains(&sentinel),
            "dedup lifecycle value leaked: {sentinel} in {json}"
        );
    }
}

fn assert_api_credentials_redacted(json: &str, md: &Map<String, Value>) {
    for (idx, key) in API_CREDENTIAL_KEYS.iter().enumerate() {
        let value = md
            .get(*key)
            .unwrap_or_else(|| panic!("missing projected key {key}: {json}"));
        assert_eq!(
            value.as_str(),
            Some(REDACTED_PLACEHOLDER),
            "{key} must redact, got {value} in {json}"
        );
        let sentinel = format!("api-credential-sentinel-{idx}");
        assert!(
            !json.contains(&sentinel),
            "API credential leaked for {key}: {json}"
        );
    }
}

fn assert_counters_visible(md: &Map<String, Value>) {
    for (idx, key) in NON_SECRET_COUNTERS.iter().enumerate() {
        let expected = format!("counter-{idx}");
        let value = md
            .get(*key)
            .unwrap_or_else(|| panic!("missing counter key {key}"));
        assert_eq!(value.as_str(), Some(expected.as_str()));
    }
}

#[test]
fn classifier_covers_api_key_spellings_and_non_secret_controls() {
    assert_eq!(INTERNAL_ONLY_METADATA_KEY_PREFIX, "_dedup_");
    let extras = parse_extras_list("operator_canary");
    for key in API_CREDENTIAL_KEYS {
        assert!(
            is_sensitive_metadata_key_with_extras(key, &extras),
            "{key} must be sensitive"
        );
    }
    for key in NON_SECRET_COUNTERS {
        assert!(
            !is_sensitive_metadata_key_with_extras(key, &extras),
            "{key} must remain visible"
        );
    }
    assert!(is_sensitive_metadata_key_with_extras(
        "operator_canary",
        &extras
    ));
    for key in LEGACY_DEDUP_FIELDS {
        assert!(
            is_internal_only_metadata_key(key)
                && is_sensitive_metadata_key_with_extras(key, &extras),
            "{key} must be internal-only and fail closed"
        );
    }
    for key in NON_INTERNAL_DEDUP_CONTROLS {
        assert!(
            !is_internal_only_metadata_key(key),
            "{key} must not be swept into the internal-only namespace"
        );
    }
}

#[test]
fn clone_log_metadata_strips_all_four_legacy_dedup_fields() {
    let mut ctx = RequestContext::new("203.0.113.10".into(), "POST".into(), "/pay".into());
    ctx.metadata = planted_metadata().into_iter().collect();

    let logged = clone_log_metadata(&ctx);
    for key in LEGACY_DEDUP_FIELDS {
        assert!(
            !logged.contains_key(*key),
            "{key} survived clone_log_metadata"
        );
    }
    assert_eq!(
        logged.get("trace_id").map(String::as_str),
        Some("trace-visible")
    );
    assert_eq!(
        logged.get("api_key").map(String::as_str),
        Some("api-credential-sentinel-0")
    );
}

#[test]
fn classifier_splits_dedup_strip_from_mesh_metrics_serialization() {
    for key in LEGACY_DEDUP_FIELDS {
        assert!(
            is_dedup_internal_metadata_key(key) && is_internal_only_metadata_key(key),
            "{key} must be dedup-internal and serialization-internal"
        );
        assert!(
            !is_mesh_metrics_internal_metadata_key(key),
            "{key} must not be classified as mesh.metrics internal"
        );
    }
    for key in MESH_METRICS_COORDINATION_KEYS {
        assert!(
            is_mesh_metrics_internal_metadata_key(key) && is_internal_only_metadata_key(key),
            "{key} must be mesh-metrics internal and serialization-internal"
        );
        assert!(
            !is_dedup_internal_metadata_key(key),
            "{key} must not be stripped before in-process summary"
        );
    }
    for key in NON_INTERNAL_DEDUP_CONTROLS {
        assert!(
            !is_dedup_internal_metadata_key(key) && !is_mesh_metrics_internal_metadata_key(key),
            "{key} must remain observable"
        );
    }
}

#[test]
fn clone_log_metadata_preserves_mesh_metrics_coordination_keys() {
    let mut ctx = RequestContext::new("203.0.113.10".into(), "POST".into(), "/orders".into());
    ctx.metadata = planted_metadata().into_iter().collect();
    for (idx, key) in MESH_METRICS_COORDINATION_KEYS.iter().enumerate() {
        ctx.metadata
            .insert((*key).to_string(), format!("mesh-plan-{idx}"));
    }

    let logged = clone_log_metadata(&ctx);
    for key in LEGACY_DEDUP_FIELDS {
        assert!(
            !logged.contains_key(*key),
            "{key} survived clone_log_metadata"
        );
    }
    for (idx, key) in MESH_METRICS_COORDINATION_KEYS.iter().enumerate() {
        assert_eq!(
            logged.get(*key).map(String::as_str),
            Some(format!("mesh-plan-{idx}").as_str()),
            "{key} must survive production summary projection"
        );
    }
}

#[test]
fn strip_dedup_internal_metadata_retains_mesh_metrics_plans() {
    let mut metadata = planted_metadata();
    for (idx, key) in MESH_METRICS_COORDINATION_KEYS.iter().enumerate() {
        metadata.insert((*key).to_string(), format!("mesh-plan-{idx}"));
    }
    strip_dedup_internal_metadata(&mut metadata);
    for key in LEGACY_DEDUP_FIELDS {
        assert!(!metadata.contains_key(*key));
    }
    for (idx, key) in MESH_METRICS_COORDINATION_KEYS.iter().enumerate() {
        assert_eq!(
            metadata.get(*key).map(String::as_str),
            Some(format!("mesh-plan-{idx}").as_str())
        );
    }
}

#[test]
fn native_summary_omits_mesh_metrics_coordination_keys() {
    let mut metadata = planted_metadata();
    for (idx, key) in MESH_METRICS_COORDINATION_KEYS.iter().enumerate() {
        metadata.insert((*key).to_string(), format!("mesh-plan-{idx}"));
    }
    let summary = summary_with(metadata);
    let parsed = serialize_native(&summary);
    let json = parsed.to_string();
    let md = parsed
        .get("metadata")
        .and_then(Value::as_object)
        .expect("native metadata object");

    for key in MESH_METRICS_COORDINATION_KEYS {
        assert!(
            md.get(*key).is_none(),
            "{key} must be omitted from serialized summary: {json}"
        );
    }
    for idx in 0..MESH_METRICS_COORDINATION_KEYS.len() {
        assert!(
            !json.contains(&format!("mesh-plan-{idx}")),
            "mesh coordination value leaked: {json}"
        );
    }
    assert_eq!(
        md.get("trace_id").and_then(Value::as_str),
        Some("trace-visible")
    );
}

#[test]
fn prometheus_consumes_disable_and_tag_override_from_clone_log_metadata_projection() {
    let mut ctx = RequestContext::new("10.0.0.1".into(), "GET".into(), "/orders".into());
    ctx.metadata.extend([
        ("mesh.source.workload".to_string(), "frontend".to_string()),
        ("mesh.source.namespace".to_string(), "default".to_string()),
        (
            "mesh.destination.workload".to_string(),
            "orders".to_string(),
        ),
        ("mesh.request_protocol".to_string(), "http".to_string()),
        (
            "mesh.connection_security_policy".to_string(),
            "mutual_tls".to_string(),
        ),
        (
            MESH_METRICS_DISABLED_METADATA.to_string(),
            "request_count".to_string(),
        ),
        (
            MESH_REQUEST_COUNT_OVERRIDES_METADATA.to_string(),
            "m0;s0,4:edge;r11;".to_string(),
        ),
    ]);

    let projected = clone_log_metadata(&ctx);
    assert_eq!(
        projected
            .get(MESH_METRICS_DISABLED_METADATA)
            .map(String::as_str),
        Some("request_count")
    );
    assert_eq!(
        projected
            .get(MESH_REQUEST_COUNT_OVERRIDES_METADATA)
            .map(String::as_str),
        Some("m0;s0,4:edge;r11;")
    );

    let mut summary = TransactionSummary {
        proxy_id: Some("orders".to_string()),
        proxy_name: Some("orders".to_string()),
        response_status_code: 200,
        latency_total_ms: 12.0,
        metadata: projected.into_iter().collect(),
        ..TransactionSummary::default()
    };

    let registry = MetricsRegistry::new();
    registry.record(&summary);
    assert!(
        registry.mesh_request_counter.is_empty(),
        "disable plan from projected summary must suppress request_count"
    );
    assert_eq!(registry.mesh_request_duration_buckets.len(), 1);

    summary.metadata.remove(MESH_METRICS_DISABLED_METADATA);
    summary.metadata.insert(
        MESH_REQUEST_COUNT_OVERRIDES_METADATA.to_string(),
        "m0;s0,4:edge;r11;".to_string(),
    );
    let registry = MetricsRegistry::new();
    registry.record(&summary);
    let output = registry.render_uncached();
    let counter = output
        .lines()
        .find(|line| line.starts_with("ferrum_mesh_requests_total{"))
        .expect("mesh request counter");
    assert!(
        counter.contains("source_workload=\"edge\""),
        "tag override from projected summary must apply: {counter}"
    );
    assert!(!counter.contains("response_flags="), "{counter}");
}

#[test]
fn strip_dedup_internal_metadata_is_shared_fail_closed_filter() {
    let mut metadata = planted_metadata();
    strip_dedup_internal_metadata(&mut metadata);
    for key in LEGACY_DEDUP_FIELDS {
        assert!(!metadata.contains_key(*key));
    }
    assert!(metadata.contains_key("api_key"));
    assert!(metadata.contains_key("ai_total_tokens"));
}

#[test]
fn native_summary_omits_dedup_fields_and_redacts_api_credentials() {
    let summary = summary_with(planted_metadata());
    let parsed = serialize_native(&summary);
    let json = parsed.to_string();
    let md = parsed
        .get("metadata")
        .and_then(Value::as_object)
        .expect("native metadata object");

    assert_no_lifecycle_leak(&json, &parsed);
    assert_api_credentials_redacted(&json, md);
    assert_counters_visible(md);
    assert_eq!(
        md.get("trace_id").and_then(Value::as_str),
        Some("trace-visible")
    );
}

#[test]
fn nested_schema_view_matches_native_redaction_contract() {
    let summary = summary_with(planted_metadata());
    let parsed = serialize_schema(&summary, json!({ "summary_type": "http" }));
    let json = parsed.to_string();
    let md = parsed
        .get("metadata")
        .and_then(Value::as_object)
        .expect("nested metadata");

    assert_no_lifecycle_leak(&json, &parsed);
    assert_api_credentials_redacted(&json, md);
    assert_counters_visible(md);
}

#[test]
fn flattened_schema_view_redacts_and_omits_under_prefix() {
    let summary = summary_with(planted_metadata());
    let parsed = serialize_schema(
        &summary,
        json!({
            "summary_type": "http",
            "metadata": { "mode": "flatten", "prefix": "meta_" }
        }),
    );
    let json = parsed.to_string();

    assert!(parsed.get("metadata").is_none());
    for key in LEGACY_DEDUP_FIELDS {
        assert!(
            parsed.get(format!("meta_{key}")).is_none(),
            "flattened lifecycle key meta_{key} must be omitted"
        );
    }
    for idx in 0..LEGACY_DEDUP_FIELDS.len() {
        assert!(!json.contains(&format!("dedup-lifecycle-sentinel-{idx}")));
    }
    for (idx, key) in API_CREDENTIAL_KEYS.iter().enumerate() {
        assert_eq!(
            parsed.get(format!("meta_{key}")).and_then(Value::as_str),
            Some(REDACTED_PLACEHOLDER),
            "flattened {key} must redact"
        );
        assert!(!json.contains(&format!("api-credential-sentinel-{idx}")));
    }
    for (idx, key) in NON_SECRET_COUNTERS.iter().enumerate() {
        let expected = format!("counter-{idx}");
        assert_eq!(
            parsed.get(format!("meta_{key}")).and_then(Value::as_str),
            Some(expected.as_str())
        );
    }
}

#[test]
fn renamed_metadata_outer_field_still_redacts_inner_keys() {
    let summary = summary_with(planted_metadata());
    let parsed = serialize_schema(
        &summary,
        json!({
            "summary_type": "http",
            "rename": { "metadata": "attrs" }
        }),
    );
    let json = parsed.to_string();
    assert!(parsed.get("metadata").is_none());
    let attrs = parsed
        .get("attrs")
        .and_then(Value::as_object)
        .expect("renamed metadata object");

    for key in LEGACY_DEDUP_FIELDS {
        assert!(attrs.get(*key).is_none(), "{key} leaked under rename");
    }
    assert_api_credentials_redacted(&json, attrs);
    assert_counters_visible(attrs);
}

#[test]
fn static_fields_reject_api_key_spellings_and_dedup_lifecycle_names() {
    for key in API_CREDENTIAL_KEYS
        .iter()
        .chain(LEGACY_DEDUP_FIELDS.iter())
        .copied()
    {
        let err = SummarySchema::compile(
            &json!({
                "summary_type": "http",
                "static_fields": { key: "must-not-ship" }
            }),
            "test",
            SchemaCapabilities::BASE,
        )
        .expect_err("sensitive / internal-only static field must fail closed");
        assert!(
            err.contains("sensitive") || err.contains(key),
            "unexpected compile error for {key}: {err}"
        );
    }

    let ok = SummarySchema::compile(
        &json!({
            "summary_type": "http",
            "static_fields": { "deployment_region": "us-east-1" }
        }),
        "test",
        SchemaCapabilities::BASE,
    );
    assert!(ok.is_ok(), "benign static field rejected: {ok:?}");
}

#[test]
fn operator_extra_keys_redact_on_native_and_shaped_views() {
    let extras = parse_extras_list("operator_canary,tenant_secret");
    assert!(is_sensitive_metadata_key_with_extras(
        "operator_canary",
        &extras
    ));
    assert!(is_sensitive_metadata_key_with_extras(
        "tenant_secret",
        &extras
    ));
    assert!(!is_sensitive_metadata_key_with_extras(
        "ai_total_tokens",
        &extras
    ));
}

/// Issue #6619: credential classes redact by class, not by list. None of these
/// spellings appears in any exact or substring list.
const UNLISTED_CREDENTIAL_CLASS_KEYS: &[&str] = &[
    "session_id",
    "x-session-id",
    "userSessionIdentifier",
    "SESSIONID",
    "sid",
    "passwd",
    "db_pwd",
    "GPG_PASSPHRASE",
    "doorPasscode",
    "hsm_pin",
    "totp_seed",
    "otp",
    "credential",
    "client_credentials",
    "jwt",
    "idJwt",
    "request_signature",
    "x-signature",
    "private_key",
    "privateKeyPem",
    "awsAccessKey",
    "access-key",
    "signing_key",
    "client_assertion",
    "samlAssertion",
    "assertion",
    "x-csrf",
    "xsrf",
    "accesstoken",
    "privatekey",
    "x-privatekey",
    "clientkey",
    "encryptionKey",
    "masterkey",
    "awsaccesskeyid",
    "assertion_value",
    "assertion_xml",
    "ASSERTION_VALUE",
    "private_rsa_key",
    "privateRsaKey",
    "x-private-rsa-key",
    "signing-ed25519-key",
    "hsmpin",
    "x-hsmpin",
    "totpseed",
    "dbpwd",
    "x-csrfValue",
    "x-csrfvalue",
    "x-vendorPin",
    "x-vendorpin",
    "smsotp",
    "privateecckey",
    "privatepkcs12key",
    "awsaccess_key",
    "x-awsaccess-key",
    "private_rsapem_key",
    "x-private-rsapem-key",
    "x-vendorPinValue",
    "x-userSid",
    "idJws",
    "idJwe",
    "pinvalue",
    "smsOtpCode",
    "x-sigValue",
    "x-vendorCred",
    "x-dbPinValue",
    "SIGVALUE",
    "CREDVALUE",
    "private_rsa2048_key",
    "private_rsa_2048_key",
    "privateRSA2048Key",
    "encryption_aes256_key",
    "mesh.private_rsa2048_key",
    "x-dbPin",
    "x-sigBase64",
    "private_ec_p256_key",
    "signing_rsa_pss_key",
    "x-private-ec-p256-key",
    "mesh.private_ec_p256_key",
    "privateecp256key",
    "x-sigBase64Url",
    "x-dbPinUtf8",
    "x-pin1",
    "ssh_keys",
    "signingKeyBase64Url",
    "signingkeybase64url",
    "signingkey1",
    // Owner-qualified `…pass` joined, then `phrase` / `code` split off.
    "gpgpass_phrase",
    "GPGPASS_PHRASE",
    "x-gpgpass-phrase",
    "vaultPass_code",
    // Key material with the qualifier after `key`.
    "key_private",
    "keyPrivate",
    "x-key-private",
    "key_signing",
    "keys_private",
    "mesh.key_private",
    "keyprivate",
    "x-signingKey1Base64Url",
    "x-dbPin1Value",
    "x-signingKeyEncoded",
    "x-signingKeyUtf8",
    "mesh.signingkeyencoded",
    "x-signingKeyString",
    "signingkeyseed",
    "x-signingKeyJwk",
    "x-pinCleartext",
    "pincleartext",
    "x-sessValue",
    "sessvalue",
    "pinencrypted",
    "x-pinText",
    "x-sidEncrypted",
    "x-sigHeader",
    "CREDOPAQUE",
    "dbCredsValue",
    "userPinsValue",
    "userSidsHash",
    "x-vendorTokenValue",
    "x-apiKeyValue",
    "gpgPassPhrase",
    "pass_phrase",
    "passCode",
    "pass_code",
    "pass_word",
    "vendorTokenString",
    "vendorTokenSeed",
    "gpgPassPhrase1",
    "pass_phrase1",
    "pass_codes",
    "x-tokenOpaque",
    "tokenopaque",
    "x-tokenSigned",
    "tokenserialized",
    "x-passKey",
    "passkey",
    "x-tokenSingleUse",
    "tokensingleuse",
    "mfaCode",
    "mfa_code",
    "mfa_seed",
    "x-mfa-code",
    "x-mfaKey",
    "mfakey",
    "redis_integrity_key",
    "x-integrity-key",
    "x-vendorTokenOpaque",
    "vendortokensigned",
    "mfa_recovery_code",
    "mfa_backup_code",
    "mfarecoverycode",
    "aes_key",
    "aeskey",
    "x-aes-key",
    "mesh.aes_key",
    "dbPinCleartext",
    "vendorSigHeader",
    "privateKeyWordsBase64",
    "privatekeychainpem",
    "XPin",
    "XSig",
    "XCred",
    "XOtp",
    "tenantPinOpaque",
    "JwT",
    "HSM_PiN",
    "privateKeY",
    "mesh.privateKeY",
    "ToKeN",
    "SIGNING_KeY",
    "HSM_PiNs",
    "GPG_PaSs_Phrase",
    "MfA_RECOVERY_CODE",
    "PiN1",
    "SiGValue",
    "SeSsValue",
    "mFaRecoveryCode",
    "access_tokens",
    "refreshTokens",
    "x-access-tokens",
    "refresh_v2_tokens",
    "access_opaque_tokens",
    "refreshOpaqueTokens",
    "refreshopaquetokens",
    "oauth2_tokens",
    "refreshopaque_v2_tokens",
    "crypto_key",
    "cryptokey",
    "mesh.crypto_key",
    "mesh.signingkeybase64url",
    "x-dbPinValueHex",
    "private_ec_p256_pkcs8_pem_key",
    "mesh.private_ec_p256_pkcs8_pem_key",
    "x-private-ec-p256-pkcs8-pem-der-key",
    // The outcome-signal exemption covers only its complete key.
    "session_id.assertion_out_of_scope",
    "HSM_PIN_ASSERTION_OUT_OF_SCOPE",
];

/// Ordinary dimensions that share a word or stem with a credential class.
const CREDENTIAL_CLASS_NEGATIVE_CONTROLS: &[&str] = &[
    "ai_total_tokens",
    "cache_key",
    "routing_key",
    "request_id",
    "correlation_id",
    "keyboard_layout",
    "spin_count",
    "pinned_version",
    "auth_method",
    "consumer_username",
    "mesh_authz.ignored_baggage",
    "mesh_authz.ignored_baggage.assertion_out_of_scope",
    "ai_stream_router_pass_through",
    "signal_strength",
    "credit_card_brand",
    "sidecar_version",
    "cache_2048_key",
    "design_version",
    "outside_count",
    "sacred_flag",
    "residency",
    "data_residency",
    "client_keyboard_layout",
    "client_keyword",
    "client_keyspace",
    "sign_count",
    "signed_url",
    "private_monkey_count",
    "tokenizer_name",
    "tokens_per_second",
    "tokenspersecond",
    "integrity_status",
    "assess_score",
    "clientKeyboard",
    "cacheKey",
    "bypass_code",
    "compass_word",
    "key_count",
    "keyspace_name",
];

#[test]
fn credential_classes_redact_unlisted_spellings_and_keep_ordinary_dimensions() {
    let extras: Vec<String> = Vec::new();
    for key in UNLISTED_CREDENTIAL_CLASS_KEYS {
        assert!(
            is_sensitive_metadata_key_with_extras(key, &extras),
            "{key} must be redacted"
        );
        // Normalization (HTTP header names are lowercased) must not change
        // the decision.
        let lowered = key.to_ascii_lowercase();
        assert!(
            is_sensitive_metadata_key_with_extras(&lowered, &extras),
            "{lowered} (lowercased {key}) must be redacted"
        );
    }
    for key in CREDENTIAL_CLASS_NEGATIVE_CONTROLS {
        assert!(
            !is_sensitive_metadata_key_with_extras(key, &extras),
            "{key} must remain visible"
        );
    }

    // The serializer shares the decision: values under unlisted credential
    // names never reach a sink.
    let mut metadata = HashMap::new();
    for (index, key) in UNLISTED_CREDENTIAL_CLASS_KEYS.iter().enumerate() {
        metadata.insert(
            (*key).to_string(),
            format!("credential-class-sentinel-{index}"),
        );
    }
    metadata.insert("request_id".to_string(), "visible-request-id".to_string());
    let summary = TransactionSummary {
        metadata: metadata.into_iter().collect(),
        ..TransactionSummary::default()
    };
    let json = serde_json::to_string(&summary).expect("serialize summary");
    assert!(
        !json.contains("credential-class-sentinel"),
        "credential-class value leaked: {json}"
    );
    assert!(json.contains("visible-request-id"));
}

#[test]
fn credential_class_names_are_rejected_as_log_schema_field_names() {
    for name in [
        "session_id",
        "client_assertion",
        "gpg_passphrase",
        "session_id.assertion_out_of_scope",
    ] {
        let compiled = SummarySchema::compile(
            &json!({
                "summary_type": "http",
                "static_fields": { name: "fixed" }
            }),
            "test",
            SchemaCapabilities::BASE,
        );
        assert!(
            compiled.is_err(),
            "{name} would always be redacted, so a schema must not emit it"
        );
    }
}

/// Key-material matching is linear in the name: overlapping algorithm words
/// (`ecdsa` = `ec` + `dsa`) must not drive exponential search on a
/// client-chosen header name (the transaction debugger classifies those).
#[test]
fn credential_class_classification_is_linear_on_overlapping_algorithm_words() {
    let extras: Vec<String> = Vec::new();
    let started = std::time::Instant::now();
    let miss = format!("x-private{}z", "ecdsa".repeat(4_000));
    let hit = format!("x-private{}key", "ecdsa".repeat(4_000));
    for _ in 0..10 {
        assert!(!is_sensitive_metadata_key_with_extras(&miss, &extras));
        assert!(is_sensitive_metadata_key_with_extras(&hit, &extras));
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "classification took {:?}",
        started.elapsed()
    );
}

/// The outcome-key exemption is metadata-only: header names (debugger,
/// transcript-audit header capture, cache vary hashing, telemetry header
/// tags) are caller or upstream data and never take it.
#[test]
fn header_names_never_take_the_metadata_outcome_exemption() {
    let exempt = "mesh_authz.ignored_baggage.assertion_out_of_scope";
    assert!(!is_sensitive_metadata_key_with_extras(exempt, &[]));
    assert!(is_sensitive_header_name(exempt));
    assert!(is_sensitive_header_name("x-session-id"));
    assert!(!is_sensitive_header_name("x-request-id"));
    // Debugger header capture and header-tag admission share this decision.
    for header in [
        "x-key-private",
        "x-keyprivate",
        "x-gpgpass-phrase",
        "x-key-signing",
    ] {
        assert!(is_sensitive_header_name(header), "{header}");
    }
}

/// Issue #6619 redesign: metadata values are redacted by default. Names that
/// slipped past successive classifier rounds, and names no classifier could
/// recognize, never reach any sink unless they are allowlisted; built-in
/// gateway names stay visible.
#[test]
fn unlisted_metadata_names_are_redacted_by_default_on_every_projection() {
    const ADVERSARIAL: &[&str] = &[
        "gpgpass_phrase",
        "GPGPASS_PHRASE",
        "x-gpgpass-phrase",
        "key_private",
        "keyPrivate",
        "privateKeY",
        "hsm_pin\u{e9}",
        "hsm_pin/opaque",
        "vault_blob",
        "custom_plugin_value",
        // Unknown names beneath built-in prefixes are not allowlisted either.
        "mesh.vault_blob",
        "mesh.projectpinopaque",
        "mcp.custom_blob",
        "ai_semantic_cache.1.cache_key",
        // Payloads are never emitted.
        "request_body",
        "response_body",
    ];
    let mut metadata = HashMap::new();
    for (index, key) in ADVERSARIAL.iter().enumerate() {
        metadata.insert((*key).to_string(), format!("default-deny-sentinel-{index}"));
    }
    metadata.insert("mesh.source.workload".to_string(), "frontend".to_string());
    metadata.insert("request_id".to_string(), "visible-request-id".to_string());
    let summary = summary_with(metadata);

    let native = serialize_native(&summary);
    let nested = serialize_schema(&summary, json!({ "summary_type": "http" }));
    let flattened = serialize_schema(
        &summary,
        json!({
            "summary_type": "http",
            "metadata": { "mode": "flatten", "prefix": "meta_" }
        }),
    );
    for projection in [&native, &nested, &flattened] {
        let json = projection.to_string();
        assert!(
            !json.contains("default-deny-sentinel"),
            "unlisted metadata value leaked: {json}"
        );
        assert!(json.contains("visible-request-id"), "{json}");
        assert!(json.contains("frontend"), "{json}");
    }
    for key in ADVERSARIAL {
        assert!(metadata_value_is_redacted(key), "{key}");
    }

    // `mesh.*` trace attributes take the same gate.
    let attributes = ferrum_edge::plugins::mesh::mesh_trace_attributes(&HashMap::from([
        (
            "mesh.key_private".to_string(),
            "mesh-key-sentinel".to_string(),
        ),
        (
            "mesh.vault_blob".to_string(),
            "mesh-key-sentinel".to_string(),
        ),
        (
            "mesh.projectpinopaque".to_string(),
            "mesh-key-sentinel".to_string(),
        ),
        ("mesh.source.workload".to_string(), "frontend".to_string()),
    ]));
    assert!(
        attributes
            .iter()
            .all(|(_, value)| value != "mesh-key-sentinel"),
        "{attributes:?}"
    );
    assert!(attributes.contains(&("mesh.source.workload".to_string(), "frontend".to_string())));
}

/// `BUILTIN_SAFE_METADATA_KEYS` is binary-searched on every serialized log
/// record (issue #7150), so it must stay sorted in byte order and unique, and
/// every listed non-payload name must be found by the lookup.
#[test]
fn builtin_safe_metadata_keys_stay_sorted_unique_and_found() {
    use ferrum_edge::plugins::utils::metadata_redaction::{
        BUILTIN_SAFE_METADATA_KEYS, is_builtin_safe_metadata_name,
        is_gateway_published_metadata_name,
    };
    for pair in BUILTIN_SAFE_METADATA_KEYS.windows(2) {
        assert!(
            pair[0] < pair[1],
            "BUILTIN_SAFE_METADATA_KEYS must be sorted and unique: {:?} then {:?}",
            pair[0],
            pair[1]
        );
    }
    for key in BUILTIN_SAFE_METADATA_KEYS {
        assert!(is_builtin_safe_metadata_name(key), "{key:?}");
        assert!(is_gateway_published_metadata_name(key), "{key:?}");
    }
    assert!(!is_builtin_safe_metadata_name("a2a.unlisted_7150"));
}

/// The per-instance `ai_rate_limiter` fields its guide documents hold counts
/// and fixed markers, so log sinks emit them. Only the reviewed base names with
/// a decimal instance id qualify.
#[test]
fn documented_ai_rate_limiter_instance_fields_are_emitted() {
    use ferrum_edge::plugins::utils::metadata_redaction::metadata_value_is_redacted_with;

    for base in [
        "ai_ratelimit_limit",
        "ai_ratelimit_window",
        "ai_ratelimit_remaining",
        "ai_ratelimit_usage",
        "ai_ratelimit_locally_accounted",
    ] {
        let key = format!("{base}#7");
        let summary = summary_with(HashMap::from([(key.clone(), "true".to_string())]));
        assert_eq!(serialize_native(&summary)["metadata"][&key], "true");
        assert!(!metadata_value_is_redacted_with(&key, &[], &[]), "{key}");
        assert!(
            metadata_value_is_redacted_with(&key, &[], std::slice::from_ref(&key)),
            "{key} must stay redactable by FERRUM_LOG_REDACT_METADATA_KEYS"
        );
    }
    for key in [
        "ai_ratelimit_locally_accounted",
        "ai_ratelimit_locally_accounted#",
        "ai_ratelimit_locally_accounted#prod",
        "ai_ratelimit_locally_accounted_by#7",
    ] {
        assert!(metadata_value_is_redacted_with(key, &[], &[]), "{key}");
    }
}

/// Issue #7654: plugin-owned, value-free fields documented for transaction
/// logs are reviewed built-in names, so log sinks emit their values instead of
/// `[REDACTED]`. The request_size_limiting names come from the plugin's own
/// constants so a renamed key cannot silently fall off the allowlist.
#[test]
fn documented_plugin_log_fields_are_reviewed_builtin_names() {
    use ferrum_edge::plugins::request_size_limiting::{
        REJECTION_INSTANCE_METADATA_KEY, REJECTION_LIMIT_METADATA_KEY,
        REJECTION_OBSERVED_METADATA_KEY, REJECTION_REASON_METADATA_KEY,
    };
    use ferrum_edge::plugins::utils::metadata_redaction::metadata_value_is_redacted_with;

    for key in [
        REJECTION_REASON_METADATA_KEY,
        REJECTION_INSTANCE_METADATA_KEY,
        REJECTION_LIMIT_METADATA_KEY,
        REJECTION_OBSERVED_METADATA_KEY,
        "mirror_error",
    ] {
        assert!(
            !metadata_value_is_redacted_with(key, &[], &[]),
            "{key} must be emitted by default"
        );
        // The operator deny list still wins.
        assert!(
            metadata_value_is_redacted_with(key, &[], &[key.to_string()]),
            "{key} must stay redactable by FERRUM_LOG_REDACT_METADATA_KEYS"
        );
    }

    // The request_mirror summary names are reviewed only on the mirror's own
    // summary, which request_mirror rebuilds from gateway-derived values. On
    // any other record the same name may hold an operator-chosen value (a
    // `workload_metrics` custom tag), which keeps needing the allowlist, and
    // the name stays usable in operator config.
    use ferrum_edge::plugins::utils::metadata_redaction::{
        MIRROR_SUMMARY_SAFE_METADATA_KEYS, is_gateway_published_metadata_name,
        metadata_value_is_redacted_for_summary_with,
    };
    for pair in MIRROR_SUMMARY_SAFE_METADATA_KEYS.windows(2) {
        assert!(pair[0] < pair[1], "{pair:?} must be sorted and unique");
    }
    for key in MIRROR_SUMMARY_SAFE_METADATA_KEYS {
        assert!(
            !metadata_value_is_redacted_for_summary_with(key, true, &[], &[]),
            "{key}"
        );
        assert!(
            metadata_value_is_redacted_for_summary_with(key, true, &[], &[key.to_string()]),
            "{key} must stay redactable on a mirror summary"
        );
        assert!(
            metadata_value_is_redacted_for_summary_with(key, false, &[], &[]),
            "{key}"
        );
        assert!(metadata_value_is_redacted_with(key, &[], &[]), "{key}");
        assert!(
            !metadata_value_is_redacted_for_summary_with(key, false, &[key.to_string()], &[]),
            "{key} must be admitted on other records by an allowlist entry"
        );
        assert!(!is_gateway_published_metadata_name(key), "{key}");
        assert!(
            ferrum_edge::plugins::mesh::workload_metrics::WorkloadMetrics::new(
                &serde_json::json!({ "custom_tags": { *key: "operator-value" } })
            )
            .is_ok(),
            "a workload_metrics custom tag named {key} must stay valid"
        );
    }

    // End to end through the native serializer and a flattening schema.
    let metadata: HashMap<String, String> = MIRROR_SUMMARY_SAFE_METADATA_KEYS
        .iter()
        .map(|key| (key.to_string(), "operator-value-7654".to_string()))
        .collect();
    let primary = summary_with(metadata.clone());
    let mut mirror = summary_with(metadata);
    mirror.mirror = true;
    let flatten = json!({
        "summary_type": "http",
        "metadata": { "mode": "flatten", "prefix": "meta_" }
    });
    for key in MIRROR_SUMMARY_SAFE_METADATA_KEYS {
        assert_eq!(
            serialize_native(&primary)["metadata"][key],
            REDACTED_PLACEHOLDER,
            "{key} on a primary summary"
        );
        assert_eq!(
            serialize_native(&mirror)["metadata"][key],
            "operator-value-7654",
            "{key} on a mirror summary"
        );
        let flat_key = format!("meta_{key}");
        assert_eq!(
            serialize_schema(&primary, flatten.clone())[&flat_key],
            REDACTED_PLACEHOLDER
        );
        assert_eq!(
            serialize_schema(&mirror, flatten.clone())[&flat_key],
            "operator-value-7654"
        );
    }

    // ai_token_metrics keys under a non-default `metadata_prefix` are not
    // built-in names; they need an operator allowlist entry, as documented.
    for key in ["llm_model", "llm_total_tokens", "llm_provider"] {
        assert!(metadata_value_is_redacted_with(key, &[], &[]), "{key}");
        assert!(
            !metadata_value_is_redacted_with(key, &["llm_*".to_string()], &[]),
            "{key} must be admitted by a `llm_*` allowlist entry"
        );
    }
}

/// Issue #7693: payload names in `FERRUM_LOG_SAFE_METADATA_KEYS` are reported
/// as payload fields, not as credential-shaped names.
#[test]
fn safe_metadata_allowlist_separates_payload_from_credential_shaped_entries() {
    let parsed = parse_safe_metadata_keys(Some(
        "session_id, request_body, Response_Body, tenantx_*, key_private".into(),
    ));
    assert_eq!(parsed.accepted, vec!["tenantx_*"]);
    assert_eq!(parsed.rejected, vec!["session_id", "key_private"]);
    assert_eq!(parsed.payload, vec!["request_body", "response_body"]);
}

/// Issue #7693: both `run` and `validate` parse the metadata allowlist right
/// after logging is initialized, so its ignored-entry warnings are startup
/// output rather than appearing with the first request that logs a custom
/// metadata key. `gateway_entry.rs` is compiled into the binary only, so this
/// pins the two call sites in its source.
#[test]
fn run_and_validate_parse_the_metadata_allowlist_at_startup() {
    let source = include_str!("../../../src/gateway_entry.rs");
    let validate = source
        .split("if let Some(cli::Command::Validate(args)) = &cli.command {")
        .nth(1)
        .expect("validate branch");
    let (validate_branch, run_path) = validate
        .split_once("// Resolve secrets before initializing non-blocking logging")
        .expect("run path after the validate branch");
    for (name, body) in [("validate", validate_branch), ("run", run_path)] {
        let init = body
            .find("init_logging()")
            .unwrap_or_else(|| panic!("{name}: logging init"));
        let parse = body
            .find("metadata_redaction::init_operator_metadata_lists()")
            .unwrap_or_else(|| panic!("{name} must parse the metadata allowlist at startup"));
        assert!(parse > init, "{name}: parse after logging is initialized");
    }
    let validate_call = validate_branch
        .find("metadata_redaction::init_operator_metadata_lists()")
        .unwrap();
    let execute = validate_branch.find("cli::execute_validate(args)").unwrap();
    assert!(
        validate_call < execute,
        "validate reports it before validating"
    );
}
