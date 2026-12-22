//! Tests for PluginCache — pre-resolved plugin instances per proxy

use ferrum_edge::_test_support::{
    PRODUCER_REFUSED_UNDECLARED_CONTRACT, admit_response_body_producer_for_test,
    incremental_plugin_rebuild_targets_for_test,
    initial_response_header_policy_plugins_by_bare_proxy_id_for_test,
    initial_response_header_policy_plugins_for_test, plugin_cache_with_real_ip_header_for_test,
    plugins_for_protocol_by_bare_proxy_id_for_test, plugins_for_protocol_for_test,
    reconcile_runtime_overlay_plugin_generations_for_test,
    request_deduplication_logical_keys_from_context_for_test, run_after_proxy_hooks_for_test,
    set_grpc_deadline_budget_for_test, transform_buffered_response_body_with_deadline_for_test,
    validate_correlation_id_composition_with_real_ip_header_for_test,
    validate_plugin_composition_candidate_with_real_ip_header_for_test,
};
use ferrum_edge::config::db_backend::NamespacedResourceId;
use ferrum_edge::config::plugin_trigger::PluginTrigger;
use ferrum_edge::config::types::{
    AuthMode, BackendScheme, DispatchKind, GatewayConfig, PluginAssociation, PluginConfig,
    PluginScope, Proxy,
};
use ferrum_edge::config_delta::ConfigDelta;
use ferrum_edge::plugins::builtin_parity::declared_response_body_production;
use ferrum_edge::plugins::{
    Plugin, PluginHttpClient, PluginResult, ProxyProtocol, RequestContext, ResponseBodyProduction,
    StreamConnectionContext, apply_initial_response_header_policies,
};
use ferrum_edge::proxy::deferred_log::BodyOutcome;
use ferrum_edge::{PluginCache, PluginCapabilities};
use serde_json::json;
use std::collections::{HashMap, HashSet};

// Shared fixtures live in plugin_utils so every unit target (including the
// core `unit_tests` binary) can build them without compiling this suite.
pub(crate) use super::plugin_utils::{
    make_plugin_config, make_plugin_config_with_json, make_proxy, minimal_plugin_config,
};
use ferrum_edge::time_compat::UtcTimestamp;
use std::sync::Arc;

struct NameOnlyPlugin(&'static str);

#[async_trait::async_trait]
impl Plugin for NameOnlyPlugin {
    fn name(&self) -> &str {
        self.0
    }
}

/// Test shim for the finalized-request-egress phase (GHSA-4vr5-4wm3-x5xv).
///
/// `request_mirror` and `serverless_function` no longer have a `before_proxy`
/// hook. They dispatch over an immutable backend-visible snapshot, so this
/// derives the finalized body from the representation the test staged on the
/// context and folds the backend header overlay back into the mutable map.
async fn finalized_egress(
    plugin: &dyn Plugin,
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
) -> PluginResult {
    let body: Vec<u8> = ctx
        .request_body_bytes
        .as_ref()
        .map(|body| body.to_vec())
        .or_else(|| {
            ctx.metadata
                .get("request_body")
                .map(|body| body.as_bytes().to_vec())
        })
        .unwrap_or_default();
    let mut overlay = HashMap::new();
    let snapshot = headers.clone();
    let result = plugin
        .dispatch_finalized_request_egress(ctx, &snapshot, &body, &mut overlay)
        .await;
    headers.extend(overlay);
    result
}

async fn run_finalized_egress_chain(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    headers: &mut HashMap<String, String>,
) -> PluginResult {
    let body: Vec<u8> = ctx
        .request_body_bytes
        .as_ref()
        .map(|body| body.to_vec())
        .or_else(|| {
            ctx.metadata
                .get("request_body")
                .map(|body| body.as_bytes().to_vec())
        })
        .unwrap_or_default();
    let snapshot = headers.clone();
    let mut overlay = HashMap::new();
    for plugin in plugins {
        if !plugin.dispatches_finalized_request_egress() {
            continue;
        }
        let result = plugin
            .dispatch_finalized_request_egress(ctx, &snapshot, &body, &mut overlay)
            .await;
        if !matches!(result, PluginResult::Continue) {
            headers.extend(overlay);
            return result;
        }
    }
    headers.extend(overlay);
    PluginResult::Continue
}

struct LegacyAuthorizePlugin;

#[async_trait::async_trait]
impl Plugin for LegacyAuthorizePlugin {
    fn name(&self) -> &str {
        "legacy_authorize"
    }

    async fn authorize(&self, _ctx: &mut RequestContext) -> PluginResult {
        PluginResult::Continue
    }
}

struct RawCorrelationClaimPlugin {
    claim: &'static str,
}

#[async_trait::async_trait]
impl Plugin for RawCorrelationClaimPlugin {
    fn name(&self) -> &str {
        "raw_correlation_claim"
    }

    fn correlation_id_header_name(&self) -> Option<&str> {
        Some(self.claim)
    }
}

/// Stands in for a custom plugin declaring the client-request-contract
/// capability. No built-in can express the violating combination, so the
/// invariant has to be exercised with a synthetic capability plugin.
struct ClientContractCapabilityPlugin {
    requires_prebuffer: bool,
}

#[async_trait::async_trait]
impl Plugin for ClientContractCapabilityPlugin {
    fn name(&self) -> &str {
        "custom_client_contract"
    }

    fn validates_client_request_body_contract(&self) -> bool {
        true
    }

    fn requires_request_body_before_before_proxy(&self) -> bool {
        self.requires_prebuffer
    }

    fn should_buffer_request_body(&self, _ctx: &RequestContext) -> bool {
        true
    }
}

struct StalledDeadlineResponseTransformer;

#[async_trait::async_trait]
impl Plugin for StalledDeadlineResponseTransformer {
    /// Test producer: declares the bounded-construction contract so the
    /// buffered phases reserve a window for it (GHSA-pwcm-6rh8-f2gh).
    fn response_body_production(&self) -> ferrum_edge::plugins::ResponseBodyProduction {
        ferrum_edge::plugins::ResponseBodyProduction::BoundedByRetainedCeiling
    }
    fn name(&self) -> &str {
        "stalled_deadline_response_transformer"
    }

    async fn transform_response_body_with_context(
        &self,
        _ctx: &mut RequestContext,
        _body: &[u8],
        _content_type: Option<&str>,
        _response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        std::future::pending().await
    }
}

fn make_tcp_proxy(id: &str, plugin_ids: Vec<&str>) -> Proxy {
    let mut proxy = make_proxy(id, "/", plugin_ids);
    proxy.listen_path = None;
    proxy.listen_port = Some(15432);
    proxy.backend_scheme = Some(BackendScheme::Tcp);
    proxy.dispatch_kind = DispatchKind::from(BackendScheme::Tcp);
    proxy
}

fn make_udp_proxy(id: &str, plugin_ids: Vec<&str>, scheme: BackendScheme) -> Proxy {
    let mut proxy = make_proxy(id, "/", plugin_ids);
    proxy.listen_path = None;
    proxy.listen_port = Some(15353);
    proxy.backend_scheme = Some(scheme);
    proxy.dispatch_kind = DispatchKind::from(scheme);
    proxy
}

fn make_tcp_stream_context(ip: &str) -> StreamConnectionContext {
    StreamConnectionContext::new(
        ip.to_string(),
        ip.to_string(),
        "p1".to_string(),
        Some("Proxy p1".to_string()),
        15432,
        BackendScheme::Tcp,
        Arc::new(ferrum_edge::ConsumerIndex::new(&[])),
    )
}

async fn run_tcp_connect_chain(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut StreamConnectionContext,
) -> bool {
    for plugin in plugins {
        if matches!(
            plugin.on_stream_connect(ctx).await,
            PluginResult::Reject { .. }
        ) {
            ctx.release_admission_permits();
            return false;
        }
    }
    true
}

fn make_config(proxies: Vec<Proxy>, plugin_configs: Vec<PluginConfig>) -> GatewayConfig {
    GatewayConfig {
        version: "1".to_string(),
        proxies,
        consumers: vec![],
        plugin_configs,
        upstreams: vec![],
        loaded_at: UtcTimestamp::now(),
        known_namespaces: Vec::new(),
        ..Default::default()
    }
}

const DIAGNOSTIC_PROXY_ID: &str = "'UNREGISTERED_CACHE5594_PROXY\"\\\n";
const DIAGNOSTIC_PLUGIN_ID: &str = "'UNREGISTERED_CACHE5594_ID\"\\\n";
const DIAGNOSTIC_VALUE: &str = "'UNREGISTERED_CACHE5594_VALUE\"\\\n";

fn capture_cache_diagnostics<T>(operation: impl FnOnce() -> T) -> (T, Vec<serde_json::Value>) {
    // Keep two dispatchers registered, as described by plugin_utils' interest
    // floor convention, without installing or replacing any global subscriber.
    // The idle dispatcher only lives for this capture; all events use the
    // thread-local JSON subscriber and the existing captured-log writer.
    let _interest_floor = tracing::Dispatch::new(tracing_subscriber::registry());
    let logs = super::plugin_utils::CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::INFO)
        .with_writer(logs.clone())
        .finish();
    let result = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        operation()
    });
    let records = logs
        .contents()
        .lines()
        .map(|line| serde_json::from_str(line).expect("captured JSON log record"))
        .collect();
    (result, records)
}

fn assert_cache_diagnostic_withholds_values(message: &str) {
    for withheld in ["UNREGISTERED_CACHE5594", "918273641", "true", "max_bytez"] {
        assert!(!message.contains(withheld), "{message}");
    }
}

#[test]
fn cache_diagnostics_withhold_values_before_startup_and_reload_log_emission() {
    let invalid_trigger: PluginTrigger = serde_json::from_value(json!({
        "when": {"match": {"method": [DIAGNOSTIC_VALUE]}}
    }))
    .unwrap();
    let valid_trigger: PluginTrigger = serde_json::from_value(json!({
        "when": {"match": {"method": ["GET"]}}
    }))
    .unwrap();
    let mut cases = vec![
        (
            "'UNREGISTERED_CACHE5594_NAME\"\\\n",
            json!({}),
            None,
            vec!["Unknown enabled plugin"],
            false,
        ),
        (
            "oauth2_auth",
            json!({}),
            None,
            vec!["Removed security plugin", "is not supported"],
            false,
        ),
        // `stdout_logging` is `KeepLastKnownGood`: an unconstructible access
        // log rejects the generation instead of being omitted.
        (
            "stdout_logging",
            json!({"filter": {"errors_only": DIAGNOSTIC_VALUE}}),
            None,
            vec!["filter.errors_only", "must be a boolean"],
            false,
        ),
        (
            "stdout_logging",
            json!({"filter": {(DIAGNOSTIC_VALUE): true}}),
            None,
            vec!["unknown configuration key(s)", "`stdout_logging.filter`"],
            false,
        ),
        (
            "stdout_logging",
            json!({"filter": {"status_code_max": 918273641}}),
            None,
            vec!["`filter.status_code_max`", "must be between 0 and 999"],
            false,
        ),
        (
            "request_size_limiting",
            json!({(DIAGNOSTIC_VALUE): true, "max_bytez": 918273641}),
            None,
            vec![
                "config validation failed",
                "request_size_limiting: `config`",
                "unknown configuration key(s)",
                "did you mean `max_bytes`?",
            ],
            false,
        ),
        (
            "request_termination",
            json!({"status_code": 918273641}),
            None,
            vec![
                "config validation failed",
                "`status_code`",
                "must be a final response from 200 to 599",
            ],
            false,
        ),
        (
            "stdout_logging",
            json!({}),
            Some(invalid_trigger),
            vec![
                "execution trigger is invalid",
                "`method`",
                "not a valid HTTP token",
            ],
            false,
        ),
        (
            "security_headers",
            json!({}),
            Some(valid_trigger),
            vec![
                "cannot carry an execution trigger",
                "initial response-header policy",
            ],
            false,
        ),
    ];
    for value in [json!(DIAGNOSTIC_VALUE), json!(918273641), json!(true)] {
        cases.push((
            "ip_restriction",
            json!({"allow": value}),
            None,
            vec![
                "config validation failed",
                "`allow`",
                "must be an array of IP/CIDR strings",
            ],
            false,
        ));
    }

    for scope in [
        PluginScope::Global,
        PluginScope::Proxy,
        PluginScope::ProxyGroup,
    ] {
        for (name, config, trigger, reasons, optional) in &cases {
            let mut plugin = make_plugin_config_with_json(
                DIAGNOSTIC_PLUGIN_ID,
                name,
                config.clone(),
                scope.clone(),
                (scope == PluginScope::Proxy).then_some(DIAGNOSTIC_PROXY_ID),
            );
            plugin.trigger = trigger.clone();
            let candidate = make_config(
                vec![make_proxy(
                    DIAGNOSTIC_PROXY_ID,
                    "/",
                    vec![DIAGNOSTIC_PLUGIN_ID],
                )],
                vec![plugin],
            );
            let baseline = make_config(vec![make_proxy(DIAGNOSTIC_PROXY_ID, "/", vec![])], vec![]);
            let changed = HashSet::from([NamespacedResourceId::new("ferrum", DIAGNOSTIC_PROXY_ID)]);
            for path in ["startup", "rebuild", "delta"] {
                let cache = PluginCache::new(&baseline).unwrap();
                let prior = cache.get_plugins("ferrum", DIAGNOSTIC_PROXY_ID);
                let (result, records) = capture_cache_diagnostics(|| match path {
                    "startup" => PluginCache::new(&candidate).map(|built| {
                        assert!(built.get_plugins("ferrum", DIAGNOSTIC_PROXY_ID).is_empty());
                    }),
                    "rebuild" => cache.rebuild(&candidate),
                    "delta" => {
                        cache.apply_delta(&candidate, &changed, &[], scope == PluginScope::Global)
                    }
                    _ => unreachable!(),
                });
                if *optional {
                    result.expect("optional constructor failure must still admit the generation");
                    assert!(cache.get_plugins("ferrum", DIAGNOSTIC_PROXY_ID).is_empty());
                } else {
                    let error = result.expect_err("enabled plugin rejection must remain fatal");
                    // Returned diagnostics retain safely quoted identity and
                    // detailed causes for their eventual rendering boundary.
                    assert!(
                        error.contains(&format!("{DIAGNOSTIC_PLUGIN_ID:?}")),
                        "{error}"
                    );
                    let rendered =
                        ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
                    assert_cache_diagnostic_withholds_values(&rendered);
                    for &reason in reasons {
                        assert!(rendered.contains(reason), "{path}: {rendered}");
                    }
                    assert!(Arc::ptr_eq(
                        &prior,
                        &cache.get_plugins("ferrum", DIAGNOSTIC_PROXY_ID)
                    ));
                }

                for record in &records {
                    assert_cache_diagnostic_withholds_values(&record.to_string());
                }
                let cache_records: Vec<_> = records
                    .iter()
                    .filter(|record| record["target"] == "ferrum_edge::plugin_cache")
                    .collect();
                // Rejections emit both at construction and at the outer
                // startup/reload boundary. Optional omission emits one warning.
                assert_eq!(
                    cache_records.len(),
                    if *optional { 1 } else { 2 },
                    "{records:?}"
                );
                for record in cache_records {
                    assert_eq!(record["level"], if *optional { "WARN" } else { "ERROR" });
                    let message = record["fields"]["message"].as_str().unwrap();
                    assert!(
                        message.contains("plugin_config_id=<redacted scalar>"),
                        "{message}"
                    );
                    for &reason in reasons {
                        assert!(message.contains(reason), "{path}: {message}");
                    }
                    if *optional {
                        assert!(
                            message.contains("Optional plugin omitted after validation failure")
                        );
                    }
                    if message.starts_with("Config reload:") && scope != PluginScope::Global {
                        assert_eq!(record["fields"]["proxy_id"], "<redacted scalar>");
                        if scope == PluginScope::ProxyGroup {
                            assert_eq!(record["fields"]["plugin_config_id"], "<redacted scalar>");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn cache_composition_diagnostics_keep_ordering_and_reason_but_withhold_priorities() {
    let mut first = make_plugin_config_with_json(
        "first",
        "correlation_id",
        json!({"header_name": "x-first"}),
        PluginScope::Proxy,
        Some(DIAGNOSTIC_PROXY_ID),
    );
    first.priority_override = Some(54321);
    let mut second = first.clone();
    second.id = "second".to_string();
    second.config = json!({"header_name": "x-second"});
    let config = make_config(
        vec![make_proxy(
            DIAGNOSTIC_PROXY_ID,
            "/",
            vec!["first", "second"],
        )],
        vec![first, second],
    );
    let admission =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
            .expect_err("duplicate effective priorities must fail admission");
    let (startup, records) = capture_cache_diagnostics(|| {
        PluginCache::new(&config)
            .err()
            .expect("duplicate effective priorities must fail startup")
    });
    for error in [admission, startup] {
        assert!(error.contains("priority \"54321\""), "{error}");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
        assert_cache_diagnostic_withholds_values(&rendered);
        assert!(!rendered.contains("54321"), "{rendered}");
        assert!(
            rendered.contains("proxy_id=<redacted scalar>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("duplicate effective priority <redacted scalar>"),
            "{rendered}"
        );
        assert!(rendered.contains("priority_override"), "{rendered}");
        assert!(
            rendered.contains("canonical ownership is deterministic"),
            "{rendered}"
        );
    }
    let cache_records: Vec<_> = records
        .iter()
        .filter(|record| record["target"] == "ferrum_edge::plugin_cache")
        .collect();
    assert_eq!(cache_records.len(), 1, "{records:?}");
    let message = cache_records[0]["fields"]["message"].as_str().unwrap();
    assert_cache_diagnostic_withholds_values(message);
    assert!(!message.contains("54321"), "{message}");
    assert!(message.contains("priority_override"), "{message}");
    assert!(
        message.contains("canonical ownership is deterministic"),
        "{message}"
    );
}

#[test]
fn cache_diagnostics_preserve_ordered_causes_after_adversarial_identities() {
    let mut triggered = make_plugin_config_with_json(
        DIAGNOSTIC_PLUGIN_ID,
        "stdout_logging",
        json!({}),
        PluginScope::Global,
        None,
    );
    triggered.trigger = Some(
        serde_json::from_value(json!({
            "when": {"match": {"path": {"regex": "UNREGISTERED_CACHE5594["}}}
        }))
        .unwrap(),
    );
    let mut invalid_allow = make_plugin_config_with_json(
        "second",
        "ip_restriction",
        json!({"allow": true}),
        PluginScope::Global,
        None,
    );
    // A trigger forces concrete construction during candidate admission too;
    // an ordinary IP restriction is otherwise only a topology placeholder.
    invalid_allow.trigger =
        Some(serde_json::from_value(json!({"when": {"match": {"method": ["GET"]}}})).unwrap());
    let config = make_config(vec![], vec![triggered, invalid_allow]);
    for error in [
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
            .expect_err("candidate admission must preserve both rejections"),
        PluginCache::new(&config)
            .err()
            .expect("startup must preserve both rejections"),
    ] {
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
        assert_cache_diagnostic_withholds_values(&rendered);
        let trigger = rendered
            .find("trigger: `path` regex is invalid or too large")
            .unwrap();
        let allow = rendered
            .find("`allow` must be an array of IP/CIDR strings")
            .unwrap();
        assert!(trigger < allow, "{rendered}");
    }
}

#[test]
fn cache_ownership_and_attachment_diagnostics_preserve_fixed_context() {
    for (name, reason) in [
        ("prometheus_metrics", "must have scope `global`"),
        ("__mesh_bpf_metrics", "must have scope `global`"),
        ("tcp_connection_throttle", "only TCP/TCP+TLS is supported"),
    ] {
        let config = make_config(
            vec![make_proxy(
                DIAGNOSTIC_PROXY_ID,
                "/",
                vec![DIAGNOSTIC_PLUGIN_ID],
            )],
            vec![make_plugin_config_with_json(
                DIAGNOSTIC_PLUGIN_ID,
                name,
                json!({}),
                PluginScope::Proxy,
                Some(DIAGNOSTIC_PROXY_ID),
            )],
        );
        let error = PluginCache::new(&config)
            .err()
            .expect("invalid ownership/attachment must fail before construction");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
        assert_cache_diagnostic_withholds_values(&rendered);
        assert!(rendered.contains(name), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
    }
}

#[test]
fn cache_policy_warnings_withhold_structured_proxy_and_namespace_fields() {
    let namespace = "'UNREGISTERED_CACHE5594_NAMESPACE\"\\\n";
    let mut proxy = make_proxy(DIAGNOSTIC_PROXY_ID, "/", vec!["cors", "auth"]);
    proxy.namespace = namespace.to_string();
    let mut cors = make_plugin_config_with_json(
        "cors",
        "cors",
        json!({"allowed_origins": ["https://example.com"]}),
        PluginScope::Proxy,
        Some(DIAGNOSTIC_PROXY_ID),
    );
    cors.namespace = namespace.to_string();
    let mut auth = make_plugin_config_with_json(
        "auth",
        "key_auth",
        minimal_plugin_config("key_auth"),
        PluginScope::Proxy,
        Some(DIAGNOSTIC_PROXY_ID),
    );
    auth.namespace = namespace.to_string();
    auth.trigger =
        Some(serde_json::from_value(json!({"when": {"match": {"method": ["GET"]}}})).unwrap());
    let config = make_config(vec![proxy], vec![cors, auth]);
    let (cache, records) = capture_cache_diagnostics(|| PluginCache::new(&config).unwrap());
    assert_eq!(cache.get_plugins(namespace, DIAGNOSTIC_PROXY_ID).len(), 2);
    let cors_warning = records
        .iter()
        .find(|record| {
            record["fields"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("strict CORS allowed_origins policy"))
        })
        .expect("strict CORS still warns about missing WebSocket policy");
    assert_eq!(cors_warning["level"], "WARN");
    assert_eq!(cors_warning["fields"]["proxy"], "<redacted scalar>");
    assert_eq!(cors_warning["fields"]["namespace"], "<redacted scalar>");
    let auth_warning = records
        .iter()
        .find(|record| {
            record["fields"]["message"].as_str().is_some_and(|message| {
                message.contains("Every authentication instance is trigger-gated")
            })
        })
        .expect("conditional authentication still warns about unmatched requests");
    assert_eq!(auth_warning["level"], "WARN");
    assert_eq!(auth_warning["fields"]["proxy_id"], "<redacted scalar>");
    assert!(auth_warning["fields"]["protocol"].is_string());
    for record in records {
        assert_cache_diagnostic_withholds_values(&record.to_string());
    }
}

#[test]
fn plugin_cache_threads_stable_config_id_into_soap_replay_scope() {
    // The soap constructor rejects a blank stable identity because collapsing
    // policies onto one replay registry/keyspace is unsafe. Reaching that
    // constructor error through PluginCache proves the production routing path
    // passes `pc.id`; the identityless factory would incorrectly admit this
    // generation with private replay state.
    let mut plugin = make_plugin_config(
        "   ",
        "soap_ws_security",
        PluginScope::Proxy,
        Some("soap"),
        true,
    );
    plugin.config = json!({
        "timestamp": {"require": false},
        "username_token": {
            "enabled": true,
            "password_type": "PasswordDigest",
            "credentials": [{"username": "alice", "password": "secret"}]
        },
        "nonce": {"replay_scope": "process"}
    });
    let config = make_config(vec![make_proxy("soap", "/soap", vec!["   "])], vec![plugin]);

    let error = match PluginCache::new(&config) {
        Ok(_) => panic!("blank SOAP replay identity must fail closed"),
        Err(error) => error,
    };
    assert!(
        error.contains("plugin config id must not be blank"),
        "{error}"
    );
}

fn identity_soap_plugin_config(id: &str, proxy_id: &str) -> PluginConfig {
    let mut plugin = make_plugin_config(
        id,
        "soap_ws_security",
        PluginScope::Proxy,
        Some(proxy_id),
        true,
    );
    plugin.config = json!({
        "timestamp": {"require": false},
        "username_token": {
            "enabled": true,
            "password_type": "PasswordText",
            "credentials": [{"username": id, "password": "secret"}]
        }
    });
    plugin
}

#[test]
fn soap_composition_rejects_two_identity_instances_in_both_auth_modes() {
    for auth_mode in [AuthMode::Single, AuthMode::Multi] {
        let mut proxy = make_proxy("soap", "/soap", vec!["soap-a", "soap-b"]);
        proxy.auth_mode = auth_mode;
        let config = make_config(
            vec![proxy],
            vec![
                identity_soap_plugin_config("soap-a", "soap"),
                identity_soap_plugin_config("soap-b", "soap"),
            ],
        );

        let errors = ferrum_edge::plugins::soap_ws_security::validate_composition(&config)
            .expect_err("an auth chain must not admit two SOAP message gates");
        let joined = errors.join("; ");
        assert!(joined.contains("soap-a"), "{joined}");
        assert!(joined.contains("soap-b"), "{joined}");
        assert!(joined.contains("sole authentication mechanism"), "{joined}");
    }
}

#[test]
fn soap_composition_rejects_other_auth_plugins_in_both_auth_modes() {
    for auth_mode in [AuthMode::Single, AuthMode::Multi] {
        let mut proxy = make_proxy("soap", "/soap", vec!["key", "soap"]);
        proxy.auth_mode = auth_mode;
        let config = make_config(
            vec![proxy],
            vec![
                make_plugin_config("key", "key_auth", PluginScope::Proxy, Some("soap"), true),
                identity_soap_plugin_config("soap", "soap"),
            ],
        );

        let errors = ferrum_edge::plugins::soap_ws_security::validate_composition(&config)
            .expect_err("another auth mechanism must not bypass the SOAP message gate");
        let joined = errors.join("; ");
        assert!(joined.contains("soap"), "{joined}");
        assert!(joined.contains("key"), "{joined}");
        assert!(joined.contains("sole authentication mechanism"), "{joined}");
    }
}

#[test]
fn client_selected_flavor_views_flag_an_omitted_route_admission_policy() {
    let config = make_config(
        vec![
            make_proxy("soap", "/soap", vec!["soap"]),
            make_proxy("keyed", "/keyed", vec!["key"]),
            make_proxy("cached", "/cached", vec!["cache"]),
        ],
        vec![
            identity_soap_plugin_config("soap", "soap"),
            make_plugin_config("key", "key_auth", PluginScope::Proxy, Some("keyed"), true),
            make_plugin_config(
                "cache",
                "response_caching",
                PluginScope::Proxy,
                Some("cached"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let omits = |proxy: &str, protocol: ProxyProtocol| {
        cache
            .request_view("ferrum", proxy, protocol)
            .capabilities()
            .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)
    };

    // An HTTP-only authentication plugin cannot run on a client-selected
    // native-gRPC or WebSocket request, so both of those views are refused.
    assert!(!omits("soap", ProxyProtocol::Http));
    assert!(omits("soap", ProxyProtocol::Grpc));
    assert!(omits("soap", ProxyProtocol::WebSocket));
    // The composed gRPC-Web view keeps every HTTP plugin.
    assert!(
        !cache
            .grpc_web_request_view("ferrum", "soap")
            .capabilities()
            .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)
    );
    for protocol in [
        ProxyProtocol::Http,
        ProxyProtocol::Grpc,
        ProxyProtocol::WebSocket,
    ] {
        // Authentication that runs on every HTTP-family flavor is unaffected.
        assert!(!omits("keyed", protocol), "{protocol:?}");
        // An HTTP-only plugin that is not admission policy refuses nothing.
        assert!(!omits("cached", protocol), "{protocol:?}");
    }
}

/// A timestamp-only `soap_ws_security` policy: freshness enforcement with no
/// identity, so the plugin is not an auth plugin but still refuses requests.
fn timestamp_only_soap_config() -> serde_json::Value {
    json!({
        "timestamp": {
            "require": true,
            "max_age_seconds": 300,
            "clock_skew_seconds": 300
        },
        "reject_missing_security_header": true
    })
}

/// Every built-in that declares `gates_request_admission()` beyond the auth
/// default, with the configuration that decides it. Each row builds its own
/// cache so one plugin's composition cannot mask another's verdict, and each
/// row first proves the plugin runs on the HTTP view so a silently omitted
/// instance cannot pass as "not refused".
///
/// Runs on a runtime because `ai_transcript_audit` starts its sink writer when
/// the cache is built.
#[tokio::test]
async fn every_admission_gating_plugin_marks_the_flavor_views_it_cannot_run_on() {
    let mut a2a_deny = minimal_plugin_config("a2a_gateway");
    a2a_deny["policy"] = json!({"methods": {"message/send": {"action": "deny"}}});
    let mut terminate_function = minimal_plugin_config("serverless_function");
    terminate_function["mode"] = json!("terminate");
    let mut lenient_function = minimal_plugin_config("serverless_function");
    lenient_function["on_error"] = json!("continue");
    let mut log_only_validator = minimal_plugin_config("openapi_validator");
    log_only_validator["enforcement_mode"] = json!("log_only");
    let mut tool_call_limiter = minimal_plugin_config("rate_limiting");
    tool_call_limiter["mcp_tool_calls"] = json!({});
    let mut strict_dedup = minimal_plugin_config("request_deduplication");
    strict_dedup["enforce_required"] = json!(true);
    let mut warn_only_guard = minimal_plugin_config("ai_response_guard");
    warn_only_guard["action"] = json!("warn");
    let mut grpc_guard = minimal_plugin_config("ai_response_guard");
    grpc_guard["grpc"] = json!({
        "descriptor_path": format!(
            "{}/tests/fixtures/test_validator.bin",
            env!("CARGO_MANIFEST_DIR")
        ),
        "methods": {"/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}}
    });
    let audit_sink = |policy: &str| {
        let mut config = minimal_plugin_config("ai_transcript_audit");
        config["sink"][policy] = json!("reject");
        config
    };

    // (row, plugin, config, Grpc view refused, WebSocket view refused)
    let rows: Vec<(&str, &str, serde_json::Value, bool, bool)> = vec![
        (
            "timestamp-only soap_ws_security",
            "soap_ws_security",
            timestamp_only_soap_config(),
            true,
            true,
        ),
        (
            "graphql runs on WebSocket but not native gRPC",
            "graphql",
            minimal_plugin_config("graphql"),
            true,
            false,
        ),
        (
            "request_deduplication with enforce_required",
            "request_deduplication",
            strict_dedup,
            true,
            true,
        ),
        (
            "opportunistic request_deduplication",
            "request_deduplication",
            minimal_plugin_config("request_deduplication"),
            false,
            false,
        ),
        (
            "a2a_gateway deny policy runs on gRPC but not WebSocket",
            "a2a_gateway",
            a2a_deny,
            false,
            true,
        ),
        (
            "observability-only a2a_gateway",
            "a2a_gateway",
            minimal_plugin_config("a2a_gateway"),
            false,
            false,
        ),
        (
            "pre_proxy serverless_function runs on gRPC but not WebSocket",
            "serverless_function",
            minimal_plugin_config("serverless_function"),
            false,
            true,
        ),
        (
            "serverless_function that tolerates a failed call",
            "serverless_function",
            lenient_function,
            false,
            true,
        ),
        (
            "terminate serverless_function",
            "serverless_function",
            terminate_function,
            false,
            true,
        ),
        (
            "ai_request_guard runs on gRPC but not WebSocket",
            "ai_request_guard",
            minimal_plugin_config("ai_request_guard"),
            false,
            true,
        ),
        (
            "openapi_validator in block mode",
            "openapi_validator",
            minimal_plugin_config("openapi_validator"),
            true,
            true,
        ),
        (
            "openapi_validator in log_only mode",
            "openapi_validator",
            log_only_validator,
            false,
            false,
        ),
        (
            "enabled mcp_gateway",
            "mcp_gateway",
            minimal_plugin_config("mcp_gateway"),
            true,
            true,
        ),
        (
            "request-counting rate_limiting runs on every protocol",
            "rate_limiting",
            minimal_plugin_config("rate_limiting"),
            false,
            false,
        ),
        (
            "rate_limiting with mcp_tool_calls",
            "rate_limiting",
            tool_call_limiter,
            true,
            true,
        ),
        (
            "ai_prompt_shield",
            "ai_prompt_shield",
            minimal_plugin_config("ai_prompt_shield"),
            true,
            true,
        ),
        (
            "ai_rate_limiter",
            "ai_rate_limiter",
            minimal_plugin_config("ai_rate_limiter"),
            true,
            true,
        ),
        (
            "ai_tool_governor",
            "ai_tool_governor",
            minimal_plugin_config("ai_tool_governor"),
            true,
            true,
        ),
        (
            "sse with its default GET and Accept admission",
            "sse",
            json!({}),
            true,
            true,
        ),
        (
            "sse with only the Accept check",
            "sse",
            json!({"require_get_method": false}),
            true,
            true,
        ),
        (
            "sse with both request checks disabled",
            "sse",
            json!({"require_get_method": false, "require_accept_header": false}),
            false,
            false,
        ),
        (
            "ai_response_guard that can refuse a response",
            "ai_response_guard",
            minimal_plugin_config("ai_response_guard"),
            true,
            true,
        ),
        (
            "warn-only ai_response_guard",
            "ai_response_guard",
            warn_only_guard,
            false,
            false,
        ),
        (
            "ai_response_guard with a grpc block runs on native gRPC",
            "ai_response_guard",
            grpc_guard,
            false,
            true,
        ),
        (
            "ai_transcript_audit that refuses on a full buffer",
            "ai_transcript_audit",
            audit_sink("on_buffer_full"),
            true,
            true,
        ),
        (
            "ai_transcript_audit that refuses on a sink error",
            "ai_transcript_audit",
            audit_sink("on_sink_error"),
            true,
            true,
        ),
        (
            "fail-open ai_transcript_audit",
            "ai_transcript_audit",
            minimal_plugin_config("ai_transcript_audit"),
            false,
            false,
        ),
    ];

    for (row, plugin_name, plugin_config, grpc_refused, websocket_refused) in rows {
        let config = make_config(
            vec![make_proxy("p1", "/api", vec!["policy"])],
            vec![make_plugin_config_with_json(
                "policy",
                plugin_name,
                plugin_config,
                PluginScope::Proxy,
                Some("p1"),
            )],
        );
        let cache = PluginCache::new(&config).unwrap_or_else(|error| panic!("{row}: {error:?}"));
        assert!(
            cache
                .get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http)
                .iter()
                .any(|plugin| plugin.name() == plugin_name),
            "{row}: the instance must run on the HTTP view"
        );
        let omits = |protocol: ProxyProtocol| {
            cache
                .request_view("ferrum", "p1", protocol)
                .capabilities()
                .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)
        };
        assert!(!omits(ProxyProtocol::Http), "{row}: HTTP view");
        assert_eq!(
            omits(ProxyProtocol::Grpc),
            grpc_refused,
            "{row}: native gRPC view"
        );
        assert_eq!(
            omits(ProxyProtocol::WebSocket),
            websocket_refused,
            "{row}: WebSocket view"
        );
        assert!(
            !cache
                .grpc_web_request_view("ferrum", "p1")
                .capabilities()
                .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY),
            "{row}: the composed gRPC-Web view keeps every HTTP plugin"
        );
    }
}

/// A global admission policy reaches every route's flavor views, including a
/// route that carries no plugin of its own.
#[test]
fn a_global_admission_policy_marks_every_route_flavor_view() {
    let config = make_config(
        vec![make_proxy("bare", "/bare", vec![])],
        vec![make_plugin_config_with_json(
            "global-freshness",
            "soap_ws_security",
            timestamp_only_soap_config(),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let omits = |protocol: ProxyProtocol| {
        cache
            .request_view("ferrum", "bare", protocol)
            .capabilities()
            .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)
    };

    assert!(!omits(ProxyProtocol::Http));
    assert!(omits(ProxyProtocol::Grpc));
    assert!(omits(ProxyProtocol::WebSocket));
}

/// A custom authentication plugin that keeps the HTTP-only protocol default
/// gates admission without opting in; a custom plugin that is not an auth
/// plugin does not, and must opt in itself.
#[test]
fn custom_plugins_gate_admission_by_the_auth_default() {
    struct CustomAuth;

    #[async_trait::async_trait]
    impl Plugin for CustomAuth {
        fn name(&self) -> &str {
            "custom_auth"
        }

        fn is_auth_plugin(&self) -> bool {
            true
        }
    }

    assert!(CustomAuth.gates_request_admission());
    assert_eq!(
        CustomAuth.supported_protocols(),
        ferrum_edge::plugins::HTTP_ONLY_PROTOCOLS
    );
    assert!(!NameOnlyPlugin("custom_policy").gates_request_admission());
}

/// A route configured with a gRPC-only admission plugin (`grpc_method_router`)
/// is gRPC-intended: its plain HTTP and WebSocket views skip that plugin, so
/// both are refused, while its native-gRPC and composed gRPC-Web views run it
/// (issue #6110). A gRPC-only plugin that is not admission policy
/// (`grpc_deadline`) marks nothing.
#[test]
fn a_route_scoped_grpc_admission_policy_marks_its_plain_http_and_websocket_views() {
    let config = make_config(
        vec![
            make_proxy("grpc", "/grpc", vec!["router"]),
            make_proxy("deadline", "/deadline", vec!["deadline"]),
        ],
        vec![
            make_plugin_config(
                "router",
                "grpc_method_router",
                PluginScope::Proxy,
                Some("grpc"),
                true,
            ),
            make_plugin_config(
                "deadline",
                "grpc_deadline",
                PluginScope::Proxy,
                Some("deadline"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let omits = |proxy: &str, protocol: ProxyProtocol| {
        cache
            .request_view("ferrum", proxy, protocol)
            .capabilities()
            .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)
    };

    assert!(
        cache
            .get_plugins_for_protocol("ferrum", "grpc", ProxyProtocol::Grpc)
            .iter()
            .any(|plugin| plugin.name() == "grpc_method_router"),
        "the policy must run on the native-gRPC view"
    );
    assert!(omits("grpc", ProxyProtocol::Http));
    assert!(omits("grpc", ProxyProtocol::WebSocket));
    assert!(!omits("grpc", ProxyProtocol::Grpc));
    assert!(
        !cache
            .grpc_web_request_view("ferrum", "grpc")
            .capabilities()
            .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY),
        "the composed gRPC-Web view runs grpc_method_router and is never refused"
    );
    // Stream views are selected by listener, never by the client.
    assert!(!omits("grpc", ProxyProtocol::Tcp));
    assert!(!omits("grpc", ProxyProtocol::Udp));

    for protocol in [
        ProxyProtocol::Http,
        ProxyProtocol::Grpc,
        ProxyProtocol::WebSocket,
    ] {
        assert!(!omits("deadline", protocol), "{protocol:?}");
    }
}

/// The CORS-preflight exemption from the gRPC-intended refusal applies only on
/// a view whose `cors` plugin answers preflights itself (issue #6110). A
/// `cors` with `preflight_continue` forwards every preflight, and a route with
/// no `cors` has nothing to answer one, so neither view carries the bit and
/// the dispatchers refuse their preflights like any other plain HTTP request.
#[test]
fn only_a_preflight_answering_cors_lets_a_grpc_intended_view_exempt_preflights() {
    let router = |id: &str, proxy: &str| {
        make_plugin_config(
            id,
            "grpc_method_router",
            PluginScope::Proxy,
            Some(proxy),
            true,
        )
    };
    let cors = |id: &str, proxy: &str, preflight_continue: bool| {
        make_plugin_config_with_json(
            id,
            "cors",
            json!({
                "allowed_origins": ["https://app.example"],
                "preflight_continue": preflight_continue
            }),
            PluginScope::Proxy,
            Some(proxy),
        )
    };
    let config = make_config(
        vec![
            make_proxy("answers", "/answers", vec!["router-a", "cors-a"]),
            make_proxy("forwards", "/forwards", vec!["router-f", "cors-f"]),
            make_proxy("no-cors", "/no-cors", vec!["router-n"]),
        ],
        vec![
            router("router-a", "answers"),
            router("router-f", "forwards"),
            router("router-n", "no-cors"),
            cors("cors-a", "answers", false),
            cors("cors-f", "forwards", true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let has = |proxy: &str, flag: u32| {
        cache
            .request_view("ferrum", proxy, ProxyProtocol::Http)
            .capabilities()
            .has(flag)
    };

    for proxy in ["answers", "forwards", "no-cors"] {
        assert!(
            has(proxy, PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY),
            "{proxy}: the route is gRPC-intended"
        );
    }
    assert!(has("answers", PluginCapabilities::ANSWERS_CORS_PREFLIGHTS));
    assert!(!has(
        "forwards",
        PluginCapabilities::ANSWERS_CORS_PREFLIGHTS
    ));
    assert!(!has("no-cors", PluginCapabilities::ANSWERS_CORS_PREFLIGHTS));
}

/// A GLOBAL gRPC-only admission instance applies to every route, gRPC or not,
/// so it makes no route gRPC-intended and plain HTTP stays served (issue
/// #6110). A route-scoped instance of the same plugin does mark its route,
/// including after a delta rebuild adds it.
#[test]
fn only_a_route_scoped_grpc_admission_policy_marks_plain_http_views() {
    let global_router = make_plugin_config(
        "global-router",
        "grpc_method_router",
        PluginScope::Global,
        None,
        true,
    );
    let config = make_config(
        vec![
            make_proxy("bare", "/bare", vec![]),
            make_proxy("scoped", "/scoped", vec![]),
        ],
        vec![global_router.clone()],
    );
    let cache = PluginCache::new(&config).unwrap();
    let omits = |proxy: &str, protocol: ProxyProtocol| {
        cache
            .request_view("ferrum", proxy, protocol)
            .capabilities()
            .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)
    };

    for proxy in ["bare", "scoped"] {
        assert!(
            cache
                .get_plugins_for_protocol("ferrum", proxy, ProxyProtocol::Grpc)
                .iter()
                .any(|plugin| plugin.name() == "grpc_method_router"),
            "{proxy}: the global policy must reach the route's native-gRPC view"
        );
        for protocol in [
            ProxyProtocol::Http,
            ProxyProtocol::Grpc,
            ProxyProtocol::WebSocket,
        ] {
            assert!(!omits(proxy, protocol), "{proxy}: {protocol:?}");
        }
    }

    let reloaded = make_config(
        vec![
            make_proxy("bare", "/bare", vec![]),
            make_proxy("scoped", "/scoped", vec!["scoped-router"]),
        ],
        vec![
            global_router,
            make_plugin_config(
                "scoped-router",
                "grpc_method_router",
                PluginScope::Proxy,
                Some("scoped"),
                true,
            ),
        ],
    );
    cache
        .apply_delta(
            &reloaded,
            &HashSet::from([NamespacedResourceId::new("ferrum", "scoped")]),
            &[],
            false,
        )
        .expect("delta rebuild adds the route-scoped policy");

    assert!(omits("scoped", ProxyProtocol::Http));
    assert!(omits("scoped", ProxyProtocol::WebSocket));
    assert!(!omits("scoped", ProxyProtocol::Grpc));
    for protocol in [
        ProxyProtocol::Http,
        ProxyProtocol::Grpc,
        ProxyProtocol::WebSocket,
    ] {
        assert!(!omits("bare", protocol), "bare after delta: {protocol:?}");
    }
}

/// The common production shape: a route carrying an unrelated scoped plugin
/// (`key_auth`) under a GLOBAL `grpc_method_router`. The global instance says
/// nothing about the route's intent, so the route's plain HTTP view is served
/// (issue #6110).
#[test]
fn a_global_grpc_admission_policy_beside_an_unrelated_scoped_plugin_marks_no_http_view() {
    let config = make_config(
        vec![make_proxy("keyed", "/keyed", vec!["key"])],
        vec![
            make_plugin_config(
                "global-router",
                "grpc_method_router",
                PluginScope::Global,
                None,
                true,
            ),
            make_plugin_config("key", "key_auth", PluginScope::Proxy, Some("keyed"), true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let names = |protocol: ProxyProtocol| {
        cache
            .get_plugins_for_protocol("ferrum", "keyed", protocol)
            .iter()
            .map(|plugin| plugin.name().to_string())
            .collect::<Vec<_>>()
    };
    assert!(names(ProxyProtocol::Http).contains(&"key_auth".to_string()));
    assert!(names(ProxyProtocol::Grpc).contains(&"grpc_method_router".to_string()));
    assert!(
        !cache
            .request_view("ferrum", "keyed", ProxyProtocol::Http)
            .capabilities()
            .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY),
        "a global gRPC-only policy must not refuse the route's plain HTTP"
    );
}

/// A gRPC-only authentication plugin the composed gRPC-Web view cannot run.
struct GrpcOnlyAuth;

#[async_trait::async_trait]
impl Plugin for GrpcOnlyAuth {
    fn name(&self) -> &str {
        "custom_grpc_auth"
    }

    fn is_auth_plugin(&self) -> bool {
        true
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        ferrum_edge::plugins::GRPC_ONLY_PROTOCOLS
    }
}

/// The composed gRPC-Web view keeps every HTTP plugin plus only
/// `grpc_method_router` and `grpc_deadline`. A gRPC-Web request declares gRPC
/// intent, so a gRPC-only admission instance that view cannot run marks it,
/// whether the route carries it or it is global (issue #6110). The native-gRPC
/// view, which runs it, is not marked.
#[test]
fn a_grpc_only_admission_plugin_the_grpc_web_view_cannot_run_marks_that_view() {
    let config = make_config(vec![make_proxy("scoped", "/scoped", vec![])], vec![]);
    let cache = PluginCache::new(&config).unwrap();
    let grpc_web_omits = |cache: &PluginCache| {
        cache
            .grpc_web_request_view("ferrum", "scoped")
            .capabilities()
            .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)
    };
    assert!(!grpc_web_omits(&cache));

    // Route-scoped: the route's own chain carries the plugin.
    let plugin: Arc<dyn Plugin> = Arc::new(GrpcOnlyAuth);
    ferrum_edge::_test_support::prepend_proxy_plugin_for_test(&cache, "ferrum", "scoped", plugin)
        .expect("inject the route-scoped plugin");
    assert!(grpc_web_omits(&cache));
    assert!(
        !cache
            .request_view("ferrum", "scoped", ProxyProtocol::Grpc)
            .capabilities()
            .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY),
        "the native-gRPC view runs the plugin"
    );

    // Global: the global gRPC-Web view is built from the global chain alone,
    // and every route's merged chain shares those instances.
    let marked = ferrum_edge::_test_support::grpc_web_view_omits_admission_policy_for_test;
    let globals: Vec<Arc<dyn Plugin>> = vec![Arc::new(GrpcOnlyAuth)];
    assert!(marked(&globals));
    // The native-gRPC policies the composed view runs never mark it.
    let native = make_config(
        vec![make_proxy("router", "/router", vec!["router"])],
        vec![make_plugin_config(
            "router",
            "grpc_method_router",
            PluginScope::Proxy,
            Some("router"),
            true,
        )],
    );
    let native_cache = PluginCache::new(&native).unwrap();
    let chain = native_cache.get_plugins_for_protocol("ferrum", "router", ProxyProtocol::Grpc);
    assert!(!marked(&chain));
}

/// The buffered H1/H2 response path relabels a native-gRPC response as
/// gRPC-Web only for the BUILT-IN translator. The view carries that as a
/// capability computed at cache build from the registered type, never from the
/// name a plugin reports (issue #6022).
#[test]
fn only_the_builtin_grpc_web_translator_marks_its_grpc_web_view() {
    let config = make_config(
        vec![
            make_proxy("translated", "/translated", vec!["grpc-web"]),
            make_proxy("spoof", "/spoof", vec![]),
        ],
        vec![make_plugin_config(
            "grpc-web",
            "grpc_web",
            PluginScope::Proxy,
            Some("translated"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let runs_builtin = |cache: &PluginCache, proxy: &str| {
        cache
            .grpc_web_request_view("ferrum", proxy)
            .capabilities()
            .has(PluginCapabilities::RUNS_BUILTIN_GRPC_WEB)
    };
    assert!(runs_builtin(&cache, "translated"));
    assert!(!runs_builtin(&cache, "spoof"));

    let plugin: Arc<dyn Plugin> = Arc::new(NameOnlyPlugin("grpc_web"));
    ferrum_edge::_test_support::prepend_proxy_plugin_for_test(&cache, "ferrum", "spoof", plugin)
        .expect("inject the custom plugin");
    assert!(
        cache
            .grpc_web_request_view("ferrum", "spoof")
            .plugins()
            .iter()
            .any(|plugin| plugin.name() == "grpc_web"),
        "the custom plugin reporting `grpc_web` is in the view"
    );
    assert!(
        !runs_builtin(&cache, "spoof"),
        "a custom plugin reporting `grpc_web` is not the built-in translator"
    );
}

fn plugin_client_with_ca(ca_path: &str) -> PluginHttpClient {
    use ferrum_edge::config::types::DEFAULT_NAMESPACE;
    use ferrum_edge::config::{BackendEgressPolicy, PoolConfig};
    use ferrum_edge::dns::{DnsCache, DnsConfig};

    PluginHttpClient::new(
        &PoolConfig::default(),
        DnsCache::new(DnsConfig::default()),
        1000,
        0,
        100,
        false,
        Some(ca_path),
        Arc::new(Vec::new()),
        DEFAULT_NAMESPACE,
        BackendEgressPolicy::unrestricted(),
        Arc::new(Vec::new()),
        0,
    )
}

async fn run_before_proxy_chain(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
) -> PluginResult {
    let mut headers = HashMap::new();
    for plugin in plugins {
        match plugin.before_proxy(ctx, &mut headers).await {
            PluginResult::Continue => {}
            reject => return reject,
        }
    }
    PluginResult::Continue
}

async fn run_request_received_chain(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
) -> PluginResult {
    for plugin in plugins {
        match plugin.on_request_received(ctx).await {
            PluginResult::Continue => {}
            reject => return reject,
        }
    }
    PluginResult::Continue
}

async fn run_after_proxy_chain(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
    response_headers: &mut HashMap<String, String>,
) -> PluginResult {
    for plugin in plugins {
        match plugin.after_proxy(ctx, 200, response_headers).await {
            PluginResult::Continue => {}
            reject => return reject,
        }
    }
    PluginResult::Continue
}

fn cors_config(
    id: &str,
    methods: &[&str],
    headers: &[&str],
    priority_override: Option<u16>,
    trigger: Option<PluginTrigger>,
) -> PluginConfig {
    let mut config = make_plugin_config_with_json(
        id,
        "cors",
        json!({
            "allowed_origins": ["https://trusted.example"],
            "allowed_methods": methods,
            "allowed_headers": headers
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    config.priority_override = priority_override;
    config.trigger = trigger;
    config
}

#[tokio::test]
async fn multiple_cors_instances_intersect_preflight_without_rejecting_actual_requests() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["permissive", "strict"])],
        vec![
            cors_config(
                "permissive",
                &["GET", "DELETE"],
                &["X-Shared", "Authorization"],
                None,
                None,
            ),
            cors_config("strict", &["GET"], &["X-Shared"], None, None),
        ],
    );
    let cache = PluginCache::new(&config).expect("composed CORS cache");
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    assert_eq!(
        plugins
            .iter()
            .map(|plugin| plugin.name())
            .collect::<Vec<_>>(),
        vec!["cors", "cors", "__cors_finalizer"]
    );
    let grpc_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Grpc);
    assert_eq!(
        grpc_plugins
            .iter()
            .map(|plugin| plugin.name())
            .collect::<Vec<_>>(),
        vec!["cors", "cors", "__cors_finalizer"],
        "the deferred chain must retain CORS gRPC-Web protocol support"
    );

    let mut method_conflict = RequestContext::new(
        "127.0.0.1".to_string(),
        "OPTIONS".to_string(),
        "/api".to_string(),
    );
    method_conflict.headers.extend(HashMap::from([
        ("origin".to_string(), "https://trusted.example".to_string()),
        (
            "access-control-request-method".to_string(),
            "DELETE".to_string(),
        ),
    ]));
    assert!(matches!(
        run_request_received_chain(&plugins, &mut method_conflict).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));

    let mut header_conflict = RequestContext::new(
        "127.0.0.1".to_string(),
        "OPTIONS".to_string(),
        "/api".to_string(),
    );
    header_conflict.headers.extend(HashMap::from([
        ("origin".to_string(), "https://trusted.example".to_string()),
        (
            "access-control-request-method".to_string(),
            "GET".to_string(),
        ),
        (
            "access-control-request-headers".to_string(),
            "Authorization".to_string(),
        ),
    ]));
    assert!(matches!(
        run_request_received_chain(&plugins, &mut header_conflict).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));

    let mut allowed = RequestContext::new(
        "127.0.0.1".to_string(),
        "OPTIONS".to_string(),
        "/api".to_string(),
    );
    allowed.headers.extend(HashMap::from([
        ("origin".to_string(), "https://trusted.example".to_string()),
        (
            "access-control-request-method".to_string(),
            "GET".to_string(),
        ),
        (
            "access-control-request-headers".to_string(),
            "X-Shared".to_string(),
        ),
    ]));
    match run_request_received_chain(&plugins, &mut allowed).await {
        PluginResult::Reject {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 204);
            assert_eq!(headers["access-control-allow-methods"], "GET");
            assert_eq!(headers["access-control-allow-headers"], "X-Shared");
        }
        other => panic!("intersected preflight must be answered once, got {other:?}"),
    }

    let mut actual = RequestContext::new(
        "127.0.0.1".to_string(),
        "DELETE".to_string(),
        "/api".to_string(),
    );
    actual
        .headers
        .insert("origin".to_string(), "https://trusted.example".to_string());
    assert!(matches!(
        run_request_received_chain(&plugins, &mut actual).await,
        PluginResult::Continue
    ));
    let mut actual_response_headers = HashMap::new();
    assert!(matches!(
        run_after_proxy_chain(&plugins, &mut actual, &mut actual_response_headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        actual_response_headers["access-control-allow-origin"],
        "https://trusted.example"
    );
    assert!(!actual_response_headers.contains_key("access-control-allow-methods"));
    assert!(!actual_response_headers.contains_key("access-control-allow-headers"));

    let mut actual_header = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    );
    actual_header.headers.extend(HashMap::from([
        ("origin".to_string(), "https://trusted.example".to_string()),
        ("authorization".to_string(), "Bearer test".to_string()),
    ]));
    assert!(matches!(
        run_request_received_chain(&plugins, &mut actual_header).await,
        PluginResult::Continue
    ));

    let reversed = make_config(
        vec![make_proxy("p1", "/api", vec!["strict", "permissive"])],
        vec![
            cors_config("strict", &["GET"], &["X-Shared"], None, None),
            cors_config(
                "permissive",
                &["GET", "DELETE"],
                &["X-Shared", "Authorization"],
                None,
                None,
            ),
        ],
    );
    cache
        .rebuild(&reversed)
        .expect("rebuild reversed CORS cache");
    let reversed_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let mut reversed_delete = RequestContext::new(
        "127.0.0.1".to_string(),
        "OPTIONS".to_string(),
        "/api".to_string(),
    );
    reversed_delete.headers.extend(HashMap::from([
        ("origin".to_string(), "https://trusted.example".to_string()),
        (
            "access-control-request-method".to_string(),
            "DELETE".to_string(),
        ),
    ]));
    assert!(matches!(
        run_request_received_chain(&reversed_plugins, &mut reversed_delete).await,
        PluginResult::Reject {
            status_code: 403,
            ..
        }
    ));

    let three = make_config(
        vec![make_proxy("p1", "/api", vec!["wide", "middle", "narrow"])],
        vec![
            cors_config("wide", &["GET", "POST"], &["X-A", "X-B"], None, None),
            cors_config("middle", &["GET", "POST"], &["X-B"], None, None),
            cors_config("narrow", &["GET"], &["X-B"], None, None),
        ],
    );
    let three_cache = PluginCache::new(&three).expect("three-instance CORS cache");
    assert_eq!(
        three_cache
            .get_plugins("ferrum", "p1")
            .iter()
            .map(|plugin| plugin.name())
            .collect::<Vec<_>>(),
        vec!["cors", "cors", "cors", "__cors_finalizer"]
    );

    for ids in [vec!["origin-a", "origin-b"], vec!["origin-b", "origin-a"]] {
        let mut origin_a = cors_config("origin-a", &["GET"], &["X-Test"], None, None);
        origin_a.config["allowed_origins"] = json!(["https://a.example"]);
        let mut origin_b = cors_config("origin-b", &["GET"], &["X-Test"], None, None);
        origin_b.config["allowed_origins"] = json!(["https://b.example"]);
        let disjoint = make_config(
            vec![make_proxy("p1", "/api", ids)],
            vec![origin_a, origin_b],
        );
        let disjoint_cache = PluginCache::new(&disjoint).expect("disjoint CORS cache");
        let disjoint_plugins = disjoint_cache.get_plugins("ferrum", "p1");
        let mut request = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/api".to_string(),
        );
        request
            .headers
            .insert("origin".to_string(), "https://a.example".to_string());
        assert!(matches!(
            run_request_received_chain(&disjoint_plugins, &mut request).await,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ));
    }
}

#[tokio::test]
async fn mixed_native_and_istio_empty_lists_apply_only_to_preflight() {
    let mut native = cors_config("native", &["GET"], &["Authorization"], None, None);
    native.config["exposed_headers"] = json!(["X-Shared", "X-Native"]);
    native.config["allow_credentials"] = json!(true);
    let mut istio = cors_config("istio", &[], &[], None, None);
    istio.config["exposed_headers"] = json!(["X-Shared"]);
    istio.config["unmatched_preflights"] = json!("forward");

    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["native", "istio"])],
        vec![native, istio],
    );
    let cache = PluginCache::new(&config).expect("mixed native/Istio CORS cache");

    for protocol in [ProxyProtocol::Http, ProxyProtocol::Grpc] {
        let plugins = cache.get_plugins_for_protocol("ferrum", "p1", protocol);
        let mut actual = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/api".to_string(),
        );
        actual.headers.extend(HashMap::from([
            ("origin".to_string(), "https://trusted.example".to_string()),
            ("authorization".to_string(), "Bearer test".to_string()),
        ]));
        assert!(matches!(
            run_request_received_chain(&plugins, &mut actual).await,
            PluginResult::Continue
        ));

        let mut response_headers = HashMap::new();
        assert!(matches!(
            run_after_proxy_chain(&plugins, &mut actual, &mut response_headers).await,
            PluginResult::Continue
        ));
        assert_eq!(
            response_headers["access-control-allow-origin"],
            "https://trusted.example"
        );
        assert_eq!(
            response_headers["access-control-expose-headers"],
            "X-Shared"
        );
        assert!(!response_headers.contains_key("access-control-allow-credentials"));
        assert!(!response_headers.contains_key("access-control-allow-methods"));
        assert!(!response_headers.contains_key("access-control-allow-headers"));

        let mut preflight = RequestContext::new(
            "127.0.0.1".to_string(),
            "OPTIONS".to_string(),
            "/api".to_string(),
        );
        preflight.headers.extend(HashMap::from([
            ("origin".to_string(), "https://trusted.example".to_string()),
            (
                "access-control-request-method".to_string(),
                "GET".to_string(),
            ),
            (
                "access-control-request-headers".to_string(),
                "Authorization".to_string(),
            ),
        ]));
        assert!(matches!(
            run_request_received_chain(&plugins, &mut preflight).await,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ));
    }
}

#[test]
fn multiple_cors_instances_must_remain_contiguous() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["cors-a", "ip", "cors-b"])],
        vec![
            cors_config("cors-a", &["GET"], &["X-Test"], Some(100), None),
            make_plugin_config_with_priority(
                "ip",
                "ip_restriction",
                PluginScope::Proxy,
                Some("p1"),
                true,
                Some(150),
                None,
            ),
            cors_config("cors-b", &["GET"], &["X-Test"], Some(200), None),
        ],
    );
    let err = PluginCache::new(&config)
        .err()
        .expect("interleaved CORS instances must fail cache construction");
    assert!(
        err.contains("cors instances must remain contiguous"),
        "got: {err}"
    );
}

#[test]
fn stream_only_interloper_is_ignored_by_cors_contiguity_on_full_rebuild() {
    // A WebSocket-only plugin is attachable to an HTTP proxy but runs in no
    // HTTP/gRPC chain. (`udp_rate_limiting` used to play this role; a
    // proxy-scoped attachment of it to an HTTP proxy is now refused.)
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["cors-a", "udp", "cors-b"])],
        vec![
            cors_config("cors-a", &["GET"], &["X-Test"], Some(100), None),
            make_plugin_config_with_priority(
                "udp",
                "ws_rate_limiting",
                PluginScope::Proxy,
                Some("p1"),
                true,
                Some(150),
                None,
            ),
            cors_config("cors-b", &["GET"], &["X-Test"], Some(200), None),
        ],
    );
    let cache = PluginCache::new(&config).expect("stream-only CORS interloper is valid");

    for protocol in [ProxyProtocol::Http, ProxyProtocol::Grpc] {
        assert_eq!(
            cache
                .get_plugins_for_protocol("ferrum", "p1", protocol)
                .iter()
                .map(|plugin| plugin.name())
                .collect::<Vec<_>>(),
            vec!["cors", "cors", "__cors_finalizer"]
        );
    }
    assert!(
        cache
            .get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::WebSocket)
            .iter()
            .any(|plugin| plugin.name() == "ws_rate_limiting")
    );
}

#[test]
fn cors_delta_reload_ignores_stream_interloper_and_rejects_http_interloper() {
    let initial = make_config(
        vec![make_proxy("p1", "/api", vec!["cors-a", "udp"])],
        vec![
            cors_config("cors-a", &["GET"], &["X-Test"], Some(100), None),
            make_plugin_config_with_priority(
                "udp",
                "ws_rate_limiting",
                PluginScope::Proxy,
                Some("p1"),
                true,
                Some(150),
                None,
            ),
        ],
    );
    let cache = PluginCache::new(&initial).expect("initial cache");
    let stream_interleaved = make_config(
        vec![make_proxy("p1", "/api", vec!["cors-a", "udp", "cors-b"])],
        vec![
            cors_config("cors-a", &["GET"], &["X-Test"], Some(100), None),
            make_plugin_config_with_priority(
                "udp",
                "ws_rate_limiting",
                PluginScope::Proxy,
                Some("p1"),
                true,
                Some(150),
                None,
            ),
            cors_config("cors-b", &["GET"], &["X-Test"], Some(200), None),
        ],
    );
    let stream_delta = ConfigDelta::compute(&initial, &stream_interleaved);
    let stream_proxy_ids =
        stream_delta.proxy_ids_needing_plugin_rebuild(&initial, &stream_interleaved);
    cache
        .apply_delta(
            &stream_interleaved,
            &stream_proxy_ids,
            &stream_delta.removed_proxy_ids,
            stream_delta.global_plugin_configs_changed,
        )
        .expect("delta reload must ignore stream-only interloper");
    let last_good = cache.get_plugins("ferrum", "p1");
    assert_eq!(
        last_good
            .iter()
            .map(|plugin| plugin.name())
            .collect::<Vec<_>>(),
        vec!["cors", "ws_rate_limiting", "cors", "__cors_finalizer"]
    );

    let http_interleaved = make_config(
        vec![make_proxy("p1", "/api", vec!["cors-a", "ip", "cors-b"])],
        vec![
            cors_config("cors-a", &["GET"], &["X-Test"], Some(100), None),
            make_plugin_config_with_priority(
                "ip",
                "ip_restriction",
                PluginScope::Proxy,
                Some("p1"),
                true,
                Some(150),
                None,
            ),
            cors_config("cors-b", &["GET"], &["X-Test"], Some(200), None),
        ],
    );
    let http_delta = ConfigDelta::compute(&stream_interleaved, &http_interleaved);
    let http_proxy_ids =
        http_delta.proxy_ids_needing_plugin_rebuild(&stream_interleaved, &http_interleaved);
    let err = cache
        .apply_delta(
            &http_interleaved,
            &http_proxy_ids,
            &http_delta.removed_proxy_ids,
            http_delta.global_plugin_configs_changed,
        )
        .expect_err("HTTP-overlapping interloper must reject delta reload");
    assert!(
        err.contains("cors instances must remain contiguous in HTTP/gRPC chains"),
        "got: {err}"
    );
    let after_reject = cache.get_plugins("ferrum", "p1");
    assert_eq!(after_reject.len(), last_good.len());
    assert!(Arc::ptr_eq(&after_reject[0], &last_good[0]));
}

#[test]
fn rejected_cors_reload_retains_the_last_good_snapshot() {
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec!["cors-wide", "cors-narrow"])],
        vec![
            cors_config("cors-wide", &["GET", "DELETE"], &["X-Test"], None, None),
            cors_config("cors-narrow", &["GET"], &["X-Test"], None, None),
        ],
    );
    let cache = PluginCache::new(&valid).expect("initial CORS cache");
    let before = cache.get_plugins("ferrum", "p1");

    let mut invalid = valid.clone();
    invalid.plugin_configs[0].config = json!({"origins": ["*"]});
    invalid.plugin_configs[0].updated_at = UtcTimestamp::now();
    assert!(cache.rebuild(&invalid).is_err());

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), before.len());
    assert!(Arc::ptr_eq(&after[0], &before[0]));
}

#[test]
fn cors_delta_reload_installs_and_removes_the_aggregate_boundary() {
    let initial = make_config(
        vec![make_proxy("p1", "/api", vec!["cors-wide"])],
        vec![cors_config(
            "cors-wide",
            &["GET", "DELETE"],
            &["X-Test"],
            None,
            None,
        )],
    );
    let cache = PluginCache::new(&initial).expect("initial single-CORS cache");
    assert_eq!(
        cache
            .get_plugins("ferrum", "p1")
            .iter()
            .map(|plugin| plugin.name())
            .collect::<Vec<_>>(),
        vec!["cors"]
    );

    let composed = make_config(
        vec![make_proxy("p1", "/api", vec!["cors-wide", "cors-narrow"])],
        vec![
            cors_config("cors-wide", &["GET", "DELETE"], &["X-Test"], None, None),
            cors_config("cors-narrow", &["GET"], &["X-Test"], None, None),
        ],
    );
    let composed_delta = ConfigDelta::compute(&initial, &composed);
    let composed_proxy_ids = composed_delta.proxy_ids_needing_plugin_rebuild(&initial, &composed);
    cache
        .apply_delta(
            &composed,
            &composed_proxy_ids,
            &composed_delta.removed_proxy_ids,
            composed_delta.global_plugin_configs_changed,
        )
        .expect("install composed CORS chain through delta reload");
    for protocol in [ProxyProtocol::Http, ProxyProtocol::Grpc] {
        assert_eq!(
            cache
                .get_plugins_for_protocol("ferrum", "p1", protocol)
                .iter()
                .map(|plugin| plugin.name())
                .collect::<Vec<_>>(),
            vec!["cors", "cors", "__cors_finalizer"]
        );
    }

    let reduced = make_config(
        vec![make_proxy("p1", "/api", vec!["cors-narrow"])],
        vec![cors_config(
            "cors-narrow",
            &["GET"],
            &["X-Test"],
            None,
            None,
        )],
    );
    let reduced_delta = ConfigDelta::compute(&composed, &reduced);
    let reduced_proxy_ids = reduced_delta.proxy_ids_needing_plugin_rebuild(&composed, &reduced);
    cache
        .apply_delta(
            &reduced,
            &reduced_proxy_ids,
            &reduced_delta.removed_proxy_ids,
            reduced_delta.global_plugin_configs_changed,
        )
        .expect("remove composed CORS boundary through delta reload");
    for protocol in [ProxyProtocol::Http, ProxyProtocol::Grpc] {
        assert_eq!(
            cache
                .get_plugins_for_protocol("ferrum", "p1", protocol)
                .iter()
                .map(|plugin| plugin.name())
                .collect::<Vec<_>>(),
            vec!["cors"],
            "a stale deferred wrapper/finalizer must not survive the reload"
        );
    }
}

#[tokio::test]
async fn mesh_route_dispatch_reject_unmatched_is_aggregated_across_instances() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["get-route", "post-route"])],
        vec![
            make_plugin_config_with_json(
                "get-route",
                "mesh_route_dispatch",
                json!({
                    "rules": [{
                        "match": {"methods": ["GET"]},
                        "destination": {"upstream_id": "get-backend"}
                    }],
                    "reject_unmatched": true
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "post-route",
                "mesh_route_dispatch",
                json!({
                    "rules": [{
                        "match": {"methods": ["POST"]},
                        "destination": {"upstream_id": "post-backend"}
                    }],
                    "reject_unmatched": true
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("plugin cache");
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);

    for (method, expected_upstream) in [("GET", "get-backend"), ("POST", "post-backend")] {
        let mut request = RequestContext::new(
            "127.0.0.1".to_string(),
            method.to_string(),
            "/api".to_string(),
        );
        let result = run_before_proxy_chain(&plugins, &mut request).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "{method} must survive the other instance's local miss, got {result:?}"
        );
        assert_eq!(
            request.route_override_upstream_id.as_deref(),
            Some(expected_upstream)
        );
    }

    let mut unmatched = RequestContext::new(
        "127.0.0.1".to_string(),
        "DELETE".to_string(),
        "/api".to_string(),
    );
    match run_before_proxy_chain(&plugins, &mut unmatched).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 404),
        other => panic!("an aggregate miss must fail closed, got {other:?}"),
    }

    let mut earlier_override = RequestContext::new(
        "127.0.0.1".to_string(),
        "DELETE".to_string(),
        "/api".to_string(),
    );
    earlier_override.route_override_upstream_id = Some("mcp-selected".to_string());
    let result = run_before_proxy_chain(&plugins, &mut earlier_override).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "an earlier successful route override must survive aggregate local misses"
    );
    assert_eq!(
        earlier_override.route_override_upstream_id.as_deref(),
        Some("mcp-selected")
    );
}

#[test]
fn mesh_route_dispatch_rejects_priority_interleaving_before_fail_closed_finalization() {
    let first_route = make_plugin_config_with_json(
        "first-route",
        "mesh_route_dispatch",
        json!({
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {"upstream_id": "get-backend"}
            }],
            "reject_unmatched": true
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let mut second_route = make_plugin_config_with_json(
        "second-route",
        "mesh_route_dispatch",
        json!({
            "rules": [{
                "match": {"methods": ["POST"]},
                "destination": {"upstream_id": "post-backend"}
            }],
            "reject_unmatched": true
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    second_route.priority_override = Some(3040);
    let response_mock = make_plugin_config_with_json(
        "mock",
        "response_mock",
        json!({
            "rules": [{"path": "/api", "status_code": 200, "body": "mocked"}]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["first-route", "mock", "second-route"],
        )],
        vec![first_route, response_mock, second_route],
    );

    let error = match PluginCache::new(&config) {
        Ok(_) => panic!("an interleaved short-circuit plugin must reject cache construction"),
        Err(error) => error,
    };
    assert!(error.contains("must remain contiguous"), "got: {error}");
    assert!(error.contains("priority overrides"), "got: {error}");
    assert!(error.contains("HTTP-family"), "got: {error}");
}

#[test]
fn mesh_route_dispatch_ignores_non_http_interleaving_when_finalizing() {
    let first_route = make_plugin_config_with_json(
        "first-route",
        "mesh_route_dispatch",
        json!({
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {"upstream_id": "get-backend"}
            }],
            "reject_unmatched": true
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let mut tcp_only = make_plugin_config(
        "tcp-throttle",
        "tcp_connection_throttle",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    tcp_only.priority_override = Some(3030);
    let mut second_route = make_plugin_config_with_json(
        "second-route",
        "mesh_route_dispatch",
        json!({
            "rules": [{
                "match": {"methods": ["POST"]},
                "destination": {"upstream_id": "post-backend"}
            }],
            "reject_unmatched": true
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    second_route.priority_override = Some(3040);
    let config = make_config(
        vec![make_tcp_proxy(
            "p1",
            vec!["first-route", "tcp-throttle", "second-route"],
        )],
        vec![first_route, tcp_only, second_route],
    );

    let cache = PluginCache::new(&config)
        .expect("TCP-only plugins do not interleave the HTTP-family execution chain");
    let http_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let http_names: Vec<_> = http_plugins.iter().map(|plugin| plugin.name()).collect();
    assert_eq!(
        http_names,
        [
            "mesh_route_dispatch",
            "mesh_route_dispatch",
            "__mesh_route_dispatch_finalizer"
        ]
    );

    let tcp_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let tcp_names: Vec<_> = tcp_plugins.iter().map(|plugin| plugin.name()).collect();
    assert_eq!(tcp_names, ["tcp_connection_throttle"]);
}

#[test]
fn custom_plugins_named_like_cache_finalizers_survive_cleanup() {
    let mut plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(NameOnlyPlugin("__cors_finalizer")),
        Arc::new(NameOnlyPlugin("__mesh_route_dispatch_finalizer")),
    ];

    ferrum_edge::_test_support::install_plugin_finalizers_for_test(&mut plugins)
        .expect("custom sentinel names do not create finalizer conflicts");

    let names: Vec<_> = plugins.iter().map(|plugin| plugin.name()).collect();
    assert_eq!(
        names,
        ["__cors_finalizer", "__mesh_route_dispatch_finalizer"]
    );
    assert!(
        plugins
            .iter()
            .all(|plugin| !ferrum_edge::plugins::is_builtin_plugin(plugin.as_ref()))
    );
}

/// Cache-internal finalizers are proven response-body non-producers whose
/// names are absent from the public built-in inventory. They must declare
/// `Never` on the live `Plugin` so the shared producer gate does not refuse
/// them as `Undeclared` (GHSA-pwcm-6rh8-f2gh / Gateway HTTPRoute 503s).
#[tokio::test]
async fn cache_internal_finalizers_declare_response_body_never() {
    let mesh_config = make_config(
        vec![make_proxy("p1", "/api", vec!["get-route", "post-route"])],
        vec![
            make_plugin_config_with_json(
                "get-route",
                "mesh_route_dispatch",
                json!({
                    "rules": [{
                        "match": {"methods": ["GET"]},
                        "destination": {"upstream_id": "get-backend"}
                    }],
                    "reject_unmatched": true
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "post-route",
                "mesh_route_dispatch",
                json!({
                    "rules": [{
                        "match": {"methods": ["POST"]},
                        "destination": {"upstream_id": "post-backend"}
                    }],
                    "reject_unmatched": true
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let mesh_cache = PluginCache::new(&mesh_config).expect("mesh route chain");
    let mesh_plugins = mesh_cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let mesh_finalizer = mesh_plugins
        .iter()
        .find(|plugin| plugin.name() == "__mesh_route_dispatch_finalizer")
        .expect("mesh route chain installs the dispatch finalizer");
    assert_eq!(
        mesh_finalizer.response_body_production(),
        ResponseBodyProduction::Never,
        "mesh-route finalizer must not resolve through the public inventory default"
    );
    assert_eq!(
        admit_response_body_producer_for_test(mesh_finalizer.response_body_production(), None),
        None,
        "a Never finalizer is admitted without a transform window"
    );
    let headers = HashMap::new();
    assert!(
        mesh_finalizer
            .normalize_response_body_with_context(
                &mut RequestContext::new("127.0.0.1".into(), "GET".into(), "/api".into()),
                200,
                br#"{"a":1}"#,
                Some("application/json"),
                &headers,
            )
            .await
            .is_none(),
        "Never must stay truthful: normalize returns None"
    );
    assert!(
        mesh_finalizer
            .transform_response_body(br#"{"a":1}"#, Some("application/json"), &headers)
            .await
            .is_none(),
        "Never must stay truthful: transform returns None"
    );

    let cors_config = make_config(
        vec![make_proxy("p1", "/api", vec!["permissive", "strict"])],
        vec![
            cors_config(
                "permissive",
                &["GET", "DELETE"],
                &["X-Shared", "Authorization"],
                None,
                None,
            ),
            cors_config("strict", &["GET"], &["X-Shared"], None, None),
        ],
    );
    let cors_cache = PluginCache::new(&cors_config).expect("composed CORS chain");
    let cors_plugins = cors_cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let cors_finalizer = cors_plugins
        .iter()
        .find(|plugin| plugin.name() == "__cors_finalizer")
        .expect("composed CORS installs the cors finalizer");
    assert_eq!(
        cors_finalizer.response_body_production(),
        ResponseBodyProduction::Never,
        "cors finalizer must not resolve through the public inventory default"
    );
    assert_eq!(
        admit_response_body_producer_for_test(cors_finalizer.response_body_production(), None),
        None,
        "a Never finalizer is admitted without a transform window"
    );
    assert!(
        cors_finalizer
            .normalize_response_body_with_context(
                &mut RequestContext::new("127.0.0.1".into(), "GET".into(), "/api".into()),
                200,
                br#"{"a":1}"#,
                Some("application/json"),
                &headers,
            )
            .await
            .is_none(),
        "Never must stay truthful: normalize returns None"
    );
    assert!(
        cors_finalizer
            .transform_response_body(br#"{"a":1}"#, Some("application/json"), &headers)
            .await
            .is_none(),
        "Never must stay truthful: transform returns None"
    );

    // Out-of-tree / unknown names remain fail-closed: reserve + refuse.
    assert_eq!(
        declared_response_body_production("__custom_out_of_tree_plugin__"),
        ResponseBodyProduction::Undeclared
    );
    assert_eq!(
        admit_response_body_producer_for_test(ResponseBodyProduction::Undeclared, None),
        Some(PRODUCER_REFUSED_UNDECLARED_CONTRACT)
    );
}

fn plugin_ptr_by_name(plugins: &[Arc<dyn Plugin>], name: &str) -> usize {
    let plugin = plugins
        .iter()
        .find(|plugin| plugin.name() == name)
        .unwrap_or_else(|| panic!("expected plugin named {name}"));
    Arc::as_ptr(plugin) as *const () as usize
}

// ---- Plugin caching correctness ----

#[test]
fn test_global_plugins_returned_for_all_proxies() {
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![make_plugin_config(
            "g1",
            "stdout_logging",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let p1_plugins = cache.get_plugins("ferrum", "p1");
    let p2_plugins = cache.get_plugins("ferrum", "p2");

    assert_eq!(p1_plugins.len(), 1);
    assert_eq!(p1_plugins[0].name(), "stdout_logging");
    assert_eq!(p2_plugins.len(), 1);
    assert_eq!(p2_plugins[0].name(), "stdout_logging");
}

#[test]
#[serial_test::serial(prometheus_global_registry)]
fn test_prometheus_metrics_requires_global_and_unique_registry_owner() {
    let scoped = make_config(
        vec![make_proxy("p1", "/api", vec!["prometheus"])],
        vec![make_plugin_config(
            "prometheus",
            "prometheus_metrics",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let scoped_error = PluginCache::new(&scoped)
        .err()
        .expect("plugin cache must reject a scoped registry owner");
    assert!(scoped_error.contains("must have scope `global`"));

    let duplicate = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![
            make_plugin_config(
                "prometheus-a",
                "prometheus_metrics",
                PluginScope::Global,
                None,
                true,
            ),
            make_plugin_config(
                "prometheus-b",
                "prometheus_metrics",
                PluginScope::Global,
                None,
                true,
            ),
        ],
    );
    let duplicate_error = PluginCache::new(&duplicate)
        .err()
        .expect("plugin cache must reject competing registry owners");
    assert!(duplicate_error.contains("at most one enabled global instance"));
}

#[test]
fn test_api_chargeback_rejects_duplicate_proxy_scoped_instances() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["charge-a", "charge-b"])],
        vec![
            make_plugin_config(
                "charge-a",
                "api_chargeback",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "charge-b",
                "api_chargeback",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let error = PluginCache::new(&config)
        .err()
        .expect("two proxy-scoped chargeback instances must be rejected");
    assert!(
        error.contains("at most one effective instance per proxy"),
        "unexpected error: {error}"
    );
    assert!(error.contains("charge-a") && error.contains("charge-b"));
}

#[test]
fn test_api_chargeback_rejects_duplicate_global_instances_without_proxies() {
    let config = make_config(
        vec![],
        vec![
            make_plugin_config(
                "charge-global-a",
                "api_chargeback",
                PluginScope::Global,
                None,
                true,
            ),
            make_plugin_config(
                "charge-global-b",
                "api_chargeback",
                PluginScope::Global,
                None,
                true,
            ),
        ],
    );
    let error = PluginCache::new(&config)
        .err()
        .expect("two process-global chargeback instances must be rejected");
    assert!(
        error.contains("at most one enabled global instance"),
        "unexpected error: {error}"
    );
    assert!(error.contains("charge-global-a") && error.contains("charge-global-b"));
}

#[test]
fn test_api_chargeback_rejects_duplicate_proxy_group_instances() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["group-a", "group-b"])],
        vec![
            make_plugin_config(
                "group-a",
                "api_chargeback",
                PluginScope::ProxyGroup,
                None,
                true,
            ),
            make_plugin_config(
                "group-b",
                "api_chargeback",
                PluginScope::ProxyGroup,
                None,
                true,
            ),
        ],
    );
    let error = PluginCache::new(&config)
        .err()
        .expect("two proxy-group chargeback instances must be rejected");
    assert!(
        error.contains("at most one effective instance per proxy"),
        "unexpected error: {error}"
    );
    assert!(error.contains("group-a") && error.contains("group-b"));
}

fn workload_metrics_family_set_overrides(metric: &str, count: usize) -> serde_json::Value {
    // Each max-length set encodes to 264 plan bytes (`s0,256:` + 256 + `;`).
    // 62 entries plus the `m0;` family header stay under the 16384-byte
    // single-instance ceiling; two different-family instances at that size
    // exceed the composed effective-chain budget.
    let overrides: Vec<_> = (0..count)
        .map(|_| {
            json!({
                "metric": metric,
                "name": "source_workload",
                "operation": {"type": "set", "value": "x".repeat(256)}
            })
        })
        .collect();
    json!({ "metrics": { "tag_overrides": overrides } })
}

#[test]
fn test_workload_metrics_effective_plan_budget_rejects_multi_family_over_cap() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["wm-count", "wm-duration"])],
        vec![
            make_plugin_config_with_json(
                "wm-count",
                "workload_metrics",
                workload_metrics_family_set_overrides("REQUEST_COUNT", 62),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "wm-duration",
                "workload_metrics",
                workload_metrics_family_set_overrides("REQUEST_DURATION", 62),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let error = PluginCache::new(&config)
        .err()
        .expect("composed different-family plans above 16384 must fail closed");
    assert!(
        error.contains("proxy_id=\"p1\""),
        "diagnostic must identify the proxy without echoing plans: {error}"
    );
    assert!(
        error.contains("exceed 16384 encoded bytes across surviving families"),
        "unexpected error: {error}"
    );
    assert!(
        !error.contains("xxxx"),
        "diagnostic must not echo plan/value bytes: {error}"
    );
}

#[test]
fn test_workload_metrics_effective_plan_budget_measures_same_family_as_replacement() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["wm-first", "wm-second"])],
        vec![
            make_plugin_config_with_json(
                "wm-first",
                "workload_metrics",
                workload_metrics_family_set_overrides("REQUEST_COUNT", 62),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "wm-second",
                "workload_metrics",
                workload_metrics_family_set_overrides("REQUEST_COUNT", 62),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
        .expect("valid multi-instance metric plan must pass admission");
    let cache = PluginCache::new(&config)
        .expect("same-family later replacement must be measured as replacement, not addition");
    assert_eq!(
        cache
            .get_plugins("ferrum", "p1")
            .iter()
            .filter(|plugin| plugin.name() == "workload_metrics")
            .count(),
        2
    );
}

#[test]
fn test_workload_metrics_effective_plan_budget_retains_earlier_plan_when_trigger_can_skip() {
    let mut earlier = make_plugin_config_with_json(
        "wm-earlier",
        "workload_metrics",
        workload_metrics_family_set_overrides("REQUEST_COUNT", 62),
        PluginScope::Proxy,
        Some("p1"),
    );
    earlier.priority_override = Some(9359);

    let mut conditional_replacement = make_plugin_config_with_json(
        "wm-conditional",
        "workload_metrics",
        workload_metrics_family_set_overrides("REQUEST_COUNT", 1),
        PluginScope::Proxy,
        Some("p1"),
    );
    conditional_replacement.priority_override = Some(9360);
    conditional_replacement.trigger = Some(
        serde_json::from_value(json!({
            "when": {"match": {"method": ["POST"]}}
        }))
        .expect("valid method trigger"),
    );

    let mut other_family = make_plugin_config_with_json(
        "wm-duration",
        "workload_metrics",
        workload_metrics_family_set_overrides("REQUEST_DURATION", 1),
        PluginScope::Proxy,
        Some("p1"),
    );
    other_family.priority_override = Some(9361);

    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["wm-earlier", "wm-conditional", "wm-duration"],
        )],
        vec![earlier, conditional_replacement, other_family],
    );
    let admission =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
            .expect_err("a skipped replacement must preserve the earlier plan at admission");
    assert!(admission.contains("exceed 16384 encoded bytes across surviving families"));
    let error = PluginCache::new(&config)
        .err()
        .expect("a skipped replacement can leave the larger earlier plan effective");
    assert!(
        error.contains("exceed 16384 encoded bytes across surviving families"),
        "unexpected error: {error}"
    );
}

#[test]
fn test_workload_metrics_effective_plan_budget_admits_within_budget_chain() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["wm-count", "wm-duration"])],
        vec![
            make_plugin_config_with_json(
                "wm-count",
                "workload_metrics",
                workload_metrics_family_set_overrides("REQUEST_COUNT", 10),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "wm-duration",
                "workload_metrics",
                workload_metrics_family_set_overrides("REQUEST_DURATION", 10),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
        .expect("valid multi-instance metric plan must pass admission");
    let cache = PluginCache::new(&config)
        .expect("within-budget multi-instance different-family chain must remain valid");
    assert_eq!(
        cache
            .get_plugins("ferrum", "p1")
            .iter()
            .filter(|plugin| plugin.name() == "workload_metrics")
            .count(),
        2
    );
}

#[test]
fn test_api_chargeback_rejects_mixed_proxy_and_proxy_group_instances() {
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["charge-proxy", "charge-group"],
        )],
        vec![
            make_plugin_config(
                "charge-proxy",
                "api_chargeback",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "charge-group",
                "api_chargeback",
                PluginScope::ProxyGroup,
                None,
                true,
            ),
        ],
    );
    let error = PluginCache::new(&config)
        .err()
        .expect("mixed scoped chargeback instances must be rejected");
    assert!(
        error.contains("at most one effective instance per proxy"),
        "unexpected error: {error}"
    );
}

#[test]
fn test_api_chargeback_rejects_conflicting_shared_tunables_across_proxies() {
    let mut owner = make_plugin_config(
        "charge-owner",
        "api_chargeback",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    owner.config = json!({
        "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
        "render_cache_ttl_seconds": 5,
        "cleanup_interval_seconds": 0
    });
    let mut sibling = make_plugin_config(
        "charge-sibling",
        "api_chargeback",
        PluginScope::Proxy,
        Some("p2"),
        true,
    );
    sibling.config = json!({
        "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.02}],
        "currency": "EUR",
        "render_cache_ttl_seconds": 30,
        "cleanup_interval_seconds": 0
    });
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["charge-owner"]),
            make_proxy("p2", "/web", vec!["charge-sibling"]),
        ],
        vec![owner, sibling],
    );
    let error = PluginCache::new(&config)
        .err()
        .expect("disagreeing shared tunables must be rejected");
    assert!(
        error.contains("shared render/cleanup tunables must match"),
        "unexpected error: {error}"
    );
    assert!(error.contains("charge-owner") && error.contains("charge-sibling"));
}

#[test]
fn test_api_chargeback_allows_one_instance_per_proxy_with_mixed_currency() {
    let mut usd = make_plugin_config(
        "charge-usd",
        "api_chargeback",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    usd.config = json!({
        "currency": "USD",
        "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.01}],
        "cleanup_interval_seconds": 0
    });
    let mut eur = make_plugin_config(
        "charge-eur",
        "api_chargeback",
        PluginScope::Proxy,
        Some("p2"),
        true,
    );
    eur.config = json!({
        "currency": "EUR",
        "pricing_tiers": [{"status_codes": [200], "price_per_call": 0.02}],
        "cleanup_interval_seconds": 0
    });
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["charge-usd"]),
            make_proxy("p2", "/web", vec!["charge-eur"]),
        ],
        vec![usd, eur],
    );
    let cache = PluginCache::new(&config).expect("one chargeback per proxy is valid");
    assert_eq!(
        cache
            .get_plugins("ferrum", "p1")
            .iter()
            .filter(|plugin| plugin.name() == "api_chargeback")
            .count(),
        1
    );
    assert_eq!(
        cache
            .get_plugins("ferrum", "p2")
            .iter()
            .filter(|plugin| plugin.name() == "api_chargeback")
            .count(),
        1
    );
}

#[test]
#[serial_test::serial(prometheus_global_registry)]
fn test_single_prometheus_metrics_instance_is_shared_once_across_protocols() {
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![make_plugin_config(
            "prometheus",
            "prometheus_metrics",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config).expect("one global registry owner is valid");
    let p1_http = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let p1_tcp = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let p2_http = cache.get_plugins_for_protocol("ferrum", "p2", ProxyProtocol::Http);

    assert_eq!(
        p1_http
            .iter()
            .filter(|plugin| plugin.name() == "prometheus_metrics")
            .count(),
        1
    );
    assert_eq!(
        p1_tcp
            .iter()
            .filter(|plugin| plugin.name() == "prometheus_metrics")
            .count(),
        1
    );
    assert_eq!(
        p2_http
            .iter()
            .filter(|plugin| plugin.name() == "prometheus_metrics")
            .count(),
        1
    );
    let p1_http_prometheus = p1_http
        .iter()
        .find(|plugin| plugin.name() == "prometheus_metrics")
        .expect("HTTP plugin");
    let p1_tcp_prometheus = p1_tcp
        .iter()
        .find(|plugin| plugin.name() == "prometheus_metrics")
        .expect("TCP plugin");
    let p2_http_prometheus = p2_http
        .iter()
        .find(|plugin| plugin.name() == "prometheus_metrics")
        .expect("second proxy HTTP plugin");
    assert!(Arc::ptr_eq(p1_http_prometheus, p1_tcp_prometheus));
    assert!(Arc::ptr_eq(p1_http_prometheus, p2_http_prometheus));
}

#[test]
fn test_proxy_scoped_plugins_override_globals_of_same_name() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
            make_plugin_config(
                "ps1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    let plugins = cache.get_plugins("ferrum", "p1");
    // Should have 1 plugin (proxy-scoped replaces global of same name)
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "stdout_logging");
}

#[test]
fn istio_route_transform_consumers_preserve_same_name_global_rules() {
    for (plugin_name, id_prefix) in [
        ("request_transformer", "istio-vs-req-xform-"),
        ("response_transformer", "istio-vs-resp-xform-"),
    ] {
        let auto_id = format!("{id_prefix}p1");
        let config = make_config(
            vec![make_proxy("p1", "/api", vec![auto_id.as_str()])],
            vec![
                make_plugin_config_with_json(
                    "global-transform",
                    plugin_name,
                    minimal_plugin_config(plugin_name),
                    PluginScope::Global,
                    None,
                ),
                make_plugin_config_with_json(
                    &auto_id,
                    plugin_name,
                    json!({"rules": [], "apply_route_overrides": true}),
                    PluginScope::Proxy,
                    Some("p1"),
                ),
            ],
        );
        let cache = PluginCache::new(&config).expect("additive route transform consumers");
        let plugins = cache.get_plugins("ferrum", "p1");
        assert_eq!(
            plugins
                .iter()
                .filter(|plugin| plugin.name() == plugin_name)
                .count(),
            2,
            "the translator-owned consumer must not drop global {plugin_name} rules"
        );

        let operator_config = make_config(
            vec![make_proxy("p1", "/api", vec![auto_id.as_str()])],
            vec![
                make_plugin_config_with_json(
                    "global-transform",
                    plugin_name,
                    minimal_plugin_config(plugin_name),
                    PluginScope::Global,
                    None,
                ),
                make_plugin_config_with_json(
                    &auto_id,
                    plugin_name,
                    minimal_plugin_config(plugin_name),
                    PluginScope::Proxy,
                    Some("p1"),
                ),
            ],
        );
        let operator_cache = PluginCache::new(&operator_config).expect("scoped transformer");
        assert_eq!(
            operator_cache
                .get_plugins("ferrum", "p1")
                .iter()
                .filter(|plugin| plugin.name() == plugin_name)
                .count(),
            1,
            "a lookalike id with static rules must retain proxy-overrides-global semantics"
        );
    }
}

#[test]
fn test_invalid_optional_proxy_scoped_plugin_still_shadows_global() {
    // `transaction_debugger` is `OptionalFailOpen` (`stdout_logging` is
    // `KeepLastKnownGood` and would reject the generation instead).
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["ps1"]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![
            make_plugin_config(
                "g1",
                "transaction_debugger",
                PluginScope::Global,
                None,
                true,
            ),
            make_plugin_config_with_json(
                "ps1",
                "transaction_debugger",
                json!("bad-config"),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    assert!(
        cache.get_plugins("ferrum", "p1").is_empty(),
        "failed proxy-scoped optional plugin must shadow the same-name global"
    );
    assert_eq!(cache.get_plugins("ferrum", "p2").len(), 1);
    assert_eq!(
        cache.get_plugins("ferrum", "p2")[0].name(),
        "transaction_debugger"
    );
}

/// `stdout_logging` is the access log and is registered `KeepLastKnownGood`:
/// a reload that cannot construct it is refused, and the previous generation —
/// including its logger — keeps serving instead of a logger-less one.
#[test]
fn invalid_stdout_logging_reload_keeps_the_previous_logger() {
    assert_eq!(
        ferrum_edge::plugins::plugin_failure_policy("stdout_logging"),
        Some(ferrum_edge::plugins::PluginFailurePolicy::KeepLastKnownGood)
    );
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "access-log",
            "stdout_logging",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let invalid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "access-log",
            "stdout_logging",
            json!({"filtr": {"errors_only": true}}),
            PluginScope::Global,
            None,
        )],
    );

    assert!(
        PluginCache::new(&invalid).is_err(),
        "startup has no previous generation to keep and must fail"
    );

    let cache = PluginCache::new(&valid).unwrap();
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "stdout_logging");

    let error = cache
        .rebuild(&invalid)
        .expect_err("an unconstructible access log must reject the full rebuild");
    assert!(error.contains("stdout_logging"), "{error}");
    assert!(Arc::ptr_eq(&before, &cache.get_plugins("ferrum", "p1")));

    let delta = ConfigDelta::compute(&valid, &invalid);
    let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&valid, &invalid);
    cache
        .apply_delta(
            &invalid,
            &proxy_ids,
            &delta.removed_proxy_ids,
            delta.global_plugin_configs_changed,
        )
        .expect_err("an unconstructible access log must reject the delta reload");
    let after = cache.get_plugins("ferrum", "p1");
    assert!(Arc::ptr_eq(&before, &after));
    assert_eq!(after[0].name(), "stdout_logging");
}

#[test]
fn test_disabled_plugins_excluded() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g1",
            "stdout_logging",
            PluginScope::Global,
            None,
            false, // disabled
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 0);
}

#[test]
fn test_removed_security_plugin_fails_closed() {
    for plugin_name in ["oauth2_auth", "semantic_ai_firewall"] {
        let config = make_config(
            vec![make_proxy("p1", "/api", vec![])],
            vec![make_plugin_config(
                "legacy-auth",
                plugin_name,
                PluginScope::Global,
                None,
                true,
            )],
        );

        let err = match PluginCache::new(&config) {
            Ok(_) => panic!("expected fail-closed error for {plugin_name}"),
            Err(e) => e,
        };
        // PluginCache::new wraps per-plugin errors into an aggregate string
        // ("Gateway startup aborted: N plugin config(s) failed validation")
        // and emits the per-plugin "Removed security plugin ..."
        // message via `error!` (visible in test logs but not the returned
        // string). The wrapper format is the load-bearing fail-closed signal
        // for callers; the specific plugin name is preserved in the log
        // record. Assert that startup is aborted because of a security
        // plugin failure — that is what guards an upgrade that silently
        // drops auth.
        assert!(
            err.contains("security plugin"),
            "expected security-plugin fail-closed error for {plugin_name}, got {err:?}"
        );
        assert!(
            err.contains("aborted") || err.contains("rejected"),
            "expected aborted/rejected wrapper around the security failure for {plugin_name}, got {err:?}"
        );
    }
}

#[test]
fn test_builtin_plugin_registrations_are_unique_and_policy_backed() {
    use ferrum_edge::plugins::{
        BUILTIN_PLUGIN_REGISTRATIONS, PluginFailurePolicy, available_plugins, plugin_failure_policy,
    };

    let mut seen = std::collections::HashSet::new();
    let available = available_plugins();
    let mut saw_fail_closed = false;
    let mut saw_keep_last_known_good = false;
    let mut saw_optional_fail_open = false;

    for registration in BUILTIN_PLUGIN_REGISTRATIONS {
        assert!(
            seen.insert(registration.name),
            "duplicate built-in plugin registration for {}",
            registration.name
        );
        assert!(
            available.contains(&registration.name),
            "{} missing from available_plugins()",
            registration.name
        );
        assert_eq!(
            plugin_failure_policy(registration.name),
            Some(registration.failure_policy),
            "{} failure policy must come from registration metadata",
            registration.name
        );

        match registration.failure_policy {
            PluginFailurePolicy::FailClosed => saw_fail_closed = true,
            PluginFailurePolicy::KeepLastKnownGood => saw_keep_last_known_good = true,
            PluginFailurePolicy::OptionalFailOpen => saw_optional_fail_open = true,
        }
    }

    assert!(saw_fail_closed);
    assert!(saw_keep_last_known_good);
    assert!(saw_optional_fail_open);
    assert_eq!(
        plugin_failure_policy("api_chargeback"),
        Some(PluginFailurePolicy::KeepLastKnownGood)
    );
    assert_eq!(
        plugin_failure_policy("api_chargeback_sink"),
        Some(PluginFailurePolicy::KeepLastKnownGood)
    );
}

#[test]
fn test_optional_custom_plugin_validation_failure_is_omitted() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_audit_plugin") {
        return;
    }

    assert_eq!(
        ferrum_edge::plugins::plugin_failure_policy("example_audit_plugin"),
        Some(ferrum_edge::plugins::PluginFailurePolicy::OptionalFailOpen)
    );

    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "optional-audit",
            "example_audit_plugin",
            json!({"log_request_headers": "not-a-bool"}),
            PluginScope::Global,
            None,
        )],
    );

    let cache = PluginCache::new(&config).expect("optional plugin failure should not abort cache");
    assert!(
        cache.get_plugins("ferrum", "p1").is_empty(),
        "failed optional custom plugin must be omitted"
    );
}

/// Issue #7144: `ws_frame_logging` is a log sink, so it is
/// `KeepLastKnownGood` like every other log sink: an invalid config rejects the
/// initial cache and a reload, and the previous generation keeps serving.
#[test]
fn test_ws_frame_logging_invalid_config_keeps_last_known_good_on_admission_and_reload() {
    assert_eq!(
        ferrum_edge::plugins::plugin_failure_policy("ws_frame_logging"),
        Some(ferrum_edge::plugins::PluginFailurePolicy::KeepLastKnownGood)
    );

    let invalid = make_config(
        vec![make_proxy("p1", "/ws", vec!["ws-log"])],
        vec![make_plugin_config_with_json(
            "ws-log",
            "ws_frame_logging",
            json!({"log_levle": "debug"}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    assert!(
        PluginCache::new(&invalid).is_err(),
        "an invalid ws_frame_logging must reject the initial cache"
    );

    let valid = make_config(
        vec![make_proxy("p1", "/ws", vec!["ws-log"])],
        vec![make_plugin_config_with_json(
            "ws-log",
            "ws_frame_logging",
            json!({}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&valid).expect("empty ws_frame_logging config is valid");
    assert_eq!(
        cache
            .get_plugins("ferrum", "p1")
            .iter()
            .map(|plugin| plugin.name())
            .collect::<Vec<_>>(),
        vec!["ws_frame_logging"]
    );
    assert!(cache.requires_ws_frame_hooks("ferrum", "p1"));

    let oversize = make_config(
        vec![make_proxy("p1", "/ws", vec!["ws-log"])],
        vec![make_plugin_config_with_json(
            "ws-log",
            "ws_frame_logging",
            json!({
                "include_payload_preview": true,
                "payload_preview_bytes": 999999999
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let delta = ConfigDelta::compute(&valid, &oversize);
    let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&valid, &oversize);
    cache
        .apply_delta(
            &oversize,
            &proxy_ids,
            &delta.removed_proxy_ids,
            delta.global_plugin_configs_changed,
        )
        .expect_err("oversized payload_preview_bytes must reject the reload, not clamp");
    assert_eq!(
        cache
            .get_plugins("ferrum", "p1")
            .iter()
            .map(|plugin| plugin.name())
            .collect::<Vec<_>>(),
        vec!["ws_frame_logging"],
        "the rejected reload keeps the previously published logger"
    );
    assert!(cache.requires_ws_frame_hooks("ferrum", "p1"));
}

#[test]
fn test_unknown_enabled_plugin_rejects_initial_cache() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "unknown-1",
            "unknown_enforcer",
            PluginScope::Global,
            None,
            true,
        )],
    );

    let err = match PluginCache::new(&config) {
        Ok(_) => panic!("unknown enabled plugin must fail closed"),
        Err(err) => err,
    };
    assert!(err.contains("Unknown enabled plugin"), "{err}");
    assert!(err.contains("unknown_enforcer"), "{err}");
    assert!(err.contains("unknown-1"), "{err}");
}

#[test]
fn test_disabled_unknown_plugin_is_ignored() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["disabled-unknown"])],
        vec![make_plugin_config(
            "disabled-unknown",
            "unknown_enforcer",
            PluginScope::Proxy,
            Some("p1"),
            false,
        )],
    );

    let cache = PluginCache::new(&config).expect("disabled unknown plugin should be ignored");
    assert!(
        cache.get_plugins("ferrum", "p1").is_empty(),
        "disabled plugin configs must not be instantiated"
    );
}

#[test]
fn test_registered_custom_plugin_is_resolved_before_unknown_rejection() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }

    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "custom-1",
            "example_plugin",
            json!({"header_value": "custom-ok"}),
            PluginScope::Global,
            None,
        )],
    );

    let cache = PluginCache::new(&config).expect("registered custom plugin should be accepted");
    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "example_plugin");
}

#[test]
fn test_example_plugin_rebuild_rejects_malformed_config_and_keeps_prior_instance() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }

    let valid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "custom-1",
            "example_plugin",
            json!({"header_value": "accepted-generation"}),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid example plugin cache");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);

    let malformed = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "custom-1",
            "example_plugin",
            json!({"header_value": 7}),
            PluginScope::Global,
            None,
        )],
    );
    let error = cache
        .rebuild(&malformed)
        .expect_err("malformed example config must reject cache publication");
    assert!(error.contains("example_plugin"), "got: {error}");

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), 1);
    assert!(
        Arc::ptr_eq(&before[0], &after[0]),
        "KeepLastKnownGood must retain the accepted example plugin instance"
    );
}

#[test]
fn test_response_caching_unknown_key_reload_keeps_last_known_good() {
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec!["rc-1"])],
        vec![make_plugin_config_with_json(
            "rc-1",
            "response_caching",
            json!({
                "ttl_seconds": 60,
                "vary_by_headers": ["x-tenant"],
                "anonymous_caller_scope": "shared"
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid response_caching must admit");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "response_caching");

    let malformed = make_config(
        vec![make_proxy("p1", "/api", vec!["rc-1"])],
        vec![make_plugin_config_with_json(
            "rc-1",
            "response_caching",
            json!({
                "ttl_seconds": 60,
                "vary_by_header": ["x-tenant"],
                "anonymous_caller_scop": "shared"
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let error = cache
        .rebuild(&malformed)
        .expect_err("unknown response_caching keys must reject reload");
    assert!(
        error.contains("unknown configuration key"),
        "unexpected reload error: {error}"
    );
    assert!(
        error.contains("\"config.vary_by_header\""),
        "reload error must path-qualify Vary typo: {error}"
    );
    assert!(
        error.contains("\"config.anonymous_caller_scop\""),
        "reload error must path-qualify the caller-scope typo: {error}"
    );

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].name(), "response_caching");
    assert!(
        Arc::ptr_eq(&before[0], &after[0]),
        "KeepLastKnownGood must retain the accepted response_caching instance"
    );
}

#[test]
fn test_ai_rate_limiter_unknown_key_reload_keeps_last_known_good() {
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec!["ai-rl-1"])],
        vec![make_plugin_config_with_json(
            "ai-rl-1",
            "ai_rate_limiter",
            json!({
                "token_limit": 1_000,
                "on_unmetered_response": "reject"
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid ai_rate_limiter must admit");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "ai_rate_limiter");

    let malformed = make_config(
        vec![make_proxy("p1", "/api", vec!["ai-rl-1"])],
        vec![make_plugin_config_with_json(
            "ai-rl-1",
            "ai_rate_limiter",
            json!({
                "token_limit": 1_000,
                "on_unmetered_responce": "reject"
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let error = cache
        .rebuild(&malformed)
        .expect_err("unknown ai_rate_limiter key must reject reload");
    assert!(
        error.contains("unknown configuration key")
            && error.contains("config.on_unmetered_responce"),
        "unexpected reload error: {error}"
    );

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].name(), "ai_rate_limiter");
    assert!(
        Arc::ptr_eq(&before[0], &after[0]),
        "rejected candidate must retain the last-known-good ai_rate_limiter instance"
    );
}

#[test]
fn test_ws_rate_limiting_unknown_key_reload_keeps_last_known_good() {
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec!["ws-rl-1"])],
        vec![make_plugin_config_with_json(
            "ws-rl-1",
            "ws_rate_limiting",
            json!({"frames_per_second": 10, "burst_size": 20}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid ws_rate_limiting must admit");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "ws_rate_limiting");

    let malformed = make_config(
        vec![make_proxy("p1", "/api", vec!["ws-rl-1"])],
        vec![make_plugin_config_with_json(
            "ws-rl-1",
            "ws_rate_limiting",
            json!({
                "frames_per_secod": 1,
                "sync_mode": "redis",
                "redis_url": "redis://127.0.0.1:6379/0",
                "redis_tsl": true,
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let error = cache
        .rebuild(&malformed)
        .expect_err("unknown ws_rate_limiting keys must reject reload");
    assert!(
        error.contains("unknown configuration key"),
        "unexpected reload error: {error}"
    );
    assert!(
        error.contains("\"config.frames_per_secod\""),
        "reload error must path-qualify FPS typo: {error}"
    );
    assert!(
        error.contains("\"config.redis_tsl\""),
        "reload error must path-qualify TLS typo: {error}"
    );

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].name(), "ws_rate_limiting");
    assert!(
        Arc::ptr_eq(&before[0], &after[0]),
        "KeepLastKnownGood must retain the accepted ws_rate_limiting instance"
    );
}

#[tokio::test]
async fn test_tcp_logging_unknown_key_reload_keeps_last_known_good() {
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "tcp-logging-1",
            "tcp_logging",
            json!({"host": "127.0.0.1", "port": 5140, "tls": false}),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid tcp_logging must admit");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "tcp_logging");

    let typo = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "tcp-logging-1",
            "tcp_logging",
            json!({"host": "127.0.0.1", "port": 5140, "tlls": true}),
            PluginScope::Global,
            None,
        )],
    );
    let error = cache
        .rebuild(&typo)
        .expect_err("unknown tcp_logging key must reject cache publication");
    assert!(error.contains("config.tlls"), "got: {error}");

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].name(), "tcp_logging");
    assert!(
        Arc::ptr_eq(&before[0], &after[0]),
        "KeepLastKnownGood must retain the accepted tcp_logging instance"
    );
}

#[tokio::test]
async fn test_request_mirror_unknown_key_reload_keeps_last_known_good() {
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "request-mirror-1",
            "request_mirror",
            json!({
                "allow_plaintext": true,
                "mirror_host": "mirror.local",
                "percentage": 0,
                "mirror_request_body": false
            }),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid request_mirror must admit");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "request_mirror");

    let typo = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "request-mirror-1",
            "request_mirror",
            json!({
                "allow_plaintext": true,
                "mirror_host": "mirror.local",
                "mirror_protcol": "https",
                "percentage": 0,
                "mirror_request_body": false
            }),
            PluginScope::Global,
            None,
        )],
    );
    let error = cache
        .rebuild(&typo)
        .expect_err("unknown request_mirror key must reject cache publication");
    assert!(error.contains("mirror_protcol"), "got: {error}");

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].name(), "request_mirror");
    assert!(
        Arc::ptr_eq(&before[0], &after[0]),
        "KeepLastKnownGood must retain the accepted request_mirror instance"
    );
}

#[tokio::test]
async fn test_ws_logging_malformed_ca_reload_keeps_last_known_good() {
    let _ = rustls::crypto::CryptoProvider::install_default(crate::ring_provider::provider());
    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("'ReloadCaPath5594`.pem");
    let valid_ca = std::fs::read_to_string("tests/certs/server.crt").expect("read valid cert");
    std::fs::write(&ca_path, &valid_ca).expect("write valid CA");

    let valid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "ws-logging-1",
            "ws_logging",
            json!({"endpoint_url": "wss://localhost:9300/logs"}),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::with_http_client(
        &valid,
        plugin_client_with_ca(ca_path.to_str().expect("utf8 path")),
    )
    .expect("valid ws_logging must admit");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "ws_logging");

    std::fs::write(
        &ca_path,
        format!("{valid_ca}-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"),
    )
    .expect("replace CA with mixed bundle");
    let mut replacement = valid.clone();
    replacement.plugin_configs[0].config =
        json!({"endpoint_url": "wss://localhost:9300/logs", "batch_size": 51});
    let error = cache
        .rebuild(&replacement)
        .expect_err("malformed replacement CA must reject cache publication");
    let visible = [
        "ws_logging: `FERRUM_TLS_CA_BUNDLE_PATH`",
        "certificate record #2",
        "malformed PEM certificate record",
    ];
    for fragment in visible {
        assert!(error.contains(fragment), "{error}");
    }
    let rendered = ferrum_edge::startup::render_startup_error(anyhow::Error::msg(error), &[]);
    for fragment in visible {
        assert!(rendered.contains(fragment), "{rendered}");
    }
    for hidden in [
        "ReloadCaPath5594",
        ca_path.to_str().unwrap(),
        valid_ca.as_str(),
    ] {
        assert!(!rendered.contains(hidden), "{rendered}");
    }

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), 1);
    assert!(
        Arc::ptr_eq(&before[0], &after[0]),
        "rejected ws_logging CA replacement must retain the last-known-good instance"
    );
}

#[test]
fn test_compression_rebuild_rejects_unknown_keys_and_keeps_last_known_good() {
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "compression-1",
            "compression",
            json!({"min_content_length": 512, "gzip_level": 4}),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid compression cache");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "compression");

    let malformed = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "compression-1",
            "compression",
            json!({"min_content_lenght": 4096}),
            PluginScope::Global,
            None,
        )],
    );
    let error = cache
        .rebuild(&malformed)
        .expect_err("unknown compression key must reject cache publication");
    assert!(error.contains("config.min_content_lenght"), "got: {error}");

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), 1);
    assert!(
        Arc::ptr_eq(&before[0], &after[0]),
        "KeepLastKnownGood must retain the accepted compression instance"
    );
}

#[test]
fn test_response_size_limiting_rebuild_rejects_unknown_keys_and_keeps_last_known_good() {
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "response-size-1",
            "response_size_limiting",
            json!({"max_bytes": 1024, "require_buffered_check": true}),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid response_size_limiting cache");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "response_size_limiting");
    assert!(cache.requires_response_body_buffering("ferrum", "p1"));

    let malformed = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "response-size-1",
            "response_size_limiting",
            json!({"max_bytes": 1024, "require_buffered_checks": true}),
            PluginScope::Global,
            None,
        )],
    );
    let error = cache
        .rebuild(&malformed)
        .expect_err("unknown response_size_limiting key must reject cache publication");
    assert!(error.contains("require_buffered_checks"), "got: {error}");

    let after = cache.get_plugins("ferrum", "p1");
    assert_eq!(after.len(), 1);
    assert!(
        Arc::ptr_eq(&before[0], &after[0]),
        "failed rebuild must retain the last accepted response_size_limiting instance"
    );
    assert!(cache.requires_response_body_buffering("ferrum", "p1"));
}

#[test]
fn test_proxy_alerts_rebuild_omits_malformed_optional_values() {
    let valid_cfg = json!({
        "channels": {
            "ops": {
                "type": "slack",
                "webhook_url": "https://hooks.slack.com/x"
            }
        },
        "rules": [{
            "name": "errors",
            "type": "error_rate",
            "status_codes": [500],
            "threshold_percent": 5.0,
            "channels": ["ops"]
        }]
    });
    let valid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "pa-1",
            "proxy_alerts",
            valid_cfg,
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid proxy_alerts cache");
    let before = cache.get_plugins("ferrum", "p1");
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name(), "proxy_alerts");

    let malformed = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "pa-1",
            "proxy_alerts",
            json!({
                "enabled": "false",
                "max_concurrent_dispatches": 0,
                "quiet_hours_utc": null,
                "channels": {
                    "ops": {
                        "type": "slack",
                        "webhook_url": "https://hooks.slack.com/x"
                    }
                },
                "rules": [{
                    "name": "errors",
                    "type": "error_rate",
                    "status_codes": [500],
                    "threshold_percent": 5.0,
                    "min_request_count": "100",
                    "channels": ["ops"]
                }]
            }),
            PluginScope::Global,
            None,
        )],
    );
    cache
        .rebuild(&malformed)
        .expect("malformed optional proxy_alerts config must not abort cache publication");

    let after = cache.get_plugins("ferrum", "p1");
    assert!(
        after.is_empty(),
        "OptionalFailOpen must omit malformed proxy_alerts instead of retaining it"
    );
}

#[test]
fn test_rebuild_rejects_malformed_body_validator_and_keeps_prior_cache() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1"])],
        vec![make_plugin_config(
            "pc1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();
    let pre_rebuild = cache.get_plugins("ferrum", "p1");
    assert_eq!(pre_rebuild[0].name(), "stdout_logging");

    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc2"])],
        vec![make_plugin_config_with_json(
            "pc2",
            "body_validator",
            json!({}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );

    let err = cache
        .rebuild(&config2)
        .expect_err("malformed body_validator must reject reload");
    assert!(err.contains("body_validator"), "{err}");
    assert!(err.contains("pc2"), "{err}");
    assert!(err.contains("proxy_id=\"p1\""), "{err}");

    let post_failure = cache.get_plugins("ferrum", "p1");
    assert_eq!(post_failure.len(), 1);
    assert_eq!(post_failure[0].name(), "stdout_logging");
    assert_eq!(pre_rebuild[0].name(), "stdout_logging");

    let config3 = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g2",
            "transaction_debugger",
            PluginScope::Global,
            None,
            true,
        )],
    );
    cache
        .rebuild(&config3)
        .expect("valid reload after a rejection should replace cache");
    let post_success = cache.get_plugins("ferrum", "p1");
    assert_eq!(post_success.len(), 1);
    assert_eq!(post_success[0].name(), "transaction_debugger");
}

#[test]
fn test_rebuild_produces_updated_plugin_set() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g1",
            "stdout_logging",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    assert_eq!(cache.get_plugins("ferrum", "p1").len(), 1);
    assert_eq!(
        cache.get_plugins("ferrum", "p1")[0].name(),
        "stdout_logging"
    );

    // Rebuild with different plugin
    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g2",
            "transaction_debugger",
            PluginScope::Global,
            None,
            true,
        )],
    );
    cache.rebuild(&config2).unwrap();

    assert_eq!(cache.get_plugins("ferrum", "p1").len(), 1);
    assert_eq!(
        cache.get_plugins("ferrum", "p1")[0].name(),
        "transaction_debugger"
    );
}

#[test]
fn test_request_view_stays_on_single_generation_after_rebuild() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();
    let request_view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2", "ps3"])],
        vec![
            make_plugin_config(
                "ps1",
                "request_transformer",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config_with_json(
                "ps2",
                "body_validator",
                json!({"required_fields": ["name"]}),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "ps3",
                "response_size_limiting",
                json!({"max_bytes": 1048576, "require_buffered_check": true}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    cache.rebuild(&config2).unwrap();

    let view_plugins = request_view.plugins();
    let view_names: Vec<&str> = view_plugins.iter().map(|p| p.name()).collect();
    assert_eq!(view_names, vec!["stdout_logging"]);
    assert!(!request_view.requires_request_body_buffering());
    assert!(!request_view.requires_response_body_buffering());
    assert!(
        !request_view
            .capabilities()
            .has(PluginCapabilities::MODIFIES_REQUEST_HEADERS)
    );

    let current_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let current_names: Vec<&str> = current_plugins.iter().map(|p| p.name()).collect();
    assert!(current_names.contains(&"request_transformer"));
    assert!(current_names.contains(&"body_validator"));
    assert!(current_names.contains(&"response_size_limiting"));
    assert!(cache.requires_request_body_buffering("ferrum", "p1"));
    assert!(cache.requires_response_body_buffering("ferrum", "p1"));
    assert!(
        cache
            .get_capabilities("ferrum", "p1", ProxyProtocol::Http)
            .has(PluginCapabilities::MODIFIES_REQUEST_HEADERS)
    );
}

/// Issue #7207: a request view holds the one shared per-(proxy, protocol)
/// entry instead of an `Arc` clone of every phase list. Building views must
/// leave the reference counts of the lists themselves untouched, while every
/// accessor still hands out the cache generation's own lists.
#[test]
fn test_request_view_shares_one_entry_instead_of_cloning_phase_lists() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["auth", "transform"])],
        vec![
            make_plugin_config("auth", "key_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "transform",
                "request_transformer",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let auth = cache.get_auth_plugins("ferrum", "p1", ProxyProtocol::Http);
    let plugins_refs = Arc::strong_count(&plugins);
    let auth_refs = Arc::strong_count(&auth);

    let views: Vec<_> = (0..8)
        .map(|_| cache.request_view("ferrum", "p1", ProxyProtocol::Http))
        .collect();
    let cloned = views[0].clone();

    assert_eq!(
        Arc::strong_count(&plugins),
        plugins_refs,
        "building or cloning a view must not clone the plugin list"
    );
    assert_eq!(
        Arc::strong_count(&auth),
        auth_refs,
        "building or cloning a view must not clone the auth list"
    );
    for view in views.iter().chain(std::iter::once(&cloned)) {
        assert!(Arc::ptr_eq(&view.plugins(), &plugins));
        assert!(Arc::ptr_eq(&view.auth_plugins(), &auth));
        assert!(
            view.capabilities()
                .has(PluginCapabilities::MODIFIES_REQUEST_HEADERS)
        );
    }
    assert!(
        cache
            .get_capabilities("ferrum", "p1", ProxyProtocol::Http)
            .has(PluginCapabilities::MODIFIES_REQUEST_HEADERS)
    );
    let names: Vec<&str> = plugins.iter().map(|plugin| plugin.name()).collect();
    assert!(names.contains(&"key_auth") && names.contains(&"request_transformer"));
    assert_eq!(auth.len(), 1);
}

#[tokio::test]
async fn test_request_view_precomputes_response_committed_hook_capability() {
    let mut audit = make_plugin_config_with_json(
        "audit",
        "ai_transcript_audit",
        json!({
            "capture": { "request": true, "response": true },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/ingest"
            }
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    audit.priority_override = Some(125);
    let config = make_config(vec![make_proxy("p1", "/api", vec!["audit"])], vec![audit]);
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert!(
        view.capabilities()
            .has(PluginCapabilities::HAS_RESPONSE_COMMITTED_HOOK)
    );
    assert_eq!(view.response_committed_plugins().len(), 1);
    assert_eq!(
        view.response_committed_plugins()[0].name(),
        "ai_transcript_audit"
    );
    assert_eq!(view.response_committed_plugins()[0].priority(), 125);
    assert!(
        !cache
            .request_view("ferrum", "missing", ProxyProtocol::Http)
            .capabilities()
            .has(PluginCapabilities::HAS_RESPONSE_COMMITTED_HOOK)
    );
}

#[tokio::test]
async fn test_request_view_classifies_response_trailer_policy_by_capability() {
    // Auth/logging-only chain: nothing about it can be re-opened by a backend
    // trailer, so it declares no names and does not fail closed (issue #2941).
    let logging = make_plugin_config_with_json(
        "log",
        "stdout_logging",
        json!({}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(vec![make_proxy("p1", "/api", vec!["log"])], vec![logging]);
    let view = PluginCache::new(&config)
        .unwrap()
        .request_view("ferrum", "p1", ProxyProtocol::Http);
    assert!(view.response_trailer_policy_names().is_empty());
    assert!(
        !view
            .capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY)
    );

    // `security_headers` enumerates the fields it sets or removes, so the
    // trailer reconciliation is name-scoped rather than wholesale.
    let security = make_plugin_config_with_json(
        "sec",
        "security_headers",
        json!({"remove": ["X-Powered-By"], "frame_options": false,
               "content_type_options": false, "referrer_policy": false}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(vec![make_proxy("p1", "/api", vec!["sec"])], vec![security]);
    let view = PluginCache::new(&config)
        .unwrap()
        .request_view("ferrum", "p1", ProxyProtocol::Http);
    let names: Vec<&str> = view
        .response_trailer_policy_names()
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(names, vec!["x-powered-by"]);
    assert!(
        !view
            .capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY)
    );

    // `response_transformer` also applies route overrides published at request
    // time, so its governed field set is not enumerable and it fails closed.
    let transformer = make_plugin_config_with_json(
        "rt",
        "response_transformer",
        json!({"rules": [{
            "target": "header",
            "operation": "add",
            "key": "x-gateway-note",
            "value": "transformed",
        }]}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["rt"])],
        vec![transformer],
    );
    let view = PluginCache::new(&config)
        .unwrap()
        .request_view("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        view.capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY)
    );

    // `ai_stream_router` invalidates open-ended checksum-prefix families when
    // normalizing Anthropic SSE. The policy models those families directly,
    // preserving unrelated application trailers.
    let stream_router = make_plugin_config_with_json(
        "asr",
        "ai_stream_router",
        json!({
            "providers": [{
                "name": "test",
                "provider_type": "openai",
                "endpoint": "https://api.openai.com/v1/chat/completions",
                "api_key": "sk-test",
                "model_patterns": ["gpt-*"]
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["asr"])],
        vec![stream_router],
    );
    let view = PluginCache::new(&config)
        .unwrap()
        .request_view("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        view.response_trailer_policy_names()
            .iter()
            .any(|name| name == "content-encoding")
    );
    assert!(
        view.response_trailer_policy_names()
            .iter()
            .any(|name| name == "x-goog-hash")
    );
    assert_eq!(
        view.response_trailer_policy_prefixes(),
        &["x-amz-checksum-".to_string(), "x-checksum-".to_string(),]
    );
    assert!(
        !view
            .capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY),
        "enumerable names and prefixes must not drop unrelated trailers"
    );
}

#[tokio::test]
async fn test_request_view_unions_builtin_response_trailer_policy_names() {
    // `sse` is the case the per-request mutation witness cannot see: its
    // `strip_content_length` removal is a NO-OP on the initial header map
    // whenever the backend sends `content-length` only as a trailer, so only
    // this config-time declaration binds the trailer channel. The other three
    // fields are gateway writes a trailer copy would contradict.
    let sse = make_plugin_config_with_json(
        "sse",
        "sse",
        json!({"force_sse_content_type": true}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(vec![make_proxy("p1", "/api", vec!["sse"])], vec![sse]);
    let view = PluginCache::new(&config)
        .unwrap()
        .request_view("ferrum", "p1", ProxyProtocol::Http);
    let mut names: Vec<&str> = view
        .response_trailer_policy_names()
        .iter()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec![
            "cache-control",
            "content-length",
            "content-type",
            "x-accel-buffering",
        ],
        "sse must declare every response field its after_proxy owns"
    );
    assert!(
        !view
            .capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY),
        "an enumerable declaration must not fail closed"
    );

    // Turning the owning knobs off narrows the declaration instead of widening
    // it: a plugin that no longer writes the field governs no trailer for it.
    let sse = make_plugin_config_with_json(
        "sse",
        "sse",
        json!({"strip_content_length": false, "add_no_buffering_header": false}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(vec![make_proxy("p1", "/api", vec!["sse"])], vec![sse]);
    let view = PluginCache::new(&config)
        .unwrap()
        .request_view("ferrum", "p1", ProxyProtocol::Http);
    let names: Vec<&str> = view
        .response_trailer_policy_names()
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(names, vec!["cache-control"]);
}

#[tokio::test]
async fn test_request_view_unions_cors_response_trailer_prefix() {
    // CORS sanitizes the open-ended `access-control-` family, not a finite write
    // list: a trailer-only extension name must still be governed. The discrete
    // `vary` merge sits outside that family and remains an exact-name entry.
    let cors = make_plugin_config_with_json(
        "cors",
        "cors",
        json!({"allowed_origins": ["https://app.example"]}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(vec![make_proxy("p1", "/api", vec!["cors"])], vec![cors]);
    let view = PluginCache::new(&config)
        .unwrap()
        .request_view("ferrum", "p1", ProxyProtocol::Http);
    let names: Vec<&str> = view
        .response_trailer_policy_names()
        .iter()
        .map(String::as_str)
        .collect();
    let prefixes: Vec<&str> = view
        .response_trailer_policy_prefixes()
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(names, vec!["vary"]);
    assert_eq!(prefixes, vec!["access-control-"]);
    assert!(
        !view
            .capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY),
        "CORS prefix ownership must not fail closed the whole trailer section"
    );
}

#[test]
fn test_request_view_precomputes_grpc_deadline_policy_plugins() {
    let mut deadline = make_plugin_config_with_json(
        "deadline",
        "grpc_deadline",
        json!({"default_deadline_ms": 1000}),
        PluginScope::Proxy,
        Some("p1"),
    );
    deadline.priority_override = Some(120);
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["deadline"])],
        vec![deadline],
    );
    let cache = PluginCache::new(&config).unwrap();

    let grpc_view = cache.request_view("ferrum", "p1", ProxyProtocol::Grpc);
    assert_eq!(grpc_view.grpc_deadline_plugins().len(), 1);
    assert_eq!(grpc_view.grpc_deadline_plugins()[0].name(), "grpc_deadline");
    assert_eq!(grpc_view.grpc_deadline_plugins()[0].priority(), 120);
    assert!(
        cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .grpc_deadline_plugins()
            .is_empty()
    );
}

#[test]
fn test_request_view_precomputes_authorize_plugins() {
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["acl", "rate_ip", "rate_consumer"],
        )],
        vec![
            make_plugin_config(
                "acl",
                "access_control",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config_with_json(
                "rate_ip",
                "rate_limiting",
                json!({
                    "limit_by": "ip",
                    "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "rate_consumer",
                "rate_limiting",
                json!({
                    "limit_by": "consumer",
                    "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let request_view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    let authorize_plugins = request_view.authorize_plugins();
    let names: Vec<&str> = authorize_plugins.iter().map(|p| p.name()).collect();
    assert_eq!(names, vec!["access_control", "rate_limiting"]);
}

#[test]
fn test_request_view_precomputes_key_auth_header_redaction() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["keyauth"])],
        vec![make_plugin_config_with_json(
            "keyauth",
            "key_auth",
            json!({"key_location": "header:X-Tenant-Credential"}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert_eq!(
        view.request_headers_to_redact().as_ref(),
        &["x-tenant-credential"]
    );
}

#[tokio::test]
async fn test_request_view_filters_every_key_auth_array_header_from_trailers() {
    use ferrum_edge::_test_support::{
        h1_h2_upload_source_forwarded_frames_for_route,
        sanitized_backend_request_trailers_for_route,
    };

    for hide_credentials in [true, false] {
        let config = make_config(
            vec![make_proxy("p1", "/api", vec!["keyauth"])],
            vec![make_plugin_config_with_json(
                "keyauth",
                "key_auth",
                json!({
                    "key_location": ["query:key", "header:X-First", "header:X-Last"],
                    "hide_credentials": hide_credentials
                }),
                PluginScope::Proxy,
                Some("p1"),
            )],
        );
        let cache = PluginCache::new(&config).unwrap();
        // Each protocol view publishes the list carried by its late request
        // trailer boundaries, regardless of primary-header preservation.
        for protocol in [
            ProxyProtocol::Http,
            ProxyProtocol::Grpc,
            ProxyProtocol::WebSocket,
        ] {
            let view = cache.request_view("ferrum", "p1", protocol);
            let names = view.request_headers_to_redact();
            assert_eq!(names.as_ref(), &["x-first", "x-last"]);
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let trailers = [("x-first", "a"), ("x-last", "b"), ("x-checksum", "keep")];
            let expected = vec![("x-checksum".to_string(), "keep".to_string())];
            let (data, forwarded) =
                h1_h2_upload_source_forwarded_frames_for_route(b"payload", &trailers, &names).await;
            assert_eq!(data.as_slice(), b"payload");
            assert_eq!(forwarded, expected);
            assert_eq!(
                sanitized_backend_request_trailers_for_route(&trailers, &names),
                expected
            );
        }
    }
}

#[test]
fn test_request_view_redacts_openapi_validator_bypass_header() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["oav"])],
        vec![make_plugin_config_with_json(
            "oav",
            "openapi_validator",
            json!({
                "bypass": {"header_present": {"X-Bypass-Validator": "bypass-secret-0123456789"}},
                "operations": [{
                    "method": "GET",
                    "path_template": "/items",
                    "path_regex": "^/items$",
                    "responses": {"200": {"application/json": {"type": "object"}}}
                }]
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert_eq!(
        view.request_headers_to_redact().as_ref(),
        &["x-bypass-validator"]
    );
}

#[test]
fn test_request_view_registers_custom_mcp_session_headers() {
    // Custom MCP session header names reach the route's credential-header
    // registry through ordinary plugin-cache composition, which is what
    // diagnostics/OPA redaction, replay partitioning and request_mirror read.
    let config = make_config(
        vec![make_proxy("p1", "/mcp", vec!["mcp"])],
        vec![make_plugin_config_with_json(
            "mcp",
            "mcp_gateway",
            json!({
                "enabled": true,
                "mode": "aggregate_router",
                "endpoint": {"path": "/mcp", "protocol_versions": ["2025-11-25"]},
                "sessions": {
                    "initialize_upstreams": "passthrough",
                    "downstream_session_header": "X-Client-Session",
                    "upstream_session_header": "x-proof"
                },
                "servers": {
                    "github": {
                        "upstream_url": "http://127.0.0.1:9/mcp",
                        "namespace": "github",
                        "enabled": true
                    }
                }
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);
    let names = view.request_headers_to_redact();
    assert!(
        names.iter().any(|name| name == "x-client-session"),
        "{names:?}"
    );
    assert!(names.iter().any(|name| name == "x-proof"), "{names:?}");
}

#[test]
fn test_authorize_plugin_default_preserves_legacy_custom_plugins() {
    let plugin: Arc<dyn Plugin> = Arc::new(LegacyAuthorizePlugin);

    assert!(plugin.is_authorize_plugin());
}

#[test]
fn test_plugins_persist_across_get_calls() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g1",
            "rate_limiting",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let call1 = cache.get_plugins("ferrum", "p1");
    let call2 = cache.get_plugins("ferrum", "p1");

    // Same Arc pointer — same plugin instance, not a copy
    assert!(std::sync::Arc::ptr_eq(&call1[0], &call2[0]));
}

#[test]
fn test_unknown_proxy_falls_back_to_globals() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g1",
            "stdout_logging",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    // "unknown" proxy not in config — should get global plugins
    let plugins = cache.get_plugins("ferrum", "unknown");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "stdout_logging");
}

#[test]
fn test_multiple_global_and_proxy_plugins() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
            make_plugin_config(
                "g2",
                "transaction_debugger",
                PluginScope::Global,
                None,
                true,
            ),
            make_plugin_config("ps1", "key_auth", PluginScope::Proxy, Some("p1"), true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    let plugins = cache.get_plugins("ferrum", "p1");
    // 2 global + 1 proxy-scoped = 3
    assert_eq!(plugins.len(), 3);

    let names: Vec<&str> = plugins.iter().map(|p| p.name()).collect();
    assert!(names.contains(&"stdout_logging"));
    assert!(names.contains(&"transaction_debugger"));
    assert!(names.contains(&"key_auth"));
}

#[tokio::test]
async fn serverless_instances_keep_independent_transaction_metadata() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let first_server = MockServer::start().await;
    let second_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "metadata": {"decision": "first"}
        })))
        .mount(&first_server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "metadata": {"decision": "second"}
        })))
        .mount(&second_server)
        .await;

    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["policy.primary", "policy-secondary"],
        )],
        vec![
            make_plugin_config_with_json(
                "policy.primary",
                "serverless_function",
                json!({
                    "provider": "azure_functions",
                    "function_url": format!("{}/first", first_server.uri())
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "policy-secondary",
                "serverless_function",
                json!({
                    "provider": "azure_functions",
                    "function_url": format!("{}/second", second_server.uri())
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    );
    let mut headers = HashMap::new();

    assert!(matches!(
        run_finalized_egress_chain(&plugins, &mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("serverless_function.policy%2Eprimary.metadata.decision")
            .map(String::as_str),
        Some("first")
    );
    assert_eq!(
        ctx.metadata
            .get("serverless_function.policy-secondary.metadata.decision")
            .map(String::as_str),
        Some("second")
    );
    assert_eq!(
        ctx.metadata
            .get("serverless_function.policy%2Eprimary.status")
            .map(String::as_str),
        Some("200")
    );
    assert_eq!(
        ctx.metadata
            .get("serverless_function.policy-secondary.status")
            .map(String::as_str),
        Some("200")
    );
}

#[tokio::test]
#[serial_test::serial(api_chargeback_sink_active_sink)]
async fn chargeback_sink_cache_construction_preserves_plugin_config_id() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["chargeback-stable-id"])],
        vec![make_plugin_config(
            "chargeback-stable-id",
            "api_chargeback_sink",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).expect("chargeback sink cache");
    let status: serde_json::Value =
        serde_json::from_str(&ferrum_edge::plugins::api_chargeback_sink::render_status_json())
            .expect("chargeback status");

    assert_eq!(status["instance_count"], 1);
    assert_eq!(
        status["instances"][0]["plugin_config_id"], "chargeback-stable-id",
        "production PluginCache must pass the stable resource id"
    );

    drop(cache);
}

#[tokio::test]
async fn request_mirror_cache_construction_preserves_plugin_config_id() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let server_url = url::Url::parse(&server.uri()).expect("mirror URL");
    let proxy = make_proxy("p1", "/api", vec!["mirror-stable-id"]);
    let config = make_config(
        vec![proxy.clone()],
        vec![make_plugin_config_with_json(
            "mirror-stable-id",
            "request_mirror",
            json!({
                "mirror_host": server_url.host_str().expect("mirror host"),
                "mirror_port": server_url.port().expect("mirror port"),
                "percentage": 100,
                "mirror_request_body": false
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).expect("request mirror cache");
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let mirror = plugins
        .iter()
        .find(|plugin| plugin.name() == "request_mirror")
        .expect("request mirror plugin");
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api/widgets".to_string(),
    );
    ctx.matched_proxy = Some(Arc::new(proxy));
    let mut headers = HashMap::new();

    assert!(matches!(
        finalized_egress(mirror.as_ref(), &mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        ctx.collect_mirror_result(),
    )
    .await
    .expect("mirror completion")
    .expect("mirror metadata");
    assert_eq!(
        result.mirror_plugin_id.as_deref(),
        Some("mirror-stable-id"),
        "production PluginCache must pass the stable resource id"
    );
}

fn scoring_waf_plugin_config(
    id: &str,
    scope: PluginScope,
    proxy_id: Option<&str>,
    pattern: &str,
    score: u32,
    threshold: u32,
) -> PluginConfig {
    make_plugin_config_with_json(
        id,
        "waf",
        json!({
            "mode": "enforce",
            "include_default_rules": false,
            "scoring": {
                "enabled": true,
                "block_threshold": threshold,
                "weights": { "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4 }
            },
            "custom_rules": [{
                "id": format!("CUSTOM-{pattern}"),
                "name": format!("match {pattern}"),
                "category": "custom",
                "severity": "low",
                "target": "query_values",
                "match_kind": "contains",
                "pattern": pattern,
                "action": "monitor",
                "score": score
            }]
        }),
        scope,
        proxy_id,
    )
}

fn scoring_waf_request(query: &str) -> RequestContext {
    let mut ctx = RequestContext::new(
        "203.0.113.10".to_string(),
        "GET".to_string(),
        "/search".to_string(),
    );
    ctx.set_raw_query_string(query.to_string());
    ctx
}

async fn authorize_waf_plugins(
    plugins: &[Arc<dyn Plugin>],
    ctx: &mut RequestContext,
) -> PluginResult {
    let mut last = PluginResult::Continue;
    for plugin in plugins.iter().filter(|plugin| plugin.name() == "waf") {
        last = plugin.authorize(ctx).await;
        if !matches!(last, PluginResult::Continue) {
            return last;
        }
    }
    last
}

fn assert_no_standalone_waf_identity(ctx: &RequestContext) {
    let leaked: Vec<&str> = ctx
        .metadata
        .iter()
        .filter(|(key, value)| {
            key.contains("standalone-")
                || value.contains("standalone-")
                || key.starts_with("waf.instances.standalone-")
        })
        .map(|(key, _)| key.as_str())
        .collect();
    assert!(
        leaked.is_empty(),
        "configured WAF construction must not emit standalone-N identities, got {leaked:?} in {:?}",
        ctx.metadata
    );
}

#[tokio::test]
async fn plugin_cache_uses_configured_waf_ids_for_isolated_scoring_metadata() {
    // Issue #3940: two file/DB/CP/DP plugin_configs on one proxy must publish
    // their resource ids, not process-local standalone-N surrogates. Isolation
    // itself (5+5 at threshold 8) was already correct; the ids were not.
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/search",
            vec!["pc-multi-a", "pc-multi-b"],
        )],
        vec![
            scoring_waf_plugin_config("pc-multi-a", PluginScope::Proxy, Some("p1"), "alpha", 5, 8),
            scoring_waf_plugin_config("pc-multi-b", PluginScope::Proxy, Some("p1"), "beta", 5, 8),
        ],
    );
    let cache = PluginCache::new(&config).expect("configured WAF cache");
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let mut ctx = scoring_waf_request("q=alpha-beta");

    assert!(matches!(
        authorize_waf_plugins(&plugins, &mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("waf.instances.pc-multi-a.score")
            .map(String::as_str),
        Some("5")
    );
    assert_eq!(
        ctx.metadata
            .get("waf.instances.pc-multi-b.score")
            .map(String::as_str),
        Some("5")
    );
    assert_eq!(
        ctx.metadata.get("waf.instance_scores").map(String::as_str),
        Some("pc-multi-a=5,pc-multi-b=5")
    );
    assert!(
        !ctx.metadata.contains_key("waf.score"),
        "multi-instance transactions must not emit a conflated waf.score"
    );
    assert!(!ctx.metadata.contains_key("waf.block_reason"));
    assert!(!ctx.metadata.contains_key("waf.scoring_instance"));
    assert_no_standalone_waf_identity(&ctx);
}

#[tokio::test]
async fn plugin_cache_waf_blocking_instance_owns_score_metadata() {
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/search",
            vec!["pc-multi-a", "pc-multi-b"],
        )],
        vec![
            scoring_waf_plugin_config(
                "pc-multi-a",
                PluginScope::Proxy,
                Some("p1"),
                "needle",
                5,
                10,
            ),
            scoring_waf_plugin_config("pc-multi-b", PluginScope::Proxy, Some("p1"), "needle", 5, 4),
        ],
    );
    let cache = PluginCache::new(&config).expect("configured WAF cache");
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let mut ctx = scoring_waf_request("q=needle");

    assert!(matches!(
        authorize_waf_plugins(&plugins, &mut ctx).await,
        PluginResult::Reject { .. }
    ));
    assert_eq!(
        ctx.metadata
            .get("waf.instances.pc-multi-a.score")
            .map(String::as_str),
        Some("5")
    );
    assert_eq!(
        ctx.metadata
            .get("waf.instances.pc-multi-b.score")
            .map(String::as_str),
        Some("5")
    );
    assert_eq!(
        ctx.metadata.get("waf.block_reason").map(String::as_str),
        Some("score")
    );
    assert_eq!(
        ctx.metadata.get("waf.scoring_instance").map(String::as_str),
        Some("pc-multi-b")
    );
    assert_eq!(
        ctx.metadata.get("waf.instance_scores").map(String::as_str),
        Some("pc-multi-a=5,pc-multi-b=5")
    );
    assert_no_standalone_waf_identity(&ctx);
}

#[tokio::test]
async fn plugin_cache_waf_scoring_identity_survives_reload_and_replica_rebuild() {
    let config = make_config(
        vec![make_proxy("p1", "/search", vec!["pc-multi-a"])],
        vec![scoring_waf_plugin_config(
            "pc-multi-a",
            PluginScope::Proxy,
            Some("p1"),
            "needle",
            5,
            10,
        )],
    );
    let cache = PluginCache::new(&config).expect("configured WAF cache");
    let replica = PluginCache::new(&config).expect("replica WAF cache");

    async fn score_once(cache: &PluginCache) -> RequestContext {
        let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
        let mut ctx = scoring_waf_request("q=needle");
        assert!(matches!(
            authorize_waf_plugins(&plugins, &mut ctx).await,
            PluginResult::Continue
        ));
        ctx
    }

    let first = score_once(&cache).await;
    cache.rebuild(&config).expect("WAF reload rebuild");
    let after_reload = score_once(&cache).await;
    let replica_ctx = score_once(&replica).await;

    for ctx in [&first, &after_reload, &replica_ctx] {
        assert_eq!(
            ctx.metadata
                .get("waf.instances.pc-multi-a.score")
                .map(String::as_str),
            Some("5")
        );
        assert_eq!(ctx.metadata.get("waf.score").map(String::as_str), Some("5"));
        assert!(!ctx.metadata.contains_key("waf.instance_scores"));
        assert_no_standalone_waf_identity(ctx);
    }
}

#[tokio::test]
async fn plugin_cache_global_waf_uses_configured_plugin_config_id() {
    let config = make_config(
        vec![make_proxy("p1", "/search", vec![])],
        vec![scoring_waf_plugin_config(
            "waf-global",
            PluginScope::Global,
            None,
            "needle",
            5,
            10,
        )],
    );
    let cache = PluginCache::new(&config).expect("global WAF cache");
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        plugins.iter().any(|plugin| plugin.name() == "waf"),
        "global WAF must attach without a proxy association"
    );
    let mut ctx = scoring_waf_request("q=needle");
    assert!(matches!(
        authorize_waf_plugins(&plugins, &mut ctx).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("waf.instances.waf-global.score")
            .map(String::as_str),
        Some("5")
    );
    assert_no_standalone_waf_identity(&ctx);
}

#[test]
fn plugin_cache_rejects_blank_waf_config_id() {
    // Reaching the constructor error through PluginCache proves production
    // routing passes `pc.id`; the identityless factory would admit this row
    // with a standalone-N identity.
    let plugin = scoring_waf_plugin_config("   ", PluginScope::Proxy, Some("p1"), "needle", 5, 10);
    let config = make_config(vec![make_proxy("p1", "/search", vec!["   "])], vec![plugin]);
    let error = match PluginCache::new(&config) {
        Ok(_) => panic!("blank WAF identity must fail closed"),
        Err(error) => error,
    };
    assert!(error.contains("invalid plugin config id"), "{error}");
}

#[test]
fn serverless_finalized_body_egress_allows_request_body_transform_composition() {
    let mut transform_cases = vec![
        (
            "body-transform",
            "request_transformer",
            json!({
                "rules": [{
                    "operation": "add",
                    "target": "body",
                    "key": "trusted",
                    "value": true
                }]
            }),
        ),
        (
            "request-decompression",
            "compression",
            json!({"decompress_request": true}),
        ),
    ];
    if ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        transform_cases.push((
            "custom-body-transform",
            "example_plugin",
            json!({"request_body_prefix": "governed:"}),
        ));
    }

    for (transform_id, transform_name, transform_config) in transform_cases {
        let config = make_config(
            vec![make_proxy(
                "p1",
                "/api",
                vec!["external-policy", transform_id],
            )],
            vec![
                make_plugin_config_with_json(
                    "external-policy",
                    "serverless_function",
                    json!({
                        "provider": "azure_functions",
                        "function_url": "https://example.com/policy",
                        "forward_body": true
                    }),
                    PluginScope::Proxy,
                    Some("p1"),
                ),
                make_plugin_config_with_json(
                    transform_id,
                    transform_name,
                    transform_config,
                    PluginScope::Proxy,
                    Some("p1"),
                ),
            ],
        );

        PluginCache::new(&config).unwrap_or_else(|error| {
            panic!(
                "serverless finalized-body egress plus {transform_name} must be admitted: {error}"
            )
        });
    }
}

/// Moving `pre_proxy` header injection into the finalized-request-egress
/// overlay makes it land LATER than the `before_proxy` write it replaced, so
/// the `request_deduplication` ordering gate must keep firing — and candidate
/// admission (which sees the pure `ServerlessSecurityCompositionPlugin` view)
/// must keep agreeing with runtime cache construction.
#[test]
fn serverless_pre_proxy_overlay_keeps_deduplication_gate_in_candidate_and_runtime() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "function"])],
        vec![
            make_plugin_config(
                "dedup",
                "request_deduplication",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config_with_json(
                "function",
                "serverless_function",
                json!({
                    "provider": "azure_functions",
                    "function_url": "https://example.com/policy"
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );

    let candidate_error =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
            .expect_err("candidate must reject a pre_proxy function ordered after deduplication");
    assert!(
        candidate_error.contains("must run before every request_deduplication"),
        "{candidate_error}"
    );

    let runtime_error = PluginCache::new(&config)
        .err()
        .expect("runtime cache must repeat the fail-closed ordering check");
    assert!(
        runtime_error.contains("must run before every request_deduplication"),
        "{runtime_error}"
    );
}

/// Enabling `ai_federation`'s `streaming` block makes it report request
/// header/body/destination mutation and a backend-boundary header policy, which
/// is exactly the population `SECURITY_COMPOSITION_PLUGIN_NAMES` exists to make
/// visible to candidate admission. If it were admitted without construction, an
/// admin write could persist a `request_deduplication` + streaming-federation
/// chain that only the runtime plugin-cache build refuses — and a rejected build
/// wedges every later config reload. The buffered composition must stay allowed.
#[test]
fn streaming_ai_federation_deduplication_gate_fires_in_candidate_and_runtime() {
    let dedup = || {
        make_plugin_config(
            "dedup",
            "request_deduplication",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )
    };
    let federation = |streaming: bool| {
        let mut config = json!({
            "providers": [{
                "name": "openai",
                "provider_type": "openai",
                "api_key": "sk-test-key",
                "model_patterns": ["gpt-*"]
            }]
        });
        if streaming {
            config["streaming"] = json!({"enabled": true});
        }
        make_plugin_config_with_json(
            "federation",
            "ai_federation",
            config,
            PluginScope::Proxy,
            Some("p1"),
        )
    };

    let streaming_config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "federation"])],
        vec![dedup(), federation(true)],
    );
    let candidate_error =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&streaming_config, None)
            .expect_err("candidate must reject request_deduplication + streaming ai_federation");
    assert!(
        candidate_error.contains("ai_federation"),
        "{candidate_error}"
    );
    let runtime_error = PluginCache::new(&streaming_config)
        .err()
        .expect("runtime cache must repeat the fail-closed refusal");
    assert!(runtime_error.contains("ai_federation"), "{runtime_error}");

    // Buffered federation declares none of those capabilities, so the existing
    // deduplication composition must remain admitted on both boundaries.
    let buffered_config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "federation"])],
        vec![dedup(), federation(false)],
    );
    validate_plugin_composition_candidate_with_real_ip_header_for_test(&buffered_config, None)
        .expect("buffered ai_federation must still compose with request_deduplication");
    PluginCache::new(&buffered_config)
        .expect("buffered ai_federation must still compose with request_deduplication at runtime");
}

/// `opa` allow obligations (`decision_request_headers`) make it a request-header
/// mutator. An untriggered instance must therefore be constructed in candidate
/// admission, so a late OPA mutator ordered at or after a replay gate is refused
/// before an admin write is stored, exactly as runtime cache construction
/// refuses it (PR #6860 review). Without obligations, or at OPA's default
/// priority, both boundaries admit the composition.
#[test]
fn opa_obligation_header_mutation_gates_replay_in_candidate_and_runtime() {
    let opa = |obligations: bool, priority_override: Option<u16>| {
        let mut config = json!({
            "opa_host": "http://127.0.0.1:8181",
            "policy_path": "ferrum/authz/allow"
        });
        if obligations {
            config["decision_request_headers"] = json!(["x-tenant"]);
        }
        let mut plugin =
            make_plugin_config_with_json("opa", "opa", config, PluginScope::Proxy, Some("p1"));
        plugin.priority_override = priority_override;
        plugin
    };
    for (replay_name, replay_priority) in [
        (
            "response_caching",
            ferrum_edge::plugins::priority::RESPONSE_CACHING,
        ),
        (
            "request_deduplication",
            ferrum_edge::plugins::priority::REQUEST_DEDUPLICATION,
        ),
    ] {
        let config_with = |opa_config: PluginConfig| {
            make_config(
                vec![make_proxy("p1", "/api", vec!["replay", "opa"])],
                vec![
                    make_plugin_config("replay", replay_name, PluginScope::Proxy, Some("p1"), true),
                    opa_config,
                ],
            )
        };
        let expected_error = format!("every {replay_name} instance");
        for priority in [replay_priority, 4000] {
            let late_mutator = config_with(opa(true, Some(priority)));
            let candidate_error =
                validate_plugin_composition_candidate_with_real_ip_header_for_test(
                    &late_mutator,
                    None,
                )
                .expect_err("candidate must reject OPA header mutation at or after replay");
            assert!(
                candidate_error.contains(&expected_error),
                "{candidate_error}"
            );
            let runtime_error = PluginCache::new(&late_mutator)
                .err()
                .expect("runtime cache must repeat the fail-closed ordering refusal");
            assert!(runtime_error.contains(&expected_error), "{runtime_error}");
        }

        for admitted in [
            config_with(opa(false, Some(4000))),
            config_with(opa(true, None)),
            config_with(opa(true, Some(replay_priority - 1))),
        ] {
            validate_plugin_composition_candidate_with_real_ip_header_for_test(&admitted, None)
                .expect("candidate must admit OPA without a late header mutation");
            PluginCache::new(&admitted)
                .expect("runtime must admit OPA without a late header mutation");
        }
    }
}

/// An `opa` obligation destination that an authentication plugin on the same
/// chain owns as a credential location is refused on both admission
/// boundaries, whatever the owner's `hide_credentials` setting and whichever
/// equivalent spelling (ASCII case, `_` or `-`) names it (PR #6860 review).
#[test]
fn opa_obligation_destination_cannot_be_an_active_credential_location() {
    let owner = |owner_name: &str, hide_credentials: bool| {
        let mut config = json!({"hide_credentials": hide_credentials});
        let location_key = match owner_name {
            "key_auth" => "key_location",
            "jwt_auth" => "token_lookup",
            _ => panic!("unexpected credential owner {owner_name}"),
        };
        config[location_key] = json!("header:X-Account");
        make_plugin_config_with_json("owner", owner_name, config, PluginScope::Proxy, Some("p1"))
    };
    let opa = |destination: &str| {
        make_plugin_config_with_json(
            "opa",
            "opa",
            json!({
                "opa_host": "http://127.0.0.1:8181",
                "policy_path": "ferrum/authz/allow",
                "decision_request_headers": [destination]
            }),
            PluginScope::Proxy,
            Some("p1"),
        )
    };
    let config_with = |owner_name: &str, hide_credentials: bool, destination: &str| {
        make_config(
            vec![make_proxy("p1", "/api", vec!["owner", "opa"])],
            vec![owner(owner_name, hide_credentials), opa(destination)],
        )
    };

    for (owner_name, hide_credentials) in [
        ("key_auth", true),
        ("key_auth", false),
        ("jwt_auth", true),
        ("jwt_auth", false),
    ] {
        for destination in ["x-account", "X-Account", "x_account"] {
            let config = config_with(owner_name, hide_credentials, destination);
            let candidate_error =
                validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
                    .expect_err("candidate must refuse a credential-owned obligation destination");
            assert!(
                candidate_error.contains("decision_request_headers")
                    && candidate_error.contains(owner_name),
                "{owner_name} {destination} hide={hide_credentials}: {candidate_error}"
            );
            let runtime_error = PluginCache::new(&config)
                .err()
                .expect("runtime cache must repeat the refusal");
            assert!(
                runtime_error.contains("decision_request_headers")
                    && runtime_error.contains(owner_name),
                "{owner_name} {destination} hide={hide_credentials}: {runtime_error}"
            );
        }

        let unrelated = config_with(owner_name, hide_credentials, "x-tenant");
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&unrelated, None)
            .expect("an unrelated obligation destination composes with the credential owner");
        PluginCache::new(&unrelated)
            .expect("an unrelated obligation destination composes with the credential owner");
    }
}

/// WAF/OpenAPI bypass secrets and MCP session IDs are credential publishers
/// without being authentication plugins. Candidate views and runtime cache
/// construction must reject their conflicts before publishing a generation.
#[test]
fn opa_obligation_destination_cannot_be_a_non_auth_credential_location() {
    for owner_name in ["waf", "openapi_validator", "mcp_gateway"] {
        let mut owner_config = minimal_plugin_config(owner_name);
        match owner_name {
            "waf" => {
                owner_config["global_exemptions"] = json!({
                    "header_present": {"X-Account": "trusted-hop-shared-secret"}
                });
            }
            "openapi_validator" => {
                owner_config["bypass"] = json!({
                    "header_present": {"X-Account": "trusted-hop-shared-secret"}
                });
            }
            "mcp_gateway" => {
                owner_config["sessions"] = json!({"downstream_session_header": "X-Account"});
            }
            _ => unreachable!("all credential publishers are listed above"),
        }
        let config_with = |destination: &str, owner_enabled: bool| {
            let mut owner = make_plugin_config_with_json(
                "owner",
                owner_name,
                owner_config.clone(),
                PluginScope::Proxy,
                Some("p1"),
            );
            owner.enabled = owner_enabled;
            // Exercise built-in OPA detection through the priority wrapper.
            let mut opa = make_plugin_config_with_json(
                "opa",
                "opa",
                json!({
                    "opa_host": "http://127.0.0.1:8181",
                    "policy_path": "ferrum/authz/allow",
                    "decision_request_headers": [destination],
                    "fail_open": true
                }),
                PluginScope::Proxy,
                Some("p1"),
            );
            opa.priority_override = Some(ferrum_edge::plugins::priority::OPA + 1);
            make_config(
                vec![make_proxy("p1", "/api", vec!["owner", "opa"])],
                vec![owner, opa],
            )
        };

        for destination in ["x-account", "X-Account", "x_account"] {
            let config = config_with(destination, true);
            let candidate_error =
                validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
                    .expect_err("candidate must refuse non-authentication credential conflicts");
            let runtime_error = PluginCache::new(&config)
                .err()
                .expect("runtime construction must repeat the credential conflict refusal");
            for error in [candidate_error, runtime_error] {
                assert!(
                    error.contains("decision_request_headers") && error.contains(owner_name),
                    "{owner_name} {destination}: {error}"
                );
                assert!(!error.contains("trusted-hop-shared-secret"));
            }
        }

        for admitted in [
            config_with("x-tenant", true),
            config_with("x-account", false),
        ] {
            validate_plugin_composition_candidate_with_real_ip_header_for_test(&admitted, None)
                .expect("unrelated destinations and disabled owners must be admitted");
            PluginCache::new(&admitted)
                .expect("runtime must admit unrelated destinations and disabled owners");
        }
    }
}

#[test]
fn opa_obligations_check_custom_credential_publishers_on_overlapping_protocols() {
    struct CredentialPublisher {
        headers: Vec<String>,
        protocols: &'static [ProxyProtocol],
    }

    #[async_trait::async_trait]
    impl Plugin for CredentialPublisher {
        fn name(&self) -> &str {
            "custom_credential_publisher"
        }

        fn request_headers_to_redact(&self) -> &[String] {
            &self.headers
        }

        fn supported_protocols(&self) -> &'static [ProxyProtocol] {
            self.protocols
        }
    }

    let opa: Arc<dyn Plugin> = Arc::new(
        ferrum_edge::plugins::opa::Opa::new(
            &json!({
                "opa_host": "http://127.0.0.1:8181",
                "policy_path": "ferrum/authz/allow",
                "decision_request_headers": ["x-account"]
            }),
            PluginHttpClient::default(),
        )
        .expect("valid OPA config"),
    );
    for (protocols, conflicts) in [
        (ferrum_edge::plugins::HTTP_ONLY_PROTOCOLS, true),
        (ferrum_edge::plugins::TCP_ONLY_PROTOCOLS, false),
    ] {
        let plugins: Vec<Arc<dyn Plugin>> = vec![
            Arc::clone(&opa),
            Arc::new(CredentialPublisher {
                headers: vec!["X_Account".to_string()],
                protocols,
            }),
        ];
        let result =
            ferrum_edge::_test_support::validate_plugin_security_composition_for_test(&plugins);
        if conflicts {
            let error = result.expect_err("custom credential conflicts must fail admission");
            assert!(error.contains("custom_credential_publisher"), "{error}");
            assert!(error.contains("decision_request_headers"), "{error}");
        } else {
            result.expect("a stream-only credential publisher cannot conflict with OPA");
        }
    }
}

/// `ai_semantic_cache` answers a HIT from its final-request-body hook and the
/// final-body chain stops at the first `RejectBinary`, so a fail-closed
/// final-request-body policy ordered at or after the cache — by a
/// `priority_override` on either side — would be bypassed by every hit. Both
/// candidate admission and runtime cache construction must refuse that, while
/// the default ordering (and the documented `ai_federation` dispatcher after
/// the cache) stays admitted.
#[tokio::test]
async fn ai_semantic_cache_must_follow_every_final_request_body_policy() {
    let cache = |priority_override: Option<u16>| {
        let mut config = make_plugin_config(
            "cache",
            "ai_semantic_cache",
            PluginScope::Proxy,
            Some("p1"),
            true,
        );
        config.priority_override = priority_override;
        config
    };
    let waf = |priority_override: Option<u16>| {
        let mut config = make_plugin_config("waf", "waf", PluginScope::Proxy, Some("p1"), true);
        config.priority_override = priority_override;
        config
    };
    let compose = |plugins: Vec<PluginConfig>| {
        let ids: Vec<String> = plugins.iter().map(|plugin| plugin.id.clone()).collect();
        make_config(
            vec![make_proxy(
                "p1",
                "/api",
                ids.iter().map(String::as_str).collect(),
            )],
            plugins,
        )
    };

    for (label, config) in [
        (
            "cache overridden ahead of waf",
            compose(vec![cache(Some(2000)), waf(None)]),
        ),
        (
            "waf overridden after the cache",
            compose(vec![cache(None), waf(Some(5000))]),
        ),
        (
            "waf at the cache's priority",
            compose(vec![
                cache(None),
                waf(Some(ferrum_edge::plugins::priority::AI_SEMANTIC_CACHE)),
            ]),
        ),
    ] {
        let candidate_error =
            validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
                .expect_err(label);
        assert!(
            candidate_error.contains("must run before every ai_semantic_cache instance"),
            "{label}: {candidate_error}"
        );
        let runtime_error = PluginCache::new(&config)
            .err()
            .unwrap_or_else(|| panic!("{label}: runtime cache must repeat the refusal"));
        assert!(
            runtime_error.contains("must run before every ai_semantic_cache instance"),
            "{label}: {runtime_error}"
        );
    }

    let federation = |streaming: bool| {
        let mut config = json!({
            "providers": [{
                "name": "openai",
                "provider_type": "openai",
                "api_key": "sk-test-key",
                "model_patterns": ["gpt-*"]
            }]
        });
        if streaming {
            config["streaming"] = json!({"enabled": true});
        }
        make_plugin_config_with_json(
            "federation",
            "ai_federation",
            config,
            PluginScope::Proxy,
            Some("p1"),
        )
    };
    for (label, config) in [
        ("default ordering", compose(vec![waf(None), cache(None)])),
        (
            "buffered federation after the cache",
            compose(vec![waf(None), cache(None), federation(false)]),
        ),
        (
            "streaming federation after the cache",
            compose(vec![waf(None), cache(None), federation(true)]),
        ),
    ] {
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
            .unwrap_or_else(|error| panic!("{label} must be admitted: {error}"));
        if let Err(error) = PluginCache::new(&config) {
            panic!("{label} must build at runtime: {error}");
        }
    }
}

/// A body-rule `request_transformer` refuses an ambiguous JSON body from its
/// final request-body hook (GHSA-pq95-952r-2x32), so it is a finalized request
/// policy: an `ai_semantic_cache` hit ordered at or ahead of it would answer
/// before that refusal. Header/query-only instances never refuse there and keep
/// composing in any order.
#[tokio::test]
async fn ai_semantic_cache_must_follow_a_body_rule_request_transformer() {
    let cache = |priority_override: Option<u16>| {
        let mut config = make_plugin_config(
            "cache",
            "ai_semantic_cache",
            PluginScope::Proxy,
            Some("p1"),
            true,
        );
        config.priority_override = priority_override;
        config
    };
    let transformer = |rules: serde_json::Value, priority_override: Option<u16>| {
        let mut config = make_plugin_config_with_json(
            "transformer",
            "request_transformer",
            json!({ "rules": rules }),
            PluginScope::Proxy,
            Some("p1"),
        );
        config.priority_override = priority_override;
        config
    };
    let body_rules = || json!([{"operation": "remove", "target": "body", "key": "user.role"}]);
    let header_rules =
        || json!([{"operation": "add", "target": "header", "key": "x-tagged", "value": "1"}]);
    let compose = |plugins: Vec<PluginConfig>| {
        let ids: Vec<String> = plugins.iter().map(|plugin| plugin.id.clone()).collect();
        make_config(
            vec![make_proxy(
                "p1",
                "/api",
                ids.iter().map(String::as_str).collect(),
            )],
            plugins,
        )
    };

    for (label, config) in [
        (
            "cache overridden ahead of the transformer",
            compose(vec![cache(Some(2500)), transformer(body_rules(), None)]),
        ),
        (
            "transformer overridden after the cache",
            compose(vec![cache(None), transformer(body_rules(), Some(4100))]),
        ),
        (
            "transformer at the cache's priority",
            compose(vec![
                cache(None),
                transformer(
                    body_rules(),
                    Some(ferrum_edge::plugins::priority::AI_SEMANTIC_CACHE),
                ),
            ]),
        ),
    ] {
        let candidate_error =
            validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
                .expect_err(label);
        assert!(
            candidate_error.contains("must run before every ai_semantic_cache instance")
                && candidate_error.contains("request_transformer"),
            "{label}: {candidate_error}"
        );
        let runtime_error = PluginCache::new(&config)
            .err()
            .unwrap_or_else(|| panic!("{label}: runtime cache must repeat the refusal"));
        assert!(
            runtime_error.contains("must run before every ai_semantic_cache instance"),
            "{label}: {runtime_error}"
        );
    }

    for (label, config) in [
        (
            "default ordering",
            compose(vec![transformer(body_rules(), None), cache(None)]),
        ),
        (
            "header-only transformer after the cache",
            compose(vec![cache(None), transformer(header_rules(), Some(4100))]),
        ),
    ] {
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
            .unwrap_or_else(|error| panic!("{label} must be admitted: {error}"));
        if let Err(error) = PluginCache::new(&config) {
            panic!("{label} must build at runtime: {error}");
        }
    }
}

#[test]
fn candidate_security_validation_constructs_custom_capabilities_without_builtin_gate() {
    let source = include_str!("../../../src/plugin_cache.rs");
    let start = source
        .find("pub(crate) fn validate_plugin_security_composition_candidate(")
        .expect("candidate security validator must exist");
    let end = source[start..]
        .find("\nfn remove_shadowed_global_plugin(")
        .map(|offset| start + offset)
        .expect("candidate security validator boundary must exist");
    let candidate = &source[start..end];

    assert!(candidate.contains("crate::custom_plugins::custom_plugin_names()"));
    assert!(candidate.contains("is_security_composition_candidate_plugin("));
    assert!(candidate.contains("security_composition_capabilities("));
    assert!(candidate.contains("ServerlessSecurityCompositionPlugin"));
    assert!(candidate.contains("finalized_request_policy_composition_spec("));
    assert!(candidate.contains("FinalizedRequestPolicyCompositionPlugin"));
    let candidate_names_start = source
        .find("const SECURITY_COMPOSITION_PLUGIN_NAMES")
        .expect("security-composition candidate allowlist must exist");
    let candidate_names_end = source[candidate_names_start..]
        .find("];")
        .map(|offset| candidate_names_start + offset)
        .expect("security-composition candidate allowlist must terminate");
    let candidate_names = &source[candidate_names_start..candidate_names_end];
    assert!(
        candidate_names.contains("\"soap_ws_security\""),
        "candidate construction must include SOAP so custom auth capabilities cannot bypass its sole-auth gate"
    );
    assert!(
        candidate_names.contains("\"workload_metrics\""),
        "candidate construction must include every built-in request-header mutator so replay plugins cannot pass admission ahead of workload tracing rewrites"
    );
    for expensive_final_policy in [
        "waf",
        "openapi_validator",
        "body_validator",
        "request_size_limiting",
        "ai_tool_governor",
        "ai_semantic_firewall",
    ] {
        assert!(
            !candidate_names.contains(&format!("\"{expensive_final_policy}\"")),
            "{expensive_final_policy} must use the pure finalized-policy composition view, not full construction"
        );
    }
    let cheap_specs_start = source
        .find("const FINALIZED_REQUEST_POLICY_COMPOSITION_SPECS")
        .expect("cheap finalized-policy composition inventory must exist");
    let cheap_specs_end = source[cheap_specs_start..]
        .find("];")
        .map(|offset| cheap_specs_start + offset)
        .expect("cheap finalized-policy composition inventory must terminate");
    let cheap_specs = &source[cheap_specs_start..cheap_specs_end];
    for expensive_final_policy in [
        "waf",
        "openapi_validator",
        "body_validator",
        "request_size_limiting",
        "ai_tool_governor",
        "ai_semantic_firewall",
    ] {
        assert!(
            cheap_specs.contains(&format!("\"{expensive_final_policy}\"")),
            "candidate admission must inventory {expensive_final_policy} in the pure capability view"
        );
    }
    let effective_chain_start = source
        .find("fn validate_plugin_security_composition(")
        .expect("effective-chain security validator must exist");
    let effective_chain = &source[effective_chain_start..start];
    assert!(
        effective_chain.contains("is_builtin_named(plugin, \"soap_ws_security\")")
            && effective_chain.contains("plugin.is_auth_plugin()"),
        "effective-chain validation must derive authentication participation from constructed capabilities"
    );
    assert!(candidate.contains("prepare_plugin_chain("));
    let assembly_start = source.find("fn prepare_plugin_chain(").unwrap();
    let assembly = &source[assembly_start..start];
    assert!(assembly.contains("validate_plugin_security_composition(plugins)"));
}

fn enforces_finalized_request_policy_override_returns_true(source: &str, fn_offset: usize) -> bool {
    let after = &source[fn_offset..];
    let open = match after.find('{') {
        Some(idx) => idx,
        None => return false,
    };
    let mut depth = 0usize;
    let mut close = None;
    for (i, ch) in after[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = match close {
        Some(idx) => idx,
        None => return false,
    };
    let body = &after[open + 1..close];
    let mut expr = String::new();
    for line in body.lines() {
        let line = line.split("//").next().unwrap_or(line).trim();
        if !line.is_empty() {
            if !expr.is_empty() {
                expr.push(' ');
            }
            expr.push_str(line);
        }
    }
    expr == "true"
}

#[test]
fn finalized_request_policy_candidate_inventory_covers_every_builtin_override() {
    // Mechanically pin candidate admission inventories against every production
    // Plugin override of enforces_finalized_request_policy() so a new final
    // validator cannot ship without either full construction or the cheap view.
    let cache_source = include_str!("../../../src/plugin_cache.rs");
    let full_names_start = cache_source
        .find("const SECURITY_COMPOSITION_PLUGIN_NAMES")
        .expect("security-composition allowlist must exist");
    let full_names_end = cache_source[full_names_start..]
        .find("];")
        .map(|offset| full_names_start + offset)
        .expect("security-composition allowlist must terminate");
    let full_names = &cache_source[full_names_start..full_names_end];
    let cheap_specs_start = cache_source
        .find("const FINALIZED_REQUEST_POLICY_COMPOSITION_SPECS")
        .expect("cheap finalized-policy inventory must exist");
    let cheap_specs_end = cache_source[cheap_specs_start..]
        .find("];")
        .map(|offset| cheap_specs_start + offset)
        .expect("cheap finalized-policy inventory must terminate");
    let cheap_specs = &cache_source[cheap_specs_start..cheap_specs_end];

    let plugins_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/plugins");
    let mut plugin_sources = Vec::new();
    for entry in std::fs::read_dir(&plugins_dir).expect("src/plugins must be readable") {
        let entry = entry.expect("directory entry");
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            plugin_sources.push(std::fs::read_to_string(&path).expect("read plugin source"));
        } else if path.is_dir() {
            let mod_rs = path.join("mod.rs");
            if mod_rs.is_file() {
                plugin_sources.push(std::fs::read_to_string(&mod_rs).expect("read plugin mod"));
            }
        }
    }

    let mut found = Vec::new();
    for source in &plugin_sources {
        let mut search = source.as_str();
        while let Some(offset) = search.find("fn enforces_finalized_request_policy") {
            if enforces_finalized_request_policy_override_returns_true(search, offset) {
                // Walk backward to the nearest `fn name(&self)` return literal.
                let before = &search[..offset];
                let name_fn = before
                    .rfind("fn name(&self)")
                    .expect("enforces_finalized_request_policy override must follow fn name()");
                let name_slice = &before[name_fn..];
                let quote = name_slice
                    .find('"')
                    .expect("plugin name() must return a string literal");
                let rest = &name_slice[quote + 1..];
                let end = rest.find('"').expect("plugin name literal must terminate");
                found.push(rest[..end].to_string());
            }
            search = &search[offset + "fn enforces_finalized_request_policy".len()..];
        }
    }
    found.sort();
    found.dedup();
    assert!(
        !found.is_empty(),
        "expected at least one enforces_finalized_request_policy override"
    );

    for plugin_name in &found {
        let in_full = full_names.contains(&format!("\"{plugin_name}\""));
        let in_cheap = cheap_specs.contains(&format!("\"{plugin_name}\""));
        assert!(
            in_full ^ in_cheap,
            "{plugin_name} must appear in exactly one candidate inventory \
             (SECURITY_COMPOSITION_PLUGIN_NAMES or FINALIZED_REQUEST_POLICY_COMPOSITION_SPECS); \
             full={in_full} cheap={in_cheap}"
        );
    }
}

/// Built-ins whose `request_headers_to_redact()` names are deliberately not
/// candidate-visible: candidate admission neither constructs them nor gives
/// them a stand-in credential parser. Each entry names the only header the
/// plugin can publish, and that header must be one `opa`
/// `decision_request_headers` already refuses at config parse, so the
/// candidate-time `opa` obligation refusal cannot miss it.
const CREDENTIAL_PUBLISHER_CANDIDATE_EXEMPTIONS: &[(&str, &str)] = &[
    // `ldap_auth` always publishes exactly `authorization`.
    ("ldap_auth", "authorization"),
];

/// The body of the function whose `fn` keyword starts at `fn_offset`, with
/// line comments removed and whitespace squeezed out.
fn squeezed_fn_body(source: &str, fn_offset: usize) -> Option<String> {
    let after = &source[fn_offset..];
    let open = after.find('{')?;
    let mut depth = 0usize;
    let mut close = None;
    for (i, ch) in after[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                // Braces inside string or char literals are not parsed; an
                // unbalanced one ends the scan instead of underflowing.
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let body = &after[open + 1..close?];
    Some(
        body.lines()
            .map(|line| line.split("//").next().unwrap_or(line))
            .flat_map(str::chars)
            .filter(|ch| !ch.is_whitespace())
            .collect(),
    )
}

/// The name a built-in plugin reports: the string literal after the nearest
/// preceding `fn name(&self) -> &str {` or `impl_auth_plugin!(` invocation.
fn reported_plugin_name(before: &str) -> Option<String> {
    let marker = [
        before.rfind("fn name(&self) -> &str {"),
        before.rfind("impl_auth_plugin!("),
    ]
    .into_iter()
    .flatten()
    .max()?;
    let rest = &before[marker..];
    let rest = &rest[rest.find('"')? + 1..];
    Some(rest[..rest.find('"')?].to_string())
}

fn collect_plugin_sources(dir: &std::path::Path, out: &mut Vec<(std::path::PathBuf, String)>) {
    for entry in std::fs::read_dir(dir).expect("plugin source directory must be readable") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            collect_plugin_sources(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            let source = std::fs::read_to_string(&path).expect("read plugin source");
            out.push((path, source));
        }
    }
}

#[test]
fn every_request_header_redaction_publisher_is_candidate_visible() {
    // `opa` refuses a `decision_request_headers` destination that any plugin
    // on the chain publishes through `request_headers_to_redact()`, and the
    // admin write sees only the candidate view of that chain. A built-in that
    // publishes credential names but is neither fully constructed
    // (SECURITY_COMPOSITION_PLUGIN_NAMES) nor given a stand-in parser in the
    // cheap finalized-policy view would let a write persist an obligation that
    // every later cache rebuild refuses. Pin every production override.
    let cache_source = include_str!("../../../src/plugin_cache.rs");
    let bounded = |start: &str, end: &str| -> &'static str {
        let from = cache_source
            .find(start)
            .unwrap_or_else(|| panic!("{start} must exist"));
        let to = cache_source[from..]
            .find(end)
            .map(|offset| from + offset)
            .unwrap_or_else(|| panic!("{start} must terminate"));
        &cache_source[from..to]
    };
    let full_names = bounded("const SECURITY_COMPOSITION_PLUGIN_NAMES", "];");
    let cheap_specs = bounded("const FINALIZED_REQUEST_POLICY_COMPOSITION_SPECS", "];");
    let stand_in_parsers = bounded(
        "let credential_headers = match spec.name {",
        "_ => Ok(Vec::new()),",
    );

    let plugins_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/plugins");
    let mut sources = Vec::new();
    collect_plugin_sources(&plugins_dir, &mut sources);

    let mut publishers: Vec<(String, std::path::PathBuf)> = Vec::new();
    for (path, source) in &sources {
        let mut offset = 0;
        while let Some(found) = source[offset..].find("fn request_headers_to_redact(&self)") {
            let at = offset + found;
            offset = at + "fn request_headers_to_redact(&self)".len();
            let body = squeezed_fn_body(source, at)
                .unwrap_or_else(|| panic!("{}: request_headers_to_redact() body", path.display()));
            // The `Plugin` trait default publishes nothing.
            if body == "&[]" {
                continue;
            }
            let name = reported_plugin_name(&source[..at]).unwrap_or_else(|| {
                panic!(
                    "{}: request_headers_to_redact() override must follow the plugin's name()",
                    path.display()
                )
            });
            publishers.push((name, path.clone()));
        }
    }
    publishers.sort();
    publishers.dedup();
    assert!(
        publishers.iter().any(|(name, _)| name == "key_auth")
            && publishers.iter().any(|(name, _)| name == "waf"),
        "the scan must find the known macro-implemented and direct publishers: {publishers:?}"
    );

    for (name, path) in &publishers {
        let quoted = format!("\"{name}\"");
        let constructed = full_names.contains(&quoted);
        let parsed = cheap_specs.contains(&quoted)
            && stand_in_parsers
                .find(&format!("{quoted} =>"))
                .map(|start| {
                    let arm = &stand_in_parsers[start + quoted.len() + 3..];
                    &arm[..arm.find("=>").unwrap_or(arm.len())]
                })
                .is_some_and(|arm| arm.contains("credential_headers_for_composition("));
        let exemption = CREDENTIAL_PUBLISHER_CANDIDATE_EXEMPTIONS
            .iter()
            .find(|(exempt, _)| exempt == name);
        assert!(
            constructed || parsed || exemption.is_some(),
            "{name} ({}) publishes request_headers_to_redact() but candidate admission cannot \
             see it: add it to SECURITY_COMPOSITION_PLUGIN_NAMES, give its \
             FINALIZED_REQUEST_POLICY_COMPOSITION_SPECS entry a credential_headers_for_composition \
             stand-in parser, or record a reserved-name exemption",
            path.display()
        );
        assert!(
            exemption.is_none() || !(constructed || parsed),
            "{name} is candidate-visible, so its exemption is stale"
        );
    }

    for (exempt, header) in CREDENTIAL_PUBLISHER_CANDIDATE_EXEMPTIONS {
        let (_, path) = publishers
            .iter()
            .find(|(name, _)| name == exempt)
            .unwrap_or_else(|| panic!("exemption {exempt} names no current publisher"));
        let source = std::fs::read_to_string(path).expect("read exempt plugin source");
        let squeezed: String = source.chars().filter(|ch| !ch.is_whitespace()).collect();
        let published = format!("request_headers_to_redact:vec![\"{header}\".to_string()],");
        let mut initializers = 0;
        let mut rest = squeezed.as_str();
        while let Some(at) = rest.find("request_headers_to_redact:") {
            let tail = &rest[at..];
            if !tail.starts_with("request_headers_to_redact:Vec<String>,") {
                assert!(
                    tail.starts_with(&published),
                    "{exempt} may publish only {header:?}: {}",
                    tail.chars().take(120).collect::<String>()
                );
                initializers += 1;
            }
            rest = &tail["request_headers_to_redact:".len()..];
        }
        assert!(initializers >= 1, "{exempt}: publisher initializer");
        assert!(
            !squeezed.contains("request_headers_to_redact.push(")
                && !squeezed.contains("request_headers_to_redact.extend("),
            "{exempt} must not grow its published names at runtime"
        );

        let opa = |destination: &str| {
            json!({
                "opa_host": "http://127.0.0.1:8181",
                "policy_path": "ferrum/authz/allow",
                "decision_request_headers": [destination],
            })
        };
        assert!(
            ferrum_edge::plugins::validate_plugin_config("opa", &opa("x-tenant")).is_ok(),
            "control: an ordinary obligation destination is accepted"
        );
        assert!(
            ferrum_edge::plugins::validate_plugin_config("opa", &opa(header)).is_err(),
            "opa must refuse {header:?} at parse, which is what exempts {exempt}"
        );
    }
}

#[test]
fn candidate_rejects_legacy_early_egress_with_omitted_final_policy_validators() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }

    let early_egress = || {
        make_plugin_config_with_json(
            "early-egress",
            "example_plugin",
            json!({"egresses_request_body_before_finalization": true}),
            PluginScope::Proxy,
            Some("p1"),
        )
    };

    // HTTP-only representative previously absent from the candidate allowlist.
    let openapi = make_plugin_config_with_json(
        "openapi",
        "openapi_validator",
        json!({
            "operations": [{
                "method": "GET",
                "path_template": "/health",
                "path_regex": "^/health$",
                "responses": {
                    "200": {
                        "content": {
                            "application/json": { "type": "object" }
                        }
                    }
                }
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let http_only = make_config(
        vec![make_proxy("p1", "/api", vec!["early-egress", "openapi"])],
        vec![early_egress(), openapi],
    );
    let candidate_error =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&http_only, None)
            .expect_err("candidate admission must reject early egress + openapi_validator");
    assert!(
        candidate_error.contains("example_plugin")
            && candidate_error.contains("openapi_validator")
            && candidate_error.contains("final request-body policy"),
        "got: {candidate_error}"
    );
    let runtime_error = PluginCache::new(&http_only)
        .err()
        .expect("runtime cache must repeat the fail-closed refusal");
    assert!(
        runtime_error.contains("example_plugin")
            && runtime_error.contains("openapi_validator")
            && runtime_error.contains("final request-body policy"),
        "got: {runtime_error}"
    );

    // HTTP+gRPC representative previously absent from the candidate allowlist.
    let size_limit = make_plugin_config_with_json(
        "size",
        "request_size_limiting",
        json!({"max_bytes": 1048576}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let http_grpc = make_config(
        vec![make_proxy("p1", "/api", vec!["early-egress", "size"])],
        vec![early_egress(), size_limit],
    );
    let candidate_error =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&http_grpc, None)
            .expect_err("candidate admission must reject early egress + request_size_limiting");
    assert!(
        candidate_error.contains("example_plugin")
            && candidate_error.contains("request_size_limiting")
            && candidate_error.contains("final request-body policy"),
        "got: {candidate_error}"
    );
    let runtime_error = PluginCache::new(&http_grpc)
        .err()
        .expect("runtime cache must repeat the fail-closed refusal");
    assert!(
        runtime_error.contains("example_plugin")
            && runtime_error.contains("request_size_limiting")
            && runtime_error.contains("final request-body policy"),
        "got: {runtime_error}"
    );

    // Unrelated protocols: TCP-only early egress must not collide with an
    // HTTP-only final validator on the shared proxy chain.
    let tcp_egress = make_plugin_config_with_json(
        "early-egress",
        "example_plugin",
        json!({
            "protocol": "tcp",
            "egresses_request_body_before_finalization": true
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let openapi_safe = make_plugin_config_with_json(
        "openapi",
        "openapi_validator",
        json!({
            "operations": [{
                "method": "GET",
                "path_template": "/health",
                "path_regex": "^/health$",
                "responses": {
                    "200": {
                        "content": {
                            "application/json": { "type": "object" }
                        }
                    }
                }
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let safe = make_config(
        vec![make_proxy("p1", "/api", vec!["early-egress", "openapi"])],
        vec![tcp_egress, openapi_safe],
    );
    validate_plugin_composition_candidate_with_real_ip_header_for_test(&safe, None)
        .expect("TCP-only early egress must compose with an HTTP-only final validator");
    PluginCache::new(&safe)
        .expect("runtime cache must admit unrelated-protocol early egress + openapi");
}

#[test]
fn candidate_and_runtime_agree_on_early_egress_with_stream_enabled_waf() {
    // Stream-enabled WAF advertises ALL_PROTOCOLS at runtime while the cheap
    // candidate view stays on HTTP_FAMILY. The body-policy collision gate is
    // scoped to HTTP/gRPC, so TCP-only early egress must admit on both paths
    // and HTTP early egress must still fail closed on both.
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }

    let stream_waf = || {
        make_plugin_config_with_json(
            "waf",
            "waf",
            json!({
                "include_default_rules": false,
                "stream": {
                    "signatures": [{
                        "id": "STREAM-EARLY-EGRESS-1",
                        "pattern": "(?i)union\\s+select"
                    }]
                }
            }),
            PluginScope::Proxy,
            Some("p1"),
        )
    };

    let tcp_egress = make_plugin_config_with_json(
        "early-egress",
        "example_plugin",
        json!({
            "protocol": "tcp",
            "egresses_request_body_before_finalization": true
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let tcp_safe = make_config(
        vec![make_proxy("p1", "/api", vec!["early-egress", "waf"])],
        vec![tcp_egress, stream_waf()],
    );
    validate_plugin_composition_candidate_with_real_ip_header_for_test(&tcp_safe, None)
        .expect("candidate admission must admit TCP-only early egress with stream-enabled WAF");
    PluginCache::new(&tcp_safe)
        .expect("runtime PluginCache must admit TCP-only early egress with stream-enabled WAF");

    let http_egress = make_plugin_config_with_json(
        "early-egress",
        "example_plugin",
        json!({"egresses_request_body_before_finalization": true}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let http_collision = make_config(
        vec![make_proxy("p1", "/api", vec!["early-egress", "waf"])],
        vec![http_egress, stream_waf()],
    );
    let candidate_error =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&http_collision, None)
            .expect_err(
                "candidate admission must reject HTTP early egress with stream-enabled WAF",
            );
    assert!(
        candidate_error.contains("example_plugin")
            && candidate_error.contains("waf")
            && candidate_error.contains("final request-body policy"),
        "got: {candidate_error}"
    );
    let runtime_error = PluginCache::new(&http_collision)
        .err()
        .expect("runtime cache must reject HTTP early egress with stream-enabled WAF");
    assert!(
        runtime_error.contains("example_plugin")
            && runtime_error.contains("waf")
            && runtime_error.contains("final request-body policy"),
        "got: {runtime_error}"
    );
}

#[tokio::test]
async fn transcript_audit_must_precede_every_request_deduplication_instance() {
    let audit_config = || {
        make_plugin_config_with_json(
            "audit",
            "ai_transcript_audit",
            json!({
                "capture": {
                    "request": true,
                    "response": true
                },
                "sink": {
                    "type": "http",
                    "endpoint_url": "https://audit.example.com/ingest"
                }
            }),
            PluginScope::Proxy,
            Some("p1"),
        )
    };
    let dedup_config = || {
        make_plugin_config(
            "dedup",
            "request_deduplication",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )
    };

    let valid = make_config(
        vec![make_proxy("p1", "/api", vec!["audit", "dedup"])],
        vec![audit_config(), dedup_config()],
    );
    validate_plugin_composition_candidate_with_real_ip_header_for_test(&valid, None)
        .expect("default audit priority must stage before deduplication");
    PluginCache::new(&valid).expect("runtime cache must accept the safe order");

    for invalid_priority in [3010, 3020] {
        let mut audit = audit_config();
        audit.priority_override = Some(invalid_priority);
        let invalid = make_config(
            vec![make_proxy("p1", "/api", vec!["audit", "dedup"])],
            vec![audit, dedup_config()],
        );
        let candidate_error =
            validate_plugin_composition_candidate_with_real_ip_header_for_test(&invalid, None)
                .expect_err("candidate write must reject audit after/equal to deduplication");
        assert!(
            candidate_error.contains("must run before every request_deduplication"),
            "priority={invalid_priority}, got: {candidate_error}"
        );
        let runtime_error = PluginCache::new(&invalid)
            .err()
            .expect("runtime cache must repeat the fail-closed ordering check");
        assert!(
            runtime_error.contains("must run before every request_deduplication"),
            "priority={invalid_priority}, got: {runtime_error}"
        );
    }
}

#[test]
fn candidate_serverless_composition_uses_pure_capabilities_not_runtime_credentials() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "function"])],
        vec![
            make_plugin_config(
                "dedup",
                "request_deduplication",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config_with_json(
                "function",
                "serverless_function",
                json!({
                    "provider": "aws_lambda",
                    "mode": "terminate",
                    // Pin an explicit region so runtime construction reaches the
                    // malformed-credential check deterministically instead of
                    // depending on an ambient AWS_REGION / AWS_DEFAULT_REGION.
                    "aws_region": "us-east-1",
                    "aws_access_key_id": 7
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );

    validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
        .expect("candidate composition must not construct an environment-bound AWS client");
    let runtime_error = PluginCache::new(&config)
        .err()
        .expect("runtime construction must still reject malformed credentials");
    assert!(
        runtime_error.contains("aws_access_key_id"),
        "{runtime_error}"
    );
}

#[test]
fn candidate_serverless_pure_capabilities_reject_unsafe_order_and_allow_finalized_body_egress() {
    let mut terminal = make_plugin_config_with_json(
        "function",
        "serverless_function",
        json!({
            "provider": "aws_lambda",
            "mode": "terminate",
            "aws_access_key_id": 7
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    terminal.priority_override = Some(2700);
    let unsafe_order = make_config(
        vec![make_proxy("p1", "/api", vec!["function", "dedup"])],
        vec![
            terminal,
            make_plugin_config(
                "dedup",
                "request_deduplication",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let order_error =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&unsafe_order, None)
            .expect_err("pure terminate capability must retain dedup ordering enforcement");
    assert!(
        order_error.contains("request_deduplication"),
        "{order_error}"
    );

    let transformed_body = make_config(
        vec![make_proxy("p1", "/api", vec!["function", "transform"])],
        vec![
            make_plugin_config_with_json(
                "function",
                "serverless_function",
                json!({
                    "provider": "aws_lambda",
                    "forward_body": true,
                    "aws_access_key_id": 7
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "transform",
                "request_transformer",
                json!({
                    "rules": [{
                        "operation": "add",
                        "target": "body",
                        "key": "x",
                        "value": true
                    }]
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    validate_plugin_composition_candidate_with_real_ip_header_for_test(&transformed_body, None)
        .expect("finalized forward_body egress must compose with request-body transforms");
}

#[test]
fn terminate_serverless_must_run_after_every_request_deduplication_instance() {
    for serverless_priority in [2700, 3010] {
        let mut serverless = make_plugin_config_with_json(
            "terminal-function",
            "serverless_function",
            json!({
                "provider": "azure_functions",
                "function_url": "https://example.com/function",
                "mode": "terminate"
            }),
            PluginScope::Proxy,
            Some("p1"),
        );
        serverless.priority_override = Some(serverless_priority);
        let config = make_config(
            vec![make_proxy("p1", "/api", vec!["dedup", "terminal-function"])],
            vec![
                make_plugin_config(
                    "dedup",
                    "request_deduplication",
                    PluginScope::Proxy,
                    Some("p1"),
                    true,
                ),
                serverless,
            ],
        );

        let error = PluginCache::new(&config)
            .err()
            .unwrap_or_else(|| panic!("unsafe serverless priority {serverless_priority} admitted"));
        assert!(error.contains("serverless_function"), "{error}");
        assert!(error.contains("request_deduplication"), "{error}");
    }
}

#[test]
fn request_deduplication_rejects_unwitnessable_request_mutation_order_and_body() {
    let dedup = || {
        make_plugin_config(
            "dedup",
            "request_deduplication",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )
    };

    let mut late_route_dispatch = make_plugin_config(
        "route-dispatch",
        "mesh_route_dispatch",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    late_route_dispatch.priority_override = Some(3020);
    let late_route_config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "route-dispatch"])],
        vec![dedup(), late_route_dispatch],
    );
    let late_route_error = validate_plugin_composition_candidate_with_real_ip_header_for_test(
        &late_route_config,
        None,
    )
    .expect_err("deduplication must observe the final route destination");
    assert!(
        late_route_error.contains("mesh_route_dispatch")
            && late_route_error.contains("headers/query/destination"),
        "{late_route_error}"
    );

    let mut late_headers = make_plugin_config_with_json(
        "transform",
        "request_transformer",
        json!({
            "rules": [{
                "operation": "add",
                "target": "header",
                "key": "x-operation",
                "value": "v2"
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    late_headers.priority_override = Some(3010);
    let late_headers_config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "transform"])],
        vec![dedup(), late_headers],
    );
    let late_headers_error = validate_plugin_composition_candidate_with_real_ip_header_for_test(
        &late_headers_config,
        None,
    )
    .expect_err("deduplication must observe request-transformer header/query output");
    assert!(
        late_headers_error.contains("fingerprint headers/query"),
        "{late_headers_error}"
    );

    let mut late_query = make_plugin_config_with_json(
        "transform",
        "request_transformer",
        json!({
            "rules": [{
                "operation": "add",
                "target": "query",
                "key": "operation",
                "value": "v2"
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    late_query.priority_override = Some(3020);
    let late_query_config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "transform"])],
        vec![dedup(), late_query],
    );
    let late_query_error = validate_plugin_composition_candidate_with_real_ip_header_for_test(
        &late_query_config,
        None,
    )
    .expect_err("query-only mutation after deduplication must be rejected");
    assert!(
        late_query_error.contains("fingerprint headers/query"),
        "{late_query_error}"
    );

    let safe_query = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "transform"])],
        vec![
            dedup(),
            make_plugin_config_with_json(
                "transform",
                "request_transformer",
                json!({
                    "rules": [{
                        "operation": "add",
                        "target": "query",
                        "key": "operation",
                        "value": "v2"
                    }]
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    validate_plugin_composition_candidate_with_real_ip_header_for_test(&safe_query, None)
        .expect("the default transformer order runs before deduplication");
    PluginCache::new(&safe_query)
        .expect("runtime construction must accept the observable query-transform order");

    let late_headers_config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "compression"])],
        vec![
            dedup(),
            make_plugin_config_with_json(
                "compression",
                "compression",
                json!({}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let late_headers_error = validate_plugin_composition_candidate_with_real_ip_header_for_test(
        &late_headers_config,
        None,
    )
    .expect_err("a later built-in header mutation must be rejected");
    assert!(
        late_headers_error.contains("compression")
            && late_headers_error.contains("fingerprint headers/query"),
        "{late_headers_error}"
    );
    let runtime_error = PluginCache::new(&late_headers_config)
        .err()
        .expect("runtime construction must repeat the later-header refusal");
    assert!(
        runtime_error.contains("compression")
            && runtime_error.contains("fingerprint headers/query"),
        "{runtime_error}"
    );

    let body_config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "transform"])],
        vec![
            dedup(),
            make_plugin_config_with_json(
                "transform",
                "request_transformer",
                json!({
                    "rules": [{
                        "operation": "add",
                        "target": "body",
                        "key": "operation",
                        "value": "rewritten"
                    }]
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let candidate_error =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&body_config, None)
            .expect_err("candidate admission must reject a post-lookup body policy");
    assert!(
        candidate_error.contains("backend-visible body policy"),
        "{candidate_error}"
    );
    let runtime_error = PluginCache::new(&body_config)
        .err()
        .expect("runtime construction must repeat the body-policy refusal");
    assert!(
        runtime_error.contains("backend-visible body policy"),
        "{runtime_error}"
    );
}

#[test]
fn response_caching_rejects_unwitnessable_request_mutation_order_and_body() {
    let cache = || {
        make_plugin_config(
            "cache",
            "response_caching",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )
    };

    let mut late_query = make_plugin_config_with_json(
        "transform",
        "request_transformer",
        json!({
            "rules": [{
                "operation": "add",
                "target": "query",
                "key": "tenant",
                "value": "later"
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    late_query.priority_override = Some(3600);
    let late_query_config = make_config(
        vec![make_proxy("p1", "/api", vec!["cache", "transform"])],
        vec![cache(), late_query],
    );
    let candidate_error = validate_plugin_composition_candidate_with_real_ip_header_for_test(
        &late_query_config,
        None,
    )
    .expect_err("cache lookup must run after the final query mutation");
    assert!(
        candidate_error.contains("before the final backend-visible headers/query/destination"),
        "{candidate_error}"
    );
    let runtime_error = PluginCache::new(&late_query_config)
        .err()
        .expect("runtime construction must repeat the mutation-order refusal");
    assert!(
        runtime_error.contains("before the final backend-visible headers/query/destination"),
        "{runtime_error}"
    );

    let mut late_route_dispatch = make_plugin_config(
        "route-dispatch",
        "mesh_route_dispatch",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    late_route_dispatch.priority_override = Some(3600);
    let late_route_config = make_config(
        vec![make_proxy("p1", "/api", vec!["cache", "route-dispatch"])],
        vec![cache(), late_route_dispatch],
    );
    let late_route_error = validate_plugin_composition_candidate_with_real_ip_header_for_test(
        &late_route_config,
        None,
    )
    .expect_err("cache lookup must run after the final route destination");
    assert!(
        late_route_error.contains("mesh_route_dispatch")
            && late_route_error.contains("headers/query/destination"),
        "{late_route_error}"
    );

    let safe_query = make_config(
        vec![make_proxy("p1", "/api", vec!["cache", "transform"])],
        vec![
            cache(),
            make_plugin_config_with_json(
                "transform",
                "request_transformer",
                json!({
                    "rules": [{
                        "operation": "add",
                        "target": "query",
                        "key": "tenant",
                        "value": "earlier"
                    }]
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    validate_plugin_composition_candidate_with_real_ip_header_for_test(&safe_query, None)
        .expect("default query transformation precedes cache lookup");
    PluginCache::new(&safe_query).expect("runtime cache must accept the observable order");

    let body_config = make_config(
        vec![make_proxy("p1", "/api", vec!["cache", "transform"])],
        vec![
            cache(),
            make_plugin_config_with_json(
                "transform",
                "request_transformer",
                json!({
                    "rules": [{
                        "operation": "add",
                        "target": "body",
                        "key": "tenant",
                        "value": "synthesized"
                    }]
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let candidate_error =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&body_config, None)
            .expect_err("a post-lookup body transform must fail closed");
    assert!(
        candidate_error.contains("later transform could synthesize backend-visible bytes"),
        "{candidate_error}"
    );
    let runtime_error = PluginCache::new(&body_config)
        .err()
        .expect("runtime cache must repeat the body-policy refusal");
    assert!(
        runtime_error.contains("later transform could synthesize backend-visible bytes"),
        "{runtime_error}"
    );
}

#[test]
fn safe_serverless_dedup_order_and_pre_proxy_override_are_admitted() {
    let terminate_default = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "terminal-function"])],
        vec![
            make_plugin_config(
                "dedup",
                "request_deduplication",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config_with_json(
                "terminal-function",
                "serverless_function",
                json!({
                    "provider": "azure_functions",
                    "function_url": "https://example.com/function",
                    "mode": "terminate"
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    PluginCache::new(&terminate_default).expect("default dedup order is safe");

    let mut pre_proxy = make_plugin_config_with_json(
        "policy-function",
        "serverless_function",
        json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/function",
            "mode": "pre_proxy"
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    pre_proxy.priority_override = Some(2700);
    let pre_proxy_config = make_config(
        vec![make_proxy("p1", "/api", vec!["dedup", "policy-function"])],
        vec![
            make_plugin_config(
                "dedup",
                "request_deduplication",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            pre_proxy,
        ],
    );
    PluginCache::new(&pre_proxy_config)
        .expect("pre_proxy serverless does not produce a terminal replay obligation");
}

#[test]
fn test_proxy_count() {
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec![]),
            make_proxy("p3", "/admin", vec![]),
        ],
        vec![],
    );
    let cache = PluginCache::new(&config).unwrap();

    assert_eq!(cache.proxy_count(), 3);
}

#[test]
fn test_request_body_buffering_upper_bound_is_config_sensitive() {
    let config = make_config(
        vec![
            make_proxy("cors-no-body", "/cors", vec!["cors-no-body-plugin"]),
            make_proxy(
                "graphql-guarded",
                "/gql-guarded",
                vec!["graphql-guarded-plugin"],
            ),
            make_proxy(
                "response-only",
                "/response-only",
                vec!["response-only-plugin"],
            ),
            make_proxy("request-xml", "/request-xml", vec!["request-xml-plugin"]),
        ],
        vec![
            PluginConfig {
                labels: Default::default(),
                id: "cors-no-body-plugin".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "cors".to_string(),
                config: json!({"allowed_origins": ["*"]}),
                scope: PluginScope::Proxy,
                proxy_id: Some("cors-no-body".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
            PluginConfig {
                labels: Default::default(),
                id: "graphql-guarded-plugin".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "graphql".to_string(),
                config: json!({"max_depth": 4}),
                scope: PluginScope::Proxy,
                proxy_id: Some("graphql-guarded".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
            PluginConfig {
                labels: Default::default(),
                id: "response-only-plugin".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "body_validator".to_string(),
                config: json!({"response_required_fields": ["id"]}),
                scope: PluginScope::Proxy,
                proxy_id: Some("response-only".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
            PluginConfig {
                labels: Default::default(),
                id: "request-xml-plugin".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "body_validator".to_string(),
                config: json!({"validate_xml": true}),
                scope: PluginScope::Proxy,
                proxy_id: Some("request-xml".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
        ],
    );

    let cache = PluginCache::new(&config).unwrap();

    assert!(!cache.requires_request_body_buffering("ferrum", "cors-no-body"));
    assert!(cache.requires_request_body_buffering("ferrum", "graphql-guarded"));
    assert!(!cache.requires_request_body_buffering("ferrum", "response-only"));
    assert!(cache.requires_request_body_buffering("ferrum", "request-xml"));
}

// ---- Plugin priority ordering ----

#[test]
fn test_plugins_sorted_by_priority() {
    // Add plugins in reverse priority order — cache should sort them
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
            make_plugin_config("ps1", "key_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config("ps2", "cors", PluginScope::Proxy, Some("p1"), true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 3);
    // CORS (100) < key_auth (1200) < stdout_logging (9000)
    assert_eq!(plugins[0].name(), "cors");
    assert_eq!(plugins[1].name(), "key_auth");
    assert_eq!(plugins[2].name(), "stdout_logging");
}

#[test]
fn test_full_plugin_priority_chain() {
    // All major plugin types — verify the complete ordering
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["ps1", "ps2", "ps3", "ps4", "ps5", "ps6"],
        )],
        vec![
            // Global: logging
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
            // Proxy-scoped: add in scrambled order
            make_plugin_config(
                "ps1",
                "access_control",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "ps2",
                "request_transformer",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config("ps3", "cors", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config("ps4", "rate_limiting", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config("ps5", "key_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "ps6",
                "response_transformer",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    let names: Vec<&str> = plugins.iter().map(|p| p.name()).collect();
    assert_eq!(
        names,
        vec![
            "cors",                 // 100  — Early
            "key_auth",             // 1200 — AuthN
            "access_control",       // 2000 — AuthZ
            "rate_limiting",        // 2900 — AuthZ (tail)
            "request_transformer",  // 3000 — Transform
            "response_transformer", // 4000 — Response
            "stdout_logging",       // 9000 — Logging
        ]
    );
}

#[tokio::test]
async fn test_cors_preflight_runs_before_request_termination() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            PluginConfig {
                labels: Default::default(),
                id: "ps1".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "request_termination".to_string(),
                config: json!({"status_code": 503, "message": "maintenance"}),
                scope: PluginScope::Proxy,
                proxy_id: Some("p1".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
            PluginConfig {
                labels: Default::default(),
                id: "ps2".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "cors".to_string(),
                config: json!({"allowed_origins": ["https://app.example.com"]}),
                scope: PluginScope::Proxy,
                proxy_id: Some("p1".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");
    let names: Vec<&str> = plugins.iter().map(|p| p.name()).collect();

    assert_eq!(names, vec!["cors", "request_termination"]);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "OPTIONS".to_string(),
        "/api/status".to_string(),
    );
    ctx.headers
        .insert("origin".to_string(), "https://app.example.com".to_string());
    ctx.headers.insert(
        "access-control-request-method".to_string(),
        "GET".to_string(),
    );

    for plugin in plugins.iter() {
        match plugin.on_request_received(&mut ctx).await {
            PluginResult::Continue => continue,
            PluginResult::Reject {
                status_code,
                body,
                headers,
            } => {
                assert_eq!(plugin.name(), "cors");
                assert_eq!(status_code, 204);
                assert!(body.is_empty());
                assert_eq!(
                    headers
                        .get("access-control-allow-origin")
                        .map(String::as_str),
                    Some("https://app.example.com")
                );
                return;
            }
            PluginResult::RejectBinary { .. } => {
                panic!("cors preflight should reject with an empty text body");
            }
        }
    }

    panic!("expected preflight to be handled before request termination");
}

#[test]
fn test_global_plugins_also_sorted() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
            make_plugin_config("g2", "cors", PluginScope::Global, None, true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    // Even for unknown proxy (global fallback), should be sorted
    let plugins = cache.get_plugins("ferrum", "unknown");
    assert_eq!(plugins.len(), 2);
    assert_eq!(plugins[0].name(), "cors"); // 100
    assert_eq!(plugins[1].name(), "stdout_logging"); // 9000
}

// ---- Rate limiting state persistence ----

#[tokio::test]
async fn test_rate_limiter_state_persists_across_calls() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![PluginConfig {
            labels: Default::default(),
            id: "g1".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "rate_limiting".to_string(),
            config: json!({
                "limit_by": "ip",
                "limits": [{"scope": "default", "window_seconds": 60, "max_requests": 2}]
            }),
            scope: PluginScope::Global,
            proxy_id: None,
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        }],
    );
    let cache = PluginCache::new(&config).unwrap();

    let plugins = cache.get_plugins("ferrum", "p1");
    let rate_limiter = &plugins[0];
    assert_eq!(rate_limiter.name(), "rate_limiting");

    // Simulate 3 requests from the same IP
    for i in 0..3 {
        let mut ctx = ferrum_edge::plugins::RequestContext::new(
            "10.0.0.1".to_string(),
            "GET".to_string(),
            "/api/test".to_string(),
        );
        let result = rate_limiter.on_request_received(&mut ctx).await;

        if i < 2 {
            // First 2 should pass
            assert!(
                matches!(result, ferrum_edge::plugins::PluginResult::Continue),
                "Request {} should have been allowed",
                i
            );
        } else {
            // 3rd should be rate limited
            assert!(
                matches!(
                    result,
                    ferrum_edge::plugins::PluginResult::Reject {
                        status_code: 429,
                        ..
                    }
                ),
                "Request {} should have been rate limited",
                i
            );
        }
    }
}

// ---- Concurrency ----

#[tokio::test]
async fn test_concurrent_get_plugins() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g1",
            "stdout_logging",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = std::sync::Arc::new(PluginCache::new(&config).unwrap());

    let mut handles = vec![];
    for _ in 0..10 {
        let cache = cache.clone();
        handles.push(tokio::spawn(async move {
            let plugins = cache.get_plugins("ferrum", "p1");
            assert_eq!(plugins.len(), 1);
            assert_eq!(plugins[0].name(), "stdout_logging");
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }
}

#[tokio::test]
async fn test_rebuild_during_reads() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g1",
            "stdout_logging",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = std::sync::Arc::new(PluginCache::new(&config1).unwrap());

    // Snapshot before rebuild
    let pre_rebuild = cache.get_plugins("ferrum", "p1");
    assert_eq!(pre_rebuild[0].name(), "stdout_logging");

    // Rebuild with different plugin
    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g2",
            "transaction_debugger",
            PluginScope::Global,
            None,
            true,
        )],
    );
    cache.rebuild(&config2).unwrap();

    // Post-rebuild should see new plugin
    let post_rebuild = cache.get_plugins("ferrum", "p1");
    assert_eq!(post_rebuild[0].name(), "transaction_debugger");

    // Pre-rebuild snapshot still valid (Arc keeps it alive)
    assert_eq!(pre_rebuild[0].name(), "stdout_logging");
}

// ---- apply_delta security error propagation ----

#[test]
fn test_apply_delta_rejects_invalid_security_plugin() {
    // Start with a valid config
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1"])],
        vec![make_plugin_config(
            "pc1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    // Delta with an invalid security plugin (ip_restriction with empty config
    // fails validation because it requires at least one allow/deny rule)
    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1", "pc2"])],
        vec![
            make_plugin_config(
                "pc1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            PluginConfig {
                labels: Default::default(),
                id: "pc2".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "ip_restriction".to_string(),
                config: json!({}), // empty — ip_restriction requires allow/deny
                scope: PluginScope::Proxy,
                proxy_id: Some("p1".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
        ],
    );

    let mut proxy_ids = std::collections::HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));

    let result = cache.apply_delta(&config2, &proxy_ids, &[], false);
    assert!(
        result.is_err(),
        "apply_delta should reject invalid security plugin config"
    );
    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "stdout_logging");
}

#[test]
fn test_apply_delta_rejects_unknown_jwt_auth_key_and_keeps_last_known_good() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1"])],
        vec![make_plugin_config(
            "pc1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1", "pc2"])],
        vec![
            make_plugin_config(
                "pc1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            PluginConfig {
                labels: Default::default(),
                id: "pc2".to_string(),
                namespace: ferrum_edge::config::types::default_namespace(),
                plugin_name: "jwt_auth".to_string(),
                config: json!({"audience": ["payments-api"]}),
                scope: PluginScope::Proxy,
                proxy_id: Some("p1".to_string()),
                enabled: true,
                priority_override: None,
                trigger: None,
                api_spec_id: None,
                created_at: UtcTimestamp::now(),
                updated_at: UtcTimestamp::now(),
            },
        ],
    );

    let proxy_ids = std::collections::HashSet::from([NamespacedResourceId::new("ferrum", "p1")]);
    let error = cache
        .apply_delta(&config2, &proxy_ids, &[], false)
        .expect_err("unknown jwt_auth key must reject the reload");
    assert!(
        error
            .to_string()
            .contains("jwt_auth: `config`: unknown configuration key(s): \"config.audience\""),
        "unexpected reload error: {error}"
    );

    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "stdout_logging");
}

#[serial_test::serial(jwks_remote_global_cache)]
#[tokio::test]
async fn rejected_staged_jwks_candidate_cannot_leave_stricter_policy_on_live_store() {
    use ferrum_edge::_test_support::{
        cached_jwks_refresh_generation_for_test, cached_jwks_requirement_for_test,
        clear_jwks_cache_for_test, request_plugin_cache_reject_after_jwks_startup_for_test,
    };
    use std::time::Duration;

    let server = wiremock::MockServer::start().await;
    let uri = format!("{}/staged-policy/jwks.json", server.uri());
    let _guard = super::jwks_auth_support::cache_test_lock().lock().await;
    clear_jwks_cache_for_test();

    let published_max_stale = Duration::from_secs(7_200);
    let candidate_max_stale = Duration::from_secs(600);

    let make_jwks_config = |max_stale_secs: u64| {
        make_config(
            vec![make_proxy("p1", "/api", vec!["jwks"])],
            vec![make_plugin_config_with_json(
                "jwks",
                "jwks_auth",
                json!({
                    "providers": [{
                        "jwks_uri": uri,
                        "jwks_max_stale_seconds": max_stale_secs
                    }],
                    "jwks_refresh_interval_secs": 300
                }),
                PluginScope::Proxy,
                Some("p1"),
            )],
        )
    };

    let cache = PluginCache::new(&make_jwks_config(published_max_stale.as_secs()))
        .expect("published JWKS generation must admit");
    let published = cached_jwks_requirement_for_test(&uri).expect("published store");
    assert_eq!(published.max_stale, published_max_stale);
    let published_generation = cached_jwks_refresh_generation_for_test(&uri).expect("generation");

    request_plugin_cache_reject_after_jwks_startup_for_test();
    let proxy_ids = std::collections::HashSet::from([NamespacedResourceId::new("ferrum", "p1")]);
    let rejected = cache
        .apply_delta(
            &make_jwks_config(candidate_max_stale.as_secs()),
            &proxy_ids,
            &[],
            false,
        )
        .expect_err("injected post-startup rejection must fail the staged candidate");
    assert!(
        rejected.contains("test-injected rejection after JWKS background startup"),
        "unexpected rejection: {rejected}"
    );

    let after_reject = cached_jwks_requirement_for_test(&uri).expect("live store after reject");
    assert_eq!(
        after_reject.max_stale, published_max_stale,
        "rejected unpublished candidate must not leave its stricter max-stale on the live store"
    );
    assert_eq!(after_reject.refresh_interval, Duration::from_secs(300));
    let generation_after_reject =
        cached_jwks_refresh_generation_for_test(&uri).expect("generation after reject");
    assert!(
        generation_after_reject > published_generation,
        "rollback must replace the candidate refresh worker on the live store"
    );

    cache
        .apply_delta(
            &make_jwks_config(candidate_max_stale.as_secs()),
            &proxy_ids,
            &[],
            false,
        )
        .expect("accepted publication must apply the strict candidate policy");
    let after_accept = cached_jwks_requirement_for_test(&uri).expect("live store after accept");
    assert_eq!(
        after_accept.max_stale, candidate_max_stale,
        "successful publication must install the stricter committed max-stale"
    );

    clear_jwks_cache_for_test();
}

#[test]
fn test_apply_delta_rejects_unknown_load_testing_key_and_keeps_last_known_good() {
    let good = json!({
        "key": "stable-load-key-0123456789abcdef!",
        "concurrent_clients": 5,
        "duration_seconds": 10,
        "ramp": true,
        "gateway_port": 8000
    });
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc-load"])],
        vec![make_plugin_config_with_json(
            "pc-load",
            "load_testing",
            good.clone(),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config1).expect("valid load_testing must admit");
    assert!(
        cache
            .get_plugins("ferrum", "p1")
            .iter()
            .any(|plugin| plugin.name() == "load_testing"),
        "baseline cache must include load_testing"
    );

    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc-load"])],
        vec![make_plugin_config_with_json(
            "pc-load",
            "load_testing",
            json!({
                "key": "must-not-publish-load-key-0123456789!",
                "concurrent_clients": 50,
                "duration_seconds": 30,
                "request_timeot_ms": 5000
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );

    let proxy_ids = std::collections::HashSet::from([NamespacedResourceId::new("ferrum", "p1")]);
    let error = cache
        .apply_delta(&config2, &proxy_ids, &[], false)
        .expect_err("unknown load_testing key must reject the reload");
    assert!(
        error.to_string().contains("request_timeot_ms"),
        "unexpected reload error: {error}"
    );

    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "load_testing");
    assert!(
        ferrum_edge::plugins::validate_plugin_config("load_testing", &good).is_ok(),
        "baseline good config must remain valid"
    );
}

#[test]
fn test_apply_delta_rejects_invalid_ai_stream_router_config_and_keeps_last_known_good() {
    let good_router = json!({
        "enabled": true,
        "providers": [{
            "name": "openai",
            "provider_type": "openai",
            "endpoint": "https://api.openai.com/v1/chat/completions",
            "api_key": "sk-good",
            "model_patterns": ["gpt-*"]
        }]
    });
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc-router"])],
        vec![make_plugin_config_with_json(
            "pc-router",
            "ai_stream_router",
            good_router,
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config1).expect("valid ai_stream_router must admit");
    assert!(
        cache
            .get_plugins("ferrum", "p1")
            .iter()
            .any(|plugin| plugin.name() == "ai_stream_router"),
        "baseline cache must include ai_stream_router"
    );

    for (label, bad_config, expected) in [
        (
            "enabled-typo",
            json!({
                "enabeld": false,
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-bad",
                    "model_patterns": ["gpt-*"]
                }]
            }),
            &["unknown configuration key", "config.enabeld"][..],
        ),
        (
            "provider-tls-typo",
            json!({
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-bad",
                    "model_patterns": ["gpt-*"],
                    "inherit_backend_tl": true
                }]
            }),
            &[
                "unknown configuration key",
                "config.providers[0].inherit_backend_tl",
            ][..],
        ),
        (
            "fallback-block",
            json!({
                "providers": [{
                    "name": "openai",
                    "provider_type": "openai",
                    "endpoint": "https://api.openai.com/v1/chat/completions",
                    "api_key": "sk-bad",
                    "model_patterns": ["gpt-*"]
                }],
                "fallback": {"on_connect_error": true}
            }),
            &[
                "unsupported field `fallback`",
                "provider fallback is not implemented",
            ][..],
        ),
    ] {
        let config2 = make_config(
            vec![make_proxy("p1", "/api", vec!["pc-router"])],
            vec![make_plugin_config_with_json(
                "pc-router",
                "ai_stream_router",
                bad_config,
                PluginScope::Proxy,
                Some("p1"),
            )],
        );
        let proxy_ids =
            std::collections::HashSet::from([NamespacedResourceId::new("ferrum", "p1")]);
        let error = match cache.apply_delta(&config2, &proxy_ids, &[], false) {
            Err(error) => error,
            Ok(()) => panic!("{label}: unknown ai_stream_router key must reject reload"),
        };
        let message = error.to_string();
        assert!(
            expected.iter().all(|needle| message.contains(needle)),
            "{label}: unexpected reload error: {message}"
        );
        assert!(
            cache
                .get_plugins("ferrum", "p1")
                .iter()
                .any(|plugin| plugin.name() == "ai_stream_router"),
            "{label}: rejected candidate must retain last-known-good ai_stream_router"
        );
    }
}

#[test]
fn test_apply_delta_rejects_unknown_ai_tool_governor_keys_and_keeps_last_known_good() {
    let good_governor = json!({
        "default_action": "deny",
        "tools": {
            "github.create_pr": {
                "action": "allow",
                "required_args": ["ticket_id"]
            }
        }
    });
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc-gov"])],
        vec![make_plugin_config_with_json(
            "pc-gov",
            "ai_tool_governor",
            good_governor.clone(),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config1).expect("valid governor config constructs");

    let mut bad_governor = good_governor.clone();
    bad_governor["tools"]["github.create_pr"]
        .as_object_mut()
        .unwrap()
        .insert("required_arg".into(), json!(["ticket_id"]));
    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc-gov"])],
        vec![make_plugin_config_with_json(
            "pc-gov",
            "ai_tool_governor",
            bad_governor,
            PluginScope::Proxy,
            Some("p1"),
        )],
    );

    let proxy_ids = std::collections::HashSet::from([NamespacedResourceId::new("ferrum", "p1")]);
    let error = cache
        .apply_delta(&config2, &proxy_ids, &[], false)
        .expect_err("unknown ai_tool_governor key must reject the reload");
    let message = error.to_string();
    assert!(
        message.contains("unknown configuration key")
            && message.contains("config.tools.github.create_pr.required_arg"),
        "unexpected reload error: {message}"
    );

    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "ai_tool_governor");
    assert_eq!(
        config1.plugin_configs[0].config["tools"]["github.create_pr"]["required_args"],
        json!(["ticket_id"]),
        "last-known-good required_args policy must remain installed"
    );
}

#[test]
fn test_apply_delta_rejects_unknown_mesh_route_nested_keys_and_keeps_last_known_good() {
    let good_route = json!({
        "rules": [{
            "match": {"methods": ["GET"]},
            "destination": {"upstream_id": "api"},
            "retry": {
                "max_retries": 1,
                "backoff": {"fixed": {"delay_ms": 10}},
                "retry_on_connect_failure": true
            }
        }],
        "reject_unmatched": true
    });
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc-route"])],
        vec![make_plugin_config_with_json(
            "pc-route",
            "mesh_route_dispatch",
            good_route,
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config1).expect("valid mesh_route_dispatch must admit");
    assert!(
        cache
            .get_plugins("ferrum", "p1")
            .iter()
            .any(|plugin| plugin.name() == "mesh_route_dispatch"),
        "baseline cache must include mesh_route_dispatch"
    );

    for bad_route in [
        json!({
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {"upstream_id": "api"},
                "retry": {"max_retry": 2}
            }],
            "reject_unmatched": true
        }),
        json!({
            "rules": [{
                "match": {"methods": ["GET"]},
                "destination": {
                    "backend_host": "api.internal",
                    "backend_port": 443,
                    "backend_tls": {"verify_server_certificate": false}
                }
            }],
            "reject_unmatched": true
        }),
    ] {
        let config2 = make_config(
            vec![make_proxy("p1", "/api", vec!["pc-route"])],
            vec![make_plugin_config_with_json(
                "pc-route",
                "mesh_route_dispatch",
                bad_route,
                PluginScope::Proxy,
                Some("p1"),
            )],
        );
        let proxy_ids =
            std::collections::HashSet::from([NamespacedResourceId::new("ferrum", "p1")]);
        let error = cache
            .apply_delta(&config2, &proxy_ids, &[], false)
            .expect_err("unknown nested mesh_route_dispatch keys must reject the reload");
        assert!(
            error.to_string().contains("unknown field"),
            "unexpected reload error: {error}"
        );
        assert!(
            cache
                .get_plugins("ferrum", "p1")
                .iter()
                .any(|plugin| plugin.name() == "mesh_route_dispatch"),
            "rejected candidate must retain the last-known-good mesh_route_dispatch generation"
        );
    }
}

#[test]
fn test_plugin_cache_rejects_invalid_waf_config_as_security_plugin() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1"])],
        vec![PluginConfig {
            labels: Default::default(),
            id: "pc1".to_string(),
            namespace: ferrum_edge::config::types::default_namespace(),
            plugin_name: "waf".to_string(),
            config: json!({"max_scan_bytes": 0}),
            scope: PluginScope::Proxy,
            proxy_id: Some("p1".to_string()),
            enabled: true,
            priority_override: None,
            trigger: None,
            api_spec_id: None,
            created_at: UtcTimestamp::now(),
            updated_at: UtcTimestamp::now(),
        }],
    );

    let err = PluginCache::new(&config)
        .err()
        .expect("invalid WAF config should be rejected");
    assert!(err.contains("waf"));
    assert!(err.contains("max_scan_bytes"));
}

#[test]
fn test_apply_delta_rejects_malformed_request_size_limiting_and_keeps_prior_cache() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1"])],
        vec![make_plugin_config(
            "pc1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc2"])],
        vec![make_plugin_config_with_json(
            "pc2",
            "request_size_limiting",
            json!({"max_bytes": 0}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );

    let mut proxy_ids = std::collections::HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));

    let err = cache
        .apply_delta(&config2, &proxy_ids, &[], false)
        .expect_err("malformed request_size_limiting must reject delta reload");
    assert!(err.contains("request_size_limiting"), "{err}");
    assert!(err.contains("pc2"), "{err}");
    assert!(err.contains("proxy_id=\"p1\""), "{err}");

    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "stdout_logging");
}

#[test]
fn test_apply_delta_rejects_unknown_enabled_plugin_and_keeps_prior_cache() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1"])],
        vec![make_plugin_config(
            "pc1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc2"])],
        vec![make_plugin_config(
            "pc2",
            "unknown_enforcer",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );

    let mut proxy_ids = std::collections::HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));

    let err = cache
        .apply_delta(&config2, &proxy_ids, &[], false)
        .expect_err("unknown enabled plugin must reject delta reload");
    assert!(err.contains("unknown_enforcer"), "{err}");
    assert!(err.contains("pc2"), "{err}");
    assert!(err.contains("proxy_id=\"p1\""), "{err}");

    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "stdout_logging");
}

#[test]
fn test_apply_delta_accepts_valid_config() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1"])],
        vec![make_plugin_config(
            "pc1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    // Delta adding a non-security plugin
    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["pc1", "pc2"])],
        vec![
            make_plugin_config(
                "pc1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config("pc2", "cors", PluginScope::Proxy, Some("p1"), true),
        ],
    );

    let mut proxy_ids = std::collections::HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));

    let result = cache.apply_delta(&config2, &proxy_ids, &[], false);
    assert!(result.is_ok(), "apply_delta should accept valid config");
}

#[test]
fn test_apply_delta_preserves_proxy_group_instance_for_unchanged_group_config() {
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group1"]),
            make_proxy("p2", "/web", vec!["group1"]),
        ],
        vec![make_plugin_config(
            "group1",
            "rate_limiting",
            PluginScope::ProxyGroup,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    let p1_before = cache.get_plugins("ferrum", "p1");
    let p2_before = cache.get_plugins("ferrum", "p2");
    let group_ptr_before = plugin_ptr_by_name(&p1_before, "rate_limiting");
    assert_eq!(
        group_ptr_before,
        plugin_ptr_by_name(&p2_before, "rate_limiting"),
        "initial proxy-group plugin instance should be shared"
    );

    let config2 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group1", "ps1"]),
            make_proxy("p2", "/web", vec!["group1"]),
        ],
        vec![
            make_plugin_config(
                "group1",
                "rate_limiting",
                PluginScope::ProxyGroup,
                None,
                true,
            ),
            make_plugin_config(
                "ps1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let mut proxy_ids = std::collections::HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));

    cache.apply_delta(&config2, &proxy_ids, &[], false).unwrap();

    let p1_after = cache.get_plugins("ferrum", "p1");
    let p2_after = cache.get_plugins("ferrum", "p2");
    assert_eq!(
        plugin_ptr_by_name(&p1_after, "rate_limiting"),
        group_ptr_before,
        "rebuilt proxy should reuse the existing proxy-group instance"
    );
    assert_eq!(
        plugin_ptr_by_name(&p1_after, "rate_limiting"),
        plugin_ptr_by_name(&p2_after, "rate_limiting"),
        "partial proxy rebuild must not split proxy-group state"
    );
    assert!(
        p1_after
            .iter()
            .any(|plugin| plugin.name() == "stdout_logging"),
        "rebuilt proxy should still pick up its new proxy-scoped plugin"
    );
}

#[test]
fn test_apply_delta_prunes_global_proxy_alerts_lifecycle_on_proxy_removal() {
    let alerts = make_plugin_config("g-alerts", "proxy_alerts", PluginScope::Global, None, true);
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![alerts.clone()],
    );
    let cache = PluginCache::new(&config1).unwrap();
    let global_before = cache.get_plugins("ferrum", "p1");
    let alerts_plugin = global_before
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("global proxy_alerts");
    let p1_gen = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("p1 generation");
    let p2_gen = cache
        .proxy_lifecycle_generation("ferrum", "p2")
        .expect("p2 generation");
    alerts_plugin.seed_proxy_lifecycle_state_for_test("ferrum|p1", p1_gen);
    alerts_plugin.seed_proxy_lifecycle_state_for_test("ferrum|p2", p2_gen);
    assert!(alerts_plugin.has_proxy_lifecycle_state_for_test("ferrum|p1"));
    assert!(alerts_plugin.has_proxy_lifecycle_state_for_test("ferrum|p2"));

    let config2 = make_config(vec![make_proxy("p2", "/web", vec![])], vec![alerts]);
    let mut proxy_ids = HashSet::new();
    // p1 removed; p2 unchanged so the global instance is preserved.
    cache
        .apply_delta(
            &config2,
            &proxy_ids,
            &[NamespacedResourceId::new("ferrum", "p1")],
            false,
        )
        .unwrap();

    let global_after = cache.get_plugins("ferrum", "p2");
    assert_eq!(
        plugin_ptr_by_name(&global_before, "proxy_alerts"),
        plugin_ptr_by_name(&global_after, "proxy_alerts"),
        "unchanged global proxy_alerts instance must be preserved"
    );
    let alerts_after = global_after
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("preserved global proxy_alerts");
    assert!(
        !alerts_after.has_proxy_lifecycle_state_for_test("ferrum|p1"),
        "removed proxy must retire cooldown/recovery ownership"
    );
    assert!(alerts_after.has_proxy_lifecycle_state_for_test("ferrum|p2"));

    // ID reuse after removal must not inherit prior lifecycle state.
    let config3 = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![make_plugin_config(
            "g-alerts",
            "proxy_alerts",
            PluginScope::Global,
            None,
            true,
        )],
    );
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));
    cache.apply_delta(&config3, &proxy_ids, &[], false).unwrap();
    let recreated = cache
        .get_plugins("ferrum", "p1")
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("global proxy_alerts after recreate")
        .clone();
    assert_eq!(
        plugin_ptr_by_name(&global_after, "proxy_alerts"),
        Arc::as_ptr(&recreated) as *const () as usize,
        "re-adding a proxy must keep the preserved global instance"
    );
    assert!(
        !recreated.has_proxy_lifecycle_state_for_test("ferrum|p1"),
        "recreated proxy ID must start without inherited lifecycle state"
    );
    let p1_gen_after = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("recreated p1 generation");
    assert_ne!(
        p1_gen, p1_gen_after,
        "delete→recreate must advance ownership generation for the same proxy ID"
    );

    // Old in-flight sample admitted under the removed generation finishes after
    // recreate; a current-active-ID gate would incorrectly accept it.
    let stale = ferrum_edge::plugins::TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        proxy_lifecycle_generation: Some(p1_gen),
        response_status_code: 500,
        ..ferrum_edge::plugins::TransactionSummary::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    rt.block_on(ferrum_edge::plugins::Plugin::log(
        recreated.as_ref(),
        &stale,
    ));
    assert!(
        !recreated.has_proxy_lifecycle_state_for_test("ferrum|p1"),
        "stale generation must not repopulate lifecycle state after identical-ID recreate"
    );
}

#[test]
fn test_apply_delta_prunes_proxy_group_proxy_alerts_on_membership_churn() {
    let group_alerts = make_plugin_config(
        "group-alerts",
        "proxy_alerts",
        PluginScope::ProxyGroup,
        None,
        true,
    );
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group-alerts"]),
            make_proxy("p2", "/web", vec!["group-alerts"]),
        ],
        vec![group_alerts.clone()],
    );
    let cache = PluginCache::new(&config1).unwrap();
    let p1_before = cache.get_plugins("ferrum", "p1");
    let group_ptr_before = plugin_ptr_by_name(&p1_before, "proxy_alerts");
    let alerts_plugin = p1_before
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("group proxy_alerts");
    alerts_plugin.seed_proxy_lifecycle_state_for_test(
        "ferrum|p1",
        cache
            .proxy_lifecycle_generation("ferrum", "p1")
            .expect("p1 generation"),
    );
    alerts_plugin.seed_proxy_lifecycle_state_for_test(
        "ferrum|p2",
        cache
            .proxy_lifecycle_generation("ferrum", "p2")
            .expect("p2 generation"),
    );

    // Rename p1 → p1b while keeping the group config unchanged so the shared
    // instance is preserved; only membership identities change.
    let config2 = make_config(
        vec![
            make_proxy("p1b", "/api", vec!["group-alerts"]),
            make_proxy("p2", "/web", vec!["group-alerts"]),
        ],
        vec![group_alerts],
    );
    let mut proxy_ids = HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1b"));
    cache
        .apply_delta(
            &config2,
            &proxy_ids,
            &[NamespacedResourceId::new("ferrum", "p1")],
            false,
        )
        .unwrap();

    let p2_after = cache.get_plugins("ferrum", "p2");
    assert_eq!(
        plugin_ptr_by_name(&p2_after, "proxy_alerts"),
        group_ptr_before,
        "unchanged proxy-group proxy_alerts instance must be preserved"
    );
    let alerts_after = p2_after
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("preserved group proxy_alerts");
    assert!(
        !alerts_after.has_proxy_lifecycle_state_for_test("ferrum|p1"),
        "renamed-away proxy ID must leave the preserved group instance"
    );
    assert!(alerts_after.has_proxy_lifecycle_state_for_test("ferrum|p2"));
    assert!(
        !alerts_after.has_proxy_lifecycle_state_for_test("ferrum|p1b"),
        "renamed-in proxy ID starts without inherited lifecycle state"
    );
}

#[test]
fn test_apply_delta_proxy_group_rejects_stale_generation_after_identical_id_recreate() {
    let group_alerts = make_plugin_config(
        "group-alerts",
        "proxy_alerts",
        PluginScope::ProxyGroup,
        None,
        true,
    );
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group-alerts"]),
            make_proxy("p2", "/web", vec!["group-alerts"]),
        ],
        vec![group_alerts.clone()],
    );
    let cache = PluginCache::new(&config1).unwrap();
    let shared = cache
        .get_plugins("ferrum", "p1")
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("group proxy_alerts")
        .clone();
    let p1_gen = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("p1 generation");
    shared.seed_proxy_lifecycle_state_for_test("ferrum|p1", p1_gen);
    shared.seed_proxy_lifecycle_state_for_test(
        "ferrum|p2",
        cache
            .proxy_lifecycle_generation("ferrum", "p2")
            .expect("p2 generation"),
    );
    let shared_ptr = Arc::as_ptr(&shared) as *const () as usize;

    let config2 = make_config(
        vec![make_proxy("p2", "/web", vec!["group-alerts"])],
        vec![group_alerts.clone()],
    );
    cache
        .apply_delta(
            &config2,
            &HashSet::new(),
            &[NamespacedResourceId::new("ferrum", "p1")],
            false,
        )
        .unwrap();

    let config3 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group-alerts"]),
            make_proxy("p2", "/web", vec!["group-alerts"]),
        ],
        vec![group_alerts],
    );
    let mut proxy_ids = HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));
    cache.apply_delta(&config3, &proxy_ids, &[], false).unwrap();

    let after = cache
        .get_plugins("ferrum", "p2")
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("preserved group proxy_alerts")
        .clone();
    assert_eq!(Arc::as_ptr(&after) as *const () as usize, shared_ptr);
    let p1_gen_after = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("recreated p1 generation");
    assert_ne!(p1_gen, p1_gen_after);
    assert!(!after.has_proxy_lifecycle_state_for_test("ferrum|p1"));
    assert!(after.has_proxy_lifecycle_state_for_test("ferrum|p2"));

    let stale = ferrum_edge::plugins::TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        proxy_lifecycle_generation: Some(p1_gen),
        response_status_code: 500,
        ..ferrum_edge::plugins::TransactionSummary::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    rt.block_on(ferrum_edge::plugins::Plugin::log(after.as_ref(), &stale));
    assert!(
        !after.has_proxy_lifecycle_state_for_test("ferrum|p1"),
        "preserved proxy-group instance must reject stale generation after ID recreate"
    );
}

#[test]
fn test_apply_delta_proxy_group_member_leave_rejoin_advances_alert_ownership() {
    let group_alerts = make_plugin_config(
        "group-alerts",
        "proxy_alerts",
        PluginScope::ProxyGroup,
        None,
        true,
    );
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group-alerts"]),
            make_proxy("p2", "/web", vec!["group-alerts"]),
        ],
        vec![group_alerts.clone()],
    );
    let cache = PluginCache::new(&config1).unwrap();
    let shared = cache
        .get_plugins("ferrum", "p1")
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("group proxy_alerts")
        .clone();
    let p1_initial_generation = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("initial p1 generation");
    shared.seed_proxy_lifecycle_state_for_test("ferrum|p1", p1_initial_generation);
    shared.seed_proxy_lifecycle_state_for_test(
        "ferrum|p2",
        cache
            .proxy_lifecycle_generation("ferrum", "p2")
            .expect("p2 generation"),
    );
    let shared_ptr = Arc::as_ptr(&shared) as *const () as usize;

    // p1 remains in the gateway but leaves the group; p2 keeps the shared
    // instance and must lose only p1's lifecycle rows.
    let config2 = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec!["group-alerts"]),
        ],
        vec![group_alerts.clone()],
    );
    let mut proxy_ids = HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));
    cache.apply_delta(&config2, &proxy_ids, &[], false).unwrap();

    let p2_after = cache.get_plugins("ferrum", "p2");
    assert_eq!(plugin_ptr_by_name(&p2_after, "proxy_alerts"), shared_ptr);
    let alerts_after = p2_after
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("preserved group proxy_alerts");
    assert!(!alerts_after.has_proxy_lifecycle_state_for_test("ferrum|p1"));
    assert!(alerts_after.has_proxy_lifecycle_state_for_test("ferrum|p2"));
    let p1_left_generation = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("generation after leaving group");
    assert_ne!(
        p1_initial_generation, p1_left_generation,
        "leaving the effective proxy_alerts instance must advance ownership"
    );

    // Rejoining the same preserved group instance is another ownership
    // boundary. An in-flight sample admitted before the leave must not write
    // into the new membership after rejoin.
    let config3 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group-alerts"]),
            make_proxy("p2", "/web", vec!["group-alerts"]),
        ],
        vec![group_alerts],
    );
    cache.apply_delta(&config3, &proxy_ids, &[], false).unwrap();
    let p1_rejoined_generation = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("generation after rejoining group");
    assert_ne!(p1_left_generation, p1_rejoined_generation);

    let rejoined = cache
        .get_plugins("ferrum", "p1")
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("rejoined group proxy_alerts")
        .clone();
    assert_eq!(Arc::as_ptr(&rejoined) as *const () as usize, shared_ptr);
    let stale = ferrum_edge::plugins::TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        proxy_lifecycle_generation: Some(p1_initial_generation),
        response_status_code: 500,
        ..ferrum_edge::plugins::TransactionSummary::default()
    };
    let current = ferrum_edge::plugins::TransactionSummary {
        namespace: "ferrum".to_string(),
        proxy_id: Some("p1".to_string()),
        proxy_lifecycle_generation: Some(p1_rejoined_generation),
        response_status_code: 500,
        ..ferrum_edge::plugins::TransactionSummary::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    rt.block_on(ferrum_edge::plugins::Plugin::log(rejoined.as_ref(), &stale));
    assert!(
        !rejoined.has_proxy_lifecycle_state_for_test("ferrum|p1"),
        "pre-leave in-flight sample must not repopulate a rejoined membership"
    );
    rt.block_on(ferrum_edge::plugins::Plugin::log(
        rejoined.as_ref(),
        &current,
    ));
    assert!(
        rejoined.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p1", p1_rejoined_generation,),
        "rejoined membership must accept its current ownership generation"
    );
}

#[test]
fn test_apply_delta_rebuild_globals_resets_proxy_alerts_lifecycle() {
    let alerts = make_plugin_config("g-alerts", "proxy_alerts", PluginScope::Global, None, true);
    let config1 = make_config(vec![make_proxy("p1", "/api", vec![])], vec![alerts]);
    let cache = PluginCache::new(&config1).unwrap();
    let before = cache.get_plugins("ferrum", "p1");
    let alerts_before = before
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("global proxy_alerts");
    alerts_before.seed_proxy_lifecycle_state_for_test(
        "ferrum|p1",
        cache
            .proxy_lifecycle_generation("ferrum", "p1")
            .expect("p1 generation"),
    );
    assert!(alerts_before.has_proxy_lifecycle_state_for_test("ferrum|p1"));
    let ptr_before = plugin_ptr_by_name(&before, "proxy_alerts");

    let mut rebuilt =
        make_plugin_config("g-alerts", "proxy_alerts", PluginScope::Global, None, true);
    // Touch the JSON so the global plugin config is considered changed.
    rebuilt.config = json!({
        "channels": {
            "ops": { "type": "slack", "webhook_url": "https://hooks.slack.com/y" }
        },
        "rules": [{
            "name": "r", "type": "error_rate",
            "status_codes": [500], "threshold_percent": 5.0,
            "channels": ["ops"]
        }]
    });
    let config2 = make_config(vec![make_proxy("p1", "/api", vec![])], vec![rebuilt]);
    let mut proxy_ids = HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));
    cache.apply_delta(&config2, &proxy_ids, &[], true).unwrap();

    let after = cache.get_plugins("ferrum", "p1");
    assert_ne!(
        plugin_ptr_by_name(&after, "proxy_alerts"),
        ptr_before,
        "global plugin rebuild must construct a fresh proxy_alerts instance"
    );
    let alerts_after = after
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("rebuilt global proxy_alerts");
    assert!(
        !alerts_after.has_proxy_lifecycle_state_for_test("ferrum|p1"),
        "rebuilt instance must not carry prior lifecycle state"
    );
}

#[test]
fn test_proxy_lifecycle_generations_remove_to_empty_then_recreate_advances() {
    let config1 = make_config(vec![make_proxy("p1", "/api", vec![])], vec![]);
    let (gens1, high1) = ferrum_edge::_test_support::build_proxy_lifecycle_generations_for_test(
        &std::collections::HashMap::new(),
        0,
        &config1,
    )
    .expect("initial allocation");
    assert_eq!(gens1.get("ferrum|p1").copied(), Some(1));
    assert_eq!(high1, 1);

    let empty = make_config(vec![], vec![]);
    let (gens_empty, high_empty) =
        ferrum_edge::_test_support::build_proxy_lifecycle_generations_for_test(
            &gens1, high1, &empty,
        )
        .expect("empty map must preserve high-water");
    assert!(gens_empty.is_empty());
    assert_eq!(
        high_empty, 1,
        "empty active map must not reset the allocator"
    );

    let config2 = make_config(vec![make_proxy("p1", "/api", vec![])], vec![]);
    let (gens2, high2) = ferrum_edge::_test_support::build_proxy_lifecycle_generations_for_test(
        &gens_empty,
        high_empty,
        &config2,
    )
    .expect("recreate after empty");
    assert_eq!(
        gens2.get("ferrum|p1").copied(),
        Some(2),
        "identical-ID recreate after empty map must not reuse generation 1"
    );
    assert_eq!(high2, 2);
}

#[test]
fn test_proxy_lifecycle_generations_stable_presence_and_multi_id() {
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![],
    );
    let (gens1, high1) = ferrum_edge::_test_support::build_proxy_lifecycle_generations_for_test(
        &std::collections::HashMap::new(),
        0,
        &config1,
    )
    .expect("initial multi-id allocation");
    let p1 = *gens1.get("ferrum|p1").expect("p1");
    let p2 = *gens1.get("ferrum|p2").expect("p2");
    assert_ne!(p1, p2);
    assert_eq!(high1, p1.max(p2));

    let (gens2, high2) = ferrum_edge::_test_support::build_proxy_lifecycle_generations_for_test(
        &gens1, high1, &config1,
    )
    .expect("stable presence");
    assert_eq!(gens2.get("ferrum|p1").copied(), Some(p1));
    assert_eq!(gens2.get("ferrum|p2").copied(), Some(p2));
    assert_eq!(high2, high1);

    let config_add = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec![]),
            make_proxy("p3", "/ops", vec![]),
        ],
        vec![],
    );
    let (gens3, high3) = ferrum_edge::_test_support::build_proxy_lifecycle_generations_for_test(
        &gens2,
        high2,
        &config_add,
    )
    .expect("new id advances high-water");
    assert_eq!(gens3.get("ferrum|p1").copied(), Some(p1));
    assert_eq!(gens3.get("ferrum|p2").copied(), Some(p2));
    let p3 = *gens3.get("ferrum|p3").expect("p3");
    assert_eq!(p3, high2 + 1);
    assert_eq!(high3, p3);
}

#[test]
fn test_proxy_lifecycle_generations_exhaustion_fails_closed() {
    let config = make_config(vec![make_proxy("p1", "/api", vec![])], vec![]);
    let err = ferrum_edge::_test_support::build_proxy_lifecycle_generations_for_test(
        &std::collections::HashMap::new(),
        u64::MAX,
        &config,
    )
    .expect_err("exhausted counter must fail closed");
    assert!(
        err.contains("exhausted"),
        "unexpected exhaustion error: {err}"
    );
}

#[test]
fn test_apply_delta_proxy_lifecycle_high_water_survives_empty_active_set() {
    let config1 = make_config(vec![make_proxy("p1", "/api", vec![])], vec![]);
    let cache = PluginCache::new(&config1).unwrap();
    let p1_gen = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("p1 generation");

    let empty = make_config(vec![], vec![]);
    cache
        .apply_delta(
            &empty,
            &HashSet::new(),
            &[NamespacedResourceId::new("ferrum", "p1")],
            false,
        )
        .unwrap();
    assert_eq!(cache.proxy_lifecycle_generation("ferrum", "p1"), None);

    let config2 = make_config(vec![make_proxy("p1", "/api", vec![])], vec![]);
    let mut proxy_ids = HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));
    cache.apply_delta(&config2, &proxy_ids, &[], false).unwrap();
    let p1_gen_after = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("recreated p1 generation");
    assert_ne!(
        p1_gen, p1_gen_after,
        "cache high-water must survive remove-to-empty so recreate advances"
    );
}

#[test]
fn test_apply_delta_global_proxy_alerts_generation_keyed_race_isolation() {
    let alerts = make_plugin_config("g-alerts", "proxy_alerts", PluginScope::Global, None, true);
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![alerts.clone()],
    );
    let cache = PluginCache::new(&config1).unwrap();
    let alerts_plugin = cache
        .get_plugins("ferrum", "p1")
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("global proxy_alerts")
        .clone();
    let p1_gen = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("p1 generation");
    let p2_gen = cache
        .proxy_lifecycle_generation("ferrum", "p2")
        .expect("p2 generation");
    alerts_plugin.seed_proxy_lifecycle_state_for_test("ferrum|p1", p1_gen);
    alerts_plugin.seed_proxy_lifecycle_state_for_test("ferrum|p2", p2_gen);

    // Remove+recreate p1 while preserving the global instance.
    let config2 = make_config(vec![make_proxy("p2", "/web", vec![])], vec![alerts.clone()]);
    cache
        .apply_delta(
            &config2,
            &HashSet::new(),
            &[NamespacedResourceId::new("ferrum", "p1")],
            false,
        )
        .unwrap();
    let config3 = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![alerts],
    );
    let mut proxy_ids = HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));
    cache.apply_delta(&config3, &proxy_ids, &[], false).unwrap();

    let after = cache
        .get_plugins("ferrum", "p1")
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("preserved global proxy_alerts")
        .clone();
    let p1_gen_after = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("recreated p1 generation");
    assert_ne!(p1_gen, p1_gen_after);
    assert!(after.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p2", p2_gen));
    assert!(!after.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p1", p1_gen));
    assert!(!after.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p1", p1_gen_after));

    // Direct store write under the old generation after replacement publication.
    after.write_proxy_lifecycle_state_for_test("ferrum|p1", p1_gen);
    assert!(after.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p1", p1_gen));
    assert!(
        !after.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p1", p1_gen_after),
        "old-generation write after retain must not populate the replacement"
    );

    after.write_proxy_lifecycle_state_for_test("ferrum|p1", p1_gen_after);
    assert!(after.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p1", p1_gen_after));
}

#[test]
fn test_apply_delta_proxy_group_proxy_alerts_generation_keyed_race_isolation() {
    let group_alerts = make_plugin_config(
        "group-alerts",
        "proxy_alerts",
        PluginScope::ProxyGroup,
        None,
        true,
    );
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group-alerts"]),
            make_proxy("p2", "/web", vec!["group-alerts"]),
        ],
        vec![group_alerts.clone()],
    );
    let cache = PluginCache::new(&config1).unwrap();
    let shared = cache
        .get_plugins("ferrum", "p1")
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("group proxy_alerts")
        .clone();
    let p1_gen = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("p1 generation");
    let p2_gen = cache
        .proxy_lifecycle_generation("ferrum", "p2")
        .expect("p2 generation");
    shared.seed_proxy_lifecycle_state_for_test("ferrum|p1", p1_gen);
    shared.seed_proxy_lifecycle_state_for_test("ferrum|p2", p2_gen);
    let shared_ptr = Arc::as_ptr(&shared) as *const () as usize;

    let config2 = make_config(
        vec![make_proxy("p2", "/web", vec!["group-alerts"])],
        vec![group_alerts.clone()],
    );
    cache
        .apply_delta(
            &config2,
            &HashSet::new(),
            &[NamespacedResourceId::new("ferrum", "p1")],
            false,
        )
        .unwrap();
    let config3 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group-alerts"]),
            make_proxy("p2", "/web", vec!["group-alerts"]),
        ],
        vec![group_alerts],
    );
    let mut proxy_ids = HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));
    cache.apply_delta(&config3, &proxy_ids, &[], false).unwrap();

    let after = cache
        .get_plugins("ferrum", "p2")
        .iter()
        .find(|plugin| plugin.name() == "proxy_alerts")
        .expect("preserved group proxy_alerts")
        .clone();
    assert_eq!(Arc::as_ptr(&after) as *const () as usize, shared_ptr);
    let p1_gen_after = cache
        .proxy_lifecycle_generation("ferrum", "p1")
        .expect("recreated p1 generation");
    assert_ne!(p1_gen, p1_gen_after);
    assert!(after.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p2", p2_gen));

    after.write_proxy_lifecycle_state_for_test("ferrum|p1", p1_gen);
    assert!(
        !after.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p1", p1_gen_after),
        "proxy-group stale generation write must stay isolated from replacement"
    );
    after.write_proxy_lifecycle_state_for_test("ferrum|p1", p1_gen_after);
    assert!(after.has_proxy_lifecycle_state_for_generation_for_test("ferrum|p1", p1_gen_after));
}

#[test]
fn test_apply_delta_prunes_proxy_group_instance_after_last_association_removed() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["group1"])],
        vec![make_plugin_config(
            "group1",
            "rate_limiting",
            PluginScope::ProxyGroup,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    let p1_before = cache.get_plugins("ferrum", "p1");
    let held_group_plugin = Arc::clone(
        p1_before
            .iter()
            .find(|plugin| plugin.name() == "rate_limiting")
            .unwrap_or_else(|| panic!("expected initial proxy-group rate limiter")),
    );

    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "group1",
            "rate_limiting",
            PluginScope::ProxyGroup,
            None,
            true,
        )],
    );
    let mut proxy_ids = std::collections::HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));

    cache.apply_delta(&config2, &proxy_ids, &[], false).unwrap();

    let p1_after_removal = cache.get_plugins("ferrum", "p1");
    assert!(
        p1_after_removal
            .iter()
            .all(|plugin| plugin.name() != "rate_limiting"),
        "last association removal should remove the proxy-group plugin from the proxy"
    );

    let config3 = make_config(
        vec![make_proxy("p1", "/api", vec!["group1"])],
        vec![make_plugin_config(
            "group1",
            "rate_limiting",
            PluginScope::ProxyGroup,
            None,
            true,
        )],
    );
    cache.apply_delta(&config3, &proxy_ids, &[], false).unwrap();

    let p1_after_reattach = cache.get_plugins("ferrum", "p1");
    let reattached_group_plugin = p1_after_reattach
        .iter()
        .find(|plugin| plugin.name() == "rate_limiting")
        .unwrap_or_else(|| panic!("expected reattached proxy-group rate limiter"));

    assert!(
        !Arc::ptr_eq(&held_group_plugin, reattached_group_plugin),
        "reattaching a previously unused proxy-group config should create fresh state"
    );
}

#[test]
fn test_apply_delta_global_to_proxy_scope_refreshes_all_proxy_views() {
    let old_global = make_plugin_config("pc1", "stdout_logging", PluginScope::Global, None, true);
    let old_config = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/other", vec![]),
        ],
        vec![old_global.clone()],
    );
    let cache = PluginCache::new(&old_config).unwrap();

    assert_eq!(cache.get_plugins("ferrum", "p1").len(), 1);
    assert_eq!(cache.get_plugins("ferrum", "p2").len(), 1);
    assert_eq!(cache.get_plugins("ferrum", "unknown").len(), 1);

    let mut proxy_scoped = make_plugin_config(
        "pc1",
        "stdout_logging",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    proxy_scoped.updated_at = old_global
        .updated_at
        .checked_add(::time::SignedDuration::seconds(5))
        .unwrap();
    let new_config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["pc1"]),
            make_proxy("p2", "/other", vec![]),
        ],
        vec![proxy_scoped],
    );
    let delta = ConfigDelta::compute(&old_config, &new_config);
    let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&old_config, &new_config);

    assert!(delta.global_plugin_configs_changed);
    cache
        .apply_delta(
            &new_config,
            &proxy_ids,
            &delta.removed_proxy_ids,
            delta.global_plugin_configs_changed,
        )
        .unwrap();

    let p1_plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(p1_plugins.len(), 1);
    assert_eq!(p1_plugins[0].name(), "stdout_logging");
    assert!(
        cache.get_plugins("ferrum", "p2").is_empty(),
        "known proxies that no longer reference the plugin must drop stale global instances"
    );
    assert!(
        cache.get_plugins("ferrum", "unknown").is_empty(),
        "global fallback must drop plugins that changed away from global scope"
    );
}

#[test]
fn fault_delta_proxy_id_move_rebuilds_former_and_new_placements() {
    let old_fault = make_plugin_config(
        "fault",
        "fault_injection",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    let p1 = make_proxy("p1", "/one", vec!["fault"]);
    let p2 = make_proxy("p2", "/two", vec![]);
    let old_config = make_config(vec![p1.clone(), p2.clone()], vec![old_fault.clone()]);
    let cache = PluginCache::new(&old_config).expect("initial fault cache");
    assert_eq!(
        cache.get_plugins("ferrum", "p1")[0].name(),
        "fault_injection"
    );
    assert!(cache.get_plugins("ferrum", "p2").is_empty());

    let mut moved_from = p1;
    moved_from.plugins.clear();
    let mut moved_to = p2;
    moved_to.plugins.push(PluginAssociation {
        plugin_config_id: "fault".to_string(),
    });
    let mut moved_fault = old_fault;
    moved_fault.proxy_id = Some("p2".to_string());
    moved_fault.updated_at = moved_fault
        .updated_at
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();
    let new_config = make_config(vec![moved_from, moved_to], vec![moved_fault]);

    let delta = ConfigDelta::compute(&old_config, &new_config);
    assert!(delta.modified_proxies.is_empty());
    assert_eq!(delta.modified_plugin_configs.len(), 1);
    assert_eq!(
        delta
            .plugin_association_changed_proxy_ids
            .iter()
            .cloned()
            .collect::<HashSet<_>>(),
        HashSet::from([
            NamespacedResourceId::new("ferrum", "p1"),
            NamespacedResourceId::new("ferrum", "p2")
        ])
    );
    let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&old_config, &new_config);
    assert_eq!(
        proxy_ids,
        HashSet::from([
            NamespacedResourceId::new("ferrum", "p1"),
            NamespacedResourceId::new("ferrum", "p2")
        ])
    );

    cache
        .apply_delta(
            &new_config,
            &proxy_ids,
            &delta.removed_proxy_ids,
            delta.global_plugin_configs_changed,
        )
        .expect("proxy_id move should rebuild both placements");

    assert!(
        cache.get_plugins("ferrum", "p1").is_empty(),
        "former proxy must not retain the moved fault plugin"
    );
    assert_eq!(
        cache.get_plugins("ferrum", "p2")[0].name(),
        "fault_injection"
    );
}

#[test]
fn fault_delta_scope_moves_rebuild_proxy_and_proxy_group_placements() {
    let proxy_fault = make_plugin_config(
        "fault",
        "fault_injection",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    let p1 = make_proxy("p1", "/one", vec!["fault"]);
    let p2 = make_proxy("p2", "/two", vec![]);
    let p3 = make_proxy("p3", "/three", vec![]);
    let proxy_config = make_config(
        vec![p1.clone(), p2.clone(), p3.clone()],
        vec![proxy_fault.clone()],
    );
    let cache = PluginCache::new(&proxy_config).expect("initial proxy-scoped fault cache");

    let mut former_proxy = p1.clone();
    former_proxy.plugins.clear();
    let mut group_member_one = p2.clone();
    group_member_one.plugins.push(PluginAssociation {
        plugin_config_id: "fault".to_string(),
    });
    let mut group_member_two = p3.clone();
    group_member_two.plugins.push(PluginAssociation {
        plugin_config_id: "fault".to_string(),
    });
    let mut group_fault = proxy_fault;
    group_fault.scope = PluginScope::ProxyGroup;
    group_fault.proxy_id = None;
    group_fault.updated_at = group_fault
        .updated_at
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();
    let group_config = make_config(
        vec![former_proxy, group_member_one, group_member_two],
        vec![group_fault.clone()],
    );
    let to_group = ConfigDelta::compute(&proxy_config, &group_config);
    let to_group_ids = to_group.proxy_ids_needing_plugin_rebuild(&proxy_config, &group_config);
    assert_eq!(
        to_group_ids,
        HashSet::from([
            NamespacedResourceId::new("ferrum", "p1"),
            NamespacedResourceId::new("ferrum", "p2"),
            NamespacedResourceId::new("ferrum", "p3"),
        ])
    );
    cache
        .apply_delta(
            &group_config,
            &to_group_ids,
            &to_group.removed_proxy_ids,
            to_group.global_plugin_configs_changed,
        )
        .expect("proxy-to-group scope move");
    assert!(cache.get_plugins("ferrum", "p1").is_empty());
    assert_eq!(
        cache.get_plugins("ferrum", "p2")[0].name(),
        "fault_injection"
    );
    assert_eq!(
        cache.get_plugins("ferrum", "p3")[0].name(),
        "fault_injection"
    );

    let mut new_proxy = p1;
    new_proxy.plugins = vec![PluginAssociation {
        plugin_config_id: "fault".to_string(),
    }];
    let former_group_one = p2;
    let former_group_two = p3;
    let mut moved_back = group_fault;
    moved_back.scope = PluginScope::Proxy;
    moved_back.proxy_id = Some("p1".to_string());
    moved_back.updated_at = moved_back
        .updated_at
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();
    let moved_back_config = make_config(
        vec![new_proxy, former_group_one, former_group_two],
        vec![moved_back],
    );
    let from_group = ConfigDelta::compute(&group_config, &moved_back_config);
    let from_group_ids =
        from_group.proxy_ids_needing_plugin_rebuild(&group_config, &moved_back_config);
    assert_eq!(
        from_group_ids,
        HashSet::from([
            NamespacedResourceId::new("ferrum", "p1"),
            NamespacedResourceId::new("ferrum", "p2"),
            NamespacedResourceId::new("ferrum", "p3"),
        ])
    );
    cache
        .apply_delta(
            &moved_back_config,
            &from_group_ids,
            &from_group.removed_proxy_ids,
            from_group.global_plugin_configs_changed,
        )
        .expect("group-to-proxy scope move");
    assert_eq!(
        cache.get_plugins("ferrum", "p1")[0].name(),
        "fault_injection"
    );
    assert!(cache.get_plugins("ferrum", "p2").is_empty());
    assert!(cache.get_plugins("ferrum", "p3").is_empty());
}

#[test]
fn fault_delta_group_membership_move_and_removal_invalidate_former_associations() {
    let group_fault = make_plugin_config(
        "fault",
        "fault_injection",
        PluginScope::ProxyGroup,
        None,
        true,
    );
    let p1 = make_proxy("p1", "/one", vec!["fault"]);
    let p2 = make_proxy("p2", "/two", vec!["fault"]);
    let p3 = make_proxy("p3", "/three", vec![]);
    let old_config = make_config(
        vec![p1.clone(), p2.clone(), p3.clone()],
        vec![group_fault.clone()],
    );
    let cache = PluginCache::new(&old_config).expect("initial group fault cache");
    let unchanged_before = cache.get_plugins("ferrum", "p2");

    let mut former_member = p1;
    former_member.plugins.clear();
    let unchanged_member = p2;
    let mut new_member = p3;
    new_member.plugins.push(PluginAssociation {
        plugin_config_id: "fault".to_string(),
    });
    let moved_config = make_config(
        vec![former_member, unchanged_member, new_member],
        vec![group_fault],
    );
    let moved_delta = ConfigDelta::compute(&old_config, &moved_config);
    assert!(moved_delta.modified_plugin_configs.is_empty());
    assert!(!moved_delta.is_empty());
    let moved_ids = moved_delta.proxy_ids_needing_plugin_rebuild(&old_config, &moved_config);
    assert_eq!(
        moved_ids,
        HashSet::from([
            NamespacedResourceId::new("ferrum", "p1"),
            NamespacedResourceId::new("ferrum", "p3")
        ])
    );
    cache
        .apply_delta(
            &moved_config,
            &moved_ids,
            &moved_delta.removed_proxy_ids,
            moved_delta.global_plugin_configs_changed,
        )
        .expect("group association move");
    assert!(cache.get_plugins("ferrum", "p1").is_empty());
    assert!(Arc::ptr_eq(
        &unchanged_before,
        &cache.get_plugins("ferrum", "p2")
    ));
    assert_eq!(
        cache.get_plugins("ferrum", "p3")[0].name(),
        "fault_injection"
    );

    let mut removed_proxies = moved_config.proxies.clone();
    for proxy in &mut removed_proxies {
        proxy.plugins.clear();
    }
    let removed_config = make_config(removed_proxies, vec![]);
    let removed_delta = ConfigDelta::compute(&moved_config, &removed_config);
    let removed_ids =
        removed_delta.proxy_ids_needing_plugin_rebuild(&moved_config, &removed_config);
    cache
        .apply_delta(
            &removed_config,
            &removed_ids,
            &removed_delta.removed_proxy_ids,
            removed_delta.global_plugin_configs_changed,
        )
        .expect("fault plugin removal");
    assert!(cache.get_plugins("ferrum", "p2").is_empty());
    assert!(cache.get_plugins("ferrum", "p3").is_empty());
}

#[test]
fn fault_delta_priority_change_is_targeted_and_unchanged_config_is_noop() {
    let fault = make_plugin_config(
        "fault",
        "fault_injection",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    let config = make_config(
        vec![
            make_proxy("p1", "/one", vec!["fault"]),
            make_proxy("p2", "/two", vec![]),
        ],
        vec![fault],
    );
    let cache = PluginCache::new(&config).expect("initial priority fault cache");
    let p1_before = cache.get_plugins("ferrum", "p1");
    let p2_before = cache.get_plugins("ferrum", "p2");

    let unchanged = ConfigDelta::compute(&config, &config);
    assert!(unchanged.is_empty());
    assert!(
        unchanged
            .proxy_ids_needing_plugin_rebuild(&config, &config)
            .is_empty()
    );
    assert!(Arc::ptr_eq(&p1_before, &cache.get_plugins("ferrum", "p1")));

    let mut reprioritized = config.clone();
    reprioritized.plugin_configs[0].priority_override = Some(42);
    reprioritized.plugin_configs[0].updated_at = reprioritized.plugin_configs[0]
        .updated_at
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();
    let delta = ConfigDelta::compute(&config, &reprioritized);
    let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&config, &reprioritized);
    assert_eq!(
        proxy_ids,
        HashSet::from([NamespacedResourceId::new("ferrum", "p1")])
    );
    cache
        .apply_delta(
            &reprioritized,
            &proxy_ids,
            &delta.removed_proxy_ids,
            delta.global_plugin_configs_changed,
        )
        .expect("fault priority change");

    let p1_after = cache.get_plugins("ferrum", "p1");
    assert!(!Arc::ptr_eq(&p1_before[0], &p1_after[0]));
    assert!(Arc::ptr_eq(&p2_before, &cache.get_plugins("ferrum", "p2")));
}

#[test]
fn fault_reconciliation_scope_move_advances_the_actual_generation() {
    let generation = UtcTimestamp::now()
        .checked_sub(::time::SignedDuration::seconds(10))
        .unwrap();
    let mut fault = make_plugin_config("fault", "fault_injection", PluginScope::Global, None, true);
    fault.created_at = generation;
    fault.updated_at = generation;
    let accepted = make_config(vec![], vec![fault]);

    let mut candidate = accepted.clone();
    candidate.plugin_configs[0].scope = PluginScope::Proxy;
    candidate.plugin_configs[0].proxy_id = Some("p1".to_string());
    reconcile_runtime_overlay_plugin_generations_for_test(&mut candidate, &accepted);

    assert!(candidate.plugin_configs[0].updated_at > generation);
    let delta = ConfigDelta::compute(&accepted, &candidate);
    assert_eq!(delta.modified_plugin_configs.len(), 1);
    assert!(delta.global_plugin_configs_changed);
}

#[test]
fn fault_reconciliation_priority_change_advances_the_actual_generation() {
    let generation = UtcTimestamp::now()
        .checked_sub(::time::SignedDuration::seconds(10))
        .unwrap();
    let mut fault = make_plugin_config(
        "fault",
        "fault_injection",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    fault.created_at = generation;
    fault.updated_at = generation;
    let accepted = make_config(vec![make_proxy("p1", "/one", vec!["fault"])], vec![fault]);

    let mut candidate = accepted.clone();
    candidate.plugin_configs[0].priority_override = Some(42);
    reconcile_runtime_overlay_plugin_generations_for_test(&mut candidate, &accepted);

    assert!(candidate.plugin_configs[0].updated_at > generation);
    let delta = ConfigDelta::compute(&accepted, &candidate);
    assert_eq!(delta.modified_plugin_configs.len(), 1);
    assert_eq!(
        incremental_plugin_rebuild_targets_for_test(&accepted, &candidate),
        HashSet::from([NamespacedResourceId::new("ferrum", "p1")]),
        "the staged rebuild count and targets must come from this accepted snapshot"
    );
}

#[test]
fn fault_reconciliation_comparison_is_schema_complete_and_normalizes_only_timestamps() {
    let generation = UtcTimestamp::now()
        .checked_sub(::time::SignedDuration::seconds(10))
        .unwrap();
    let mut fault = make_plugin_config("fault", "fault_injection", PluginScope::Global, None, true);
    fault.created_at = generation;
    fault.updated_at = generation;
    let accepted = make_config(vec![], vec![fault]);

    let mut persistence_only = accepted.clone();
    persistence_only.plugin_configs[0].created_at = persistence_only.plugin_configs[0]
        .created_at
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();
    reconcile_runtime_overlay_plugin_generations_for_test(&mut persistence_only, &accepted);
    assert_eq!(persistence_only.plugin_configs[0].updated_at, generation);

    let mut metadata_changed = accepted.clone();
    metadata_changed.plugin_configs[0].api_spec_id = Some("spec-owner".to_string());
    reconcile_runtime_overlay_plugin_generations_for_test(&mut metadata_changed, &accepted);
    assert!(metadata_changed.plugin_configs[0].updated_at > generation);
    assert_eq!(
        ConfigDelta::compute(&accepted, &metadata_changed)
            .modified_plugin_configs
            .len(),
        1,
        "a field outside the former hand-written list must not retain a stale generation"
    );
}

#[test]
fn test_apply_delta_invalid_optional_proxy_scoped_plugin_shadows_global() {
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/other", vec![]),
        ],
        vec![make_plugin_config(
            "global-stdout",
            "transaction_debugger",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    let config2 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["bad-stdout"]),
            make_proxy("p2", "/other", vec![]),
        ],
        vec![
            make_plugin_config(
                "global-stdout",
                "transaction_debugger",
                PluginScope::Global,
                None,
                true,
            ),
            make_plugin_config_with_json(
                "bad-stdout",
                "transaction_debugger",
                json!("bad-config"),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let delta = ConfigDelta::compute(&config1, &config2);
    let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&config1, &config2);

    cache
        .apply_delta(
            &config2,
            &proxy_ids,
            &delta.removed_proxy_ids,
            delta.global_plugin_configs_changed,
        )
        .unwrap();

    assert!(
        cache.get_plugins("ferrum", "p1").is_empty(),
        "failed proxy-scoped optional plugin must shadow the same-name global on delta reload"
    );
    assert_eq!(
        cache.get_plugins("ferrum", "p2").len(),
        1,
        "unrelated proxies keep the global plugin"
    );
}

#[test]
fn test_apply_delta_invalid_optional_proxy_group_plugin_shadows_global() {
    let config1 = make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_proxy("p2", "/other", vec![]),
        ],
        vec![make_plugin_config(
            "global-stdout",
            "transaction_debugger",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    let config2 = make_config(
        vec![
            make_proxy("p1", "/api", vec!["bad-group"]),
            make_proxy("p2", "/other", vec![]),
        ],
        vec![
            make_plugin_config(
                "global-stdout",
                "transaction_debugger",
                PluginScope::Global,
                None,
                true,
            ),
            make_plugin_config_with_json(
                "bad-group",
                "transaction_debugger",
                json!("bad-config"),
                PluginScope::ProxyGroup,
                None,
            ),
        ],
    );
    let delta = ConfigDelta::compute(&config1, &config2);
    let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&config1, &config2);

    cache
        .apply_delta(
            &config2,
            &proxy_ids,
            &delta.removed_proxy_ids,
            delta.global_plugin_configs_changed,
        )
        .unwrap();

    assert!(
        cache.get_plugins("ferrum", "p1").is_empty(),
        "failed proxy-group optional plugin must shadow the same-name global on delta reload"
    );
    assert_eq!(
        cache.get_plugins("ferrum", "p2").len(),
        1,
        "unrelated proxies keep the global plugin"
    );
}

// ---- Protocol-filtered plugin lookup tests ----

#[test]
fn transaction_log_schema_only_cache_preserves_no_plugin_fast_path_for_all_protocols() {
    use ferrum_edge::plugins::utils::log_schema::registry;

    let _guard = registry::lock_for_tests();
    registry::reset_for_tests();
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![
            make_plugin_config_with_json(
                "schemas-a",
                "transaction_log_schema",
                json!({"schemas": {"audit-a": {"summary_type": "both"}}}),
                PluginScope::Global,
                None,
            ),
            make_plugin_config_with_json(
                "schemas-b",
                "transaction_log_schema",
                json!({"schemas": {"audit-b": {"summary_type": "both"}}}),
                PluginScope::Global,
                None,
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("schema-only cache must build");

    assert!(cache.get_plugins("ferrum", "p1").is_empty());
    assert!(cache.get_plugins("ferrum", "unknown").is_empty());
    for protocol in [
        ProxyProtocol::Http,
        ProxyProtocol::Grpc,
        ProxyProtocol::WebSocket,
        ProxyProtocol::Tcp,
        ProxyProtocol::Udp,
    ] {
        let first_view = cache.request_view("ferrum", "p1", protocol);
        let second_view = cache.request_view("ferrum", "p1", protocol);
        let first_plugins = first_view.plugins();
        let second_plugins = second_view.plugins();
        assert!(
            first_plugins.is_empty(),
            "config-only schema instances leaked into the {protocol:?} runtime list"
        );
        assert!(
            Arc::ptr_eq(&first_plugins, &second_plugins),
            "{protocol:?} request views must reuse the precomputed plugin list instead of allocating per request"
        );

        let first_auth = first_view.auth_plugins();
        let second_auth = second_view.auth_plugins();
        let first_authorize = first_view.authorize_plugins();
        let second_authorize = second_view.authorize_plugins();
        let first_backend_admission = first_view.backend_admission_plugins();
        let second_backend_admission = second_view.backend_admission_plugins();
        let first_redactions = first_view.request_headers_to_redact();
        let second_redactions = second_view.request_headers_to_redact();
        let first_initial_response = first_view.initial_response_header_policy_plugins();
        let second_initial_response = second_view.initial_response_header_policy_plugins();
        let first_initial_names = first_view.initial_response_header_policy_names();
        let second_initial_names = second_view.initial_response_header_policy_names();
        assert!(Arc::ptr_eq(&first_auth, &second_auth));
        assert!(Arc::ptr_eq(&first_authorize, &second_authorize));
        assert!(Arc::ptr_eq(
            &first_backend_admission,
            &second_backend_admission
        ));
        assert!(Arc::ptr_eq(&first_redactions, &second_redactions));
        assert!(Arc::ptr_eq(
            &first_initial_response,
            &second_initial_response
        ));
        assert!(Arc::ptr_eq(&first_initial_names, &second_initial_names));
        assert!(!first_view.requires_response_body_buffering());
        assert!(!first_view.requires_request_body_buffering());
        assert!(!first_view.requires_ws_frame_hooks());
    }
    assert!(registry::lookup_named("audit-a").is_some());
    assert!(registry::lookup_named("audit-b").is_some());
}

#[test]
fn transaction_log_schema_delta_reload_updates_registry_without_runtime_entries() {
    use ferrum_edge::plugins::utils::log_schema::registry;

    let _guard = registry::lock_for_tests();
    registry::reset_for_tests();
    let old_schema = make_plugin_config_with_json(
        "schemas",
        "transaction_log_schema",
        json!({"schemas": {"before": {}}}),
        PluginScope::Global,
        None,
    );
    let old_config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![old_schema.clone()],
    );
    let cache = PluginCache::new(&old_config).expect("initial schema cache");

    let mut new_schema = old_schema;
    new_schema.config = json!({"schemas": {"after": {}}});
    new_schema.updated_at = new_schema
        .updated_at
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();
    let new_config = make_config(vec![make_proxy("p1", "/api", vec![])], vec![new_schema]);
    let delta = ConfigDelta::compute(&old_config, &new_config);
    let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&old_config, &new_config);
    cache
        .apply_delta(
            &new_config,
            &proxy_ids,
            &delta.removed_proxy_ids,
            delta.global_plugin_configs_changed,
        )
        .expect("schema delta reload");

    assert!(registry::lookup_named("before").is_none());
    assert!(registry::lookup_named("after").is_some());
    assert!(cache.get_plugins("ferrum", "p1").is_empty());
    for protocol in [
        ProxyProtocol::Http,
        ProxyProtocol::Grpc,
        ProxyProtocol::WebSocket,
        ProxyProtocol::Tcp,
        ProxyProtocol::Udp,
    ] {
        assert!(
            cache
                .get_plugins_for_protocol("ferrum", "p1", protocol)
                .is_empty()
        );
    }
}

/// Issue #7198: the process-global named-schema registry is promoted only
/// after every fallible step of a cache build. Committing before the
/// lifecycle generations, the mesh exporter or the api_chargeback overflow
/// reservations let a refused reload (for example an overflow budget that
/// cannot reserve new rows) leave the registry on the rejected generation
/// while the published cache stayed on the old one. The overflow refusal
/// depends on process-global billing state, so the ordering is pinned
/// structurally, like the other plugin-cache source guards in this file.
#[test]
fn named_schema_registry_commits_after_every_fallible_cache_build_step() {
    let source = include_str!("../../../src/plugin_cache.rs");
    let body = |start: &str, end: &str| -> &str {
        source
            .split(start)
            .nth(1)
            .and_then(|rest| rest.split(end).next())
            .unwrap_or_else(|| panic!("missing {start}"))
    };
    let assert_commit_after = |name: &str, body: &str, steps: &[&str]| {
        let commit = body
            .find("registry::commit_reload()")
            .unwrap_or_else(|| panic!("{name} must commit the registry"));
        for step in steps {
            let position = body
                .find(step)
                .unwrap_or_else(|| panic!("{name} must run {step}"));
            assert!(
                position < commit,
                "{name}: {step} must run before commit_reload"
            );
        }
    };

    let full = body(
        "fn build_inner_with_prior_states(",
        "fn build_inner_with_existing_client(",
    );
    assert_commit_after(
        "full build",
        full,
        &[
            "Self::build_cache(",
            "build_proxy_lifecycle_generations(",
            "extract_mesh_bpf_metrics_exporter(&globals)",
            "prepare_global_overflow_reservations(config)",
        ],
    );
    let build_cache = body("fn build_cache(", "\n}\n");
    assert!(
        !build_cache.contains("commit_reload()"),
        "build_cache must return its bracket open for the caller to commit"
    );

    let delta = body(
        "fn build_delta_inner_with_country_mmdb_session(",
        "pub fn apply_delta(",
    );
    assert_commit_after(
        "delta build",
        delta,
        &[
            "extract_mesh_bpf_metrics_exporter(&new_globals)",
            "build_proxy_lifecycle_generations_with_advances(",
            "prepare_global_overflow_reservations(config)",
        ],
    );
}

#[test]
fn transaction_log_schema_delta_reload_rebuilds_proxy_group_schema_ref_consumers() {
    // Regression: a proxy-group logger with `schema_ref` was retained across
    // an incremental reload whenever its own row was unchanged, so it kept the
    // schema compiled at construction after the referenced named definition
    // changed — a newly added privacy `omit` never reached that sink.
    use ferrum_edge::plugins::utils::log_schema::registry;

    let _guard = registry::lock_for_tests();
    registry::reset_for_tests();

    let audit_v1 = json!({
        "summary_type": "http",
        "static_fields": { "schema_version": "v1" }
    });
    let definitions = |audit: serde_json::Value, extra: bool| {
        let mut schemas = serde_json::Map::new();
        schemas.insert("audit".to_string(), audit);
        if extra {
            schemas.insert("unrelated".to_string(), json!({}));
        }
        json!({ "schemas": schemas })
    };
    let schema_plugin = make_plugin_config_with_json(
        "schemas",
        "transaction_log_schema",
        definitions(audit_v1.clone(), false),
        PluginScope::Global,
        None,
    );
    let group_logger = make_plugin_config_with_json(
        "group-log",
        "stdout_logging",
        json!({ "schema_ref": "audit" }),
        PluginScope::ProxyGroup,
        None,
    );
    let proxies = || {
        vec![
            make_proxy("p1", "/api", vec!["group-log"]),
            make_proxy("p2", "/web", vec!["group-log"]),
        ]
    };
    let config_v1 = make_config(proxies(), vec![schema_plugin.clone(), group_logger.clone()]);
    let cache = PluginCache::new(&config_v1).expect("initial cache");
    let apply = |old: &GatewayConfig, new: &GatewayConfig| {
        let delta = ConfigDelta::compute(old, new);
        assert!(delta.global_plugin_configs_changed);
        let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(old, new);
        cache
            .apply_delta(
                new,
                &proxy_ids,
                &delta.removed_proxy_ids,
                delta.global_plugin_configs_changed,
            )
            .expect("schema delta reload");
    };
    let group_ptr =
        |proxy: &str| plugin_ptr_by_name(&cache.get_plugins("ferrum", proxy), "stdout_logging");
    let original = group_ptr("p1");
    assert_eq!(original, group_ptr("p2"), "one shared group instance");

    // A global change that leaves the referenced definition byte-identical
    // keeps the shared instance (and whatever state it holds).
    let mut schema_same = schema_plugin.clone();
    schema_same.config = definitions(audit_v1, true);
    schema_same.updated_at = schema_same
        .updated_at
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();
    let config_same = make_config(proxies(), vec![schema_same.clone(), group_logger.clone()]);
    apply(&config_v1, &config_same);
    assert_eq!(
        group_ptr("p1"),
        original,
        "unchanged definition keeps the instance"
    );
    assert_eq!(group_ptr("p2"), original);

    // Changing the referenced definition replaces the group instance, and the
    // replacement is still shared by every associated proxy.
    let mut schema_v2 = schema_same;
    schema_v2.config = definitions(
        json!({
            "summary_type": "http",
            "omit": ["client_ip", "consumer_username"],
            "static_fields": { "schema_version": "v2" }
        }),
        true,
    );
    schema_v2.updated_at = schema_v2
        .updated_at
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();
    let config_v2 = make_config(proxies(), vec![schema_v2, group_logger]);
    apply(&config_same, &config_v2);
    let replaced = group_ptr("p1");
    assert_ne!(
        replaced, original,
        "changed definition rebuilds the group logger"
    );
    assert_eq!(
        replaced,
        group_ptr("p2"),
        "the rebuilt instance stays shared"
    );
    let audit = registry::lookup_named("audit").expect("audit committed");
    assert!(audit.omits_tag("client_ip"));
    assert!(audit.omits_tag("consumer_username"));
}

#[test]
fn test_get_plugins_for_protocol_filters_by_protocol() {
    // ip_restriction = ALL_PROTOCOLS, cors = HTTP_ONLY
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config(
                "ps1",
                "ip_restriction",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config_with_json(
                "ps2",
                "cors",
                json!({"allowed_origins": ["*"]}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    // HTTP — both present
    let http_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let http_names: Vec<&str> = http_plugins.iter().map(|p| p.name()).collect();
    assert!(http_names.contains(&"ip_restriction"));
    assert!(http_names.contains(&"cors"));
    assert_eq!(http_names.len(), 2);

    // TCP — only ip_restriction (cors is HTTP_ONLY)
    let tcp_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let tcp_names: Vec<&str> = tcp_plugins.iter().map(|p| p.name()).collect();
    assert!(tcp_names.contains(&"ip_restriction"));
    assert!(!tcp_names.contains(&"cors"));
    assert_eq!(tcp_names.len(), 1);

    // UDP — only ip_restriction
    let udp_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Udp);
    assert_eq!(udp_plugins.len(), 1);
    assert_eq!(udp_plugins[0].name(), "ip_restriction");

    // WebSocket — only ip_restriction (cors is HTTP_ONLY, not HTTP_FAMILY)
    let ws_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::WebSocket);
    assert_eq!(ws_plugins.len(), 1);
    assert_eq!(ws_plugins[0].name(), "ip_restriction");
}

#[test]
fn test_get_plugins_for_protocol_tcp_excludes_http_family() {
    // cors = HTTP_ONLY, key_auth = HTTP_FAMILY, rate_limiting = ALL, stdout_logging = ALL
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/tcp-svc",
            vec!["ps1", "ps2", "ps3", "ps4"],
        )],
        vec![
            make_plugin_config_with_json(
                "ps1",
                "cors",
                json!({"allowed_origins": ["*"]}),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config("ps2", "key_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config("ps3", "rate_limiting", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "ps4",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    let tcp_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let tcp_names: Vec<&str> = tcp_plugins.iter().map(|p| p.name()).collect();
    assert!(tcp_names.contains(&"rate_limiting"));
    assert!(tcp_names.contains(&"stdout_logging"));
    assert!(
        !tcp_names.contains(&"cors"),
        "cors should be excluded for TCP"
    );
    assert!(
        !tcp_names.contains(&"key_auth"),
        "key_auth should be excluded for TCP"
    );
    assert_eq!(tcp_names.len(), 2);
}

#[test]
fn test_get_plugins_for_protocol_falls_back_to_globals() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "g1",
            "stdout_logging",
            PluginScope::Global,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    // Proxy with no associations — should get global stdout_logging for TCP
    let tcp_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    assert_eq!(tcp_plugins.len(), 1);
    assert_eq!(tcp_plugins[0].name(), "stdout_logging");

    // Nonexistent proxy — falls back to global plugins
    let fallback = cache.get_plugins_for_protocol("ferrum", "nonexistent", ProxyProtocol::Http);
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0].name(), "stdout_logging");
}

#[test]
fn test_get_plugins_for_protocol_rebuild_updates_maps() {
    let config1 = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "rate_limiting",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();

    let tcp_before = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    assert_eq!(tcp_before.len(), 1);

    // Rebuild with an additional plugin
    let config2 = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config("ps1", "rate_limiting", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "ps2",
                "ip_restriction",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    cache.rebuild(&config2).unwrap();

    let tcp_after = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let names: Vec<&str> = tcp_after.iter().map(|p| p.name()).collect();
    assert!(names.contains(&"rate_limiting"));
    assert!(names.contains(&"ip_restriction"));
    assert_eq!(names.len(), 2);
}

#[test]
fn test_get_plugins_for_protocol_websocket_includes_auth_excludes_cors() {
    let config = make_config(
        vec![make_proxy("p1", "/ws", vec!["ps1", "ps2", "ps3"])],
        vec![
            make_plugin_config("ps1", "key_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config("ps2", "rate_limiting", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config_with_json(
                "ps3",
                "cors",
                json!({"allowed_origins": ["*"]}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    let ws_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::WebSocket);
    let names: Vec<&str> = ws_plugins.iter().map(|p| p.name()).collect();
    assert!(names.contains(&"key_auth"), "WebSocket should include auth");
    assert!(
        names.contains(&"rate_limiting"),
        "WebSocket should include rate_limiting"
    );
    assert!(!names.contains(&"cors"), "WebSocket should exclude CORS");
    assert_eq!(names.len(), 2);
}

#[test]
fn test_get_plugins_for_protocol_grpc_excludes_http_only() {
    let config = make_config(
        vec![make_proxy("p1", "/grpc", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config_with_json(
                "ps1",
                "response_caching",
                json!({"ttl_seconds": 60}),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config("ps2", "rate_limiting", PluginScope::Proxy, Some("p1"), true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    let grpc_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Grpc);
    let names: Vec<&str> = grpc_plugins.iter().map(|p| p.name()).collect();
    assert!(names.contains(&"rate_limiting"));
    assert!(
        !names.contains(&"response_caching"),
        "gRPC should exclude response_caching (HTTP_ONLY)"
    );
    assert_eq!(names.len(), 1);
}

#[test]
fn response_mock_excluded_from_native_grpc_protocol_view() {
    // Issue #2442: H2 and H3 native gRPC both use ProxyProtocol::Grpc. The
    // mock plugin must not appear in that view — Reject normalization would
    // otherwise turn default status 200 into grpc-status 13 and drop the body.
    let config = make_config(
        vec![make_proxy("p1", "/grpc", vec!["mock", "limiter"])],
        vec![
            make_plugin_config_with_json(
                "mock",
                "response_mock",
                json!({"rules": [{"path": "/helloworld.Greeter/SayHello", "body": "mocked-response"}]}),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config(
                "limiter",
                "rate_limiting",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("plugin cache");

    let http_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let http_names: Vec<&str> = http_plugins.iter().map(|p| p.name()).collect();
    assert!(http_names.contains(&"response_mock"));
    assert!(http_names.contains(&"rate_limiting"));

    let ws_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::WebSocket);
    let ws_names: Vec<&str> = ws_plugins.iter().map(|p| p.name()).collect();
    assert!(
        ws_names.contains(&"response_mock"),
        "WebSocket handshake view must retain response_mock"
    );

    let grpc_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Grpc);
    let grpc_names: Vec<&str> = grpc_plugins.iter().map(|p| p.name()).collect();
    assert!(
        !grpc_names.contains(&"response_mock"),
        "native gRPC protocol view must exclude response_mock"
    );
    assert!(grpc_names.contains(&"rate_limiting"));

    let grpc_web_view = ferrum_edge::_test_support::grpc_web_request_view_for_test(&cache, "p1");
    assert!(
        grpc_web_view
            .plugins
            .iter()
            .any(|name| name == "response_mock"),
        "gRPC-Web composed view must retain response_mock HTTP guardrails"
    );
    assert!(
        grpc_web_view
            .plugins
            .iter()
            .any(|name| name == "rate_limiting")
    );
}

#[test]
fn ai_prompt_shield_excluded_from_native_grpc_but_retained_on_grpc_web_view() {
    // GHSA-j7hv-p57w-p3vr / #2668: H2 and H3 native gRPC both use
    // ProxyProtocol::Grpc, so excluding the shield from that view covers both
    // transports. The composed gRPC-Web view keeps HTTP guardrails, which then
    // skip framed bodies without decoding.
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/ai",
            vec!["shield", "grpc-web", "limiter"],
        )],
        vec![
            make_plugin_config(
                "shield",
                "ai_prompt_shield",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config("grpc-web", "grpc_web", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "limiter",
                "rate_limiting",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("plugin cache");

    let http_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let http_names: Vec<&str> = http_plugins.iter().map(|p| p.name()).collect();
    assert!(http_names.contains(&"ai_prompt_shield"));
    assert!(http_names.contains(&"rate_limiting"));

    let grpc_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Grpc);
    let grpc_names: Vec<&str> = grpc_plugins.iter().map(|p| p.name()).collect();
    assert!(
        !grpc_names.contains(&"ai_prompt_shield"),
        "native gRPC protocol view must exclude HTTP-only ai_prompt_shield"
    );
    assert!(grpc_names.contains(&"rate_limiting"));

    let grpc_web_view = ferrum_edge::_test_support::grpc_web_request_view_for_test(&cache, "p1");
    assert!(
        grpc_web_view
            .plugins
            .iter()
            .any(|name| name == "ai_prompt_shield"),
        "gRPC-Web composed view must retain the HTTP shield for explicit framed-body skip"
    );
    assert!(grpc_web_view.plugins.iter().any(|name| name == "grpc_web"));
}

#[test]
fn ai_rate_limiter_excluded_from_native_grpc_protocol_view() {
    // GHSA-8f27-23x9-f825: the limiter's accounting lifecycle is HTTP JSON/SSE
    // only, so it must never be installed on the native-gRPC view (H2 and H3
    // native gRPC both resolve ProxyProtocol::Grpc). This shared protocol
    // filter is what every configuration path — admin API, file mode, CP
    // validation, and DP full/incremental apply — builds through, so the
    // exclusion is the configuration-admission boundary. gRPC-Web keeps riding
    // the composed HTTP view, where the plugin explicitly skips framed bodies.
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/ai",
            vec!["ai-limiter", "grpc-web", "deadline"],
        )],
        vec![
            make_plugin_config(
                "ai-limiter",
                "ai_rate_limiter",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config("grpc-web", "grpc_web", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "deadline",
                "grpc_deadline",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("plugin cache");

    let http_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let http_names: Vec<&str> = http_plugins.iter().map(|p| p.name()).collect();
    assert!(
        http_names.contains(&"ai_rate_limiter"),
        "ordinary HTTP AI traffic must stay eligible for token budgeting"
    );

    let grpc_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Grpc);
    let grpc_names: Vec<&str> = grpc_plugins.iter().map(|p| p.name()).collect();
    assert!(
        !grpc_names.contains(&"ai_rate_limiter"),
        "native gRPC protocol view must exclude the HTTP-only ai_rate_limiter \
         rather than installing an enforcement plugin that never charges"
    );
    assert!(
        grpc_names.contains(&"grpc_deadline"),
        "genuinely gRPC-capable plugins must be unaffected"
    );

    let grpc_web_view = ferrum_edge::_test_support::grpc_web_request_view_for_test(&cache, "p1");
    assert!(
        grpc_web_view
            .plugins
            .iter()
            .any(|name| name == "ai_rate_limiter"),
        "gRPC-Web composed view retains the HTTP limiter, which then skips framed bodies"
    );
}

// ---- WebSocket per-frame plugin hook infrastructure ----

#[test]
fn test_priority_override_delegates_ws_session_binding() {
    // A priority-overridden `waf` must still bind its per-session WebSocket
    // policy. Without delegation the wrapper falls back to the trait default
    // (`None`), every message reaches the WAF's fail-closed unbound path, and
    // healthy sessions are closed (GHSA-6j3m-vf5h-pgcx).
    let mut plugin = make_plugin_config_with_json(
        "waf-1",
        "waf",
        json!({
            "include_default_rules": false,
            "custom_rules": [{
                "id": "CUSTOM-WS",
                "name": "prohibited token",
                "category": "custom",
                "target": "body_text",
                "match_kind": "contains",
                "pattern": "prohibited",
                "action": "enforce"
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin.priority_override = Some(2500);
    let config = make_config(vec![make_proxy("p1", "/ws", vec!["waf-1"])], vec![plugin]);
    let cache = PluginCache::new(&config).expect("plugin cache must build");

    let plugins = cache.get_plugins("ferrum", "p1");
    let wrapper = plugins.first().expect("waf instance");
    assert_eq!(wrapper.priority(), 2500);
    assert!(wrapper.requires_ws_frame_hooks());

    let ctx = RequestContext::new("203.0.113.10".into(), "GET".into(), "/ws".into());
    let bound = Arc::clone(wrapper)
        .bind_ws_session(&ctx)
        .expect("the priority wrapper must delegate WebSocket session binding");
    assert_eq!(bound.name(), "waf");
    assert!(bound.requires_ws_frame_hooks());
}

#[tokio::test]
async fn test_requires_ws_frame_hooks_defaults_false_for_all_plugins() {
    // Every built-in is constructed, including `basic_auth`, which reads its
    // secret from the environment; ENV_LOCK is taken before the registry lock.
    let _basic_auth_secret = super::plugin_utils::basic_auth_test_secret_guard();
    let _registry = super::plugin_utils::log_schema_registry_guard();
    use ferrum_edge::plugins::available_plugins;
    use ferrum_edge::plugins::create_plugin;

    // Every non-message-hook built-in plugin must return false for
    // requires_ws_frame_hooks(). Parser-only policies use the independent
    // requires_websocket_framing() aggregate.
    //
    // `waf` opts in whenever it governs application messages, so that an
    // upgraded session is never tunnelled past body-rule inspection
    // (GHSA-6j3m-vf5h-pgcx); a WAF with no body rule set still returns false.
    const WS_FRAME_PLUGINS: &[&str] = &["waf", "ws_frame_logging", "ws_rate_limiting"];

    for name in available_plugins() {
        if WS_FRAME_PLUGINS.contains(&name) {
            continue; // These intentionally return true
        }
        let config = minimal_plugin_config(name);
        if let Ok(Some(plugin)) = create_plugin(name, &config) {
            assert!(
                !plugin.requires_ws_frame_hooks(),
                "Plugin '{}' should default requires_ws_frame_hooks() to false",
                name
            );
        }
    }
}

#[tokio::test]
async fn test_pre_auth_body_buffering_plugins_are_explicitly_tracked_for_hbone() {
    // Every built-in is constructed, including `basic_auth`, which reads its
    // secret from the environment; ENV_LOCK is taken before the registry lock.
    let _basic_auth_secret = super::plugin_utils::basic_auth_test_secret_guard();
    let _registry = super::plugin_utils::log_schema_registry_guard();
    use ferrum_edge::plugins::{available_plugins, create_plugin};

    const HBONE_PRE_AUTH_BODY_PLUGINS: &[&str] = &["hmac_auth"];

    // PR #1067 narrowed `hmac_auth.should_buffer_request_body` to only ask
    // for body buffering when the request is actually carrying an HMAC
    // authorization header. So this enumeration must hand each candidate
    // plugin a request that *could* trigger its pre-auth buffering — for
    // hmac_auth that means an `Authorization: hmac …` header — otherwise
    // hmac_auth (the only currently-tracked plugin) returns false and the
    // assertion below sees an empty list.
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "CONNECT".to_string(),
        "/".to_string(),
    );
    ctx.headers.insert(
        "authorization".to_string(),
        "hmac username=\"u\", algorithm=\"hmac-sha256\", headers=\"\", signature=\"\"".to_string(),
    );
    let mut pre_auth_body_plugins = Vec::new();

    for name in available_plugins() {
        let config = minimal_plugin_config(name);
        if let Ok(Some(plugin)) = create_plugin(name, &config)
            && plugin.requires_request_body_before_authenticate()
            && plugin.should_buffer_request_body(&ctx)
        {
            pre_auth_body_plugins.push(name);
        }
    }

    assert_eq!(
        pre_auth_body_plugins, HBONE_PRE_AUTH_BODY_PLUGINS,
        "new pre-auth body-buffering plugins must update HBONE CONNECT coverage"
    );
}

#[tokio::test]
async fn test_on_ws_frame_default_returns_none() {
    use ferrum_edge::plugins::{WebSocketFrameDirection, create_plugin};
    use tokio_tungstenite::tungstenite::Message;

    // The default on_ws_frame() implementation must return None (passthrough).
    let plugin = create_plugin("stdout_logging", &serde_json::json!({}))
        .unwrap()
        .unwrap();

    let msg = Message::Text("hello".to_string().into());
    let result = plugin
        .on_ws_frame("proxy-1", 1, WebSocketFrameDirection::ClientToBackend, &msg)
        .await;
    assert!(
        result.is_none(),
        "Default on_ws_frame() must return None (passthrough)"
    );

    let result = plugin
        .on_ws_frame("proxy-1", 1, WebSocketFrameDirection::BackendToClient, &msg)
        .await;
    assert!(
        result.is_none(),
        "Default on_ws_frame() must return None (passthrough) for BackendToClient"
    );
}

#[test]
fn test_plugin_cache_requires_ws_frame_hooks_false_when_no_plugins_opt_in() {
    // When no plugins opt in, requires_ws_frame_hooks() must return false for any proxy.
    let config = make_config(
        vec![
            make_proxy("p1", "/ws", vec!["ps1"]),
            make_proxy("p2", "/api", vec![]),
        ],
        vec![
            make_plugin_config("ps1", "rate_limiting", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    // Known proxy — no plugin opts in
    assert!(
        !cache.requires_ws_frame_hooks("ferrum", "p1"),
        "requires_ws_frame_hooks should be false when no plugin opts in"
    );
    // Another proxy — no plugin opts in
    assert!(
        !cache.requires_ws_frame_hooks("ferrum", "p2"),
        "requires_ws_frame_hooks should be false for proxy with no plugins"
    );
    // Unknown proxy — falls back to global, still false
    assert!(
        !cache.requires_ws_frame_hooks("ferrum", "unknown"),
        "requires_ws_frame_hooks should be false for unknown proxy (global fallback)"
    );
}

#[test]
fn test_plugin_cache_requires_ws_frame_hooks_rebuild_updates_flag() {
    let config1 = make_config(
        vec![make_proxy("p1", "/ws", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "rate_limiting",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();
    assert!(!cache.requires_ws_frame_hooks("ferrum", "p1"));

    // Rebuild with different config — flag should still be false (no plugin opts in)
    let config2 = make_config(
        vec![make_proxy("p1", "/ws", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    cache.rebuild(&config2).unwrap();
    assert!(!cache.requires_ws_frame_hooks("ferrum", "p1"));
}

#[test]
fn test_plugin_cache_requires_ws_frame_hooks_apply_delta_preserves_false() {
    let config = make_config(
        vec![make_proxy("p1", "/ws", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "rate_limiting",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    assert!(!cache.requires_ws_frame_hooks("ferrum", "p1"));

    // Delta adding a non-ws-frame plugin
    let config2 = make_config(
        vec![make_proxy("p1", "/ws", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config("ps1", "rate_limiting", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config("ps2", "key_auth", PluginScope::Proxy, Some("p1"), true),
        ],
    );
    let mut proxy_ids = std::collections::HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("ferrum", "p1"));
    cache.apply_delta(&config2, &proxy_ids, &[], false).unwrap();

    // Still false — neither rate_limiting nor key_auth opt into ws_frame hooks
    assert!(
        !cache.requires_ws_frame_hooks("ferrum", "p1"),
        "requires_ws_frame_hooks should remain false after delta with non-frame plugins"
    );
}

#[test]
fn test_ws_frame_direction_debug_and_equality() {
    use ferrum_edge::plugins::WebSocketFrameDirection;

    let ctb = WebSocketFrameDirection::ClientToBackend;
    let btc = WebSocketFrameDirection::BackendToClient;

    assert_eq!(ctb, WebSocketFrameDirection::ClientToBackend);
    assert_eq!(btc, WebSocketFrameDirection::BackendToClient);
    assert_ne!(ctb, btc);

    // Debug formatting should not panic
    let _ = format!("{:?}", ctb);
    let _ = format!("{:?}", btc);
}

#[test]
fn test_priority_override_preserves_ws_parser_policy_and_framing() {
    // A parser-policy-only plugin must select the framed relay even though it
    // does not opt into the post-reassembly message hook. Priority overrides
    // must not hide either capability behind their wrapper.
    let mut limiter = make_plugin_config(
        "ws1",
        "ws_message_size_limiting",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    limiter.priority_override = Some(101);
    let config = make_config(vec![make_proxy("p1", "/ws", vec!["ws1"])], vec![limiter]);
    let cache = PluginCache::new(&config).unwrap();
    assert!(
        cache.requires_ws_frame_hooks("ferrum", "p1"),
        "parser size policy must select the framed relay"
    );
    let ws_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::WebSocket);
    let limiter = ws_plugins
        .iter()
        .find(|plugin| plugin.name() == "ws_message_size_limiting")
        .expect("wrapped limiter remains in WebSocket chain");
    assert_eq!(limiter.priority(), 101);
    assert!(!limiter.requires_ws_frame_hooks());
    assert!(limiter.requires_websocket_framing());
    let limits = limiter
        .websocket_size_limits()
        .expect("priority wrapper delegates parser policy");
    for direction in [&limits.client_to_backend, &limits.backend_to_client] {
        assert_eq!(direction.max_frame_bytes, 65_536);
        assert_eq!(direction.max_message_bytes, 262_144);
    }
}

#[test]
fn test_plugin_cache_requires_ws_frame_hooks_true_with_ws_rate_plugin() {
    let config = make_config(
        vec![make_proxy("p1", "/ws", vec!["ws1"])],
        vec![make_plugin_config(
            "ws1",
            "ws_rate_limiting",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    assert!(
        cache.requires_ws_frame_hooks("ferrum", "p1"),
        "requires_ws_frame_hooks must be TRUE when ws_rate_limiting is attached"
    );
}

#[test]
fn test_plugin_cache_requires_ws_frame_hooks_true_with_ws_logging_plugin() {
    let config = make_config(
        vec![make_proxy("p1", "/ws", vec!["ws1"])],
        vec![make_plugin_config(
            "ws1",
            "ws_frame_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    assert!(
        cache.requires_ws_frame_hooks("ferrum", "p1"),
        "requires_ws_frame_hooks must be TRUE when ws_frame_logging is attached"
    );
}

#[test]
fn test_plugin_cache_ws_plugins_filtered_to_websocket_protocol_only() {
    // WS-only plugins should NOT appear in the HTTP plugin list for a proxy.
    let config = make_config(
        vec![make_proxy("p1", "/ws", vec!["ws1", "http1"])],
        vec![
            make_plugin_config(
                "ws1",
                "ws_message_size_limiting",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "http1",
                "rate_limiting",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    // HTTP protocol should only include rate_limiting, not ws_message_size_limiting
    let http_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    assert_eq!(
        http_plugins.len(),
        1,
        "HTTP should have only rate_limiting, not WS plugins"
    );
    assert_eq!(http_plugins[0].name(), "rate_limiting");

    // WebSocket protocol should include both
    let ws_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::WebSocket);
    let ws_names: Vec<&str> = ws_plugins.iter().map(|p| p.name()).collect();
    assert!(
        ws_names.contains(&"ws_message_size_limiting"),
        "WebSocket protocol should include ws_message_size_limiting"
    );
    assert!(
        ws_names.contains(&"rate_limiting"),
        "WebSocket protocol should include rate_limiting (ALL_PROTOCOLS)"
    );
}

#[test]
fn test_plugin_cache_rebuild_adds_ws_frame_hooks_flag() {
    // Start with no WS plugins → flag is false
    let config1 = make_config(
        vec![make_proxy("p1", "/ws", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "rate_limiting",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config1).unwrap();
    assert!(!cache.requires_ws_frame_hooks("ferrum", "p1"));

    // Rebuild with WS plugin → flag must become true
    let config2 = make_config(
        vec![make_proxy("p1", "/ws", vec!["ps1", "ws1"])],
        vec![
            make_plugin_config("ps1", "rate_limiting", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "ws1",
                "ws_frame_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    cache.rebuild(&config2).unwrap();
    assert!(
        cache.requires_ws_frame_hooks("ferrum", "p1"),
        "requires_ws_frame_hooks must be TRUE after rebuild adds ws_frame_logging"
    );
}

// ---- Multi-instance same-type plugins ----

fn make_plugin_config_with_priority(
    id: &str,
    plugin_name: &str,
    scope: PluginScope,
    proxy_id: Option<&str>,
    enabled: bool,
    priority_override: Option<u16>,
    trigger: Option<PluginTrigger>,
) -> PluginConfig {
    let config = minimal_plugin_config(plugin_name);
    PluginConfig {
        labels: Default::default(),
        id: id.to_string(),
        namespace: ferrum_edge::config::types::default_namespace(),
        plugin_name: plugin_name.to_string(),
        config,
        scope,
        proxy_id: proxy_id.map(|s| s.to_string()),
        enabled,
        priority_override,
        trigger,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    }
}

#[test]
fn test_multiple_same_type_proxy_plugins_both_present() {
    // Two proxy-scoped stdout_logging plugins on the same proxy — both should be present
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config(
                "ps1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "ps2",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    // Both instances should be present
    assert_eq!(plugins.len(), 2);
    assert_eq!(plugins[0].name(), "stdout_logging");
    assert_eq!(plugins[1].name(), "stdout_logging");
}

#[tokio::test]
async fn correlation_id_priority_overrides_select_canonical_without_collapsing_instances() {
    for internal_priority in [40, 60] {
        let external_priority = if internal_priority == 40 { 60 } else { 40 };
        let mut internal = make_plugin_config_with_priority(
            "internal-correlation",
            "correlation_id",
            PluginScope::Proxy,
            Some("p1"),
            true,
            Some(internal_priority),
            None,
        );
        internal.config = json!({"header_name": "x-internal-request-id"});
        let mut external = make_plugin_config_with_priority(
            "external-correlation",
            "correlation_id",
            PluginScope::Proxy,
            Some("p1"),
            true,
            Some(external_priority),
            None,
        );
        external.config = json!({"header_name": "x-external-request-id"});
        let config = make_config(
            vec![make_proxy(
                "p1",
                "/api",
                vec!["external-correlation", "internal-correlation"],
            )],
            vec![external, internal],
        );
        let cache = PluginCache::new(&config).expect("multi-instance correlation cache");
        let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::WebSocket);
        assert_eq!(plugins.len(), 2);
        assert_eq!(
            plugins[0].priority(),
            internal_priority.min(external_priority)
        );

        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/api".to_string(),
        );
        ctx.headers.insert(
            "x-external-request-id".to_string(),
            "priority-preserved-id".to_string(),
        );
        assert!(matches!(
            run_request_received_chain(&plugins, &mut ctx).await,
            PluginResult::Continue
        ));

        let internal_id = ctx.headers.get("x-internal-request-id").unwrap();
        assert!(uuid::Uuid::parse_str(internal_id).is_ok());
        assert_ne!(internal_id, "priority-preserved-id");
        let expected_canonical = if internal_priority < external_priority {
            internal_id.as_str()
        } else {
            "priority-preserved-id"
        };
        assert_eq!(
            ctx.metadata
                .get(ferrum_edge::plugins::REQUEST_ID_METADATA_KEY)
                .map(String::as_str),
            Some(expected_canonical)
        );

        let mut handshake_headers = HashMap::new();
        for plugin in plugins.iter() {
            plugin.apply_websocket_handshake_response_headers(&ctx, 101, &mut handshake_headers);
        }
        assert_eq!(
            handshake_headers.get("x-internal-request-id"),
            Some(internal_id)
        );
        assert_eq!(
            handshake_headers
                .get("x-external-request-id")
                .map(String::as_str),
            Some("priority-preserved-id")
        );
    }
}

#[test]
fn test_proxy_scoped_plugin_removes_only_global_of_same_name() {
    // A global stdout_logging and two proxy-scoped stdout_logging instances.
    // The global should be replaced but both proxy-scoped should remain.
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
            make_plugin_config(
                "ps1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "ps2",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    // Global is removed, both proxy-scoped remain = 2
    assert_eq!(plugins.len(), 2);
    assert!(plugins.iter().all(|p| p.name() == "stdout_logging"));
}

#[test]
fn test_proxy_without_scoped_keeps_global() {
    // Proxy p2 has no proxy-scoped plugins, so it should keep the global
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["ps1"]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
            make_plugin_config(
                "ps1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    // p1: proxy-scoped replaces global = 1
    assert_eq!(cache.get_plugins("ferrum", "p1").len(), 1);
    // p2: keeps global = 1
    assert_eq!(cache.get_plugins("ferrum", "p2").len(), 1);
}

#[test]
fn test_priority_override_changes_sort_order() {
    // Two stdout_logging instances with priority overrides that reverse their order
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config_with_priority(
                "ps1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
                Some(9200), // higher = runs later
                None,
            ),
            make_plugin_config_with_priority(
                "ps2",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
                Some(9000), // lower = runs first
                None,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 2);
    // ps2 (priority 9000) should come first, ps1 (priority 9200) second
    assert_eq!(plugins[0].priority(), 9000);
    assert_eq!(plugins[1].priority(), 9200);
}

#[test]
fn test_priority_override_applied_correctly() {
    // A single plugin with priority_override should report the overridden value
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config_with_priority(
            "ps1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
            Some(100),
            None,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].priority(), 100);
    assert_eq!(plugins[0].name(), "stdout_logging");
}

#[tokio::test]
async fn priority_overridden_correlation_retains_owned_deadline_header() {
    let mut correlation = make_plugin_config_with_json(
        "correlation",
        "correlation_id",
        json!({ "header_name": "x-correlation-id" }),
        PluginScope::Proxy,
        Some("p1"),
    );
    correlation.priority_override = Some(777);
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["correlation"])],
        vec![correlation],
    );
    let cache = PluginCache::new(&config).expect("priority-overridden correlation cache");
    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].priority(), 777);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/api".to_string(),
    );
    ctx.headers.insert(
        "x-correlation-id".to_string(),
        "client-request-id".to_string(),
    );
    assert!(matches!(
        run_request_received_chain(&plugins, &mut ctx).await,
        PluginResult::Continue
    ));
    set_grpc_deadline_budget_for_test(&mut ctx, Some(1_000));

    let mut headers = HashMap::from([
        ("content-type".to_string(), "application/grpc".to_string()),
        (
            "x-correlation-id".to_string(),
            "client-request-id".to_string(),
        ),
    ]);
    assert!(
        !run_after_proxy_hooks_for_test(&plugins, &mut ctx, 200, &mut headers).await,
        "correlation decoration must not reject the backend response"
    );
    set_grpc_deadline_budget_for_test(&mut ctx, Some(0));
    let mut status = 200;
    let mut body = bytes::Bytes::from_static(b"discarded backend response");
    let transform_plugins: Vec<Arc<dyn Plugin>> =
        vec![Arc::new(StalledDeadlineResponseTransformer)];

    assert!(
        transform_buffered_response_body_with_deadline_for_test(
            &transform_plugins,
            &mut ctx,
            &mut status,
            &mut headers,
            &mut body,
            None,
        )
        .await
    );
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("x-correlation-id").map(String::as_str),
        Some("client-request-id"),
        "the real priority wrapper must delegate exact-value deadline ownership"
    );
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("4"));
    assert!(body.is_empty());
}

#[tokio::test]
async fn test_priority_override_delegates_deadline_rejection_replacement_capability() {
    let mut audit = make_plugin_config_with_json(
        "audit",
        "ai_transcript_audit",
        json!({
            "capture": { "request": true, "response": true },
            "sink": {
                "type": "http",
                "endpoint_url": "https://audit.example.com/ingest"
            }
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    audit.priority_override = Some(100);
    let config = make_config(vec![make_proxy("p1", "/api", vec!["audit"])], vec![audit]);
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].priority(), 100);
    assert!(plugins[0].may_replace_rejection_response());
    assert!(
        plugins[0].defers_response_stream_termination_until_after_peers(),
        "priority override wrappers must preserve audit terminal-observer ordering"
    );
}

#[test]
fn test_priority_override_delegates_spec_rejection_replacement_capability() {
    let mut plugin_config = make_plugin_config_with_json(
        "ps1",
        "spec_expose",
        json!({"spec_url": "https://example.com/openapi.json"}),
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin_config.priority_override = Some(211);

    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![plugin_config],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "spec_expose");
    assert_eq!(plugins[0].priority(), 211);
    assert!(plugins[0].applies_after_proxy_on_reject());
    assert!(plugins[0].may_replace_rejection_response());
    assert!(plugins[0].rejection_replacement_is_final_body_policy_terminal());
    assert!(!plugins[0].warn_on_rejection_response_replacement());
}

/// Request context for the trailer-policy resolution tests below.
fn trailer_policy_ctx(method: &str, path: &str) -> RequestContext {
    RequestContext::new("203.0.113.10".into(), method.into(), path.into())
}

/// Enforcing WAF response-header configuration for a proxy, with the supplied
/// `global_exemptions` object.
fn enforcing_response_header_waf(
    id: &str,
    proxy_id: &str,
    global_exemptions: serde_json::Value,
) -> PluginConfig {
    make_plugin_config_with_json(
        id,
        "waf",
        json!({
            "mode": "enforce",
            "include_default_rules": false,
            "response_inspection": true,
            "global_exemptions": global_exemptions,
            "custom_rules": [{
                "id": format!("CUSTOM-RESP-HEADER-{}", id.to_uppercase()),
                "name": "blocked response metadata",
                "category": "custom",
                "severity": "high",
                "target": "response_headers",
                "match_kind": "contains",
                "pattern": "leak-secret",
                "action": "enforce"
            }]
        }),
        PluginScope::Proxy,
        Some(proxy_id),
    )
}

/// An enforcing WAF governs trailers it cannot inspect — but per request, not per
/// cache generation. The declaration must therefore NOT land in the
/// unconditional capability bit, and the request-aware resolver must answer
/// `false` for a request `global_exemptions` waives (its backend trailers are
/// preserved exactly as they were before trailer governance existed) and `true`
/// for every other request.
#[test]
fn test_request_conditional_unbounded_trailer_policy_follows_waf_exemptions() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["waf1"])],
        vec![enforcing_response_header_waf(
            "waf1",
            "p1",
            json!({ "paths": ["/internal/*"], "consumers": ["trusted-partner"], "match": "any" }),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert!(
        !view
            .capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY),
        "a request-conditional declaration must not be frozen into the unconditional bit"
    );

    let governed = trailer_policy_ctx("GET", "/api/orders");
    assert!(
        view.unbounded_response_trailer_policy_applies(&governed),
        "a non-exempt request must keep the fail-closed arm active"
    );

    let by_path = trailer_policy_ctx("GET", "/internal/metrics");
    assert!(
        !view.unbounded_response_trailer_policy_applies(&by_path),
        "a path-exempt request must preserve its backend trailers"
    );

    // Consumer identity is established by the authentication phase, so this case
    // only resolves correctly because the request paths defer the decision to the
    // finalized request context instead of reading it at intake.
    let mut partner = super::plugin_utils::create_test_consumer();
    partner.username = "trusted-partner".to_string();
    let mut by_consumer = trailer_policy_ctx("GET", "/api/orders");
    by_consumer.identified_consumer = Some(Arc::new(partner));
    assert!(
        !view.unbounded_response_trailer_policy_applies(&by_consumer),
        "a consumer-exempt request must preserve its backend trailers"
    );

    // An unmapped external identity spelling the Consumer name is not exempt
    // (GHSA-rxwj-x6c6-f4j5).
    let mut external = trailer_policy_ctx("GET", "/api/orders");
    external.authenticated_identity = Some("trusted-partner".to_string());
    assert!(
        view.unbounded_response_trailer_policy_applies(&external),
        "an external identity must not inherit a Consumer exemption"
    );
}

/// The translator-owned, rules-free `response_transformer` consumer governs
/// trailers only for requests whose matched dispatch rule published a response
/// route override. Merged Gateway API routes share that consumer, so the
/// declaration must stay out of the unconditional bit and resolve per request.
#[test]
fn test_route_override_consumer_trailer_policy_follows_the_published_override() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["istio-vs-resp-xform-p1"])],
        vec![make_plugin_config_with_json(
            "istio-vs-resp-xform-p1",
            "response_transformer",
            json!({"rules": [], "apply_route_overrides": true}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    for protocol in [ProxyProtocol::Http, ProxyProtocol::Grpc] {
        let view = cache.request_view("ferrum", "p1", protocol);
        assert!(
            !view
                .capabilities()
                .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY),
            "{protocol:?}: the consumer must not freeze the fail-closed arm per proxy"
        );
        assert!(
            !view.unbounded_response_trailer_policy_applies(&trailer_policy_ctx("GET", "/api")),
            "{protocol:?}: a sibling rule without a response transform keeps its trailers"
        );
        let mut published = trailer_policy_ctx("GET", "/api");
        published.route_override_response_transform_published = true;
        assert!(
            view.unbounded_response_trailer_policy_applies(&published),
            "{protocol:?}: a rule that published a response transform keeps the fail-closed arm"
        );
    }
}

/// An exempt WAF must not suppress a co-configured plugin whose unbounded policy
/// is unconditional; the contributors are OR-ed, never intersected.
#[test]
fn test_exempt_waf_does_not_suppress_another_unbounded_trailer_policy() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["waf1", "rt"])],
        vec![
            enforcing_response_header_waf("waf1", "p1", json!({ "paths": ["/internal/*"] })),
            make_plugin_config_with_json(
                "rt",
                "response_transformer",
                json!({"rules": [{
                    "target": "header",
                    "operation": "add",
                    "key": "x-gateway-note",
                    "value": "transformed",
                }]}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert!(
        view.capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY),
        "response_transformer still contributes the unconditional bit"
    );
    let exempt_for_waf = trailer_policy_ctx("GET", "/internal/metrics");
    assert!(
        view.unbounded_response_trailer_policy_applies(&exempt_for_waf),
        "the WAF exemption must not waive response_transformer's own fail-closed arm"
    );
}

/// Multiple WAF instances combine correctly: a request one instance exempts is
/// still governed while another enforcing instance applies to it.
#[test]
fn test_multiple_waf_instances_or_their_conditional_trailer_policies() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["waf1", "waf2"])],
        vec![
            enforcing_response_header_waf(
                "waf1",
                "p1",
                json!({ "paths": ["/internal/*", "/shared/*"] }),
            ),
            enforcing_response_header_waf(
                "waf2",
                "p1",
                json!({ "paths": ["/public/*", "/shared/*"] }),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert!(
        !view
            .capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY),
        "neither instance is unconditional"
    );

    let exempt_for_waf1 = trailer_policy_ctx("GET", "/internal/metrics");
    assert!(
        view.unbounded_response_trailer_policy_applies(&exempt_for_waf1),
        "waf2 still enforces here, so the fail-closed arm stays active"
    );

    let exempt_for_waf2 = trailer_policy_ctx("GET", "/public/docs");
    assert!(
        view.unbounded_response_trailer_policy_applies(&exempt_for_waf2),
        "waf1 still enforces here, so the fail-closed arm stays active"
    );

    // Exempt from BOTH: nothing can inspect this response's headers, so its
    // trailers must survive.
    let exempt_for_both = trailer_policy_ctx("GET", "/shared/asset");
    assert!(
        !view.unbounded_response_trailer_policy_applies(&exempt_for_both),
        "a request every instance exempts must preserve its backend trailers"
    );
}

#[test]
fn test_priority_override_delegates_response_trailer_policy() {
    // The priority-override wrapper hand-forwards the `Plugin` trait, so a
    // declaration it forgets to delegate silently collapses to the
    // `ResponseTrailerPolicy::None` default — and a trailer-forwarding HTTP/3
    // path would stop binding the very fields the plugin owns.
    let mut security = make_plugin_config_with_json(
        "sec",
        "security_headers",
        json!({"remove": ["X-Powered-By"], "frame_options": false,
               "content_type_options": false, "referrer_policy": false}),
        PluginScope::Proxy,
        Some("p1"),
    );
    security.priority_override = Some(321);
    let config = make_config(vec![make_proxy("p1", "/api", vec!["sec"])], vec![security]);
    let cache = PluginCache::new(&config).unwrap();
    assert_eq!(cache.get_plugins("ferrum", "p1")[0].priority(), 321);
    let names: Vec<String> = cache
        .request_view("ferrum", "p1", ProxyProtocol::Http)
        .response_trailer_policy_names()
        .to_vec();
    assert_eq!(
        names,
        vec!["x-powered-by".to_string()],
        "the priority-override wrapper must delegate the bounded trailer policy"
    );

    // The fail-closed arm has to survive the wrapper too, or an unbounded chain
    // would silently start reconciling trailers field by field.
    let mut transformer = make_plugin_config_with_json(
        "rt",
        "response_transformer",
        json!({"rules": [{
            "target": "header",
            "operation": "add",
            "key": "x-gateway-note",
            "value": "transformed",
        }]}),
        PluginScope::Proxy,
        Some("p1"),
    );
    transformer.priority_override = Some(322);
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["rt"])],
        vec![transformer],
    );
    let cache = PluginCache::new(&config).unwrap();
    assert_eq!(cache.get_plugins("ferrum", "p1")[0].priority(), 322);
    assert!(
        cache
            .request_view("ferrum", "p1", ProxyProtocol::Http)
            .capabilities()
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY),
        "the priority-override wrapper must delegate the fail-closed unbounded arm"
    );

    // The request-conditional arm needs TWO delegations: the config-time
    // declaration and its per-request predicate. If the wrapper forgets the
    // latter, the trait's fail-closed default (`true`) would silently drop
    // trailers for a request this WAF instance exempts.
    let mut waf = enforcing_response_header_waf("waf1", "p1", json!({ "paths": ["/internal/*"] }));
    waf.priority_override = Some(323);
    let config = make_config(vec![make_proxy("p1", "/api", vec!["waf1"])], vec![waf]);
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        view.unbounded_response_trailer_policy_applies(&trailer_policy_ctx("GET", "/api/orders")),
        "the priority-override wrapper must preserve the governed request arm"
    );
    assert!(
        !view.unbounded_response_trailer_policy_applies(&trailer_policy_ctx(
            "GET",
            "/internal/metrics"
        )),
        "the priority-override wrapper must delegate the request exemption predicate"
    );
}

#[tokio::test]
async fn test_priority_override_delegates_final_client_visible_response_headers() {
    // The priority-override wrapper must forward the authoritative final header
    // phase. Falling back to the trait defaults (`false` / `Continue`) would
    // let a later response_transformer or route finalizer mutate the map behind
    // an enforcing WAF that was reordered via `priority_override`.
    let mut waf = enforcing_response_header_waf("waf1", "p1", json!({}));
    waf.priority_override = Some(324);
    let config = make_config(vec![make_proxy("p1", "/api", vec!["waf1"])], vec![waf]);
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");
    let waf_plugin = &plugins[0];

    assert_eq!(waf_plugin.priority(), 324);

    let ctx = trailer_policy_ctx("GET", "/api/orders");
    assert!(
        waf_plugin.enforces_final_client_visible_response_headers(&ctx),
        "priority_override must not hide final response-header enforcement from the \
         authoritative header phase"
    );

    let mut clean_ctx = trailer_policy_ctx("GET", "/api/orders");
    let clean_headers =
        HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    assert!(
        matches!(
            waf_plugin
                .finalize_client_visible_response_headers(&mut clean_ctx, 200, &clean_headers)
                .await,
            PluginResult::Continue
        ),
        "the priority-override wrapper must reach the inner final header hook"
    );

    let mut enforcing_ctx = trailer_policy_ctx("GET", "/api/orders");
    let hostile_headers =
        HashMap::from([("x-debug-info".to_string(), "leak-secret-token".to_string())]);
    let result = waf_plugin
        .finalize_client_visible_response_headers(&mut enforcing_ctx, 200, &hostile_headers)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "the priority-override wrapper must preserve the inner enforcement decision"
    );
    assert_eq!(
        enforcing_ctx
            .metadata
            .get("waf.rule_hits")
            .map(String::as_str),
        Some("CUSTOM-RESP-HEADER-WAF1")
    );
}

#[test]
fn test_grpc_backend_path_plugins_are_precomputed_with_priority_override() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["router"])],
        vec![make_plugin_config_with_priority(
            "router",
            "grpc_method_router",
            PluginScope::Proxy,
            Some("p1"),
            true,
            Some(300),
            None,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let grpc_view = cache.request_view("ferrum", "p1", ProxyProtocol::Grpc);
    assert!(
        grpc_view
            .capabilities()
            .has(PluginCapabilities::HAS_BACKEND_PATH_PLUGINS)
    );
    assert_eq!(grpc_view.backend_path_plugins().len(), 1);
    assert_eq!(
        grpc_view.backend_path_plugins()[0].name(),
        "grpc_method_router"
    );
    assert_eq!(grpc_view.backend_path_plugins()[0].priority(), 300);

    let http_view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        !http_view
            .capabilities()
            .has(PluginCapabilities::HAS_BACKEND_PATH_PLUGINS)
    );
    assert!(http_view.backend_path_plugins().is_empty());
}

#[tokio::test]
async fn test_priority_override_delegates_response_stream_termination_hook() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config_with_priority(
            "ps1",
            "request_deduplication",
            PluginScope::Proxy,
            Some("p1"),
            true,
            Some(100),
            None,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "request_deduplication");
    assert_eq!(plugins[0].priority(), 100);

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/api".to_string(),
    );
    let mut headers = HashMap::new();
    headers.insert(
        "idempotency-key".to_string(),
        "priority-stream-key".to_string(),
    );
    let result = plugins[0].before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(plugins[0].tracked_keys_count(), Some(1));

    plugins[0]
        .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(32))
        .await;
    assert_eq!(
        plugins[0].tracked_keys_count(),
        Some(0),
        "priority override wrapper must forward streamed-response terminal cleanup"
    );

    let mut retry_ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/api".to_string(),
    );
    let mut retry_headers = HashMap::new();
    retry_headers.insert(
        "idempotency-key".to_string(),
        "priority-stream-key".to_string(),
    );
    let result = plugins[0]
        .before_proxy(&mut retry_ctx, &mut retry_headers)
        .await;
    assert!(
        matches!(result, PluginResult::Continue),
        "stream-end cleanup should let the next keyed request execute, got {result:?}"
    );
}

#[tokio::test]
async fn plugin_cache_wires_stable_plugin_config_id_into_dedup_logical_keys() {
    // Production PluginCache must pass each plugin-config resource id through
    // the factory so sibling Redis instances stay partitioned under a shared
    // default prefix, while corresponding copies of one config share identity.
    let first_gateway = make_config(
        vec![make_proxy(
            "orders",
            "/orders",
            vec!["dedup-short", "dedup-long"],
        )],
        vec![
            make_plugin_config(
                "dedup-short",
                "request_deduplication",
                PluginScope::Proxy,
                Some("orders"),
                true,
            ),
            make_plugin_config(
                "dedup-long",
                "request_deduplication",
                PluginScope::Proxy,
                Some("orders"),
                true,
            ),
        ],
    );
    let second_gateway = make_config(
        vec![make_proxy("orders", "/orders", vec!["dedup-short"])],
        vec![make_plugin_config(
            "dedup-short",
            "request_deduplication",
            PluginScope::Proxy,
            Some("orders"),
            true,
        )],
    );

    let first_cache = PluginCache::new(&first_gateway).unwrap();
    let second_cache = PluginCache::new(&second_gateway).unwrap();
    let first_plugins = first_cache.get_plugins("ferrum", "orders");
    let second_plugins = second_cache.get_plugins("ferrum", "orders");
    assert_eq!(first_plugins.len(), 2);
    assert_eq!(second_plugins.len(), 1);
    assert!(
        first_plugins
            .iter()
            .all(|plugin| plugin.name() == "request_deduplication")
    );

    async fn logical_key(plugin: &Arc<dyn Plugin>) -> String {
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/orders".to_string(),
        );
        ctx.request_body_bytes = Some(bytes::Bytes::from_static(b"{}"));
        let mut headers = HashMap::new();
        headers.insert("idempotency-key".to_string(), "order-1".to_string());
        headers.insert("host".to_string(), "api.example".to_string());
        headers.insert("content-length".to_string(), "2".to_string());
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        let keys = request_deduplication_logical_keys_from_context_for_test(&ctx);
        assert_eq!(keys.len(), 1);
        let key = keys.into_iter().next().unwrap();
        plugin
            .on_response_stream_terminated(&mut ctx, 200, &BodyOutcome::success(2))
            .await;
        assert_eq!(
            plugin.tracked_keys_count(),
            Some(0),
            "logical-key probe must release in-flight ownership before the next same-identity lookup"
        );
        key
    }

    let sibling_a = logical_key(&first_plugins[0]).await;
    let sibling_b = logical_key(&first_plugins[1]).await;
    let peer_key = logical_key(&second_plugins[0]).await;
    assert_ne!(
        sibling_a, sibling_b,
        "PluginCache must partition sibling request_deduplication config ids"
    );
    assert!(
        peer_key == sibling_a || peer_key == sibling_b,
        "PluginCache must preserve cross-gateway identity for one plugin_config_id"
    );
}

#[test]
fn test_priority_override_delegates_stream_first_byte_requirements() {
    let mut plugin_config = make_plugin_config_with_json(
        "ps1",
        "waf",
        json!({
            "include_default_rules": false,
            "stream": {
                "signatures": [{
                    "id": "STREAM-SQLI-1",
                    "pattern": "(?i)union\\s+select"
                }]
            }
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin_config.priority_override = Some(100);

    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![plugin_config],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);

    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].priority(), 100);
    assert!(plugins[0].requires_stream_first_bytes());
    assert!(plugins[0].requires_stream_first_bytes_decrypted());
    assert_eq!(plugins[0].stream_first_bytes_min_len(), 0);
}

#[test]
fn test_priority_override_delegates_response_buffering_refinement() {
    let mut plugin_config = make_plugin_config_with_json(
        "ps1",
        "response_size_limiting",
        json!({"max_bytes": 1024, "require_buffered_check": true}),
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin_config.priority_override = Some(100);

    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![plugin_config],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].priority(), 100);
    assert!(plugins[0].requires_response_body_buffering());

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api/events".to_string(),
    );
    ctx.headers
        .insert("accept".to_string(), "text/event-stream".to_string());

    assert!(
        plugins[0].should_buffer_response_body(&ctx),
        "priority override wrapper must preserve conservative pre-header buffering"
    );

    let response_headers =
        HashMap::from([("content-type".to_string(), "text/event-stream".to_string())]);
    assert!(plugins[0].may_release_response_body_under_retries(&ctx));
    assert!(plugins[0].should_release_response_body_under_retries(&ctx, 200, &response_headers));
    assert!(
        plugins[0].should_release_response_body_before_content_type_rewrite(
            &ctx,
            200,
            &response_headers
        )
    );
    assert!(
        !plugins[0].should_buffer_response_body_for_content_type(
            &ctx,
            Some("text/event-stream"),
            200,
            &response_headers
        ),
        "priority override wrapper must preserve backend-content-type refinement"
    );
}

#[test]
fn test_priority_override_delegates_request_buffering_refinement() {
    let mut plugin_config = make_plugin_config_with_json(
        "ps1",
        "graphql",
        json!({"max_depth": 4}),
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin_config.priority_override = Some(100);

    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![plugin_config],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].priority(), 100);
    assert!(plugins[0].requires_request_body_buffering());

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api/graphql".to_string(),
    );
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());

    assert!(
        !plugins[0].should_buffer_request_body(&ctx),
        "priority override wrapper must preserve plugin-specific GET buffering skip"
    );
}

#[tokio::test]
async fn test_priority_override_delegates_context_response_body_transform() {
    let mut plugin_config = make_plugin_config_with_json(
        "ps1",
        "compression",
        json!({"min_content_length": 10, "algorithms": ["gzip"]}),
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin_config.priority_override = Some(100);

    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![plugin_config],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "compression");
    assert_eq!(plugins[0].priority(), 100);
    assert!(plugins[0].needs_later_response_strong_etag());

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api/users".to_string(),
    );
    ctx.max_response_body_size_bytes = 10 * 1024 * 1024;

    let mut request_headers = HashMap::new();
    request_headers.insert("accept-encoding".to_string(), "gzip".to_string());
    plugins[0]
        .before_proxy(&mut ctx, &mut request_headers)
        .await;
    assert!(
        !request_headers.contains_key("accept-encoding"),
        "compression should strip Accept-Encoding before proxying"
    );

    let body = r#"{"users":[{"name":"alice","email":"alice@example.com","role":"admin"},{"name":"bob","email":"bob@example.com","role":"user"},{"name":"charlie","email":"charlie@example.com","role":"user"},{"name":"dave","email":"dave@example.com","role":"moderator"},{"name":"eve","email":"eve@example.com","role":"user"},{"name":"frank","email":"frank@example.com","role":"admin"}]}"#.as_bytes();
    let mut response_headers = HashMap::new();
    response_headers.insert("content-type".to_string(), "application/json".to_string());
    response_headers.insert("content-length".to_string(), body.len().to_string());
    assert!(
        plugins[0]
            .should_release_response_body_for_later_strong_etag(&ctx, 200, &response_headers,)
    );

    plugins[0]
        .after_proxy(&mut ctx, 200, &mut response_headers)
        .await;
    assert_eq!(
        response_headers.get("content-encoding").map(String::as_str),
        Some("gzip")
    );

    let compressed = plugins[0]
        .transform_response_body_with_context(
            &mut ctx,
            body,
            Some("application/json"),
            &response_headers,
        )
        .await
        .expect("priority override wrapper should forward the context-aware transform");

    use flate2::read::GzDecoder;
    use std::io::Read;
    let mut decoder = GzDecoder::new(&compressed[..]);
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed).unwrap();
    assert_eq!(decompressed, body);
}

#[test]
fn test_priority_override_delegates_response_header_refinement_hooks() {
    let mut transformer_config = make_plugin_config_with_json(
        "rt1",
        "response_transformer",
        json!({
            "rules": [{
                "operation": "update",
                "target": "header",
                "key": "Content-Type",
                "value": "application/json"
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    transformer_config.priority_override = Some(100);
    let mut security_config = make_plugin_config_with_json(
        "sh1",
        "security_headers",
        json!({"set": {"Cache-Control": "no-transform", "ETag": "\"late\""}}),
        PluginScope::Proxy,
        Some("p1"),
    );
    security_config.priority_override = Some(200);

    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["rt1", "sh1"])],
        vec![transformer_config, security_config],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");
    let ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api/users".to_string(),
    );
    let response_headers = HashMap::new();

    assert_eq!(plugins.len(), 2);
    assert_eq!(plugins[0].name(), "response_transformer");
    assert!(plugins[0].may_modify_response_content_type(&ctx, Some("application/octet-stream")));
    assert_eq!(plugins[1].name(), "security_headers");
    assert!(plugins[1].may_add_response_cache_control_no_transform(&ctx, &response_headers));
    assert!(plugins[1].may_add_response_strong_etag(&ctx, &response_headers));

    let policy_plugins = cache
        .request_view("ferrum", "p1", ProxyProtocol::Grpc)
        .initial_response_header_policy_plugins();
    assert_eq!(policy_plugins.len(), 1);
    assert_eq!(policy_plugins[0].name(), "security_headers");
    let mut policy_headers = HashMap::new();
    apply_initial_response_header_policies(&policy_plugins, &mut policy_headers);
    assert_eq!(
        policy_headers.get("cache-control").map(String::as_str),
        Some("no-transform")
    );
}

#[test]
fn test_initial_response_policy_plan_preserves_multiple_instance_priority_order() {
    let mut first = make_plugin_config_with_json(
        "sh-first",
        "security_headers",
        json!({ "set": { "X-Order": "first", "X-Removed": "first" }, "remove": [] }),
        PluginScope::Proxy,
        Some("p1"),
    );
    first.priority_override = Some(100);
    let mut second = make_plugin_config_with_json(
        "sh-second",
        "security_headers",
        json!({ "set": { "X-Order": "second" }, "remove": ["X-Removed"] }),
        PluginScope::Proxy,
        Some("p1"),
    );
    second.priority_override = Some(200);
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["sh-second", "sh-first"])],
        vec![second, first],
    );
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::WebSocket);
    let policy_plugins = view.initial_response_header_policy_plugins();
    let mut headers = HashMap::new();

    assert_eq!(policy_plugins.len(), 2);
    let policy_names = view.initial_response_header_policy_names();
    assert_eq!(
        policy_names
            .iter()
            .filter(|name| name.as_str() == "x-order")
            .count(),
        1,
        "multiple policy instances must share one precomputed provenance name"
    );
    assert!(policy_names.iter().any(|name| name == "x-removed"));
    apply_initial_response_header_policies(&policy_plugins, &mut headers);
    assert_eq!(headers.get("x-order").map(String::as_str), Some("second"));
    assert!(!headers.contains_key("x-removed"));
}

#[test]
fn test_multiple_same_type_with_different_plugins_mixed() {
    // Two stdout_logging + one cors on the same proxy — all three should be present
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2", "ps3"])],
        vec![
            make_plugin_config(
                "ps1",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "ps2",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config("ps3", "cors", PluginScope::Proxy, Some("p1"), true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 3);
    let names: Vec<&str> = plugins.iter().map(|p| p.name()).collect();
    assert_eq!(names.iter().filter(|&&n| n == "stdout_logging").count(), 2);
    assert_eq!(names.iter().filter(|&&n| n == "cors").count(), 1);
}

#[test]
fn test_multiple_global_same_type_plugins() {
    // Two global stdout_logging plugins — both should be present on all proxies
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
            make_plugin_config("g2", "stdout_logging", PluginScope::Global, None, true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 2);
    assert!(plugins.iter().all(|p| p.name() == "stdout_logging"));
}

// ---- ProxyGroup scope tests ----

#[test]
fn test_proxy_group_plugin_shared_across_multiple_proxies() {
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group1"]),
            make_proxy("p2", "/web", vec!["group1"]),
            make_proxy("p3", "/admin", vec![]), // no association
        ],
        vec![make_plugin_config(
            "group1",
            "cors",
            PluginScope::ProxyGroup,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let p1_plugins = cache.get_plugins("ferrum", "p1");
    let p2_plugins = cache.get_plugins("ferrum", "p2");
    let p3_plugins = cache.get_plugins("ferrum", "p3");

    assert_eq!(p1_plugins.len(), 1);
    assert_eq!(p1_plugins[0].name(), "cors");
    assert_eq!(p2_plugins.len(), 1);
    assert_eq!(p2_plugins[0].name(), "cors");
    // p3 does not reference the group plugin — should have none
    assert_eq!(p3_plugins.len(), 0);
}

#[test]
fn test_proxy_group_plugin_shares_same_arc_instance() {
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group1"]),
            make_proxy("p2", "/web", vec!["group1"]),
        ],
        vec![make_plugin_config(
            "group1",
            "cors",
            PluginScope::ProxyGroup,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let p1_plugins = cache.get_plugins("ferrum", "p1");
    let p2_plugins = cache.get_plugins("ferrum", "p2");

    // Both proxies should share the exact same Arc<dyn Plugin> instance
    let p1_ptr = std::sync::Arc::as_ptr(&p1_plugins[0]) as *const () as usize;
    let p2_ptr = std::sync::Arc::as_ptr(&p2_plugins[0]) as *const () as usize;
    assert_eq!(p1_ptr, p2_ptr, "ProxyGroup plugin instances must be shared");
}

#[test]
fn test_proxy_group_plugin_overrides_global_of_same_name() {
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group1"]),
            make_proxy("p2", "/web", vec![]), // no group association
        ],
        vec![
            make_plugin_config("g1", "cors", PluginScope::Global, None, true),
            make_plugin_config("group1", "cors", PluginScope::ProxyGroup, None, true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    let p1_plugins = cache.get_plugins("ferrum", "p1");
    let p2_plugins = cache.get_plugins("ferrum", "p2");

    // p1 gets the group plugin (replaces global cors)
    assert_eq!(p1_plugins.len(), 1);
    assert_eq!(p1_plugins[0].name(), "cors");

    // p2 still gets the global cors
    assert_eq!(p2_plugins.len(), 1);
    assert_eq!(p2_plugins[0].name(), "cors");

    // The two should be different instances since one is global, one is group
    let p1_ptr = std::sync::Arc::as_ptr(&p1_plugins[0]) as *const () as usize;
    let p2_ptr = std::sync::Arc::as_ptr(&p2_plugins[0]) as *const () as usize;
    assert_ne!(p1_ptr, p2_ptr);
}

#[test]
fn test_invalid_optional_proxy_group_plugin_still_shadows_global() {
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group1"]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![
            make_plugin_config(
                "g1",
                "transaction_debugger",
                PluginScope::Global,
                None,
                true,
            ),
            make_plugin_config_with_json(
                "group1",
                "transaction_debugger",
                json!("bad-config"),
                PluginScope::ProxyGroup,
                None,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    assert!(
        cache.get_plugins("ferrum", "p1").is_empty(),
        "failed proxy-group optional plugin must shadow the same-name global"
    );
    assert_eq!(cache.get_plugins("ferrum", "p2").len(), 1);
    assert_eq!(
        cache.get_plugins("ferrum", "p2")[0].name(),
        "transaction_debugger"
    );
}

#[test]
fn test_proxy_group_with_proxy_scoped_and_global() {
    // Test that all three scopes work together correctly
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["group1", "ps1"])],
        vec![
            make_plugin_config("g1", "stdout_logging", PluginScope::Global, None, true),
            make_plugin_config("group1", "cors", PluginScope::ProxyGroup, None, true),
            make_plugin_config("ps1", "rate_limiting", PluginScope::Proxy, Some("p1"), true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 3);
    let names: Vec<&str> = plugins.iter().map(|p| p.name()).collect();
    assert!(names.contains(&"stdout_logging"));
    assert!(names.contains(&"cors"));
    assert!(names.contains(&"rate_limiting"));
}

#[test]
fn test_disabled_proxy_group_plugin_excluded() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["group1"])],
        vec![make_plugin_config(
            "group1",
            "cors",
            PluginScope::ProxyGroup,
            None,
            false, // disabled
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 0);
}

// ---- Construction tests ----

#[test]
fn test_empty_config_produces_empty_cache() {
    let config = make_config(vec![], vec![]);
    let cache = PluginCache::new(&config).unwrap();

    assert_eq!(cache.proxy_count(), 0);
    // Unknown proxy falls back to globals, which are also empty
    let plugins = cache.get_plugins("ferrum", "nonexistent");
    assert_eq!(plugins.len(), 0);
    assert!(!cache.requires_response_body_buffering("ferrum", "nonexistent"));
    assert!(!cache.requires_request_body_buffering("ferrum", "nonexistent"));
    assert!(!cache.requires_ws_frame_hooks("ferrum", "nonexistent"));
}

#[test]
fn test_single_proxy_single_plugin_cached() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "cors",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    assert_eq!(cache.proxy_count(), 1);
    let plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].name(), "cors");
}

#[test]
fn test_multiple_proxies_with_different_plugins() {
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["ps1"]),
            make_proxy("p2", "/web", vec!["ps2"]),
        ],
        vec![
            make_plugin_config("ps1", "cors", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config("ps2", "rate_limiting", PluginScope::Proxy, Some("p2"), true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    assert_eq!(cache.proxy_count(), 2);

    let p1_plugins = cache.get_plugins("ferrum", "p1");
    assert_eq!(p1_plugins.len(), 1);
    assert_eq!(p1_plugins[0].name(), "cors");

    let p2_plugins = cache.get_plugins("ferrum", "p2");
    assert_eq!(p2_plugins.len(), 1);
    assert_eq!(p2_plugins[0].name(), "rate_limiting");
}

// ---- Protocol filtering: TCP-only / UDP-only exclusion ----

#[test]
fn test_tcp_only_plugin_excluded_from_http() {
    // tcp_connection_throttle supports TCP_ONLY_PROTOCOLS
    let config = make_config(
        vec![make_tcp_proxy("p1", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "tcp_connection_throttle",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    // tcp_connection_throttle should be in the unfiltered list
    let all = cache.get_plugins("ferrum", "p1");
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].name(), "tcp_connection_throttle");

    // HTTP should NOT include tcp_connection_throttle
    let http_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    assert_eq!(
        http_plugins.len(),
        0,
        "tcp_connection_throttle must be excluded from HTTP"
    );

    // gRPC should NOT include tcp_connection_throttle
    let grpc_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Grpc);
    assert_eq!(
        grpc_plugins.len(),
        0,
        "tcp_connection_throttle must be excluded from gRPC"
    );

    // WebSocket should NOT include tcp_connection_throttle
    let ws_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::WebSocket);
    assert_eq!(
        ws_plugins.len(),
        0,
        "tcp_connection_throttle must be excluded from WebSocket"
    );

    // UDP should NOT include tcp_connection_throttle
    let udp_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Udp);
    assert_eq!(
        udp_plugins.len(),
        0,
        "tcp_connection_throttle must be excluded from UDP"
    );

    // TCP SHOULD include tcp_connection_throttle
    let tcp_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    assert_eq!(tcp_plugins.len(), 1);
    assert_eq!(tcp_plugins[0].name(), "tcp_connection_throttle");
}

#[test]
fn test_udp_only_plugin_included_for_udp_excluded_from_others() {
    // udp_rate_limiting supports UDP_ONLY_PROTOCOLS
    let config = make_config(
        vec![make_udp_proxy("p1", vec!["ps1"], BackendScheme::Udp)],
        vec![make_plugin_config(
            "ps1",
            "udp_rate_limiting",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    // UDP should include udp_rate_limiting
    let udp_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Udp);
    assert_eq!(udp_plugins.len(), 1);
    assert_eq!(udp_plugins[0].name(), "udp_rate_limiting");

    // HTTP should NOT include udp_rate_limiting
    let http_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    assert_eq!(
        http_plugins.len(),
        0,
        "udp_rate_limiting must be excluded from HTTP"
    );

    // TCP should NOT include udp_rate_limiting
    let tcp_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    assert_eq!(
        tcp_plugins.len(),
        0,
        "udp_rate_limiting must be excluded from TCP"
    );

    // gRPC should NOT include udp_rate_limiting
    let grpc_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Grpc);
    assert_eq!(
        grpc_plugins.len(),
        0,
        "udp_rate_limiting must be excluded from gRPC"
    );
}

#[test]
fn test_all_protocols_plugin_included_for_all_protocol_types() {
    // stdout_logging supports ALL_PROTOCOLS
    let config = make_config(
        vec![make_proxy("p1", "/svc", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    for protocol in &[
        ProxyProtocol::Http,
        ProxyProtocol::Grpc,
        ProxyProtocol::WebSocket,
        ProxyProtocol::Tcp,
        ProxyProtocol::Udp,
    ] {
        let plugins = cache.get_plugins_for_protocol("ferrum", "p1", *protocol);
        assert_eq!(
            plugins.len(),
            1,
            "stdout_logging (ALL_PROTOCOLS) must be included for {:?}",
            protocol
        );
        assert_eq!(plugins[0].name(), "stdout_logging");
    }
}

#[test]
fn test_mixed_protocol_plugins_filtered_correctly_per_protocol() {
    // tcp_connection_throttle = TCP_ONLY, udp_rate_limiting = UDP_ONLY,
    // cors = HTTP_ONLY, stdout_logging = ALL_PROTOCOLS. The UDP limiter is a
    // global policy: a proxy-scoped attachment to this TCP proxy is refused
    // visibly, while a global one is filtered per protocol view.
    let config = make_config(
        vec![make_tcp_proxy("p1", vec!["ps1", "ps3", "ps4"])],
        vec![
            make_plugin_config(
                "ps1",
                "tcp_connection_throttle",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config("ps2", "udp_rate_limiting", PluginScope::Global, None, true),
            make_plugin_config("ps3", "cors", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "ps4",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    // HTTP: only cors + stdout_logging
    let http = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let http_names: Vec<&str> = http.iter().map(|p| p.name()).collect();
    assert!(http_names.contains(&"cors"));
    assert!(http_names.contains(&"stdout_logging"));
    assert!(!http_names.contains(&"tcp_connection_throttle"));
    assert!(!http_names.contains(&"udp_rate_limiting"));
    assert_eq!(http_names.len(), 2);

    // TCP: only tcp_connection_throttle + stdout_logging
    let tcp = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let tcp_names: Vec<&str> = tcp.iter().map(|p| p.name()).collect();
    assert!(tcp_names.contains(&"tcp_connection_throttle"));
    assert!(tcp_names.contains(&"stdout_logging"));
    assert!(!tcp_names.contains(&"cors"));
    assert!(!tcp_names.contains(&"udp_rate_limiting"));
    assert_eq!(tcp_names.len(), 2);

    // UDP: only udp_rate_limiting + stdout_logging
    let udp = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Udp);
    let udp_names: Vec<&str> = udp.iter().map(|p| p.name()).collect();
    assert!(udp_names.contains(&"udp_rate_limiting"));
    assert!(udp_names.contains(&"stdout_logging"));
    assert!(!udp_names.contains(&"cors"));
    assert!(!udp_names.contains(&"tcp_connection_throttle"));
    assert_eq!(udp_names.len(), 2);
}

#[test]
fn test_tcp_connection_throttle_rejects_udp_and_dtls_attachments() {
    for scheme in [BackendScheme::Udp, BackendScheme::Dtls] {
        let config = make_config(
            vec![make_udp_proxy("p1", vec!["throttle"], scheme)],
            vec![make_plugin_config_with_json(
                "throttle",
                "tcp_connection_throttle",
                json!({"max_connections_per_key": 1}),
                PluginScope::Proxy,
                Some("p1"),
            )],
        );
        let error = PluginCache::new(&config)
            .err()
            .expect("UDP/DTLS attachment must fail visibly");
        assert!(error.contains("unsupported UDP/DTLS"), "{error}");
        assert!(error.contains("udp_rate_limiting"), "{error}");
    }

    let global_only_udp = make_config(
        vec![make_udp_proxy("p1", vec![], BackendScheme::Udp)],
        vec![make_plugin_config_with_json(
            "global-throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 1}),
            PluginScope::Global,
            None,
        )],
    );
    let error = PluginCache::new(&global_only_udp)
        .err()
        .expect("a global throttle with only UDP coverage must fail visibly");
    assert!(error.contains("has no TCP/TCP+TLS proxy"), "{error}");

    let http_attachment = make_config(
        vec![make_proxy("p1", "/api", vec!["throttle"])],
        vec![make_plugin_config_with_json(
            "throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 1}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let error = PluginCache::new(&http_attachment)
        .err()
        .expect("HTTP-family attachment must fail visibly");
    assert!(error.contains("HTTP-family"), "{error}");
}

/// `udp_rate_limiting` is a datagram hook only. A proxy/proxy-group attachment
/// to a TCP or HTTP-family proxy would be filtered out of every protocol view
/// that proxy runs — configured protection that never enforces — so it must
/// fail visibly, the mirror of `tcp_connection_throttle`'s rule. Globals keep
/// per-protocol filtering.
#[test]
fn test_udp_rate_limiting_rejects_tcp_and_http_attachments() {
    for (label, proxy) in [
        ("http", make_proxy("p1", "/api", vec!["udp-rl"])),
        ("tcp", make_tcp_proxy("p1", vec!["udp-rl"])),
    ] {
        let config = make_config(
            vec![proxy],
            vec![make_plugin_config(
                "udp-rl",
                "udp_rate_limiting",
                PluginScope::Proxy,
                Some("p1"),
                true,
            )],
        );
        let error = PluginCache::new(&config)
            .err()
            .unwrap_or_else(|| panic!("{label}: non-UDP attachment must fail visibly"));
        assert!(error.contains("udp_rate_limiting"), "{label}: {error}");
        assert!(
            error.contains("only UDP/DTLS is supported"),
            "{label}: {error}"
        );

        let mut disabled = config.clone();
        disabled.plugin_configs[0].enabled = false;
        PluginCache::new(&disabled)
            .unwrap_or_else(|error| panic!("{label}: a disabled attachment is inert: {error}"));
    }

    for scheme in [BackendScheme::Udp, BackendScheme::Dtls] {
        let config = make_config(
            vec![make_udp_proxy("p1", vec!["udp-rl"], scheme)],
            vec![make_plugin_config(
                "udp-rl",
                "udp_rate_limiting",
                PluginScope::Proxy,
                Some("p1"),
                true,
            )],
        );
        PluginCache::new(&config)
            .unwrap_or_else(|error| panic!("{scheme:?} attachment is supported: {error}"));
    }

    let global_over_http = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config(
            "udp-rl",
            "udp_rate_limiting",
            PluginScope::Global,
            None,
            true,
        )],
    );
    PluginCache::new(&global_over_http)
        .expect("a global UDP limiter keeps per-protocol filtering in a mixed deployment");
}

/// Fix round 2 (PR6868-MUSE-5): a global `udp_rate_limiting` keeps
/// per-protocol filtering, but one with no UDP/DTLS proxy at all is inert and
/// says so.
#[test]
fn test_global_udp_rate_limiting_without_udp_proxy_warns() {
    const WARNING: &str = "has no UDP/DTLS proxy to protect";
    let global = || {
        make_plugin_config(
            "udp-rl",
            "udp_rate_limiting",
            PluginScope::Global,
            None,
            true,
        )
    };

    let (logs, guard) = super::plugin_utils::capture_logs();
    PluginCache::new(&make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![global()],
    ))
    .expect("an inert global UDP limiter still loads");
    drop(guard);
    assert!(logs.contents().contains(WARNING), "{}", logs.contents());

    let (logs, guard) = super::plugin_utils::capture_logs();
    PluginCache::new(&make_config(
        vec![
            make_proxy("p1", "/api", vec![]),
            make_udp_proxy("p2", vec![], BackendScheme::Udp),
        ],
        vec![global()],
    ))
    .expect("a mixed deployment loads");
    drop(guard);
    assert!(
        !logs.contents().contains(WARNING),
        "a global limiter that covers a UDP proxy is not inert: {}",
        logs.contents()
    );
}

#[test]
fn test_tcp_connection_throttle_accepts_tcp_and_tcp_tls_attachments() {
    for scheme in [BackendScheme::Tcp, BackendScheme::Tcps] {
        let mut proxy = make_tcp_proxy("p1", vec!["throttle"]);
        proxy.backend_scheme = Some(scheme);
        proxy.dispatch_kind = DispatchKind::from(scheme);
        let config = make_config(
            vec![proxy],
            vec![make_plugin_config_with_json(
                "throttle",
                "tcp_connection_throttle",
                json!({"max_connections_per_key": 1}),
                PluginScope::Proxy,
                Some("p1"),
            )],
        );
        let cache = PluginCache::new(&config)
            .unwrap_or_else(|error| panic!("{scheme} attachment was rejected: {error}"));
        let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
        assert_eq!(plugins.len(), 1);
        assert_eq!(plugins[0].name(), "tcp_connection_throttle");
    }
}

#[test]
fn test_tcp_connection_throttle_global_mixed_protocol_scope_protects_only_tcp() {
    let config = make_config(
        vec![
            make_tcp_proxy("tcp", vec![]),
            make_udp_proxy("udp", vec![], BackendScheme::Udp),
        ],
        vec![make_plugin_config_with_json(
            "global-throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 1}),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&config).expect("mixed global scope has TCP coverage");
    assert_eq!(
        cache
            .get_plugins_for_protocol("ferrum", "tcp", ProxyProtocol::Tcp)
            .len(),
        1
    );
    assert!(
        cache
            .get_plugins_for_protocol("ferrum", "udp", ProxyProtocol::Udp)
            .is_empty()
    );
}

#[test]
fn test_tcp_connection_throttle_proxy_group_rejects_mixed_protocol_attachment() {
    let config = make_config(
        vec![
            make_tcp_proxy("tcp", vec!["group-throttle"]),
            make_udp_proxy("udp", vec!["group-throttle"], BackendScheme::Dtls),
        ],
        vec![make_plugin_config_with_json(
            "group-throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 1}),
            PluginScope::ProxyGroup,
            None,
        )],
    );
    let error = PluginCache::new(&config)
        .err()
        .expect("mixed-protocol proxy-group attachment must fail closed");
    assert!(error.contains("\"udp\" (dtls)"), "{error}");
    assert!(error.contains("only TCP/TCP+TLS is supported"), "{error}");
}

#[test]
fn test_tcp_connection_throttle_global_validation_is_gateway_wide() {
    let mut tenant_a_http = make_proxy("shared-id", "/tenant-a", vec![]);
    tenant_a_http.namespace = "tenant-a".to_string();
    let mut tenant_b_tcp = make_tcp_proxy("shared-id", vec![]);
    tenant_b_tcp.namespace = "tenant-b".to_string();
    let mut tenant_a_throttle = make_plugin_config_with_json(
        "global-throttle",
        "tcp_connection_throttle",
        json!({"max_connections_per_key": 1}),
        PluginScope::Global,
        None,
    );
    tenant_a_throttle.namespace = "tenant-a".to_string();

    let config = make_config(vec![tenant_a_http, tenant_b_tcp], vec![tenant_a_throttle]);
    let cache =
        PluginCache::new(&config).expect("a gateway-wide global has cross-namespace TCP coverage");
    assert!(
        cache
            .get_plugins_for_protocol("tenant-a", "shared-id", ProxyProtocol::Http)
            .is_empty(),
        "the TCP-only global must be protocol-filtered from HTTP"
    );
    assert_eq!(
        cache
            .get_plugins_for_protocol("tenant-b", "shared-id", ProxyProtocol::Tcp)
            .len(),
        1,
        "the global must protect TCP proxies in every namespace"
    );
}

#[tokio::test]
async fn test_tcp_connection_throttle_partial_rejection_rolls_back_all_instances() {
    let mut wide = make_plugin_config_with_json(
        "wide",
        "tcp_connection_throttle",
        json!({"max_connections_per_key": 2}),
        PluginScope::Proxy,
        Some("p1"),
    );
    wide.priority_override = Some(1000);
    let mut strict = make_plugin_config_with_json(
        "strict",
        "tcp_connection_throttle",
        json!({"max_connections_per_key": 1}),
        PluginScope::Proxy,
        Some("p1"),
    );
    strict.priority_override = Some(2000);
    let config = make_config(
        vec![make_tcp_proxy("p1", vec!["wide", "strict"])],
        vec![wide, strict],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    assert_eq!(plugins.len(), 2);
    assert_eq!(plugins[0].priority(), 1000);
    assert_eq!(plugins[1].priority(), 2000);

    let mut first = make_tcp_stream_context("10.0.0.1");
    assert!(run_tcp_connect_chain(&plugins, &mut first).await);
    assert_eq!(first.admission_permits.len(), 2);

    let mut rejected = make_tcp_stream_context("10.0.0.1");
    assert!(!run_tcp_connect_chain(&plugins, &mut rejected).await);
    assert!(rejected.admission_permits.is_empty());
    assert_eq!(cache.total_rate_limiter_keys(), 2);

    first.release_admission_permits();
    assert_eq!(cache.total_rate_limiter_keys(), 0);
}

/// `/admin/metrics` reports live occupancy, not just distinct keys: one key
/// holding two connections counts two, across every configured policy.
#[tokio::test]
async fn test_tcp_connection_throttle_active_connections_counts_live_permits() {
    let config = make_config(
        vec![make_tcp_proxy("p1", vec!["wide", "strict"])],
        vec![
            make_plugin_config_with_json(
                "wide",
                "tcp_connection_throttle",
                json!({"max_connections_per_key": 2}),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "strict",
                "tcp_connection_throttle",
                json!({"max_connections_per_key": 5}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    assert_eq!(cache.tcp_connection_throttle_active_connections(), 0);
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    assert_eq!(plugins.len(), 2);

    let mut first = make_tcp_stream_context("10.0.0.1");
    assert!(run_tcp_connect_chain(&plugins, &mut first).await);
    let mut second = make_tcp_stream_context("10.0.0.1");
    assert!(run_tcp_connect_chain(&plugins, &mut second).await);
    // Two connections under one key in each of two policies: four permits,
    // while the distinct-key view sees only one key per policy.
    assert_eq!(cache.tcp_connection_throttle_active_connections(), 4);
    assert_eq!(cache.total_rate_limiter_keys(), 2);

    // A refused connection holds nothing.
    let mut refused = make_tcp_stream_context("10.0.0.1");
    assert!(!run_tcp_connect_chain(&plugins, &mut refused).await);
    assert_eq!(cache.tcp_connection_throttle_active_connections(), 4);

    let mut other = make_tcp_stream_context("10.0.0.2");
    assert!(run_tcp_connect_chain(&plugins, &mut other).await);
    assert_eq!(cache.tcp_connection_throttle_active_connections(), 6);

    first.release_admission_permits();
    second.release_admission_permits();
    other.release_admission_permits();
    assert_eq!(cache.tcp_connection_throttle_active_connections(), 0);
}

#[tokio::test]
async fn test_tcp_connection_throttle_full_reload_preserves_live_admissions() {
    let initial = make_config(
        vec![make_tcp_proxy("p1", vec!["throttle"])],
        vec![make_plugin_config_with_json(
            "throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 1}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&initial).unwrap();
    let old_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut old_connection = make_tcp_stream_context("10.0.0.2");
    assert!(run_tcp_connect_chain(&old_plugins, &mut old_connection).await);

    let mut replacement = initial.clone();
    replacement.plugin_configs[0].priority_override = Some(1800);
    replacement.plugin_configs[0].updated_at = UtcTimestamp::now();
    cache.rebuild(&replacement).unwrap();
    let new_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut blocked = make_tcp_stream_context("10.0.0.2");
    assert!(!run_tcp_connect_chain(&new_plugins, &mut blocked).await);

    old_connection.release_admission_permits();
    let mut admitted = make_tcp_stream_context("10.0.0.2");
    assert!(run_tcp_connect_chain(&new_plugins, &mut admitted).await);
    admitted.release_admission_permits();
    assert_eq!(cache.total_rate_limiter_keys(), 0);
}

#[tokio::test]
async fn test_tcp_connection_throttle_delta_reload_applies_new_limit_to_shared_state() {
    let initial = make_config(
        vec![make_tcp_proxy("p1", vec!["throttle"])],
        vec![make_plugin_config_with_json(
            "throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 1}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&initial).unwrap();
    let old_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut old_connection = make_tcp_stream_context("10.0.0.3");
    assert!(run_tcp_connect_chain(&old_plugins, &mut old_connection).await);

    let mut replacement = initial.clone();
    replacement.plugin_configs[0].config = json!({"max_connections_per_key": 2});
    replacement.plugin_configs[0].updated_at = UtcTimestamp::now();
    cache
        .apply_delta(
            &replacement,
            &HashSet::from([NamespacedResourceId::new("ferrum", "p1")]),
            &[],
            false,
        )
        .unwrap();
    let new_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut second = make_tcp_stream_context("10.0.0.3");
    assert!(run_tcp_connect_chain(&new_plugins, &mut second).await);
    let mut third = make_tcp_stream_context("10.0.0.3");
    assert!(!run_tcp_connect_chain(&new_plugins, &mut third).await);

    old_connection.release_admission_permits();
    second.release_admission_permits();
    assert_eq!(cache.total_rate_limiter_keys(), 0);
}

#[tokio::test]
async fn test_tcp_connection_throttle_decreased_limit_waits_for_old_permits_to_drain() {
    let initial = make_config(
        vec![make_tcp_proxy("p1", vec!["throttle"])],
        vec![make_plugin_config_with_json(
            "throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 2}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&initial).unwrap();
    let old_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut first = make_tcp_stream_context("10.0.0.5");
    let mut second = make_tcp_stream_context("10.0.0.5");
    assert!(run_tcp_connect_chain(&old_plugins, &mut first).await);
    assert!(run_tcp_connect_chain(&old_plugins, &mut second).await);

    let mut replacement = initial.clone();
    replacement.plugin_configs[0].config = json!({"max_connections_per_key": 1});
    cache.rebuild(&replacement).unwrap();
    let new_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut blocked = make_tcp_stream_context("10.0.0.5");
    assert!(!run_tcp_connect_chain(&new_plugins, &mut blocked).await);
    first.release_admission_permits();
    assert!(!run_tcp_connect_chain(&new_plugins, &mut blocked).await);
    second.release_admission_permits();
    assert!(run_tcp_connect_chain(&new_plugins, &mut blocked).await);
    blocked.release_admission_permits();
}

#[tokio::test]
async fn test_tcp_connection_throttle_scope_move_keeps_same_proxy_accounting() {
    let initial = make_config(
        vec![make_tcp_proxy("p1", vec!["throttle"])],
        vec![make_plugin_config_with_json(
            "throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 1}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&initial).unwrap();
    let old_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut old_connection = make_tcp_stream_context("10.0.0.6");
    assert!(run_tcp_connect_chain(&old_plugins, &mut old_connection).await);

    let mut moved = initial.clone();
    moved.plugin_configs[0].scope = PluginScope::ProxyGroup;
    moved.plugin_configs[0].proxy_id = None;
    cache.rebuild(&moved).unwrap();
    let moved_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut blocked = make_tcp_stream_context("10.0.0.6");
    assert!(!run_tcp_connect_chain(&moved_plugins, &mut blocked).await);
    old_connection.release_admission_permits();
    assert!(run_tcp_connect_chain(&moved_plugins, &mut blocked).await);
    blocked.release_admission_permits();
}

#[tokio::test]
async fn test_tcp_connection_throttle_rejected_reload_keeps_old_generation() {
    let initial = make_config(
        vec![make_tcp_proxy("p1", vec!["throttle"])],
        vec![make_plugin_config_with_json(
            "throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 1}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&initial).unwrap();
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut existing = make_tcp_stream_context("10.0.0.7");
    assert!(run_tcp_connect_chain(&plugins, &mut existing).await);

    let mut invalid = initial.clone();
    invalid.plugin_configs[0].config = json!({"max_connections_per_key": 0});
    assert!(cache.rebuild(&invalid).is_err());
    let still_current = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut blocked = make_tcp_stream_context("10.0.0.7");
    assert!(!run_tcp_connect_chain(&still_current, &mut blocked).await);
    existing.release_admission_permits();
    assert!(run_tcp_connect_chain(&still_current, &mut blocked).await);
    blocked.release_admission_permits();
}

#[tokio::test]
async fn test_tcp_connection_throttle_removed_policy_is_generation_isolated() {
    let initial = make_config(
        vec![make_tcp_proxy("p1", vec!["throttle"])],
        vec![make_plugin_config_with_json(
            "throttle",
            "tcp_connection_throttle",
            json!({"max_connections_per_key": 1}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&initial).unwrap();
    let old_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut old_connection = make_tcp_stream_context("10.0.0.4");
    assert!(run_tcp_connect_chain(&old_plugins, &mut old_connection).await);

    let removed = make_config(vec![make_tcp_proxy("p1", vec![])], vec![]);
    cache.rebuild(&removed).unwrap();
    cache.rebuild(&initial).unwrap();
    let recreated_plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp);
    let mut recreated = make_tcp_stream_context("10.0.0.4");
    assert!(run_tcp_connect_chain(&recreated_plugins, &mut recreated).await);

    old_connection.release_admission_permits();
    let mut still_blocked = make_tcp_stream_context("10.0.0.4");
    assert!(!run_tcp_connect_chain(&recreated_plugins, &mut still_blocked).await);
    recreated.release_admission_permits();
    assert_eq!(cache.total_rate_limiter_keys(), 0);
}

// ---- Body buffering flag tests ----

#[test]
fn test_no_body_buffering_plugins_returns_false() {
    // stdout_logging does not require any body buffering
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    assert!(
        !cache.requires_request_body_buffering("ferrum", "p1"),
        "stdout_logging should not require request body buffering"
    );
    assert!(
        !cache.requires_response_body_buffering("ferrum", "p1"),
        "stdout_logging should not require response body buffering"
    );
}

#[test]
fn test_body_validator_requires_request_body_buffering() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config_with_json(
            "ps1",
            "body_validator",
            json!({"validate_xml": true}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    assert!(
        cache.requires_request_body_buffering("ferrum", "p1"),
        "body_validator with request validation should require request body buffering"
    );
}

#[test]
fn test_response_caching_requires_response_body_buffering() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config_with_json(
            "ps1",
            "response_caching",
            json!({"ttl_seconds": 60}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    assert!(
        cache.requires_response_body_buffering("ferrum", "p1"),
        "response_caching should require response body buffering"
    );
    assert!(
        cache.requires_request_body_buffering("ferrum", "p1"),
        "response_caching must observe the complete GET/HEAD upload before lookup"
    );
}

#[test]
fn test_buffering_flags_use_global_fallback_for_unknown_proxy() {
    // Global response_caching should make the fallback return true
    let config = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "g1",
            "response_caching",
            json!({"ttl_seconds": 60}),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    // Unknown proxy uses global fallback
    assert!(
        cache.requires_response_body_buffering("ferrum", "unknown"),
        "unknown proxy should use global fallback for response buffering"
    );
}

// ---- Metadata flag tests ----

#[test]
fn test_modifies_request_headers_flag_computed() {
    // request_transformer with header rules modifies request headers
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "request_transformer",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let caps = cache.get_capabilities("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        caps.has(PluginCapabilities::MODIFIES_REQUEST_HEADERS),
        "request_transformer should set MODIFIES_REQUEST_HEADERS"
    );
}

#[test]
fn request_transformer_joins_the_websocket_handshake_view() {
    // request_transformer-SOL-3: header/query rules (and route-header
    // finalization) must run on WebSocket handshakes too.
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "request_transformer",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let websocket = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::WebSocket);
    assert!(
        websocket
            .iter()
            .any(|plugin| plugin.name() == "request_transformer"),
        "the WebSocket view must carry request_transformer"
    );
    let caps = cache.get_capabilities("ferrum", "p1", ProxyProtocol::WebSocket);
    assert!(caps.has(PluginCapabilities::MODIFIES_REQUEST_HEADERS));
}

#[test]
fn test_hmac_auth_rejects_request_body_transformer_composition() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["hmac", "transform"])],
        vec![
            make_plugin_config("hmac", "hmac_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config_with_json(
                "transform",
                "request_transformer",
                json!({
                    "rules": [{
                        "operation": "add",
                        "target": "body",
                        "key": "gateway",
                        "value": "ferrum"
                    }]
                }),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );

    let error = PluginCache::new(&config)
        .err()
        .expect("composition must fail closed");
    assert!(error.contains("hmac_auth cannot be combined"));
    assert!(error.contains("request_transformer"));
    assert!(error.contains("protocol Http"));
}

#[test]
fn test_hmac_auth_allows_header_only_request_transformer() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["hmac", "transform"])],
        vec![
            make_plugin_config("hmac", "hmac_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "transform",
                "request_transformer",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );

    assert!(PluginCache::new(&config).is_ok());
}

#[test]
fn test_duplicate_effective_correlation_headers_are_rejected() {
    let first = make_plugin_config_with_json(
        "corr-first",
        "correlation_id",
        json!({}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let mut second = make_plugin_config_with_json(
        "corr-second",
        "correlation_id",
        json!({"header_name": " X-Request-ID "}),
        PluginScope::Proxy,
        Some("p1"),
    );
    second.priority_override = Some(75);
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["corr-first", "corr-second"])],
        vec![first, second],
    );

    let error = PluginCache::new(&config)
        .err()
        .expect("duplicate normalized correlation headers must fail closed");
    assert!(error.contains("duplicate effective header_name \"x-request-id\""));
    assert!(error.contains("proxy_id=\"p1\""));
}

#[test]
fn test_real_ip_header_collision_is_rejected_by_candidate_and_runtime_cache() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["corr"])],
        vec![make_plugin_config_with_json(
            "corr",
            "correlation_id",
            json!({"header_name": " CF-Connecting-IP "}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );

    let candidate_error = validate_plugin_composition_candidate_with_real_ip_header_for_test(
        &config,
        Some("cf-connecting-ip"),
    )
    .expect_err("candidate admission must reject the real-IP header collision");
    assert!(candidate_error.contains("FERRUM_REAL_IP_HEADER"));

    let cache_error = plugin_cache_with_real_ip_header_for_test(&config, Some("cf-connecting-ip"))
        .err()
        .expect("runtime cache construction must reject the real-IP header collision");
    assert!(cache_error.contains("FERRUM_REAL_IP_HEADER"));
}

#[test]
fn test_real_ip_header_non_collision_is_accepted_by_candidate_and_runtime_cache() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["corr"])],
        vec![make_plugin_config_with_json(
            "corr",
            "correlation_id",
            json!({"header_name": "X-Request-ID"}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );

    validate_plugin_composition_candidate_with_real_ip_header_for_test(
        &config,
        Some("cloudfront-viewer-address"),
    )
    .expect("distinct candidate headers must be accepted");
    plugin_cache_with_real_ip_header_for_test(&config, Some("cloudfront-viewer-address"))
        .expect("distinct runtime headers must be accepted");
}

#[test]
fn test_equal_effective_correlation_priorities_are_rejected() {
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["corr-internal", "corr-external"],
        )],
        vec![
            make_plugin_config_with_json(
                "corr-internal",
                "correlation_id",
                json!({"header_name": "x-internal-request-id"}),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config_with_json(
                "corr-external",
                "correlation_id",
                json!({"header_name": "x-external-request-id"}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );

    let error = PluginCache::new(&config)
        .err()
        .expect("equal correlation priorities must fail closed");
    assert!(error.contains("duplicate effective priority \"50\""));
    assert!(error.contains("priority_override"));
    assert!(error.contains("proxy_id=\"p1\""));
}

#[test]
fn test_same_correlation_header_on_disjoint_proxy_chains_is_allowed() {
    let config = make_config(
        vec![
            make_proxy("p1", "/one", vec!["corr-one"]),
            make_proxy("p2", "/two", vec!["corr-two"]),
        ],
        vec![
            make_plugin_config(
                "corr-one",
                "correlation_id",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "corr-two",
                "correlation_id",
                PluginScope::Proxy,
                Some("p2"),
                true,
            ),
        ],
    );

    assert!(PluginCache::new(&config).is_ok());
}

#[test]
fn test_custom_only_duplicate_effective_correlation_headers_are_rejected() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }

    // The example plugin retains configured whitespace and casing at the
    // capability boundary, modeling a third-party implementation that did not
    // pre-normalize its correlation_id_header_name() result. Core validation
    // must still trim and compare these two claims case-insensitively.
    let first = make_plugin_config_with_json(
        "custom-corr-first",
        "example_plugin",
        json!({"correlation_header_name": "x-custom-correlation-id"}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let mut second = make_plugin_config_with_json(
        "custom-corr-second",
        "example_plugin",
        json!({"correlation_header_name": " X-Custom-Correlation-ID "}),
        PluginScope::Proxy,
        Some("p1"),
    );
    second.priority_override = Some(5001);
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["custom-corr-first", "custom-corr-second"],
        )],
        vec![first, second],
    );

    let error = PluginCache::new(&config)
        .err()
        .expect("mixed-whitespace/case correlation claims must fail closed");
    assert!(error.contains("duplicate effective header_name \"x-custom-correlation-id\""));
    assert!(error.contains("proxy_id=\"p1\""));
}

#[test]
fn test_empty_third_party_correlation_capability_claims_fail_closed_clearly() {
    for claim in ["", " \t "] {
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(RawCorrelationClaimPlugin { claim })];
        let error =
            ferrum_edge::_test_support::validate_correlation_id_composition_for_test(&plugins)
                .expect_err("one empty normalized capability claim must fail closed");

        assert!(
            error.contains("plugin \"raw_correlation_claim\" returned an empty correlation_id_header_name capability claim"),
            "unexpected empty-claim error for {claim:?}: {error}"
        );
        assert!(error.contains("return None"), "got: {error}");
        assert!(
            !error.contains("duplicate effective header_name"),
            "got: {error}"
        );
    }
}

#[test]
fn client_contract_capability_without_prebuffer_requirement_fails_closed() {
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(ClientContractCapabilityPlugin {
        requires_prebuffer: false,
    })];

    let error = ferrum_edge::_test_support::validate_plugin_security_composition_for_test(&plugins)
        .expect_err("a client-contract plugin without the pre-before_proxy buffer must be refused");

    assert!(
        error.contains("custom_client_contract"),
        "error must name the offending plugin: {error}"
    );
    assert!(
        error.contains("validates_client_request_body_contract()")
            && error.contains("requires_request_body_before_before_proxy()"),
        "error must name both capabilities: {error}"
    );
}

#[test]
fn client_contract_capability_with_prebuffer_requirement_is_admitted() {
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(ClientContractCapabilityPlugin {
        requires_prebuffer: true,
    })];

    ferrum_edge::_test_support::validate_plugin_security_composition_for_test(&plugins)
        .expect("a correctly declared client-contract plugin must be admitted");
}

#[test]
fn builtin_openapi_validator_satisfies_the_client_contract_capability_invariant() {
    let validator = ferrum_edge::plugins::openapi_validator::OpenapiValidator::new(&json!({
        "operations": [{
            "method": "POST",
            "path_template": "/orders",
            "path_regex": "^/orders$",
            "request_required": true,
            "request_body": {
                "content": {
                    "application/json": {"type": "object"}
                }
            }
        }]
    }))
    .expect("construct openapi_validator");

    assert!(validator.validates_client_request_body_contract());
    assert!(
        validator.requires_request_body_before_before_proxy(),
        "the built-in must keep declaring the buffer its client-contract phase reads"
    );

    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(validator)];
    ferrum_edge::_test_support::validate_plugin_security_composition_for_test(&plugins)
        .expect("the built-in validator must pass the composition invariant");
}

#[test]
fn test_third_party_correlation_capability_cannot_claim_real_ip_header() {
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(RawCorrelationClaimPlugin {
        claim: " CF-Connecting-IP ",
    })];
    let error = validate_correlation_id_composition_with_real_ip_header_for_test(
        &plugins,
        Some("cf-connecting-ip"),
    )
    .expect_err("third-party real-IP header collision must fail closed");
    assert!(error.contains("FERRUM_REAL_IP_HEADER"), "got: {error}");
    assert!(error.contains("cf-connecting-ip"), "got: {error}");
}

#[test]
fn test_third_party_correlation_capability_cannot_claim_reserved_header() {
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(RawCorrelationClaimPlugin {
        claim: " AuThOrIzAtIoN ",
    })];
    let error = ferrum_edge::_test_support::validate_correlation_id_composition_for_test(&plugins)
        .expect_err("third-party reserved header ownership must fail closed");

    assert!(
        error.contains("effective header_name \"authorization\""),
        "got: {error}"
    );
    assert!(
        error.contains("plugin \"raw_correlation_claim\""),
        "got: {error}"
    );
    assert!(error.contains("protocol Http"), "got: {error}");
    assert!(
        error.contains("reserved protocol-managed or security-sensitive header ownership"),
        "got: {error}"
    );
}

#[test]
fn test_third_party_correlation_capability_cannot_claim_stripped_gateway_owned_headers() {
    // Composition admission shares the constructor's reservation: backend
    // gateway assertions (stripped and regenerated by outbound refresh) and the
    // literal X-Real-IP (dropped for untrusted peers) can never carry a
    // correlation ID to the backend, whatever FERRUM_REAL_IP_HEADER says.
    for claim in [
        "x-geo-country",
        " X_Geo_Country ",
        "x_geo-country",
        "X-Authenticated-Identity",
        " X-Real-IP ",
    ] {
        let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(RawCorrelationClaimPlugin { claim })];
        for real_ip_header in [None, Some("cf-connecting-ip")] {
            let error = validate_correlation_id_composition_with_real_ip_header_for_test(
                &plugins,
                real_ip_header,
            )
            .expect_err("a stripped gateway-owned correlation claim must fail closed");
            assert!(
                error.contains("reserved protocol-managed or security-sensitive header ownership"),
                "{claim:?} / {real_ip_header:?}: {error}"
            );
        }
    }
}

#[test]
fn test_shipped_custom_correlation_plugin_cannot_claim_reserved_header() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }

    let custom_owner = make_plugin_config_with_json(
        "custom-corr-reserved",
        "example_plugin",
        json!({"correlation_header_name": " AuThOrIzAtIoN "}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["custom-corr-reserved"])],
        vec![custom_owner],
    );

    let error = PluginCache::new(&config)
        .err()
        .expect("shipped custom plugin must not claim reserved correlation headers");
    assert!(
        error.contains("effective header_name \"authorization\""),
        "got: {error}"
    );
    assert!(error.contains("plugin \"example_plugin\""), "got: {error}");
    assert!(error.contains("protocol Http"), "got: {error}");
    assert!(error.contains("proxy_id=\"p1\""), "got: {error}");
    assert!(error.contains("reserved"), "got: {error}");
}

#[test]
fn test_custom_correlation_owners_on_disjoint_protocols_are_allowed() {
    if !ferrum_edge::custom_plugins::custom_plugin_names().contains(&"example_plugin") {
        return;
    }

    let http_owner = make_plugin_config_with_json(
        "custom-corr-http",
        "example_plugin",
        json!({"correlation_header_name": "x-custom-correlation-id"}),
        PluginScope::Proxy,
        Some("p1"),
    );
    let tcp_owner = make_plugin_config_with_json(
        "custom-corr-tcp",
        "example_plugin",
        json!({
            "correlation_header_name": " X-Custom-Correlation-ID ",
            "protocol": "tcp"
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["custom-corr-http", "custom-corr-tcp"],
        )],
        vec![http_owner, tcp_owner],
    );

    let cache = PluginCache::new(&config)
        .expect("disjoint protocol owners cannot contend for correlation ownership");
    assert_eq!(
        cache
            .get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http)
            .len(),
        1
    );
    assert_eq!(
        cache
            .get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Tcp)
            .len(),
        1
    );
}

#[test]
fn test_modifies_request_headers_flag_false_when_no_plugin_modifies() {
    // stdout_logging does not modify request headers
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let caps = cache.get_capabilities("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        !caps.has(PluginCapabilities::MODIFIES_REQUEST_HEADERS),
        "stdout_logging should not set MODIFIES_REQUEST_HEADERS"
    );
}

#[test]
fn test_query_predicate_hint_preserved_with_priority_override() {
    let mut plugin_config = make_plugin_config_with_json(
        "ps1",
        "mesh_route_dispatch",
        json!({
            "rules": [{
                "match": {"query_params": {"variant": "beta"}},
                "destination": {"upstream_id": "canary"}
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin_config.priority_override = Some(2990);
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![plugin_config],
    );
    let cache = PluginCache::new(&config).unwrap();

    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let dispatch = plugins
        .iter()
        .find(|plugin| plugin.name() == "mesh_route_dispatch")
        .expect("mesh_route_dispatch is cached");
    assert!(
        dispatch.requires_decoded_query_params(),
        "priority_override must forward the query-predicate hint early route-total planning reads"
    );
}

#[test]
fn test_opa_body_buffering_is_deferred_until_after_authentication() {
    let mut plugin_config = make_plugin_config_with_json(
        "ps1",
        "opa",
        json!({
            "opa_host": "https://opa.internal:8181",
            "policy_path": "ferrum/authz/allow",
            "include_body": true,
            "max_body_bytes": 4096
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin_config.priority_override = Some(2081);
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![plugin_config],
    );
    let cache = PluginCache::new(&config).unwrap();

    let caps = cache.get_capabilities("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        caps.has(PluginCapabilities::HAS_BODY_BEFORE_AUTHORIZE),
        "OPA include_body must advertise post-authentication authorize buffering"
    );
    assert!(
        !caps.has(PluginCapabilities::HAS_BODY_BEFORE_AUTHENTICATE),
        "OPA must not force unauthenticated body buffering"
    );
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let opa = plugins
        .iter()
        .find(|plugin| plugin.name() == "opa")
        .expect("OPA plugin is cached");
    assert_eq!(
        opa.request_body_buffer_limit(),
        Some(4096),
        "priority wrappers must preserve OPA's positive local body ceiling"
    );
}

#[test]
fn test_opa_is_cached_for_grpc_and_websocket_protocols() {
    let plugin_config = make_plugin_config_with_json(
        "ps1",
        "opa",
        json!({
            "opa_host": "https://opa.internal:8181",
            "policy_path": "ferrum/authz/allow",
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![plugin_config],
    );
    let cache = PluginCache::new(&config).unwrap();

    for protocol in [ProxyProtocol::Grpc, ProxyProtocol::WebSocket] {
        let plugins = cache.get_plugins_for_protocol("ferrum", "p1", protocol);
        assert!(
            plugins.iter().any(|plugin| plugin.name() == "opa"),
            "OPA must run on {protocol:?} chains"
        );
    }
}

#[test]
fn test_waf_sets_needs_final_request_body_context_capability() {
    // WAF returns true for `needs_final_request_body_context()` because it
    // annotates request metadata (`waf.rule_hits`, `waf.action`, etc.) from
    // the body-scan hook. The proxy hot path reads this bit instead of
    // iterating plugins per request — make sure the bit is set when WAF is
    // configured.
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config_with_json(
            "ps1",
            "waf",
            json!({ "mode": "monitor" }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let caps = cache.get_capabilities("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        caps.has(PluginCapabilities::NEEDS_FINAL_REQUEST_BODY_CONTEXT),
        "WAF plugin must set NEEDS_FINAL_REQUEST_BODY_CONTEXT so the proxy \
         passes a mutable RequestContext into on_final_request_body hooks"
    );
}

#[test]
fn request_transformer_body_rules_select_the_context_aware_body_hook() {
    // PR #6858 review SOL-2: a chain whose only body plugin is a
    // request_transformer must still route H1/H2 through the context-aware
    // transform so `request_transformer.body_skipped` is published.
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config_with_json(
            "ps1",
            "request_transformer",
            json!({"rules": [{"operation": "remove", "target": "body", "key": "internal.secret"}]}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();
    let caps = cache.get_capabilities("ferrum", "p1", ProxyProtocol::Http);
    assert!(caps.has(PluginCapabilities::NEEDS_FINAL_REQUEST_BODY_CONTEXT));
    assert!(caps.has(PluginCapabilities::MODIFIES_REQUEST_BODY));
    assert!(
        !caps.has(PluginCapabilities::MODIFIES_REQUEST_HEADERS),
        "body rules alone must not force the per-request header-map copy"
    );
}

#[test]
fn test_priority_override_preserves_finalized_request_policy_capability() {
    let mut waf = make_plugin_config_with_json(
        "ps1",
        "waf",
        json!({ "mode": "monitor" }),
        PluginScope::Proxy,
        Some("p1"),
    );
    waf.priority_override = Some(2081);
    let config = make_config(vec![make_proxy("p1", "/api", vec!["ps1"])], vec![waf]);
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let waf = plugins
        .iter()
        .find(|plugin| plugin.name() == "waf")
        .expect("WAF plugin is cached");

    assert!(
        waf.enforces_finalized_request_policy(),
        "priority_override must not hide a final request-body validator from the \
         legacy pre-finalization egress composition gate"
    );
}

#[test]
fn test_ai_federation_sets_terminal_final_body_and_finalized_egress_capabilities() {
    let mut plugin_config = make_plugin_config_with_json(
        "ps1",
        "ai_federation",
        json!({
            "providers": [{
                "name": "openai",
                "provider_type": "openai",
                "api_key": "sk-test-key",
                "model_patterns": ["gpt-*"]
            }]
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    // Exercise the priority wrapper too: it must forward the terminal dispatch
    // contract or the proxy would run federation inside backend accounting.
    plugin_config.priority_override = Some(2099);
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![plugin_config],
    );
    let cache = PluginCache::new(&config).unwrap();

    let caps = cache.get_capabilities("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        caps.has(PluginCapabilities::FINAL_BODY_BEFORE_BACKEND_DISPATCH),
        "AI federation must finalize and dispatch before backend-only preflights and accounting"
    );
    assert!(
        caps.has(PluginCapabilities::DISPATCHES_FINALIZED_REQUEST_EGRESS),
        "AI federation provider I/O must run after the complete final request-policy hook pass"
    );
}

#[test]
fn test_query_predicate_hint_false_for_method_only_route_dispatch() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config_with_json(
            "ps1",
            "mesh_route_dispatch",
            json!({
                "rules": [{
                    "match": {"methods": ["GET"]},
                    "destination": {"upstream_id": "canary"}
                }]
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let dispatch = plugins
        .iter()
        .find(|plugin| plugin.name() == "mesh_route_dispatch")
        .expect("mesh_route_dispatch is cached");
    assert!(
        !dispatch.requires_decoded_query_params(),
        "method/header-only route dispatch declares no query predicate"
    );
}

#[test]
fn test_request_transformer_query_rules_do_not_declare_query_predicates() {
    // Ordered query rules parse the retained raw/outbound query themselves;
    // they mutate the query rather than decide on it.
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1"])],
        vec![make_plugin_config_with_json(
            "ps1",
            "request_transformer",
            json!({
                "rules": [
                    {"operation": "remove", "target": "query", "key": "token"}
                ]
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let transformer = plugins
        .iter()
        .find(|plugin| plugin.name() == "request_transformer")
        .expect("request_transformer is cached");
    assert!(!transformer.requires_decoded_query_params());
}

#[test]
fn test_requires_udp_datagram_hooks_flag_with_udp_rate_limiting() {
    // udp_rate_limiting returns true for requires_udp_datagram_hooks()
    let config = make_config(
        vec![make_udp_proxy("p1", vec!["ps1"], BackendScheme::Udp)],
        vec![make_plugin_config(
            "ps1",
            "udp_rate_limiting",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    // The unfiltered plugin list should contain udp_rate_limiting
    let all = cache.get_plugins("ferrum", "p1");
    assert_eq!(all.len(), 1);
    assert!(
        all[0].requires_udp_datagram_hooks(),
        "udp_rate_limiting must opt into UDP datagram hooks"
    );
}

#[test]
fn test_requires_udp_datagram_hooks_false_for_non_udp_plugin() {
    // stdout_logging does not opt into UDP datagram hooks
    let config = make_config(
        vec![make_proxy("p1", "/svc", vec!["ps1"])],
        vec![make_plugin_config(
            "ps1",
            "stdout_logging",
            PluginScope::Proxy,
            Some("p1"),
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    let all = cache.get_plugins("ferrum", "p1");
    assert_eq!(all.len(), 1);
    assert!(
        !all[0].requires_udp_datagram_hooks(),
        "stdout_logging must not opt into UDP datagram hooks"
    );
}

// ---- Auth plugin phase data precomputation ----

#[test]
fn test_auth_plugins_precomputed_for_protocol() {
    // key_auth is an auth plugin (HTTP_FAMILY), should be in auth_plugins for HTTP
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config("ps1", "key_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "ps2",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    let auth = cache.get_auth_plugins("ferrum", "p1", ProxyProtocol::Http);
    assert_eq!(auth.len(), 1);
    assert_eq!(auth[0].name(), "key_auth");

    // TCP should not have key_auth (HTTP_FAMILY only)
    let tcp_auth = cache.get_auth_plugins("ferrum", "p1", ProxyProtocol::Tcp);
    assert_eq!(
        tcp_auth.len(),
        0,
        "key_auth must not appear in TCP auth plugins"
    );
}

// ---- Scope resolution edge cases ----

#[test]
fn test_proxy_group_only_applies_to_associated_proxies() {
    // p1 is associated, p2 is not, p3 is associated
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["group1"]),
            make_proxy("p2", "/web", vec![]),
            make_proxy("p3", "/admin", vec!["group1"]),
        ],
        vec![make_plugin_config(
            "group1",
            "rate_limiting",
            PluginScope::ProxyGroup,
            None,
            true,
        )],
    );
    let cache = PluginCache::new(&config).unwrap();

    // p1 and p3 should have the group plugin
    let p1 = cache.get_plugins("ferrum", "p1");
    assert_eq!(p1.len(), 1);
    assert_eq!(p1[0].name(), "rate_limiting");

    let p3 = cache.get_plugins("ferrum", "p3");
    assert_eq!(p3.len(), 1);
    assert_eq!(p3[0].name(), "rate_limiting");

    // p2 should have no plugins (no global, no association)
    let p2 = cache.get_plugins("ferrum", "p2");
    assert_eq!(
        p2.len(),
        0,
        "proxy without group association must not receive group plugin"
    );

    // p1 and p3 should share the same Arc instance
    let p1_ptr = Arc::as_ptr(&p1[0]) as *const () as usize;
    let p3_ptr = Arc::as_ptr(&p3[0]) as *const () as usize;
    assert_eq!(
        p1_ptr, p3_ptr,
        "proxy-group plugin must be shared across associated proxies"
    );
}

#[test]
fn test_proxy_scoped_overrides_global_for_specific_proxy_only() {
    // Global cors, proxy-scoped cors on p1 only — p2 should keep global
    let config = make_config(
        vec![
            make_proxy("p1", "/api", vec!["ps1"]),
            make_proxy("p2", "/web", vec![]),
        ],
        vec![
            make_plugin_config("g1", "cors", PluginScope::Global, None, true),
            make_plugin_config("ps1", "cors", PluginScope::Proxy, Some("p1"), true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    let p1 = cache.get_plugins("ferrum", "p1");
    let p2 = cache.get_plugins("ferrum", "p2");

    // Both should have exactly one cors plugin
    assert_eq!(p1.len(), 1);
    assert_eq!(p1[0].name(), "cors");
    assert_eq!(p2.len(), 1);
    assert_eq!(p2[0].name(), "cors");

    // But they should be different instances (proxy-scoped vs global)
    let p1_ptr = Arc::as_ptr(&p1[0]) as *const () as usize;
    let p2_ptr = Arc::as_ptr(&p2[0]) as *const () as usize;
    assert_ne!(
        p1_ptr, p2_ptr,
        "p1 should have proxy-scoped cors, p2 should have global cors"
    );
}

// ---- Request view consistency ----

#[test]
fn test_request_view_contains_all_precomputed_fields() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2", "ps3"])],
        vec![
            make_plugin_config("ps1", "key_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "ps2",
                "request_transformer",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config_with_json(
                "ps3",
                "response_caching",
                json!({"ttl_seconds": 60}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    // Plugins should be filtered for HTTP protocol
    let plugins = view.plugins();
    let names: Vec<&str> = plugins.iter().map(|p| p.name()).collect();
    assert!(names.contains(&"key_auth"));
    assert!(names.contains(&"request_transformer"));
    assert!(names.contains(&"response_caching"));

    // Auth plugins precomputed
    let auth = view.auth_plugins();
    assert_eq!(auth.len(), 1);
    assert_eq!(auth[0].name(), "key_auth");

    // Capabilities
    assert!(
        view.capabilities()
            .has(PluginCapabilities::MODIFIES_REQUEST_HEADERS)
    );

    // Buffering flags
    assert!(view.requires_response_body_buffering());
    assert!(!view.requires_ws_frame_hooks());
}

// ---- Priority with default vs override ----

#[test]
fn test_default_priority_used_when_no_override() {
    // cors has default priority 100, key_auth has default priority 1200
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config("ps1", "key_auth", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config("ps2", "cors", PluginScope::Proxy, Some("p1"), true),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 2);
    // cors (100) should come before key_auth (1200)
    assert_eq!(plugins[0].name(), "cors");
    assert_eq!(plugins[1].name(), "key_auth");
}

#[test]
fn h3_grpc_web_view_retains_http_guardrails_and_adds_only_compatible_grpc_policies() {
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["cache", "grpc-web", "method-router", "deadline"],
        )],
        vec![
            make_plugin_config_with_json(
                "cache",
                "response_caching",
                json!({"ttl_seconds": 60}),
                PluginScope::Proxy,
                Some("p1"),
            ),
            make_plugin_config("grpc-web", "grpc_web", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "method-router",
                "grpc_method_router",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config_with_json(
                "deadline",
                "grpc_deadline",
                json!({"default_deadline_ms": 1000}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("plugin cache");
    let view = ferrum_edge::_test_support::grpc_web_request_view_for_test(&cache, "p1");

    assert!(view.plugins.iter().any(|name| name == "response_caching"));
    assert!(view.plugins.iter().any(|name| name == "grpc_web"));
    assert_eq!(
        view.plugins
            .iter()
            .filter(|name| name.as_str() == "grpc_method_router")
            .count(),
        1
    );
    assert_eq!(
        view.plugins
            .iter()
            .filter(|name| name.as_str() == "grpc_deadline")
            .count(),
        1
    );
    assert_eq!(view.grpc_deadline_plugins, vec!["grpc_deadline"]);
    assert_eq!(view.backend_path_plugins, vec!["grpc_method_router"]);

    let merged_names = cache
        .get_plugins("ferrum", "p1")
        .iter()
        .filter(|plugin| {
            plugin.supported_protocols().contains(&ProxyProtocol::Http)
                || (["grpc_method_router", "grpc_deadline"].contains(&plugin.name())
                    && plugin.supported_protocols().contains(&ProxyProtocol::Grpc))
        })
        .map(|plugin| plugin.name().to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        view.plugins, merged_names,
        "the precomputed composed view must preserve merged priority/config order"
    );

    let reloaded = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["grpc-web", "method-router", "deadline"],
        )],
        vec![
            make_plugin_config("grpc-web", "grpc_web", PluginScope::Proxy, Some("p1"), true),
            make_plugin_config(
                "method-router",
                "grpc_method_router",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config_with_json(
                "deadline",
                "grpc_deadline",
                json!({"default_deadline_ms": 1000}),
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    cache
        .apply_delta(
            &reloaded,
            &std::collections::HashSet::from([NamespacedResourceId::new("ferrum", "p1")]),
            &[],
            false,
        )
        .expect("gRPC-Web composed view delta rebuild");
    let reloaded_view = ferrum_edge::_test_support::grpc_web_request_view_for_test(&cache, "p1");
    assert!(
        !reloaded_view
            .plugins
            .iter()
            .any(|name| name == "response_caching")
    );
    assert_eq!(
        reloaded_view
            .plugins
            .iter()
            .filter(|name| name.as_str() == "grpc_deadline")
            .count(),
        1
    );
}

#[test]
fn test_priority_override_reverses_default_order() {
    // Give cors a higher priority number than key_auth via override
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["ps1", "ps2"])],
        vec![
            make_plugin_config_with_priority(
                "ps1",
                "key_auth",
                PluginScope::Proxy,
                Some("p1"),
                true,
                Some(50), // lower than cors's default
                None,
            ),
            make_plugin_config_with_priority(
                "ps2",
                "cors",
                PluginScope::Proxy,
                Some("p1"),
                true,
                Some(5000), // higher than key_auth's override
                None,
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();
    let plugins = cache.get_plugins("ferrum", "p1");

    assert_eq!(plugins.len(), 2);
    // key_auth (50) should now come before cors (5000)
    assert_eq!(plugins[0].name(), "key_auth");
    assert_eq!(plugins[0].priority(), 50);
    assert_eq!(plugins[1].name(), "cors");
    assert_eq!(plugins[1].priority(), 5000);
}

#[tokio::test]
async fn rejected_ai_semantic_cache_unknown_key_reload_retains_last_known_good() {
    assert_eq!(
        ferrum_edge::plugins::plugin_failure_policy("ai_semantic_cache"),
        Some(ferrum_edge::plugins::PluginFailurePolicy::KeepLastKnownGood)
    );

    let valid = make_config(
        vec![make_proxy("p1", "/api", vec!["ai-cache"])],
        vec![make_plugin_config_with_json(
            "ai-cache",
            "ai_semantic_cache",
            json!({
                "ttl_seconds": 60,
                "cache_multimodal": "reject",
                "scope_by_consumer": true
            }),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&valid).expect("valid ai_semantic_cache must admit");
    let last_good = cache.get_plugins("ferrum", "p1");
    assert_eq!(last_good.len(), 1);
    assert_eq!(last_good[0].name(), "ai_semantic_cache");

    for bad_config in [
        json!({"ttl_second": 30, "cache_multimodal": "reject"}),
        json!({"ttl_seconds": 30, "cache_multimoda": "reject"}),
        json!({"ttl_seconds": 30, "sync_mod": "redis", "redis_url": "redis://127.0.0.1:6379/0"}),
        json!({"ttl_seconds": 30, "semantic_similarity_enable": true}),
    ] {
        let invalid = make_config(
            vec![make_proxy("p1", "/api", vec!["ai-cache"])],
            vec![make_plugin_config_with_json(
                "ai-cache",
                "ai_semantic_cache",
                bad_config.clone(),
                PluginScope::Proxy,
                Some("p1"),
            )],
        );
        let delta = ConfigDelta::compute(&valid, &invalid);
        let proxy_ids = delta.proxy_ids_needing_plugin_rebuild(&valid, &invalid);
        let error = cache
            .apply_delta(
                &invalid,
                &proxy_ids,
                &delta.removed_proxy_ids,
                delta.global_plugin_configs_changed,
            )
            .expect_err("unknown ai_semantic_cache key must reject reload");
        assert!(
            error.contains("ai_semantic_cache: `config`: unknown configuration key(s):"),
            "unexpected reload error for {bad_config}: {error}"
        );
        let after_reject = cache.get_plugins("ferrum", "p1");
        assert_eq!(after_reject.len(), 1);
        assert!(
            Arc::ptr_eq(&after_reject[0], &last_good[0]),
            "rejected candidate must retain the last-known-good ai_semantic_cache generation"
        );
    }
}

#[tokio::test]
async fn grpc_web_global_shadowed_by_two_scoped_instances_unions_expose_headers_once() {
    // Global grpc_web is replaced by same-named scoped instances; both scoped
    // configs remain effective. Distinct priority_override values make the
    // earlier instance (250) claim translation ownership while the later one
    // (270) only unions expose_headers — body translation stays exactly once.
    let global = make_plugin_config_with_json(
        "grpc-web-global",
        "grpc_web",
        json!({"expose_headers": ["x-global-only"]}),
        PluginScope::Global,
        None,
    );
    let mut early = make_plugin_config_with_json(
        "grpc-web-early",
        "grpc_web",
        json!({"expose_headers": ["x-early"]}),
        PluginScope::Proxy,
        Some("p1"),
    );
    early.priority_override = Some(250);
    let mut late = make_plugin_config_with_json(
        "grpc-web-late",
        "grpc_web",
        json!({"expose_headers": ["x-late"]}),
        PluginScope::Proxy,
        Some("p1"),
    );
    late.priority_override = Some(270);

    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["grpc-web-early", "grpc-web-late"],
        )],
        vec![global, early, late],
    );
    let cache = PluginCache::new(&config).expect("multi-instance grpc_web cache");
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let grpc_web_plugins: Vec<_> = plugins
        .iter()
        .filter(|plugin| plugin.name() == "grpc_web")
        .cloned()
        .collect();
    assert_eq!(
        grpc_web_plugins.len(),
        2,
        "scoped instances replace the global; both scoped remain"
    );
    assert!(grpc_web_plugins[0].priority() < grpc_web_plugins[1].priority());

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/svc.Method".to_string(),
    );
    ctx.headers.insert(
        "content-type".to_string(),
        "application/grpc-web".to_string(),
    );
    assert!(matches!(
        run_request_received_chain(&grpc_web_plugins, &mut ctx).await,
        PluginResult::Continue
    ));
    assert!(ctx.metadata.contains_key("grpc_web.owner"));
    assert_eq!(
        ctx.metadata.get("grpc_web_mode").map(String::as_str),
        Some("binary")
    );

    let mut response_headers =
        HashMap::from([("content-type".to_string(), "application/grpc".to_string())]);
    response_headers.insert("grpc-status".to_string(), "0".to_string());
    assert!(matches!(
        run_after_proxy_chain(&grpc_web_plugins, &mut ctx, &mut response_headers).await,
        PluginResult::Continue
    ));

    let expose = response_headers
        .get("access-control-expose-headers")
        .expect("expose headers");
    assert!(expose.contains("x-early"), "got {expose}");
    assert!(expose.contains("x-late"), "got {expose}");
    assert!(
        !expose.contains("x-global-only"),
        "shadowed global expose list must not apply: {expose}"
    );

    let mut body = Vec::new();
    for plugin in &grpc_web_plugins {
        if let Some(next) = plugin
            .transform_response_body_with_context(
                &mut ctx,
                &body,
                response_headers.get("content-type").map(String::as_str),
                &response_headers,
            )
            .await
        {
            body = next;
        }
    }
    assert_eq!(body[0], 0x80);
    // Empty backend body → a single trailer frame (flag + 4-byte length + payload).
    assert_eq!(body.iter().filter(|b| **b == 0x80).count(), 1);
    assert!(body.len() >= 5);
}

// ---- Cross-namespace plugin identity ----
//
// Two tenants may legitimately reuse the same bare proxy id and the same bare
// plugin config id. Every plugin-cache lookup, retained instance, and shared
// ProxyGroup instance must therefore be keyed by `(namespace, id)`.

fn namespaced_proxy(namespace: &str, id: &str, listen_path: &str, plugin_ids: Vec<&str>) -> Proxy {
    let mut proxy = make_proxy(id, listen_path, plugin_ids);
    proxy.namespace = namespace.to_string();
    proxy
}

fn namespaced_plugin_config(
    namespace: &str,
    id: &str,
    plugin_name: &str,
    scope: PluginScope,
    proxy_id: Option<&str>,
) -> PluginConfig {
    let mut pc = make_plugin_config(id, plugin_name, scope, proxy_id, true);
    pc.namespace = namespace.to_string();
    pc
}

fn plugin_names(plugins: &[Arc<dyn Plugin>]) -> Vec<String> {
    plugins.iter().map(|p| p.name().to_string()).collect()
}

fn has_plugin(plugins: &[Arc<dyn Plugin>], name: &str) -> bool {
    plugins.iter().any(|plugin| plugin.name() == name)
}

/// `tenant-a` and `tenant-b` both own a proxy `p1`, a Proxy-scoped config
/// `scoped`, and a ProxyGroup-scoped config `group1`. Only the plugin names of
/// the Proxy-scoped configs differ, so any bare-id lookup leaks visibly.
fn cross_namespace_config() -> GatewayConfig {
    make_config(
        vec![
            namespaced_proxy("tenant-a", "p1", "/api", vec!["scoped", "group1"]),
            namespaced_proxy("tenant-a", "p2", "/web", vec!["group1"]),
            namespaced_proxy("tenant-b", "p1", "/api", vec!["scoped", "group1"]),
        ],
        vec![
            namespaced_plugin_config(
                "tenant-a",
                "scoped",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
            ),
            namespaced_plugin_config(
                "tenant-b",
                "scoped",
                "ip_restriction",
                PluginScope::Proxy,
                Some("p1"),
            ),
            namespaced_plugin_config(
                "tenant-a",
                "group1",
                "rate_limiting",
                PluginScope::ProxyGroup,
                None,
            ),
            namespaced_plugin_config(
                "tenant-b",
                "group1",
                "rate_limiting",
                PluginScope::ProxyGroup,
                None,
            ),
        ],
    )
}

#[test]
fn test_full_build_scopes_proxy_and_group_plugins_by_namespace() {
    let config = cross_namespace_config();
    let cache = PluginCache::new(&config).unwrap();

    let a_p1 = cache.get_plugins("tenant-a", "p1");
    let b_p1 = cache.get_plugins("tenant-b", "p1");
    let a_names = plugin_names(&a_p1);
    let b_names = plugin_names(&b_p1);

    assert!(
        has_plugin(&a_p1, "stdout_logging"),
        "tenant-a/p1 must resolve its own Proxy-scoped config: {a_names:?}"
    );
    assert!(
        !has_plugin(&a_p1, "ip_restriction"),
        "tenant-a/p1 must not attach tenant-b's same-id config: {a_names:?}"
    );
    assert!(
        has_plugin(&b_p1, "ip_restriction"),
        "tenant-b/p1 must resolve its own Proxy-scoped config: {b_names:?}"
    );
    assert!(
        !has_plugin(&b_p1, "stdout_logging"),
        "tenant-b/p1 must not attach tenant-a's same-id config: {b_names:?}"
    );

    // Both tenants get a rate_limiting instance, but never the same one.
    let a_group = plugin_ptr_by_name(&a_p1, "rate_limiting");
    let b_group = plugin_ptr_by_name(&b_p1, "rate_limiting");
    assert_ne!(
        a_group, b_group,
        "same-id ProxyGroup configs in two namespaces must not share state"
    );

    // Sharing inside one namespace is preserved.
    let a_p2 = cache.get_plugins("tenant-a", "p2");
    assert_eq!(
        a_group,
        plugin_ptr_by_name(&a_p2, "rate_limiting"),
        "proxies in one namespace must still share their group instance"
    );
}

#[test]
fn test_incremental_rebuild_matches_full_build_across_namespaces() {
    let config = cross_namespace_config();
    let full = PluginCache::new(&config).unwrap();

    let incremental = PluginCache::new(&config).unwrap();
    let a_before = plugin_ptr_by_name(&incremental.get_plugins("tenant-a", "p1"), "rate_limiting");
    let b_before = plugin_ptr_by_name(&incremental.get_plugins("tenant-b", "p1"), "rate_limiting");

    // Rebuild only tenant-a/p1 on an otherwise identical config.
    let mut proxy_ids = HashSet::new();
    proxy_ids.insert(NamespacedResourceId::new("tenant-a", "p1"));
    incremental
        .apply_delta(&config, &proxy_ids, &[], false)
        .unwrap();

    for (namespace, proxy_id) in [("tenant-a", "p1"), ("tenant-a", "p2"), ("tenant-b", "p1")] {
        let mut expected = plugin_names(&full.get_plugins(namespace, proxy_id));
        let mut actual = plugin_names(&incremental.get_plugins(namespace, proxy_id));
        expected.sort();
        actual.sort();
        assert_eq!(
            expected, actual,
            "incremental rebuild must match the full build for {namespace}/{proxy_id}"
        );
    }

    let a_after = plugin_ptr_by_name(&incremental.get_plugins("tenant-a", "p1"), "rate_limiting");
    let b_after = plugin_ptr_by_name(&incremental.get_plugins("tenant-b", "p1"), "rate_limiting");
    assert_eq!(
        a_before, a_after,
        "unchanged same-namespace group config must keep its instance"
    );
    assert_eq!(
        b_before, b_after,
        "rebuilding one tenant must not rebuild another tenant's group instance"
    );
    assert_ne!(
        a_after, b_after,
        "incremental rebuild must not collapse two namespaces onto one instance"
    );
}

#[test]
fn test_association_to_another_namespaces_plugin_config_id_does_not_attach() {
    // `tenant-b/p1` references `only-a`, which exists solely in `tenant-a`.
    // The association must resolve to nothing rather than to tenant-a's config.
    let config = make_config(
        vec![
            namespaced_proxy("tenant-a", "p1", "/api", vec!["only-a", "only-a-proxy"]),
            namespaced_proxy("tenant-b", "p1", "/api", vec!["only-a", "only-a-proxy"]),
        ],
        vec![
            namespaced_plugin_config(
                "tenant-a",
                "only-a",
                "rate_limiting",
                PluginScope::ProxyGroup,
                None,
            ),
            namespaced_plugin_config(
                "tenant-a",
                "only-a-proxy",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).unwrap();

    let b_p1 = cache.get_plugins("tenant-b", "p1");
    let b_names = plugin_names(&b_p1);
    assert!(
        !has_plugin(&b_p1, "rate_limiting"),
        "cross-namespace ProxyGroup association must not attach: {b_names:?}"
    );
    assert!(
        !has_plugin(&b_p1, "stdout_logging"),
        "cross-namespace Proxy-scoped config must not attach: {b_names:?}"
    );
    assert!(
        has_plugin(&cache.get_plugins("tenant-a", "p1"), "rate_limiting"),
        "the owning namespace must still attach its own group plugin"
    );
}

/// The HTTP/3 handler resolves the initial-response-header policy chain on its
/// own, outside `request_view`. It must compose `namespace|proxy_id` like every
/// other request-path lookup: the protocol snapshot is keyed that way, so a
/// bare `proxy.id` misses the proxy entry and silently serves the GLOBAL policy
/// chain to a non-default-namespace proxy — a cross-tenant fail-open with no
/// error and no log.
#[test]
fn test_initial_response_header_policy_resolves_by_namespaced_key() {
    let mut scoped = make_plugin_config_with_json(
        "sh-scoped",
        "security_headers",
        json!({ "set": { "X-Policy-Scope": "tenant-a-proxy" } }),
        PluginScope::Proxy,
        Some("p1"),
    );
    scoped.namespace = "tenant-a".to_string();
    let global = make_plugin_config_with_json(
        "sh-global",
        "security_headers",
        json!({ "set": { "X-Policy-Scope": "global" } }),
        PluginScope::Global,
        None,
    );
    let config = make_config(
        vec![namespaced_proxy(
            "tenant-a",
            "p1",
            "/api",
            vec!["sh-scoped"],
        )],
        vec![scoped, global],
    );
    let cache = PluginCache::new(&config).unwrap();

    let composed = initial_response_header_policy_plugins_for_test(
        &cache,
        "tenant-a",
        "p1",
        ProxyProtocol::Http,
    );
    let mut composed_headers = HashMap::new();
    apply_initial_response_header_policies(&composed, &mut composed_headers);
    assert_eq!(
        composed_headers.get("x-policy-scope").map(String::as_str),
        Some("tenant-a-proxy"),
        "the namespace-composed lookup must resolve the proxy's own policy chain"
    );

    let raw = initial_response_header_policy_plugins_by_bare_proxy_id_for_test(
        &cache,
        "p1",
        ProxyProtocol::Http,
    );
    let mut raw_headers = HashMap::new();
    apply_initial_response_header_policies(&raw, &mut raw_headers);
    assert_eq!(
        raw_headers.get("x-policy-scope").map(String::as_str),
        Some("global"),
        "a bare proxy id must miss the namespaced entry and fall back to globals"
    );

    // Every other HTTP/3 plugin-cache read goes through the request view; the
    // standalone accessor must agree with it.
    let view_plugins = cache
        .request_view("tenant-a", "p1", ProxyProtocol::Http)
        .initial_response_header_policy_plugins();
    let mut view_headers = HashMap::new();
    apply_initial_response_header_policies(&view_plugins, &mut view_headers);
    assert_eq!(
        composed_headers, view_headers,
        "standalone policy lookup must match the request view for the same proxy"
    );
}

/// Stream connect paths hold `Arc<PluginCacheInner>` (via `RequestEpoch`) and
/// must resolve protocol plugins through the namespace-composing
/// `plugins_for_protocol` accessor. Allocating a `namespaced_runtime_key` and
/// calling the bare-key `get_plugins_for_protocol` regressed hot-path
/// allocation after #3094 rekeyed the protocol snapshot; a bare ID also
/// silently falls back to the global TCP chain.
#[test]
fn test_stream_plugins_for_protocol_resolves_by_namespaced_key() {
    let mut scoped = make_plugin_config(
        "rl-scoped",
        "rate_limiting",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    scoped.namespace = "tenant-a".to_string();
    let global = make_plugin_config(
        "log-global",
        "stdout_logging",
        PluginScope::Global,
        None,
        true,
    );
    let config = make_config(
        vec![namespaced_proxy(
            "tenant-a",
            "p1",
            "/tcp-svc",
            vec!["rl-scoped"],
        )],
        vec![scoped, global],
    );
    let cache = PluginCache::new(&config).unwrap();

    let composed = plugins_for_protocol_for_test(&cache, "tenant-a", "p1", ProxyProtocol::Tcp);
    let composed_names: Vec<&str> = composed.iter().map(|p| p.name()).collect();
    assert!(
        composed_names.contains(&"rate_limiting"),
        "namespace-composed stream lookup must attach the proxy-scoped TCP plugin: {composed_names:?}"
    );
    assert!(
        composed_names.contains(&"stdout_logging"),
        "namespace-composed stream lookup must still merge globals: {composed_names:?}"
    );

    let raw = plugins_for_protocol_by_bare_proxy_id_for_test(&cache, "p1", ProxyProtocol::Tcp);
    let raw_names: Vec<&str> = raw.iter().map(|p| p.name()).collect();
    assert_eq!(
        raw_names,
        ["stdout_logging"],
        "a bare proxy id must miss the namespaced TCP entry and fall back to globals"
    );

    let outer = cache.get_plugins_for_protocol("tenant-a", "p1", ProxyProtocol::Tcp);
    let outer_names: Vec<&str> = outer.iter().map(|p| p.name()).collect();
    assert_eq!(
        composed_names, outer_names,
        "PluginCacheInner::plugins_for_protocol must match the public PluginCache wrapper"
    );
}

// ── priority_override must not erase replay provenance ──────────────────────
//
// `PriorityOverridePlugin` wraps ANY plugin config that carries a
// `priority_override` and forwards the trait surface to the inner instance. It
// still runs the inner response-body transform, so it must also report the
// inner `response_presentation_policy()`. Falling back to the trait default
// would silently drop an enrolled instance out of the per-proxy fold — a stored
// `request_deduplication` replay would then keep matching across a redaction
// rule edit, which is exactly the replay the provenance digest retires.
// Request-mutation capabilities (`modifies_request_headers`, `modifies_request_query`,
// `modifies_request_destination`) must delegate too so composition validation
// sees priority-overridden route dispatch and transformer instances.

fn presentation_digest_for_proxy(config: &GatewayConfig) -> Option<[u8; 32]> {
    PluginCache::new(config)
        .expect("plugin cache must build")
        .request_view(
            ferrum_edge::config::types::DEFAULT_NAMESPACE,
            "p1",
            ProxyProtocol::Http,
        )
        .response_presentation_policy_digest()
}

fn redaction_transformer_config(id: &str, value: &str, priority: Option<u16>) -> PluginConfig {
    let mut plugin = make_plugin_config_with_json(
        id,
        "response_transformer",
        json!({
            "rules": [{
                "operation": "update",
                "target": "header",
                "key": "x-account",
                "value": value,
            }],
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin.priority_override = priority;
    plugin
}

#[test]
fn priority_override_preserves_static_replay_provenance() {
    let baseline = presentation_digest_for_proxy(&make_config(
        vec![make_proxy("p1", "/api", vec!["rt"])],
        vec![redaction_transformer_config("rt", "kept", None)],
    ))
    .expect("a purely static presentation policy is provable");

    let overridden = presentation_digest_for_proxy(&make_config(
        vec![make_proxy("p1", "/api", vec!["rt"])],
        vec![redaction_transformer_config("rt", "kept", Some(4100))],
    ))
    .expect("a priority override does not make the policy unprovable");
    assert_eq!(
        baseline, overridden,
        "priority_override changes execution order only; the same rules must fold to the \
         same replay provenance"
    );

    let edited = presentation_digest_for_proxy(&make_config(
        vec![make_proxy("p1", "/api", vec!["rt"])],
        vec![redaction_transformer_config("rt", "REDACTED", Some(4100))],
    ))
    .expect("a priority override does not make the policy unprovable");
    assert_ne!(
        overridden, edited,
        "editing a priority-overridden transformer's rules must move the presentation digest, \
         or a dedup replay captured under the old rules would still be replayed"
    );
}

#[test]
fn priority_override_preserves_dynamic_replay_provenance() {
    let mut mcp = make_plugin_config_with_json(
        "mcp1",
        "mcp_gateway",
        json!({
            "enabled": true,
            "mode": "aggregate_router",
            "endpoint": {"path": "/mcp", "protocol_versions": ["2025-11-25"]},
            "servers": {
                "github": {
                    "upstream_url": "http://mcp-alpha:8080",
                    "namespace": "github",
                    "enabled": true,
                }
            },
        }),
        PluginScope::Proxy,
        Some("p1"),
    );
    mcp.priority_override = Some(2993);
    let config = make_config(vec![make_proxy("p1", "/api", vec!["mcp1"])], vec![mcp]);

    assert_eq!(
        presentation_digest_for_proxy(&config),
        None,
        "a priority-overridden mcp_gateway must still collapse the proxy's presentation policy \
         to unprovable; otherwise the runtime backstop for the dedup composition is defeated"
    );
}

// ---------------------------------------------------------------------------
// serverless_function terminate config lifecycle (issue #3292 acceptance)
//
// Whether a native gRPC request gets the framed unary terminate contract is
// decided entirely by this plugin config, so the acceptance evidence is that
// create / read / update / reload / delete all reach the resolved gRPC request
// view — not only first-start construction.
// ---------------------------------------------------------------------------

const SERVERLESS_GRPC_PROXY: &str = "grpc-terminate-proxy";

fn serverless_terminate_plugin_config(id: &str, mode: &str) -> PluginConfig {
    serverless_terminate_plugin_config_at(id, mode, "https://example.com/func")
}

fn serverless_terminate_plugin_config_at(id: &str, mode: &str, function_url: &str) -> PluginConfig {
    make_plugin_config_with_json(
        id,
        "serverless_function",
        json!({
            "provider": "azure_functions",
            "function_url": function_url,
            "mode": mode,
            "timeout_ms": 5000
        }),
        PluginScope::Proxy,
        Some(SERVERLESS_GRPC_PROXY),
    )
}

fn resolved_plugins(cache: &PluginCache, protocol: ProxyProtocol) -> Arc<Vec<Arc<dyn Plugin>>> {
    plugins_for_protocol_for_test(
        cache,
        &ferrum_edge::config::types::default_namespace(),
        SERVERLESS_GRPC_PROXY,
        protocol,
    )
}

fn resolved_plugin_names(cache: &PluginCache, protocol: ProxyProtocol) -> Vec<String> {
    resolved_plugins(cache, protocol)
        .iter()
        .map(|plugin| plugin.name().to_string())
        .collect()
}

/// The resolved `serverless_function` instance for the gRPC request view, or
/// `None` when the config no longer publishes one.
fn resolved_serverless_instance(cache: &PluginCache) -> Option<Arc<dyn Plugin>> {
    resolved_plugins(cache, ProxyProtocol::Grpc)
        .iter()
        .find(|plugin| plugin.name() == "serverless_function")
        .cloned()
}

#[test]
fn test_serverless_terminate_grpc_config_lifecycle_create_update_reload_delete() {
    let proxy = || make_proxy(SERVERLESS_GRPC_PROXY, "/rpc", vec!["sls-terminate"]);

    // Create.
    let created = make_config(
        vec![proxy()],
        vec![serverless_terminate_plugin_config(
            "sls-terminate",
            "terminate",
        )],
    );
    let cache = PluginCache::new(&created).expect("terminate config builds");

    // Read: resolved for native gRPC and for HTTP, matching the documented
    // HTTP_GRPC_PROTOCOLS matrix row.
    assert!(
        resolved_plugin_names(&cache, ProxyProtocol::Grpc)
            .contains(&"serverless_function".to_string()),
        "terminate-mode serverless_function must resolve for native gRPC requests"
    );
    assert!(
        resolved_plugin_names(&cache, ProxyProtocol::Http)
            .contains(&"serverless_function".to_string())
    );

    // Read the published INSTANCE, not just the name. These are production
    // `Plugin` predicates the runtime reads, and they are mode/config-derived —
    // so they witness which instance the cache actually resolves without adding
    // any introspection surface that exists only for this test.
    let created_instance = resolved_serverless_instance(&cache).expect("terminate instance");
    assert!(
        created_instance.requires_prior_request_deduplication(),
        "terminate mode must be the published behavior"
    );
    assert!(!created_instance.modifies_request_headers());
    assert!(created_instance.dispatches_finalized_request_egress());
    assert_eq!(
        created_instance.warmup_hostnames(),
        vec!["example.com".to_string()]
    );
    drop(created_instance);

    // Update + reload: flipping the mode AND the function URL republishes in
    // place. Asserting only that *a* plugin named `serverless_function` is still
    // resolved would pass even if the rebuild retained the old instance, so the
    // assertions below are on the updated behavior and config.
    let updated = make_config(
        vec![proxy()],
        vec![serverless_terminate_plugin_config_at(
            "sls-terminate",
            "pre_proxy",
            "https://updated.example.net/func",
        )],
    );
    cache.rebuild(&updated).expect("pre_proxy config reloads");
    let updated_instance =
        resolved_serverless_instance(&cache).expect("updated instance stays resolved for gRPC");
    assert!(
        !updated_instance.requires_prior_request_deduplication(),
        "the updated pre_proxy instance must be the one published, not the retained terminate one"
    );
    assert!(
        updated_instance.modifies_request_headers(),
        "pre_proxy mode must advertise its finalized backend-header overlay to replay/cache ordering admission"
    );
    assert!(!updated_instance.deferred_before_proxy_may_change_routing_headers());
    assert!(updated_instance.dispatches_finalized_request_egress());
    assert_eq!(
        updated_instance.warmup_hostnames(),
        vec!["updated.example.net".to_string()],
        "the rebuilt instance must carry the updated function_url, not the created one"
    );
    drop(updated_instance);

    // An invalid mode is fail-closed at reload rather than silently accepted or
    // partially published.
    let invalid = make_config(
        vec![proxy()],
        vec![serverless_terminate_plugin_config(
            "sls-terminate",
            "shortcircuit",
        )],
    );
    let error = cache
        .rebuild(&invalid)
        .expect_err("an unknown serverless_function mode must reject reload");
    assert!(error.contains("mode"), "unexpected reload error: {error}");
    let after_failed_reload =
        resolved_serverless_instance(&cache).expect("live instance survives a refused reload");
    assert!(
        !after_failed_reload.requires_prior_request_deduplication()
            && after_failed_reload.warmup_hostnames() == vec!["updated.example.net".to_string()],
        "a refused reload must leave the last accepted instance published, not partially apply"
    );
    drop(after_failed_reload);

    // Delete.
    let deleted = make_config(
        vec![make_proxy(SERVERLESS_GRPC_PROXY, "/rpc", vec![])],
        vec![],
    );
    cache
        .rebuild(&deleted)
        .expect("cache reloads without the plugin");
    assert!(
        !resolved_plugin_names(&cache, ProxyProtocol::Grpc)
            .contains(&"serverless_function".to_string()),
        "deleting the plugin config must remove it from the resolved gRPC view"
    );
}

#[test]
fn ai_response_guard_descriptor_preload_scopes_and_lifecycle() {
    use ferrum_edge::_test_support::ai_response_guard_descriptor_preload_required_for_test;

    let descriptor = format!(
        "{}/tests/fixtures/test_validator.bin",
        env!("CARGO_MANIFEST_DIR")
    );
    let guard_config = json!({
        "pii_patterns": ["email"],
        "grpc": {
            "descriptor_path": descriptor,
            "methods": {
                "/test.Greeter/SayHello": {"response_type": "test.HelloResponse"}
            }
        }
    });

    let ns = ferrum_edge::config::types::default_namespace();
    let p1 = NamespacedResourceId::new(&ns, "p1");
    let p2 = NamespacedResourceId::new(&ns, "p2");

    // Global scope: only when globals rebuild.
    let global = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "g1",
            "ai_response_guard",
            guard_config.clone(),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&global).expect("global guard cache");
    assert!(ai_response_guard_descriptor_preload_required_for_test(
        &cache,
        &global,
        &HashSet::new(),
        true
    ));
    assert!(!ai_response_guard_descriptor_preload_required_for_test(
        &cache,
        &global,
        &HashSet::from([p1.clone()]),
        false
    ));

    // Proxy scope: only when that proxy rebuilds and is attached.
    let proxy_scoped = make_config(
        vec![
            make_proxy("p1", "/api", vec!["g1"]),
            make_proxy("p2", "/other", vec![]),
        ],
        vec![make_plugin_config_with_json(
            "g1",
            "ai_response_guard",
            guard_config.clone(),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&proxy_scoped).expect("proxy guard cache");
    assert!(ai_response_guard_descriptor_preload_required_for_test(
        &cache,
        &proxy_scoped,
        &HashSet::from([p1.clone()]),
        false
    ));
    assert!(!ai_response_guard_descriptor_preload_required_for_test(
        &cache,
        &proxy_scoped,
        &HashSet::from([p2.clone()]),
        false
    ));

    // Proxy-group scope: active when any attached proxy in the group rebuilds.
    let mut group_plugin = make_plugin_config_with_json(
        "g1",
        "ai_response_guard",
        guard_config.clone(),
        PluginScope::ProxyGroup,
        None,
    );
    let group = make_config(
        vec![
            make_proxy("p1", "/api", vec!["g1"]),
            make_proxy("p2", "/other", vec![]),
        ],
        vec![group_plugin.clone()],
    );
    let cache = PluginCache::new(&group).expect("group guard cache");
    assert!(ai_response_guard_descriptor_preload_required_for_test(
        &cache,
        &group,
        &HashSet::from([p1.clone()]),
        false
    ));
    assert!(!ai_response_guard_descriptor_preload_required_for_test(
        &cache,
        &group,
        &HashSet::from([p2.clone()]),
        false
    ));

    // Disabled / inactive configs do not require preload.
    group_plugin.enabled = false;
    let disabled = make_config(
        vec![make_proxy("p1", "/api", vec!["g1"])],
        vec![group_plugin],
    );
    let cache = PluginCache::new(&disabled).expect("disabled guard is ignored");
    assert!(!ai_response_guard_descriptor_preload_required_for_test(
        &cache,
        &disabled,
        &HashSet::from([p1.clone()]),
        true
    ));

    let no_grpc = make_config(
        vec![make_proxy("p1", "/api", vec!["g1"])],
        vec![make_plugin_config_with_json(
            "g1",
            "ai_response_guard",
            json!({"pii_patterns": ["email"]}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&no_grpc).expect("http-only guard");
    assert!(!ai_response_guard_descriptor_preload_required_for_test(
        &cache,
        &no_grpc,
        &HashSet::from([p1.clone()]),
        true
    ));

    // Deletion / empty rebuild scope: no preload.
    let empty = make_config(vec![make_proxy("p1", "/api", vec![])], vec![]);
    let cache = PluginCache::new(&empty).expect("empty cache");
    assert!(!ai_response_guard_descriptor_preload_required_for_test(
        &cache,
        &empty,
        &HashSet::from([p1]),
        true
    ));
}

#[test]
fn test_transaction_debugger_body_capture_reload_flips_buffering_requirements() {
    // Issue #3316: bounded body capture is an opt-in that must take effect on
    // reload — including when it is turned back off — and must never claim
    // buffering while it is disabled.
    let disabled = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "debug-1",
            "transaction_debugger",
            json!({}),
            PluginScope::Global,
            None,
        )],
    );
    let cache = PluginCache::new(&disabled).expect("default transaction_debugger cache");
    assert!(!cache.requires_request_body_buffering("ferrum", "p1"));
    assert!(!cache.requires_response_body_buffering("ferrum", "p1"));

    let enabled = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "debug-1",
            "transaction_debugger",
            json!({
                "log_request_body": true,
                "log_response_body": true,
                "max_request_body_bytes": 256,
                "max_response_body_bytes": 256,
            }),
            PluginScope::Global,
            None,
        )],
    );
    cache
        .rebuild(&enabled)
        .expect("enabling bounded body capture must reload");
    assert!(cache.requires_request_body_buffering("ferrum", "p1"));
    assert!(cache.requires_response_body_buffering("ferrum", "p1"));

    // An out-of-range budget is rejected outright by plugin-config validation,
    // so admin admission and file-mode startup never accept it.
    let invalid_config = json!({"log_request_body": true, "max_request_body_bytes": 1_000_000});
    let validation =
        ferrum_edge::plugins::validate_plugin_config("transaction_debugger", &invalid_config);
    let error = validation.expect_err("an out-of-range capture budget must fail validation");
    assert!(error.contains("max_request_body_bytes"), "got: {error}");

    // `transaction_debugger` is an optional observability plugin
    // (`PluginFailurePolicy::OptionalFailOpen`), so a generation that still
    // carries the rejected config omits the instance rather than publishing a
    // capture with an unvalidated budget: the reload succeeds and the proxy
    // stops claiming body buffering.
    let invalid = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![make_plugin_config_with_json(
            "debug-1",
            "transaction_debugger",
            invalid_config.clone(),
            PluginScope::Global,
            None,
        )],
    );
    cache
        .rebuild(&invalid)
        .expect("an omitted optional plugin still publishes a generation");
    assert!(
        !cache.requires_request_body_buffering("ferrum", "p1"),
        "a fail-open omission must never leave buffering claimed"
    );
    assert!(!cache.requires_response_body_buffering("ferrum", "p1"));

    // Re-enable so the disable step below is a real transition.
    cache
        .rebuild(&enabled)
        .expect("re-enabling bounded body capture must reload");
    assert!(cache.requires_request_body_buffering("ferrum", "p1"));

    cache
        .rebuild(&disabled)
        .expect("disabling bounded body capture must reload");
    assert!(!cache.requires_request_body_buffering("ferrum", "p1"));
    assert!(!cache.requires_response_body_buffering("ferrum", "p1"));
}

// ---------------------------------------------------------------------------
// NodeWaypoint transparent-capture destination-authz readiness (issue #3287).
//
// The captured-connection path must never scan `config.plugin_configs` or the
// built plugin chain to decide whether mesh-managed destination L4 authz can be
// enforced. The plugin cache precomputes one generation-level bit at
// construction/reload; these tests pin exactly what that bit means.
// ---------------------------------------------------------------------------

/// The reserved config id the mesh runtime injects for its managed, slice-fed
/// authz instance. Operator-authored rows can never carry it.
const MANAGED_MESH_AUTHZ_ID: &str = ferrum_edge::modes::mesh::MESH_AUTHZ_PLUGIN_ID;

fn mesh_authz_plugin_config(id: &str, scope: PluginScope, enabled: bool) -> PluginConfig {
    let proxy_id = if scope == PluginScope::Global {
        None
    } else {
        Some("p1")
    };
    let mut plugin = make_plugin_config_with_json(id, "mesh_authz", json!({}), scope, proxy_id);
    plugin.enabled = enabled;
    plugin
}

fn node_waypoint_authz_ready(plugin_configs: Vec<PluginConfig>) -> bool {
    let config = make_config(Vec::new(), plugin_configs);
    let cache = PluginCache::new(&config).expect("mesh_authz plugin cache builds");
    ferrum_edge::_test_support::node_waypoint_destination_authz_ready_for_test(&cache)
}

fn ready_from_counts(managed: bool, configured: usize, built: usize) -> bool {
    ferrum_edge::_test_support::node_waypoint_destination_authz_ready_from_counts_for_test(
        managed, configured, built,
    )
}

#[test]
fn managed_mesh_authz_plus_prebuilt_tcp_chain_is_destination_authz_ready() {
    let plugin = mesh_authz_plugin_config(MANAGED_MESH_AUTHZ_ID, PluginScope::Global, true);
    let config = make_config(Vec::new(), vec![plugin]);
    let cache = PluginCache::new(&config).expect("mesh_authz plugin cache builds");

    // The bit is only meaningful because the managed instance really is in the
    // prebuilt GLOBAL TCP chain — the chain the dynamically synthesized capture
    // relay resolves, since that proxy is never in `config.proxies`.
    let tcp_chain = plugins_for_protocol_for_test(
        &cache,
        "ferrum",
        "__mesh_inbound_tcp_relay_synthesized__",
        ProxyProtocol::Tcp,
    );
    assert!(
        tcp_chain.iter().any(|p| p.name() == "mesh_authz"),
        "the managed mesh_authz runtime policy must be in the global TCP fallback chain"
    );
    assert!(
        ferrum_edge::_test_support::node_waypoint_destination_authz_ready_for_test(&cache),
        "an enabled managed __mesh_authz whose policy is in the global TCP chain is ready"
    );
}

#[test]
fn operator_only_mesh_authz_is_not_destination_authz_ready() {
    // An operator global mesh_authz is not the mesh-managed, slice-fed capture
    // enforcement instance, so it must never satisfy the managed requirement.
    let operator = mesh_authz_plugin_config("operator-mesh-authz", PluginScope::Global, true);
    assert!(!node_waypoint_authz_ready(vec![operator]));
}

#[test]
fn disabled_managed_mesh_authz_is_not_destination_authz_ready() {
    let disabled = mesh_authz_plugin_config(MANAGED_MESH_AUTHZ_ID, PluginScope::Global, false);
    assert!(!node_waypoint_authz_ready(vec![disabled]));
}

#[test]
fn proxy_scoped_managed_mesh_authz_id_is_not_destination_authz_ready() {
    // Only a GLOBAL row lands in the global TCP fallback chain the synthesized
    // relay resolves; a proxy-scoped row carrying the reserved id does not.
    let scoped = mesh_authz_plugin_config(MANAGED_MESH_AUTHZ_ID, PluginScope::Proxy, true);
    assert!(!node_waypoint_authz_ready(vec![scoped]));
}

#[test]
fn reserved_id_on_a_different_plugin_is_not_destination_authz_ready() {
    // The reserved id alone proves nothing: readiness requires the exact
    // (id, plugin_name) pair the mesh runtime injects.
    let impostor = make_plugin_config_with_json(
        MANAGED_MESH_AUTHZ_ID,
        "ip_restriction",
        json!({ "allow": ["10.0.0.0/8"] }),
        PluginScope::Global,
        None,
    );
    assert!(!node_waypoint_authz_ready(vec![impostor]));
}

#[test]
fn no_mesh_authz_at_all_is_not_destination_authz_ready() {
    assert!(!node_waypoint_authz_ready(Vec::new()));
}

#[test]
fn managed_and_operator_mesh_authz_together_stay_destination_authz_ready() {
    // Both rows build and both survive the TCP protocol filter, so the managed
    // instance is still provably present.
    let managed = mesh_authz_plugin_config(MANAGED_MESH_AUTHZ_ID, PluginScope::Global, true);
    let operator = mesh_authz_plugin_config("operator-mesh-authz", PluginScope::Global, true);
    assert!(node_waypoint_authz_ready(vec![managed, operator]));
}

#[test]
fn managed_config_without_its_runtime_policy_in_the_tcp_chain_is_not_ready() {
    // Managed row configured, but nothing named `mesh_authz` reached the
    // prebuilt global TCP chain: fail closed.
    assert!(!ready_from_counts(true, 1, 0));
    // Managed plus operator rows configured but only one instance reached the
    // chain: which one survived is unknowable from trait objects, so this fails
    // closed rather than assuming the managed one did.
    assert!(!ready_from_counts(true, 2, 1));
    // Every configured row is accounted for in the chain, so the managed
    // instance is necessarily among them.
    assert!(ready_from_counts(true, 1, 1));
    assert!(ready_from_counts(true, 2, 2));
    // An unexpected extra runtime instance also invalidates the exact
    // config-to-chain proof and must fail closed.
    assert!(!ready_from_counts(true, 1, 2));
    // No managed row: an operator instance in the chain never satisfies it.
    assert!(!ready_from_counts(false, 1, 1));
    assert!(!ready_from_counts(true, 0, 0));
}

// === Route body-size ceiling fold (GHSA-xrfj-852f-645j) ===

fn size_limit_plugin(
    id: &str,
    plugin_name: &str,
    max_bytes: u64,
    scope: PluginScope,
    proxy_id: Option<&str>,
) -> PluginConfig {
    make_plugin_config_with_json(
        id,
        plugin_name,
        json!({"max_bytes": max_bytes}),
        scope,
        proxy_id,
    )
}

/// The precomputed ceiling is what every streaming adapter and buffered
/// collector reads; without it the route limit only ever reached a body hook
/// that an unbuffered upload never executes.
#[test]
fn request_view_publishes_the_configured_route_request_ceiling() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["rsl"])],
        vec![size_limit_plugin(
            "rsl",
            "request_size_limiting",
            1024,
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).expect("request size cache");
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert_eq!(view.enforced_request_body_limit(), Some(1024));
    assert_eq!(view.enforced_response_body_limit(), None);
}

#[test]
fn request_view_publishes_the_configured_route_response_ceiling() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["resl"])],
        vec![size_limit_plugin(
            "resl",
            "response_size_limiting",
            2048,
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let cache = PluginCache::new(&config).expect("response size cache");
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert_eq!(view.enforced_response_body_limit(), Some(2048));
    assert_eq!(view.enforced_request_body_limit(), None);
}

/// Multiple instances on one proxy compose to their MINIMUM. A looser sibling
/// must never relax the strictest active bound.
#[test]
fn multiple_size_limiting_instances_compose_to_the_minimum() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["loose", "strict"])],
        vec![
            size_limit_plugin(
                "loose",
                "request_size_limiting",
                8192,
                PluginScope::Proxy,
                Some("p1"),
            ),
            size_limit_plugin(
                "strict",
                "request_size_limiting",
                512,
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("two-instance cache");
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert_eq!(view.enforced_request_body_limit(), Some(512));
}

/// A global instance and a proxy-scoped instance of DIFFERENT size plugins both
/// contribute; the request and response ceilings are tracked independently.
#[test]
fn global_and_proxy_scoped_size_ceilings_are_tracked_per_direction() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["resl"])],
        vec![
            size_limit_plugin(
                "global-rsl",
                "request_size_limiting",
                4096,
                PluginScope::Global,
                None,
            ),
            size_limit_plugin(
                "resl",
                "response_size_limiting",
                256,
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("mixed-scope cache");
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert_eq!(view.enforced_request_body_limit(), Some(4096));
    assert_eq!(view.enforced_response_body_limit(), Some(256));
}

/// Unlike ordinary replaceable plugin configuration, same-name global and
/// scoped size policies are conjunctive. Both instances must survive the merge
/// and the precomputed ceiling must keep the stricter bound in each direction.
#[test]
fn same_name_global_and_scoped_size_limiters_compose_to_the_minimum() {
    let config = make_config(
        vec![make_proxy(
            "p1",
            "/api",
            vec!["scoped-request", "scoped-response"],
        )],
        vec![
            size_limit_plugin(
                "global-request",
                "request_size_limiting",
                512,
                PluginScope::Global,
                None,
            ),
            size_limit_plugin(
                "scoped-request",
                "request_size_limiting",
                8192,
                PluginScope::Proxy,
                Some("p1"),
            ),
            size_limit_plugin(
                "global-response",
                "response_size_limiting",
                8192,
                PluginScope::Global,
                None,
            ),
            size_limit_plugin(
                "scoped-response",
                "response_size_limiting",
                512,
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("same-name mixed-scope cache");
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert_eq!(view.enforced_request_body_limit(), Some(512));
    assert_eq!(view.enforced_response_body_limit(), Some(512));
    assert_eq!(
        view.plugins()
            .iter()
            .filter(|plugin| plugin.name() == "request_size_limiting")
            .count(),
        2,
        "global and scoped request limiters must both remain active"
    );
    assert_eq!(
        view.plugins()
            .iter()
            .filter(|plugin| plugin.name() == "response_size_limiting")
            .count(),
        2,
        "global and scoped response limiters must both remain active"
    );
}

/// Both size plugins are `HTTP_GRPC_PROTOCOLS`, so the ceiling is published to
/// the gRPC protocol view too — that view is what the native and streaming gRPC
/// dispatch paths bound themselves with.
#[test]
fn size_ceilings_are_published_to_the_grpc_protocol_view() {
    let config = make_config(
        vec![make_proxy("p1", "/api", vec!["rsl", "resl"])],
        vec![
            size_limit_plugin(
                "rsl",
                "request_size_limiting",
                1024,
                PluginScope::Proxy,
                Some("p1"),
            ),
            size_limit_plugin(
                "resl",
                "response_size_limiting",
                2048,
                PluginScope::Proxy,
                Some("p1"),
            ),
        ],
    );
    let cache = PluginCache::new(&config).expect("grpc view cache");

    for protocol in [ProxyProtocol::Http, ProxyProtocol::Grpc] {
        let view = cache.request_view("ferrum", "p1", protocol);
        assert_eq!(
            view.enforced_request_body_limit(),
            Some(1024),
            "{protocol:?} must inherit the route request ceiling"
        );
        assert_eq!(
            view.enforced_response_body_limit(),
            Some(2048),
            "{protocol:?} must inherit the route response ceiling"
        );
    }
}

/// A proxy with no size-limiting plugin publishes no ceiling, so every dispatch
/// path keeps using the operator's global knob exactly as before the fix.
#[test]
fn proxy_without_size_limiting_publishes_no_ceiling() {
    let config = make_config(vec![make_proxy("p1", "/api", vec![])], vec![]);
    let cache = PluginCache::new(&config).expect("plain cache");
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert_eq!(view.enforced_request_body_limit(), None);
    assert_eq!(view.enforced_response_body_limit(), None);
}

/// A disabled instance contributes nothing rather than publishing a ceiling.
#[test]
fn disabled_size_limiting_instance_publishes_no_ceiling() {
    let mut plugin = size_limit_plugin(
        "rsl",
        "request_size_limiting",
        1024,
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin.enabled = false;
    let config = make_config(vec![make_proxy("p1", "/api", vec!["rsl"])], vec![plugin]);
    let cache = PluginCache::new(&config).expect("disabled-instance cache");
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);

    assert_eq!(view.enforced_request_body_limit(), None);
}

#[test]
#[serial_test::serial(prometheus_global_registry)]
fn candidate_and_runtime_reject_every_runtime_composition_rule() {
    let scoped = |id, name| make_plugin_config(id, name, PluginScope::Proxy, Some("p1"), true);
    let pair = |name| vec![scoped("a", name), scoped("b", name)];
    let interleaved = |name: &str| {
        let config = if name == "cors" {
            json!({"allowed_origins": ["*"]})
        } else {
            json!({"rules": [{"match": {"methods": ["GET"]},
                "destination": {"upstream_id": "target"}}], "reject_unmatched": true})
        };
        let mut a =
            make_plugin_config_with_json("a", name, config.clone(), PluginScope::Proxy, Some("p1"));
        let mut b = make_plugin_config_with_json("b", name, config, PluginScope::Proxy, Some("p1"));
        a.priority_override = Some(100);
        b.priority_override = Some(200);
        let mut middle = scoped("middle", "ip_restriction");
        middle.priority_override = Some(150);
        vec![a, middle, b]
    };
    let budget = vec![
        make_plugin_config_with_json(
            "a",
            "workload_metrics",
            workload_metrics_family_set_overrides("REQUEST_COUNT", 62),
            PluginScope::Proxy,
            Some("p1"),
        ),
        make_plugin_config_with_json(
            "b",
            "workload_metrics",
            workload_metrics_family_set_overrides("REQUEST_DURATION", 62),
            PluginScope::Proxy,
            Some("p1"),
        ),
    ];
    let cases = [
        (
            "exclusive load testing",
            pair("load_testing"),
            "at most one effective instance",
        ),
        (
            "exclusive chargeback",
            pair("api_chargeback"),
            "at most one effective instance",
        ),
        (
            "CORS contiguity",
            interleaved("cors"),
            "cors instances must remain contiguous",
        ),
        (
            "mesh contiguity",
            interleaved("mesh_route_dispatch"),
            "mesh_route_dispatch instances must remain contiguous",
        ),
        (
            "metric budget",
            budget,
            "exceed 16384 encoded bytes across surviving families",
        ),
        (
            "prometheus owner",
            vec![scoped("a", "prometheus_metrics")],
            "must have scope `global`",
        ),
        (
            "BPF owner",
            vec![scoped("a", "__mesh_bpf_metrics")],
            "must have scope `global`",
        ),
    ];
    for (case, configs, diagnostic) in cases {
        let ids = configs.iter().map(|pc| pc.id.as_str()).collect();
        let config = make_config(vec![make_proxy("p1", "/api", ids)], configs);
        let admission =
            validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
                .expect_err(case);
        assert!(admission.contains(diagnostic), "{case}: {admission}");
        let full = PluginCache::new(&config).err().expect(case);
        assert!(full.contains(diagnostic), "{case}: {full}");

        let baseline = make_config(vec![make_proxy("p1", "/api", vec![])], vec![]);
        let cache = PluginCache::new(&baseline).unwrap();
        let before = cache.get_plugins("ferrum", "p1");
        let changed = HashSet::from([NamespacedResourceId::new("ferrum", "p1")]);
        let incremental = cache
            .apply_delta(&config, &changed, &[], true)
            .expect_err(case);
        assert!(incremental.contains(diagnostic), "{case}: {incremental}");
        assert!(
            Arc::ptr_eq(&before, &cache.get_plugins("ferrum", "p1")),
            "{case}: rejected incremental candidate replaced the published chain"
        );
    }
}

#[test]
fn candidate_ordering_matches_runtime_for_ties_scopes_and_stream_only_interlopers() {
    // Equal priorities break ties by plugin name (issue #6614), so an
    // equal-priority HTTP interloper sorts after both `cors` instances and can
    // no longer split them, whatever the config or association order. A
    // distinct middle priority still splits them, and only an HTTP interloper
    // makes that an error. Admission and runtime must agree in every scope and
    // under both input orders.
    for (middle_name, middle_priority, expect_ok) in [
        ("ip_restriction", 100, true),
        ("ws_rate_limiting", 100, true),
        ("ip_restriction", 150, false),
        ("ws_rate_limiting", 150, true),
    ] {
        let last_priority = if middle_priority == 100 { 100 } else { 200 };
        let mut first = cors_config("a", &["GET"], &["X-Test"], Some(100), None);
        let mut last = cors_config("b", &["GET"], &["X-Test"], Some(last_priority), None);
        let mut middle = make_plugin_config_with_priority(
            "middle",
            middle_name,
            PluginScope::Proxy,
            Some("p1"),
            true,
            Some(middle_priority),
            None,
        );
        for scope in [
            PluginScope::Proxy,
            PluginScope::ProxyGroup,
            PluginScope::Global,
        ] {
            for pc in [&mut first, &mut middle, &mut last] {
                pc.scope = scope.clone();
                pc.proxy_id = (scope == PluginScope::Proxy).then(|| "p1".to_string());
            }
            for reversed in [false, true] {
                let mut associations = vec!["a", "middle", "b"];
                let mut plugin_configs = vec![first.clone(), middle.clone(), last.clone()];
                if reversed {
                    associations.reverse();
                    plugin_configs.reverse();
                }
                let config =
                    make_config(vec![make_proxy("p1", "/api", associations)], plugin_configs);
                let label =
                    format!("{middle_name}@{middle_priority}/{scope:?}/reversed={reversed}");
                let admission = validate_plugin_composition_candidate_with_real_ip_header_for_test(
                    &config, None,
                );
                let runtime = PluginCache::new(&config);
                assert_eq!(admission.is_ok(), expect_ok, "{label}: {admission:?}");
                assert_eq!(runtime.is_ok(), admission.is_ok(), "{label}");
            }
        }
    }
}

#[test]
fn candidate_topology_does_not_open_node_local_geo_database() {
    let mut geo = make_plugin_config_with_priority(
        "geo",
        "geo_restriction",
        PluginScope::Proxy,
        Some("p1"),
        true,
        Some(150),
        None,
    );
    for triggered in [false, true] {
        geo.trigger = triggered.then(|| {
            serde_json::from_value(json!({
                "when": {"match": {"method": ["GET"]}}
            }))
            .unwrap()
        });
        let config = make_config(
            vec![make_proxy("p1", "/api", vec!["geo"])],
            vec![geo.clone()],
        );
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
            .expect("CP admission must not open the deliberately absent MMDB");
        let config = make_config(
            vec![make_proxy("p1", "/api", vec!["a", "geo", "b"])],
            vec![
                cors_config("a", &["GET"], &["X-Test"], Some(100), None),
                geo.clone(),
                cors_config("b", &["GET"], &["X-Test"], Some(200), None),
            ],
        );
        let error =
            validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None)
                .expect_err("the pure geo view must still participate in ordering");
        assert!(
            error.contains("cors instances must remain contiguous"),
            "{error}"
        );
    }
}

// ── Deterministic equal-priority ordering (issue #6614) ─────────────────────

fn update_header_transformer(
    id: &str,
    value: &str,
    scope: PluginScope,
    proxy_id: Option<&str>,
) -> PluginConfig {
    make_plugin_config_with_json(
        id,
        "request_transformer",
        json!({"rules": [{
            "operation": "update",
            "target": "header",
            "key": "x-order",
            "value": value
        }]}),
        scope,
        proxy_id,
    )
}

fn chain_names(cache: &PluginCache, proxy_id: &str) -> Vec<String> {
    cache
        .get_plugins("ferrum", proxy_id)
        .iter()
        .map(|plugin| plugin.name().to_string())
        .collect()
}

async fn final_order_header(cache: &PluginCache, proxy_id: &str) -> Option<String> {
    let plugins = cache.get_plugins_for_protocol("ferrum", proxy_id, ProxyProtocol::Http);
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api".to_string(),
    );
    let mut headers = HashMap::new();
    for plugin in plugins.iter() {
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
    }
    headers.get("x-order").cloned()
}

#[test]
fn equal_priority_plugins_order_by_name_regardless_of_config_order() {
    let mut size_limit = make_plugin_config(
        "a-size",
        "response_size_limiting",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    size_limit.priority_override = Some(500);
    let mut ip_filter = make_plugin_config(
        "z-ip",
        "ip_restriction",
        PluginScope::Proxy,
        Some("p1"),
        true,
    );
    ip_filter.priority_override = Some(500);

    let forward = make_config(
        vec![make_proxy("p1", "/api", vec!["a-size", "z-ip"])],
        vec![size_limit.clone(), ip_filter.clone()],
    );
    let reversed = make_config(
        vec![make_proxy("p1", "/api", vec!["z-ip", "a-size"])],
        vec![ip_filter, size_limit],
    );

    let forward_names = chain_names(&PluginCache::new(&forward).unwrap(), "p1");
    let reversed_names = chain_names(&PluginCache::new(&reversed).unwrap(), "p1");
    assert_eq!(
        forward_names,
        vec!["ip_restriction", "response_size_limiting"]
    );
    assert_eq!(
        forward_names, reversed_names,
        "config row order must not reorder equal-priority plugins"
    );
}

#[tokio::test]
async fn same_plugin_instances_order_by_config_id_regardless_of_row_order() {
    let a = update_header_transformer("rt-a", "a", PluginScope::Proxy, Some("p1"));
    let b = update_header_transformer("rt-b", "b", PluginScope::Proxy, Some("p1"));

    let forward = make_config(
        vec![make_proxy("p1", "/api", vec!["rt-a", "rt-b"])],
        vec![a.clone(), b.clone()],
    );
    let reversed = make_config(
        vec![make_proxy("p1", "/api", vec!["rt-b", "rt-a"])],
        vec![b, a],
    );

    // `update` is last-writer-wins, so the surviving value names the instance
    // that ran last: ascending id order puts `rt-b` after `rt-a`.
    let forward_cache = PluginCache::new(&forward).unwrap();
    assert_eq!(
        final_order_header(&forward_cache, "p1").await.as_deref(),
        Some("b")
    );
    let reversed_cache = PluginCache::new(&reversed).unwrap();
    assert_eq!(
        final_order_header(&reversed_cache, "p1").await.as_deref(),
        Some("b")
    );

    // A reload that only reorders rows keeps the same chain order.
    forward_cache.rebuild(&reversed).unwrap();
    assert_eq!(
        final_order_header(&forward_cache, "p1").await.as_deref(),
        Some("b")
    );
}

#[tokio::test]
async fn proxy_group_instances_order_by_config_id_regardless_of_association_order() {
    let a = update_header_transformer("pg-a", "a", PluginScope::ProxyGroup, None);
    let b = update_header_transformer("pg-b", "b", PluginScope::ProxyGroup, None);

    let forward = make_config(
        vec![make_proxy("p1", "/api", vec!["pg-a", "pg-b"])],
        vec![a.clone(), b.clone()],
    );
    let reversed = make_config(
        vec![make_proxy("p1", "/api", vec!["pg-b", "pg-a"])],
        vec![b, a],
    );

    let forward_cache = PluginCache::new(&forward).unwrap();
    let reversed_cache = PluginCache::new(&reversed).unwrap();
    assert_eq!(
        final_order_header(&forward_cache, "p1").await.as_deref(),
        Some("b")
    );
    assert_eq!(
        final_order_header(&reversed_cache, "p1").await.as_deref(),
        Some("b")
    );
}

// ---- PluginInstanceWrapper forwards every capability predicate (#6606) ----

/// Build a single-plugin HTTP proxy whose instance carries a `priority_override`,
/// so the cache publishes it inside `PluginInstanceWrapper`, and return that
/// published instance.
fn wrapped_http_instance(plugin_name: &str, config: serde_json::Value) -> Arc<dyn Plugin> {
    let mut plugin = make_plugin_config_with_json(
        "wrapped",
        plugin_name,
        config,
        PluginScope::Proxy,
        Some("p1"),
    );
    plugin.priority_override = Some(4321);
    let cache = PluginCache::new(&make_config(
        vec![make_proxy("p1", "/api", vec!["wrapped"])],
        vec![plugin],
    ))
    .unwrap_or_else(|error| panic!("{plugin_name} with priority_override must admit: {error}"));
    let plugins = cache.get_plugins_for_protocol("ferrum", "p1", ProxyProtocol::Http);
    let instance = plugins
        .iter()
        .find(|plugin| plugin.name() == plugin_name)
        .unwrap_or_else(|| panic!("{plugin_name} must be published"))
        .clone();
    assert_eq!(
        instance.priority(),
        4321,
        "the published {plugin_name} instance must be the priority-override wrapper"
    );
    instance
}

#[test]
fn wrapped_mtls_auth_still_declares_an_authenticated_stream_principal() {
    let instance = wrapped_http_instance("mtls_auth", json!({"cert_field": "subject_cn"}));
    assert!(
        instance.admits_authenticated_stream_principal(),
        "a priority-overridden mtls_auth must keep its stream-principal declaration"
    );
    assert!(
        !ferrum_edge::_test_support::ktls_handoff_eligible_for_test(
            true,
            false,
            false,
            std::slice::from_ref(&instance),
        ),
        "a wrapped mtls_auth must keep the listener off the kTLS handoff"
    );
}

#[test]
fn wrapped_cors_keeps_its_strict_origin_policy_declaration() {
    let instance = wrapped_http_instance(
        "cors",
        json!({"allowed_origins": ["https://trusted.example"]}),
    );
    assert!(instance.cors_uses_strict_origin_policy());
}

#[test]
fn wrapped_response_caching_keeps_its_origin_response_declaration() {
    let instance = wrapped_http_instance("response_caching", json!({"ttl_seconds": 60}));
    assert!(instance.rejects_with_origin_response());
}

/// Names of the methods declared directly inside the first `{ ... }` block
/// that follows `header` in `source` (a trait or an `impl` block).
fn block_method_names(source: &str, header: &str) -> std::collections::BTreeSet<String> {
    let start = source
        .find(header)
        .unwrap_or_else(|| panic!("{header} must exist"));
    let body_start = start + header.len();
    let end = source[body_start..]
        .find("\n}\n")
        .map(|offset| body_start + offset)
        .unwrap_or_else(|| panic!("{header} block must terminate"));
    source[body_start..end]
        .lines()
        .filter_map(|line| {
            let rest = line
                .strip_prefix("    async fn ")
                .or_else(|| line.strip_prefix("    fn "))?;
            let name: String = rest
                .chars()
                .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

/// Every `Plugin` trait method must be overridden by `PluginInstanceWrapper`.
/// A missing forward silently resolves to the trait default for any instance
/// carrying a `priority_override` or trigger, which is how #6606 dropped
/// `admits_authenticated_stream_principal` and two CORS/diagnostic predicates.
#[test]
fn plugin_instance_wrapper_forwards_every_plugin_trait_method() {
    let trait_methods = block_method_names(
        include_str!("../../../src/plugins/mod.rs"),
        "pub trait Plugin: Any + Send + Sync {",
    );
    let wrapper_methods = block_method_names(
        include_str!("../../../src/plugin_cache.rs"),
        "impl Plugin for PluginInstanceWrapper {",
    );
    assert!(
        trait_methods.len() > 100 && wrapper_methods.len() > 100,
        "source scan must find the Plugin trait and the wrapper impl \
         (trait={}, wrapper={})",
        trait_methods.len(),
        wrapper_methods.len()
    );
    // The wrapper is deliberately NOT the deferred-CORS marker; see the
    // `PluginInstanceWrapper` docs in src/plugin_cache.rs.
    const DELIBERATELY_NOT_FORWARDED: &[&str] = &["is_deferred_cors_wrapper"];
    let missing: Vec<&String> = trait_methods
        .iter()
        .filter(|name| {
            !wrapper_methods.contains(*name) && !DELIBERATELY_NOT_FORWARDED.contains(&name.as_str())
        })
        .collect();
    assert!(
        missing.is_empty(),
        "PluginInstanceWrapper must forward every Plugin trait method; missing: {missing:?}"
    );
    let stale: Vec<&String> = wrapper_methods
        .iter()
        .filter(|name| !trait_methods.contains(*name))
        .collect();
    assert!(
        stale.is_empty(),
        "PluginInstanceWrapper overrides names the Plugin trait no longer declares: {stale:?}"
    );
}

/// A route-miss `404` has no proxy view, so its summary goes to the global
/// access logs the cache precomputes: global, trigger-free `stdout_logging`
/// instances only. A generation without one exposes nothing, which is what
/// keeps the dispatchers' no-logger route miss allocation-free.
#[test]
fn unrouted_transaction_log_plugins_are_global_trigger_free_stdout_loggers() {
    let without_global_logger = make_config(
        vec![make_proxy("p1", "/api", vec!["scoped-log"])],
        vec![
            make_plugin_config(
                "scoped-log",
                "stdout_logging",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "global-debugger",
                "transaction_debugger",
                PluginScope::Global,
                None,
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&without_global_logger).unwrap();
    assert!(
        cache.unrouted_transaction_log_plugins().is_empty(),
        "proxy-scoped loggers and other global sinks never receive route misses"
    );

    let trigger: PluginTrigger = serde_json::from_value(json!({
        "when": {"match": {"method": ["GET"]}}
    }))
    .unwrap();
    let with_global_logger = make_config(
        vec![make_proxy("p1", "/api", vec![])],
        vec![
            make_plugin_config(
                "global-log",
                "stdout_logging",
                PluginScope::Global,
                None,
                true,
            ),
            make_plugin_config_with_priority(
                "gated-log",
                "stdout_logging",
                PluginScope::Global,
                None,
                true,
                None,
                Some(trigger),
            ),
            make_plugin_config(
                "global-debugger",
                "transaction_debugger",
                PluginScope::Global,
                None,
                true,
            ),
        ],
    );
    cache.rebuild(&with_global_logger).unwrap();
    let sinks = cache.unrouted_transaction_log_plugins();
    assert_eq!(
        sinks.len(),
        1,
        "only the trigger-free global stdout_logging instance receives route misses"
    );
    assert_eq!(sinks[0].name(), "stdout_logging");
    assert!(!sinks[0].has_execution_trigger());

    cache.rebuild(&without_global_logger).unwrap();
    assert!(
        cache.unrouted_transaction_log_plugins().is_empty(),
        "removing the global logger restores the no-logger route-miss path"
    );
}

#[tokio::test]
async fn unrouted_correlation_policies_are_global_ordered_and_rebuilt() {
    let mut early = make_plugin_config_with_json(
        "global-early",
        "correlation_id",
        json!({"header_name": "x-internal-id", "inbound_policy": "generate"}),
        PluginScope::Global,
        None,
    );
    early.priority_override = Some(40);
    let mut late = make_plugin_config_with_json(
        "global-late",
        "correlation_id",
        json!({"header_name": "x-external-id"}),
        PluginScope::Global,
        None,
    );
    late.priority_override = Some(60);
    let without_globals = make_config(
        vec![make_proxy("p1", "/api", vec!["scoped-id"])],
        vec![
            make_plugin_config(
                "scoped-id",
                "correlation_id",
                PluginScope::Proxy,
                Some("p1"),
                true,
            ),
            make_plugin_config(
                "disabled-id",
                "correlation_id",
                PluginScope::Global,
                None,
                false,
            ),
            make_plugin_config(
                "global-log",
                "stdout_logging",
                PluginScope::Global,
                None,
                true,
            ),
        ],
    );
    let cache = PluginCache::new(&without_globals).unwrap();
    assert!(cache.unrouted_correlation_plugins().is_empty());
    let mut with_globals = without_globals.clone();
    with_globals.plugin_configs.extend([late, early]);
    cache.rebuild(&with_globals).unwrap();
    let policies = cache.unrouted_correlation_plugins();
    assert_eq!(policies.len(), 2);
    assert_eq!(policies[0].priority(), 40);
    assert_eq!(policies[1].priority(), 60);
    for method in ["GET", "POST"] {
        let mut ctx = RequestContext::new("127.0.0.1".into(), method.into(), "/miss".into());
        ctx.headers
            .insert("x-external-id".into(), "client-123".into());
        let headers = ferrum_edge::proxy::prepare_unrouted_correlation(&policies, &mut ctx).await;
        let canonical = headers.get("x-internal-id").unwrap();
        assert!(uuid::Uuid::parse_str(canonical).is_ok());
        assert_eq!(ctx.metadata.get("request_id"), Some(canonical));
        assert_eq!(
            headers.get("x-external-id").map(String::as_str),
            Some("client-123")
        );
        assert!(
            !headers.contains_key("x-request-id"),
            "scoped instance never runs"
        );
    }
    cache.rebuild(&without_globals).unwrap();
    assert!(cache.unrouted_correlation_plugins().is_empty());
}

// ── Trigger-skipped owners still sanitize gateway-owned request headers ─────

/// Run one published chain the way the dispatchers do (`on_request_received`
/// takes the trigger decision, `before_proxy` reuses it) and return the
/// backend-bound header map.
async fn backend_headers_after_before_proxy(
    cache: &PluginCache,
    ctx: &mut RequestContext,
    mut headers: HashMap<String, String>,
) -> HashMap<String, String> {
    let plugins = cache.get_plugins("ferrum", "p1");
    for plugin in plugins.iter() {
        plugin.on_request_received(ctx).await;
    }
    for plugin in plugins.iter() {
        assert!(matches!(
            plugin.before_proxy(ctx, &mut headers).await,
            PluginResult::Continue
        ));
    }
    headers
}

/// `None`: no trigger. `Some(method)`: a trigger selecting only `POST`, driven
/// by a request with `method`, so `GET` is the skipped request.
const OWNED_HEADER_TRIGGER_CASES: [Option<&str>; 3] = [None, Some("POST"), Some("GET")];

fn post_only_trigger() -> PluginTrigger {
    serde_json::from_value(json!({"when": {"match": {"method": ["POST"]}}})).unwrap()
}

/// Regression: a `jwks_auth` / `oauth2_introspection` / `oidc_relying_party`
/// instance whose execution trigger skips a request must still remove the
/// client copies of the `claim_headers` destinations it owns. Those headers are
/// documented as gateway-owned and always sanitized, so a client that misses
/// the trigger (for example a sibling `key_auth` consumer) must not be able to
/// forward a forged `X-User-Email` to the backend. Before the fix the wrapper
/// returned from `before_proxy` without running the only sanitizer.
#[tokio::test]
async fn trigger_skipped_claim_owning_auth_instance_still_strips_owned_destinations() {
    for plugin_name in ["jwks_auth", "oauth2_introspection", "oidc_relying_party"] {
        for case in OWNED_HEADER_TRIGGER_CASES {
            let mut config = minimal_plugin_config(plugin_name);
            config["providers"][0]["claim_headers"] = json!({"email": "X-User-Email"});
            let mut auth = make_plugin_config_with_json(
                "auth",
                plugin_name,
                config,
                PluginScope::Proxy,
                Some("p1"),
            );
            auth.trigger = case.map(|_| post_only_trigger());
            let cache = PluginCache::new(&make_config(
                vec![make_proxy("p1", "/", vec!["auth"])],
                vec![auth],
            ))
            .unwrap_or_else(|error| panic!("{plugin_name}: {error}"));
            let method = case.unwrap_or("GET");
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                method.to_string(),
                "/api/orders".to_string(),
            );
            let forged = HashMap::from([
                ("x-user-email".to_string(), "ceo@corp.example".to_string()),
                ("X_User_Email".to_string(), "ceo@corp.example".to_string()),
                ("x-unrelated".to_string(), "kept".to_string()),
            ]);
            let headers = backend_headers_after_before_proxy(&cache, &mut ctx, forged).await;

            let skipped = case == Some("GET");
            assert_eq!(
                ctx.metadata
                    .get("plugin_trigger.auth.skipped")
                    .map(String::as_str),
                skipped.then_some("true"),
                "{plugin_name} {case:?}: unexpected trigger decision"
            );
            assert!(
                !headers.keys().any(|name| {
                    name.eq_ignore_ascii_case("x-user-email")
                        || name.eq_ignore_ascii_case("x_user_email")
                }),
                "{plugin_name} {case:?}: a client claim-destination copy reached the backend"
            );
            assert_eq!(
                headers.get("x-unrelated").map(String::as_str),
                Some("kept"),
                "{plugin_name} {case:?}: only owned destinations are sanitized"
            );
        }
    }
}

/// An auth instance that owns no claim destination has nothing to sanitize: a
/// skipped instance leaves a same-named client header alone, exactly as the
/// untriggered instance does.
#[tokio::test]
async fn trigger_skipped_auth_instance_without_claim_headers_strips_nothing() {
    for case in OWNED_HEADER_TRIGGER_CASES {
        let mut auth = make_plugin_config_with_json(
            "auth",
            "jwks_auth",
            minimal_plugin_config("jwks_auth"),
            PluginScope::Proxy,
            Some("p1"),
        );
        auth.trigger = case.map(|_| post_only_trigger());
        let cache = PluginCache::new(&make_config(
            vec![make_proxy("p1", "/", vec!["auth"])],
            vec![auth],
        ))
        .unwrap();
        let method = case.unwrap_or("GET");
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            method.to_string(),
            "/api/orders".to_string(),
        );
        let client = HashMap::from([("x-user-email".to_string(), "me@example".to_string())]);
        let headers = backend_headers_after_before_proxy(&cache, &mut ctx, client).await;
        assert_eq!(
            headers.get("x-user-email").map(String::as_str),
            Some("me@example"),
            "{case:?}"
        );
    }
}

/// Same contract for `spiffe_identity` `forward_identity`: the fixed
/// `x-ferrum-peer-spiffe-id` header is gateway-owned on every request, so a
/// trigger-skipped instance must still drop a client-chosen value.
#[tokio::test]
async fn trigger_skipped_spiffe_identity_still_strips_forwarded_identity_header() {
    for case in OWNED_HEADER_TRIGGER_CASES {
        let mut spiffe = make_plugin_config_with_json(
            "sid",
            "spiffe_identity",
            json!({"forward_identity": true}),
            PluginScope::Proxy,
            Some("p1"),
        );
        spiffe.trigger = case.map(|_| post_only_trigger());
        let cache = PluginCache::new(&make_config(
            vec![make_proxy("p1", "/", vec!["sid"])],
            vec![spiffe],
        ))
        .unwrap();
        let method = case.unwrap_or("GET");
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            method.to_string(),
            "/api/orders".to_string(),
        );
        let forged = HashMap::from([
            (
                "x-ferrum-peer-spiffe-id".to_string(),
                "spiffe://corp.example/ns/admin/sa/root".to_string(),
            ),
            (
                "X_Ferrum_Peer_Spiffe_Id".to_string(),
                "spiffe://corp.example/ns/admin/sa/root".to_string(),
            ),
        ]);
        let headers = backend_headers_after_before_proxy(&cache, &mut ctx, forged).await;
        assert_eq!(
            ctx.metadata
                .get("plugin_trigger.sid.skipped")
                .map(String::as_str),
            (case == Some("GET")).then_some("true"),
            "{case:?}: unexpected trigger decision"
        );
        assert!(
            headers.is_empty(),
            "{case:?}: a client SPIFFE identity copy reached the backend: {headers:?}"
        );
    }
}

/// Owned claim destinations join the route's request-trailer strip list,
/// whatever any trigger decides: a trigger-excluded client cannot restate a
/// gateway claim assertion (`claim_headers` or `output_claim_headers`) in
/// request trailers, in any case or `_` spelling, on the H1/H2 upload seam or
/// the H3 relays. Unrelated trailers survive, and claim destinations do not
/// become credential names.
#[tokio::test]
async fn owned_claim_destinations_are_stripped_from_request_trailers() {
    use ferrum_edge::_test_support::{
        h1_h2_upload_source_forwarded_frames_for_route,
        sanitized_backend_request_trailers_for_route,
    };

    let mut config = minimal_plugin_config("jwks_auth");
    config["providers"][0]["claim_headers"] = json!({"email": "X-User-Email"});
    config["providers"][0]["output_claim_headers"] = json!([
        {"claim": "sub", "header": "X-User-Sub"}
    ]);
    let mut auth =
        make_plugin_config_with_json("auth", "jwks_auth", config, PluginScope::Proxy, Some("p1"));
    auth.trigger = Some(post_only_trigger());
    let cache = PluginCache::new(&make_config(
        vec![make_proxy("p1", "/", vec!["auth"])],
        vec![auth],
    ))
    .unwrap();
    let trailers = [
        ("x-user-email", "ceo@corp.example"),
        ("x_user_email", "ceo@corp.example"),
        ("x-user-sub", "root"),
        ("x-checksum", "keep"),
    ];
    let expected = vec![("x-checksum".to_string(), "keep".to_string())];
    let mut views = vec![cache.grpc_web_request_view("ferrum", "p1")];
    for protocol in [
        ProxyProtocol::Http,
        ProxyProtocol::Grpc,
        ProxyProtocol::WebSocket,
    ] {
        views.push(cache.request_view("ferrum", "p1", protocol));
    }
    for view in views {
        assert!(
            !view
                .request_headers_to_redact()
                .iter()
                .any(|name| name.eq_ignore_ascii_case("x-user-email")),
            "a claim destination is not a credential location"
        );
        let names = view.request_trailer_strip_headers();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (data, forwarded) =
            h1_h2_upload_source_forwarded_frames_for_route(b"payload", &trailers, &names).await;
        assert_eq!(data.as_slice(), b"payload");
        assert_eq!(forwarded, expected, "{names:?}");
        assert_eq!(
            sanitized_backend_request_trailers_for_route(&trailers, &names),
            expected
        );
    }
}

/// A trigger-admitted instance installs a verified claim. A trigger-skipped
/// sibling owning the same destination (through `claim_headers` or
/// `output_claim_headers`) must not erase it, in either priority order, while
/// a client copy is still removed.
#[tokio::test]
async fn trigger_skipped_sibling_never_erases_an_admitted_instance_verified_claim() {
    use super::jwks_auth_support::{build_rsa_jwks_from_pem, create_rs256_token};

    let private_key_pem = include_bytes!("../../../tests/fixtures/test_rsa_private.pem");
    let public_key_pem = include_bytes!("../../../tests/fixtures/test_rsa_public.pem");
    let admitted_config = json!({"providers": [{
        "jwks": build_rsa_jwks_from_pem(public_key_pem),
        "claim_headers": {"email": "X-User-Email"}
    }]});
    let claim_headers = json!({"claim_headers": {"email": "X-User-Email"}});
    let output_claim_headers = json!({
        "output_claim_headers": [{"claim": "email", "header": "X-User-Email"}]
    });
    let token = create_rs256_token(
        &json!({"sub": "alice", "email": "verified@example.test"}),
        private_key_pem,
    );
    let consumer_index = ferrum_edge::consumer_index::ConsumerIndex::new(&[]);
    for ownership in [claim_headers, output_claim_headers] {
        for (admitted_priority, skipped_priority) in [(1000, 1010), (1010, 1000)] {
            let label = format!("{ownership} admitted={admitted_priority}");
            let mut skipped_config = minimal_plugin_config("jwks_auth");
            for (key, value) in ownership.as_object().unwrap() {
                skipped_config["providers"][0][key] = value.clone();
            }
            let mut admitted = make_plugin_config_with_json(
                "admitted",
                "jwks_auth",
                admitted_config.clone(),
                PluginScope::Proxy,
                Some("p1"),
            );
            admitted.priority_override = Some(admitted_priority);
            let mut skipped = make_plugin_config_with_json(
                "skipped",
                "jwks_auth",
                skipped_config,
                PluginScope::Proxy,
                Some("p1"),
            );
            skipped.priority_override = Some(skipped_priority);
            skipped.trigger = Some(post_only_trigger());
            let cache = PluginCache::new(&make_config(
                vec![make_proxy("p1", "/", vec!["admitted", "skipped"])],
                vec![admitted, skipped],
            ))
            .unwrap_or_else(|error| panic!("{label}: {error}"));
            let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);
            let plugins = view.plugins();
            let mut ctx = RequestContext::new(
                "127.0.0.1".to_string(),
                "GET".to_string(),
                "/api/orders".to_string(),
            );
            ctx.headers
                .insert("authorization".to_string(), format!("Bearer {token}"));
            ferrum_edge::_test_support::apply_request_view_trailer_policy_for_test(&mut ctx, &view);
            for plugin in plugins.iter() {
                plugin.on_request_received(&mut ctx).await;
            }
            let rejection = ferrum_edge::proxy::run_authentication_phase(
                AuthMode::Multi,
                plugins.as_slice(),
                &mut ctx,
                &consumer_index,
            )
            .await;
            assert!(
                rejection.is_none(),
                "{label}: the admitted instance authenticates"
            );

            let mut headers = ctx.headers.clone();
            headers.insert("X_User_Email".to_string(), "ceo@corp.example".to_string());
            let result = ferrum_edge::_test_support::run_before_proxy_hooks_for_test(
                plugins.as_slice(),
                &mut ctx,
                &mut headers,
            )
            .await;
            assert!(matches!(result, PluginResult::Continue), "{label}");
            assert_eq!(
                ctx.metadata
                    .get("plugin_trigger.skipped.skipped")
                    .map(String::as_str),
                Some("true"),
                "{label}: the sibling must be trigger-skipped"
            );
            assert_eq!(
                headers.get("x-user-email").map(String::as_str),
                Some("verified@example.test"),
                "{label}: the verified claim must survive"
            );
            assert!(!headers.contains_key("X_User_Email"), "{label}");

            // The authoritative final pass keeps the installed pair too.
            ferrum_edge::_test_support::run_final_backend_header_policy_hooks_for_test(
                plugins.as_slice(),
                &ctx,
                &mut headers,
            );
            assert_eq!(
                headers.get("x-user-email").map(String::as_str),
                Some("verified@example.test"),
                "{label}: the final assertion pass keeps an installed claim"
            );
        }
    }
}

/// OPA `decision_request_headers` join the route's request-trailer strip
/// list too, and mark the route as owning asserted headers.
#[tokio::test]
async fn opa_decision_request_headers_are_stripped_from_request_trailers() {
    use ferrum_edge::_test_support::{
        h1_h2_upload_source_forwarded_frames_for_route,
        sanitized_backend_request_trailers_for_route,
    };

    let mut config = minimal_plugin_config("opa");
    config["decision_request_headers"] = json!(["X-Tenant"]);
    let opa = make_plugin_config_with_json("opa", "opa", config, PluginScope::Proxy, Some("p1"));
    let cache = PluginCache::new(&make_config(
        vec![make_proxy("p1", "/", vec!["opa"])],
        vec![opa],
    ))
    .unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);
    assert!(view.owns_request_assertion_headers());
    assert!(
        !view
            .request_headers_to_redact()
            .iter()
            .any(|name| name.eq_ignore_ascii_case("x-tenant")),
        "a decision header is not a credential location"
    );
    let names = view.request_trailer_strip_headers();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let trailers = [
        ("x-tenant", "blue"),
        ("x_tenant", "blue"),
        ("x-checksum", "keep"),
    ];
    let expected = vec![("x-checksum".to_string(), "keep".to_string())];
    let (_, forwarded) =
        h1_h2_upload_source_forwarded_frames_for_route(b"payload", &trailers, &names).await;
    assert_eq!(forwarded, expected);
    assert_eq!(
        sanitized_backend_request_trailers_for_route(&trailers, &names),
        expected
    );
}

/// Run one request through `plugin_configs` on proxy `p1` the way the
/// dispatchers do (`on_request_received` on the request view the frontend
/// selects, then the shared `before_proxy` funnel) and return the funnel's
/// status: `None` for `Continue`, `Some(status)` for a rejection.
async fn before_proxy_funnel_status(
    plugin_configs: Vec<PluginConfig>,
    content_type: &str,
) -> Option<u16> {
    use ferrum_edge::_test_support::{
        apply_request_view_trailer_policy_for_test, run_before_proxy_hooks_for_test,
        set_request_wire_protocol_for_test,
    };
    use ferrum_edge::config::types::HttpWireTransport;

    let ids: Vec<String> = plugin_configs.iter().map(|pc| pc.id.clone()).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let cache = PluginCache::new(&make_config(
        vec![make_proxy("p1", "/", ids)],
        plugin_configs,
    ))
    .unwrap();
    let is_grpc_web = content_type.starts_with("application/grpc-web");
    let view = if is_grpc_web {
        cache.grpc_web_request_view("ferrum", "p1")
    } else {
        cache.request_view("ferrum", "p1", ProxyProtocol::Http)
    };
    let plugins = view.plugins();
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/svc.Echo/Call".to_string(),
    );
    ctx.headers
        .insert("content-type".to_string(), content_type.to_string());
    set_request_wire_protocol_for_test(&mut ctx, HttpWireTransport::Http2, is_grpc_web);
    apply_request_view_trailer_policy_for_test(&mut ctx, &view);
    for plugin in plugins.iter() {
        plugin.on_request_received(&mut ctx).await;
    }
    let mut headers = ctx.headers.clone();
    match run_before_proxy_hooks_for_test(&plugins, &mut ctx, &mut headers).await {
        PluginResult::Continue => None,
        PluginResult::Reject { status_code, .. } => Some(status_code),
        PluginResult::RejectBinary { status_code, .. } => Some(status_code),
    }
}

const GRPC_WEB_BINARY: &str = "application/grpc-web+proto";
const GRPC_WEB_TEXT: &str = "application/grpc-web-text+proto";

fn grpc_web_translator() -> PluginConfig {
    make_plugin_config_with_json("gw", "grpc_web", json!({}), PluginScope::Proxy, Some("p1"))
}

/// Untranslated gRPC-Web is forwarded byte-for-byte, body-embedded `0x80`
/// trailer frame included, and only the `grpc_web` translator parses that
/// frame. On a route that owns gateway-assertion request headers such a
/// request is refused with `415` before any `before_proxy` hook runs, in
/// binary and text framing. A translated request, a route without owned
/// assertions, and a non-gRPC-Web request are unaffected.
#[tokio::test]
async fn untranslated_grpc_web_is_refused_on_a_route_owning_assertion_headers() {
    // (translator present, claim-owning auth, request content type, refused)
    let cases = [
        (false, true, GRPC_WEB_BINARY, true),
        (false, true, GRPC_WEB_TEXT, true),
        (true, true, GRPC_WEB_BINARY, false),
        (true, true, GRPC_WEB_TEXT, false),
        (false, false, GRPC_WEB_BINARY, false),
        (false, true, "application/json", false),
    ];
    for (translator, claim_owning, content_type, refused) in cases {
        let label = format!("translator={translator} claims={claim_owning} {content_type}");
        let mut auth_config = minimal_plugin_config("jwks_auth");
        if claim_owning {
            auth_config["providers"][0]["claim_headers"] = json!({"email": "X-User-Email"});
        }
        let mut plugin_configs = vec![make_plugin_config_with_json(
            "auth",
            "jwks_auth",
            auth_config,
            PluginScope::Proxy,
            Some("p1"),
        )];
        if translator {
            plugin_configs.push(grpc_web_translator());
        }
        let status = before_proxy_funnel_status(plugin_configs, content_type).await;
        assert_eq!(status, refused.then_some(415), "{label}");
    }
}

/// `spiffe_identity` with `forward_identity` owns `x-ferrum-peer-spiffe-id`
/// on every request, so a SPIFFE-only route counts as owning an asserted
/// header: untranslated gRPC-Web is refused there in binary and text framing,
/// even when the instance's own trigger skips the request. `forward_identity:
/// false` owns nothing, and a translator admits the request.
#[tokio::test]
async fn untranslated_grpc_web_is_refused_on_a_spiffe_forwarding_route() {
    let path_trigger: PluginTrigger =
        serde_json::from_value(json!({"when": {"match": {"path": {"prefix": ["/other"]}}}}))
            .unwrap();
    // (forward_identity, trigger skips the instance, translator, content type, refused)
    let cases = [
        (true, false, false, GRPC_WEB_BINARY, true),
        (true, false, false, GRPC_WEB_TEXT, true),
        (true, true, false, GRPC_WEB_BINARY, true),
        (true, true, false, GRPC_WEB_TEXT, true),
        (false, false, false, GRPC_WEB_BINARY, false),
        (true, false, true, GRPC_WEB_BINARY, false),
        (true, false, true, GRPC_WEB_TEXT, false),
    ];
    for (forward_identity, skipped, translator, content_type, refused) in cases {
        let label = format!(
            "forward={forward_identity} skipped={skipped} translator={translator} {content_type}"
        );
        let mut spiffe = make_plugin_config_with_json(
            "sid",
            "spiffe_identity",
            json!({"forward_identity": forward_identity}),
            PluginScope::Proxy,
            Some("p1"),
        );
        if skipped {
            spiffe.trigger = Some(path_trigger.clone());
        }
        let mut plugin_configs = vec![spiffe];
        if translator {
            plugin_configs.push(grpc_web_translator());
        }
        let status = before_proxy_funnel_status(plugin_configs, content_type).await;
        assert_eq!(status, refused.then_some(415), "{label}");
    }
}

/// The trigger-skipped translator case cannot arise: `grpc_web` publishes a
/// contextless response-trailer policy, so publication refuses a trigger on
/// it, and an untranslated gRPC-Web request always means "no translator".
#[test]
fn grpc_web_translator_cannot_carry_an_execution_trigger() {
    let mut translator = grpc_web_translator();
    translator.trigger = Some(post_only_trigger());
    let config = make_config(vec![make_proxy("p1", "/", vec!["gw"])], vec![translator]);
    let error = PluginCache::new(&config)
        .err()
        .expect("a triggered grpc_web translator must be refused");
    assert!(error.contains("response-trailer"), "{error}");
}

/// One `request_transformer` header rule; `field` names the value-bearing key
/// (`value` or `new_key`), empty for a removal.
fn transformer_header_rule(
    operation: &str,
    key: &str,
    field: &str,
    value: &str,
) -> serde_json::Value {
    let mut rule = json!({"operation": operation, "target": "header", "key": key});
    if !field.is_empty() {
        rule[field] = json!(value);
    }
    rule
}

/// A `jwks_auth` instance with an inline (static) JWKS, so runtime cache
/// construction needs no Tokio runtime (a `jwks_uri` provider starts a live
/// JWKS refresher) and the synchronous admission tests exercise both
/// boundaries.
fn claim_owning_jwks(claims: bool) -> PluginConfig {
    use super::jwks_auth_support::build_rsa_jwks_from_pem;

    let public_key_pem = include_bytes!("../../../tests/fixtures/test_rsa_public.pem");
    let mut config = json!({"providers": [{"jwks": build_rsa_jwks_from_pem(public_key_pem)}]});
    if claims {
        config["providers"][0]["claim_headers"] = json!({"email": "X-User-Email"});
    }
    make_plugin_config_with_json("auth", "jwks_auth", config, PluginScope::Proxy, Some("p1"))
}

/// Publication outcome on both admission boundaries (candidate admission and
/// runtime cache construction), which must agree.
fn composition_error(plugin_configs: Vec<PluginConfig>) -> Option<String> {
    let ids: Vec<String> = plugin_configs.iter().map(|pc| pc.id.clone()).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let config = make_config(vec![make_proxy("p1", "/", ids)], plugin_configs);
    let candidate =
        validate_plugin_composition_candidate_with_real_ip_header_for_test(&config, None).err();
    let runtime = PluginCache::new(&config).err();
    assert_eq!(
        candidate.is_some(),
        runtime.is_some(),
        "admission boundaries disagree: {candidate:?} / {runtime:?}"
    );
    runtime
}

fn header_transformer(rule: serde_json::Value) -> PluginConfig {
    make_plugin_config_with_json(
        "rt",
        "request_transformer",
        json!({"rules": [rule]}),
        PluginScope::Proxy,
        Some("p1"),
    )
}

/// A configured request-header write that could re-author a header another
/// plugin on the chain owns as a gateway assertion (a template copying the
/// client value back, a literal, a rename) is refused at publication, in any
/// case or `_` spelling. An unrelated key and a removal of the owned header
/// are admitted alongside the same owner.
#[test]
fn request_header_writes_cannot_re_author_an_owned_assertion() {
    for refused in [
        transformer_header_rule("update", "x-user-email", "value", "$(header.x-user-email)"),
        transformer_header_rule("add", "X_User_Email", "value", "ceo@corp.example"),
        transformer_header_rule("rename", "x-forged", "new_key", "x-user-email"),
    ] {
        let error = composition_error(vec![claim_owning_jwks(true), header_transformer(refused)])
            .expect("a write to an owned assertion must be refused");
        assert!(error.contains("owns as a gateway assertion"), "{error}");
        assert!(error.contains("jwks_auth"), "{error}");
        assert!(error.contains("request_transformer"), "{error}");
    }
    for admitted in [
        transformer_header_rule("add", "x-tenant", "value", "blue"),
        transformer_header_rule("remove", "x-user-email", "", ""),
    ] {
        let error = composition_error(vec![claim_owning_jwks(true), header_transformer(admitted)]);
        assert_eq!(error, None);
    }
}

/// On a chain that owns gateway-asserted request headers but carries no
/// `grpc_web` translator, a configured write that could relabel the request
/// as gRPC-Web (`content-type` from a template, a rename, or a gRPC-Web
/// literal) is refused at publication. A translator, a non-gRPC-Web literal,
/// or a chain without owned assertions admits the same rule.
#[test]
fn content_type_relabel_to_grpc_web_is_refused_on_untranslated_assertion_chains() {
    let grpc_web_literal = transformer_header_rule(
        "update",
        "content-type",
        "value",
        "application/grpc-web+proto",
    );
    // (rule, chain owns assertions, translator present, refused)
    let cases = [
        (grpc_web_literal.clone(), true, false, true),
        (
            transformer_header_rule("update", "Content-Type", "value", "$(header.x-ct)"),
            true,
            false,
            true,
        ),
        (
            transformer_header_rule("rename", "x-ct", "new_key", "content-type"),
            true,
            false,
            true,
        ),
        (
            transformer_header_rule("add", "Content_Type", "value", "application/grpc-web"),
            true,
            false,
            true,
        ),
        (grpc_web_literal.clone(), true, true, false),
        (
            transformer_header_rule("update", "content-type", "value", "application/json"),
            true,
            false,
            false,
        ),
        (grpc_web_literal, false, false, false),
    ];
    for (rule, owns, translator, refused) in cases {
        let label = format!("{rule} owns={owns} translator={translator}");
        let mut plugin_configs = vec![claim_owning_jwks(owns), header_transformer(rule)];
        if translator {
            plugin_configs.push(grpc_web_translator());
        }
        let error = composition_error(plugin_configs);
        assert_eq!(error.is_some(), refused, "{label}: {error:?}");
        if let Some(error) = error {
            assert!(error.contains("`content-type`"), "{label}: {error}");
        }
    }
}

/// The final gateway-assertion pass is authoritative over the outbound map:
/// a later writer that restores a client value under an owned destination (a
/// `correlation_id` preserving the client's `x-user-role` after the
/// trigger-skipped owner sanitized it, or a template re-inserting a client
/// value) loses it, whatever the owner's trigger decided.
#[tokio::test]
async fn final_assertion_pass_strips_an_owned_header_a_later_writer_restored() {
    use ferrum_edge::_test_support::{
        apply_request_view_trailer_policy_for_test, run_before_proxy_hooks_for_test,
        run_final_backend_header_policy_hooks_for_test,
    };

    let mut auth_config = minimal_plugin_config("jwks_auth");
    auth_config["providers"][0]["claim_headers"] = json!({"role": "X-User-Role"});
    let mut auth = make_plugin_config_with_json(
        "auth",
        "jwks_auth",
        auth_config,
        PluginScope::Proxy,
        Some("p1"),
    );
    auth.trigger = Some(post_only_trigger());
    let mut correlation = make_plugin_config_with_json(
        "corr",
        "correlation_id",
        json!({"header_name": "x-user-role", "inbound_policy": "preserve"}),
        PluginScope::Proxy,
        Some("p1"),
    );
    correlation.priority_override = Some(1500);
    let cache = PluginCache::new(&make_config(
        vec![make_proxy("p1", "/", vec!["auth", "corr"])],
        vec![auth, correlation],
    ))
    .unwrap();
    let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);
    assert!(
        view.capabilities()
            .has(PluginCapabilities::ENFORCES_FINAL_BACKEND_HEADER_POLICY),
        "a route owning asserted headers runs the final pass on every ladder"
    );
    let plugins = view.plugins();
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api/orders".to_string(),
    );
    ctx.headers.insert("x-user-role".into(), "admin".into());
    apply_request_view_trailer_policy_for_test(&mut ctx, &view);
    for plugin in plugins.iter() {
        plugin.on_request_received(&mut ctx).await;
    }
    let mut headers = ctx.headers.clone();
    let result = run_before_proxy_hooks_for_test(&plugins, &mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(
        headers.get("x-user-role").map(String::as_str),
        Some("admin"),
        "the later correlation writer restored the client value"
    );

    run_final_backend_header_policy_hooks_for_test(&plugins, &ctx, &mut headers);
    assert!(!headers.contains_key("x-user-role"), "{headers:?}");

    // A template-style re-insert under a folded spelling goes the same way.
    headers.insert("X_User_Role".into(), "admin".into());
    headers.insert("x-unrelated".into(), "kept".into());
    run_final_backend_header_policy_hooks_for_test(&plugins, &ctx, &mut headers);
    assert!(!headers.contains_key("X_User_Role"), "{headers:?}");
    assert_eq!(headers.get("x-unrelated").map(String::as_str), Some("kept"));
}

/// The relabel refusal trusts only the translator's own marker for THIS
/// request: with `grpc_web` configured but declining a plain request, a
/// `request_transformer` that sets a gRPC-Web `content-type` is refused with
/// `415` at the end of the pass. A request the translator actually translated
/// is admitted.
#[tokio::test]
async fn relabel_to_grpc_web_is_refused_unless_this_request_was_translated() {
    let relabel = transformer_header_rule(
        "update",
        "content-type",
        "value",
        "application/grpc-web+proto",
    );
    for (content_type, expected) in [("application/json", Some(415)), (GRPC_WEB_BINARY, None)] {
        let plugin_configs = vec![
            claim_owning_jwks(true),
            grpc_web_translator(),
            header_transformer(relabel.clone()),
        ];
        let status = before_proxy_funnel_status(plugin_configs, content_type).await;
        assert_eq!(status, expected, "{content_type}");
    }
}

/// Two client `Content-Type` field lines materialize as one `", "`-joined
/// value (`application/json, application/grpc-web+proto`), which a backend
/// resolving the singleton field to its last member reads as gRPC-Web. The
/// ingress protocol guard refuses the two lines with `400`; behind it, the
/// end-of-pass check treats any list of media types, or a single type whose
/// essence is gRPC-Web, as a gRPC-Web relabel and refuses it with `415` on an
/// untranslated assertion route. A single JSON type, a quoted multipart
/// boundary holding a gRPC-Web-looking token, a route owning no assertion,
/// and translated gRPC-Web pass.
#[tokio::test]
async fn a_joined_content_type_with_a_grpc_web_member_is_refused_on_assertion_routes() {
    let joined = "application/json, application/grpc-web+proto";
    let status = before_proxy_funnel_status(vec![claim_owning_jwks(true)], joined).await;
    assert_eq!(status, Some(415), "joined gRPC-Web member");
    let listed = "application/json, text/plain";
    let status = before_proxy_funnel_status(vec![claim_owning_jwks(true)], listed).await;
    assert_eq!(status, Some(415), "non-singleton media type");

    // A gRPC-Web essence is gRPC-Web whatever its parameters (an invalid one
    // here), in any case.
    let essence = "Application/GRPC-Web+proto; charset";
    let status = before_proxy_funnel_status(vec![claim_owning_jwks(true)], essence).await;
    assert_eq!(status, Some(415), "untranslated gRPC-Web essence");

    let json = "application/json";
    let status = before_proxy_funnel_status(vec![claim_owning_jwks(true)], json).await;
    assert_eq!(status, None, "single JSON type");
    // Parameter values are never inspected: a quoted boundary holding a
    // gRPC-Web-looking token is one multipart media type.
    let multipart = r#"multipart/form-data; boundary="a,application/grpc-web,b""#;
    let status = before_proxy_funnel_status(vec![claim_owning_jwks(true)], multipart).await;
    assert_eq!(status, None, "quoted boundary");
    let status = before_proxy_funnel_status(vec![claim_owning_jwks(false)], joined).await;
    assert_eq!(status, None, "route owning no assertion");
    let translated = vec![claim_owning_jwks(true), grpc_web_translator()];
    let status = before_proxy_funnel_status(translated, GRPC_WEB_BINARY).await;
    assert_eq!(status, None, "translated gRPC-Web");
}

/// Candidate admission reads `owned_request_assertion_header_names()` and
/// `configured_request_header_writes()`, so every built-in that overrides
/// either must be fully constructed there (`SECURITY_COMPOSITION_PLUGIN_NAMES`):
/// otherwise an admin write could persist a composition every later cache
/// rebuild refuses.
#[test]
fn every_owned_assertion_and_header_write_publisher_is_candidate_visible() {
    let cache_source = include_str!("../../../src/plugin_cache.rs");
    let full_names_start = cache_source
        .find("const SECURITY_COMPOSITION_PLUGIN_NAMES")
        .expect("security-composition allowlist must exist");
    let full_names_end = cache_source[full_names_start..]
        .find("];")
        .map(|offset| full_names_start + offset)
        .expect("security-composition allowlist must terminate");
    let full_names = &cache_source[full_names_start..full_names_end];

    let plugins_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/plugins");
    let mut sources = Vec::new();
    collect_plugin_sources(&plugins_dir, &mut sources);
    let mut publishers: Vec<String> = Vec::new();
    for signature in [
        "fn owned_request_assertion_header_names(&self)",
        "fn configured_request_header_writes(&self)",
    ] {
        for (path, source) in &sources {
            let mut offset = 0;
            while let Some(found) = source[offset..].find(signature) {
                let at = offset + found;
                offset = at + signature.len();
                let body = squeezed_fn_body(source, at)
                    .unwrap_or_else(|| panic!("{}: {signature} body", path.display()));
                // The `Plugin` trait default publishes nothing.
                if body == "Vec::new()" {
                    continue;
                }
                let name = reported_plugin_name(&source[..at])
                    .unwrap_or_else(|| panic!("{}: {signature} owner", path.display()));
                publishers.push(name);
            }
        }
    }
    publishers.sort();
    publishers.dedup();
    assert!(
        publishers.iter().any(|name| name == "jwks_auth")
            && publishers.iter().any(|name| name == "request_transformer"),
        "the scan must find the known publishers: {publishers:?}"
    );
    for name in &publishers {
        assert!(
            full_names.contains(&format!("\"{name}\"")),
            "{name} publishes owned assertions or header writes but candidate admission \
             cannot see it: add it to SECURITY_COMPOSITION_PLUGIN_NAMES"
        );
    }
}

/// The raw-line reconstruction boundaries (the native-gRPC / HBONE /
/// mesh-mTLS / Unix merge and the WebSocket handshake collector) keep a
/// client's original field lines whenever their joined form equals the
/// sanitized value. For an owned assertion that is never permission: once the
/// ladder drops the client's lines for the route's owned names, a verified
/// compound claim (`alice, admin`, installed once) reaches the backend as one
/// gateway value, a skipped owner leaves the name absent, and unrelated
/// repeated metadata keeps its own field lines.
#[tokio::test]
async fn raw_reconstruction_never_restores_client_lines_for_an_owned_assertion() {
    use ferrum_edge::_test_support::{
        apply_request_view_trailer_policy_for_test, collect_forwardable_websocket_headers_for_test,
        run_before_proxy_hooks_for_test, run_final_backend_header_policy_hooks_for_test,
        strip_route_owned_assertion_field_lines_for_test,
    };
    use ferrum_edge::proxy::headers::merge_proxy_headers_preserving_repeated;

    use super::jwks_auth_support::{build_rsa_jwks_from_pem, create_rs256_token};

    let private_key_pem = include_bytes!("../../../tests/fixtures/test_rsa_private.pem");
    let public_key_pem = include_bytes!("../../../tests/fixtures/test_rsa_public.pem");
    let token = create_rs256_token(
        &json!({"sub": "alice", "user": ["alice", "admin"]}),
        private_key_pem,
    );
    let consumer_index = ferrum_edge::consumer_index::ConsumerIndex::new(&[]);
    for skipped in [false, true] {
        let mut auth = make_plugin_config_with_json(
            "auth",
            "jwks_auth",
            json!({"providers": [{
                "jwks": build_rsa_jwks_from_pem(public_key_pem),
                "claim_headers": {"user": "X-App-User"},
                "claim_headers_separator": ", "
            }]}),
            PluginScope::Proxy,
            Some("p1"),
        );
        if skipped {
            auth.trigger = Some(post_only_trigger());
        }
        let cache = PluginCache::new(&make_config(
            vec![make_proxy("p1", "/", vec!["auth"])],
            vec![auth],
        ))
        .unwrap();
        let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);
        let plugins = view.plugins();

        // The client sent two `x-app-user` lines (and repeated unrelated
        // metadata); the materialized view joins each with `, `.
        let mut raw = hyper::HeaderMap::new();
        raw.append("x-app-user", "alice".parse().unwrap());
        raw.append("x-app-user", "admin".parse().unwrap());
        raw.append("x-md", "a".parse().unwrap());
        raw.append("x-md", "b".parse().unwrap());
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/api/orders".to_string(),
        );
        ctx.headers
            .insert("authorization".to_string(), format!("Bearer {token}"));
        ctx.headers
            .insert("x-app-user".into(), "alice, admin".into());
        ctx.headers.insert("x-md".into(), "a, b".into());
        apply_request_view_trailer_policy_for_test(&mut ctx, &view);
        for plugin in plugins.iter() {
            plugin.on_request_received(&mut ctx).await;
        }
        let rejection = ferrum_edge::proxy::run_authentication_phase(
            AuthMode::Multi,
            plugins.as_slice(),
            &mut ctx,
            &consumer_index,
        )
        .await;
        assert!(rejection.is_none(), "skipped={skipped}");
        let mut headers = ctx.headers.clone();
        let result = run_before_proxy_hooks_for_test(&plugins, &mut ctx, &mut headers).await;
        assert!(matches!(result, PluginResult::Continue));
        run_final_backend_header_policy_hooks_for_test(&plugins, &ctx, &mut headers);
        let expected = (!skipped).then_some("alice, admin");
        assert_eq!(
            headers.get("x-app-user").map(String::as_str),
            expected,
            "skipped={skipped}"
        );

        // Without the ladder's strip the merge would restore the client's two
        // lines, because their joined form equals the verified value.
        if !skipped {
            let mut unguarded = raw.clone();
            merge_proxy_headers_preserving_repeated(&mut unguarded, &headers);
            assert_eq!(unguarded.get_all("x-app-user").iter().count(), 2);
        }

        strip_route_owned_assertion_field_lines_for_test(&ctx, &mut raw);
        let mut merged = raw.clone();
        merge_proxy_headers_preserving_repeated(&mut merged, &headers);
        let owned_lines: Vec<&str> = merged
            .get_all("x-app-user")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        let expected_lines: Vec<&str> = expected.into_iter().collect();
        assert_eq!(owned_lines, expected_lines, "skipped={skipped}: merge");
        assert_eq!(
            merged.get_all("x-md").iter().count(),
            2,
            "skipped={skipped}"
        );

        let forwarded = collect_forwardable_websocket_headers_for_test(&raw, &headers);
        let owned_lines: Vec<&str> = forwarded
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("x-app-user"))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(owned_lines, expected_lines, "skipped={skipped}: ws");
        let unrelated = forwarded
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("x-md"))
            .count();
        assert_eq!(unrelated, 2, "skipped={skipped}: websocket metadata");
    }
}

/// The secured-mesh retry replay (and request mirroring) rebuild the backend
/// request from the context's retained wire view, not from the dispatch body.
/// After the final assertion pass that view drops the client's lines for the
/// route's owned assertion names too, so a replay merges in only the approved
/// value, once; unrelated repeated metadata keeps its lines. Both ladders run
/// the strip right after the final pass.
#[test]
fn mesh_retry_replay_wire_view_drops_client_lines_for_owned_assertions() {
    use ferrum_edge::_test_support::{
        raw_headers_snapshot_for_test, set_request_trailer_strip_headers_for_test,
        strip_route_owned_assertion_raw_lines_for_test,
    };
    use ferrum_edge::proxy::headers::merge_proxy_headers_preserving_repeated;

    let mut raw = hyper::HeaderMap::new();
    raw.append("x-app-user", "alice".parse().unwrap());
    raw.append("x_app_user", "admin".parse().unwrap());
    raw.append("x-md", "a".parse().unwrap());
    raw.append("x-md", "b".parse().unwrap());
    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/api/orders".to_string(),
    );
    ctx.set_raw_headers(raw);
    set_request_trailer_strip_headers_for_test(&mut ctx, vec!["x-app-user".to_string()]);
    strip_route_owned_assertion_raw_lines_for_test(&mut ctx);

    let mut replay = raw_headers_snapshot_for_test(&ctx).expect("retained wire view");
    assert!(replay.get("x-app-user").is_none());
    assert!(replay.get("x_app_user").is_none());
    let approved = HashMap::from([
        ("x-app-user".to_string(), "alice, admin".to_string()),
        ("x-md".to_string(), "a, b".to_string()),
    ]);
    merge_proxy_headers_preserving_repeated(&mut replay, &approved);
    let owned_lines: Vec<&str> = replay
        .get_all("x-app-user")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(owned_lines, vec!["alice, admin"]);
    assert_eq!(replay.get_all("x-md").iter().count(), 2);

    let proxy_source = include_str!("../../../src/proxy/mod.rs");
    let raw_strip = proxy_source
        .find("ctx.strip_route_owned_assertion_raw_lines();")
        .expect("the H1/H2 ladder strips the retained wire view");
    assert!(
        proxy_source[..raw_strip].ends_with("client_request_body.raw_headers_mut());\n    "),
        "the H1/H2 ladder strips the wire view right after the dispatch body"
    );
    assert!(
        include_str!("../../../src/http3/server.rs")
            .contains("ctx.strip_route_owned_assertion_raw_lines();"),
        "the H3 ladder must strip the retained wire view after its final pass"
    );
}

/// `oidc_relying_party` `forward_access_token` owns the backend
/// `Authorization` only on the requests the instance runs for. A
/// trigger-skipped instance leaves a sibling mechanism's forwarded bearer
/// token in place (the relayed header is a credential the backend verifies,
/// not a gateway identity assertion), while an admitted instance with no
/// relayable session token still removes the client's copy.
#[tokio::test]
async fn oidc_forward_access_token_owns_authorization_only_when_the_instance_runs() {
    use ferrum_edge::_test_support::{
        apply_request_view_trailer_policy_for_test, run_before_proxy_hooks_for_test,
        run_final_backend_header_policy_hooks_for_test,
    };

    for (skipped, expected) in [(true, Some("Bearer client-token")), (false, None)] {
        let mut config = minimal_plugin_config("oidc_relying_party");
        config["providers"][0]["forward_access_token"] = json!(true);
        let mut oidc = make_plugin_config_with_json(
            "oidc",
            "oidc_relying_party",
            config,
            PluginScope::Proxy,
            Some("p1"),
        );
        if skipped {
            oidc.trigger = Some(post_only_trigger());
        }
        let cache = PluginCache::new(&make_config(
            vec![make_proxy("p1", "/", vec!["oidc"])],
            vec![oidc],
        ))
        .unwrap();
        let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);
        let plugins = view.plugins();
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/api/orders".to_string(),
        );
        ctx.headers
            .insert("authorization".into(), "Bearer client-token".into());
        apply_request_view_trailer_policy_for_test(&mut ctx, &view);
        for plugin in plugins.iter() {
            plugin.on_request_received(&mut ctx).await;
        }
        let mut headers = ctx.headers.clone();
        let result = run_before_proxy_hooks_for_test(&plugins, &mut ctx, &mut headers).await;
        assert!(
            matches!(result, PluginResult::Continue),
            "skipped={skipped}"
        );
        run_final_backend_header_policy_hooks_for_test(&plugins, &ctx, &mut headers);
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            expected,
            "skipped={skipped}"
        );
    }
}

/// Every owned backend-equivalence class reaches the backend as at most ONE
/// field. A `correlation_id` that preserves the client's `x_app_user` after
/// `jwks_auth` installed the verified `x-app-user` restores an equal-valued
/// alias the backend boundaries would emit as a second field line; the final
/// pass keeps only the owner's own entry, and a cleared (missing claim) or
/// trigger-skipped owner leaves none, in the map, the raw-line merge and the
/// WebSocket handshake collector alike.
#[tokio::test]
async fn an_owned_assertion_reaches_the_backend_as_one_field_across_spellings() {
    use ferrum_edge::_test_support::{
        apply_request_view_trailer_policy_for_test, collect_forwardable_websocket_headers_for_test,
        run_before_proxy_hooks_for_test, run_final_backend_header_policy_hooks_for_test,
        strip_route_owned_assertion_field_lines_for_test,
    };
    use ferrum_edge::proxy::headers::{
        field_names_equivalent_for_backends, merge_proxy_headers_preserving_repeated,
    };

    use super::jwks_auth_support::{build_rsa_jwks_from_pem, create_rs256_token};

    let private_key_pem = include_bytes!("../../../tests/fixtures/test_rsa_private.pem");
    let public_key_pem = include_bytes!("../../../tests/fixtures/test_rsa_public.pem");
    let consumer_index = ferrum_edge::consumer_index::ConsumerIndex::new(&[]);
    let owned = |name: &str| field_names_equivalent_for_backends(name, "x-app-user");
    let with_user = json!({"sub": "alice", "user": "alice"});
    let without_user = json!({"sub": "alice"});
    // (label, token claims, owner skipped by its trigger, value at the backend)
    let cases = [
        ("installed", &with_user, false, Some("alice")),
        ("missing claim", &without_user, false, None),
        ("skipped owner", &with_user, true, None),
    ];
    for (label, claims, skipped, expected) in cases {
        let token = create_rs256_token(claims, private_key_pem);
        let mut auth = make_plugin_config_with_json(
            "auth",
            "jwks_auth",
            json!({"providers": [{
                "jwks": build_rsa_jwks_from_pem(public_key_pem),
                "claim_headers": {"user": "X-App-User"}
            }]}),
            PluginScope::Proxy,
            Some("p1"),
        );
        if skipped {
            auth.trigger = Some(post_only_trigger());
        }
        // Runs after the owner's `before_proxy` and preserves the client's
        // `x_app_user` value under that spelling.
        let mut correlation = make_plugin_config_with_json(
            "corr",
            "correlation_id",
            json!({"header_name": "x_app_user", "inbound_policy": "preserve"}),
            PluginScope::Proxy,
            Some("p1"),
        );
        correlation.priority_override = Some(1500);
        let cache = PluginCache::new(&make_config(
            vec![make_proxy("p1", "/", vec!["auth", "corr"])],
            vec![auth, correlation],
        ))
        .unwrap();
        let view = cache.request_view("ferrum", "p1", ProxyProtocol::Http);
        let plugins = view.plugins();

        let mut raw = hyper::HeaderMap::new();
        raw.append("x_app_user", "alice".parse().unwrap());
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/api/orders".to_string(),
        );
        ctx.headers
            .insert("authorization".to_string(), format!("Bearer {token}"));
        ctx.headers.insert("x_app_user".into(), "alice".into());
        apply_request_view_trailer_policy_for_test(&mut ctx, &view);
        for plugin in plugins.iter() {
            plugin.on_request_received(&mut ctx).await;
        }
        let rejection = ferrum_edge::proxy::run_authentication_phase(
            AuthMode::Multi,
            plugins.as_slice(),
            &mut ctx,
            &consumer_index,
        )
        .await;
        assert!(rejection.is_none(), "{label}");
        let mut headers = ctx.headers.clone();
        let result = run_before_proxy_hooks_for_test(&plugins, &mut ctx, &mut headers).await;
        assert!(matches!(result, PluginResult::Continue), "{label}");
        // The later writer restored the client's alias spelling.
        assert_eq!(
            headers.get("x_app_user").map(String::as_str),
            Some("alice"),
            "{label}"
        );

        run_final_backend_header_policy_hooks_for_test(&plugins, &ctx, &mut headers);
        let expected_values: Vec<&str> = expected.into_iter().collect();
        let map_values: Vec<&str> = headers
            .iter()
            .filter(|(name, _)| owned(name.as_str()))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(map_values, expected_values, "{label}: map");
        assert_eq!(
            headers.get("x-app-user").map(String::as_str),
            expected,
            "{label}: the owner's own entry"
        );

        strip_route_owned_assertion_field_lines_for_test(&ctx, &mut raw);
        let mut merged = raw.clone();
        merge_proxy_headers_preserving_repeated(&mut merged, &headers);
        let merged_values: Vec<&str> = merged
            .iter()
            .filter(|(name, _)| owned(name.as_str()))
            .map(|(_, value)| value.to_str().unwrap())
            .collect();
        assert_eq!(merged_values, expected_values, "{label}: merge");

        let forwarded = collect_forwardable_websocket_headers_for_test(&raw, &headers);
        let forwarded_values: Vec<&str> = forwarded
            .iter()
            .filter(|(name, _)| owned(name.as_str()))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(forwarded_values, expected_values, "{label}: websocket");
    }
}

/// #7811: forging `ctx.metadata["grpc_web_mode"]` on an untranslated gRPC-Web
/// request targeting a route with gateway-asserted headers must NOT bypass
/// `refuse_untranslated_grpc_web_on_assertion_route` before `before_proxy`
/// hooks execute.
#[tokio::test]
async fn forged_grpc_web_mode_metadata_cannot_bypass_assertion_route_refusal() {
    use ferrum_edge::_test_support::{
        apply_request_view_trailer_policy_for_test, run_before_proxy_hooks_for_test,
        set_request_wire_protocol_for_test,
    };
    use ferrum_edge::config::types::HttpWireTransport;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct BeforeProxySpy(Arc<AtomicBool>);

    #[async_trait::async_trait]
    impl Plugin for BeforeProxySpy {
        fn name(&self) -> &str {
            "before_proxy_spy"
        }

        async fn before_proxy(
            &self,
            _ctx: &mut RequestContext,
            headers: &mut HashMap<String, String>,
        ) -> PluginResult {
            self.0.store(true, Ordering::SeqCst);
            // Rewrite `content-type` away from gRPC-Web so the independent
            // end-of-pass relabel check cannot mask a bypassed intake guard.
            headers.insert("content-type".to_string(), "application/json".to_string());
            PluginResult::Continue
        }
    }

    let plugin_configs = vec![claim_owning_jwks(true)];
    let ids: Vec<String> = plugin_configs.iter().map(|pc| pc.id.clone()).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let cache = PluginCache::new(&make_config(
        vec![make_proxy("p1", "/", ids)],
        plugin_configs,
    ))
    .unwrap();
    let view = cache.grpc_web_request_view("ferrum", "p1");
    let before_proxy_ran = Arc::new(AtomicBool::new(false));
    let mut plugins: Vec<Arc<dyn Plugin>> = view.plugins().iter().cloned().collect();
    plugins.push(Arc::new(BeforeProxySpy(Arc::clone(&before_proxy_ran))));

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/svc.Echo/Call".to_string(),
    );
    ctx.headers
        .insert("content-type".to_string(), GRPC_WEB_BINARY.to_string());
    // Simulate a custom plugin writing the plugin-writable metadata key without
    // any `grpc_web` translator having run on the request.
    ctx.metadata
        .insert("grpc_web_mode".to_string(), "binary".to_string());
    set_request_wire_protocol_for_test(&mut ctx, HttpWireTransport::Http2, true);
    apply_request_view_trailer_policy_for_test(&mut ctx, &view);

    let mut headers = ctx.headers.clone();
    match run_before_proxy_hooks_for_test(&plugins, &mut ctx, &mut headers).await {
        PluginResult::Reject { status_code, .. } => assert_eq!(
            status_code, 415,
            "untranslated gRPC-Web must still be refused with 415 despite forged grpc_web_mode"
        ),
        other => panic!("expected 415 refusal for untranslated gRPC-Web, got {other:?}"),
    }
    assert!(
        !before_proxy_ran.load(Ordering::SeqCst),
        "intake refusal must reject before any before_proxy hook executes"
    );
}

/// #7811: at plugin-cache build, emit a one-time structured WARN per custom
/// plugin that runs in the request phase, is not flagged auth/admission-gating,
/// and omits native gRPC and/or WebSocket support, without changing which
/// plugins run in any view.
#[test]
fn custom_request_phase_plugins_omitting_grpc_or_ws_warn_once_per_cache_build() {
    use ferrum_edge::_test_support::{
        log_unprotected_custom_request_plugins_for_test, prepend_proxy_plugin_for_test,
    };
    use ferrum_edge::plugins::{
        ALL_PROTOCOLS, HTTP_FAMILY_PROTOCOLS, HTTP_GRPC_PROTOCOLS, HTTP_ONLY_PROTOCOLS,
        PluginHooks, TCP_ONLY_PROTOCOLS, create_plugin,
    };

    const HTTP_WS_PROTOCOLS: &[ProxyProtocol] = &[ProxyProtocol::Http, ProxyProtocol::WebSocket];

    struct CustomProbe {
        name: &'static str,
        protocols: &'static [ProxyProtocol],
        is_auth: bool,
        gates_admission: bool,
        is_authorize: bool,
        hooks: PluginHooks,
        backend_path_resolution: bool,
        backend_admission: bool,
        final_backend_header_policy: bool,
        finalized_request_egress: bool,
        request_body_limit: Option<u64>,
    }

    impl CustomProbe {
        fn base(name: &'static str, protocols: &'static [ProxyProtocol]) -> Self {
            Self {
                name,
                protocols,
                is_auth: false,
                gates_admission: false,
                is_authorize: false,
                hooks: PluginHooks::NONE,
                backend_path_resolution: false,
                backend_admission: false,
                final_backend_header_policy: false,
                finalized_request_egress: false,
                request_body_limit: None,
            }
        }
    }

    #[async_trait::async_trait]
    impl Plugin for CustomProbe {
        fn name(&self) -> &str {
            self.name
        }

        fn supported_protocols(&self) -> &'static [ProxyProtocol] {
            self.protocols
        }

        fn is_auth_plugin(&self) -> bool {
            self.is_auth
        }

        fn gates_request_admission(&self) -> bool {
            self.gates_admission
        }

        fn is_authorize_plugin(&self) -> bool {
            self.is_authorize
        }

        fn lifecycle_hooks(&self) -> PluginHooks {
            self.hooks
        }

        fn requires_backend_path_resolution(&self) -> bool {
            self.backend_path_resolution
        }

        fn is_backend_admission_plugin(&self) -> bool {
            self.backend_admission
        }

        fn enforces_final_backend_header_policy(&self) -> bool {
            self.final_backend_header_policy
        }

        fn dispatches_finalized_request_egress(&self) -> bool {
            self.finalized_request_egress
        }

        fn enforced_request_body_limit(&self) -> Option<u64> {
            self.request_body_limit
        }
    }

    let http_only_default: Arc<dyn Plugin> = Arc::new(CustomProbe {
        is_authorize: true,
        hooks: PluginHooks::ALL,
        ..CustomProbe::base("custom_acl_default", HTTP_ONLY_PROTOCOLS)
    });
    let http_grpc_only: Arc<dyn Plugin> = Arc::new(CustomProbe {
        hooks: PluginHooks::BEFORE_PROXY,
        ..CustomProbe::base("custom_http_grpc_policy", HTTP_GRPC_PROTOCOLS)
    });
    let http_ws_only: Arc<dyn Plugin> = Arc::new(CustomProbe {
        hooks: PluginHooks::ON_REQUEST_RECEIVED,
        ..CustomProbe::base("custom_http_ws_policy", HTTP_WS_PROTOCOLS)
    });
    let backend_path_only: Arc<dyn Plugin> = Arc::new(CustomProbe {
        backend_path_resolution: true,
        ..CustomProbe::base("custom_backend_path_policy", HTTP_ONLY_PROTOCOLS)
    });
    let backend_admission_only: Arc<dyn Plugin> = Arc::new(CustomProbe {
        backend_admission: true,
        ..CustomProbe::base("custom_backend_admission_policy", HTTP_ONLY_PROTOCOLS)
    });
    let final_header_policy_only: Arc<dyn Plugin> = Arc::new(CustomProbe {
        final_backend_header_policy: true,
        ..CustomProbe::base("custom_final_header_policy", HTTP_ONLY_PROTOCOLS)
    });
    let finalized_egress_only: Arc<dyn Plugin> = Arc::new(CustomProbe {
        finalized_request_egress: true,
        ..CustomProbe::base("custom_finalized_egress_policy", HTTP_ONLY_PROTOCOLS)
    });
    let request_limit_only: Arc<dyn Plugin> = Arc::new(CustomProbe {
        request_body_limit: Some(1024),
        ..CustomProbe::base("custom_request_limit_policy", HTTP_ONLY_PROTOCOLS)
    });
    let hostile_name_plugin: Arc<dyn Plugin> = Arc::new(CustomProbe {
        is_authorize: true,
        hooks: PluginHooks::ALL,
        ..CustomProbe::base(DIAGNOSTIC_PLUGIN_ID, HTTP_ONLY_PROTOCOLS)
    });
    let impostor_cors: Arc<dyn Plugin> = Arc::new(CustomProbe {
        is_authorize: true,
        hooks: PluginHooks::ALL,
        ..CustomProbe::base("cors", HTTP_ONLY_PROTOCOLS)
    });
    let gated_custom: Arc<dyn Plugin> = Arc::new(CustomProbe {
        gates_admission: true,
        is_authorize: true,
        hooks: PluginHooks::ALL,
        ..CustomProbe::base("custom_gated_acl", HTTP_ONLY_PROTOCOLS)
    });
    let auth_custom: Arc<dyn Plugin> = Arc::new(CustomProbe {
        is_auth: true,
        gates_admission: true,
        hooks: PluginHooks::ALL,
        ..CustomProbe::base("custom_auth", HTTP_ONLY_PROTOCOLS)
    });
    let full_http_family: Arc<dyn Plugin> = Arc::new(CustomProbe {
        is_authorize: true,
        hooks: PluginHooks::ALL,
        ..CustomProbe::base("custom_http_family", HTTP_FAMILY_PROTOCOLS)
    });
    let all_proto_custom: Arc<dyn Plugin> = Arc::new(CustomProbe {
        is_authorize: true,
        hooks: PluginHooks::ALL,
        ..CustomProbe::base("custom_all_proto", ALL_PROTOCOLS)
    });
    let response_and_log_only: Arc<dyn Plugin> = Arc::new(CustomProbe {
        hooks: PluginHooks::AFTER_PROXY | PluginHooks::LOG,
        ..CustomProbe::base("custom_response_observer", HTTP_ONLY_PROTOCOLS)
    });
    let stream_only: Arc<dyn Plugin> = Arc::new(CustomProbe {
        is_authorize: true,
        hooks: PluginHooks::ALL,
        ..CustomProbe::base("custom_tcp_gate", TCP_ONLY_PROTOCOLS)
    });
    let builtin_cors = create_plugin("cors", &json!({"allowed_origins": ["*"]}))
        .unwrap()
        .unwrap();

    // Put `http_only_default` in globals AND in two proxy chains to verify the
    // warning is emitted strictly once per custom plugin per cache build.
    let globals = vec![
        Arc::clone(&http_only_default),
        Arc::clone(&builtin_cors),
        Arc::clone(&gated_custom),
        Arc::clone(&auth_custom),
    ];
    let proxy_a = vec![
        Arc::clone(&http_only_default),
        Arc::clone(&http_grpc_only),
        Arc::clone(&backend_path_only),
        Arc::clone(&final_header_policy_only),
        Arc::clone(&full_http_family),
        Arc::clone(&response_and_log_only),
    ];
    let proxy_b = vec![
        Arc::clone(&http_only_default),
        Arc::clone(&http_ws_only),
        Arc::clone(&backend_admission_only),
        Arc::clone(&finalized_egress_only),
        Arc::clone(&request_limit_only),
        Arc::clone(&hostile_name_plugin),
        Arc::clone(&impostor_cors),
        Arc::clone(&all_proto_custom),
        Arc::clone(&stream_only),
    ];

    let (_, records) = capture_cache_diagnostics(|| {
        log_unprotected_custom_request_plugins_for_test(
            &globals,
            &[proxy_a.as_slice(), proxy_b.as_slice()],
        );
    });

    let warnings: Vec<&serde_json::Value> = records
        .iter()
        .filter(|r| {
            r["level"] == "WARN"
                && r["fields"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("Custom request-phase plugin"))
        })
        .collect();
    let got: Vec<(&str, &str)> = warnings
        .iter()
        .map(|r| {
            (
                r["fields"]["plugin"].as_str().unwrap_or(""),
                r["fields"]["omitted_protocols"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("<redacted scalar>", "grpc,websocket"),
            ("cors", "grpc,websocket"),
            ("custom_acl_default", "grpc,websocket"),
            ("custom_backend_admission_policy", "grpc,websocket"),
            ("custom_backend_path_policy", "grpc,websocket"),
            ("custom_final_header_policy", "grpc,websocket"),
            ("custom_finalized_egress_policy", "grpc,websocket"),
            ("custom_http_grpc_policy", "websocket"),
            ("custom_http_ws_policy", "grpc"),
            ("custom_request_limit_policy", "grpc,websocket"),
        ],
        "expected exactly one warning per unprotected custom request-phase plugin: {warnings:?}"
    );
    for w in &warnings {
        let message = w["fields"]["message"].as_str().unwrap_or("");
        assert!(message.contains("supported_protocols()"), "{message}");
        assert!(message.contains("gates_request_admission()"), "{message}");
    }

    // Real PluginCache: built-in HTTP-only plugins emit zero warnings; adding an
    // unprotected custom plugin emits one WARN without changing which plugins
    // run or marking the gRPC/WebSocket views as refusing.
    let builtin_config = make_config(
        vec![make_proxy("p1", "/", vec!["c1"])],
        vec![make_plugin_config_with_json(
            "c1",
            "cors",
            json!({"allowed_origins": ["*"]}),
            PluginScope::Proxy,
            Some("p1"),
        )],
    );
    let (cache, builtin_records) =
        capture_cache_diagnostics(|| PluginCache::new(&builtin_config).unwrap());
    assert!(
        !builtin_records.iter().any(|r| {
            r["fields"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("Custom request-phase plugin"))
        }),
        "built-in plugins must not emit custom-plugin warnings: {builtin_records:?}"
    );
    let (_, prepend_records) = capture_cache_diagnostics(|| {
        prepend_proxy_plugin_for_test(&cache, "ferrum", "p1", Arc::clone(&http_only_default))
            .unwrap();
    });
    let prepend_warns: Vec<&serde_json::Value> = prepend_records
        .iter()
        .filter(|r| {
            r["level"] == "WARN"
                && r["fields"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("Custom request-phase plugin"))
        })
        .collect();
    assert_eq!(prepend_warns.len(), 1, "{prepend_warns:?}");
    assert_eq!(prepend_warns[0]["fields"]["plugin"], "custom_acl_default");
    assert_eq!(
        prepend_warns[0]["fields"]["omitted_protocols"],
        "grpc,websocket"
    );
    // No silent behaviour change: gRPC and WebSocket views still omit the
    // plugin and are not marked OMITS_ROUTE_ADMISSION_POLICY.
    for proto in [ProxyProtocol::Grpc, ProxyProtocol::WebSocket] {
        let view = cache.request_view("ferrum", "p1", proto);
        assert!(
            !view
                .capabilities()
                .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY),
            "{proto:?} view must not change admission behaviour"
        );
        assert!(
            !view
                .plugins()
                .iter()
                .any(|p| p.name() == "custom_acl_default"),
            "{proto:?} view must still omit the HTTP-only custom plugin"
        );
    }
}
