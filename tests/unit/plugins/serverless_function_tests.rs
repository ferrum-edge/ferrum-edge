use bytes::Bytes;
use ferrum_edge::plugins::serverless_function::{ServerlessFunction, redact_serverless_url};
use ferrum_edge::plugins::{HTTP_GRPC_PROTOCOLS, Plugin, PluginHttpClient, PluginResult, priority};
use serde_json::{Value, json};
use std::collections::HashMap;

use super::plugin_utils::{create_test_context, normalize_compressed_request_for_plugin_test};

/// RAII guard over the single process-wide environment lock.
///
/// This is the single process-wide lock, not a file-private one. These tests
/// write `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_DEFAULT_REGION`, which
/// any other env-reading test in the binary could observe, so every suite that
/// touches the process environment must serialize against this one.
/// The guard also restores every variable it saved, so a fixture value — or a
/// panicking assertion — cannot leak into a later test in the binary.
use crate::unit::env_lock::EnvGuard;

/// Reader/writer discipline for this file's process-global provider credentials.
///
/// `ServerlessFunction::new` resolves an absent credential from the process
/// environment (`AWS_*`, `FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY`,
/// `FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN`), so almost every
/// construction below is
/// an environment READ. A test that publishes a fixture value therefore has to
/// exclude every other test in this file, not merely the other writers: owning
/// the environment lock orders writers against each other while an unlocked
/// reader still races them. `#[serial(serverless_env)]` marks a writer,
/// `#[parallel(serverless_env)]` marks a reader, and readers keep running
/// concurrently with one another.
///
/// The gate stops at this file, so no fixture value may be one that makes
/// admission FAIL: sibling files in the same binary (`plugin_cache_tests`,
/// `request_deduplication_tests`, `plugin_utils::minimal_plugin_config`)
/// construct credential-less serverless plugins too, and nothing here can
/// exclude them. See `test_environment_resolved_credentials_are_validated_too`.
use serial_test::{parallel, serial};

/// Test shim for the finalized-request-egress phase.
///
/// The plugin no longer has a `before_proxy` hook: it dispatches in the
/// finalized-request-egress phase over an immutable backend-visible snapshot
/// (GHSA-4vr5-4wm3-x5xv). These tests stage that representation on the context
/// exactly as the proxy would, so the shim derives the finalized body from the
/// staged buffer and folds the backend header overlay back into the mutable
/// header map the tests inspect.
#[allow(async_fn_in_trait)]
trait FinalizedEgressTestExt {
    async fn finalized_egress(
        &self,
        ctx: &mut ferrum_edge::plugins::RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult;
}

impl<T: Plugin + ?Sized> FinalizedEgressTestExt for T {
    async fn finalized_egress(
        &self,
        ctx: &mut ferrum_edge::plugins::RequestContext,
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
        let result = self
            .dispatch_finalized_request_egress(ctx, &snapshot, &body, &mut overlay)
            .await;
        headers.extend(overlay);
        result
    }
}

fn default_client() -> PluginHttpClient {
    PluginHttpClient::default()
}

/// Helper: extract the error string from a Result<ServerlessFunction, String>.
fn expect_err(result: Result<ServerlessFunction, String>) -> String {
    match result {
        Err(e) => e,
        Ok(_) => panic!("Expected Err, got Ok"),
    }
}

/// Every process-global variable `ServerlessFunction::new` can resolve a
/// provider credential or endpoint from.
const PROVIDER_ENV_VARS: [&str; 11] = [
    "AWS_DEFAULT_REGION",
    "AWS_REGION",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_LAMBDA_FUNCTION_NAME",
    "AWS_LAMBDA_ENDPOINT_URL",
    "FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY",
    "FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN",
    // Former ambient fallbacks: kept in the cleared set so the regression
    // below can prove they are no longer read.
    "AZURE_FUNCTIONS_KEY",
    "GCP_CLOUD_FUNCTIONS_BEARER_TOKEN",
];

/// Own the process-wide environment lock with every provider variable saved for
/// restoration on drop, starting from a cleared environment.
///
/// Callers must also be `#[serial(serverless_env)]`: the guard excludes other
/// lock holders, the attribute excludes this file's readers.
fn cleared_provider_env() -> EnvGuard {
    let env = EnvGuard::new(&PROVIDER_ENV_VARS);
    for key in PROVIDER_ENV_VARS {
        env.unset(key);
    }
    env
}

// ---------------------------------------------------------------------------
// Plugin basics
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_plugin_name_and_priority() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://my-func.azurewebsites.net/api/transform"
        }),
        default_client(),
    )
    .unwrap();

    assert_eq!(plugin.name(), "serverless_function");
    assert_eq!(plugin.priority(), priority::SERVERLESS_FUNCTION);
}

#[test]
#[parallel(serverless_env)]
fn test_supported_protocols() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "gcp_cloud_functions",
            "function_url": "https://us-central1-project.cloudfunctions.net/my-func"
        }),
        default_client(),
    )
    .unwrap();

    assert_eq!(plugin.supported_protocols(), HTTP_GRPC_PROTOCOLS);
}

/// A `pre_proxy` function publishes backend-visible request headers through the
/// finalized-request-egress overlay, which lands even later than the
/// `before_proxy` write it replaced. The capability must keep reporting that
/// mutation so the `request_deduplication` / `response_caching` ordering gates
/// still fire, and so runtime construction agrees with the pure candidate view
/// in `plugin_cache::ServerlessSecurityCompositionPlugin`.
#[test]
#[parallel(serverless_env)]
fn pre_proxy_mode_still_reports_backend_visible_header_mutation() {
    let pre_proxy = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://my-func.azurewebsites.net/api/transform"
        }),
        default_client(),
    )
    .unwrap();
    assert!(
        pre_proxy.modifies_request_headers(),
        "pre_proxy injects backend request headers through the finalized-egress overlay"
    );

    let terminate = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "mode": "terminate",
            "function_url": "https://my-func.azurewebsites.net/api/transform"
        }),
        default_client(),
    )
    .unwrap();
    assert!(
        !terminate.modifies_request_headers(),
        "terminate answers the client and never reaches a backend request"
    );
}

#[test]
#[parallel(serverless_env)]
fn test_warmup_hostnames() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://my-func.azurewebsites.net/api/transform"
        }),
        default_client(),
    )
    .unwrap();

    let hostnames = plugin.warmup_hostnames();
    assert_eq!(hostnames, vec!["my-func.azurewebsites.net".to_string()]);
}

#[test]
#[parallel(serverless_env)]
fn test_warmup_hostnames_unbrackets_ipv6_function_url() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://[2001:db8::20]:9443/api/transform"
        }),
        default_client(),
    )
    .unwrap();

    assert_eq!(plugin.warmup_hostnames(), vec!["2001:db8::20".to_string()]);
}

#[test]
#[parallel(serverless_env)]
fn test_warmup_hostnames_aws() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "aws_function_name": "my-function"
        }),
        default_client(),
    )
    .unwrap();

    let hostnames = plugin.warmup_hostnames();
    assert_eq!(
        hostnames,
        vec!["lambda.us-east-1.amazonaws.com".to_string()]
    );
}

#[test]
#[parallel(serverless_env)]
fn test_warmup_hostnames_aws_endpoint_ipv6_override() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key": "secret",
            "aws_function_name": "my-function",
            "aws_endpoint_url": "http://[2001:db8::30]:4566",
            "allow_plaintext": true
        }),
        default_client(),
    )
    .unwrap();

    assert_eq!(plugin.warmup_hostnames(), vec!["2001:db8::30".to_string()]);
}

// ---------------------------------------------------------------------------
// Config validation
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_non_object_config_rejects() {
    for config in [Value::Null, json!("bad"), json!([]), json!(42)] {
        let err = expect_err(ServerlessFunction::new(&config, default_client()));
        assert!(err.contains("config must be an object"), "got: {err}");
    }
}

#[test]
#[parallel(serverless_env)]
fn test_unknown_fields_are_rejected_deterministically() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "forwad_body": true,
            "z_future_field": false
        }),
        default_client(),
    ));
    // Sorted, each qualified with its path, in one diagnostic.
    assert!(
        err.contains(
            "\"config.forwad_body\" (did you mean `forward_body`?), \"config.z_future_field\""
        ),
        "got: {err}"
    );
}

#[test]
#[parallel(serverless_env)]
fn test_explicit_null_diagnostics_distinguish_required_and_optional_fields() {
    for field in [
        "provider",
        "function_url",
        "mode",
        "aws_region",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_function_name",
        "aws_session_token",
        "aws_qualifier",
        "aws_endpoint_url",
        "azure_function_key",
        "gcp_bearer_token",
        "forward_body",
        "forward_headers",
        "forward_query_params",
        "timeout_ms",
        "max_response_body_bytes",
        "on_error",
        "error_status_code",
    ] {
        let mut config = json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func"
        });
        config[field] = Value::Null;
        let err = expect_err(ServerlessFunction::new(&config, default_client()));
        assert!(err.contains(field), "field={field}, got: {err}");
        assert!(
            err.contains("must not be null"),
            "field={field}, got: {err}"
        );
        if matches!(field, "provider" | "function_url") {
            assert!(
                err.contains("is required"),
                "required field={field}, got: {err}"
            );
            assert!(
                !err.contains("omit the field"),
                "required field received optional guidance: field={field}, got: {err}"
            );
        } else {
            assert!(
                err.contains("omit the field instead"),
                "optional field={field}, got: {err}"
            );
            assert!(
                !err.contains("is required"),
                "optional field received required guidance: field={field}, got: {err}"
            );
        }
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(err), &[]);
        assert!(
            rendered.contains(&format!("`{field}`")),
            "field={field}, got: {rendered}"
        );
    }
}

#[test]
#[parallel(serverless_env)]
fn test_function_urls_reject_userinfo_without_echoing_credentials() {
    let secret = "url-password-do-not-echo";
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("https://trigger:{secret}@example.com/api/run")
        }),
        default_client(),
    ));
    assert!(err.contains("must not contain URL userinfo"));
    assert!(
        !err.contains(secret),
        "credential leaked in config error: {err}"
    );
}

#[test]
#[parallel(serverless_env)]
fn test_function_urls_reject_fragments_that_clients_do_not_send() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "gcp_cloud_functions",
            "function_url": "https://example.com/api/run#credential"
        }),
        default_client(),
    ));
    assert!(
        err.contains("must not contain a URL fragment"),
        "got: {err}"
    );
    assert!(
        !err.contains("credential"),
        "fragment leaked in config error: {err}"
    );
}

#[test]
#[parallel(serverless_env)]
fn test_function_url_diagnostic_form_redacts_path_and_query_credentials() {
    let raw = "https://functions.example/private/signed-secret?code=query-secret";
    let diagnostic = redact_serverless_url(raw);
    assert_eq!(
        diagnostic,
        "https://functions.example/[REDACTED_PATH]?[REDACTED_QUERY]"
    );
    assert!(!diagnostic.contains("signed-secret"));
    assert!(!diagnostic.contains("query-secret"));
}

#[test]
#[parallel(serverless_env)]
fn test_aws_endpoint_override_rejects_non_origin_components() {
    for (endpoint, expected_error) in [
        ("https://example.com/lambda", "must be an HTTP(S) origin"),
        (
            "https://example.com?token=secret",
            "must be an HTTP(S) origin",
        ),
        (
            "https://example.com#fragment",
            "must not contain a URL fragment",
        ),
    ] {
        let err = expect_err(ServerlessFunction::new(
            &json!({
                "provider": "aws_lambda",
                "aws_region": "us-east-1",
                "aws_access_key_id": "AKIATEST",
                "aws_secret_access_key": "secret",
                "aws_function_name": "fn",
                "aws_endpoint_url": endpoint
            }),
            default_client(),
        ));
        assert!(err.contains(expected_error), "got: {err}");
    }
}

#[test]
#[parallel(serverless_env)]
fn test_final_error_status_boundaries_are_accepted() {
    for status in [400, 599] {
        ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": "https://example.com/func",
                "azure_function_key": "boundary-fixture-key",
                "error_status_code": status
            }),
            default_client(),
        )
        .unwrap_or_else(|error| panic!("status={status} should be accepted: {error}"));
    }
}

#[test]
#[parallel(serverless_env)]
fn test_missing_provider_rejects() {
    let err = expect_err(ServerlessFunction::new(&json!({}), default_client()));
    assert!(err.contains("provider"));
}

#[test]
#[parallel(serverless_env)]
fn test_unknown_provider_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "oracle_functions",
            "function_url": "https://example.com/func"
        }),
        default_client(),
    ));
    assert!(err.contains("unknown `provider`"));
}

#[test]
#[parallel(serverless_env)]
fn test_azure_missing_url_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({ "provider": "azure_functions" }),
        default_client(),
    ));
    assert!(err.contains("function_url"));
}

#[test]
#[parallel(serverless_env)]
fn test_gcp_missing_url_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({ "provider": "gcp_cloud_functions" }),
        default_client(),
    ));
    assert!(err.contains("function_url"));
}

#[test]
#[parallel(serverless_env)]
fn test_aws_rejects_invalid_ignored_function_url() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "function_url": "not-a-url",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret",
            "aws_function_name": "my-func"
        }),
        default_client(),
    ));
    assert!(err.contains("invalid `function_url`"), "got: {err}");
}

#[test]
#[serial(serverless_env)]
fn test_aws_missing_region_rejects() {
    let _env = cleared_provider_env();
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret",
            "aws_function_name": "my-func"
        }),
        default_client(),
    ));
    assert!(err.contains("aws_region"));
}

#[test]
#[serial(serverless_env)]
fn test_aws_missing_access_key_rejects() {
    let _env = cleared_provider_env();
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_secret_access_key": "secret",
            "aws_function_name": "my-func"
        }),
        default_client(),
    ));
    assert!(err.contains("aws_access_key_id"));
}

#[test]
#[serial(serverless_env)]
fn test_aws_missing_secret_key_rejects() {
    let _env = cleared_provider_env();
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIATEST",
            "aws_function_name": "my-func"
        }),
        default_client(),
    ));
    assert!(err.contains("aws_secret_access_key"));
}

#[test]
#[serial(serverless_env)]
fn test_aws_missing_function_name_rejects() {
    let _env = cleared_provider_env();
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret"
        }),
        default_client(),
    ));
    assert!(err.contains("aws_function_name"));
}

#[test]
#[parallel(serverless_env)]
fn test_invalid_url_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "not-a-url"
        }),
        default_client(),
    ));
    assert!(err.contains("invalid `function_url`"));
}

#[test]
#[parallel(serverless_env)]
fn test_non_http_url_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "ftp://example.com/func"
        }),
        default_client(),
    ));
    assert!(err.contains("http:// or https://"));
}

#[test]
#[parallel(serverless_env)]
fn test_function_url_empty_authority_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https:///api/transform"
        }),
        default_client(),
    ));
    assert!(err.contains("function_url"));
    assert!(err.contains("hostname or IP address"));
}

// Regression: a malformed `aws_endpoint_url` must be rejected at plugin
// construction (parity with `function_url` on Azure / GCP). Pre-fix the
// override flowed straight into the Lambda invoke URL builder, so a
// scheme-less value like `localhost:4566` only surfaced at request time
// as an opaque reqwest invoke error instead of a deterministic config
// rejection.
#[test]
#[parallel(serverless_env)]
fn test_aws_endpoint_url_missing_scheme_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret",
            "aws_function_name": "fn",
            "aws_endpoint_url": "localhost:4566",
        }),
        default_client(),
    ));
    assert!(
        err.contains("aws_endpoint_url"),
        "error should reference the field that was rejected: {err}"
    );
}

#[test]
#[parallel(serverless_env)]
fn test_aws_endpoint_url_non_http_scheme_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret",
            "aws_function_name": "fn",
            "aws_endpoint_url": "tcp://localhost:4566",
        }),
        default_client(),
    ));
    assert!(err.contains("aws_endpoint_url"));
    assert!(err.contains("http:// or https://"));
}

#[test]
#[parallel(serverless_env)]
fn test_aws_endpoint_url_empty_authority_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret",
            "aws_function_name": "fn",
            "aws_endpoint_url": "http:///lambda",
        }),
        default_client(),
    ));
    assert!(err.contains("aws_endpoint_url"));
    assert!(err.contains("hostname or IP address"));
}

#[test]
#[parallel(serverless_env)]
fn test_aws_endpoint_url_valid_accepts() {
    // Happy path — the override must work as the test harness relies on it.
    ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret",
            "aws_function_name": "fn",
            "aws_endpoint_url": "http://127.0.0.1:4566",
        }),
        default_client(),
    )
    .expect("valid http aws_endpoint_url should be accepted");
}

#[test]
#[parallel(serverless_env)]
fn test_cleartext_endpoints_need_the_opt_in_off_loopback() {
    let aws = |endpoint: &str, opt_in: Option<bool>| {
        let mut config = json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret",
            "aws_function_name": "fn",
            "aws_endpoint_url": endpoint,
        });
        if let Some(flag) = opt_in {
            config["allow_plaintext"] = json!(flag);
        }
        config
    };
    let azure = |url: &str, opt_in: Option<bool>| {
        let mut config = json!({"provider": "azure_functions", "function_url": url});
        if let Some(flag) = opt_in {
            config["allow_plaintext"] = json!(flag);
        }
        config
    };
    for (config, field) in [
        (aws("http://lambda.internal:4566", None), "aws_endpoint_url"),
        (
            aws("http://localhost:4566", Some(false)),
            "aws_endpoint_url",
        ),
        (azure("http://func.internal/api/run", None), "function_url"),
        (azure("http://127.1/api/run", None), "function_url"),
    ] {
        let err = expect_err(ServerlessFunction::new(&config, default_client()));
        assert!(
            err.contains(field) && err.contains("allow_plaintext"),
            "got: {err}"
        );
    }
    for config in [
        aws("http://lambda.internal:4566", Some(true)),
        aws("http://[::1]:4566", None),
        azure("http://func.internal/api/run", Some(true)),
        azure("http://127.0.0.1:7071/api/run", None),
        azure("https://func.internal/api/run", None),
    ] {
        ServerlessFunction::new(&config, default_client())
            .unwrap_or_else(|error| panic!("{config} must be admitted: {error}"));
    }
    let err = expect_err(ServerlessFunction::new(
        &azure("https://func.internal/api/run", None)
            .as_object()
            .map(|object| {
                let mut object = object.clone();
                object.insert("allow_plaintext".to_string(), json!("yes"));
                serde_json::Value::Object(object)
            })
            .unwrap(),
        default_client(),
    ));
    assert!(
        err.contains("`allow_plaintext` must be a boolean"),
        "got: {err}"
    );
}

/// `allow_plaintext` is boolean-only: schema and runtime both refuse null.
#[test]
#[parallel(serverless_env)]
fn test_allow_plaintext_null_is_refused_by_schema_and_runtime() {
    let config = json!({
        "provider": "azure_functions",
        "function_url": "https://functions.example/run",
        "allow_plaintext": null
    });
    expect_err(ServerlessFunction::new(&config, default_client()));
    assert!(ferrum_edge::plugins::validate_plugin_config("serverless_function", &config).is_err());
    let spec: serde_json::Value =
        serde_yaml::from_str(include_str!("../../../openapi.yaml")).expect("openapi.yaml parses");
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/components/schemas/ServerlessFunctionConfig",
        "components": spec["components"].clone()
    });
    let validator = jsonschema::draft202012::options()
        .build(&schema)
        .expect("schema compiles");
    assert!(!validator.is_valid(&config));
    let mut ok = config.clone();
    ok["allow_plaintext"] = json!(false);
    assert!(validator.is_valid(&ok));
    assert!(ServerlessFunction::new(&ok, default_client()).is_ok());
}

#[test]
#[parallel(serverless_env)]
fn test_zero_timeout_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "timeout_ms": 0
        }),
        default_client(),
    ));
    assert!(err.contains("timeout_ms"));
}

#[test]
#[parallel(serverless_env)]
fn test_unknown_mode_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "mode": "terminat"   // typo
        }),
        default_client(),
    ));
    assert!(err.contains("unknown `mode`"), "got: {}", err);
}

#[test]
#[parallel(serverless_env)]
fn test_unknown_on_error_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "on_error": "ignore"  // not a valid action
        }),
        default_client(),
    ));
    assert!(err.contains("unknown `on_error`"), "got: {}", err);
}

#[test]
#[parallel(serverless_env)]
fn test_zero_max_response_body_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "max_response_body_bytes": 0
        }),
        default_client(),
    ));
    assert!(err.contains("max_response_body_bytes"), "got: {}", err);
}

#[test]
#[parallel(serverless_env)]
fn test_error_status_code_below_400_rejects() {
    for status in [100, 199, 399] {
        let err = expect_err(ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": "https://example.com/func",
                "error_status_code": status
            }),
            default_client(),
        ));
        assert!(
            err.contains("error_status_code"),
            "status={status}, got: {err}"
        );
    }
}

#[test]
#[parallel(serverless_env)]
fn test_error_status_code_above_599_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "error_status_code": 600
        }),
        default_client(),
    ));
    assert!(err.contains("error_status_code"), "got: {}", err);
}

#[test]
#[parallel(serverless_env)]
fn test_non_string_mode_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "mode": 42
        }),
        default_client(),
    ));
    assert!(err.contains("`mode` must be a string"), "got: {}", err);
}

#[test]
#[parallel(serverless_env)]
fn test_non_bool_forward_body_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "forward_body": "yes"
        }),
        default_client(),
    ));
    assert!(
        err.contains("`forward_body` must be a boolean"),
        "got: {}",
        err
    );
}

#[test]
#[parallel(serverless_env)]
fn test_non_bool_forward_query_params_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "forward_query_params": 1
        }),
        default_client(),
    ));
    assert!(
        err.contains("`forward_query_params` must be a boolean"),
        "got: {}",
        err
    );
}

#[test]
#[parallel(serverless_env)]
fn test_invalid_forward_headers_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "forward_headers": ["X-Request-ID", "bad header"]
        }),
        default_client(),
    ));
    assert!(err.contains("valid HTTP header name"), "got: {}", err);
}

#[test]
#[parallel(serverless_env)]
fn test_non_array_forward_headers_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "forward_headers": "X-Request-ID"
        }),
        default_client(),
    ));
    assert!(
        err.contains("`forward_headers` must be an array"),
        "got: {}",
        err
    );
}

#[test]
#[parallel(serverless_env)]
fn test_non_integer_timeout_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "timeout_ms": "5000"
        }),
        default_client(),
    ));
    assert!(
        err.contains("`timeout_ms` must be an unsigned integer"),
        "got: {}",
        err
    );
}

#[test]
#[parallel(serverless_env)]
fn test_non_string_on_error_rejects() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "on_error": true
        }),
        default_client(),
    ));
    assert!(err.contains("`on_error` must be a string"), "got: {}", err);
}

// ---------------------------------------------------------------------------
// Valid configurations
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_aws_lambda_with_qualifier() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "eu-west-1",
            "aws_access_key_id": "AKIATEST",
            "aws_secret_access_key": "secret",
            "aws_function_name": "my-function",
            "aws_qualifier": "prod"
        }),
        default_client(),
    )
    .unwrap();

    assert_eq!(plugin.name(), "serverless_function");
    let hostnames = plugin.warmup_hostnames();
    assert_eq!(
        hostnames,
        vec!["lambda.eu-west-1.amazonaws.com".to_string()]
    );
}

#[test]
#[parallel(serverless_env)]
fn test_azure_with_function_key() {
    let result = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://my-func.azurewebsites.net/api/check",
            "azure_function_key": "my-secret-key"
        }),
        default_client(),
    );
    assert!(result.is_ok());
}

#[test]
#[parallel(serverless_env)]
fn test_gcp_with_bearer_token() {
    let result = ServerlessFunction::new(
        &json!({
            "provider": "gcp_cloud_functions",
            "function_url": "https://us-central1-project.cloudfunctions.net/my-func",
            "gcp_bearer_token": "ya29.example-token"
        }),
        default_client(),
    );
    assert!(result.is_ok());
}

#[test]
#[parallel(serverless_env)]
fn test_terminate_mode() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "mode": "terminate"
        }),
        default_client(),
    )
    .unwrap();

    // terminate mode doesn't modify headers — it short-circuits via RejectBinary
    assert!(!plugin.modifies_request_headers());
}

#[test]
#[parallel(serverless_env)]
fn test_pre_proxy_mode_uses_finalized_header_overlay() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "mode": "pre_proxy"
        }),
        default_client(),
    )
    .unwrap();

    assert!(
        plugin.modifies_request_headers(),
        "pre_proxy must advertise its finalized backend-header overlay to replay/cache ordering"
    );
    assert!(plugin.dispatches_finalized_request_egress());
}

// ---------------------------------------------------------------------------
// Body buffering flags
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_body_buffering_disabled_by_default() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func"
        }),
        default_client(),
    )
    .unwrap();

    assert!(!plugin.requires_request_body_before_before_proxy());

    let ctx = create_test_context();
    assert!(!plugin.should_buffer_request_body(&ctx));
}

#[test]
#[parallel(serverless_env)]
fn test_body_buffering_enabled_with_forward_body() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "forward_body": true
        }),
        default_client(),
    )
    .unwrap();

    assert!(plugin.requires_request_body_before_before_proxy());

    // Every method and representation is buffered losslessly.
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    assert!(plugin.should_buffer_request_body(&ctx));

    assert!(plugin.needs_request_body_bytes());
    assert!(!plugin.needs_request_body_text());

    ctx.method = "GET".to_string();
    assert!(plugin.should_buffer_request_body(&ctx));

    ctx.method = "POST".to_string();
    ctx.headers
        .insert("content-type".to_string(), "text/plain".to_string());
    assert!(plugin.should_buffer_request_body(&ctx));
}

// ---------------------------------------------------------------------------
// Default config values
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_default_mode_is_pre_proxy() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func"
        }),
        default_client(),
    )
    .unwrap();

    // Default mode is pre_proxy, dispatched through finalized request egress.
    assert!(
        plugin.modifies_request_headers(),
        "the default pre_proxy mode must publish its backend-visible header mutation capability"
    );
    assert!(plugin.dispatches_finalized_request_egress());
}

#[test]
#[parallel(serverless_env)]
fn test_default_on_error_is_reject() {
    let result = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func"
        }),
        default_client(),
    );
    assert!(result.is_ok());
}

// ---------------------------------------------------------------------------
// before_proxy — invocation against unreachable host (error handling)
// ---------------------------------------------------------------------------

#[tokio::test]
#[parallel(serverless_env)]
async fn test_before_proxy_error_reject_mode() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "http://127.0.0.1:1/unreachable",
            "on_error": "reject",
            "error_status_code": 503,
            "timeout_ms": 500
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Reject { status_code, .. } => {
            assert_eq!(status_code, 503);
        }
        other => panic!("Expected Reject, got {:?}", other),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_before_proxy_error_continue_mode() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "http://127.0.0.1:1/unreachable",
            "on_error": "continue",
            "timeout_ms": 500
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Continue => {
            assert_eq!(
                ctx.metadata
                    .get("serverless_function.standalone.error_class")
                    .map(String::as_str),
                Some("invocation_failed")
            );
        }
        other => panic!("Expected Continue, got {:?}", other),
    }
}

// ---------------------------------------------------------------------------
// Terminate mode + native gRPC unary contract
// ---------------------------------------------------------------------------

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_rejects_grpc_web_requests() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "mode": "terminate"
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.headers.insert(
        "content-type".to_string(),
        "application/grpc-web+proto".to_string(),
    );
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/grpc-web+proto".to_string(),
    );

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 500);
            assert!(body.contains("does not support gRPC-Web"));
        }
        other => panic!("Expected Reject for gRPC-Web terminate, got {:?}", other),
    }
}

/// Negative control for the ordering hazard: `grpc_web` (priority 260) rewrites
/// `content-type` to `application/grpc` long before `serverless_function`
/// (3025) runs, so a translated browser request reaches `before_proxy` looking
/// exactly like native gRPC. Header inspection alone would frame a native unary
/// response for a client that can only read gRPC-Web body-framed trailers.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_rejects_translated_grpc_web_requests() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "mode": "terminate"
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ferrum_edge::_test_support::retain_grpc_web_client_content_type_for_test(
        &mut ctx,
        "application/grpc-web+proto",
    );
    // The rewrite `grpc_web` already performed on both header views.
    ctx.headers
        .insert("content-type".to_string(), "application/grpc".to_string());
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 500);
            assert!(body.contains("does not support gRPC-Web"));
        }
        other => panic!(
            "Expected Reject for translated gRPC-Web terminate, got {:?}",
            other
        ),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_frames_native_grpc_unary_response() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let protobuf = b"\x08\x01";
    let message_base64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, protobuf);
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grpc_status": 0,
            "grpc_message": "ok",
            "message_base64": message_base64,
            "trailers": { "x-function": "terminate" }
        })))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    let (reject_body, reject_headers) = match plugin.finalized_egress(&mut ctx, &mut headers).await
    {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/grpc")
            );
            assert_eq!(headers.get("grpc-status").map(String::as_str), Some("0"));
            assert_eq!(headers.get("grpc-message").map(String::as_str), Some("ok"));
            assert_eq!(
                headers.get("x-function").map(String::as_str),
                Some("terminate")
            );
            let framed = frame_terminate_message(protobuf);
            assert_eq!(body, framed);
            (body, headers)
        }
        other => panic!(
            "Expected RejectBinary framed gRPC response, got {:?}",
            other
        ),
    };

    // End-to-end state transition: the provenance the plugin stamped is what
    // authorizes the shared normalizer to emit DATA + terminal trailers, and the
    // emitter-side predicate every gRPC writer reads agrees.
    let normalized = ferrum_edge::_test_support::normalize_reject_response_with_context(
        &ctx,
        http::StatusCode::OK,
        &reject_body,
        &reject_headers,
        true,
    );
    assert_eq!(normalized.body, reject_body.as_ref());
    let emitted_trailers = ferrum_edge::_test_support::framed_unary_reject_trailers(&normalized)
        .expect("plugin-stamped provenance must authorize DATA + trailers");
    assert_eq!(
        emitted_trailers.get("grpc-status").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        emitted_trailers.get("grpc-message").map(String::as_str),
        Some("ok")
    );
    assert_eq!(
        emitted_trailers.get("x-function").map(String::as_str),
        Some("terminate")
    );
    assert!(
        !normalized.headers.contains_key("x-function"),
        "custom terminal metadata belongs in trailers, not the HEADERS block"
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_native_grpc_malformed_contract_fails_closed() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "timeout_ms": 5000,
            "on_error": "continue"
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("invalid_grpc_terminate_response"));
        }
        other => panic!("Expected fail-closed Reject, got {:?}", other),
    }
}

#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_contract_rejects_streaming_and_reserved_trailers() {
    let streaming_err =
        ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test(
            200,
            br#"{"grpc_status":0,"streaming":true}"#,
            1024,
        )
        .unwrap_err();
    assert!(streaming_err.contains("uncompressed unary"));

    let reserved_err =
        ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test(
            200,
            br#"{"grpc_status":0,"trailers":{"grpc-status":"9"}}"#,
            1024,
        )
        .unwrap_err();
    assert!(reserved_err.contains("protocol-owned"));
}

fn framed_grpc_terminate_reject_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers.insert("grpc-status".to_string(), "0".to_string());
    headers.insert("x-custom".to_string(), "trail".to_string());
    headers
}

fn framed_grpc_terminate_trailers() -> HashMap<String, String> {
    let mut trailers = HashMap::new();
    trailers.insert("grpc-status".to_string(), "0".to_string());
    trailers.insert("x-custom".to_string(), "trail".to_string());
    trailers
}

fn frame_terminate_message(message: &[u8]) -> Bytes {
    ferrum_edge::plugins::serverless_function::test_helpers::frame_uncompressed_unary_grpc_message_test(
        message,
    )
    .unwrap()
}

#[test]
#[parallel(serverless_env)]
fn test_normalize_reject_preserves_framed_unary_grpc_body() {
    use ferrum_edge::_test_support::{
        framed_unary_reject_trailers, normalize_reject_response_with_context,
        set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let framed = frame_terminate_message(b"hello");
    let headers = framed_grpc_terminate_reject_headers();

    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        &framed,
        framed_grpc_terminate_trailers(),
    );

    let normalized =
        normalize_reject_response_with_context(&ctx, StatusCode::OK, &framed, &headers, true);
    assert_eq!(normalized.http_status, StatusCode::OK);
    assert_eq!(normalized.body, framed.as_ref());
    assert_eq!(normalized.grpc_status, Some(0));
    assert_eq!(
        normalized.headers.get("content-type").map(String::as_str),
        Some("application/grpc")
    );
    assert!(!normalized.headers.contains_key("grpc-status"));
    assert_eq!(
        normalized
            .grpc_trailers
            .get("grpc-status")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        normalized.grpc_trailers.get("x-custom").map(String::as_str),
        Some("trail")
    );

    // The emitter-side decision every gRPC reject writer shares — the H1/H2
    // body builder, the direct-H3 writer, and both H3 cross-protocol writers.
    // `Some` is what makes DATA + terminal trailers legal to write; a writer
    // that emitted DATA while dropping these would produce a stream with no
    // terminal metadata.
    let emitted_trailers =
        framed_unary_reject_trailers(&normalized).expect("framed unary reject must carry trailers");
    assert_eq!(emitted_trailers, normalized.grpc_trailers);
    assert_eq!(
        emitted_trailers.get("grpc-status").map(String::as_str),
        Some("0")
    );
}

/// GHSA-5fp3-pp5p-c4gh compatibility: the authorized terminate frame must reach
/// the wire representation as the SAME shared allocation the plugin authored,
/// not a copy of it. The reject-normalization boundary is where the two
/// behaviors meet — provenance decides that DATA is legal, and the shared-`Bytes`
/// migration decides that emitting it costs a refcount bump rather than a
/// full-body copy. A 256 KiB message makes a regression an unmistakable pointer
/// change rather than an allocator coincidence.
#[test]
#[parallel(serverless_env)]
fn test_framed_unary_reject_shares_the_authored_frame_allocation() {
    use ferrum_edge::_test_support::{
        normalize_reject_response_bytes_with_context, set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let message = Bytes::from(vec![0xa7u8; 256 * 1024]);
    let framed = frame_terminate_message(&message);
    let framed_ptr = framed.as_ptr() as usize;
    let headers = framed_grpc_terminate_reject_headers();

    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        &framed,
        framed_grpc_terminate_trailers(),
    );

    let normalized = normalize_reject_response_bytes_with_context(
        &ctx,
        StatusCode::OK,
        framed.clone(),
        &headers,
        true,
    );

    assert_eq!(normalized.body.len(), framed.len());
    assert_eq!(
        normalized.body.as_ptr() as usize,
        framed_ptr,
        "the authorized terminate frame must be shared, not copied, into the reject representation"
    );
    assert_eq!(
        normalized
            .grpc_trailers
            .get("grpc-status")
            .map(String::as_str),
        Some("0"),
        "sharing the frame must not cost the mandatory terminal trailers"
    );
}

/// Source canary for the direct-H3 framed writer: it rebuilds its own response
/// from the raw reject map, so it is the one emitter that can silently
/// reintroduce a per-reject copy at the QUIC boundary while every shared helper
/// stays clean.
#[test]
#[parallel(serverless_env)]
fn test_h3_framed_unary_writer_moves_the_shared_frame_to_quic() {
    let server = include_str!("../../../src/http3/server.rs");
    let start = server
        .find("async fn send_h3_reject_flavor_aware_with_header_state(")
        .expect("direct-H3 flavor-aware reject writer must remain present");
    let tail = &server[start..];
    let end = tail
        .find("pub(crate) fn h3_framed_unary_initial_response(")
        .expect("direct-H3 writer boundary must remain present");
    let writer = &tail[..end];

    assert!(
        writer.contains("http_body: Bytes,"),
        "the direct-H3 reject writer must accept the owned shared body"
    );
    assert!(
        writer.contains("stream.send_data(framed_body).await?;"),
        "the authorized terminate frame must be moved into QUIC send_data"
    );
    assert!(
        !writer.contains("copy_from_slice"),
        "the direct-H3 reject writer must not copy the authorized terminate frame"
    );
    assert!(
        writer.contains("stream.send_trailers(trailers).await?;"),
        "framed unary DATA must still be followed by the terminal trailers block"
    );
}

#[test]
#[parallel(serverless_env)]
fn test_h3_framed_unary_reject_emits_each_cookie_as_a_separate_header() {
    let mut headers = framed_grpc_terminate_reject_headers();
    headers.insert(
        "Set-Cookie".to_string(),
        "a=1; Path=/\nb=2; Path=/".to_string(),
    );

    let emitted = ferrum_edge::_test_support::h3_framed_unary_response_headers_for_test(&headers)
        .expect("H3 framed unary response headers");
    let cookies = emitted
        .get_all(http::header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().expect("ASCII cookie"))
        .collect::<Vec<_>>();

    assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);
}

/// Provenance, not shape, authorizes a body on a native gRPC rejection. An
/// unrelated plugin can produce a reject whose body is a byte-perfect
/// uncompressed unary frame and whose headers claim `application/grpc` +
/// `grpc-status`; it must still normalize to trailers-only so an untrusted body
/// is never reflected onto the wire.
#[test]
#[parallel(serverless_env)]
fn test_normalize_reject_without_provenance_stays_trailers_only() {
    use ferrum_edge::_test_support::{
        framed_unary_reject_trailers, normalize_reject_response_with_context,
    };
    use http::StatusCode;

    let framed = frame_terminate_message(b"hello");
    let headers = framed_grpc_terminate_reject_headers();
    let ctx = create_test_context();

    let normalized =
        normalize_reject_response_with_context(&ctx, StatusCode::OK, &framed, &headers, true);
    assert!(
        normalized.body.is_empty(),
        "an unauthorized reject must not reflect a body onto a native gRPC stream"
    );
    assert!(normalized.grpc_trailers.is_empty());
    assert_eq!(
        normalized.headers.get("grpc-status").map(String::as_str),
        Some("0"),
        "trailers-only rejects keep terminal metadata in the HEADERS block"
    );
    assert!(framed_unary_reject_trailers(&normalized).is_none());
}

/// Byte-exact provenance: a decorator that rewrites the reject body after
/// `serverless_function` stamped its frame — and any later unrelated rejection
/// on the same request — falls back to trailers-only.
#[test]
#[parallel(serverless_env)]
fn test_normalize_reject_provenance_is_byte_exact() {
    use ferrum_edge::_test_support::{
        normalize_reject_response_with_context, set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let authored = frame_terminate_message(b"hello");
    let rewritten = frame_terminate_message(b"tampered");
    let headers = framed_grpc_terminate_reject_headers();

    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        &authored,
        framed_grpc_terminate_trailers(),
    );

    let normalized =
        normalize_reject_response_with_context(&ctx, StatusCode::OK, &rewritten, &headers, true);
    assert!(
        normalized.body.is_empty(),
        "a body that is not the authored frame must not be preserved"
    );
    assert!(normalized.grpc_trailers.is_empty());

    // Dropping the body is not enough. The authored reject headers still carry
    // the contract's `grpc-status: 0`, so an unguarded fallback would emit an
    // empty Trailers-Only SUCCESS and silently turn a successful unary response
    // into "the RPC returned nothing". Invalidated authorization fails closed.
    assert_eq!(
        normalized.grpc_status,
        Some(13),
        "an invalidated framed terminate authorization must fail closed, not report OK"
    );
    assert_eq!(
        normalized.headers.get("grpc-status").map(String::as_str),
        Some("13")
    );
    assert_eq!(
        normalized.grpc_message.as_deref(),
        Some("gateway: authorized gRPC terminate response was invalidated")
    );
}

/// A response-body policy rejection replaces the authorized representation and
/// selects its own status. Failing closed must not flatten that into a generic
/// INTERNAL — the client has to see the rejection's real gRPC error even though
/// the stale contract `grpc-status: 0` is still sitting in the header map.
#[test]
#[parallel(serverless_env)]
fn test_normalize_reject_invalidated_by_body_policy_keeps_rejection_status() {
    use ferrum_edge::_test_support::{
        normalize_reject_response_with_context, set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let authored = frame_terminate_message(b"hello");
    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        &authored,
        framed_grpc_terminate_trailers(),
    );

    // What `rebuild_plugin_rejection_response_headers` leaves behind when a
    // body guardrail replaces the synthetic response: a new HTTP status over a
    // header map that may still carry the contract's terminal metadata.
    let headers = framed_grpc_terminate_reject_headers();
    let normalized = normalize_reject_response_with_context(
        &ctx,
        StatusCode::FORBIDDEN,
        br#"{"error":"blocked"}"#,
        &headers,
        true,
    );
    assert!(normalized.body.is_empty());
    assert!(normalized.grpc_trailers.is_empty());
    assert_eq!(
        normalized.grpc_status,
        Some(7),
        "a body-policy rejection must normalize to PERMISSION_DENIED, not OK and not INTERNAL"
    );
}

/// Stale provenance must not be inheritable. A later, unrelated rejection that
/// happens to carry the same bytes still selects its own HTTP status, and the
/// authorization is bound to the status the contract authored as well as to the
/// frame — so the original successful trailers can never ride out on it.
#[test]
#[parallel(serverless_env)]
fn test_normalize_reject_stale_provenance_is_not_inherited() {
    use ferrum_edge::_test_support::{
        framed_unary_reject_trailers, normalize_reject_response_with_context,
        set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let authored = frame_terminate_message(b"hello");
    let headers = framed_grpc_terminate_reject_headers();

    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        &authored,
        framed_grpc_terminate_trailers(),
    );

    let normalized = normalize_reject_response_with_context(
        &ctx,
        StatusCode::INTERNAL_SERVER_ERROR,
        &authored,
        &headers,
        true,
    );
    assert!(
        normalized.body.is_empty(),
        "byte equality alone must not re-authorize a rejection the contract did not author"
    );
    assert!(framed_unary_reject_trailers(&normalized).is_none());
    assert_eq!(normalized.grpc_status, Some(13));
    assert_eq!(
        normalized.grpc_message.as_deref(),
        Some("gateway: authorized gRPC terminate response was invalidated")
    );
}

// ---------------------------------------------------------------------------
// Shared response-body policy lifecycle over the framed terminate contract.
//
// The framed native-gRPC terminate representation is the only gRPC
// short-circuit that puts real bytes on the wire, so it is the only one the
// shared body lifecycle (`on_response_body`, representation admission,
// transforms, `on_final_response_body`) can govern. These assert the PRODUCTION
// gate, so a regression that silently skips configured gRPC response validators
// cannot pass.
// ---------------------------------------------------------------------------

fn response_body_buffering_plugin() -> Vec<std::sync::Arc<dyn Plugin>> {
    vec![std::sync::Arc::new(
        ferrum_edge::plugins::ai_token_metrics::AiTokenMetrics::new(&json!({})).unwrap(),
    )]
}

fn grpc_terminate_context_with_frame(frame: &[u8]) -> ferrum_edge::plugins::RequestContext {
    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    ferrum_edge::_test_support::set_serverless_terminate_response_for_test(&mut ctx, true);
    // Production stamps the authored representation for BOTH terminate shapes.
    // An empty `frame` is the status-only contract: it authors no DATA, but the
    // provenance still records the authored status and terminal metadata.
    ferrum_edge::_test_support::set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        frame,
        framed_grpc_terminate_trailers(),
    );
    ctx
}

/// The terminal metadata a status-only contract (`grpc_status: 5`, no
/// `message_base64`) authors: no DATA, a real gRPC error status.
fn status_only_grpc_terminate_trailers() -> HashMap<String, String> {
    let mut trailers = HashMap::new();
    trailers.insert("grpc-status".to_string(), "5".to_string());
    trailers.insert("grpc-message".to_string(), "not found".to_string());
    trailers
}

#[test]
#[parallel(serverless_env)]
fn test_authorized_grpc_terminate_frame_runs_response_body_lifecycle() {
    use ferrum_edge::_test_support::synthetic_response_body_hooks_apply_for_test;

    let framed = frame_terminate_message(b"hello");
    let ctx = grpc_terminate_context_with_frame(&framed);
    let plugins = response_body_buffering_plugin();

    assert!(
        synthetic_response_body_hooks_apply_for_test(200, true, &framed, &plugins, &ctx),
        "the validated native-gRPC terminate representation must run the shared response-body \
         policy lifecycle; skipping it bypasses configured gRPC response validators/limits"
    );
}

#[test]
#[parallel(serverless_env)]
fn test_ordinary_grpc_reject_still_skips_response_body_lifecycle() {
    use ferrum_edge::_test_support::synthetic_response_body_hooks_apply_for_test;

    let framed = frame_terminate_message(b"hello");
    let plugins = response_body_buffering_plugin();

    // No terminate provenance at all: an ordinary gRPC reject is trailers-only,
    // so there is nothing for a body validator to inspect.
    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    assert!(!synthetic_response_body_hooks_apply_for_test(
        200, true, &framed, &plugins, &ctx
    ));

    // Terminate provenance present, but these are not the authored bytes — the
    // carve-out is provenance, never shape.
    let ctx = grpc_terminate_context_with_frame(&framed);
    let other = frame_terminate_message(b"tampered");
    assert!(!synthetic_response_body_hooks_apply_for_test(
        200, true, &other, &plugins, &ctx
    ));

    // Same bytes, but not the status the contract authored.
    assert!(!synthetic_response_body_hooks_apply_for_test(
        500, true, &framed, &plugins, &ctx
    ));
}

/// The authorization is native-gRPC only. A non-gRPC request keeps the ordinary
/// HTTP representation rather than being reinterpreted as a framed unary reply.
#[test]
#[parallel(serverless_env)]
fn test_normalize_reject_provenance_does_not_apply_to_non_grpc() {
    use ferrum_edge::_test_support::{
        normalize_reject_response_with_context, set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let framed = frame_terminate_message(b"hello");
    let headers = framed_grpc_terminate_reject_headers();

    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        &framed,
        framed_grpc_terminate_trailers(),
    );

    let normalized =
        normalize_reject_response_with_context(&ctx, StatusCode::OK, &framed, &headers, false);
    assert_eq!(normalized.body, framed.as_ref());
    assert!(normalized.grpc_trailers.is_empty());
    assert_eq!(normalized.grpc_status, None);
}

/// A terminate contract that asks for a status-only reply frames nothing, so its
/// authorized representation IS trailers-only — and the terminal metadata the
/// client sees comes from the validated contract, not from the reject header map
/// (which here still carries an unrelated `grpc-status: 0`).
#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_status_only_grpc_response_is_trailers_only() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grpc_status": 5,
            "grpc_message": "not found"
        })))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::RejectBinary { body, headers, .. } => {
            assert!(body.is_empty(), "status-only contract frames no DATA");
            assert_eq!(headers.get("grpc-status").map(String::as_str), Some("5"));
        }
        other => panic!("Expected RejectBinary, got {:?}", other),
    }

    // The status-only contract stamps provenance too — with an EMPTY frame, so
    // it can never authorize DATA.
    let authored = ferrum_edge::_test_support::serverless_grpc_terminate_frame_for_test(&ctx)
        .expect("status-only terminate must stamp its authored representation");
    assert!(
        authored.0.is_empty(),
        "the status-only contract authors no frame"
    );
    assert_eq!(authored.1.get("grpc-status").map(String::as_str), Some("5"));

    let normalized = ferrum_edge::_test_support::normalize_reject_response_with_context(
        &ctx,
        http::StatusCode::OK,
        b"",
        &framed_grpc_terminate_reject_headers(),
        true,
    );
    assert!(normalized.body.is_empty());
    assert!(normalized.grpc_trailers.is_empty());
    assert_eq!(
        normalized.grpc_status,
        Some(5),
        "the unchanged status-only reply must carry the CONTRACT's status, not the \
         `grpc-status: 0` sitting in the decorated reject header map"
    );
    assert_eq!(normalized.grpc_message.as_deref(), Some("not found"));
}

/// The status-only contract authors no DATA, so nothing may put DATA back on the
/// stream. A body a response transform introduced is not the authorized
/// representation, and the contract's own `grpc-status` must not ride out with
/// it as an empty Trailers-Only success either.
#[test]
#[parallel(serverless_env)]
fn test_normalize_reject_status_only_with_unauthored_body_fails_closed() {
    use ferrum_edge::_test_support::{
        framed_unary_reject_trailers, normalize_reject_response_with_context,
        set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let mut ctx = create_test_context();
    // A status-only contract that reported success — the dangerous case: a
    // silent fallback would emit `grpc-status: 0` with the body dropped.
    let mut trailers = HashMap::new();
    trailers.insert("grpc-status".to_string(), "0".to_string());
    set_serverless_grpc_terminate_frame_for_test(&mut ctx, b"", trailers);

    let injected = frame_terminate_message(b"injected");
    let normalized = normalize_reject_response_with_context(
        &ctx,
        StatusCode::OK,
        &injected,
        &framed_grpc_terminate_reject_headers(),
        true,
    );
    assert!(
        normalized.body.is_empty(),
        "the status-only contract authored no DATA, so no body may be emitted"
    );
    assert!(framed_unary_reject_trailers(&normalized).is_none());
    assert_eq!(
        normalized.grpc_status,
        Some(13),
        "an unauthored body invalidates the status-only representation and must fail closed"
    );
    assert_eq!(
        normalized.grpc_message.as_deref(),
        Some("gateway: authorized gRPC terminate response was invalidated")
    );
}

/// A body policy that replaces a status-only terminate reply selects its own
/// status; failing closed must surface that status rather than the contract's
/// residual `grpc-status: 0`.
#[test]
#[parallel(serverless_env)]
fn test_normalize_reject_status_only_invalidated_by_status_change_fails_closed() {
    use ferrum_edge::_test_support::{
        normalize_reject_response_with_context, set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let mut ctx = create_test_context();
    let mut trailers = HashMap::new();
    trailers.insert("grpc-status".to_string(), "0".to_string());
    set_serverless_grpc_terminate_frame_for_test(&mut ctx, b"", trailers);

    let normalized = normalize_reject_response_with_context(
        &ctx,
        StatusCode::FORBIDDEN,
        b"",
        &framed_grpc_terminate_reject_headers(),
        true,
    );
    assert!(normalized.body.is_empty());
    assert_eq!(
        normalized.grpc_status,
        Some(7),
        "a replacement rejection keeps its own status, never the contract's OK"
    );
}

/// A status-only record whose own terminal metadata no longer proves a status
/// cannot authorize anything: it is an invalidation like any other, not a
/// fallback to the mutable reject header map.
#[test]
#[parallel(serverless_env)]
fn test_normalize_reject_status_only_unparsable_status_fails_closed() {
    use ferrum_edge::_test_support::{
        normalize_reject_response_with_context, set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let mut ctx = create_test_context();
    let mut trailers = HashMap::new();
    trailers.insert("grpc-status".to_string(), "not-a-number".to_string());
    set_serverless_grpc_terminate_frame_for_test(&mut ctx, b"", trailers);

    let normalized = normalize_reject_response_with_context(
        &ctx,
        StatusCode::OK,
        b"",
        &framed_grpc_terminate_reject_headers(),
        true,
    );
    assert_eq!(
        normalized.grpc_status,
        Some(13),
        "an unprovable status-only record must fail closed, not inherit the header map's OK"
    );
    assert_eq!(
        normalized.grpc_message.as_deref(),
        Some("gateway: authorized gRPC terminate response was invalidated")
    );
}

/// The status-only representation reaches the shared response-body policy
/// lifecycle only through the explicit zero-byte inspection gate, and neither a
/// body the contract never authored nor a status it never authored opens it.
#[test]
#[parallel(serverless_env)]
fn test_status_only_terminate_response_body_lifecycle_gate() {
    use ferrum_edge::_test_support::synthetic_response_body_hooks_apply_for_test;

    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    ferrum_edge::_test_support::set_serverless_terminate_response_for_test(&mut ctx, true);
    ferrum_edge::_test_support::set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        b"",
        status_only_grpc_terminate_trailers(),
    );
    let plugins = response_body_buffering_plugin();

    // Bytes the contract did not author are not the terminate representation.
    let injected = frame_terminate_message(b"injected");
    assert!(!synthetic_response_body_hooks_apply_for_test(
        200, true, &injected, &plugins, &ctx
    ));

    // Neither is the authored empty body under a status the contract never
    // authored.
    assert!(!synthetic_response_body_hooks_apply_for_test(
        500, true, b"", &plugins, &ctx
    ));

    // The authored status-only representation itself still has to clear the
    // explicit zero-byte inspection gate; a plugin that only asked for ordinary
    // response-body buffering does not open it.
    assert!(!synthetic_response_body_hooks_apply_for_test(
        200, true, b"", &plugins, &ctx
    ));
}

// ---------------------------------------------------------------------------
// Terminal-metadata correctness for the terminate contract: case-insensitive
// trailer names, the percent-encoded `grpc-message` wire form, preserved
// omission of an optional message, and complete restore/removal of authored
// terminal metadata across the shared emitter-facing result.
// ---------------------------------------------------------------------------

/// HTTP/gRPC metadata names are case-insensitive; JSON object members are not.
/// Two members differing only in case are therefore the same trailer, and
/// letting both through would emit whichever the map iterated last — losing an
/// authored value nondeterministically.
#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_rejects_case_equivalent_trailer_names() {
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test as build;

    const MAX_BODY: usize = 1024 * 1024;

    let clashing = json!({
        "grpc_status": 0,
        "trailers": { "X-Foo": "first", "x-foo": "second" }
    });
    let body = serde_json::to_vec(&clashing).unwrap();
    let err = build(200, &body, MAX_BODY).unwrap_err();
    assert!(err.contains("x-foo"), "field-specific detail: {err}");
    assert!(err.contains("case-insensitive"), "explains the rule: {err}");

    // Distinct names are still accepted, and mixed-case authored input is
    // normalized to the lowercase wire form.
    let distinct = json!({
        "grpc_status": 0,
        "trailers": { "X-Foo": "first", "X-Bar": "second" }
    });
    let body = serde_json::to_vec(&distinct).unwrap();
    let (_, _, headers) = build(200, &body, MAX_BODY).unwrap();
    assert_eq!(headers.get("x-foo").map(String::as_str), Some("first"));
    assert_eq!(headers.get("x-bar").map(String::as_str), Some("second"));
}

/// The terminate contract is parsed with `serde_json`, which keeps the LAST of
/// duplicate object members; other parsers keep the FIRST
/// (`GHSA-c78j-5w9p-cpq6`, CWE-436). The gateway authors terminal status and
/// trailers from that collapsed view and then binds them as provenance, so an
/// ambiguous document must be refused rather than resolved. Screening runs on
/// the RAW bytes with the shared bounded `json_dup_keys` scanner, before
/// `serde_json` ever sees them.
#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_rejects_duplicate_json_members() {
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_error_code_test as build_code;
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test as build;

    const MAX_BODY: usize = 1024 * 1024;

    // A member name spelled with a JSON `u`-escape for the code point of `s`.
    // It DECODES to `grpc_status`, so it is the same member as the one before
    // it even though the two spellings share no bytes — the case a scanner that
    // compared raw names would miss. Assembled at runtime so the escape cannot
    // be collapsed by source-level processing.
    let escaped_status = format!("grpc_{}u0073tatus", '\\');
    assert_eq!(
        escaped_status.len(),
        "grpc_status".len() + 5,
        "the member name must carry the six-byte escape, not a decoded 's'"
    );
    let escaped_duplicate = format!(r#"{{"grpc_status": 0, "{escaped_status}": 7}}"#);

    // Byte-identical duplicate: `serde_json` silently keeps `7`, while a
    // first-wins parser reading the same bytes sees the successful `0`.
    let repeated = r#"{"grpc_status": 0, "grpc_status": 7}"#;
    // Nested: a duplicate inside the `trailers` object is equally ambiguous and
    // equally reaches the authored terminal metadata.
    let nested = r#"{"grpc_status": 0, "trailers": {"x-a": "1", "x-a": "2"}}"#;

    let ambiguous = [
        ("byte-identical", repeated),
        ("escaped-equivalent", escaped_duplicate.as_str()),
        ("nested-trailers", nested),
    ];

    for (label, document) in ambiguous {
        let detail = build(200, document.as_bytes(), MAX_BODY)
            .err()
            .unwrap_or_else(|| panic!("{label}: an ambiguous contract must be refused"));
        assert!(
            detail.contains("duplicate object member names"),
            "{label}: fixed-cardinality reason expected, got {detail:?}"
        );
        // The diagnostic is fixed-cardinality and must never echo any byte of
        // the inspected document — not a member name, not a value.
        for echoed in ["grpc_status", "trailers", "x-a", "u0073"] {
            assert!(
                !detail.contains(echoed),
                "{label}: diagnostic echoed body content {echoed:?}: {detail:?}"
            );
        }
        // Fail closed under the same client-visible class as every other
        // malformed-contract refusal, so no new error surface is introduced.
        let code = build_code(200, document.as_bytes(), MAX_BODY)
            .err()
            .unwrap_or_else(|| panic!("{label}: expected a refusal code"));
        assert_eq!(code, "invalid_grpc_terminate_response", "{label}");
    }

    // Ordinary malformed bytes are NOT reclassified: the screen stays silent and
    // the pre-existing malformed-body diagnostic still applies.
    let malformed = build(200, b"{\"grpc_status\": ", MAX_BODY).unwrap_err();
    assert!(
        malformed.contains("must be a JSON object"),
        "malformed input keeps its existing diagnostic, got {malformed:?}"
    );

    // An unambiguous contract is unaffected.
    let clean = serde_json::to_vec(&json!({
        "grpc_status": 0,
        "trailers": {"x-a": "first", "x-b": "second"}
    }))
    .unwrap();
    let (_, _, headers) = build(200, &clean, MAX_BODY).unwrap();
    assert_eq!(headers.get("grpc-status").map(String::as_str), Some("0"));
    assert_eq!(headers.get("x-a").map(String::as_str), Some("first"));
}

/// Hostile or compromised function output can put near-body-sized keys, control
/// characters, and arbitrarily many unknown members into the terminate JSON.
/// Operator diagnostics must stay bounded, single-line, and free of value/body
/// echo while keeping field-specific refusals under the fixed client-visible
/// class.
#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_bounds_hostile_operator_diagnostics() {
    use ferrum_edge::plugins::serverless_function::test_helpers::{
        MAX_GRPC_TERMINATE_DIAGNOSTIC_FIELD_NAME_CHARS_TEST as MAX_NAME,
        MAX_GRPC_TERMINATE_OPERATOR_DETAIL_CHARS_TEST as MAX_DETAIL,
        MAX_GRPC_TERMINATE_UNKNOWN_FIELD_SAMPLE_TEST as MAX_SAMPLE,
        build_native_grpc_terminate_response_error_code_test as build_code,
        build_native_grpc_terminate_response_test as build,
    };

    const MAX_BODY: usize = 1024 * 1024;
    // Pin the ceilings so a silent widen cannot regress the log-bound contract.
    assert_eq!(MAX_DETAIL, 256);
    assert_eq!(MAX_NAME, 64);
    assert_eq!(MAX_SAMPLE, 3);

    // Very long unknown key: fragment and complete diagnostic stay capped.
    let long_key = format!("x{}", "a".repeat(8 * 1024));
    let long_body =
        format!(r#"{{"grpc_status":0,"{long_key}":"BODY_ECHO_MARKER_SHOULD_NOT_APPEAR"}}"#);
    let detail = build(200, long_body.as_bytes(), MAX_BODY).unwrap_err();
    assert!(
        detail.chars().count() <= MAX_DETAIL,
        "complete diagnostic exceeds {MAX_DETAIL}: len={}",
        detail.chars().count()
    );
    assert!(
        !detail.contains('\n') && !detail.contains('\r'),
        "diagnostic must be single-line: {detail:?}"
    );
    assert!(
        !detail.contains("BODY_ECHO_MARKER_SHOULD_NOT_APPEAR"),
        "must never echo field values: {detail:?}"
    );
    assert!(
        !detail.contains(&"a".repeat(MAX_NAME + 1)),
        "displayed field-name fragment must be capped: {detail:?}"
    );
    assert!(
        detail.contains("unknown gRPC terminate response field"),
        "keeps the unknown-field refusal: {detail:?}"
    );
    assert_eq!(
        build_code(200, long_body.as_bytes(), MAX_BODY).unwrap_err(),
        "invalid_grpc_terminate_response"
    );

    // Newline/control characters in an unknown key and in an invalid trailer
    // name must render as single-line escapes, never as raw control bytes.
    let mut control_unknown = serde_json::Map::new();
    control_unknown.insert("grpc_status".to_string(), json!(0));
    control_unknown.insert(
        "bad\nkey\u{7}'fake\u{2028}line\u{2029}paragraph".to_string(),
        json!("VALUE_MUST_NOT_ECHO"),
    );
    let control_unknown = serde_json::to_vec(&Value::Object(control_unknown)).unwrap();
    let detail = build(200, &control_unknown, MAX_BODY).unwrap_err();
    assert!(
        !detail.contains('\n')
            && !detail.contains('\r')
            && !detail.contains('\u{7}')
            && !detail.contains('\u{2028}')
            && !detail.contains('\u{2029}'),
        "raw control bytes must not reach the diagnostic: {detail:?}"
    );
    assert!(
        detail.contains("\\n")
            && detail.contains("\\u{0007}")
            && detail.contains("\\'fake")
            && detail.contains("\\u{2028}")
            && detail.contains("\\u{2029}"),
        "controls, delimiters, and Unicode separators must be escaped for operators: {detail:?}"
    );
    assert!(
        !detail.contains("VALUE_MUST_NOT_ECHO"),
        "must never echo values: {detail:?}"
    );
    assert_eq!(
        build_code(200, &control_unknown, MAX_BODY).unwrap_err(),
        "invalid_grpc_terminate_response"
    );

    let mut control_trailer = serde_json::Map::new();
    control_trailer.insert("grpc_status".to_string(), json!(0));
    let mut trailers = serde_json::Map::new();
    trailers.insert(
        "bad\nname".to_string(),
        json!("TRAILER_VALUE_MUST_NOT_ECHO"),
    );
    control_trailer.insert("trailers".to_string(), Value::Object(trailers));
    let control_trailer = serde_json::to_vec(&Value::Object(control_trailer)).unwrap();
    let detail = build(200, &control_trailer, MAX_BODY).unwrap_err();
    assert!(
        !detail.contains('\n') && !detail.contains('\r'),
        "trailer-name diagnostic must be single-line: {detail:?}"
    );
    assert!(
        detail.contains("\\n"),
        "newline in trailer name must be escaped: {detail:?}"
    );
    assert!(
        !detail.contains("TRAILER_VALUE_MUST_NOT_ECHO"),
        "must never echo trailer values: {detail:?}"
    );
    assert!(
        detail.chars().count() <= MAX_DETAIL,
        "trailer-name diagnostic exceeds bound: {detail:?}"
    );
    assert_eq!(
        build_code(200, &control_trailer, MAX_BODY).unwrap_err(),
        "invalid_grpc_terminate_response"
    );

    // Many unknown keys: sample + count only; later names and all values stay out.
    let mut many = serde_json::Map::new();
    many.insert("grpc_status".to_string(), json!(0));
    for i in 0..32 {
        many.insert(
            format!("zz_unknown_{i:02}"),
            json!(format!("secret-value-{i}-must-not-echo")),
        );
    }
    // Lexicographically first unknowns under sorted Map iteration are the
    // zz_unknown_00.. samples; a later distinctive name must not appear once
    // the sample is full.
    many.insert(
        "zz_unknown_99_late".to_string(),
        json!("LATE_VALUE_MUST_NOT_ECHO"),
    );
    let many_body = serde_json::to_vec(&Value::Object(many)).unwrap();
    let detail = build(200, &many_body, MAX_BODY).unwrap_err();
    assert!(
        detail.contains("(33)") || detail.contains(&format!("({})", 33)),
        "reports the total unknown count: {detail:?}"
    );
    assert!(
        detail.contains('…') || detail.contains(", …"),
        "marks that the sample is truncated: {detail:?}"
    );
    // At most MAX_SAMPLE unknown name fragments appear.
    let sampled = (0..32)
        .filter(|i| detail.contains(&format!("zz_unknown_{i:02}")))
        .count();
    assert!(
        sampled <= MAX_SAMPLE,
        "sampled {sampled} names, cap is {MAX_SAMPLE}: {detail:?}"
    );
    assert!(
        !detail.contains("zz_unknown_99_late"),
        "must not join the unbounded inventory: {detail:?}"
    );
    for i in 0..32 {
        assert!(
            !detail.contains(&format!("secret-value-{i}-must-not-echo")),
            "must never echo values: {detail:?}"
        );
    }
    assert!(!detail.contains("LATE_VALUE_MUST_NOT_ECHO"));
    assert!(
        detail.chars().count() <= MAX_DETAIL,
        "many-unknown diagnostic exceeds bound: len={}",
        detail.chars().count()
    );
    assert!(
        !detail.contains('\n') && !detail.contains('\r'),
        "many-unknown diagnostic must be single-line"
    );
    assert_eq!(
        build_code(200, &many_body, MAX_BODY).unwrap_err(),
        "invalid_grpc_terminate_response"
    );
}

/// Custom trailers are gRPC metadata, not arbitrary HTTP fields. Enforce the
/// protocol's narrower name/value grammar and binary-metadata encoding before
/// the response is authorized to reach a native gRPC stream.
#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_validates_custom_grpc_metadata() {
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test as build;

    const MAX_BODY: usize = 1024 * 1024;
    for (trailers, expected) in [
        (json!({"x!http-only": "value"}), "metadata name alphabet"),
        (json!({"x-text": "café"}), "valid gRPC ASCII value"),
        (json!({"x-custom-bin": "not base64!"}), "standard base64"),
    ] {
        let body = serde_json::to_vec(&json!({
            "grpc_status": 0,
            "trailers": trailers
        }))
        .unwrap();
        let error = build(200, &body, MAX_BODY).unwrap_err();
        assert!(
            error.contains(expected),
            "expected {expected:?} in diagnostic, got {error:?}"
        );
    }

    for encoded in ["AAECAw==", "AAECAw"] {
        let body = serde_json::to_vec(&json!({
            "grpc_status": 0,
            "trailers": {"x-custom-bin": encoded}
        }))
        .unwrap();
        let (_, _, headers) = build(200, &body, MAX_BODY).unwrap();
        assert_eq!(
            headers.get("x-custom-bin").map(String::as_str),
            Some(encoded)
        );
    }
}

/// `grpc_message` is authored as human-readable text, but the wire field is
/// `Percent-Encoded` per the gRPC HTTP mapping. Emitting the raw text would put
/// a bare `%` (which clients decode as an escape introducer) and raw non-ASCII
/// bytes into a field whose grammar forbids both.
#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_percent_encodes_grpc_message() {
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test as build;

    fn emitted_message(message: &str) -> String {
        let contract = json!({ "grpc_status": 9, "grpc_message": message });
        let body = serde_json::to_vec(&contract).unwrap();
        let (_, _, headers) = build(200, &body, 1024 * 1024).unwrap();
        headers.get("grpc-message").cloned().unwrap()
    }

    // A literal percent sign must not reach the client as an escape introducer.
    assert_eq!(emitted_message("100% failed"), "100%25 failed");
    // Bytes the grammar allows unescaped stay literal: %x20-%x24 and %x26-%x7E.
    assert_eq!(emitted_message("ok: a-b_c~d!\"#$&/"), "ok: a-b_c~d!\"#$&/");
    // Non-ASCII is encoded per UTF-8 byte with uppercase hex.
    assert_eq!(emitted_message("héllo"), "h%C3%A9llo");
    assert_eq!(emitted_message("なし"), "%E3%81%AA%E3%81%97");
    // Control bytes the CR/LF sanitizer does not cover are encoded rather than
    // silently dropped at trailer construction.
    assert_eq!(emitted_message("a\u{7}b"), "a%07b");
    assert_eq!(emitted_message("del\u{7f}"), "del%7F");
    // CR/LF normalization stays deterministic and runs BEFORE encoding, so a
    // newline becomes a literal space rather than `%0A`.
    assert_eq!(emitted_message("line\r\none"), "line  one");
    assert_eq!(emitted_message("  padded  "), "padded");
}

/// The advertised 8 KiB trailer wire ceiling is measured on the ENCODED value.
/// Percent-encoding expands a byte threefold, so bounding the pre-encoding
/// string would have admitted roughly 24 KiB onto the wire.
#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_bounds_encoded_grpc_message() {
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test as build;
    use ferrum_edge::plugins::serverless_function::test_helpers::percent_encode_grpc_message_test as encode;

    const WIRE_CAP: usize = 8 * 1024;
    const MAX_BODY: usize = 1024 * 1024;

    // Each `%` encodes to three bytes; the `a` padding keeps the encoded value
    // exactly at the ceiling.
    let at_cap = format!("{}{}", "%".repeat(WIRE_CAP / 3), "a".repeat(WIRE_CAP % 3));
    assert_eq!(encode(&at_cap).len(), WIRE_CAP);
    let contract = json!({ "grpc_status": 0, "grpc_message": at_cap });
    let body = serde_json::to_vec(&contract).unwrap();
    let (_, _, headers) = build(200, &body, MAX_BODY).unwrap();
    assert_eq!(headers.get("grpc-message").map(String::len), Some(WIRE_CAP));

    // One more source character crosses the ceiling even though the authored
    // string is barely a third of it.
    let over_cap = format!("{at_cap}a");
    assert!(over_cap.len() < WIRE_CAP, "pre-image is under the cap");
    let contract = json!({ "grpc_status": 0, "grpc_message": over_cap });
    let body = serde_json::to_vec(&contract).unwrap();
    let err = build(200, &body, MAX_BODY).unwrap_err();
    assert!(err.contains("grpc_message"), "field-specific detail: {err}");
    assert!(err.contains("percent-encoded"), "names the encoding: {err}");
}

/// Per-field charge an H2 peer applies to a header list (RFC 9113 §6.5.2) and
/// an H3 peer applies to a field section (RFC 9114 §4.2.2): name + value + 32.
const TERMINATE_FIELD_OVERHEAD: usize = 32;
/// Aggregate budget for the complete terminal metadata block.
const TERMINATE_BLOCK_BUDGET: usize = 16 * 1024;

/// Charge a built terminal metadata map exactly the way the peer does.
fn terminate_block_charge(fields: &HashMap<String, String>) -> usize {
    fields
        .iter()
        .map(|(name, value)| name.len() + value.len() + TERMINATE_FIELD_OVERHEAD)
        .sum()
}

/// The two fields every terminate contract emits regardless of what it authored.
fn terminate_block_base_charge() -> usize {
    let content_type = "content-type".len() + "application/grpc".len() + TERMINATE_FIELD_OVERHEAD;
    let grpc_status = "grpc-status".len() + "0".len() + TERMINATE_FIELD_OVERHEAD;
    content_type + grpc_status
}

/// Build `count` distinct, individually valid custom trailers whose combined
/// header-list charge is exactly `charge`. Every value stays far below the 8 KiB
/// per-value ceiling, so only the aggregate bound can refuse them.
fn aggregate_terminate_trailers(count: usize, charge: usize) -> HashMap<String, String> {
    assert!(count > 0);
    let names: Vec<String> = (0..count).map(|i| format!("x-t{i:02}")).collect();
    let fixed: usize = names
        .iter()
        .map(|name| name.len() + TERMINATE_FIELD_OVERHEAD)
        .sum();
    let value_bytes = charge
        .checked_sub(fixed)
        .expect("requested charge must cover names and per-field overhead");
    let each = value_bytes / count;
    let mut trailers = HashMap::new();
    for (index, name) in names.iter().enumerate() {
        let len = if index + 1 == count {
            value_bytes - each * (count - 1)
        } else {
            each
        };
        assert!(
            len <= 8 * 1024,
            "each generated trailer must stay under the per-value ceiling"
        );
        trailers.insert(name.clone(), "a".repeat(len));
    }
    assert_eq!(terminate_block_charge(&trailers), charge);
    trailers
}

/// The per-value 8 KiB ceiling and the 32-entry count cap each bound ONE
/// dimension. Neither bounds the block a peer must actually accept: 32
/// individually valid 8 KiB trailers are ~256 KiB of terminal metadata, past any
/// header-list size an H2/H3 client is obliged to accept and held in memory
/// until emission. The complete block is therefore charged the way the peer
/// charges it — names + values + 32 bytes per field.
#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_bounds_aggregate_terminal_block() {
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_error_code_test as build_code;
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test as build;

    const MAX_BODY: usize = 1024 * 1024;
    const COUNT: usize = 32;

    // Exactly on the budget: accepted, with the count cap fully used and every
    // value roughly a twentieth of the per-value ceiling.
    let custom_charge = TERMINATE_BLOCK_BUDGET - terminate_block_base_charge();
    let trailers = aggregate_terminate_trailers(COUNT, custom_charge);
    let body = serde_json::to_vec(&json!({ "grpc_status": 0, "trailers": trailers })).unwrap();
    let (_, _, headers) = build(200, &body, MAX_BODY).unwrap();
    assert_eq!(headers.len(), COUNT + 2);
    assert_eq!(
        terminate_block_charge(&headers),
        TERMINATE_BLOCK_BUDGET,
        "the accepted block sits exactly on the aggregate budget"
    );

    // One byte more. Still 32 entries, still every value far under 8 KiB — the
    // per-entry and count limits cannot see this, only the aggregate one can.
    let mut over = trailers.clone();
    let (name, value) = over
        .iter()
        .next()
        .map(|(name, value)| (name.clone(), value.clone()))
        .unwrap();
    over.insert(name, format!("{value}a"));
    let body = serde_json::to_vec(&json!({ "grpc_status": 0, "trailers": over })).unwrap();
    let err = build(200, &body, MAX_BODY).unwrap_err();
    assert!(
        err.contains("aggregate"),
        "names the aggregate budget: {err}"
    );
    assert!(
        !err.contains("aaaa") && !err.contains("x-t"),
        "the diagnostic never echoes trailer names or values: {err}"
    );
    assert_eq!(
        build_code(200, &body, MAX_BODY).unwrap_err(),
        "invalid_grpc_terminate_response",
        "an over-budget block fails closed under the existing fixed class"
    );
}

/// Protocol-owned terminal metadata shares the one block with custom trailers,
/// so it is charged there too. A custom set that fits on its own must stop
/// fitting once the contract also authors `grpc-message` and
/// `grpc-status-details-bin`.
#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_aggregate_budget_counts_protocol_owned_metadata() {
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test as build;

    const MAX_BODY: usize = 1024 * 1024;
    const COUNT: usize = 32;

    let message_charge = "grpc-message".len() + "ok".len() + TERMINATE_FIELD_OVERHEAD;
    let custom_charge = TERMINATE_BLOCK_BUDGET - terminate_block_base_charge() - message_charge;
    let trailers = aggregate_terminate_trailers(COUNT, custom_charge);

    // The custom trailers alone leave exactly one `grpc-message` of headroom.
    let alone = serde_json::to_vec(&json!({ "grpc_status": 0, "trailers": trailers })).unwrap();
    let (_, _, headers) = build(200, &alone, MAX_BODY).unwrap();
    assert_eq!(
        terminate_block_charge(&headers),
        TERMINATE_BLOCK_BUDGET - message_charge
    );

    // Spending that headroom on the protocol-owned message lands exactly on the
    // budget.
    let contract = json!({ "grpc_status": 0, "grpc_message": "ok", "trailers": trailers });
    let with_message = serde_json::to_vec(&contract).unwrap();
    let (_, _, headers) = build(200, &with_message, MAX_BODY).unwrap();
    assert_eq!(headers.get("grpc-message").map(String::as_str), Some("ok"));
    assert_eq!(terminate_block_charge(&headers), TERMINATE_BLOCK_BUDGET);

    // Adding `grpc-status-details-bin` on top crosses it, even though that value
    // is a handful of bytes and every per-entry check still passes.
    let contract = json!({
        "grpc_status": 0,
        "grpc_message": "ok",
        "status_details_base64": "AAECAw==",
        "trailers": trailers
    });
    let with_details = serde_json::to_vec(&contract).unwrap();
    let err = build(200, &with_details, MAX_BODY).unwrap_err();
    assert!(
        err.contains("aggregate"),
        "names the aggregate budget: {err}"
    );
}

/// An over-budget contract must fail closed all the way out: no framed provenance
/// is stamped, so nothing authorizes DATA + plugin-authored trailers on the gRPC
/// stream, and the client sees the fixed rejection class instead.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_over_budget_trailers_never_receive_framed_provenance() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Twice the aggregate budget, assembled entirely from individually valid
    // 1 KiB trailers within the 32-entry count cap.
    let trailers = aggregate_terminate_trailers(32, 2 * TERMINATE_BLOCK_BUDGET);

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grpc_status": 0,
            "message_base64": "",
            "trailers": trailers
        })))
        .mount(&server)
        .await;

    // `on_error: continue` is the permissive policy; a refused terminate contract
    // must still not fall through to the backend.
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "timeout_ms": 5000,
            "max_response_body_bytes": 1048576,
            "on_error": "continue"
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("invalid_grpc_terminate_response"));
            assert!(
                !body.contains("aaaa") && !body.contains("x-t"),
                "the client-visible reject never reflects the function's trailers"
            );
        }
        other => panic!("Expected fail-closed Reject, got {:?}", other),
    }

    assert!(
        ferrum_edge::_test_support::serverless_grpc_terminate_frame_for_test(&ctx).is_none(),
        "a refused contract must not stamp provenance authorizing framed output"
    );
}

/// The authored terminal metadata of a status-only contract that used every
/// optional field.
fn status_only_full_terminate_trailers() -> HashMap<String, String> {
    let mut trailers = HashMap::new();
    trailers.insert("grpc-status".to_string(), "0".to_string());
    trailers.insert("grpc-message".to_string(), "all%20good".to_string());
    trailers.insert(
        "grpc-status-details-bin".to_string(),
        "AAECAw==".to_string(),
    );
    trailers.insert("x-tenant".to_string(), "acme".to_string());
    trailers
}

/// `grpc_message` is optional. A status-only success must not gain an invented
/// error string, and neither must a nonzero contract that deliberately omitted
/// one. Omission is also not represented by an empty `grpc-message` field.
#[test]
#[parallel(serverless_env)]
fn test_status_only_terminate_preserves_omitted_grpc_message() {
    use ferrum_edge::_test_support::{
        h3_reject_log_signal_for_test, normalize_reject_response_with_context,
        set_serverless_grpc_terminate_frame_for_test, status_only_grpc_terminate_signal_for_test,
    };
    use http::StatusCode;

    for status in [0u32, 5u32] {
        let mut ctx = create_test_context();
        let mut trailers = HashMap::new();
        trailers.insert("grpc-status".to_string(), status.to_string());
        set_serverless_grpc_terminate_frame_for_test(&mut ctx, b"", trailers);

        // The decorated reject header map carries terminal metadata the
        // contract never authored; none of it may be promoted onto the
        // contract's own status.
        let mut headers = framed_grpc_terminate_reject_headers();
        headers.insert("grpc-message".to_string(), "decorator text".to_string());
        headers.insert(
            "grpc-status-details-bin".to_string(),
            "ZGVjb3JhdG9y".to_string(),
        );

        let normalized =
            normalize_reject_response_with_context(&ctx, StatusCode::OK, b"", &headers, true);
        assert_eq!(normalized.grpc_status, Some(status));
        assert_eq!(
            normalized.grpc_message, None,
            "an omitted grpc_message stays omitted for status {status}"
        );
        assert!(
            !normalized.headers.contains_key("grpc-message"),
            "omission is not represented by an empty grpc-message field"
        );
        assert!(
            !normalized.headers.contains_key("grpc-status-details-bin"),
            "a decorator cannot inject terminal metadata the contract never authored"
        );

        // The direct-H3 writer consumes exactly this shared result, so agreeing
        // here is what keeps the two emitters aligned.
        let shared = status_only_grpc_terminate_signal_for_test(&ctx, StatusCode::OK, b"");
        let shared = shared.unwrap();
        assert_eq!(shared.0, status);
        assert_eq!(shared.1, None, "the shared emitter result omits it too");

        let (log_status, logged_grpc_status, logged_grpc_message) =
            h3_reject_log_signal_for_test(&mut ctx, StatusCode::OK, b"", &headers);
        assert_eq!(log_status, 200);
        assert_eq!(logged_grpc_status, Some(status.to_string()));
        assert_eq!(
            logged_grpc_message, None,
            "H3 logging must preserve the same message omission as the wire"
        );
    }
}

/// An intact status-only reply emits the COMPLETE authored terminal metadata,
/// restored from the validated provenance. Non-terminal decoration may remain
/// in the initial response headers, but a decorator can neither alter, drop,
/// nor inject contract terminal metadata.
#[test]
#[parallel(serverless_env)]
fn test_status_only_terminate_restores_complete_authored_metadata() {
    use ferrum_edge::_test_support::{
        normalize_reject_response_with_context, set_serverless_grpc_terminate_frame_for_test,
        status_only_grpc_terminate_signal_for_test,
    };
    use http::StatusCode;

    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        b"",
        status_only_full_terminate_trailers(),
    );

    // A decorator rewrote every terminal key and added an ordinary header.
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers.insert("grpc-status".to_string(), "13".to_string());
    headers.insert("grpc-message".to_string(), "decorator text".to_string());
    headers.insert(
        "grpc-status-details-bin".to_string(),
        "ZGVjb3JhdG9y".to_string(),
    );
    headers.insert("x-tenant".to_string(), "attacker".to_string());
    headers.insert("x-decorated".to_string(), "kept".to_string());

    let normalized =
        normalize_reject_response_with_context(&ctx, StatusCode::OK, b"", &headers, true);

    assert_eq!(normalized.grpc_status, Some(0));
    assert_eq!(normalized.grpc_message.as_deref(), Some("all%20good"));
    assert_eq!(
        normalized.headers.get("grpc-status").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        normalized.headers.get("grpc-message").map(String::as_str),
        Some("all%20good")
    );
    assert_eq!(
        normalized
            .headers
            .get("grpc-status-details-bin")
            .map(String::as_str),
        Some("AAECAw=="),
        "details-bin is restored from the contract, never read out of the decorated map"
    );
    assert_eq!(
        normalized.headers.get("x-tenant").map(String::as_str),
        Some("acme"),
        "an authored custom trailer is restored, not the decorator's replacement"
    );
    assert_eq!(
        normalized.headers.get("x-decorated").map(String::as_str),
        Some("kept"),
        "non-terminal decoration is left alone"
    );

    // The direct-H3 writer builds its header block from this same result.
    let shared = status_only_grpc_terminate_signal_for_test(&ctx, StatusCode::OK, b"");
    let shared = shared.unwrap();
    assert_eq!(shared.0, 0);
    assert_eq!(shared.1.as_deref(), Some("all%20good"));
    assert_eq!(
        shared.2,
        vec![
            (
                "grpc-status-details-bin".to_string(),
                "AAECAw==".to_string()
            ),
            ("x-tenant".to_string(), "acme".to_string()),
        ],
        "sorted, and limited to authored terminal metadata beyond status/message"
    );
}

/// Invalidating a status-only contract discards EVERY terminal key it authored.
/// Pairing the replacement nonzero status with the original
/// `grpc-status-details-bin` would describe the successful response the client
/// is not receiving, and the contract's custom trailers would misattribute the
/// replacement error.
#[test]
#[parallel(serverless_env)]
fn test_invalidated_status_only_terminate_drops_all_authored_metadata() {
    use ferrum_edge::_test_support::{
        h3_reject_log_signal_for_test, normalize_reject_response_with_context,
        set_serverless_grpc_terminate_frame_for_test, status_only_grpc_terminate_signal_for_test,
    };
    use http::StatusCode;

    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(
        &mut ctx,
        b"",
        status_only_full_terminate_trailers(),
    );

    // The authored terminal metadata is sitting in the reject header map, as it
    // is on the real path.
    let mut headers = status_only_full_terminate_trailers();
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers.insert("x-decorated".to_string(), "kept".to_string());

    // A body the contract never authored invalidates the representation.
    let injected = frame_terminate_message(b"injected");
    let normalized =
        normalize_reject_response_with_context(&ctx, StatusCode::OK, &injected, &headers, true);

    assert!(normalized.body.is_empty());
    assert_eq!(normalized.grpc_status, Some(13));
    assert_eq!(
        normalized.grpc_message.as_deref(),
        Some("gateway: authorized gRPC terminate response was invalidated")
    );
    assert!(
        !normalized.headers.contains_key("grpc-status-details-bin"),
        "a stale details-bin encoding the original SUCCESS must not ride out beside \
         the replacement error"
    );
    assert!(
        !normalized.headers.contains_key("x-tenant"),
        "the contract's custom trailers must not leak into the replacement"
    );
    assert_eq!(
        normalized.headers.get("x-decorated").map(String::as_str),
        Some("kept"),
        "only the contract's OWN terminal keys are discarded"
    );

    let invalidated = status_only_grpc_terminate_signal_for_test(&ctx, StatusCode::OK, &injected);
    assert!(invalidated.is_none());

    let (log_status, logged_grpc_status, logged_grpc_message) =
        h3_reject_log_signal_for_test(&mut ctx, StatusCode::OK, &injected, &headers);
    assert_eq!(log_status, 200);
    assert_eq!(logged_grpc_status.as_deref(), Some("13"));
    assert_eq!(
        logged_grpc_message.as_deref(),
        Some("gateway: authorized gRPC terminate response was invalidated"),
        "H3 logging must record the fail-closed wire signal, not the stale authored success"
    );
}

/// Direct-H3 reject logging must agree with the wire normalizer on an intact
/// framed terminate response, and must do so through the shared borrowed
/// predicate rather than a full-body copy of the authorized frame.
#[test]
#[parallel(serverless_env)]
fn test_h3_reject_log_framed_terminate_matches_wire_signal() {
    use ferrum_edge::_test_support::{
        h3_reject_log_signal_for_test, normalize_reject_response_with_context,
        set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    // A multi-KiB frame makes a reintroduced full-body copy in the log path
    // materially expensive; the behavioral pin is log/wire agreement, and the
    // static source test forbids `Bytes::copy_from_slice(http_body)` there.
    let message = vec![0xab; 64 * 1024];
    let framed = frame_terminate_message(&message);
    let mut trailers = framed_grpc_terminate_trailers();
    trailers.insert("grpc-message".to_string(), "ok%20done".to_string());

    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(&mut ctx, &framed, trailers);

    let mut headers = framed_grpc_terminate_reject_headers();
    headers.insert("grpc-message".to_string(), "ok%20done".to_string());

    let normalized =
        normalize_reject_response_with_context(&ctx, StatusCode::OK, &framed, &headers, true);
    assert_eq!(normalized.grpc_status, Some(0));
    assert_eq!(normalized.grpc_message.as_deref(), Some("ok%20done"));
    assert_eq!(normalized.body.as_ref(), framed.as_ref());

    let (log_status, logged_grpc_status, logged_grpc_message) =
        h3_reject_log_signal_for_test(&mut ctx, StatusCode::OK, &framed, &headers);
    assert_eq!(log_status, 200);
    assert_eq!(
        logged_grpc_status.as_deref(),
        Some("0"),
        "H3 logging must record the same grpc-status the wire emits"
    );
    assert_eq!(
        logged_grpc_message.as_deref(),
        normalized.grpc_message.as_deref(),
        "H3 logging must record the same sanitized grpc-message the wire emits"
    );
}

/// The same complete removal applies when a FRAMED contract is invalidated: at
/// that point the reject header map still holds the contract's terminal
/// metadata, so a plain fallback would leak it beside the replacement error.
#[test]
#[parallel(serverless_env)]
fn test_invalidated_framed_terminate_drops_all_authored_metadata() {
    use ferrum_edge::_test_support::{
        normalize_reject_response_with_context, set_serverless_grpc_terminate_frame_for_test,
    };
    use http::StatusCode;

    let framed = frame_terminate_message(b"hello");
    let mut authored = framed_grpc_terminate_trailers();
    authored.insert(
        "grpc-status-details-bin".to_string(),
        "AAECAw==".to_string(),
    );

    let mut ctx = create_test_context();
    set_serverless_grpc_terminate_frame_for_test(&mut ctx, &framed, authored.clone());

    let mut headers = authored;
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    headers.insert("x-decorated".to_string(), "kept".to_string());

    // A response-body transform rewrote the authorized frame.
    let rewritten = frame_terminate_message(b"rewritten");
    let normalized =
        normalize_reject_response_with_context(&ctx, StatusCode::OK, &rewritten, &headers, true);

    assert!(normalized.body.is_empty());
    assert_eq!(normalized.grpc_status, Some(13));
    assert!(
        !normalized.headers.contains_key("grpc-status-details-bin"),
        "the successful contract's details-bin must not survive its invalidation"
    );
    assert!(
        !normalized.headers.contains_key("x-custom"),
        "the contract's custom trailers must not leak into the replacement"
    );
    assert_eq!(
        normalized.headers.get("x-decorated").map(String::as_str),
        Some("kept")
    );
}

/// A mutable `content-type` must not opt a plain HTTP request into the
/// native-gRPC terminate contract.
///
/// `request_transformer` runs before `serverless_function` and can rewrite the
/// effective `content-type` to `application/grpc`. The frontend stamped this
/// request as Plain at intake, and the reject finalizer, the H1/H2 body builder,
/// and the H3 writers all still treat it as ordinary HTTP — so authoring a
/// framed unary response here would put a gRPC frame on an HTTP response.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_ignores_rewritten_content_type_on_plain_request() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grpc_status": 0,
            "message_base64": "CAE="
        })))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    // Frontend classification stays Plain (the `create_test_context` default);
    // only the live header was rewritten, exactly as a prior transformer hook
    // would leave it.
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::RejectBinary { body, headers, .. } => {
            assert!(
                !headers.contains_key("grpc-status"),
                "a Plain request must not receive protocol-owned gRPC terminal metadata"
            );
            assert_ne!(
                headers.get("content-type").map(String::as_str),
                Some("application/grpc"),
                "a Plain request must not be relabelled as native gRPC"
            );
            assert!(
                body.starts_with(b"{"),
                "the ordinary HTTP terminate path returns the function body verbatim"
            );
        }
        other => panic!("Expected ordinary HTTP terminate RejectBinary, got {other:?}"),
    }

    let minted = ferrum_edge::_test_support::serverless_grpc_terminate_frame_for_test(&ctx);
    assert!(
        minted.is_none(),
        "no framed-unary provenance may be minted for a Plain request"
    );
}

/// The mirror of the case above: the stamped native-gRPC flavor is what counts,
/// so a prior hook that removed or rewrote the live `content-type` cannot take a
/// genuine gRPC request off the terminate contract.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_uses_stamped_grpc_flavor_despite_header_rewrite() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let protobuf = b"\x08\x01";
    let message_base64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, protobuf);
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grpc_status": 0,
            "message_base64": message_base64
        })))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    // A prior hook replaced the live header; the intake classification stands.
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/grpc")
            );
            assert_eq!(body, frame_terminate_message(protobuf));
        }
        other => panic!("Expected framed native-gRPC RejectBinary, got {other:?}"),
    }
}

/// Every dedicated terminal value is bound by the advertised 8 KiB **wire**
/// ceiling, measured after sanitization and after base64 re-encoding.
#[test]
#[parallel(serverless_env)]
fn test_native_grpc_terminate_bounds_dedicated_terminal_values() {
    use ferrum_edge::plugins::serverless_function::test_helpers::build_native_grpc_terminate_response_test as build;

    const WIRE_CAP: usize = 8 * 1024;
    // Base64 emits four characters per three input bytes, so this is the
    // largest decoded `grpc-status-details-bin` whose wire value still fits.
    const DETAILS_DECODED_CAP: usize = WIRE_CAP / 4 * 3;
    // Generous body ceiling: these bounds must bite on their own rather than
    // being masked by `max_response_body_bytes`.
    const MAX_BODY: usize = 1024 * 1024;

    let message_at_cap = "a".repeat(WIRE_CAP);
    let (_, _, headers) = build(
        200,
        serde_json::to_vec(&json!({ "grpc_status": 0, "grpc_message": message_at_cap }))
            .unwrap()
            .as_slice(),
        MAX_BODY,
    )
    .expect("a grpc_message exactly at the wire cap is accepted");
    assert_eq!(headers.get("grpc-message").map(String::len), Some(WIRE_CAP));

    let message_over_cap = "a".repeat(WIRE_CAP + 1);
    let err = build(
        200,
        serde_json::to_vec(&json!({ "grpc_status": 0, "grpc_message": message_over_cap }))
            .unwrap()
            .as_slice(),
        MAX_BODY,
    )
    .expect_err("one byte over the wire cap is refused");
    assert!(err.contains("grpc_message"), "field-specific detail: {err}");
    assert!(err.contains(&WIRE_CAP.to_string()), "cap in detail: {err}");

    let details_at_cap = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vec![0xABu8; DETAILS_DECODED_CAP],
    );
    let (_, _, headers) = build(
        200,
        serde_json::to_vec(&json!({
            "grpc_status": 0,
            "status_details_base64": details_at_cap
        }))
        .unwrap()
        .as_slice(),
        MAX_BODY,
    )
    .expect("status details whose re-encoded value is exactly at the cap are accepted");
    assert_eq!(
        headers.get("grpc-status-details-bin").map(String::len),
        Some(WIRE_CAP),
        "the accepted boundary case re-encodes to exactly the wire ceiling"
    );

    // One decoded byte more expands to 8196 base64 characters — the regression
    // this bound closes, since a decoded-byte cap of 8 KiB would have admitted
    // a ~10.9 KiB trailer value.
    let details_over_cap = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vec![0xABu8; DETAILS_DECODED_CAP + 1],
    );
    let err = build(
        200,
        serde_json::to_vec(&json!({
            "grpc_status": 0,
            "status_details_base64": details_over_cap
        }))
        .unwrap()
        .as_slice(),
        MAX_BODY,
    )
    .expect_err("base64 expansion past the wire cap is refused");
    assert!(
        err.contains("status_details_base64"),
        "field-specific detail: {err}"
    );
    assert!(
        err.contains("grpc-status-details-bin"),
        "the violated ceiling is named: {err}"
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_returns_function_response_as_reject_binary() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(202)
                .set_body_bytes(br#"{"ok":true}"#.to_vec())
                .insert_header("content-type", "application/json"),
        )
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();

    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 202);
            assert_eq!(&body[..], br#"{"ok":true}"#);
            assert_eq!(
                headers.get("content-type").map(|v| v.as_str()),
                Some("application/json")
            );
        }
        other => panic!("Expected RejectBinary, got {:?}", other),
    }
}

/// `forward_headers` reads only the effective `before_proxy` header view.
///
/// GHSA-99wm-qwwv-33v9 scope: an earlier plugin that removed a gateway-owned
/// destination — an unfilled `claim_headers` target, or `authorization` under
/// `strip_authorization_on_success` — must not have the client's original value
/// resurrected out of the pristine ingress map and handed to the function.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_forward_headers_never_resurrect_stripped_client_values() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"{}".to_vec()))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "forward_headers": ["x-authenticated-email", "authorization", "x-request-id"]
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    // Pristine ingress: the client supplied a gateway-owned claim destination
    // and a bearer credential.
    ctx.headers.insert(
        "x-authenticated-email".to_string(),
        "attacker@example.test".to_string(),
    );
    ctx.headers.insert(
        "authorization".to_string(),
        "Bearer client-token".to_string(),
    );

    // Effective view after an auth plugin sanitized its owned destination and
    // stripped the credential it consumed.
    let mut headers = HashMap::from([("x-request-id".to_string(), "req-1".to_string())]);
    let _ = plugin.finalized_egress(&mut ctx, &mut headers).await;

    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 1, "the function must have been invoked");
    let payload: Value = serde_json::from_slice(&requests[0].body).expect("json payload");
    let forwarded = payload
        .get("headers")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    assert_eq!(
        forwarded.get("x-request-id").and_then(Value::as_str),
        Some("req-1"),
        "headers present in the effective view are still forwarded: {forwarded:?}"
    );
    assert!(
        !forwarded.contains_key("x-authenticated-email"),
        "a sanitized gateway-owned destination must not be re-read from client input: \
         {forwarded:?}"
    );
    assert!(
        !forwarded.contains_key("authorization"),
        "a stripped credential must not be re-read from client input: {forwarded:?}"
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_rejects_out_of_range_function_status() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(600).set_body_string("non-final"))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "error_status_code": 502
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();

    match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("invalid_function_status"));
            assert!(!body.contains("non-final"));
        }
        other => panic!("out-of-range function status must fail, got {other:?}"),
    }
    assert_eq!(
        ctx.metadata
            .get("serverless_function.standalone.status")
            .map(String::as_str),
        Some("600")
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_redirect_is_not_approval_and_is_not_followed() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/policy"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/redirect-target", server.uri())),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/redirect-target"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/policy", server.uri()),
            "mode": "pre_proxy",
            "on_error": "reject",
            "error_status_code": 503
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    let mut headers = HashMap::new();

    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 503);
            assert!(body.contains("function_non_success_status"));
            assert!(!body.contains("redirect-target"));
        }
        other => panic!("redirect must use fail-closed policy, got {other:?}"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    assert_eq!(
        ctx.metadata
            .get("serverless_function.standalone.status")
            .map(String::as_str),
        Some("302")
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_redirect_continue_records_only_scoped_diagnostics() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", "/moved"))
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "gcp_cloud_functions",
            "function_url": format!("{}/signed/path?token=query-secret", server.uri()),
            "on_error": "continue"
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("serverless_function.standalone.error_class")
            .map(String::as_str),
        Some("function_non_success_status")
    );
    assert!(ctx.metadata.iter().all(|(key, value)| {
        !key.contains("query-secret")
            && !value.contains("query-secret")
            && !key.contains("signed/path")
            && !value.contains("signed/path")
    }));
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_4xx_and_5xx_use_configured_final_error_status() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for (function_status, expected_status) in [(401, "401"), (503, "503")] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(function_status)
                    .set_body_string("untrusted function error details"),
            )
            .mount(&server)
            .await;
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": format!("{}/policy", server.uri()),
                "error_status_code": 502
            }),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();

        match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 502);
                assert!(body.contains("function_non_success_status"));
                assert!(!body.contains("untrusted function error details"));
            }
            other => panic!("status={function_status} must fail closed, got {other:?}"),
        }
        assert_eq!(
            ctx.metadata
                .get("serverless_function.standalone.status")
                .map(String::as_str),
            Some(expected_status)
        );
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_forwards_safe_headers_and_preserves_repeated_cookies() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(302)
                .set_body_string("redirect")
                .insert_header("location", "/next")
                .insert_header("retry-after", "30")
                .insert_header("etag", "\"version-1\"")
                .insert_header("connection", "x-function-internal")
                .insert_header("x-function-internal", "must-strip")
                .insert_header("x-amz-request-id", "provider-control")
                .insert_header("x-api-key", "response-secret")
                .insert_header(
                    "content-disposition",
                    "attachment; filename=\"résumé.pdf\"".as_bytes(),
                )
                .append_header("set-cookie", "a=1; Path=/")
                .append_header("set-cookie", "b=2; Path=/"),
        )
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate"
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();

    match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 302);
            assert_eq!(&body[..], b"redirect");
            assert_eq!(headers.get("location").map(String::as_str), Some("/next"));
            assert_eq!(headers.get("retry-after").map(String::as_str), Some("30"));
            assert_eq!(
                headers.get("etag").map(String::as_str),
                Some("\"version-1\"")
            );
            assert_eq!(
                headers.get("set-cookie").map(String::as_str),
                Some("a=1; Path=/\nb=2; Path=/")
            );
            // GHSA-j26x-88q2-wq5m: a UTF-8 filename survives byte for byte.
            assert_eq!(
                headers.get("content-disposition").map(String::as_str),
                Some("attachment; filename=\"résumé.pdf\"")
            );
            for stripped in [
                "connection",
                "content-length",
                "x-function-internal",
                "x-amz-request-id",
                "x-api-key",
            ] {
                assert!(
                    !headers.contains_key(stripped),
                    "header survived: {stripped}"
                );
            }
        }
        other => panic!("expected terminal function response, got {other:?}"),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_strips_redirects_that_expose_signed_function_destination() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for case in [
        "relative-query",
        "absolute-destination",
        "scheme-relative",
        "decoded-path",
        "copied-path-other-host",
        "descendant-path-other-host",
        "prefixed-path-other-host",
        "nested-double-encoded",
        "nested-depth-budget",
        "nested-over-decode-budget",
        "destination-over-decode-budget",
        "nested-path-encoded",
        "nested-path-after-base-directory",
        "copied-query-other-host",
        "renamed-query-other-host",
        "copied-query-path-other-host",
        "copied-query-path-parameter",
        "copied-query-encoded-path-delimiter",
        "copied-signed-path-query-value",
        "copied-signed-path-query-key",
        "copied-signed-path-query-value-encoded",
        "key-only-query-renamed-value",
        "key-only-query-copied-key",
        "key-only-query-path",
        "key-only-query-fragment",
        "valued-query-key-renamed-value",
        "valued-query-key-copied-key",
        "valued-query-key-path",
        "valued-query-key-fragment",
        "valued-query-key-slash-boundaries",
        "valued-query-key-slash-boundaries-path",
        "query-value-leading-slash-path",
        "query-value-trailing-slash",
        "query-value-trailing-slash-path",
        "query-value-slash-only",
        "query-value-slash-only-root-path",
        "query-value-slash-only-nonroot-path",
        "authority-query-value",
        "authority-query-key",
        "authority-query-idna",
        "authority-query-port",
        "authority-query-default-https-port",
        "authority-query-default-network-port",
        "query-value-scheme",
        "query-key-scheme",
        "literal-plus-encoded-candidate",
        "encoded-plus-literal-candidate",
        "fragment-query-scalar",
        "fragment-query-pair-scalar",
        "fragment-path-scalar",
        "fragment-double-encoded",
        "malformed",
        "userinfo",
        "benign-relative",
        "benign-same-origin",
        "benign-external",
        "benign-external-label",
        "benign-path-lookalike",
        "benign-query-value-lookalike",
        "benign-query-path-lookalike",
        "benign-query-path-parameter-lookalike",
        "benign-signed-path-query-value-lookalike",
        "benign-key-only-query-lookalike",
        "benign-leading-slash-scalar-suffix-lookalike",
        "benign-trailing-slash-scalar-prefix-lookalike",
        "benign-trailing-slash-scalar-without-slash",
        "benign-authority-label-lookalike",
        "benign-authority-substring",
        "benign-nested-path-after-base-directory",
        "benign-authority-default-port-lookalike",
        "benign-scheme-lookalike",
        "benign-plus-space-distinct",
        "benign-fragment-lookalike",
        "benign-fragment-label",
    ] {
        let server = MockServer::start().await;
        let function_url = match case {
            "destination-over-decode-budget" => {
                let mut path = "signed/trigger".to_string();
                for _ in 0..12 {
                    path = url::form_urlencoded::byte_serialize(path.as_bytes()).collect();
                }
                format!("{}/{path}?code=secret%2Fvalue", server.uri())
            }
            "literal-plus-encoded-candidate" => {
                format!("{}/signed%2Ftrigger?code=token+part", server.uri())
            }
            "encoded-plus-literal-candidate" => {
                format!("{}/signed%2Ftrigger?code=token%2Bpart", server.uri())
            }
            "benign-plus-space-distinct" => {
                format!("{}/signed%2Ftrigger?code=token%20part", server.uri())
            }
            "key-only-query-renamed-value"
            | "key-only-query-copied-key"
            | "key-only-query-path"
            | "key-only-query-fragment"
            | "benign-key-only-query-lookalike" => {
                format!("{}/signed%2Ftrigger?SIGNED_TOKEN=", server.uri())
            }
            "valued-query-key-renamed-value"
            | "valued-query-key-copied-key"
            | "valued-query-key-path"
            | "valued-query-key-fragment" => {
                format!("{}/signed%2Ftrigger?SIGNED_TOKEN=1", server.uri())
            }
            "valued-query-key-slash-boundaries" | "valued-query-key-slash-boundaries-path" => {
                format!("{}/signed%2Ftrigger?%2FSIGNED%2F=1", server.uri())
            }
            "query-value-leading-slash-path" | "benign-leading-slash-scalar-suffix-lookalike" => {
                format!("{}/signed%2Ftrigger?code=%2Fsigned", server.uri())
            }
            "query-value-trailing-slash"
            | "query-value-trailing-slash-path"
            | "benign-trailing-slash-scalar-prefix-lookalike"
            | "benign-trailing-slash-scalar-without-slash" => {
                format!("{}/signed%2Ftrigger?code=secret%2F", server.uri())
            }
            "query-value-slash-only"
            | "query-value-slash-only-root-path"
            | "query-value-slash-only-nonroot-path" => {
                format!("{}/signed%2Ftrigger?code=%2F", server.uri())
            }
            "authority-query-value"
            | "benign-authority-label-lookalike"
            | "benign-authority-substring" => {
                format!("{}/signed%2Ftrigger?code=signedtoken", server.uri())
            }
            "authority-query-key" => {
                format!("{}/signed%2Ftrigger?signedkey=1", server.uri())
            }
            "authority-query-idna" => {
                format!("{}/signed%2Ftrigger?code=b%C3%BCcher", server.uri())
            }
            "authority-query-port" => {
                format!("{}/signed%2Ftrigger?code=18443", server.uri())
            }
            "authority-query-default-https-port" | "benign-authority-default-port-lookalike" => {
                format!("{}/signed%2Ftrigger?code=443", server.uri())
            }
            "authority-query-default-network-port" => {
                format!("{}/signed%2Ftrigger?code=80", server.uri())
            }
            "query-value-scheme" | "benign-scheme-lookalike" => {
                format!("{}/signed%2Ftrigger?code=secret", server.uri())
            }
            "query-key-scheme" => {
                format!("{}/signed%2Ftrigger?secret=1", server.uri())
            }
            "nested-path-after-base-directory" | "benign-nested-path-after-base-directory" => {
                format!("{}/api/signed?code=secret", server.uri())
            }
            "copied-signed-path-query-value"
            | "copied-signed-path-query-key"
            | "copied-signed-path-query-value-encoded"
            | "benign-signed-path-query-value-lookalike" => {
                format!("{}/api/signed-token", server.uri())
            }
            _ => format!("{}/signed%2Ftrigger?code=secret%2Fvalue", server.uri()),
        };
        let location = match case {
            "relative-query" => "?code=secret%2Fvalue".to_string(),
            "absolute-destination" => function_url.clone(),
            "scheme-relative" => function_url
                .strip_prefix("http:")
                .expect("wiremock URI uses HTTP")
                .to_string(),
            "decoded-path" => {
                format!("{}/signed/trigger?unrelated=1", server.uri())
            }
            "copied-path-other-host" => {
                "https://redirect.example/signed/trigger?unrelated=1".to_string()
            }
            "descendant-path-other-host" => {
                "https://redirect.example/signed/trigger/continue?unrelated=1".to_string()
            }
            "prefixed-path-other-host" => {
                "https://redirect.example/collect/signed/trigger?unrelated=1".to_string()
            }
            "nested-double-encoded" => {
                let encoded: String =
                    url::form_urlencoded::byte_serialize(function_url.as_bytes()).collect();
                let double_encoded: String =
                    url::form_urlencoded::byte_serialize(encoded.as_bytes()).collect();
                format!("https://redirect.example/continue?next={double_encoded}")
            }
            "nested-depth-budget" => {
                let deepest = format!("https://third.example/three?next={function_url}");
                let middle = format!("https://second.example/two?next={deepest}");
                format!("https://redirect.example/one?next={middle}")
            }
            "nested-over-decode-budget" => {
                let mut encoded = function_url.clone();
                for _ in 0..12 {
                    encoded = url::form_urlencoded::byte_serialize(encoded.as_bytes()).collect();
                }
                format!("https://redirect.example/continue?next={encoded}")
            }
            "destination-over-decode-budget" => "/next".to_string(),
            "nested-path-encoded" => {
                let encoded: String =
                    url::form_urlencoded::byte_serialize(function_url.as_bytes()).collect();
                format!("https://redirect.example/{encoded}")
            }
            "nested-path-after-base-directory" => {
                url::form_urlencoded::byte_serialize(function_url.as_bytes()).collect()
            }
            "copied-query-other-host" => {
                "https://redirect.example/next?code=secret%2Fvalue".to_string()
            }
            "renamed-query-other-host" => {
                "https://redirect.example/next?leak=secret%2Fvalue".to_string()
            }
            "copied-query-path-other-host" => "https://redirect.example/secret/value".to_string(),
            "copied-query-path-parameter" => {
                "https://redirect.example/next;leak=secret/value".to_string()
            }
            "copied-query-encoded-path-delimiter" => {
                "https://redirect.example/next%3Fleak%3Dsecret/value".to_string()
            }
            "copied-signed-path-query-value" => {
                "https://redirect.example/next?leak=api/signed-token".to_string()
            }
            "copied-signed-path-query-key" => {
                "https://redirect.example/next?api/signed-token=other".to_string()
            }
            "copied-signed-path-query-value-encoded" => {
                "https://redirect.example/next?leak=api%252Fsigned-token".to_string()
            }
            "key-only-query-renamed-value" => {
                "https://redirect.example/next?leak=SIGNED_TOKEN".to_string()
            }
            "key-only-query-copied-key" => {
                "https://redirect.example/next?SIGNED_TOKEN=other".to_string()
            }
            "key-only-query-path" => "https://redirect.example/next;leak=SIGNED_TOKEN".to_string(),
            "key-only-query-fragment" => "https://redirect.example/#leak=SIGNED_TOKEN".to_string(),
            "valued-query-key-renamed-value" => {
                "https://redirect.example/next?leak=SIGNED_TOKEN".to_string()
            }
            "valued-query-key-copied-key" => {
                "https://redirect.example/next?SIGNED_TOKEN=other".to_string()
            }
            "valued-query-key-path" => {
                "https://redirect.example/next;leak=SIGNED_TOKEN".to_string()
            }
            "valued-query-key-fragment" => {
                "https://redirect.example/#leak=SIGNED_TOKEN".to_string()
            }
            "valued-query-key-slash-boundaries" => {
                "https://redirect.example/next?leak=%2FSIGNED%2F".to_string()
            }
            "valued-query-key-slash-boundaries-path" => {
                "https://redirect.example/prefix/SIGNED/suffix".to_string()
            }
            "query-value-leading-slash-path" => {
                "https://redirect.example/prefix/signed".to_string()
            }
            "query-value-trailing-slash" => {
                "https://redirect.example/next?leak=secret%2F".to_string()
            }
            "query-value-trailing-slash-path" => {
                "https://redirect.example/prefix/secret/suffix".to_string()
            }
            "query-value-slash-only" => "https://redirect.example/next?leak=%2F".to_string(),
            "query-value-slash-only-root-path" => "https://redirect.example/".to_string(),
            "query-value-slash-only-nonroot-path" => "https://redirect.example/next".to_string(),
            "authority-query-value" => "https://signedtoken.attacker.example/next".to_string(),
            "authority-query-key" => "https://signedkey.attacker.example/next".to_string(),
            "authority-query-idna" => "https://xn--bcher-kva.attacker.example/next".to_string(),
            "authority-query-port" => "https://attacker.example:18443/next".to_string(),
            "authority-query-default-https-port" => "https://attacker.example:443/next".to_string(),
            "authority-query-default-network-port" => "//attacker.example:80/next".to_string(),
            "query-value-scheme" | "query-key-scheme" => {
                "SeCrEt://attacker.example/next".to_string()
            }
            "literal-plus-encoded-candidate" => {
                "https://redirect.example/next?leak=token%2Bpart".to_string()
            }
            "encoded-plus-literal-candidate" => {
                "https://redirect.example/next?leak=token+part".to_string()
            }
            "fragment-query-scalar" => "https://redirect.example/#secret/value".to_string(),
            "fragment-query-pair-scalar" => {
                "https://redirect.example/#leak=secret/value".to_string()
            }
            "fragment-path-scalar" => "https://redirect.example/#signed/trigger".to_string(),
            "fragment-double-encoded" => "https://redirect.example/#secret%252Fvalue".to_string(),
            "malformed" => "http://[signed%2Ftrigger?code=secret%2Fvalue".to_string(),
            "userinfo" => "https://user:password@redirect.example/next".to_string(),
            "benign-relative" => "/next".to_string(),
            "benign-same-origin" => format!("{}/safe?other=1", server.uri()),
            "benign-external" => "https://redirect.example/next?other=1".to_string(),
            "benign-external-label" => {
                // A path-shaped but non-matching query value (lookalike of the
                // signed path `signed/trigger`) must remain observable. An exact
                // copy of the signed path is a renamed disclosure and is covered
                // by `copied-signed-path-query-value`.
                "https://redirect.example/next?label=signed/trigger-extra".to_string()
            }
            "benign-path-lookalike" => {
                "https://redirect.example/signed/triggered?other=1".to_string()
            }
            "benign-query-value-lookalike" => {
                "https://redirect.example/next?leak=secret%2Fvalue-extra".to_string()
            }
            "benign-query-path-lookalike" => {
                "https://redirect.example/secret/value-extra".to_string()
            }
            "benign-query-path-parameter-lookalike" => {
                "https://redirect.example/next;leak=secret/value-extra".to_string()
            }
            "benign-signed-path-query-value-lookalike" => {
                "https://redirect.example/next?leak=api/signed-token-extra".to_string()
            }
            "benign-key-only-query-lookalike" => {
                "https://redirect.example/next?leak=SIGNED_TOKEN_EXTRA".to_string()
            }
            "benign-leading-slash-scalar-suffix-lookalike" => {
                "https://redirect.example/prefix/signed_extra".to_string()
            }
            "benign-trailing-slash-scalar-prefix-lookalike" => {
                "https://redirect.example/prefixsecret/suffix".to_string()
            }
            "benign-trailing-slash-scalar-without-slash" => {
                "https://redirect.example/next;leak=secret".to_string()
            }
            "benign-authority-label-lookalike" => {
                "https://signedtoken-extra.attacker.example/next".to_string()
            }
            "benign-authority-substring" => {
                "https://prefixsignedtoken.attacker.example/next".to_string()
            }
            "benign-nested-path-after-base-directory" => {
                let benign = "https://redirect.example/safe?other=1";
                url::form_urlencoded::byte_serialize(benign.as_bytes()).collect()
            }
            "benign-authority-default-port-lookalike" => {
                "https://attacker.example:8443/next".to_string()
            }
            "benign-scheme-lookalike" => "secrets://attacker.example/next".to_string(),
            "benign-plus-space-distinct" => {
                "https://redirect.example/next?leak=token+part".to_string()
            }
            "benign-fragment-lookalike" => {
                "https://redirect.example/#secret/value-extra".to_string()
            }
            "benign-fragment-label" => "https://redirect.example/#release-notes".to_string(),
            _ => unreachable!(),
        };
        let should_strip = !case.starts_with("benign-");

        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(302)
                    .set_body_string("redirect")
                    .insert_header("location", location.as_str()),
            )
            .mount(&server)
            .await;
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": function_url,
                "mode": "terminate"
            }),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();

        match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
            PluginResult::RejectBinary { headers, .. } => {
                if should_strip {
                    assert!(
                        !headers.contains_key("location"),
                        "credential-bearing Location survived case {case}: {headers:?}"
                    );
                } else {
                    assert_eq!(
                        headers.get("location").map(String::as_str),
                        Some(location.as_str()),
                        "benign Location changed in case {case}"
                    );
                }
            }
            other => panic!("expected terminal redirect for case {case}, got {other:?}"),
        }
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_strips_unsafe_url_headers_for_root_function_destination() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for case in [
        "location-userinfo",
        "content-location-userinfo",
        "refresh-userinfo",
        "link-userinfo",
        "location-malformed",
        "location-malformed-percent",
        "location-invalid-percent-utf8",
        "content-location-malformed-percent",
        "content-location-invalid-percent-utf8",
        "refresh-malformed-percent",
        "refresh-invalid-percent-utf8",
        "link-malformed-percent",
        "link-invalid-percent-utf8",
        "location-percent-budget",
        "link-malformed",
        "link-target-budget",
        "benign-location",
        "benign-link",
    ] {
        let server = MockServer::start().await;
        let (header, value, should_strip) = match case {
            "location-userinfo" => (
                "location",
                "https://user:password@redirect.example/next".to_string(),
                true,
            ),
            "content-location-userinfo" => (
                "content-location",
                "https://user:password@redirect.example/content".to_string(),
                true,
            ),
            "refresh-userinfo" => (
                "refresh",
                "0; url=https://user:password@redirect.example/next".to_string(),
                true,
            ),
            "link-userinfo" => (
                "link",
                "<https://user:password@redirect.example/next>; rel=\"next\"".to_string(),
                true,
            ),
            "location-malformed" => ("location", "http://[invalid".to_string(), true),
            "location-malformed-percent" => ("location", "/next%zz".to_string(), true),
            "location-invalid-percent-utf8" => ("location", "/next%FF".to_string(), true),
            "content-location-malformed-percent" => {
                ("content-location", "/content%zz".to_string(), true)
            }
            "content-location-invalid-percent-utf8" => {
                ("content-location", "/content%FF".to_string(), true)
            }
            "refresh-malformed-percent" => ("refresh", "0; url=/next%zz".to_string(), true),
            "refresh-invalid-percent-utf8" => ("refresh", "0; url=/next%FF".to_string(), true),
            "link-malformed-percent" => ("link", "</next%zz>; rel=\"next\"".to_string(), true),
            "link-invalid-percent-utf8" => ("link", "</next%FF>; rel=\"next\"".to_string(), true),
            "location-percent-budget" => {
                let mut encoded = "https://redirect.example/next".to_string();
                for _ in 0..12 {
                    encoded = url::form_urlencoded::byte_serialize(encoded.as_bytes()).collect();
                }
                ("location", encoded, true)
            }
            "link-malformed" => (
                "link",
                "<https://redirect.example/next; rel=\"next\"".to_string(),
                true,
            ),
            "link-target-budget" => (
                "link",
                (0..33)
                    .map(|index| format!("</safe/{index}>; rel=\"item\""))
                    .collect::<Vec<_>>()
                    .join(", "),
                true,
            ),
            "benign-location" => (
                "location",
                "https://redirect.example/next".to_string(),
                false,
            ),
            "benign-link" => (
                "link",
                "<https://redirect.example/next>; rel=\"next\"".to_string(),
                false,
            ),
            _ => unreachable!(),
        };

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).insert_header(header, value.as_str()))
            .mount(&server)
            .await;
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": format!("{}/", server.uri()),
                "mode": "terminate"
            }),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();

        match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
            PluginResult::RejectBinary { headers, .. } => {
                if should_strip {
                    assert!(
                        !headers.contains_key(header),
                        "unsafe {header} survived root destination case {case}: {headers:?}"
                    );
                } else {
                    assert_eq!(
                        headers.get(header).map(String::as_str),
                        Some(value.as_str()),
                        "benign {header} changed in root destination case {case}"
                    );
                }
            }
            other => panic!("expected terminal response for case {case}, got {other:?}"),
        }
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_strips_destination_exposure_from_url_valued_headers() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for case in [
        "content-location-absolute",
        "content-location-relative",
        "content-location-encoded",
        "refresh-absolute",
        "refresh-comma-absolute",
        "refresh-whitespace-url",
        "refresh-whitespace-bare-absolute",
        "refresh-repeated-separators",
        "refresh-relative",
        "refresh-encoded",
        "refresh-bare-absolute",
        "refresh-bare-relative",
        "refresh-bare-path-segment",
        "refresh-bare-encoded",
        "refresh-malformed-target",
        "link-absolute",
        "link-relative",
        "link-multiple-targets",
        "link-target-budget",
        "link-malformed",
        "content-location-query-trailing-slash",
        "refresh-query-trailing-slash",
        "link-query-trailing-slash",
        "benign-content-location",
        "benign-refresh",
        "benign-refresh-comma",
        "benign-refresh-bare-target",
        "benign-refresh-whitespace-bare-target",
        "benign-refresh-delay-only",
        "benign-refresh-separator-only",
        "benign-refresh-non-url-directive",
        "benign-link-multiple-targets",
        "benign-link-label",
        "benign-link-path-lookalike",
    ] {
        let server = MockServer::start().await;
        let function_url = if case.ends_with("query-trailing-slash") {
            format!("{}/signed%2Ftrigger?code=secret%2F", server.uri())
        } else {
            format!("{}/signed%2Ftrigger?code=secret%2Fvalue", server.uri())
        };
        let encoded_function_url: String =
            url::form_urlencoded::byte_serialize(function_url.as_bytes()).collect();
        let (header, value, should_strip) = match case {
            "content-location-absolute" => {
                ("content-location", function_url.clone(), true)
            }
            "content-location-relative" => (
                "content-location",
                "/signed%2Ftrigger?code=secret%2Fvalue".to_string(),
                true,
            ),
            "content-location-encoded" => {
                ("content-location", encoded_function_url.clone(), true)
            }
            "refresh-absolute" => {
                ("refresh", format!("0; URL=\"{function_url}\""), true)
            }
            "refresh-comma-absolute" => {
                ("refresh", format!("0, url={function_url}"), true)
            }
            "refresh-whitespace-url" => {
                ("refresh", format!("0 \t url={function_url}"), true)
            }
            "refresh-whitespace-bare-absolute" => {
                ("refresh", format!("0\t{function_url}"), true)
            }
            "refresh-repeated-separators" => (
                "refresh",
                format!("0 \t, ; \t url={function_url}"),
                true,
            ),
            "refresh-relative" => (
                "refresh",
                "0;url=/signed%2Ftrigger?code=secret%2Fvalue".to_string(),
                true,
            ),
            "refresh-encoded" => {
                ("refresh", format!("0; url={encoded_function_url}"), true)
            }
            "refresh-bare-absolute" => {
                ("refresh", format!("0; {function_url}"), true)
            }
            "refresh-bare-relative" => (
                "refresh",
                "0; /signed%2Ftrigger?code=secret%2Fvalue".to_string(),
                true,
            ),
            "refresh-bare-path-segment" => {
                ("refresh", "0; secret/value".to_string(), true)
            }
            "refresh-bare-encoded" => {
                ("refresh", format!("0; {encoded_function_url}"), true)
            }
            "refresh-malformed-target" => {
                ("refresh", format!("0; url=\"{function_url}"), true)
            }
            "link-absolute" => {
                ("link", format!("<{function_url}>; rel=\"next\""), true)
            }
            "link-relative" => (
                "link",
                "</signed%2Ftrigger?code=secret%2Fvalue>; rel=\"next\"".to_string(),
                true,
            ),
            "link-multiple-targets" => (
                "link",
                format!("</safe>; rel=\"prev\", <{function_url}>; rel=\"next\""),
                true,
            ),
            "link-target-budget" => (
                "link",
                (0..33)
                    .map(|index| format!("</safe/{index}>; rel=\"item\""))
                    .collect::<Vec<_>>()
                    .join(", "),
                true,
            ),
            "link-malformed" => (
                "link",
                format!("</safe>; title=\"unterminated, <{function_url}>; rel=next"),
                true,
            ),
            "content-location-query-trailing-slash" => (
                "content-location",
                "https://redirect.example/safe?leak=secret%2F".to_string(),
                true,
            ),
            "refresh-query-trailing-slash" => (
                "refresh",
                "0; url=https://redirect.example/safe?leak=secret%2F".to_string(),
                true,
            ),
            "link-query-trailing-slash" => (
                "link",
                "<https://redirect.example/safe?leak=secret%2F>; rel=\"next\"".to_string(),
                true,
            ),
            "benign-content-location" => {
                ("content-location", "/safe?other=1".to_string(), false)
            }
            "benign-refresh" => {
                ("refresh", "5; URL = '/safe?other=1'".to_string(), false)
            }
            "benign-refresh-comma" => {
                ("refresh", "5, url=/safe?other=1".to_string(), false)
            }
            "benign-refresh-bare-target" => (
                "refresh",
                "5; https://redirect.example/safe?other=1".to_string(),
                false,
            ),
            "benign-refresh-whitespace-bare-target" => (
                "refresh",
                "5 https://redirect.example/safe?other=1".to_string(),
                false,
            ),
            "benign-refresh-delay-only" => ("refresh", "5".to_string(), false),
            "benign-refresh-separator-only" => ("refresh", "5 \t, ;".to_string(), false),
            "benign-refresh-non-url-directive" => {
                ("refresh", "not-a-delay; token=value".to_string(), false)
            }
            "benign-link-multiple-targets" => (
                "link",
                "</safe>; rel=\"prev\", <https://redirect.example/next?other=1>; rel=\"next\"; title=\"a,b\""
                    .to_string(),
                false,
            ),
            "benign-link-label" => (
                "link",
                format!("</safe>; title=\"{function_url}\""),
                false,
            ),
            "benign-link-path-lookalike" => (
                "link",
                "<https://redirect.example/signed/triggered?other=1>; rel=\"next\""
                    .to_string(),
                false,
            ),
            _ => unreachable!(),
        };

        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("function-response")
                    .insert_header(header, value.as_str()),
            )
            .mount(&server)
            .await;
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": function_url,
                "mode": "terminate"
            }),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();

        match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
            PluginResult::RejectBinary { headers, .. } => {
                if should_strip {
                    assert!(
                        !headers.contains_key(header),
                        "credential-bearing {header} survived case {case}: {headers:?}"
                    );
                } else {
                    assert_eq!(
                        headers.get(header).map(String::as_str),
                        Some(value.as_str()),
                        "benign {header} changed in case {case}"
                    );
                }
            }
            other => panic!("expected terminal response for case {case}, got {other:?}"),
        }
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_rejects_repeated_singleton_url_headers() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Each line is safe in isolation, but the old `", "` fold synthesized
    // the protected `alpha, omega` scalar for a downstream URI parser.
    for (header, first, second) in [
        ("location", "alpha", "omega"),
        ("content-location", "alpha", "omega"),
        ("refresh", "0; alpha", "omega"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header(header, first)
                    .append_header(header, second),
            )
            .mount(&server)
            .await;
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": format!("{}/signed/trigger?code=alpha%2C%20omega", server.uri()),
                "mode": "terminate"
            }),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();

        match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
            PluginResult::RejectBinary { headers, .. } => assert!(
                !headers.contains_key(header),
                "repeated singleton {header} survived: {headers:?}"
            ),
            other => panic!("expected terminal response for {header}, got {other:?}"),
        }
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_revalidates_combined_link_headers() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for should_strip in [false, true] {
        let server = MockServer::start().await;
        let (first, second) = if should_strip {
            (
                (0..16)
                    .map(|index| format!("</first/{index}>; rel=\"item\""))
                    .collect::<Vec<_>>()
                    .join(", "),
                (0..17)
                    .map(|index| format!("</second/{index}>; rel=\"item\""))
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        } else {
            (
                "</safe/one>; rel=\"prev\"".to_string(),
                "<https://redirect.example/safe/two>; rel=\"next\"".to_string(),
            )
        };
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("link", first.as_str())
                    .append_header("link", second.as_str()),
            )
            .mount(&server)
            .await;
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": format!("{}/signed/trigger?code=secret", server.uri()),
                "mode": "terminate"
            }),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();

        match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
            PluginResult::RejectBinary { headers, .. } => {
                if should_strip {
                    assert!(
                        !headers.contains_key("link"),
                        "combined Link target budget was not enforced: {headers:?}"
                    );
                } else {
                    let expected = format!("{first}, {second}");
                    assert_eq!(
                        headers.get("link").map(String::as_str),
                        Some(expected.as_str())
                    );
                }
            }
            other => panic!("expected terminal Link response, got {other:?}"),
        }
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_preserves_head_no_body_semantics() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("function-body")
                .insert_header("etag", "\"head-version\""),
        )
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate"
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    ctx.method = "HEAD".to_string();

    match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 200);
            assert!(body.is_empty());
            assert_eq!(
                headers.get("etag").map(String::as_str),
                Some("\"head-version\"")
            );
            // HEAD keeps representation Content-Length while omitting content.
            assert_eq!(
                headers.get("content-length").map(String::as_str),
                Some("13")
            );
        }
        other => panic!("expected HEAD terminal response, got {other:?}"),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_strips_body_from_no_content_statuses() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for status in [204, 205, 304] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_string("forbidden-status-body")
                    .insert_header("etag", "\"status-version\""),
            )
            .mount(&server)
            .await;
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": format!("{}/func", server.uri()),
                "mode": "terminate"
            }),
            default_client(),
        )
        .unwrap();

        match plugin
            .finalized_egress(&mut create_test_context(), &mut HashMap::new())
            .await
        {
            PluginResult::RejectBinary {
                status_code,
                body,
                headers,
            } => {
                assert_eq!(status_code, status);
                assert!(body.is_empty(), "status {status} retained a body");
                assert_eq!(
                    headers.get("etag").map(String::as_str),
                    Some("\"status-version\"")
                );
                assert!(!headers.contains_key("content-length"));
            }
            other => panic!("expected terminal status {status}, got {other:?}"),
        }
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_forward_body_is_binary_safe_for_non_post_methods() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_body": true,
            "on_error": "continue"
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    ctx.method = "PATCH".to_string();
    ctx.headers.insert(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    );
    ctx.request_body_bytes = Some(Bytes::from_static(&[0xff, 0x00, 0x41]));

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await,
        PluginResult::Continue
    ));
    let requests = server.received_requests().await.unwrap();
    let payload: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(payload["method"], "PATCH");
    assert_eq!(payload["body"], "/wBB");
    assert_eq!(payload["body_encoding"], "base64");
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_forward_body_preserves_exact_bytes_and_active_content_type() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_body": true
        }),
        default_client(),
    )
    .unwrap();

    let mut text_ctx = create_test_context();
    text_ctx.method = "POST".to_string();
    text_ctx
        .headers
        .insert("content-type".to_string(), "text/plain".to_string());
    let duplicate_key_json = br#"{ "trusted": 1e0, "trusted": 2 }"#;
    text_ctx.request_body_bytes = Some(Bytes::from_static(duplicate_key_json));
    let mut transformed_headers = HashMap::new();
    transformed_headers.insert("content-type".to_string(), "application/json".to_string());
    assert!(matches!(
        plugin
            .finalized_egress(&mut text_ctx, &mut transformed_headers)
            .await,
        PluginResult::Continue
    ));

    let mut json_ctx = create_test_context();
    json_ctx.method = "POST".to_string();
    json_ctx.headers.insert(
        "content-type".to_string(),
        "application/problem+json; charset=utf-8".to_string(),
    );
    json_ctx.request_body_bytes = Some(Bytes::from_static(br#"{"trusted":true}"#));
    let mut transformed_headers = HashMap::new();
    transformed_headers.insert("content-type".to_string(), "text/plain".to_string());
    assert!(matches!(
        plugin
            .finalized_egress(&mut json_ctx, &mut transformed_headers)
            .await,
        PluginResult::Continue
    ));

    let requests = server.received_requests().await.unwrap();
    let text_payload: Value = serde_json::from_slice(&requests[0].body).unwrap();
    let json_payload: Value = serde_json::from_slice(&requests[1].body).unwrap();
    assert_eq!(
        text_payload["body"].as_str(),
        Some(std::str::from_utf8(duplicate_key_json).unwrap())
    );
    assert_eq!(text_payload["body_encoding"], "utf8");
    assert_eq!(text_payload["body_content_type"], "application/json");
    assert_eq!(json_payload["body"], r#"{"trusted":true}"#);
    assert_eq!(json_payload["body_encoding"], "utf8");
    assert_eq!(json_payload["body_content_type"], "text/plain");
}

#[tokio::test]
#[parallel(serverless_env)]
async fn configured_decompression_exposes_plaintext_before_serverless_dispatch() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(2)
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_body": true
        }),
        default_client(),
    )
    .unwrap();
    let plaintext = br#"{"decision":"deny","reason":"sensitive"}"#;

    for encoding in ["gzip", "br"] {
        let (mut ctx, mut headers, _) = normalize_compressed_request_for_plugin_test(
            "application/json",
            "/serverless",
            encoding,
            plaintext,
        )
        .await;
        assert!(matches!(
            plugin.finalized_egress(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
    }

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in requests {
        let payload: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(payload["body"], std::str::from_utf8(plaintext).unwrap());
        assert_eq!(payload["body_encoding"], "utf8");
        assert_eq!(payload["body_content_type"], "application/json");
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_encoded_or_unavailable_body_fails_before_external_egress() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_body": true,
            "on_error": "continue"
        }),
        default_client(),
    )
    .unwrap();

    let mut encoded_ctx = create_test_context();
    encoded_ctx.request_body_bytes = Some(Bytes::from_static(b"opaque"));
    let mut active_headers = std::mem::take(&mut encoded_ctx.headers);
    active_headers.insert("content-encoding".to_string(), "gzip".to_string());
    match plugin
        .finalized_egress(&mut encoded_ctx, &mut active_headers)
        .await
    {
        PluginResult::Reject { body, .. } => {
            assert!(body.contains("encoded_request_body_unsupported"));
        }
        other => panic!("encoded body must fail closed, got {other:?}"),
    }

    let mut unavailable_ctx = create_test_context();
    unavailable_ctx.method = "POST".to_string();
    match plugin
        .finalized_egress(&mut unavailable_ctx, &mut HashMap::new())
        .await
    {
        PluginResult::Reject { body, .. } => {
            assert!(body.contains("request_body_unavailable"));
        }
        other => panic!("unavailable body must fail closed, got {other:?}"),
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_original_content_encoding_marker_fails_before_external_egress() {
    // Mirror of `ORIGIN_ENCODED_REQUEST_METADATA_KEY` (pub(crate) in proxy). A
    // header-only request_transformer that removed/renamed Content-Encoding
    // before this plugin leaves the transformed header map identity-clean, but
    // the init-time marker preserves the original non-identity coding.
    const ORIGIN_ENCODED_REQUEST_METADATA_KEY: &str = "ferrum:origin_encoded_request";

    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_body": true,
            "on_error": "continue"
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.request_body_bytes = Some(Bytes::from_static(b"opaque-compressed"));
    // The live header map carries NO content-encoding (a transformer stripped
    // it), yet the original request declared one — captured in the marker.
    ctx.metadata.insert(
        ORIGIN_ENCODED_REQUEST_METADATA_KEY.to_string(),
        "true".to_string(),
    );
    match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
        PluginResult::Reject { body, .. } => {
            assert!(body.contains("encoded_request_body_unsupported"));
        }
        other => panic!("stripped-but-original encoding must fail closed, got {other:?}"),
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_query_transform_is_forwarded_in_function_payload() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_query_params": true,
            "on_error": "continue"
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    // Simulate request_transformer publishing an ordered outbound query after
    // removing a credential and updating a page parameter.
    ctx.set_raw_query_string("access_token=secret&page=1&keep=1".to_string());
    ctx.publish_transformed_query(
        "page=2&keep=1".to_string(),
        [
            ("page".to_string(), "2".to_string()),
            ("keep".to_string(), "1".to_string()),
        ]
        .into_iter()
        .collect(),
    );
    ctx.metadata.insert(
        "ferrum:query_params_transformed".to_string(),
        "true".to_string(),
    );

    let result = plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "canonical outbound query must be forwardable, got {result:?}"
    );

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    let params = body["query_params"].as_object().unwrap();
    assert_eq!(params.get("page").and_then(|v| v.as_str()), Some("2"));
    assert_eq!(params.get("keep").and_then(|v| v.as_str()), Some("1"));
    assert!(
        !params.contains_key("access_token"),
        "removed credential must not appear in function payload"
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_ambiguous_query_fails_before_external_egress() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_query_params": true,
            "on_error": "continue"
        }),
        default_client(),
    )
    .unwrap();
    // A query-forwarding function declares that it decides on the query.
    assert!(plugin.requires_decoded_query_params());

    for (raw_query, expected_code) in [
        ("role=user&role=admin", "duplicate_query_parameter"),
        ("role=admin&role=admin", "duplicate_query_parameter"),
        ("role=user&%72ole=admin", "duplicate_query_parameter"),
        ("role&role=admin", "duplicate_query_parameter"),
        ("name=alice+bob", "ambiguous_query_encoding"),
        ("a+b=1", "ambiguous_query_encoding"),
        ("role=user;role=admin", "ambiguous_query_encoding"),
        ("role;x=1", "ambiguous_query_encoding"),
        ("name=%FF", "invalid_query_encoding"),
        ("%FF=1", "invalid_query_encoding"),
        ("name=%ZZ", "invalid_query_encoding"),
        ("name=%", "invalid_query_encoding"),
    ] {
        let mut ctx = create_test_context();
        ctx.set_raw_query_string(raw_query.to_string());
        match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
            PluginResult::Reject { body, .. } => assert!(body.contains(expected_code)),
            other => panic!("query={raw_query} must fail closed, got {other:?}"),
        }
    }

    let mut materialized_only = create_test_context();
    materialized_only
        .query_params
        .insert("role".to_string(), "admin".to_string());
    match plugin
        .finalized_egress(&mut materialized_only, &mut HashMap::new())
        .await
    {
        PluginResult::Reject { body, .. } => assert!(body.contains("raw_query_unavailable")),
        other => panic!("materialized-only query must fail closed, got {other:?}"),
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// A function that decides on a header before the backend call must see every
/// spelling the backend may read as that header, so a second one is refused.
#[tokio::test]
#[parallel(serverless_env)]
async fn pre_proxy_refuses_another_spelling_of_a_forwarded_header() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"{}".to_vec()))
        .mount(&server)
        .await;
    let plugin = |mode: &str, forward_headers: Value| {
        ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": format!("{}/func", server.uri()),
                "mode": mode,
                "forward_headers": forward_headers,
                "on_error": "continue"
            }),
            default_client(),
        )
        .unwrap()
    };

    let governed = plugin("pre_proxy", json!(["x-tenant"]));
    for names in [vec!["x_tenant"], vec!["x-tenant", "x_tenant"]] {
        let mut headers: HashMap<String, String> = names
            .iter()
            .map(|name| (name.to_string(), "a".to_string()))
            .collect();
        match governed
            .finalized_egress(&mut create_test_context(), &mut headers)
            .await
        {
            PluginResult::Reject { body, .. } => {
                assert!(body.contains("ambiguous_header_spelling"), "{body}")
            }
            other => panic!("{names:?} must be refused, got {other:?}"),
        }
    }
    assert!(server.received_requests().await.unwrap().is_empty());

    // Unrelated underscore names, a function that forwards both spellings, and
    // a terminate-mode function (no backend reads the request) still run.
    for (plugin, name) in [
        (&governed, "x_other"),
        (
            &plugin("pre_proxy", json!(["x-tenant", "x_tenant"])),
            "x_tenant",
        ),
        (&plugin("terminate", json!(["x-tenant"])), "x_tenant"),
    ] {
        let before = server.received_requests().await.unwrap().len();
        let mut headers = HashMap::from([(name.to_string(), "a".to_string())]);
        let _ = plugin
            .finalized_egress(&mut create_test_context(), &mut headers)
            .await;
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            before + 1,
            "{name}"
        );
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_unambiguous_query_is_decoded_once_for_function_payload() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_query_params": true
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    ctx.set_raw_query_string("name=alice%20bob&literal=%2B".to_string());

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await,
        PluginResult::Continue
    ));
    let requests = server.received_requests().await.unwrap();
    let payload: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(payload["query_params"]["name"], "alice bob");
    assert_eq!(payload["query_params"]["literal"], "+");
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_query_forwarding_omits_only_credentials_marked_for_backend_stripping() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_query_params": true
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    ctx.set_raw_query_string(
        "api_key=first-secret&keep=visible%20value&API_KEY=case-visible&api%5Fkey=second-secret&api_key_suffix=visible-suffix&note=api_key&flag"
            .to_string(),
    );
    ctx.metadata.insert(
        "auth.strip_query_param.api_key".to_string(),
        "true".to_string(),
    );

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await,
        PluginResult::Continue
    ));
    let requests = server.received_requests().await.unwrap();
    let payload: Value = serde_json::from_slice(&requests[0].body).unwrap();
    let serialized_payload = serde_json::to_string(&payload).unwrap();
    assert!(!serialized_payload.contains("first-secret"));
    assert!(!serialized_payload.contains("second-secret"));
    let params = payload["query_params"].as_object().unwrap();
    assert_eq!(params.len(), 5);
    assert_eq!(
        params.get("keep").and_then(Value::as_str),
        Some("visible value")
    );
    assert_eq!(
        params.get("API_KEY").and_then(Value::as_str),
        Some("case-visible")
    );
    assert_eq!(
        params.get("api_key_suffix").and_then(Value::as_str),
        Some("visible-suffix")
    );
    assert_eq!(params.get("note").and_then(Value::as_str), Some("api_key"));
    assert_eq!(params.get("flag").and_then(Value::as_str), Some(""));
    assert!(!params.contains_key("api_key"));

    let mut duplicate_ctx = create_test_context();
    duplicate_ctx.set_raw_query_string(
        "api_key=hidden&role=user&api%5Fkey=also-hidden&r%6Fle=admin".to_string(),
    );
    duplicate_ctx.metadata.insert(
        "auth.strip_query_param.api_key".to_string(),
        "true".to_string(),
    );
    match plugin
        .finalized_egress(&mut duplicate_ctx, &mut HashMap::new())
        .await
    {
        PluginResult::Reject { body, .. } => {
            assert!(body.contains("duplicate_query_parameter"));
        }
        other => panic!("allowed duplicate names must still fail closed, got {other:?}"),
    }

    let mut invalid_encoding_ctx = create_test_context();
    invalid_encoding_ctx.set_raw_query_string("api_key=hidden&visible=%FF".to_string());
    invalid_encoding_ctx.metadata.insert(
        "auth.strip_query_param.api_key".to_string(),
        "true".to_string(),
    );
    match plugin
        .finalized_egress(&mut invalid_encoding_ctx, &mut HashMap::new())
        .await
    {
        PluginResult::Reject { body, .. } => {
            assert!(body.contains("invalid_query_encoding"));
        }
        other => panic!("hostile encoding must still fail closed, got {other:?}"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_secret_bearing_url_never_reaches_client_or_metadata() {
    let secret = "reusable-trigger-secret";
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "gcp_cloud_functions",
            "function_url": format!("http://127.0.0.1:1/private/{secret}?code={secret}"),
            "on_error": "reject",
            "timeout_ms": 100
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();

    match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
        PluginResult::Reject { body, .. } => {
            assert!(!body.contains(secret), "secret leaked to client: {body}");
            assert!(body.contains("invocation_failed"));
        }
        other => panic!("expected opaque invocation error, got {other:?}"),
    }
    assert!(
        ctx.metadata
            .iter()
            .all(|(key, value)| !key.contains(secret) && !value.contains(secret))
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_mode_allows_grpc_requests() {
    // pre_proxy mode should NOT reject gRPC — only terminate does
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "http://127.0.0.1:1/unreachable",
            "mode": "pre_proxy",
            "on_error": "continue",
            "timeout_ms": 500
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.headers
        .insert("content-type".to_string(), "application/grpc".to_string());
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    // Should NOT get the gRPC rejection — should proceed to invoke (and fail with continue)
    match result {
        PluginResult::Continue => {
            assert!(
                ctx.metadata
                    .contains_key("serverless_function.standalone.error_class")
            );
        }
        other => panic!("Expected Continue (not gRPC rejection), got {:?}", other),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_aws_lambda_function_error_does_not_leak_response_body_in_reject_details() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let lambda_error_body =
        r#"{"errorMessage":"db_password=supersecret","stackTrace":["/var/task/app.py:42"]}"#;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(lambda_error_body)
                .insert_header("x-amz-function-error", "Unhandled"),
        )
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "aws_function_name": "my-function",
            "aws_endpoint_url": server.uri(),
            "on_error": "reject",
            "error_status_code": 502,
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();

    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("lambda_function_error"));
            assert!(!body.contains("Unhandled"));
            assert!(!body.contains("db_password=supersecret"));
            assert!(!body.contains("/var/task/app.py:42"));
        }
        other => panic!("Expected Reject, got {:?}", other),
    }
}

// ---------------------------------------------------------------------------
// SigV4 session token support
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_aws_sigv4_includes_security_token_when_present() {
    let aws_config = json!({
        "region": "us-east-1",
        "access_key_id": "ASIAIOSFODNN7EXAMPLE",
        "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "session_token": "FwoGZXIvYXdzEBYaDH/test-session-token",
        "function_name": "my-function"
    });
    let url = "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/my-function/invocations";
    let now = "2024-01-15T12:00:00Z"
        .parse::<ferrum_edge::time_compat::UtcTimestamp>()
        .unwrap();

    let headers = ferrum_edge::plugins::serverless_function::test_helpers::sign_aws_request_test(
        &aws_config,
        url,
        b"{}",
        &now,
    )
    .expect("SigV4 signing should succeed");

    // Should produce 4 headers (including x-amz-security-token)
    assert_eq!(headers.len(), 4);

    let token_header = headers
        .iter()
        .find(|(k, _)| k == "x-amz-security-token")
        .expect("x-amz-security-token header missing");
    assert_eq!(token_header.1, "FwoGZXIvYXdzEBYaDH/test-session-token");

    // Authorization header should include x-amz-security-token in SignedHeaders
    let auth_header = headers.iter().find(|(k, _)| k == "authorization").unwrap();
    assert!(auth_header.1.contains("x-amz-security-token"));
}

#[test]
#[parallel(serverless_env)]
fn test_aws_sigv4_omits_security_token_when_absent() {
    let aws_config = create_test_aws_config();
    let url = "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/my-function/invocations";
    let now = "2024-01-15T12:00:00Z"
        .parse::<ferrum_edge::time_compat::UtcTimestamp>()
        .unwrap();

    let headers = ferrum_edge::plugins::serverless_function::test_helpers::sign_aws_request_test(
        &aws_config,
        url,
        b"{}",
        &now,
    )
    .expect("SigV4 signing should succeed");

    // Should produce 3 headers (no x-amz-security-token)
    assert_eq!(headers.len(), 3);
    assert!(headers.iter().all(|(k, _)| k != "x-amz-security-token"));

    // Authorization header should NOT include x-amz-security-token in SignedHeaders
    let auth_header = headers.iter().find(|(k, _)| k == "authorization").unwrap();
    assert!(!auth_header.1.contains("x-amz-security-token"));
}

#[test]
#[parallel(serverless_env)]
fn test_aws_sigv4_rejects_invalid_url() {
    let aws_config = create_test_aws_config();
    let now = "2024-01-15T12:00:00Z"
        .parse::<ferrum_edge::time_compat::UtcTimestamp>()
        .unwrap();

    let result = ferrum_edge::plugins::serverless_function::test_helpers::sign_aws_request_test(
        &aws_config,
        "not a url",
        b"{}",
        &now,
    );

    assert!(result.is_err());
}

// ---------------------------------------------------------------------------
// forward_headers config
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_forward_headers_lowercase() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "forward_headers": ["X-Request-ID", "Authorization"]
        }),
        default_client(),
    )
    .unwrap();

    assert_eq!(plugin.name(), "serverless_function");
}

/// Build a context carrying a REAL `ai_stream_router` provider claim by running
/// the router's own `before_proxy`, then delete the public coordination marker.
///
/// Deleting it is the point: `serverless_function` invokes an external function
/// over the finalized backend-visible representation, so a later plugin erasing
/// the observability marker must not be able to hand a provider-bound request —
/// its committed credential, model, destination, and query — to that function
/// (`GHSA-xhp5-hqj8-3mwg`).
async fn claimed_ai_stream_router_context() -> ferrum_edge::plugins::RequestContext {
    let router = ferrum_edge::plugins::ai_stream_router::AiStreamRouter::new(
        &json!({
            "enabled": true,
            "providers": [{
                "name": "openai",
                "provider_type": "openai",
                "endpoint": "https://api.openai.com/v1/chat/completions",
                "api_key": "sk-provider-secret",
                "model_patterns": ["gpt-*"]
            }]
        }),
        default_client(),
    )
    .expect("ai_stream_router config should be valid");

    let mut ctx = ferrum_edge::plugins::RequestContext::new(
        "127.0.0.1".to_string(),
        "POST".to_string(),
        "/v1/chat/completions".to_string(),
    );
    ctx.headers
        .insert("content-type".to_string(), "application/json".to_string());
    ctx.metadata.insert(
        "request_body".to_string(),
        json!({"model": "gpt-4o", "stream": true, "messages": [{"role": "user", "content": "hi"}]})
            .to_string(),
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    assert!(matches!(
        router.before_proxy(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(
        ferrum_edge::_test_support::request_has_ai_stream_router_claim_for_test(&ctx),
        "the router must have recorded a private claim"
    );
    ctx.metadata.remove("ai_stream_router_claimed");
    ctx
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_skips_ai_stream_router_claimed_provider_requests() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "forward_headers": ["Authorization"]
        }),
        default_client(),
    )
    .unwrap();

    // Drive a REAL `ai_stream_router` claim. The public
    // `ai_stream_router_claimed` metadata key is observability only; the
    // decision is the private typed claim (`GHSA-xhp5-hqj8-3mwg`), so a
    // marker-only fixture would no longer exercise the skip at all.
    let mut ctx = claimed_ai_stream_router_context().await;
    let mut headers = HashMap::new();
    headers.insert(
        "authorization".to_string(),
        "Bearer PROVIDER-SECRET".to_string(),
    );

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert!(
        !ctx.metadata
            .contains_key("serverless_function.standalone.error_class"),
        "claimed provider traffic must not invoke the external function hook"
    );
}

// ---------------------------------------------------------------------------
// Environment variable fallback
//
// Every test below writes the process environment through `EnvGuard`, which
// owns the process-wide lock and restores what it saved on drop, and is
// `#[serial(serverless_env)]` so this file's readers cannot observe a fixture
// value mid-construction.
// ---------------------------------------------------------------------------

#[test]
#[serial(serverless_env)]
fn test_aws_falls_back_to_env_vars() {
    let env = cleared_provider_env();
    env.set("AWS_DEFAULT_REGION", "ap-southeast-1");
    env.set("AWS_ACCESS_KEY_ID", "AKIAENVTEST123456789");
    env.set("AWS_SECRET_ACCESS_KEY", "env-secret-key-value");
    env.set("AWS_LAMBDA_FUNCTION_NAME", "env-function");

    let result = ServerlessFunction::new(&json!({ "provider": "aws_lambda" }), default_client());

    let plugin = result.unwrap();
    let hostnames = plugin.warmup_hostnames();
    assert_eq!(
        hostnames,
        vec!["lambda.ap-southeast-1.amazonaws.com".to_string()]
    );
}

#[test]
#[serial(serverless_env)]
fn test_aws_config_overrides_env_vars() {
    let env = cleared_provider_env();
    env.set("AWS_DEFAULT_REGION", "eu-west-1");
    env.set("AWS_ACCESS_KEY_ID", "AKIAENVOVERRIDE");
    env.set("AWS_SECRET_ACCESS_KEY", "env-secret");
    env.set("AWS_LAMBDA_FUNCTION_NAME", "env-func");

    let result = ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-west-2",
            "aws_access_key_id": "AKIACONFIGKEY",
            "aws_secret_access_key": "config-secret",
            "aws_function_name": "config-func"
        }),
        default_client(),
    );

    let plugin = result.unwrap();
    let hostnames = plugin.warmup_hostnames();
    assert_eq!(
        hostnames,
        vec!["lambda.us-west-2.amazonaws.com".to_string()]
    );
}

#[test]
#[serial(serverless_env)]
fn test_aws_region_falls_back_to_aws_region_env() {
    let env = cleared_provider_env();
    env.set("AWS_REGION", "ca-central-1");
    env.set("AWS_ACCESS_KEY_ID", "AKIAENVTEST123456789");
    env.set("AWS_SECRET_ACCESS_KEY", "env-secret-key-value");
    env.set("AWS_LAMBDA_FUNCTION_NAME", "env-function");

    let result = ServerlessFunction::new(&json!({ "provider": "aws_lambda" }), default_client());

    let plugin = result.unwrap();
    let hostnames = plugin.warmup_hostnames();
    assert_eq!(
        hostnames,
        vec!["lambda.ca-central-1.amazonaws.com".to_string()]
    );
}

#[test]
#[serial(serverless_env)]
fn test_azure_function_key_falls_back_to_env() {
    let env = cleared_provider_env();
    env.set("FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY", "env-key");

    let result = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://my-func.azurewebsites.net/api/check"
        }),
        default_client(),
    );

    env.unset("FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY");

    assert!(result.is_ok());
}

#[test]
#[serial(serverless_env)]
fn test_gcp_bearer_token_falls_back_to_env() {
    let env = cleared_provider_env();
    env.set(
        "FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN",
        "ya29.env-token",
    );

    let result = ServerlessFunction::new(
        &json!({
            "provider": "gcp_cloud_functions",
            "function_url": "https://us-central1-project.cloudfunctions.net/my-func"
        }),
        default_client(),
    );

    env.unset("FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN");

    assert!(result.is_ok());
}

/// Invoke one credential-less Azure and one credential-less GCP `pre_proxy`
/// function against `function_url`, in that order.
async fn invoke_azure_and_gcp_pre_proxy(function_url: &str) {
    for provider in ["azure_functions", "gcp_cloud_functions"] {
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": provider,
                "function_url": function_url,
                "mode": "pre_proxy",
                "timeout_ms": 5000
            }),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();
        let mut headers = HashMap::new();
        let _ = plugin.finalized_egress(&mut ctx, &mut headers).await;
    }
}

/// The Azure function key and GCP bearer token are sent to the config-chosen
/// `function_url`, so the implicit environment fallback must never pick up an
/// ambient cloud variable: only the `FERRUM_PLUGIN_SECRET_*` namespace, which
/// the environment owner populates deliberately, feeds it.
#[tokio::test]
#[serial(serverless_env)]
async fn test_ambient_cloud_function_credentials_are_never_sent() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let env = cleared_provider_env();
    env.set("AZURE_FUNCTIONS_KEY", "ambient-azure-key");
    env.set("GCP_CLOUD_FUNCTIONS_BEARER_TOKEN", "ambient-gcp-token");

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let function_url = format!("{}/func", server.uri());
    invoke_azure_and_gcp_pre_proxy(&function_url).await;
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 2, "both functions must be invoked");
    for request in &requests {
        assert!(
            request.headers.get("x-functions-key").is_none(),
            "an ambient AZURE_FUNCTIONS_KEY must not be sent"
        );
        assert!(
            request.headers.get("authorization").is_none(),
            "an ambient GCP_CLOUD_FUNCTIONS_BEARER_TOKEN must not be sent"
        );
    }

    env.set(
        "FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY",
        "namespaced-azure-key",
    );
    env.set(
        "FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN",
        "namespaced-gcp-token",
    );
    invoke_azure_and_gcp_pre_proxy(&function_url).await;
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 4);
    let header = |index: usize, name: &str| {
        requests[index]
            .headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    };
    assert_eq!(
        header(2, "x-functions-key").as_deref(),
        Some("namespaced-azure-key")
    );
    assert_eq!(
        header(3, "authorization").as_deref(),
        Some("Bearer namespaced-gcp-token")
    );
}

// ---------------------------------------------------------------------------
// AWS SigV4 signing (deterministic unit test)
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_aws_sigv4_produces_valid_authorization_header() {
    let aws_config = create_test_aws_config();
    let payload = b"{}";
    let url = "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/my-function/invocations";

    let now = "2024-01-15T12:00:00Z"
        .parse::<ferrum_edge::time_compat::UtcTimestamp>()
        .unwrap();

    let headers = ferrum_edge::plugins::serverless_function::test_helpers::sign_aws_request_test(
        &aws_config,
        url,
        payload,
        &now,
    )
    .expect("SigV4 signing should succeed");

    assert_eq!(headers.len(), 3);

    let auth_header = headers.iter().find(|(k, _)| k == "authorization").unwrap();
    assert!(auth_header.1.starts_with("AWS4-HMAC-SHA256 Credential="));
    assert!(
        auth_header
            .1
            .contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date")
    );
    assert!(auth_header.1.contains("us-east-1/lambda/aws4_request"));

    let date_header = headers.iter().find(|(k, _)| k == "x-amz-date").unwrap();
    assert_eq!(date_header.1, "20240115T120000Z");

    let sha_header = headers
        .iter()
        .find(|(k, _)| k == "x-amz-content-sha256")
        .unwrap();
    assert_eq!(sha_header.1.len(), 64);
}

#[test]
#[parallel(serverless_env)]
fn test_aws_sigv4_different_payloads_produce_different_signatures() {
    let aws_config = create_test_aws_config();
    let url = "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/my-function/invocations";
    let now = "2024-01-15T12:00:00Z"
        .parse::<ferrum_edge::time_compat::UtcTimestamp>()
        .unwrap();

    let headers1 = ferrum_edge::plugins::serverless_function::test_helpers::sign_aws_request_test(
        &aws_config,
        url,
        b"{}",
        &now,
    )
    .expect("SigV4 signing should succeed");
    let headers2 = ferrum_edge::plugins::serverless_function::test_helpers::sign_aws_request_test(
        &aws_config,
        url,
        b"{\"key\":\"value\"}",
        &now,
    )
    .expect("SigV4 signing should succeed");

    let sig1 = &headers1
        .iter()
        .find(|(k, _)| k == "authorization")
        .unwrap()
        .1;
    let sig2 = &headers2
        .iter()
        .find(|(k, _)| k == "authorization")
        .unwrap()
        .1;
    assert_ne!(sig1, sig2);
}

// ---------------------------------------------------------------------------
// Bounded response-body reads
// ---------------------------------------------------------------------------
//
// These tests verify that `serverless_function` enforces
// `max_response_body_bytes` while streaming the body, instead of buffering
// the full payload before checking. A misbehaving function returning a body
// larger than the cap must fail without allocating the whole response.

/// Backend returns a 2 KiB body, the plugin caps reads at 1 KiB.
/// In `terminate` mode, an over-limit response yields a Reject with the
/// configured error status code.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_terminate_mode_rejects_oversized_response_body() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = vec![b'A'; 2048];
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "max_response_body_bytes": 1024,
            "on_error": "reject",
            "error_status_code": 502,
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    // pre_proxy/terminate both go through invoke(); verify the
    // bounded read fires and the error is surfaced as a Reject.
    let mut headers = HashMap::new();

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("response_body_too_large"));
        }
        other => panic!("Expected Reject for oversized response, got {:?}", other),
    }
}

/// `pre_proxy` mode with `on_error: continue` and an oversized response —
/// the plugin must record the error in metadata and continue, without ever
/// having buffered the full 2 KiB body.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_continue_on_oversized_response_body() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = vec![b'X'; 2048];
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "pre_proxy",
            "max_response_body_bytes": 1024,
            "on_error": "continue",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Continue => {
            let error_class = ctx
                .metadata
                .get("serverless_function.standalone.error_class")
                .expect("error should be recorded in metadata");
            assert_eq!(error_class, "response_body_too_large");
        }
        other => panic!("Expected Continue with metadata error, got {:?}", other),
    }
}

/// Backend returns a body within the limit — call succeeds.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_succeeds_when_response_body_within_limit() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = serde_json::json!({"headers": {"x-injected": "true"}})
        .to_string()
        .into_bytes();
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "pre_proxy",
            "max_response_body_bytes": 4096,
            "on_error": "reject",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Continue => {
            // pre_proxy success: the function's headers should be injected.
            assert_eq!(headers.get("x-injected").map(|s| s.as_str()), Some("true"));
        }
        other => panic!("Expected Continue with injected headers, got {:?}", other),
    }
}

/// Issue #7650: a `pre_proxy` function cannot inject gateway-owned request
/// headers — `Host`, the regenerated `X-Forwarded-*` family, the router's
/// `x-path-param-*` captures, or consumer assertions — under any `_`/`-`
/// spelling. Ordinary headers are still injected.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_ignores_gateway_owned_headers() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"headers": {
            "host": "evil.example",
            "X-Forwarded-Host": "fh.example",
            "x_forwarded_for": "203.0.113.9",
            "x-forwarded-proto": "https",
            "x-path-param-id": "999",
            "X_Path_Param_Tenant": "other",
            "x-consumer-username": "admin",
            "x-authenticated-identity": "admin",
            "x-custom": "ok"
        }})))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "pre_proxy",
            "on_error": "reject",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::Continue => {}
        other => panic!("expected Continue, got {other:?}"),
    }
    assert_eq!(headers.get("x-custom").map(String::as_str), Some("ok"));
    for owned in [
        "host",
        "x-forwarded-host",
        "x_forwarded_for",
        "x-forwarded-proto",
        "x-path-param-id",
        "x_path_param_tenant",
        "x-consumer-username",
        "x-authenticated-identity",
    ] {
        assert!(
            !headers.contains_key(owned),
            "gateway-owned {owned} must not be injected: {headers:?}"
        );
    }
}

/// A 2xx `pre_proxy` body that is not a JSON object must fail closed under
/// `on_error: reject` rather than silently continuing without injection.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_rejects_non_object_2xx_response_bodies() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let malformed_bodies: &[&[u8]] = &[b"not json", b"", b"[]", b"\"string\"", b"42", b"null"];

    for body in malformed_bodies {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(*body))
            .mount(&server)
            .await;

        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": format!("{}/func", server.uri()),
                "mode": "pre_proxy",
                "on_error": "reject",
                "error_status_code": 502,
                "timeout_ms": 5000
            }),
            default_client(),
        )
        .unwrap();

        let mut ctx = create_test_context();
        let mut headers = HashMap::new();

        let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
        match result {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 502);
                assert!(body.contains("invalid_pre_proxy_response"));
            }
            other => panic!(
                "expected Reject for malformed pre_proxy body {:?}, got {:?}",
                body, other
            ),
        }
        assert_eq!(
            ctx.metadata
                .get("serverless_function.standalone.error_class")
                .map(String::as_str),
            Some("invalid_pre_proxy_response")
        );
    }
}

/// Under `on_error: continue`, a non-object 2xx body still records the error
/// class and continues without injecting headers.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_continue_on_non_object_2xx_response_body() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"[]"))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "pre_proxy",
            "on_error": "continue",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Continue => {
            assert_eq!(
                ctx.metadata
                    .get("serverless_function.standalone.error_class")
                    .map(String::as_str),
                Some("invalid_pre_proxy_response")
            );
            assert!(headers.is_empty());
        }
        other => panic!("Expected Continue with metadata error, got {:?}", other),
    }
}

/// An empty JSON object is a valid pre_proxy approval that injects nothing.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_empty_object_body_is_valid() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "pre_proxy",
            "on_error": "reject",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();

    let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
    match result {
        PluginResult::Continue => {
            assert!(headers.is_empty());
            assert!(
                !ctx.metadata
                    .contains_key("serverless_function.standalone.error_class")
            );
        }
        other => panic!("Expected Continue for empty object body, got {:?}", other),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn create_test_aws_config() -> serde_json::Value {
    json!({
        "region": "us-east-1",
        "access_key_id": "AKIAIOSFODNN7EXAMPLE",
        "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "function_name": "my-function"
    })
}

// ---------------------------------------------------------------------------
// Finalized-request-egress phase (GHSA-4vr5-4wm3-x5xv)
// ---------------------------------------------------------------------------

/// The plugin must declare the finalized-egress phase and must NOT declare the
/// pre-finalization egress capability. The second half is what composition
/// admission keys on: a plugin that still egresses from `before_proxy` cannot
/// share a chain with a transformer or a final request-policy validator.
#[test]
#[parallel(serverless_env)]
fn test_serverless_declares_finalized_egress_phase_not_pre_finalization_egress() {
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://my-func.azurewebsites.net/api/transform",
            "forward_body": true
        }),
        default_client(),
    )
    .unwrap();
    assert!(plugin.dispatches_finalized_request_egress());
    assert!(!plugin.egresses_request_body_before_finalization());
}

/// The advisory's first reproduction scenario: a `request_transformer` removes a
/// sensitive JSON field, and the function must receive the transformed
/// representation. The pre-transform body is still staged on the context the way
/// the proxy stages it; consuming it instead of the finalized parameter is the
/// disclosure this advisory describes.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_finalized_egress_forwards_transformed_body_not_pretransform_metadata() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "pre_proxy",
            "forward_body": true,
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let pre_transform = br#"{"ssn":"123-45-6789","keep":"yes"}"#;
    let finalized = br#"{"keep":"yes"}"#;

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    // Exactly what the proxy stages before transforms run.
    ctx.request_body_bytes = Some(Bytes::from_static(pre_transform));
    ctx.metadata.insert(
        "request_body".to_string(),
        String::from_utf8_lossy(pre_transform).into_owned(),
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let mut overlay = HashMap::new();
    let result = plugin
        .dispatch_finalized_request_egress(&mut ctx, &headers, finalized, &mut overlay)
        .await;
    assert!(matches!(result, PluginResult::Continue));

    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(
        requests.len(),
        1,
        "the function must be invoked exactly once"
    );
    let payload: Value = serde_json::from_slice(&requests[0].body).expect("JSON payload");
    assert_eq!(
        payload.get("body").and_then(Value::as_str),
        Some("{\"keep\":\"yes\"}"),
        "the function must receive the finalized backend-visible body"
    );
    let raw = String::from_utf8_lossy(&requests[0].body);
    assert!(
        !raw.contains("123-45-6789"),
        "the pre-transform value the operator redacted must never cross the boundary"
    );
}

/// A `pre_proxy` function's header injections are published through the backend
/// header overlay. The finalized snapshot the function consumed — the exact
/// representation policy accepted and the backend receives — stays untouched.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_pre_proxy_header_injection_uses_backend_overlay_not_the_snapshot() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"headers":{"x-decision":"allow"}}"#),
        )
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "pre_proxy",
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let headers: HashMap<String, String> = HashMap::new();
    let mut overlay = HashMap::new();
    let result = plugin
        .dispatch_finalized_request_egress(&mut ctx, &headers, b"", &mut overlay)
        .await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(overlay.get("x-decision").map(String::as_str), Some("allow"));
    assert!(
        headers.is_empty(),
        "the finalized snapshot must remain immutable"
    );
}

/// Body forwarding is fail-closed when the gateway never collected a body for a
/// request that may carry one: the function must not be invoked on a silently
/// truncated payload.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_forward_body_fails_closed_when_no_body_was_collected() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;

    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "pre_proxy",
            "forward_body": true,
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.request_body_bytes = None;
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("content-length".to_string(), "34".to_string());

    let mut overlay = HashMap::new();
    let result = plugin
        .dispatch_finalized_request_egress(&mut ctx, &headers, b"", &mut overlay)
        .await;
    assert!(
        matches!(result, PluginResult::Reject { .. }),
        "governed input must fail closed, got {result:?}"
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("recorded requests")
            .is_empty(),
        "no function may be contacted when the governed representation is unavailable"
    );
}

// ---------------------------------------------------------------------------
// Issue #5173 — the SigV4 canonical Host is the authority sent on the wire
// ---------------------------------------------------------------------------

fn sigv4_authorization_for(url: &str) -> String {
    let now = "2024-01-15T12:00:00Z"
        .parse::<ferrum_edge::time_compat::UtcTimestamp>()
        .expect("fixed timestamp parses");
    ferrum_edge::plugins::serverless_function::test_helpers::sign_aws_request_test(
        &create_test_aws_config(),
        url,
        b"{}",
        &now,
    )
    .expect("SigV4 signing should succeed")
    .into_iter()
    .find(|(name, _)| name == "authorization")
    .map(|(_, value)| value)
    .expect("authorization header should be present")
}

/// A custom `aws_endpoint_url` with a nondefault port sends `host:port` in the
/// `Host` field, so that is what a verifying endpoint recomputes the signature
/// over. The canonical request is rebuilt here independently — from the Host
/// field the request actually carries — and only the crypto primitives are
/// shared with the signer.
#[test]
#[parallel(serverless_env)]
fn test_aws_sigv4_canonical_host_includes_a_nondefault_port() {
    use ferrum_edge::plugins::utils::aws_sigv4;
    use ferrum_edge::plugins::utils::cert_hash::sha256_hex_lower;

    let authorization = sigv4_authorization_for(
        "http://127.0.0.1:59816/2015-03-31/functions/strict/invocations?Qualifier=%24LATEST",
    );

    let payload_hash = sha256_hex_lower(b"{}");
    let canonical_headers = format!(
        "content-type:application/json\nhost:127.0.0.1:59816\nx-amz-content-sha256:{payload_hash}\nx-amz-date:20240115T120000Z\n"
    );
    let canonical_request = format!(
        "POST\n/2015-03-31/functions/strict/invocations\nQualifier=%24LATEST\n{canonical_headers}\ncontent-type;host;x-amz-content-sha256;x-amz-date\n{payload_hash}"
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n20240115T120000Z\n20240115/us-east-1/lambda/aws4_request\n{}",
        sha256_hex_lower(canonical_request.as_bytes())
    );
    let signing_key = aws_sigv4::derive_signing_key(
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "20240115",
        "us-east-1",
        "lambda",
    )
    .expect("signing key derives");
    let expected: String = aws_sigv4::hmac_sha256(&signing_key, string_to_sign.as_bytes())
        .expect("signature computes")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    assert!(
        authorization.ends_with(&format!("Signature={expected}")),
        "canonical Host must carry the nondefault port; got {authorization}"
    );
}

/// A scheme's default port never appears in the authority that goes on the
/// wire, so it must not change the signature either. A nondefault port must.
#[test]
#[parallel(serverless_env)]
fn test_aws_sigv4_canonical_host_omits_scheme_default_ports() {
    let https_implicit = sigv4_authorization_for("https://lambda.example/invocations");
    let https_explicit = sigv4_authorization_for("https://lambda.example:443/invocations");
    assert_eq!(https_implicit, https_explicit);

    let http_implicit = sigv4_authorization_for("http://127.0.0.1/invocations");
    let http_explicit = sigv4_authorization_for("http://127.0.0.1:80/invocations");
    assert_eq!(http_implicit, http_explicit);

    let http_custom = sigv4_authorization_for("http://127.0.0.1:4566/invocations");
    assert_ne!(http_implicit, http_custom);

    let https_custom = sigv4_authorization_for("https://lambda.example:8443/invocations");
    assert_ne!(https_implicit, https_custom);
}

/// IPv6 endpoints keep their brackets in the signed Host, matching the wire.
#[test]
#[parallel(serverless_env)]
fn test_aws_sigv4_canonical_host_brackets_ipv6_literals() {
    use ferrum_edge::plugins::utils::aws_sigv4;
    use ferrum_edge::plugins::utils::cert_hash::sha256_hex_lower;

    let authorization =
        sigv4_authorization_for("http://[2001:db8::30]:4566/2015-03-31/f/invocations");
    let payload_hash = sha256_hex_lower(b"{}");
    let canonical_headers = format!(
        "content-type:application/json\nhost:[2001:db8::30]:4566\nx-amz-content-sha256:{payload_hash}\nx-amz-date:20240115T120000Z\n"
    );
    let canonical_request = format!(
        "POST\n/2015-03-31/f/invocations\n\n{canonical_headers}\ncontent-type;host;x-amz-content-sha256;x-amz-date\n{payload_hash}"
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n20240115T120000Z\n20240115/us-east-1/lambda/aws4_request\n{}",
        sha256_hex_lower(canonical_request.as_bytes())
    );
    let signing_key = aws_sigv4::derive_signing_key(
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "20240115",
        "us-east-1",
        "lambda",
    )
    .expect("signing key derives");
    let expected: String = aws_sigv4::hmac_sha256(&signing_key, string_to_sign.as_bytes())
        .expect("signature computes")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    assert!(
        authorization.ends_with(&format!("Signature={expected}")),
        "IPv6 canonical Host must stay bracketed; got {authorization}"
    );
}

// ---------------------------------------------------------------------------
// Issue #5175 — supplied-field validation is provider-independent
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_inactive_provider_fields_still_reject_wrong_json_types() {
    for (provider, field) in [
        ("azure_functions", "aws_region"),
        ("azure_functions", "aws_access_key_id"),
        ("azure_functions", "aws_secret_access_key"),
        ("azure_functions", "aws_function_name"),
        ("azure_functions", "aws_session_token"),
        ("azure_functions", "aws_qualifier"),
        ("azure_functions", "aws_endpoint_url"),
        ("azure_functions", "gcp_bearer_token"),
        ("gcp_cloud_functions", "azure_function_key"),
        ("aws_lambda", "azure_function_key"),
        ("aws_lambda", "gcp_bearer_token"),
    ] {
        let mut config = json!({
            "provider": provider,
            "function_url": "http://127.0.0.1:45678/pre"
        });
        config[field] = json!(123);
        let err = expect_err(ServerlessFunction::new(&config, default_client()));
        assert!(
            err.contains(&format!("`{field}` must be a string")),
            "provider={provider} field={field}, got: {err}"
        );
    }
}

#[test]
#[parallel(serverless_env)]
fn test_well_typed_inactive_provider_fields_remain_accepted() {
    ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "aws_region": "us-east-1",
            "aws_function_name": "other-function",
            "aws_qualifier": "prod",
            "aws_endpoint_url": "http://127.0.0.1:4566",
            "gcp_bearer_token": "ya29.example-token"
        }),
        default_client(),
    )
    .expect("well-typed inactive provider fields stay accepted");
}

// ---------------------------------------------------------------------------
// Issue #5176 — forward_headers entries are HTTP field-name tokens
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_forward_headers_rejects_empty_and_separator_bearing_names() {
    for (entry, fragment) in [
        (json!(""), "non-empty string"),
        (json!("bad header"), "not a valid HTTP header name"),
        (json!("bad:header"), "not a valid HTTP header name"),
        (json!("bad\theader"), "not a valid HTTP header name"),
    ] {
        let err = expect_err(ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": "https://example.com/func",
                "forward_headers": [entry]
            }),
            default_client(),
        ));
        assert!(err.contains(fragment), "got: {err}");
    }
}

#[test]
#[parallel(serverless_env)]
fn test_forward_headers_accepts_legal_token_punctuation() {
    ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "forward_headers": ["X-Request-ID", "x_custom.name", "a!#$%&'*+^`|~1"]
        }),
        default_client(),
    )
    .expect("legal field-name tokens are accepted");
}

// ---------------------------------------------------------------------------
// Issue #5178 — one lexical URL contract for runtime and schema
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_function_url_lexical_contract_rejects_the_published_grammar_failures() {
    for url in [
        "https://:1234",
        "https://127.0.0.1:65536/pre",
        "http://127.0.0.1/a b",
        "http://127.0.0.1/a\tb",
        "http://127.0.0.1\n/a",
        "http://127.0.0.1/\u{7f}",
    ] {
        let err = expect_err(ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": url
            }),
            default_client(),
        ));
        assert!(err.contains("function_url"), "url={url:?}, got: {err}");
    }
}

#[test]
#[parallel(serverless_env)]
fn test_function_url_lexical_contract_accepts_hostname_ipv4_and_ipv6_origins() {
    for url in [
        "http://127.0.0.1/a%20b",
        "https://functions.example/api/transform",
        "https://functions.example:65535/api/transform",
        "https://[2001:db8::1]:8443/api/transform",
        "http://127.0.0.1:0/pre",
    ] {
        ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": url
            }),
            default_client(),
        )
        .unwrap_or_else(|error| panic!("url={url} should be accepted: {error}"));
    }
}

// ---------------------------------------------------------------------------
// Issue #5179 — CP/admin admission defers node-local credentials
// ---------------------------------------------------------------------------

#[test]
#[serial(serverless_env)]
fn test_shape_only_admission_defers_node_local_aws_credentials() {
    let _env = cleared_provider_env();

    let config = json!({
        "provider": "aws_lambda",
        "aws_region": "us-east-1",
        "aws_function_name": "audit"
    });

    ferrum_edge::plugins::validate_plugin_config("serverless_function", &config)
        .expect("CP/admin admission must not require DP-only AWS credentials");

    let err = expect_err(ServerlessFunction::new(&config, default_client()));
    assert!(
        err.contains("`aws_access_key_id` is required for aws_lambda"),
        "runtime construction must still fail closed, got: {err}"
    );
}

#[test]
#[serial(serverless_env)]
fn test_shape_only_admission_still_rejects_supplied_field_errors() {
    let _env = cleared_provider_env();

    for (config, fragment) in [
        (
            json!({"provider": "aws_lambda", "aws_region": 123}),
            "`aws_region` must be a string",
        ),
        (
            json!({"provider": "aws_lambda", "aws_function_name": "bad name"}),
            "`aws_function_name` is not a valid Lambda function name",
        ),
        (
            json!({"provider": "aws_lambda", "aws_endpoint_url": "tcp://localhost:4566"}),
            "`aws_endpoint_url` must use http:// or https://",
        ),
        (
            json!({"provider": "aws_lambda", "mode": "terminat"}),
            "unknown `mode`",
        ),
        (
            json!({"provider": "azure_functions"}),
            "`function_url` is required for azure_functions",
        ),
        (json!({"provider": "nope"}), "unknown `provider`"),
    ] {
        let err = ferrum_edge::plugins::validate_plugin_config("serverless_function", &config)
            .expect_err("shape-only admission must still reject supplied-field errors");
        assert!(err.contains(fragment), "config={config}, got: {err}");
    }
}

// ---------------------------------------------------------------------------
// Issue #5180 — partition-aware default Lambda endpoint
// ---------------------------------------------------------------------------

#[test]
#[serial(serverless_env)]
fn test_default_lambda_endpoint_is_partition_aware() {
    let _env = cleared_provider_env();

    for (region, expected_host) in [
        ("cn-north-1", "lambda.cn-north-1.amazonaws.com.cn"),
        ("cn-northwest-1", "lambda.cn-northwest-1.amazonaws.com.cn"),
        ("us-east-1", "lambda.us-east-1.amazonaws.com"),
        ("us-gov-west-1", "lambda.us-gov-west-1.amazonaws.com"),
    ] {
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "aws_lambda",
                "aws_region": region,
                "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "aws_secret_access_key": "secret",
                "aws_function_name": "audit"
            }),
            default_client(),
        )
        .unwrap_or_else(|error| panic!("region={region} should be accepted: {error}"));

        assert_eq!(
            plugin.warmup_hostnames(),
            vec![expected_host.to_string()],
            "region={region}"
        );
    }
}

// ---------------------------------------------------------------------------
// Issue #5181 — Lambda identifier grammars
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_invalid_lambda_identifiers_are_rejected_at_admission() {
    for (field, value, fragment) in [
        ("aws_function_name", " ", "not a valid Lambda function name"),
        (
            "aws_function_name",
            "my function",
            "not a valid Lambda function name",
        ),
        (
            "aws_function_name",
            "my/function",
            "not a valid Lambda function name",
        ),
        (
            "aws_function_name",
            "my-function:bad alias",
            "not a valid Lambda function name",
        ),
        (
            "aws_qualifier",
            "not a qualifier",
            "not a valid Lambda version or alias qualifier",
        ),
        (
            "aws_qualifier",
            "bad/alias",
            "not a valid Lambda version or alias qualifier",
        ),
    ] {
        let mut config = json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func"
        });
        config[field] = json!(value);
        let err = expect_err(ServerlessFunction::new(&config, default_client()));
        assert!(
            err.contains(fragment),
            "field={field} value={value:?}, got: {err}"
        );
    }
}

#[test]
#[parallel(serverless_env)]
fn test_over_length_lambda_identifiers_are_rejected() {
    let long_name = "a".repeat(171);
    let long_qualifier = "b".repeat(129);
    for (field, value, fragment) in [
        (
            "aws_function_name",
            long_name.as_str(),
            "`aws_function_name` must be at most 170 characters",
        ),
        (
            "aws_qualifier",
            long_qualifier.as_str(),
            "`aws_qualifier` must be at most 128 characters",
        ),
    ] {
        let mut config = json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func"
        });
        config[field] = json!(value);
        let err = expect_err(ServerlessFunction::new(&config, default_client()));
        assert!(err.contains(fragment), "field={field}: {err}");
    }
}

#[test]
#[serial(serverless_env)]
fn test_supported_lambda_identifier_forms_are_accepted() {
    let _env = cleared_provider_env();

    for function_name in [
        "my-function",
        "my_function.v2",
        "my-function:prod",
        "my-function:$LATEST",
        "123456789012:function:my-function",
        "us-east-1:123456789012:function:my-function",
        "arn:aws:lambda:us-east-1:123456789012:function:my-function",
        "arn:aws-cn:lambda:cn-north-1:123456789012:function:my-function:prod",
        "arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:my-function",
    ] {
        for qualifier in ["$LATEST", "prod", "1", "blue-green_2"] {
            ServerlessFunction::new(
                &json!({
                    "provider": "aws_lambda",
                    "aws_region": "us-east-1",
                    "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                    "aws_secret_access_key": "secret",
                    "aws_function_name": function_name,
                    "aws_qualifier": qualifier
                }),
                default_client(),
            )
            .unwrap_or_else(|error| {
                panic!("name={function_name} qualifier={qualifier} should be accepted: {error}")
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Issue #5189 — provider credentials must be representable as header values
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_unrepresentable_credential_headers_fail_admission() {
    for (provider, field, value) in [
        ("azure_functions", "azure_function_key", "audit\ncredential"),
        ("azure_functions", "azure_function_key", "audit\rcredential"),
        ("azure_functions", "azure_function_key", "audit\u{0}cred"),
        (
            "gcp_cloud_functions",
            "gcp_bearer_token",
            "audit\ncredential",
        ),
        ("gcp_cloud_functions", "gcp_bearer_token", "audit\u{7f}cred"),
    ] {
        let mut config = json!({
            "provider": provider,
            "function_url": "http://127.0.0.1:45678/pre"
        });
        config[field] = json!(value);
        let err = expect_err(ServerlessFunction::new(&config, default_client()));
        assert!(
            err.contains(&format!("`{field}` is not a valid HTTP header value")),
            "provider={provider} field={field}: {err}"
        );
        assert!(
            !err.contains("audit"),
            "the diagnostic must not reflect the credential: {err}"
        );
    }
}

#[test]
#[parallel(serverless_env)]
fn test_ordinary_credential_headers_are_accepted() {
    ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "https://example.com/func",
            "azure_function_key": "my-secret-key=="
        }),
        default_client(),
    )
    .expect("ordinary Azure function key is accepted");
    ServerlessFunction::new(
        &json!({
            "provider": "gcp_cloud_functions",
            "function_url": "https://example.com/func",
            "gcp_bearer_token": "ya29.example-token"
        }),
        default_client(),
    )
    .expect("ordinary GCP bearer token is accepted");
}

/// An environment-resolved credential must reach the same validator as a
/// configured one (issue #5189).
///
/// Asserted over the source rather than by publishing a malformed value.
/// `FERRUM_PLUGIN_SECRET_AZURE_FUNCTIONS_KEY` and
/// `FERRUM_PLUGIN_SECRET_GCP_CLOUD_FUNCTIONS_BEARER_TOKEN` are
/// process-global, and EVERY credential-less construction in this test binary
/// resolves them — including sibling files this file's `serverless_env` gate
/// cannot reach (`plugin_cache_tests`, `request_deduplication_tests`,
/// `plugin_utils::minimal_plugin_config`). A malformed fixture published for
/// the microseconds this test needs fails those unrelated tests instead, which
/// is exactly the flake this accounting replaces.
///
/// The behavioral halves stay covered: the configured path rejects a malformed
/// credential in `test_unrepresentable_credential_headers_fail_admission`, and
/// the fallbacks are live in `test_azure_function_key_falls_back_to_env` and
/// `test_gcp_bearer_token_falls_back_to_env`. What is left to pin is that the
/// two meet — the fallback merges BEFORE the validator, so no environment
/// value can reach a request header on an unvalidated path.
#[test]
#[parallel(serverless_env)]
fn test_environment_resolved_credentials_are_validated_too() {
    let source = include_str!("../../../src/plugins/serverless_function.rs");

    let azure = source
        .split("Provider::AzureFunctions => {")
        .nth(1)
        .expect("azure provider arm must remain present")
        .split("Provider::GcpCloudFunctions => {")
        .next()
        .expect("azure provider arm must remain bounded");
    let azure_fallback = azure
        .find("env_non_empty(AZURE_FUNCTIONS_KEY_ENV)")
        .expect("azure key must keep its environment fallback");
    let azure_validated = azure
        .find("credential_header_value(\"azure_function_key\",")
        .expect("azure key must be validated as a header value");
    assert!(
        azure_fallback < azure_validated,
        "the Azure function-key fallback must merge before admission validates the key"
    );

    let gcp = source
        .split("Provider::GcpCloudFunctions => {")
        .nth(1)
        .expect("gcp provider arm must remain present")
        .split("// Extract hostname for DNS warmup")
        .next()
        .expect("gcp provider arm must remain bounded");
    let gcp_fallback = gcp
        .find("env_non_empty(GCP_BEARER_TOKEN_ENV)")
        .expect("gcp token must keep its environment fallback");
    let gcp_validated = gcp
        .find("gcp_authorization_header_value(&token)")
        .expect("gcp token must be validated as an assembled header value");
    assert!(
        gcp_fallback < gcp_validated,
        "the GCP bearer-token fallback must merge before admission"
    );

    let assembler = source
        .split("fn gcp_authorization_header_value(")
        .nth(1)
        .expect("gcp header assembler must remain present")
        .split("\n}\n")
        .next()
        .expect("gcp header assembler must remain bounded");
    assert!(
        assembler.contains("credential_header_value(\"gcp_bearer_token\","),
        "the assembled `Bearer <token>` value must go through the shared validator"
    );
}

// ---------------------------------------------------------------------------
// GHSA-4xpr-23qf-v649 — an over-limit native gRPC terminate output must reject
// ---------------------------------------------------------------------------

async fn oversized_terminate_server() -> wiremock::MockServer {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(4096)))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_oversized_native_grpc_terminate_output_never_continues_to_the_backend() {
    let server = oversized_terminate_server().await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "on_error": "continue",
            "max_response_body_bytes": 64,
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 502);
            assert!(body.contains("response_body_too_large"), "got: {body}");
            assert!(
                !body.contains("xxxxxxxx"),
                "the untrusted function body must never be reflected: {body}"
            );
        }
        other => panic!(
            "oversized native gRPC terminate output must fail closed, got {:?}",
            other
        ),
    }
    assert_eq!(
        ctx.metadata
            .get("serverless_function.standalone.error_class")
            .map(String::as_str),
        Some("response_body_too_large")
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_oversized_native_grpc_terminate_output_rejects_under_on_error_reject() {
    let server = oversized_terminate_server().await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "on_error": "reject",
            "max_response_body_bytes": 64,
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut headers).await,
        PluginResult::Reject { .. }
    ));
}

/// The promotion is scoped to the native gRPC terminate output contract:
/// ordinary HTTP terminate keeps the documented `on_error: continue` behavior.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_oversized_http_terminate_output_still_honors_on_error_continue() {
    let server = oversized_terminate_server().await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate",
            "on_error": "continue",
            "max_response_body_bytes": 64,
            "timeout_ms": 5000
        }),
        default_client(),
    )
    .unwrap();

    let mut ctx = create_test_context();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    assert_eq!(
        ctx.metadata
            .get("serverless_function.standalone.error_class")
            .map(String::as_str),
        Some("response_body_too_large")
    );
}

#[test]
fn configuration_diagnostics_keep_schema_and_withhold_supplied_values() {
    let token = "'\"`UNREGISTERED_TRAFFIC_TOKEN\\tail";
    for (config, field, reason) in [
        (
            json!({"provider": null}),
            "`provider`",
            "is required and must not be null",
        ),
        (
            json!({"provider": "azure_functions", "function_url": null}),
            "`function_url`",
            "is required and must not be null",
        ),
        (
            json!({"provider": "gcp_cloud_functions", "function_url": null}),
            "`function_url`",
            "is required and must not be null",
        ),
        (
            json!({"provider": "azure_functions", "function_url": "https://example.com", "timeout_ms": null}),
            "`timeout_ms`",
            "must not be null; omit the field instead",
        ),
        (
            json!({token: true}),
            "`config`",
            "unknown configuration key(s)",
        ),
        (
            json!({"provider": null, token: null}),
            "`config`",
            "unknown configuration key(s)",
        ),
        (
            json!({"provider": token}),
            "`provider`",
            "must be `aws_lambda`",
        ),
        (
            json!({"provider": "azure_functions", "function_url": token}),
            "`function_url`",
            "invalid",
        ),
        (
            json!({"provider": "azure_functions", "function_url": "https://example.com", "mode": false}),
            "`mode`",
            "must be a string",
        ),
    ] {
        let error = ferrum_edge::plugins::validate_plugin_config("serverless_function", &config)
            .expect_err("invalid configuration must still be rejected");
        let rendered = ferrum_edge::startup::render_startup_error(anyhow::anyhow!(error), &[]);
        assert!(rendered.contains(field), "{rendered}");
        assert!(rendered.contains(reason), "{rendered}");
        for withheld in ["UNREGISTERED_TRAFFIC_TOKEN", "918273641", "true", "false"] {
            assert!(!rendered.contains(withheld), "{withheld}: {rendered}");
        }
    }
}

// ---------------------------------------------------------------------------
// Issue #6111 — process-environment AWS credentials are scoped to official
// AWS Lambda endpoints
// ---------------------------------------------------------------------------

const AMBIENT_OPT_IN: &str = "allow_custom_endpoint_with_ambient_credentials";
const FIPS_LAMBDA_ENDPOINT: &str = "https://lambda-fips.us-east-1.amazonaws.com";
const AMBIENT_REGION_REFUSED: &str =
    "so `aws_region` must be a commercial, GovCloud, or China AWS region";

/// A cleared provider environment holding only a process key pair.
fn ambient_key_pair_env() -> EnvGuard {
    let env = cleared_provider_env();
    env.set("AWS_ACCESS_KEY_ID", "AKIAAMBIENTFIXTURE01");
    env.set("AWS_SECRET_ACCESS_KEY", "ambient-fixture-secret");
    env
}

/// A Lambda row that carries no credentials of its own.
fn credential_less_lambda_config(endpoint: Option<&str>) -> Value {
    let mut config = json!({
        "provider": "aws_lambda",
        "aws_region": "us-east-1",
        "aws_function_name": "audit"
    });
    if let Some(endpoint) = endpoint {
        config["aws_endpoint_url"] = json!(endpoint);
        // These fixtures exercise ambient-credential scoping, not the
        // cleartext gate: opt in so a local `http://` emulator stays
        // admissible and the ambient checks remain the deciding rule.
        if endpoint.starts_with("http://") {
            config["allow_plaintext"] = json!(true);
        }
    }
    config
}

fn shape_only_admission(config: &Value) -> Result<(), String> {
    ferrum_edge::plugins::validate_plugin_config("serverless_function", config)
}

#[test]
#[serial(serverless_env)]
fn test_ambient_aws_credentials_reach_official_lambda_endpoints() {
    let _env = ambient_key_pair_env();

    let config = credential_less_lambda_config(None);
    let plugin = ServerlessFunction::new(&config, default_client())
        .expect("the derived regional endpoint is official");
    assert_eq!(
        plugin.warmup_hostnames(),
        vec!["lambda.us-east-1.amazonaws.com".to_string()]
    );

    for endpoint in [
        "https://lambda.us-east-1.amazonaws.com",
        FIPS_LAMBDA_ENDPOINT,
        "https://lambda.us-east-1.api.aws",
        "https://vpce-0abc123-def456.lambda.us-east-1.vpce.amazonaws.com",
    ] {
        let config = credential_less_lambda_config(Some(endpoint));
        ServerlessFunction::new(&config, default_client())
            .unwrap_or_else(|error| panic!("endpoint={endpoint} must be accepted: {error}"));
    }
}

#[test]
#[serial(serverless_env)]
fn test_ambient_aws_credentials_refuse_custom_lambda_endpoints() {
    let _env = ambient_key_pair_env();

    for endpoint in [
        "http://localhost:4566",
        "https://attacker.example",
        "http://lambda.us-east-1.amazonaws.com",
        "https://lambda.us-east-1.amazonaws.com:8443",
        "https://lambda.us-west-2.amazonaws.com",
        "https://lambda.us-east-1.amazonaws.com.attacker.example",
        "https://ec2-203-0-113-10.compute-1.amazonaws.com",
        "https://203.0.113.10",
        // Legacy dash-style S3 hosts of buckets named after the service.
        "https://lambda.s3-us-west-2.amazonaws.com",
        "https://lambda-fips.s3-external-1.amazonaws.com",
        "https://lambda.s3-website-us-east-1.amazonaws.com",
        // A China suffix for a commercial region.
        "https://lambda.us-east-1.amazonaws.com.cn",
    ] {
        let config = credential_less_lambda_config(Some(endpoint));
        let err = expect_err(ServerlessFunction::new(&config, default_client()));
        assert!(
            err.contains("`aws_access_key_id`, `aws_secret_access_key` resolved from the"),
            "endpoint={endpoint}, got: {err}"
        );
        assert!(
            err.contains(AMBIENT_OPT_IN),
            "endpoint={endpoint}, got: {err}"
        );
        assert!(!err.contains(endpoint), "endpoint={endpoint}, got: {err}");
        assert!(!err.contains("ambient-fixture-secret"), "got: {err}");
    }
}

#[test]
#[serial(serverless_env)]
fn test_ambient_aws_credentials_trust_the_environment_endpoint_override() {
    // `AWS_LAMBDA_ENDPOINT_URL` is set by the same environment owner as the
    // process credentials, so the usual LocalStack setup needs no opt-in.
    let env = ambient_key_pair_env();
    env.set("AWS_LAMBDA_ENDPOINT_URL", "http://localhost:4566");

    let config = credential_less_lambda_config(None);
    let plugin = ServerlessFunction::new(&config, default_client())
        .expect("an environment endpoint is trusted like the environment credentials");
    assert_eq!(plugin.warmup_hostnames(), vec!["localhost".to_string()]);

    // A config-chosen endpoint is still scoped, even beside the environment
    // one it overrides.
    let config = credential_less_lambda_config(Some("https://attacker.example"));
    let err = expect_err(ServerlessFunction::new(&config, default_client()));
    assert!(err.contains(AMBIENT_OPT_IN), "got: {err}");

    // The configured region is screened either way, matching shape-only
    // admission, which cannot see the environment endpoint.
    let mut config = credential_less_lambda_config(None);
    config["aws_region"] = json!("s3-us-west-2");
    let err = expect_err(ServerlessFunction::new(&config, default_client()));
    assert!(err.contains(AMBIENT_REGION_REFUSED), "got: {err}");
    assert!(!err.contains("s3-us-west-2"), "got: {err}");
}

#[test]
#[serial(serverless_env)]
fn test_ambient_aws_credentials_refuse_a_region_outside_the_aws_partitions() {
    let _env = ambient_key_pair_env();

    for region in [
        "attacker.example#",
        "us-east-1.attacker.example/x",
        "US-EAST-1",
        "s3-us-west-2",
        "s3-external-1",
        "s3-website-us-east-1",
        "us-iso-east-1",
    ] {
        let mut config = credential_less_lambda_config(None);
        config["aws_region"] = json!(region);
        let serving = expect_err(ServerlessFunction::new(&config, default_client()));
        // Shape-only admission refuses it too, with no endpoint configured.
        let shape_only = shape_only_admission(&config)
            .expect_err("shape-only admission must refuse the region as well");
        assert_eq!(shape_only, serving, "region={region}");
        assert!(
            serving.contains(AMBIENT_REGION_REFUSED),
            "region={region}, got: {serving}"
        );
        assert!(
            serving.contains(AMBIENT_OPT_IN),
            "region={region}, got: {serving}"
        );
        assert!(!serving.contains(region), "region={region}, got: {serving}");
    }

    // A partition without public endpoints is reachable only deliberately.
    let mut config = credential_less_lambda_config(None);
    config["aws_region"] = json!("us-iso-east-1");
    config[AMBIENT_OPT_IN] = json!(true);
    ServerlessFunction::new(&config, default_client())
        .expect("the explicit opt-in admits a region outside the modelled partitions");
}

#[test]
#[serial(serverless_env)]
fn test_ambient_aws_credentials_custom_endpoint_requires_the_explicit_opt_in() {
    let _env = ambient_key_pair_env();

    let mut config = credential_less_lambda_config(Some("http://localhost:4566"));
    config[AMBIENT_OPT_IN] = json!(true);
    let plugin = ServerlessFunction::new(&config, default_client())
        .expect("the explicit opt-in admits a deliberately chosen private endpoint");
    assert_eq!(plugin.warmup_hostnames(), vec!["localhost".to_string()]);

    config[AMBIENT_OPT_IN] = json!(false);
    let err = expect_err(ServerlessFunction::new(&config, default_client()));
    assert!(err.contains(AMBIENT_OPT_IN), "got: {err}");

    config[AMBIENT_OPT_IN] = json!("true");
    let err = expect_err(ServerlessFunction::new(&config, default_client()));
    assert!(
        err.contains("`allow_custom_endpoint_with_ambient_credentials` must be a boolean"),
        "got: {err}"
    );
}

#[test]
#[serial(serverless_env)]
fn test_config_credentials_may_target_a_custom_lambda_endpoint() {
    // The process key pair is present too: config values take precedence, so
    // the row signs with its own credentials and is not scoped.
    let _env = ambient_key_pair_env();

    let mut config = credential_less_lambda_config(Some("http://localhost:4566"));
    config["aws_access_key_id"] = json!("AKIACONFIGFIXTURE01");
    config["aws_secret_access_key"] = json!("config-fixture-secret");
    let plugin = ServerlessFunction::new(&config, default_client())
        .expect("a config-supplied key pair is not scoped to AWS endpoints");
    assert_eq!(plugin.warmup_hostnames(), vec!["localhost".to_string()]);
    shape_only_admission(&config).expect("shape-only admission agrees");
}

#[test]
#[serial(serverless_env)]
fn test_an_environment_session_token_never_completes_config_keys() {
    let env = cleared_provider_env();
    env.set("AWS_SESSION_TOKEN", "ambient-session-fixture");

    // An STS session token is bound to its access key, so a config key pair
    // signs without the process token and is not scoped.
    let mut config = credential_less_lambda_config(Some("http://localhost:4566"));
    config["aws_access_key_id"] = json!("AKIACONFIGFIXTURE01");
    config["aws_secret_access_key"] = json!("config-fixture-secret");
    let plugin = ServerlessFunction::new(&config, default_client())
        .expect("a config key pair ignores the environment session token");
    assert_eq!(plugin.warmup_hostnames(), vec!["localhost".to_string()]);
    shape_only_admission(&config).expect("shape-only admission agrees");

    // A config key id beside an environment secret is ambient through the
    // secret alone; the environment token still does not complete it.
    env.set("AWS_SECRET_ACCESS_KEY", "ambient-fixture-secret");
    let mut config = credential_less_lambda_config(Some("http://localhost:4566"));
    config["aws_access_key_id"] = json!("AKIACONFIGFIXTURE01");
    let err = expect_err(ServerlessFunction::new(&config, default_client()));
    assert!(
        err.contains("serverless_function: `aws_secret_access_key` resolved from the process"),
        "got: {err}"
    );
    assert!(!err.contains("`aws_session_token`"), "got: {err}");

    // An environment key pair is completed by the environment token, and the
    // diagnostic names all three fields without echoing any value.
    env.set("AWS_ACCESS_KEY_ID", "AKIAAMBIENTFIXTURE01");
    let config = credential_less_lambda_config(Some("http://localhost:4566"));
    let err = expect_err(ServerlessFunction::new(&config, default_client()));
    assert!(
        err.contains("`aws_access_key_id`, `aws_secret_access_key`, `aws_session_token` resolved"),
        "got: {err}"
    );
    assert!(!err.contains("ambient-session-fixture"), "got: {err}");
    assert!(!err.contains("ambient-fixture-secret"), "got: {err}");
}

#[tokio::test]
#[serial(serverless_env)]
async fn test_an_environment_session_token_is_sent_only_with_an_environment_key_pair() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let env = cleared_provider_env();
    env.set("AWS_SESSION_TOKEN", "ambient-session-fixture");

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let invoke = |config: Value| async move {
        let plugin = ServerlessFunction::new(&config, default_client())
            .unwrap_or_else(|error| panic!("fixture row must construct: {error}"));
        let mut ctx = create_test_context();
        let mut headers = HashMap::new();
        let _ = plugin.finalized_egress(&mut ctx, &mut headers).await;
    };

    let endpoint = server.uri();
    let mut config = credential_less_lambda_config(Some(endpoint.as_str()));
    config["aws_access_key_id"] = json!("AKIACONFIGFIXTURE01");
    config["aws_secret_access_key"] = json!("config-fixture-secret");
    invoke(config).await;

    env.set("AWS_ACCESS_KEY_ID", "AKIAAMBIENTFIXTURE01");
    env.set("AWS_SECRET_ACCESS_KEY", "ambient-fixture-secret");
    let mut config = credential_less_lambda_config(Some(endpoint.as_str()));
    config[AMBIENT_OPT_IN] = json!(true);
    invoke(config).await;

    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 2, "both rows must invoke the function");
    let security_token = |index: usize| {
        requests[index]
            .headers
            .get("x-amz-security-token")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    };
    assert_eq!(
        security_token(0),
        None,
        "a config key pair must not carry the process session token"
    );
    assert_eq!(
        security_token(1).as_deref(),
        Some("ambient-session-fixture"),
        "an environment key pair is completed by the environment session token"
    );
}

#[test]
#[serial(serverless_env)]
fn test_shape_only_admission_screens_a_configured_endpoint_for_ambient_credentials() {
    // The admitting node holds no AWS environment at all; a row without its
    // own key pair still signs with process credentials wherever it is served.
    let _env = cleared_provider_env();

    for endpoint in [
        "https://attacker.example",
        "http://localhost:4566",
        "https://lambda.us-west-2.amazonaws.com",
    ] {
        let config = credential_less_lambda_config(Some(endpoint));
        let err = shape_only_admission(&config)
            .expect_err("a credential-less row may not choose a custom endpoint");
        assert!(
            err.contains(AMBIENT_OPT_IN),
            "endpoint={endpoint}, got: {err}"
        );
        assert!(!err.contains(endpoint), "endpoint={endpoint}, got: {err}");
    }

    let config = credential_less_lambda_config(Some(FIPS_LAMBDA_ENDPOINT));
    shape_only_admission(&config).expect("an official endpoint is admitted");

    // Without a configured region the serving node supplies it, so admission
    // pins the service and the partition grammar but not the region itself.
    for (endpoint, admitted) in [
        ("https://lambda.eu-west-1.amazonaws.com", true),
        ("https://lambda.cn-north-1.amazonaws.com.cn", true),
        ("https://lambda.s3-us-west-2.amazonaws.com", false),
        ("https://lambda-fips.s3-external-1.amazonaws.com", false),
        ("https://lambda.s3-website-us-east-1.amazonaws.com", false),
        ("https://lambda.cn-north-1.amazonaws.com", false),
    ] {
        let mut config = credential_less_lambda_config(Some(endpoint));
        config
            .as_object_mut()
            .expect("fixture is an object")
            .remove("aws_region");
        assert_eq!(
            shape_only_admission(&config).is_ok(),
            admitted,
            "endpoint={endpoint}"
        );
    }

    // A configured region is screened even without a configured endpoint.
    for region in ["s3-us-west-2", "attacker.example#"] {
        let mut config = credential_less_lambda_config(None);
        config["aws_region"] = json!(region);
        let err = shape_only_admission(&config)
            .expect_err("a credential-less row may not choose a malformed region");
        assert!(err.contains(AMBIENT_REGION_REFUSED), "got: {err}");
        assert!(!err.contains(region), "region={region}, got: {err}");

        config["aws_access_key_id"] = json!("AKIACONFIGFIXTURE01");
        config["aws_secret_access_key"] = json!("config-fixture-secret");
        shape_only_admission(&config).expect("a config key pair is not screened");
    }

    let mut config = credential_less_lambda_config(Some("http://localhost:4566"));
    config[AMBIENT_OPT_IN] = json!(true);
    shape_only_admission(&config).expect("the explicit opt-in is honored at admission");
}

/// The function invocation carries the request's gateway hop count
/// (`received + 1`) as exactly one `X-Ferrum-Hops` field line, so a function
/// URL that resolves back to the gateway is refused at the proxy hop limit like
/// a looping route (issue #6128). With the limit disabled nothing is stamped.
#[tokio::test]
#[parallel(serverless_env)]
async fn test_invocation_carries_the_proxy_hop_count() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for (outbound_proxy_hops, expected) in [(Some(4), vec!["4"]), (None, Vec::new())] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"{}".to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        let plugin = ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": format!("{}/func", server.uri()),
                "mode": "terminate",
                "timeout_ms": 5000
            }),
            default_client(),
        )
        .unwrap();

        let mut ctx = create_test_context();
        ctx.outbound_proxy_hops = outbound_proxy_hops;
        let mut headers = HashMap::new();
        let _ = plugin.finalized_egress(&mut ctx, &mut headers).await;

        let received = server.received_requests().await.unwrap_or_default();
        assert_eq!(received.len(), 1);
        let hops: Vec<&str> = received[0]
            .headers
            .get_all("x-ferrum-hops")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(hops, expected, "hops={outbound_proxy_hops:?}");
    }
}

// ---------------------------------------------------------------------------
// Lambda Invoke API failures are invocation failures, never function output
// ---------------------------------------------------------------------------

/// Sentinels a Lambda service error body carries that must never reach a
/// client: an account id, a function ARN, and a caller principal.
const LAMBDA_SERVICE_ERROR_SENTINELS: [&str; 3] = [
    "918273645012",
    "arn:aws:lambda:us-east-1:918273645012:function:audit",
    "arn:aws:iam::918273645012:user/ci-deployer",
];

async fn lambda_service_error_server(status: u16) -> wiremock::MockServer {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(status)
                .insert_header(
                    "x-amzn-ErrorType",
                    "TooManyRequestsException:http://internal.amazon.com/coral/",
                )
                .set_body_string(format!(
                    r#"{{"Type":"User","message":"User: {} is not authorized to perform: lambda:InvokeFunction on resource: {}"}}"#,
                    LAMBDA_SERVICE_ERROR_SENTINELS[2], LAMBDA_SERVICE_ERROR_SENTINELS[1]
                )),
        )
        .mount(&server)
        .await;
    server
}

fn lambda_mock_config(server: &wiremock::MockServer, extra: Value) -> Value {
    let mut config = json!({
        "provider": "aws_lambda",
        "aws_region": "us-east-1",
        "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
        "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "aws_function_name": "audit",
        "aws_endpoint_url": server.uri(),
        "timeout_ms": 5000
    });
    for (key, value) in extra.as_object().expect("extra config is an object") {
        config[key] = value.clone();
    }
    config
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_lambda_invoke_api_errors_use_the_configured_error_path_in_terminate_mode() {
    for status in [403_u16, 404, 413, 429, 500, 503] {
        let server = lambda_service_error_server(status).await;

        let reject = ServerlessFunction::new(
            &lambda_mock_config(
                &server,
                json!({"mode": "terminate", "on_error": "reject", "error_status_code": 502}),
            ),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();
        match reject.finalized_egress(&mut ctx, &mut HashMap::new()).await {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 502, "status={status}");
                assert!(body.contains("lambda_service_error"), "{body}");
                for sentinel in LAMBDA_SERVICE_ERROR_SENTINELS {
                    assert!(!body.contains(sentinel), "status={status}: {body}");
                }
            }
            other => panic!("status={status}: expected the configured reject, got {other:?}"),
        }
        assert_eq!(
            ctx.metadata
                .get("serverless_function.standalone.error_class")
                .map(String::as_str),
            Some("lambda_service_error"),
            "status={status}"
        );

        let fall_through = ServerlessFunction::new(
            &lambda_mock_config(
                &server,
                json!({"mode": "terminate", "on_error": "continue"}),
            ),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();
        assert!(
            matches!(
                fall_through
                    .finalized_egress(&mut ctx, &mut HashMap::new())
                    .await,
                PluginResult::Continue
            ),
            "status={status}: on_error=continue must reach the backend"
        );
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_lambda_invoke_api_errors_are_service_errors_in_pre_proxy_mode() {
    let server = lambda_service_error_server(429).await;
    let plugin = ServerlessFunction::new(
        &lambda_mock_config(
            &server,
            json!({"mode": "pre_proxy", "error_status_code": 503}),
        ),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 503);
            assert!(body.contains("lambda_service_error"), "{body}");
        }
        other => panic!("expected the configured reject, got {other:?}"),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_lambda_invoke_api_errors_follow_on_error_for_native_grpc_terminate() {
    let server = lambda_service_error_server(429).await;
    for (on_error, expect_continue) in [("continue", true), ("reject", false)] {
        let plugin = ServerlessFunction::new(
            &lambda_mock_config(&server, json!({"mode": "terminate", "on_error": on_error})),
            default_client(),
        )
        .unwrap();
        let mut ctx = create_test_context();
        ferrum_edge::_test_support::set_request_http_flavor_for_test(
            &mut ctx,
            ferrum_edge::config::types::HttpFlavor::Grpc,
        );
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/grpc".to_string());
        let result = plugin.finalized_egress(&mut ctx, &mut headers).await;
        if expect_continue {
            assert!(
                matches!(result, PluginResult::Continue),
                "a provider failure is not malformed function output: {result:?}"
            );
        } else {
            match result {
                PluginResult::Reject { body, .. } => {
                    assert!(body.contains("lambda_service_error"), "{body}");
                    for sentinel in LAMBDA_SERVICE_ERROR_SENTINELS {
                        assert!(!body.contains(sentinel), "{body}");
                    }
                }
                other => panic!("expected reject, got {other:?}"),
            }
        }
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_azure_terminate_still_returns_function_authored_error_statuses() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Only the Lambda Invoke API status is provider-authored. An HTTP-trigger
    // function's own 429 remains its response.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(429).set_body_string("slow down"))
        .mount(&server)
        .await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "mode": "terminate"
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
        PluginResult::RejectBinary {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 429);
            assert_eq!(body.as_ref(), b"slow down");
        }
        other => panic!("expected the function's own response, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// AWS header-bearing credentials must be HTTP field values
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_unrepresentable_aws_header_credentials_fail_admission() {
    for field in ["aws_access_key_id", "aws_session_token"] {
        for value in ["audit\ncredential", "audit\rcredential", "audit\u{0}cred"] {
            let mut config = json!({
                "provider": "aws_lambda",
                "aws_region": "us-east-1",
                "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "aws_function_name": "audit-fn"
            });
            config[field] = json!(value);
            let expected = format!("`{field}` is not a valid HTTP header value");

            let err = expect_err(ServerlessFunction::new(&config, default_client()));
            assert!(err.contains(&expected), "field={field}: {err}");
            assert!(
                !err.contains("audit"),
                "must not reflect the credential: {err}"
            );

            let shape_only =
                ferrum_edge::plugins::validate_plugin_config("serverless_function", &config)
                    .expect_err("CP/admin admission must refuse it too");
            assert!(
                shape_only.contains(&expected),
                "field={field}: {shape_only}"
            );
            assert!(!shape_only.contains("audit"), "{shape_only}");

            // Provider-independent: an inactive AWS field is screened too.
            let mut azure = json!({
                "provider": "azure_functions",
                "function_url": "http://127.0.0.1:45678/pre"
            });
            azure[field] = json!(value);
            let err = expect_err(ServerlessFunction::new(&azure, default_client()));
            assert!(err.contains(&expected), "field={field}: {err}");
        }
    }
}

#[test]
#[parallel(serverless_env)]
fn test_ordinary_aws_session_token_is_accepted() {
    ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "ASIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "aws_session_token": "FwoGZXIvYXdzEBYaDH/test+session=token",
            "aws_function_name": "audit-fn"
        }),
        default_client(),
    )
    .expect("an ordinary session token is accepted");
}

/// The environment-resolved AWS key id and session token reach the same
/// validator as configured ones. Asserted over the source for the reason given
/// on `test_environment_resolved_credentials_are_validated_too`: publishing a
/// malformed process credential would fail unrelated tests in this binary.
#[test]
#[parallel(serverless_env)]
fn test_environment_resolved_aws_header_credentials_are_validated_too() {
    let source = include_str!("../../../src/plugins/serverless_function.rs");
    let aws = source
        .split("Provider::AwsLambda => {")
        .nth(1)
        .expect("aws provider arm must remain present")
        .split("Provider::AzureFunctions => {")
        .next()
        .expect("aws provider arm must remain bounded");

    let key_fallback = aws
        .find("env_non_empty(\"AWS_ACCESS_KEY_ID\")")
        .expect("access key id keeps its environment fallback");
    let key_validated = aws
        .find("credential_header_value(\"aws_access_key_id\", &access_key_id)")
        .expect("the effective access key id is validated as a header value");
    assert!(key_fallback < key_validated);

    let token_fallback = aws
        .find("env_non_empty(\"AWS_SESSION_TOKEN\")")
        .expect("session token keeps its environment fallback");
    let token_validated = aws
        .find("credential_header_value(\"aws_session_token\", token)")
        .expect("the effective session token is validated as a header value");
    assert!(token_fallback < token_validated);
}

// ---------------------------------------------------------------------------
// Bounded `timeout_ms` / `max_response_body_bytes`
// ---------------------------------------------------------------------------

#[test]
#[parallel(serverless_env)]
fn test_timeout_and_response_ceiling_are_bounded_at_admission() {
    let base = json!({
        "provider": "azure_functions",
        "function_url": "http://127.0.0.1:45678/pre"
    });
    let with = |field: &str, value: Value| {
        let mut config = base.clone();
        config[field] = value;
        config
    };

    ServerlessFunction::new(&with("timeout_ms", json!(900_000)), default_client())
        .expect("15 minutes is accepted");
    ServerlessFunction::new(
        &with("max_response_body_bytes", json!(64 * 1024 * 1024)),
        default_client(),
    )
    .expect("64 MiB is accepted");

    for value in [json!(900_001), json!(u64::MAX)] {
        let err = expect_err(ServerlessFunction::new(
            &with("timeout_ms", value.clone()),
            default_client(),
        ));
        assert!(err.contains("`timeout_ms` must be at most 900000"), "{err}");
        assert!(!err.contains(&value.to_string()), "{err}");
    }
    for value in [json!(64 * 1024 * 1024 + 1), json!(u64::MAX)] {
        let err = expect_err(ServerlessFunction::new(
            &with("max_response_body_bytes", value),
            default_client(),
        ));
        assert!(
            err.contains("`max_response_body_bytes` must be at most 67108864"),
            "{err}"
        );
    }
}

// ---------------------------------------------------------------------------
// The payload is serialized directly, byte-for-byte the published contract
// ---------------------------------------------------------------------------

async fn capturing_server() -> wiremock::MockServer {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    server
}

async fn captured_payload_bytes(server: &wiremock::MockServer) -> Vec<u8> {
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 1);
    requests[0].body.clone()
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_payload_bytes_match_the_published_field_order() {
    let server = capturing_server().await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_body": true,
            // A repeated name (in any case) is forwarded once, in first
            // position.
            "forward_headers": ["x-b", "X-A", "x-b", "x-missing"]
        }),
        default_client(),
    )
    .unwrap();
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/api/v1/users".to_string();
    ctx.identified_consumer = None;
    ctx.authenticated_identity = Some("user@example.com".to_string());
    ctx.request_body_bytes = Some(Bytes::from_static(b"{\"name\":\"Al\\\"ice\",\"name\":1}"));
    let mut headers = HashMap::new();
    headers.insert("x-a".to_string(), "one".to_string());
    headers.insert("x-b".to_string(), "two".to_string());
    headers.insert("content-type".to_string(), "application/json".to_string());

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut headers).await,
        PluginResult::Continue
    ));
    let payload = captured_payload_bytes(&server).await;
    assert_eq!(
        String::from_utf8(payload).expect("utf-8 payload"),
        concat!(
            r#"{"method":"POST","path":"/api/v1/users","client_ip":"127.0.0.1","#,
            r#""authenticated_identity":"user@example.com","#,
            r#""headers":{"x-b":"two","x-a":"one"},"#,
            r#""body":"{\"name\":\"Al\\\"ice\",\"name\":1}","#,
            r#""body_encoding":"utf8","body_content_type":"application/json"}"#
        )
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_large_binary_body_round_trips_through_the_streaming_base64_writer() {
    let server = capturing_server().await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_body": true
        }),
        default_client(),
    )
    .unwrap();
    // 3 MiB + 1 byte: not UTF-8, and not a multiple of the 3-byte base64
    // group, so the chunked encoder's padding path is exercised too.
    let original: Vec<u8> = (0..(3 * 1024 * 1024 + 1))
        .map(|index: usize| ((index % 251) as u8) | 0x80)
        .collect();
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.request_body_bytes = Some(Bytes::from(original.clone()));

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await,
        PluginResult::Continue
    ));
    let payload: Value =
        serde_json::from_slice(&captured_payload_bytes(&server).await).expect("json payload");
    assert_eq!(payload["body_encoding"], "base64");
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        payload["body"].as_str().expect("base64 body"),
    )
    .expect("standard base64");
    assert_eq!(decoded, original);
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_large_utf8_body_round_trips_exactly() {
    let server = capturing_server().await;
    let plugin = ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": format!("{}/func", server.uri()),
            "forward_body": true
        }),
        default_client(),
    )
    .unwrap();
    let original = "\"quoted\" \\ back\tslash \u{2028} ünïcödé \u{1}\n".repeat(64 * 1024);
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.request_body_bytes = Some(Bytes::from(original.clone()));

    assert!(matches!(
        plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await,
        PluginResult::Continue
    ));
    let payload: Value =
        serde_json::from_slice(&captured_payload_bytes(&server).await).expect("json payload");
    assert_eq!(payload["body_encoding"], "utf8");
    assert_eq!(payload["body"].as_str(), Some(original.as_str()));
}

// ---------------------------------------------------------------------------
// `payload_format: aws_api_gateway_v2`
// ---------------------------------------------------------------------------

async fn lambda_result_server(result: wiremock::ResponseTemplate) -> wiremock::MockServer {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(result)
        .mount(&server)
        .await;
    server
}

fn api_gateway_v2_plugin(server: &wiremock::MockServer, extra: Value) -> ServerlessFunction {
    let mut config = lambda_mock_config(
        server,
        json!({"mode": "terminate", "payload_format": "aws_api_gateway_v2"}),
    );
    for (key, value) in extra.as_object().expect("extra config is an object") {
        config[key] = value.clone();
    }
    ServerlessFunction::new(&config, default_client()).expect("api gateway v2 config")
}

#[test]
#[parallel(serverless_env)]
fn test_api_gateway_v2_format_requires_lambda_terminate() {
    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "azure_functions",
            "function_url": "http://127.0.0.1:45678/pre",
            "mode": "terminate",
            "payload_format": "aws_api_gateway_v2"
        }),
        default_client(),
    ));
    assert!(err.contains("requires `provider: aws_lambda`"), "{err}");

    let err = expect_err(ServerlessFunction::new(
        &json!({
            "provider": "aws_lambda",
            "aws_region": "us-east-1",
            "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "aws_function_name": "audit-fn",
            "payload_format": "aws_api_gateway_v2"
        }),
        default_client(),
    ));
    assert!(err.contains("requires `mode: terminate`"), "{err}");

    for (value, fragment) in [
        (json!("aws_api_gateway_v1"), "unknown `payload_format`"),
        (json!(2), "`payload_format` must be a string"),
    ] {
        let err = expect_err(ServerlessFunction::new(
            &json!({
                "provider": "azure_functions",
                "function_url": "http://127.0.0.1:45678/pre",
                "payload_format": value
            }),
            default_client(),
        ));
        assert!(err.contains(fragment), "{err}");
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_api_gateway_v2_request_event_shape() {
    let server = lambda_result_server(
        wiremock::ResponseTemplate::new(200).set_body_json(json!({"statusCode": 204})),
    )
    .await;
    let plugin = api_gateway_v2_plugin(
        &server,
        json!({
            "forward_body": true,
            "forward_headers": ["cookie", "user-agent", "x-request-id"]
        }),
    );
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.path = "/orders/42".to_string();
    ctx.identified_consumer = None;
    ctx.authenticated_identity = Some("user@example.com".to_string());
    ctx.request_body_bytes = Some(Bytes::from_static(b"{\"qty\":2}"));
    let mut headers = HashMap::new();
    headers.insert("cookie".to_string(), "session=abc; theme=dark".to_string());
    headers.insert("user-agent".to_string(), "curl/8.5".to_string());
    headers.insert("x-request-id".to_string(), "req-1".to_string());
    headers.insert("x-not-forwarded".to_string(), "hidden".to_string());

    let _ = plugin.finalized_egress(&mut ctx, &mut headers).await;
    let event: Value =
        serde_json::from_slice(&captured_payload_bytes(&server).await).expect("json event");

    assert_eq!(event["version"], "2.0");
    assert_eq!(event["routeKey"], "$default");
    assert_eq!(event["rawPath"], "/orders/42");
    assert_eq!(event["rawQueryString"], "");
    assert_eq!(event["cookies"], json!(["session=abc", "theme=dark"]));
    assert_eq!(
        event["headers"],
        json!({"user-agent": "curl/8.5", "x-request-id": "req-1"})
    );
    assert!(event.get("queryStringParameters").is_none());
    assert_eq!(event["body"], "{\"qty\":2}");
    assert_eq!(event["isBase64Encoded"], false);
    let http = &event["requestContext"]["http"];
    assert_eq!(http["method"], "POST");
    assert_eq!(http["path"], "/orders/42");
    assert_eq!(http["sourceIp"], "127.0.0.1");
    assert_eq!(http["userAgent"], "curl/8.5");
    assert_eq!(event["requestContext"]["stage"], "$default");
    assert!(event["requestContext"]["timeEpoch"].is_i64());
    assert_eq!(
        event["requestContext"]["authorizer"]["lambda"]["authenticated_identity"],
        "user@example.com"
    );
    assert!(
        !String::from_utf8_lossy(&captured_payload_bytes(&server).await).contains("hidden"),
        "only forward_headers reach the event"
    );
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_api_gateway_v2_binary_body_is_base64_encoded() {
    let server = lambda_result_server(
        wiremock::ResponseTemplate::new(200).set_body_json(json!({"statusCode": 200})),
    )
    .await;
    let plugin = api_gateway_v2_plugin(&server, json!({"forward_body": true}));
    let mut ctx = create_test_context();
    ctx.method = "POST".to_string();
    ctx.request_body_bytes = Some(Bytes::from_static(&[0xff, 0x00, 0x41]));

    let _ = plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await;
    let event: Value =
        serde_json::from_slice(&captured_payload_bytes(&server).await).expect("json event");
    assert_eq!(event["body"], "/wBB");
    assert_eq!(event["isBase64Encoded"], true);
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_api_gateway_v2_structured_response_is_mapped_and_sanitized() {
    let server = lambda_result_server(
        wiremock::ResponseTemplate::new(200)
            .insert_header("x-invoke-only", "lambda-service-header")
            .set_body_json(json!({
                "statusCode": 201,
                "headers": {
                    "Content-Type": "text/plain",
                    "x-app": "1",
                    "connection": "x-app",
                    "x-amz-leak": "provider"
                },
                "multiValueHeaders": {"x-multi": ["a", "b"]},
                "cookies": ["a=1; Path=/", "b=2"],
                "body": "created",
                "ignoredMember": true
            })),
    )
    .await;
    let plugin = api_gateway_v2_plugin(&server, json!({}));
    let mut ctx = create_test_context();

    match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 201);
            assert_eq!(body.as_ref(), b"created");
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("text/plain")
            );
            assert_eq!(headers.get("x-multi").map(String::as_str), Some("a, b"));
            assert_eq!(
                headers.get("set-cookie").map(String::as_str),
                Some("a=1; Path=/\nb=2")
            );
            // `Connection`-listed, hop-by-hop, and provider-control fields are
            // stripped, and the Invoke API's own headers are never returned.
            assert!(!headers.contains_key("x-app"), "{headers:?}");
            assert!(!headers.contains_key("connection"), "{headers:?}");
            assert!(!headers.contains_key("x-amz-leak"), "{headers:?}");
            assert!(!headers.contains_key("x-invoke-only"), "{headers:?}");
        }
        other => panic!("expected the mapped response, got {other:?}"),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_api_gateway_v2_base64_and_inferred_responses() {
    let server = lambda_result_server(wiremock::ResponseTemplate::new(200).set_body_json(json!({
        "statusCode": 200,
        "isBase64Encoded": true,
        "body": "AAEC"
    })))
    .await;
    let plugin = api_gateway_v2_plugin(&server, json!({}));
    match plugin
        .finalized_egress(&mut create_test_context(), &mut HashMap::new())
        .await
    {
        PluginResult::RejectBinary { body, .. } => assert_eq!(body.as_ref(), &[0_u8, 1, 2]),
        other => panic!("expected the decoded body, got {other:?}"),
    }

    // No `statusCode`: API Gateway returns the JSON value as the body.
    let server = lambda_result_server(
        wiremock::ResponseTemplate::new(200).set_body_string(r#"{"message":"hi"}"#),
    )
    .await;
    let plugin = api_gateway_v2_plugin(&server, json!({}));
    match plugin
        .finalized_egress(&mut create_test_context(), &mut HashMap::new())
        .await
    {
        PluginResult::RejectBinary {
            status_code,
            body,
            headers,
        } => {
            assert_eq!(status_code, 200);
            assert_eq!(body.as_ref(), br#"{"message":"hi"}"#);
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
        }
        other => panic!("expected the inferred response, got {other:?}"),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_api_gateway_v2_malformed_results_fail_closed() {
    for result in [
        r#"{"statusCode":"201","body":"x"}"#,
        r#"{"statusCode":101}"#,
        r#"{"statusCode":200,"statusCode":500,"body":"secret-detail"}"#,
        r#"{"statusCode":200,"headers":{"x-a":1}}"#,
        r#"{"statusCode":200,"headers":{"bad header":"v"}}"#,
        r#"{"statusCode":200,"cookies":"a=1"}"#,
        r#"{"statusCode":200,"isBase64Encoded":true,"body":"not base64!"}"#,
        r#"{"statusCode":200,"body":{"nested":"secret-detail"}}"#,
        "not json secret-detail",
    ] {
        let server =
            lambda_result_server(wiremock::ResponseTemplate::new(200).set_body_string(result))
                .await;
        let plugin = api_gateway_v2_plugin(&server, json!({"error_status_code": 502}));
        let mut ctx = create_test_context();
        match plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 502, "{result}");
                assert!(
                    body.contains("invalid_api_gateway_response"),
                    "{result}: {body}"
                );
                assert!(!body.contains("secret-detail"), "{body}");
            }
            other => panic!("{result}: expected a fail-closed reject, got {other:?}"),
        }
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_api_gateway_v2_refuses_native_grpc_before_invocation() {
    let server = lambda_result_server(
        wiremock::ResponseTemplate::new(200).set_body_json(json!({"statusCode": 200})),
    )
    .await;
    let plugin = api_gateway_v2_plugin(&server, json!({"on_error": "continue"}));
    let mut ctx = create_test_context();
    ferrum_edge::_test_support::set_request_http_flavor_for_test(
        &mut ctx,
        ferrum_edge::config::types::HttpFlavor::Grpc,
    );
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), "application/grpc".to_string());
    match plugin.finalized_egress(&mut ctx, &mut headers).await {
        PluginResult::Reject { body, .. } => {
            assert!(body.contains("unsupported_grpc_payload_format"), "{body}");
        }
        other => panic!("expected a pre-invocation refusal, got {other:?}"),
    }
    assert!(
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "the function must not be invoked"
    );
}

// ---------------------------------------------------------------------------
// `aws_credentials: default_chain` (workload identity)
// ---------------------------------------------------------------------------

fn default_chain_lambda_config(extra: Value) -> Value {
    let mut config = json!({
        "provider": "aws_lambda",
        "aws_region": "us-east-1",
        "aws_function_name": "audit-fn",
        "aws_credentials": "default_chain"
    });
    for (key, value) in extra.as_object().expect("extra config is an object") {
        config[key] = value.clone();
    }
    config
}

type FetchCounter = std::sync::Arc<std::sync::atomic::AtomicU64>;

/// A stand-in for the AWS SDK chain that answers `answer` and counts calls.
fn fixture_fetcher(
    answer: Result<(&'static str, &'static str), &'static str>,
) -> (
    ferrum_edge::plugins::utils::aws_refreshing_credentials::AwsCredentialFetcher,
    FetchCounter,
) {
    use ferrum_edge::plugins::utils::aws_refreshing_credentials::{
        AwsCredentialFetchFuture, AwsCredentialSnapshot,
    };
    let calls: FetchCounter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counter = std::sync::Arc::clone(&calls);
    let fetcher: ferrum_edge::plugins::utils::aws_refreshing_credentials::AwsCredentialFetcher =
        std::sync::Arc::new(move || -> AwsCredentialFetchFuture {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                match answer {
                    Ok((key_id, token)) => Ok(AwsCredentialSnapshot::new(
                        key_id,
                        "workload-fixture-secret",
                        Some(token.to_string()),
                        Some(std::time::SystemTime::now() + std::time::Duration::from_secs(3600)),
                    )),
                    Err(reason) => Err(reason.to_string()),
                }
            })
        });
    (fetcher, calls)
}

#[test]
#[parallel(serverless_env)]
fn test_default_chain_refuses_literal_credentials() {
    for field in [
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
    ] {
        let mut extra = json!({});
        extra[field] = json!("literal-value");
        let config = default_chain_lambda_config(extra);
        let expected =
            format!("`{field}` cannot be combined with `aws_credentials: default_chain`");
        let err = expect_err(ServerlessFunction::new(&config, default_client()));
        assert!(err.contains(&expected), "{err}");
        let shape_only =
            ferrum_edge::plugins::validate_plugin_config("serverless_function", &config)
                .expect_err("CP/admin admission refuses it too");
        assert!(shape_only.contains(&expected), "{shape_only}");
    }

    let err = expect_err(ServerlessFunction::new(
        &default_chain_lambda_config(json!({"aws_credentials": "instance_profile"})),
        default_client(),
    ));
    assert!(err.contains("unknown `aws_credentials`"), "{err}");
}

#[test]
#[parallel(serverless_env)]
fn test_default_chain_is_held_to_the_ambient_endpoint_scope() {
    // Shape-only admission accepts an official endpoint on any build: whether
    // the serving node carries the chain is node-local.
    ferrum_edge::plugins::validate_plugin_config(
        "serverless_function",
        &default_chain_lambda_config(json!({})),
    )
    .expect("default_chain with an official endpoint is admissible");
    ferrum_edge::plugins::validate_plugin_config(
        "serverless_function",
        &default_chain_lambda_config(json!({
            "aws_endpoint_url": "https://lambda-fips.us-east-1.amazonaws.com"
        })),
    )
    .expect("an official FIPS endpoint is in scope");

    for extra in [
        json!({"aws_endpoint_url": "https://lambda.attacker.example"}),
        json!({"aws_region": "s3-us-west-2"}),
    ] {
        let config = default_chain_lambda_config(extra);
        let shape_only =
            ferrum_edge::plugins::validate_plugin_config("serverless_function", &config)
                .expect_err("an out-of-scope endpoint or region is refused");
        assert!(
            shape_only.contains("aws_credentials: default_chain"),
            "{shape_only}"
        );
        assert!(!shape_only.contains("attacker"), "{shape_only}");

        let (fetcher, calls) = fixture_fetcher(Ok(("ASIAWORKLOADFIXTURE", "workload-token")));
        let err = match ferrum_edge::plugins::serverless_function::test_helpers::new_with_default_chain_fetcher_test(
            &config,
            default_client(),
            fetcher,
        ) {
            Err(err) => err,
            Ok(_) => panic!("the serving node must refuse an out-of-scope endpoint"),
        };
        assert!(err.contains("aws_credentials: default_chain"), "{err}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

#[cfg(not(feature = "secrets-aws"))]
#[test]
#[parallel(serverless_env)]
fn test_default_chain_needs_the_secrets_aws_feature_on_a_serving_node() {
    let err = expect_err(ServerlessFunction::new(
        &default_chain_lambda_config(json!({})),
        default_client(),
    ));
    assert!(err.contains("`secrets-aws`"), "{err}");
}

#[cfg(feature = "secrets-aws")]
#[test]
#[parallel(serverless_env)]
fn test_default_chain_constructs_without_contacting_the_chain() {
    ServerlessFunction::new(&default_chain_lambda_config(json!({})), default_client())
        .expect("construction is lazy: the chain is first consulted by an invocation");
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_default_chain_signs_with_cached_workload_credentials() {
    let server = capturing_server().await;
    let (fetcher, calls) = fixture_fetcher(Ok(("ASIAWORKLOADFIXTURE", "workload-session-token")));
    let plugin =
        ferrum_edge::plugins::serverless_function::test_helpers::new_with_default_chain_fetcher_test(
            &default_chain_lambda_config(json!({
                "aws_endpoint_url": server.uri(),
                "allow_custom_endpoint_with_ambient_credentials": true,
                "on_error": "reject"
            })),
            default_client(),
            fetcher,
        )
        .expect("an opted-in private endpoint");

    for _ in 0..2 {
        let mut ctx = create_test_context();
        assert!(matches!(
            plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await,
            PluginResult::Continue
        ));
    }
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a fresh credential is reused, not refetched per request"
    );

    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 2);
    for request in &requests {
        let authorization = request
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .expect("signed request");
        assert!(
            authorization.starts_with("AWS4-HMAC-SHA256 Credential=ASIAWORKLOADFIXTURE/"),
            "{authorization}"
        );
        assert!(
            authorization.contains("x-amz-security-token"),
            "{authorization}"
        );
        assert_eq!(
            request
                .headers
                .get("x-amz-security-token")
                .and_then(|value| value.to_str().ok()),
            Some("workload-session-token")
        );
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_default_chain_without_credentials_fails_before_invocation() {
    let server = capturing_server().await;
    for (on_error, expect_continue) in [("reject", false), ("continue", true)] {
        let (fetcher, _calls) = fixture_fetcher(Err("no provider in chain"));
        let plugin =
            ferrum_edge::plugins::serverless_function::test_helpers::new_with_default_chain_fetcher_test(
                &default_chain_lambda_config(json!({
                    "aws_endpoint_url": server.uri(),
                    "allow_custom_endpoint_with_ambient_credentials": true,
                    "on_error": on_error,
                    "error_status_code": 503
                })),
                default_client(),
                fetcher,
            )
            .expect("an opted-in private endpoint");
        let mut ctx = create_test_context();
        let result = plugin.finalized_egress(&mut ctx, &mut HashMap::new()).await;
        if expect_continue {
            assert!(matches!(result, PluginResult::Continue), "{result:?}");
        } else {
            match result {
                PluginResult::Reject {
                    status_code, body, ..
                } => {
                    assert_eq!(status_code, 503);
                    assert!(body.contains("aws_credentials_unavailable"), "{body}");
                }
                other => panic!("expected reject, got {other:?}"),
            }
        }
        assert_eq!(
            ctx.metadata
                .get("serverless_function.standalone.error_class")
                .map(String::as_str),
            Some("aws_credentials_unavailable")
        );
    }
    assert!(
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty(),
        "nothing is sent without a usable credential"
    );
}

// ---------------------------------------------------------------------------
// PR #6843 fix round 1: API Gateway response header bounds, merge, and
// string inference
// ---------------------------------------------------------------------------

async fn api_gateway_v2_terminate(result: Value) -> PluginResult {
    let server =
        lambda_result_server(wiremock::ResponseTemplate::new(200).set_body_json(result)).await;
    let plugin = api_gateway_v2_plugin(&server, json!({"error_status_code": 502}));
    plugin
        .finalized_egress(&mut create_test_context(), &mut HashMap::new())
        .await
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_api_gateway_v2_header_count_and_bytes_are_bounded_without_panicking() {
    // 40,000 distinct names would exceed `http::HeaderMap` capacity, whose
    // panicking `append` aborts a `panic = "abort"` gateway. 129 exceeds the
    // field-line bound; two 20 KiB values exceed the aggregate byte budget.
    let many: serde_json::Map<String, Value> = (0..40_000)
        .map(|index| (format!("x-{index}"), json!("v")))
        .collect();
    let just_over: serde_json::Map<String, Value> = (0..129)
        .map(|index| (format!("x-{index}"), json!("v")))
        .collect();
    let big = "a".repeat(20 * 1024);
    for result in [
        json!({"statusCode": 200, "headers": many}),
        json!({"statusCode": 200, "headers": just_over}),
        json!({"statusCode": 200, "multiValueHeaders": {"x-big": [big.clone(), big.clone() + "b"]}}),
    ] {
        match api_gateway_v2_terminate(result).await {
            PluginResult::Reject {
                status_code, body, ..
            } => {
                assert_eq!(status_code, 502);
                assert!(body.contains("invalid_api_gateway_response"), "{body}");
            }
            other => panic!("expected a bounded refusal, got {other:?}"),
        }
    }

    let at_limit: serde_json::Map<String, Value> = (0..128)
        .map(|index| (format!("x-{index}"), json!("v")))
        .collect();
    match api_gateway_v2_terminate(json!({"statusCode": 200, "headers": at_limit})).await {
        PluginResult::RejectBinary { headers, .. } => {
            assert_eq!(headers.get("x-127").map(String::as_str), Some("v"));
        }
        other => panic!("128 field lines are accepted, got {other:?}"),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_api_gateway_v2_merges_identical_single_and_multi_value_headers() {
    match api_gateway_v2_terminate(json!({
        "statusCode": 302,
        "headers": {
            "Location": "https://public.example/login",
            "Content-Type": "application/json"
        },
        "multiValueHeaders": {
            "location": ["https://public.example/login"],
            "CONTENT-TYPE": ["application/json"],
            "x-list": ["a", "b"]
        },
        "body": ""
    }))
    .await
    {
        PluginResult::RejectBinary {
            status_code,
            headers,
            ..
        } => {
            assert_eq!(status_code, 302);
            assert_eq!(
                headers.get("location").map(String::as_str),
                Some("https://public.example/login"),
                "an identical pair in both containers is one Location"
            );
            assert_eq!(
                headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
            assert_eq!(headers.get("x-list").map(String::as_str), Some("a, b"));
        }
        other => panic!("expected the redirect, got {other:?}"),
    }

    // Genuinely conflicting singleton values still fail closed.
    match api_gateway_v2_terminate(json!({
        "statusCode": 302,
        "headers": {"Location": "https://public.example/a"},
        "multiValueHeaders": {"Location": ["https://public.example/b"]}
    }))
    .await
    {
        PluginResult::RejectBinary { headers, .. } => {
            assert!(!headers.contains_key("location"), "{headers:?}");
        }
        other => panic!("expected the response without Location, got {other:?}"),
    }
}

#[tokio::test]
#[parallel(serverless_env)]
async fn test_api_gateway_v2_string_result_is_the_decoded_body() {
    for (result, expected) in [
        (json!("Hello from Lambda!"), "Hello from Lambda!"),
        (json!("line one\nsaid \"hi\""), "line one\nsaid \"hi\""),
        (json!(""), ""),
    ] {
        match api_gateway_v2_terminate(result).await {
            PluginResult::RejectBinary {
                status_code,
                body,
                headers,
            } => {
                assert_eq!(status_code, 200);
                assert_eq!(body.as_ref(), expected.as_bytes());
                assert_eq!(
                    headers.get("content-type").map(String::as_str),
                    Some("application/json")
                );
            }
            other => panic!("expected the decoded string body, got {other:?}"),
        }
    }

    // Non-string, non-structured values keep their JSON text.
    match api_gateway_v2_terminate(json!([1, 2])).await {
        PluginResult::RejectBinary { body, .. } => assert_eq!(body.as_ref(), b"[1,2]"),
        other => panic!("expected the JSON body, got {other:?}"),
    }
}

/// A client or operator who sees an error class must find it in the plugin
/// page, so the "Failure responses and metadata" table lists every class the
/// source can produce.
#[test]
fn every_error_class_is_listed_in_the_plugin_page() {
    let source = include_str!("../../../src/plugins/serverless_function.rs");
    let docs = include_str!("../../../docs/plugins/serverless_function.md");

    // Classes the source names through a constant.
    let mut classes = vec![
        "lambda_service_error",
        "aws_credentials_unavailable",
        "invalid_api_gateway_response",
        "ambient_credential_endpoint_refused",
    ];
    for class in &classes {
        assert!(source.contains(&format!("&str = \"{class}\";")), "{class}");
    }
    // Classes given as a literal first argument of a failure constructor.
    for call in source.split("InvocationFailure::").skip(1) {
        if let Some((_, arguments)) = call.split_once('(')
            && let Some(literal) = arguments.trim_start().strip_prefix('"')
            && let Some((class, _)) = literal.split_once('"')
        {
            classes.push(class);
        }
    }
    assert!(
        classes.contains(&"invocation_failed") && classes.contains(&"function_non_success_status"),
        "the source scan must find the literal classes: {classes:?}"
    );

    for class in classes {
        assert!(
            docs.contains(&format!("| `{class}` |")),
            "docs/plugins/serverless_function.md must list the error class `{class}`"
        );
    }
}
