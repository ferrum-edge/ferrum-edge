//! AWS Secrets Manager functional tests against LocalStack.
//!
//! Connectivity tests run against LocalStack (Secrets Manager) started in
//! Docker via testcontainers, pointed at by `AWS_ENDPOINT_URL_SECRETS_MANAGER`.
//! When LocalStack is unavailable they FAIL in CI (where Docker is required)
//! and skip with a printed notice locally. The timeout test and the credential
//! chain test need no Docker (they use an in-process endpoint).

use crate::common::containers::{
    LocalStackContainer, fail_in_ci_else_skip, start_localstack_for_aws_secretsmanager,
};
use crate::common::env::{EnvGuard, assert_resolved_var};
use crate::session_ticket_server::{Exchange, SessionTicketServer};
use ferrum_edge::secrets::resolve_all_env_secrets;
use serial_test::serial;
use std::time::Duration;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

const JSON_SECRET: &str = r#"{"admin_jwt":"aws-json-jwt","port":5432,"enabled":true}"#;

/// A secret id that is never seeded, for the not-found cases.
const MISSING_SECRET_ID: &str = "ferrum/missing";

/// A distinctive absent JSON field name, so an "absence" assertion cannot pass
/// by accident on a common English word.
const ABSENT_FIELD: &str = "ferrum-absent-json-field-sentinel";

/// Standard LocalStack-friendly AWS env (dummy static credentials + endpoint).
///
/// Both the service-specific (`AWS_ENDPOINT_URL_SECRETS_MANAGER`, the primary
/// override the production code relies on) and the global (`AWS_ENDPOINT_URL`)
/// endpoint vars are set to the local fake/emulator. The global var is a safety
/// net so a request can never escape to real AWS even if the SDK were to ignore
/// the service-specific one.
fn set_aws_env(guard: &EnvGuard, endpoint: &str) {
    guard.set("AWS_REGION", "us-east-1");
    guard.set("AWS_DEFAULT_REGION", "us-east-1");
    guard.set("AWS_ACCESS_KEY_ID", "test");
    guard.set("AWS_SECRET_ACCESS_KEY", "test");
    guard.set("AWS_ENDPOINT_URL_SECRETS_MANAGER", endpoint);
    guard.set("AWS_ENDPOINT_URL", endpoint);
}

/// Start LocalStack. Fails the test in CI and skips it locally when the
/// container is unavailable.
async fn try_localstack(test: &str) -> Option<LocalStackContainer> {
    match start_localstack_for_aws_secretsmanager().await {
        Ok(ls) => Some(ls),
        Err(e) => {
            fail_in_ci_else_skip(test, "LocalStack", &e);
            None
        }
    }
}

/// Assert that a fetch failed because the SERVICE answered "no such secret",
/// not because the SDK never reached the service.
///
/// `Failed to fetch … from AWS Secrets Manager` on its own is also produced by a
/// transport failure against a LocalStack that never became reachable, so the
/// not-found case used to be satisfiable by a broken fixture (issue #5488).
/// `src/secrets/aws.rs` renders the SDK error's `source()` chain, so a real
/// service answer names the modeled exception (`ResourceNotFoundException`,
/// with Secrets Manager's own message) while a transport failure names the
/// dispatch category instead.
fn assert_service_not_found(err: &str) {
    assert!(
        err.contains("Failed to fetch") && err.contains("AWS Secrets Manager"),
        "expected an AWS fetch failure, got: {err}"
    );
    assert!(
        mentions_service_not_found(err),
        "expected the service's not-found response, got: {err}"
    );
    assert!(
        !err.contains("dispatch failure") && !err.contains("Timeout"),
        "a transport failure must not satisfy the not-found case, got: {err}"
    );
    // The secret id is part of the source reference, which is as sensitive as
    // the value it points at; the registry redacts any occurrence the SDK
    // echoes back.
    assert!(
        !err.contains(MISSING_SECRET_ID),
        "error must not disclose the source reference, got: {err}"
    );
}

/// True when the message carries the service's own "no such secret" answer.
///
/// The modeled exception name, rendered out of the SDK error's source chain, is
/// the primary signal; Secrets Manager's own wording is kept as a fallback so a
/// differently-spelled modeled name cannot silently weaken the check into "any
/// failure at all".
fn mentions_service_not_found(err: &str) -> bool {
    err.contains("ResourceNotFoundException") || err.contains("specified secret")
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_plain_secret_by_name_success() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_plain_secret_by_name_success").await else {
        return;
    };
    ls.create_secret_string("ferrum/plain", "aws-plain-secret")
        .await
        .expect("seed plain secret");

    set_aws_env(&guard, &ls.endpoint);
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", "ferrum/plain");

    let result = resolve_all_env_secrets().await.expect("resolution failed");
    assert_resolved_var(&result, "FERRUM_ADMIN_JWT_SECRET", "aws-plain-secret");
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_json_field_by_name_success() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_json_field_by_name_success").await else {
        return;
    };
    ls.create_secret_string("ferrum/json", JSON_SECRET)
        .await
        .expect("seed json secret");

    set_aws_env(&guard, &ls.endpoint);
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", "ferrum/json#admin_jwt");

    let result = resolve_all_env_secrets().await.expect("resolution failed");
    assert_resolved_var(&result, "FERRUM_ADMIN_JWT_SECRET", "aws-json-jwt");
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_json_number_field_success() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_json_number_field_success").await else {
        return;
    };
    ls.create_secret_string("ferrum/json", JSON_SECRET)
        .await
        .expect("seed json secret");

    set_aws_env(&guard, &ls.endpoint);
    // Numeric JSON values are stringified.
    guard.set("FERRUM_DB_PORT_AWS", "ferrum/json#port");

    let result = resolve_all_env_secrets().await.expect("resolution failed");
    assert_resolved_var(&result, "FERRUM_DB_PORT", "5432");
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_json_bool_field_success() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_json_bool_field_success").await else {
        return;
    };
    ls.create_secret_string("ferrum/json", JSON_SECRET)
        .await
        .expect("seed json secret");

    set_aws_env(&guard, &ls.endpoint);
    guard.set("FERRUM_FEATURE_ENABLED_AWS", "ferrum/json#enabled");

    let result = resolve_all_env_secrets().await.expect("resolution failed");
    assert_resolved_var(&result, "FERRUM_FEATURE_ENABLED", "true");
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_secret_by_arn_success() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_secret_by_arn_success").await else {
        return;
    };
    let arn = ls
        .create_secret_string("ferrum/json", JSON_SECRET)
        .await
        .expect("seed json secret");

    set_aws_env(&guard, &ls.endpoint);
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", format!("{arn}#admin_jwt"));

    let result = resolve_all_env_secrets().await.expect("resolution failed");
    assert_resolved_var(&result, "FERRUM_ADMIN_JWT_SECRET", "aws-json-jwt");
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_missing_json_field_errors() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_missing_json_field_errors").await else {
        return;
    };
    ls.create_secret_string("ferrum/json", JSON_SECRET)
        .await
        .expect("seed json secret");

    set_aws_env(&guard, &ls.endpoint);
    guard.set(
        "FERRUM_ADMIN_JWT_SECRET_AWS",
        &format!("ferrum/json#{ABSENT_FIELD}"),
    );

    let err = resolve_all_env_secrets()
        .await
        .err()
        .expect("missing JSON field must fail");
    // The failure class and the base key are the actionable parts and are kept.
    assert!(
        err.contains("does not contain the requested key")
            && err.contains("FERRUM_ADMIN_JWT_SECRET"),
        "error must stay actionable at base-key + failure-class level, got: {err}"
    );
    // The requested JSON field and the secret id are both parts of the source
    // reference, which is as sensitive as the value it points at. Naming the
    // field would also confirm which keys a secret does *not* have to anyone
    // who can read startup output.
    assert!(
        !err.contains(ABSENT_FIELD) && !err.contains("ferrum/json"),
        "error must not disclose the source reference or requested field, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_invalid_json_with_field_errors() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_invalid_json_with_field_errors").await else {
        return;
    };
    ls.create_secret_string("ferrum/plain", "aws-plain-secret")
        .await
        .expect("seed plain secret");

    set_aws_env(&guard, &ls.endpoint);
    // Requesting a #field on a non-JSON secret must fail clearly.
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", "ferrum/plain#admin_jwt");

    let err = resolve_all_env_secrets()
        .await
        .err()
        .expect("non-JSON secret with #field must fail");
    assert!(
        err.contains("not valid JSON"),
        "expected a JSON parse error, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_binary_secret_errors() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_binary_secret_errors").await else {
        return;
    };
    ls.create_secret_binary("ferrum/binary", &[0x00, 0x01, 0x02, 0xff])
        .await
        .expect("seed binary secret");

    set_aws_env(&guard, &ls.endpoint);
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", "ferrum/binary");

    let err = resolve_all_env_secrets()
        .await
        .err()
        .expect("binary-only secret must fail");
    assert!(
        err.contains("binary"),
        "expected a binary-secret error, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_not_found_errors() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_not_found_errors").await else {
        return;
    };

    set_aws_env(&guard, &ls.endpoint);
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", MISSING_SECRET_ID);

    let err = resolve_all_env_secrets()
        .await
        .err()
        .expect("unknown secret must fail");
    assert_service_not_found(&err);
}

/// Order-independence regression (issue #5488).
///
/// Under plain `cargo test` every case in this suite shares ONE process, and a
/// failed resolution used to leave the next successful one reporting
/// `dispatch failure` — while each case passed on its own. nextest runs every
/// case in its own process, so the sequence is only covered if a single case
/// performs it: both failing resolutions, a success on the same fixture, then a
/// success against a SECOND container after the first is torn down — the same
/// teardown / new host mapping / new SDK client transition the suite makes
/// between cases.
#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_negative_resolution_does_not_break_later_success() {
    const TEST: &str = "aws_negative_resolution_does_not_break_later_success";

    let guard = EnvGuard::new();
    let Some(ls) = try_localstack(TEST).await else {
        return;
    };
    ls.create_secret_string("ferrum/json", JSON_SECRET)
        .await
        .expect("seed json secret");
    ls.create_secret_string("ferrum/plain", "aws-plain-secret")
        .await
        .expect("seed plain secret");
    set_aws_env(&guard, &ls.endpoint);

    // 1. The service answers "no such secret".
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", MISSING_SECRET_ID);
    let err = resolve_all_env_secrets()
        .await
        .err()
        .expect("unknown secret must fail");
    assert_service_not_found(&err);

    // 2. The fetch succeeds but the requested JSON field is absent.
    guard.set(
        "FERRUM_ADMIN_JWT_SECRET_AWS",
        &format!("ferrum/json#{ABSENT_FIELD}"),
    );
    let err = resolve_all_env_secrets()
        .await
        .err()
        .expect("missing JSON field must fail");
    assert!(
        err.contains("does not contain the requested key"),
        "expected a missing-field error, got: {err}"
    );

    // 3. A later resolution against the same fixture must still succeed.
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", "ferrum/plain");
    let result = resolve_all_env_secrets()
        .await
        .expect("resolution after failed resolutions must still succeed");
    assert_resolved_var(&result, "FERRUM_ADMIN_JWT_SECRET", "aws-plain-secret");

    // 4. Tear the container down the way the end of a case does, then resolve
    //    against a replacement container on a different host port.
    drop(ls);
    let Some(ls2) = try_localstack(TEST).await else {
        return;
    };
    ls2.create_secret_string("ferrum/plain", "aws-plain-secret")
        .await
        .expect("seed plain secret in the replacement container");
    set_aws_env(&guard, &ls2.endpoint);
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", "ferrum/plain");

    let result = resolve_all_env_secrets()
        .await
        .expect("resolution against a replacement container must succeed");
    assert_resolved_var(&result, "FERRUM_ADMIN_JWT_SECRET", "aws-plain-secret");
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_batch_multiple_secrets_success() {
    let guard = EnvGuard::new();
    let Some(ls) = try_localstack("aws_batch_multiple_secrets_success").await else {
        return;
    };
    ls.create_secret_string("ferrum/plain", "aws-plain-secret")
        .await
        .expect("seed plain secret");
    ls.create_secret_string("ferrum/json", JSON_SECRET)
        .await
        .expect("seed json secret");

    set_aws_env(&guard, &ls.endpoint);
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", "ferrum/json#admin_jwt");
    guard.set("FERRUM_DB_URL_AWS", "ferrum/plain");

    let result = resolve_all_env_secrets().await.expect("resolution failed");
    assert_resolved_var(&result, "FERRUM_ADMIN_JWT_SECRET", "aws-json-jwt");
    assert_resolved_var(&result, "FERRUM_DB_URL", "aws-plain-secret");
}

/// No Docker required — a slow endpoint trips the fetch timeout without
/// hanging. The registry wraps every fetch in `FERRUM_SECRET_FETCH_TIMEOUT_SECONDS`,
/// so even the AWS SDK's own retries cannot outlast it.
#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_timeout_errors() {
    let guard = EnvGuard::new();
    let slow = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&slow)
        .await;

    set_aws_env(&guard, &slow.uri());
    guard.set("FERRUM_SECRET_FETCH_TIMEOUT_SECONDS", "1");
    guard.set("FERRUM_ADMIN_JWT_SECRET_AWS", "ferrum/slow");

    let started = std::time::Instant::now();
    let err = resolve_all_env_secrets()
        .await
        .err()
        .expect("slow AWS endpoint must time out");
    assert!(
        err.contains("Timeout"),
        "expected a timeout error, got: {err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "resolution should give up at ~1s, not hang"
    );
}

/// Set in a child process to the credential client it should use: `gateway` for
/// the one plugins use, `sdk` for the SDK's default.
const CREDENTIAL_CHAIN_CHILD: &str = "CREDENTIAL_CHAIN_TEST_CHILD";

/// Plugins keep one credential chain for as long as they are loaded, and a
/// resumed handshake carries no certificate, so a chain that reused sessions
/// could keep reaching a credential service whose certificate has expired.
///
/// The SDK reads the trust store once per process, so each client runs in a
/// child process that trusts this server and gets the environment it needs.
#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn aws_credential_chain_verifies_the_server_on_every_request() {
    const TEST: &str = "aws_backend::aws_credential_chain_verifies_the_server_on_every_request";
    if let Ok(client) = std::env::var(CREDENTIAL_CHAIN_CHILD) {
        fetch_credentials_twice(&client).await;
        return;
    }

    let server = SessionTicketServer::start(Exchange::Http {
        content_type: "text/xml",
        body: "<AssumeRoleWithWebIdentityResponse \
               xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
               <AssumeRoleWithWebIdentityResult><Credentials>\
               <AccessKeyId>test-access-key</AccessKeyId>\
               <SecretAccessKey>test-secret-key</SecretAccessKey>\
               <SessionToken>test-session-token</SessionToken>\
               <Expiration>2099-01-01T00:00:00Z</Expiration>\
               </Credentials></AssumeRoleWithWebIdentityResult>\
               <ResponseMetadata><RequestId>test-request</RequestId></ResponseMetadata>\
               </AssumeRoleWithWebIdentityResponse>"
            .to_string(),
    })
    .await;
    let dir = tempfile::tempdir().expect("tempdir");
    let write = |name: &str, content: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, content).expect("write fixture");
        path
    };
    let root = write("root.pem", server.root_pem());
    let identity_token = write("identity-token", "test-identity-token");
    let empty_profile = write("profile", "");

    let run_child = |client: &'static str| {
        let mut child =
            tokio::process::Command::new(std::env::current_exe().expect("test executable"));
        for (name, _) in std::env::vars_os() {
            let upper = name.to_string_lossy().to_ascii_uppercase();
            if upper.starts_with("AWS_") || upper.ends_with("_PROXY") {
                child.env_remove(name);
            }
        }
        child
            .args(["--exact", TEST, "--nocapture"])
            .env(CREDENTIAL_CHAIN_CHILD, client)
            .env("SSL_CERT_FILE", &root)
            .env_remove("SSL_CERT_DIR")
            .env("AWS_CONFIG_FILE", &empty_profile)
            .env("AWS_SHARED_CREDENTIALS_FILE", &empty_profile)
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/test")
            .env("AWS_WEB_IDENTITY_TOKEN_FILE", &identity_token)
            .env(
                "AWS_ENDPOINT_URL_STS",
                format!("https://127.0.0.1:{}", server.port()),
            );
        async move {
            let output = child.output().await.expect("run the child process");
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "the {client} client failed: {output:?}"
            );
        }
    };

    run_child("gateway").await;
    assert_eq!(
        server.resumed(),
        [false, false],
        "each request must verify the server in full"
    );
    // The same server does resume a session for the SDK's default client.
    run_child("sdk").await;
    assert_eq!(server.resumed(), [false, false, false, true]);
}

async fn fetch_credentials_twice(client: &str) {
    use aws_config::default_provider::credentials::DefaultCredentialsChain;
    use aws_sdk_secretsmanager::config::ProvideCredentials as _;

    const REGION: &str = "us-east-1";
    if client == "gateway" {
        let fetch =
            ferrum_edge::plugins::utils::aws_refreshing_credentials::aws_default_chain_fetcher(
                REGION,
            );
        for _ in 0..2 {
            let credentials = fetch().await.expect("credentials");
            assert_eq!(credentials.access_key_id(), "test-access-key");
        }
    } else {
        let chain = DefaultCredentialsChain::builder()
            .region(aws_config::Region::new(REGION))
            .build()
            .await;
        for _ in 0..2 {
            let credentials = chain.provide_credentials().await.expect("credentials");
            assert_eq!(credentials.access_key_id(), "test-access-key");
        }
    }
}
