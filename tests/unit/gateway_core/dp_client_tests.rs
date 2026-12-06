//! Tests for DP gRPC client public API.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ferrum_edge::grpc::dp_client::{
    DpCpConnectionState, DpGrpcTlsConfig, GrpcJwtSecret, configsync_client_tls_config,
    generate_dp_jwt, generate_dp_jwt_with_issuer, render_configsync_connect_error,
    subscribe_admission_refusal,
};
use serial_test::serial;

#[test]
fn connection_state_new_disconnected() {
    let state = DpCpConnectionState::new_disconnected("http://cp:50051");
    assert!(!state.connected);
    assert_eq!(state.cp_url, "http://cp:50051");
    assert!(state.is_primary);
    assert!(state.last_config_received_at.is_none());
    assert!(state.connected_since.is_none());
}

#[test]
fn grpc_jwt_secret_stores_and_retrieves() {
    let secret = GrpcJwtSecret::new("my-secret-key".to_string());
    let token = secret.mint("node-1", None, None).unwrap();
    let key = jsonwebtoken::DecodingKey::from_secret(b"my-secret-key").unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.validate_exp = true;
    assert!(jsonwebtoken::decode::<serde_json::Value>(&token, &key, &validation).is_ok());
}

#[test]
fn grpc_jwt_secret_clone() {
    let secret = GrpcJwtSecret::new("test".to_string());
    let cloned = secret.clone();
    let token = cloned.mint("node-1", None, None).unwrap();
    let key = jsonwebtoken::DecodingKey::from_secret(b"test").unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.validate_exp = true;
    assert!(jsonwebtoken::decode::<serde_json::Value>(&token, &key, &validation).is_ok());
}

#[test]
fn grpc_jwt_external_token_errors_do_not_disclose_source_path() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("missing-token-source-sentinel");
    let secret = GrpcJwtSecret::new("unused".to_string())
        .with_token_file(Some(missing.to_string_lossy().into_owned()));
    let error = secret
        .mint("node-1", Some("default"), None)
        .expect_err("a missing external token must fail")
        .to_string();
    assert!(error.contains("failed to read FERRUM_DP_CP_GRPC_TOKEN_FILE"));
    assert!(!error.contains("missing-token-source-sentinel"), "{error}");

    let empty = temp.path().join("empty-token-source-sentinel");
    std::fs::write(&empty, b" \n").unwrap();
    let secret = GrpcJwtSecret::new("unused".to_string())
        .with_token_file(Some(empty.to_string_lossy().into_owned()));
    let error = secret
        .mint("node-1", Some("default"), None)
        .expect_err("an empty external token must fail")
        .to_string();
    assert_eq!(error, "FERRUM_DP_CP_GRPC_TOKEN_FILE is empty");
    assert!(!error.contains("empty-token-source-sentinel"), "{error}");
}

#[test]
fn grpc_jwt_external_token_is_reread_for_every_connection_attempt() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("projected-token");
    std::fs::write(&source, b"first-token\n").unwrap();
    let credential = GrpcJwtSecret::new("unused".to_string())
        .with_token_file(Some(source.to_string_lossy().into_owned()));

    assert_eq!(
        credential.mint("node-1", Some("default"), None).unwrap(),
        "first-token"
    );
    std::fs::write(&source, b"second-token\n").unwrap();
    assert_eq!(
        credential.mint("node-1", Some("default"), None).unwrap(),
        "second-token"
    );
}

#[test]
fn generate_dp_jwt_produces_valid_token() {
    let token = generate_dp_jwt("test-secret", "node-1").unwrap();
    assert!(!token.is_empty());

    // Verify the token can be decoded with the same secret
    let key = jsonwebtoken::DecodingKey::from_secret(b"test-secret").unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.validate_exp = true;
    let decoded = jsonwebtoken::decode::<serde_json::Value>(&token, &key, &validation).unwrap();
    assert_eq!(decoded.claims["sub"], "node-1");
    assert_eq!(decoded.claims["role"], "data_plane");
    assert!(decoded.claims["exp"].is_number());
    assert!(decoded.claims["iat"].is_number());
}

#[test]
fn generate_dp_jwt_different_nodes_produce_different_tokens() {
    let token1 = generate_dp_jwt("secret", "node-1").unwrap();
    let token2 = generate_dp_jwt("secret", "node-2").unwrap();
    assert_ne!(token1, token2);
}

#[test]
fn generate_dp_jwt_wrong_secret_fails_validation() {
    let token = generate_dp_jwt("correct-secret", "node-1").unwrap();
    let key = jsonwebtoken::DecodingKey::from_secret(b"wrong-secret").unwrap();
    let validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    let result = jsonwebtoken::decode::<serde_json::Value>(&token, &key, &validation);
    assert!(result.is_err());
}

/// jsonwebtoken 12 refuses an empty HMAC key, so minting with an empty secret
/// fails instead of signing a token with it, while a non-empty secret still
/// mints. `GrpcJwtSecret::mint` goes through the same helper.
#[test]
fn generate_dp_jwt_refuses_an_empty_secret() {
    assert!(generate_dp_jwt("", "node-1").is_err());
    assert!(
        GrpcJwtSecret::new(String::new())
            .mint("node-1", None, None)
            .is_err()
    );
    assert!(generate_dp_jwt("s", "node-1").is_ok());
}

/// Default-issuer minting must include the `iss` claim with the documented
/// default. Regression-protects the issuer enforcement security fix: a
/// reverted DP that drops `iss` would silently fail to authenticate to the
/// CP and this test would catch it before deploy.
#[test]
fn generate_dp_jwt_includes_default_iss_claim() {
    let token = generate_dp_jwt("test-secret", "node-1").unwrap();
    let key = jsonwebtoken::DecodingKey::from_secret(b"test-secret").unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.validate_exp = true;
    // Allow any issuer for this decode — we only want to read the claim.
    validation.required_spec_claims = std::collections::HashSet::new();
    let decoded = jsonwebtoken::decode::<serde_json::Value>(&token, &key, &validation).unwrap();
    assert_eq!(decoded.claims["iss"], "ferrum-edge-cp-dp");
}

/// Custom-issuer minting must propagate the operator-supplied issuer into
/// the `iss` claim verbatim.
#[test]
fn generate_dp_jwt_with_custom_issuer_propagates_iss() {
    let token = generate_dp_jwt_with_issuer("test-secret", "node-1", "custom-fleet.cp-dp").unwrap();
    let key = jsonwebtoken::DecodingKey::from_secret(b"test-secret").unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.validate_exp = true;
    validation.required_spec_claims = std::collections::HashSet::new();
    let decoded = jsonwebtoken::decode::<serde_json::Value>(&token, &key, &validation).unwrap();
    assert_eq!(decoded.claims["iss"], "custom-fleet.cp-dp");
}

// --- startup_ready guard for should_race_primary ---

/// Reproduces the exact `is_none_or` + `Acquire` guard used in the reconnect
/// loop to decide whether the primary-retry timer is armed. The timer must
/// NOT fire while the DP has never received a config snapshot (i.e.
/// `startup_ready` is `Some(false)`).
#[test]
fn should_race_primary_blocked_until_startup_ready() {
    // Simulates the three states the reconnect loop can see:

    // 1. None — caller did not pass a startup_ready flag (single-URL path).
    //    Timer should arm because readiness gating is opt-in.
    let none_ready: Option<Arc<AtomicBool>> = None;
    let result = none_ready
        .as_ref()
        .is_none_or(|r| r.load(Ordering::Acquire));
    assert!(result, "None should allow the timer to arm");

    // 2. Some(false) — DP has not yet applied its first snapshot.
    //    Timer must NOT arm; disconnecting from fallback would leave the DP
    //    with zero config.
    let not_ready = Some(Arc::new(AtomicBool::new(false)));
    let result = not_ready.as_ref().is_none_or(|r| r.load(Ordering::Acquire));
    assert!(!result, "Some(false) must block the timer");

    // 3. Some(true) — first snapshot applied (possibly on a previous connection).
    //    Timer should arm; cached config keeps the DP operational.
    let ready = Some(Arc::new(AtomicBool::new(true)));
    let result = ready.as_ref().is_none_or(|r| r.load(Ordering::Acquire));
    assert!(result, "Some(true) should allow the timer to arm");
}

// Note: memory ordering correctness (Acquire/Release on startup_ready) is a
// code-review property, not a unit-testable property on most hardware.
// x86 provides acquire semantics on all loads by default, and thread::spawn +
// join provides a happens-before edge that masks ordering bugs. A cross-thread
// test would pass even with Relaxed and therefore proves nothing. The correct
// ordering is enforced by review: Release in
// connect_and_subscribe_with_startup_ready_inner, Acquire in the
// should_race_primary guard and the admin /health endpoint.

#[test]
fn grpc_jwt_external_token_reads_bounded_regular_file() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("token");
    std::fs::write(&path, b"external-bearer-token\n").unwrap();
    let secret = GrpcJwtSecret::new("unused".to_string())
        .with_token_file(Some(path.to_string_lossy().into_owned()));
    let token = secret.mint("node-1", Some("default"), None).unwrap();
    assert_eq!(token, "external-bearer-token");
    assert!(secret.uses_external_token());
}

#[test]
fn grpc_jwt_external_token_rotation_between_reconnect_mints() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("rotating-token");
    std::fs::write(&path, b"token-generation-1").unwrap();
    let secret = GrpcJwtSecret::new("unused".to_string())
        .with_token_file(Some(path.to_string_lossy().into_owned()));
    assert_eq!(
        secret.mint("node-1", None, None).unwrap(),
        "token-generation-1"
    );
    std::fs::write(&path, b"token-generation-2").unwrap();
    assert_eq!(
        secret.mint("node-1", None, None).unwrap(),
        "token-generation-2"
    );
}

#[test]
#[serial(dp_cp_token_file_read_limit)]
fn grpc_jwt_mint_async_reads_token_file_off_worker() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("async-token");
    std::fs::write(&path, b"async-external-token\n").unwrap();
    let secret = GrpcJwtSecret::new("unused".to_string())
        .with_token_file(Some(path.to_string_lossy().into_owned()));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let token = rt
        .block_on(secret.mint_async("node-1", Some("ns"), None))
        .unwrap();
    assert_eq!(token, "async-external-token");
}

#[test]
#[serial(dp_cp_token_file_read_limit)]
fn grpc_jwt_mint_async_bounds_detached_reader_occupancy() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("serialized-token");
    std::fs::write(&path, b"serialized-external-token\n").unwrap();
    let secret = GrpcJwtSecret::new("unused".to_string())
        .with_token_file(Some(path.to_string_lossy().into_owned()));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let permit =
            ferrum_edge::_test_support::acquire_dp_cp_token_file_read_permit_for_test().await;

        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                secret.mint_async("node-1", Some("ns"), None),
            )
            .await
            .is_err(),
            "a concurrent reconnect must wait instead of spawning another detached reader"
        );

        drop(permit);
        let token = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            secret.mint_async("node-1", Some("ns"), None),
        )
        .await
        .expect("token read should resume after the in-flight reader exits")
        .expect("bounded token read");
        assert_eq!(token, "serialized-external-token");
    });
}

#[test]
fn grpc_jwt_mint_async_self_mint_skips_filesystem() {
    let secret = GrpcJwtSecret::new("self-mint-secret-padding-32chars!!".to_string());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let token = rt
        .block_on(secret.mint_async("node-1", Some("ns"), None))
        .unwrap();
    assert!(!token.is_empty());
    assert!(!secret.uses_external_token());
}

#[test]
fn grpc_jwt_oversized_token_file_is_rejected_without_leaking_value() {
    use ferrum_edge::secrets::credential_file::DEFAULT_CREDENTIAL_FILE_MAX_BYTES;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("huge-token-sentinel");
    let payload = vec![b'T'; DEFAULT_CREDENTIAL_FILE_MAX_BYTES + 1];
    std::fs::write(&path, &payload).unwrap();
    let secret = GrpcJwtSecret::new("unused".to_string())
        .with_token_file(Some(path.to_string_lossy().into_owned()));
    let error = secret
        .mint("node-1", None, None)
        .expect_err("oversized")
        .to_string();
    assert!(error.contains("failed to read FERRUM_DP_CP_GRPC_TOKEN_FILE"));
    assert!(error.contains("exceeds the maximum"));
    assert!(!error.contains("huge-token-sentinel"), "{error}");
    assert!(!error.contains(&"T".repeat(32)), "{error}");
}

#[cfg(unix)]
#[test]
fn grpc_jwt_projected_symlink_rotation_is_visible_on_next_mint() {
    let temp = tempfile::tempdir().unwrap();
    let v1 = temp.path().join("v1");
    let v2 = temp.path().join("v2");
    std::fs::create_dir(&v1).unwrap();
    std::fs::create_dir(&v2).unwrap();
    std::fs::write(v1.join("token"), b"projected-v1").unwrap();
    std::fs::write(v2.join("token"), b"projected-v2").unwrap();
    let data = temp.path().join("..data");
    std::os::unix::fs::symlink(&v1, &data).unwrap();
    let link = temp.path().join("token");
    std::os::unix::fs::symlink("..data/token", &link).unwrap();

    let secret = GrpcJwtSecret::new("unused".to_string())
        .with_token_file(Some(link.to_string_lossy().into_owned()));
    assert_eq!(secret.mint("n", None, None).unwrap(), "projected-v1");

    let tmp = temp.path().join("..data.tmp");
    std::os::unix::fs::symlink(&v2, &tmp).unwrap();
    std::fs::rename(&tmp, &data).unwrap();
    assert_eq!(secret.mint("n", None, None).unwrap(), "projected-v2");
}

fn source_calls_mint_async_with_namespace_and_awaits(source: &str) -> bool {
    let collapsed: String = source.split_whitespace().collect();
    collapsed.contains("mint_async(node_id,Some(namespace),None).await")
}

#[test]
fn grpc_jwt_consumers_use_mint_async_for_reconnect_paths() {
    // Native mesh, DP ConfigSync, and Ferrum xDS ADS are the production
    // GrpcJwtSecret::mint consumers on reconnect. They must call mint_async so
    // token-file I/O never runs on a Tokio core worker. Stock xDS uses the same
    // bounded credential primitive through its separate bearer-token helper.
    let native = include_str!("../../../src/modes/mesh/config_consumer/native_client.rs");
    let dp = include_str!("../../../src/grpc/dp_client.rs");
    let xds = include_str!("../../../src/modes/mesh/config_consumer/xds_client.rs");

    assert!(
        native.contains("mint_async"),
        "native MeshSubscribe reconnect must mint_async"
    );
    assert!(
        source_calls_mint_async_with_namespace_and_awaits(dp),
        "DP ConfigSync reconnect must mint_async"
    );
    assert!(
        xds.contains("mint_async"),
        "xDS ADS connect must mint_async for external tokens"
    );
    assert!(
        xds.contains("AdsAuth::External"),
        "xDS must materialize external tokens once per connection, not in the interceptor"
    );

    // Self-minted interceptor path must not call mint when a token file is set.
    let mut code_lines = xds.lines().filter(|line| {
        let trimmed = line.trim_start();
        !trimmed.starts_with("//")
    });
    assert!(
        code_lines.any(|line| line.contains("AdsAuth::Minted")),
        "self-minted xDS path must remain available without file I/O"
    );
}

#[test]
fn grpc_jwt_debug_never_renders_token_file_path_or_secret() {
    let secret = GrpcJwtSecret::new("super-secret-value-never-in-debug".to_string())
        .with_token_file(Some("/run/secrets/cp-token-sentinel".to_string()));
    let rendered = format!("{secret:?}");
    assert!(
        !rendered.contains("super-secret-value-never-in-debug"),
        "{rendered}"
    );
    assert!(!rendered.contains("cp-token-sentinel"), "{rendered}");
    assert!(
        rendered.contains("token_file_configured: true"),
        "{rendered}"
    );
}

// ── CP admission refusal classification (issue #4531) ─────────────────────

/// The CP's admission controller answers a saturated stream budget with
/// `RESOURCE_EXHAUSTED`, and the subscribe call surfaces it through
/// `anyhow::Error`. The classifier must recover the status so the caller can
/// log the named budget and keep authority, instead of reporting a dead CP.
#[test]
fn resource_exhausted_subscribe_status_is_classified_as_an_admission_refusal() {
    let error = anyhow::Error::from(tonic::Status::resource_exhausted(
        "CP gRPC per-namespace concurrent configuration stream limit exceeded \
         (FERRUM_XDS_MAX_STREAMS_PER_NAMESPACE)",
    ));
    let status = subscribe_admission_refusal(&error).expect("RESOURCE_EXHAUSTED is a refusal");
    assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    // The operator-actionable detail the log line depends on: the CP names the
    // saturated budget verbatim in the status message.
    assert!(
        status
            .message()
            .contains("FERRUM_XDS_MAX_STREAMS_PER_NAMESPACE"),
        "{}",
        status.message()
    );
}

/// ConfigSync uses the same status code when the namespace snapshot exceeds
/// the wire bound. That is a delivery failure, not admission saturation, and
/// must allow the max-stale fail-closed policy to activate.
#[test]
fn oversized_config_status_is_not_an_admission_refusal() {
    let error = anyhow::Error::from(tonic::Status::resource_exhausted(
        "Configuration exceeds the ConfigSync message size limit",
    ));
    assert!(subscribe_admission_refusal(&error).is_none());
}

/// Every other gRPC status stays an ordinary connection error, so the stale
/// fence keeps latching on a control plane that is genuinely unusable.
#[test]
fn other_status_codes_are_not_admission_refusals() {
    for code in [
        tonic::Code::Unavailable,
        tonic::Code::Unauthenticated,
        tonic::Code::PermissionDenied,
        tonic::Code::DeadlineExceeded,
        tonic::Code::InvalidArgument,
        tonic::Code::Internal,
        tonic::Code::Unknown,
    ] {
        let error = anyhow::Error::from(tonic::Status::new(code, "nope"));
        assert!(
            subscribe_admission_refusal(&error).is_none(),
            "{code:?} must not be treated as a capacity refusal"
        );
    }
}

/// A non-status error (transport, TLS, config) carries no gRPC code at all and
/// must not be mistaken for a refusal.
#[test]
fn non_status_errors_are_not_admission_refusals() {
    let error = anyhow::anyhow!("tcp connect error: connection refused");
    assert!(subscribe_admission_refusal(&error).is_none());

    let io = anyhow::Error::from(std::io::Error::other("broken pipe"));
    assert!(subscribe_admission_refusal(&io).is_none());
}

/// Issue #6188: an https:// CP URL without a pinned CA must select the bundled
/// webpki roots explicitly (tonic's `ClientTlsConfig::new()` has none), while
/// a pinned CA stays the exclusive trust anchor set.
#[test]
fn configsync_client_tls_selects_webpki_roots_only_without_a_pinned_ca() {
    let no_ca = DpGrpcTlsConfig {
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
    };
    let rendered = format!(
        "{:?}",
        configsync_client_tls_config(&no_ca, "https://cp.example.com:50051")
    );
    assert!(
        rendered.contains("with_webpki_roots: true"),
        "no-CA https CP must trust the bundled webpki roots: {rendered}"
    );
    assert!(
        rendered.contains("cp.example.com"),
        "SNI domain must be set"
    );

    let pinned = DpGrpcTlsConfig {
        ca_cert_pem: Some(
            b"-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n".to_vec(),
        ),
        client_cert_pem: None,
        client_key_pem: None,
    };
    let rendered = format!(
        "{:?}",
        configsync_client_tls_config(&pinned, "https://cp.example.com:50051")
    );
    assert!(
        rendered.contains("with_webpki_roots: false"),
        "a pinned CA must not be widened with public roots: {rendered}"
    );
}

// ── ConfigSync connect-error rendering (issue #7575) ────────────────────────

fn render_status(status: tonic::Status) -> String {
    render_configsync_connect_error(&anyhow::Error::new(status), "http://cp-1.internal:50051")
}

#[test]
fn configsync_refusal_log_keeps_status_code_and_known_reason() {
    use ferrum_edge::grpc::cp_trust::TenantAuthRejectReason;
    assert_eq!(
        render_status(tonic::Status::unauthenticated(
            "Invalid token: authentication failed"
        )),
        "code: Unauthenticated, reason: Invalid token: authentication failed"
    );
    // The trust-bundle verifier's actionable refusals, as the CP sends them.
    for (status, reason) in [
        (
            tonic::Status::unauthenticated(
                TenantAuthRejectReason::MissingKeyId.as_status_message(),
            ),
            TenantAuthRejectReason::MissingKeyId.as_status_message(),
        ),
        (
            tonic::Status::permission_denied(
                TenantAuthRejectReason::NoAuthorizedNamespace.as_status_message(),
            ),
            TenantAuthRejectReason::NoAuthorizedNamespace.as_status_message(),
        ),
    ] {
        let rendered = render_status(status);
        assert!(
            rendered.ends_with(&format!("reason: {reason}")),
            "{rendered}"
        );
    }
    assert!(
        TenantAuthRejectReason::MissingKeyId
            .as_status_message()
            .contains("`kid`")
    );
    // Value-free refusals that are not authentication failures, as the CP
    // sends them on Subscribe: stale verification trust at admission, the
    // native node_id admission checks, and an oversized initial snapshot.
    use ferrum_edge::grpc::admission::CpGrpcAdmissionRejection;
    use ferrum_edge::grpc::auth::STALE_TRUST_ADMISSION_REFUSAL;
    use ferrum_edge::grpc::cp_server::CONFIGSYNC_MESSAGE_TOO_LARGE;
    let mut statuses = vec![
        tonic::Status::unavailable(STALE_TRUST_ADMISSION_REFUSAL),
        tonic::Status::resource_exhausted(CONFIGSYNC_MESSAGE_TOO_LARGE),
    ];
    statuses.extend(
        [
            CpGrpcAdmissionRejection::NodeIdEmpty,
            CpGrpcAdmissionRejection::NodeIdTooLong,
            CpGrpcAdmissionRejection::NodeIdUnsafeCharacters,
        ]
        .map(CpGrpcAdmissionRejection::into_native_status),
    );
    for status in statuses {
        let expected = format!("code: {:?}, reason: {}", status.code(), status.message());
        assert_eq!(render_status(status), expected);
    }
    assert_eq!(
        render_status(CpGrpcAdmissionRejection::NodeIdTooLong.into_native_status()),
        "code: InvalidArgument, reason: CP gRPC stream node_id exceeds the maximum length \
         (FERRUM_XDS_MAX_NODE_ID_BYTES)"
    );
    assert_eq!(
        render_status(tonic::Status::unavailable(STALE_TRUST_ADMISSION_REFUSAL)),
        "code: Unavailable, reason: This control plane cannot currently revalidate its \
         verification trust source and is not admitting new configuration streams"
    );
}

#[test]
fn configsync_ns_claim_refusal_log_omits_cp_settings() {
    // The CP's wire messages name its FERRUM_CP_REQUIRE_NAMESPACE_CLAIM
    // setting or its scope shape; the DP logs one fixed sentence.
    for message in [
        "FERRUM_CP_REQUIRE_NAMESPACE_CLAIM=true on this CP: the JWT must include an `ns` claim \
         listing the namespaces this DP may subscribe to",
        "Multi-namespace CP scope requires the JWT to include an `ns` claim listing the \
         namespaces this DP may subscribe to",
    ] {
        let rendered = render_status(tonic::Status::permission_denied(message));
        assert_eq!(
            rendered,
            "code: PermissionDenied, reason: the CP requires the JWT to include an `ns` claim \
             listing the namespaces this DP may subscribe to"
        );
        assert!(
            !rendered.contains("FERRUM_CP_REQUIRE_NAMESPACE_CLAIM"),
            "{rendered}"
        );
        assert!(!rendered.contains("Multi-namespace"), "{rendered}");
    }
}

#[test]
fn configsync_scope_refusal_log_withholds_every_namespace_name() {
    // Single-namespace CPs quote the names; multi-namespace CPs list their
    // served set unquoted. Neither may reach the DP log.
    for message in [
        "CP scope (single namespace \"ferrum-cp-ns\") does not include DP namespace \
         \"dp-ns-other\". Add it to FERRUM_CP_NAMESPACES (or use `*` for cluster-wide).",
        "CP scope (2 namespaces: [tenant-alpha, tenant-beta]) does not include DP namespace \
         \"dp-ns-other\". Add it to FERRUM_CP_NAMESPACES (or use `*` for cluster-wide).",
    ] {
        let rendered = render_status(tonic::Status::failed_precondition(message));
        assert!(
            rendered.starts_with("code: FailedPrecondition, reason: the CP's scope"),
            "{rendered}"
        );
        for name in ["ferrum-cp-ns", "tenant-alpha", "tenant-beta", "dp-ns-other"] {
            assert!(!rendered.contains(name), "{name} leaked: {rendered}");
        }
    }
    let claim = render_status(tonic::Status::permission_denied(
        "JWT `ns` claim does not authorise namespace \"dp-ns-other\"; the bearer can only \
         subscribe to the namespaces listed in its token",
    ));
    assert_eq!(
        claim,
        "code: PermissionDenied, reason: the JWT `ns` claim does not authorise this DP's \
         FERRUM_NAMESPACE"
    );
}

#[test]
fn configsync_unknown_refusal_message_is_withheld() {
    // Arbitrary peer or intermediary text: only the code survives, plus a
    // fixed class sentence.
    for (status, class) in [
        (
            tonic::Status::unauthenticated("token rejected by cp-1.internal:50051 for tenant-x"),
            "the CP rejected this DP's credential",
        ),
        (
            tonic::Status::permission_denied("denied: tenant-x on cp-1.internal:50051"),
            "the CP did not authorise",
        ),
        (
            tonic::Status::unavailable("upstream cp-1.internal:50051 tenant-x unreachable"),
            "CP message withheld",
        ),
    ] {
        let rendered = render_status(status);
        assert!(rendered.contains(class), "{rendered}");
        assert!(
            !rendered.contains("cp-1.internal") && !rendered.contains("tenant-x"),
            "{rendered}"
        );
    }
}

#[test]
fn configsync_refusal_log_never_renders_status_metadata() {
    let mut status = tonic::Status::permission_denied("Presented credential is not authorised");
    status.metadata_mut().insert(
        "x-leak",
        tonic::metadata::MetadataValue::from_static("UNREGISTERED_METADATA_5591"),
    );
    let rendered = render_status(status);
    assert!(
        rendered.starts_with("code: PermissionDenied, reason: "),
        "{rendered}"
    );
    assert!(
        !rendered.contains("UNREGISTERED_METADATA_5591"),
        "{rendered}"
    );
}

#[test]
fn configsync_transport_error_log_keeps_its_previous_rendering() {
    // Non-status errors render as before: the outer error only, through the
    // startup sanitizer, so inner transport causes stay out of the log.
    let cp_url = "http://user:UNREGISTERED_PASS@cp.internal:50051";
    let error = anyhow::anyhow!("transport error: failed to connect to {cp_url}")
        .context("ConfigSync connect failed");
    let rendered = render_configsync_connect_error(&error, cp_url);
    assert_eq!(rendered, "ConfigSync connect failed");
}

#[test]
fn configsync_real_ip_header_mismatch_log_withholds_both_header_names() {
    // The CP's FailedPrecondition names the DP's advertised header and its own
    // expected header (cp_server.rs); the DP logs a fixed sentence instead.
    let status = tonic::Status::failed_precondition(format!(
        "DP effective FERRUM_REAL_IP_HEADER ({:?}) does not match the CP cluster ownership \
         contract ({:?}); configure the same value on every CP and DP",
        Some("X-Dp-Tenant-Header"),
        Some("X-Cp-Secret-Header"),
    ));
    let rendered = render_status(status);
    assert_eq!(
        rendered,
        "code: FailedPrecondition, reason: this DP's FERRUM_REAL_IP_HEADER does not match the CP \
         cluster ownership contract; configure the same value on every CP and DP"
    );
    assert!(
        !rendered.contains("X-Dp-Tenant-Header") && !rendered.contains("X-Cp-Secret-Header"),
        "{rendered}"
    );
}
