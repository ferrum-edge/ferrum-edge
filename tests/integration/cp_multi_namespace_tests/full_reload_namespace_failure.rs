//! A CP multi-namespace full reload in which no namespace refreshes, at least
//! one is rejected by validation and others fail to load returns a validation
//! rejection. The namespaces whose load failed must still reach
//! source-freshness tracking, so their DPs see the CP source as stale
//! (issue #8059; the partial-success paths are issue #7639).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ferrum_edge::_test_support::{
    is_config_validation_rejection, is_poll_validation_rejection, is_row_decode_rejection,
    row_decode_rejection_error,
};
use ferrum_edge::config::db_backend::FullConfigLoadPurpose;
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::grpc::configsync_lifecycle::CpConfigSourceFreshness;
use ferrum_edge::grpc::cp_server::CpScope;
use ferrum_edge::modes::control_plane::{
    CpFullLoadSource, CpFullReloadError, cp_full_reload_error_failed_namespaces,
    cp_full_reload_error_read_namespaces, load_full_config_multi_with_sequence_for_test,
    record_full_reload_rejection_namespace_failures,
};
use ferrum_edge::startup::sanitize_startup_cause;

const REJECTED: &str = "rejected";
const ROW_DECODE_REJECTED: &str = "row-decode-rejected";
const LOAD_FAILS: &str = "load-fails";
const BOUNDARY_FAILS: &str = "boundary-fails";

/// `REJECTED` serves a snapshot that references a missing upstream (CP
/// validation rejects it), `ROW_DECODE_REJECTED` fails SQL row decoding with a
/// typed `RowDecodeRejection`, any namespace starting with `LOAD_FAILS` cannot
/// be read, `BOUNDARY_FAILS` cannot report its change-sequence boundary, and
/// any other namespace loads.
struct ScriptedSource;

fn snapshot(namespace: &str, valid: bool) -> GatewayConfig {
    let mut proxy = serde_json::json!({
        "id": format!("{namespace}-proxy"),
        "namespace": namespace,
        "listen_path": "/svc",
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": 9,
    });
    if !valid {
        proxy["upstream_id"] = serde_json::json!("missing-upstream");
    }
    GatewayConfig {
        proxies: vec![serde_json::from_value(proxy).unwrap()],
        ..Default::default()
    }
}

#[async_trait]
impl CpFullLoadSource for ScriptedSource {
    async fn load_full_config_for_purpose(
        &self,
        namespace: &str,
        _purpose: FullConfigLoadPurpose,
    ) -> Result<GatewayConfig, anyhow::Error> {
        if namespace == ROW_DECODE_REJECTED {
            return Err(row_decode_rejection_error(
                "proxy",
                Some("p-bad"),
                "invalid JSON in hosts column: unexpected token \"secret-scalar\"",
            ));
        }
        if namespace.starts_with(LOAD_FAILS) {
            anyhow::bail!("connection reset while reading the namespace");
        }
        Ok(snapshot(namespace, namespace != REJECTED))
    }

    async fn latest_change_sequence(&self, namespace: &str) -> Result<u64, anyhow::Error> {
        if namespace == BOUNDARY_FAILS {
            anyhow::bail!("connection reset while reading the change boundary");
        }
        Ok(7)
    }

    async fn latest_global_change_sequence(&self) -> Result<u64, anyhow::Error> {
        Ok(14)
    }

    fn forget_consumer_quarantine_state(&self, _namespace: &str) {}
}

async fn reload(namespaces: &[&str]) -> Result<Vec<String>, CpFullReloadError> {
    let namespaces: Vec<String> = namespaces.iter().map(|ns| ns.to_string()).collect();
    let scope = CpScope::Set(namespaces.iter().cloned().collect());
    load_full_config_multi_with_sequence_for_test(
        &ScriptedSource,
        &namespaces,
        &GatewayConfig::default(),
        &std::collections::HashMap::new(),
        &scope,
        None,
        0,
    )
    .await
    .map(|outcome| outcome.refreshed_namespaces)
}

fn is_validation_rejection(error: &CpFullReloadError) -> bool {
    is_config_validation_rejection(&error.error)
        && is_poll_validation_rejection(&error.error)
        && error
            .error
            .to_string()
            .contains("configuration validation failed")
}

#[tokio::test]
async fn all_failed_reload_with_a_rejection_reports_the_namespace_that_failed_to_load() {
    let error = reload(&[REJECTED, LOAD_FAILS])
        .await
        .expect_err("no namespace refreshed, so the reload is a rejection");
    assert!(
        is_validation_rejection(&error),
        "a rejected namespace makes the reload a validation rejection"
    );
    assert_eq!(cp_full_reload_error_failed_namespaces(&error), [LOAD_FAILS]);
    assert_eq!(cp_full_reload_error_read_namespaces(&error), [REJECTED]);
}

#[tokio::test]
async fn all_failed_reload_reports_a_namespace_whose_boundary_read_failed() {
    // The boundary failure excludes the namespace from the resource load, so
    // the rejection comes from the single remaining namespace.
    let error = reload(&[REJECTED, BOUNDARY_FAILS])
        .await
        .expect_err("no namespace refreshed, so the reload is a rejection");
    assert!(is_validation_rejection(&error));
    assert_eq!(
        cp_full_reload_error_failed_namespaces(&error),
        [BOUNDARY_FAILS]
    );
    assert_eq!(cp_full_reload_error_read_namespaces(&error), [REJECTED]);
}

#[tokio::test]
async fn all_failed_reload_reports_load_and_boundary_failures_together() {
    let error = reload(&[REJECTED, LOAD_FAILS, BOUNDARY_FAILS])
        .await
        .expect_err("no namespace refreshed, so the reload is a rejection");
    assert!(is_validation_rejection(&error));
    assert_eq!(
        cp_full_reload_error_failed_namespaces(&error),
        [LOAD_FAILS, BOUNDARY_FAILS]
    );
    assert_eq!(cp_full_reload_error_read_namespaces(&error), [REJECTED]);
}

#[tokio::test]
async fn all_scope_rejection_reports_every_loaded_namespace_as_read() {
    let namespaces = vec![REJECTED.to_string(), "loads".to_string()];
    let error = load_full_config_multi_with_sequence_for_test(
        &ScriptedSource,
        &namespaces,
        &GatewayConfig::default(),
        &std::collections::HashMap::new(),
        &CpScope::All,
        Some("db"),
        0,
    )
    .await
    .err()
    .expect("a sequenced All-scope reload refuses as a whole on one rejection");
    assert!(is_validation_rejection(&error));
    assert!(cp_full_reload_error_failed_namespaces(&error).is_empty());
    assert_eq!(
        cp_full_reload_error_read_namespaces(&error),
        [REJECTED, "loads"]
    );
}

#[tokio::test]
async fn pure_rejection_and_pure_connectivity_failures_carry_no_namespace_list() {
    let error = reload(&[REJECTED])
        .await
        .expect_err("the only namespace is rejected");
    assert!(is_validation_rejection(&error));
    assert!(cp_full_reload_error_failed_namespaces(&error).is_empty());
    assert_eq!(cp_full_reload_error_read_namespaces(&error), [REJECTED]);

    // Every namespace failed outright: the source is unavailable as a whole,
    // which the poll loop handles through `db_available`, not per namespace.
    let error = reload(&[LOAD_FAILS, "load-fails-too"])
        .await
        .expect_err("a load failure is an error");
    assert!(!is_poll_validation_rejection(&error.error));
    assert!(!is_validation_rejection(&error));
    assert!(cp_full_reload_error_failed_namespaces(&error).is_empty());
    assert!(cp_full_reload_error_read_namespaces(&error).is_empty());
}

#[tokio::test]
async fn single_namespace_row_decode_rejection_preserves_display_cause_and_downcast() {
    let error = reload(&[ROW_DECODE_REJECTED])
        .await
        .expect_err("single-namespace row decode failure must return a rejection");
    assert!(
        is_row_decode_rejection(&error.error),
        "RowDecodeRejection downcast must survive full-reload error reporting"
    );
    assert!(is_poll_validation_rejection(&error.error));
    assert!(cp_full_reload_error_failed_namespaces(&error).is_empty());
    assert_eq!(
        cp_full_reload_error_read_namespaces(&error),
        [ROW_DECODE_REJECTED]
    );

    // Top-level Display (used by `to_string()` / `sanitize_startup_cause` in
    // `apply_config_validation_rejection`) must keep the #2997 row id and
    // decode reason instead of being replaced by a namespace-count wrapper.
    let display = error.error.to_string();
    assert!(
        display.contains("SQL row decode rejected"),
        "expected row decode prefix in Display: {display}"
    );
    assert!(
        display.contains("p-bad"),
        "expected row id in Display: {display}"
    );
    assert!(
        display.contains("invalid JSON in hosts column"),
        "expected decode reason in Display: {display}"
    );
    assert_eq!(error.to_string(), display);

    let logged = sanitize_startup_cause(&error.error, &[]);
    assert!(
        logged.contains("SQL row decode rejected")
            && logged.contains("invalid JSON in hosts column"),
        "sanitized poll rejection log must retain the decode reason: {logged}"
    );
    assert!(
        !logged.contains("secret-scalar"),
        "sanitize_startup_cause must still redact quoted scalar values: {logged}"
    );
}

#[tokio::test]
async fn boundary_failed_and_single_row_decode_rejection_preserves_cause_and_freshness() {
    let error = reload(&[ROW_DECODE_REJECTED, BOUNDARY_FAILS])
        .await
        .expect_err("single surviving namespace hitting row decode must reject");
    assert!(is_row_decode_rejection(&error.error));
    assert!(is_poll_validation_rejection(&error.error));
    assert_eq!(
        cp_full_reload_error_failed_namespaces(&error),
        [BOUNDARY_FAILS]
    );
    assert_eq!(
        cp_full_reload_error_read_namespaces(&error),
        [ROW_DECODE_REJECTED]
    );

    let display = error.error.to_string();
    assert!(
        display.contains("p-bad") && display.contains("invalid JSON in hosts column"),
        "expected row id and decode reason in Display: {display}"
    );
    let logged = sanitize_startup_cause(&error.error, &[]);
    assert!(
        logged.contains("invalid JSON in hosts column") && !logged.contains("secret-scalar"),
        "sanitized log must retain decode reason while redacting quoted values: {logged}"
    );
}

#[tokio::test]
async fn all_failed_rejection_marks_the_failed_namespace_stale_for_its_dps() {
    let epoch = Instant::now();
    let available = Arc::new(AtomicBool::new(true));
    let freshness = CpConfigSourceFreshness::new_at(epoch, available, Duration::from_secs(30));
    freshness.observe_at(epoch + Duration::from_secs(30));
    // A namespace outside this reload, and the namespace this reload rejects,
    // were already failing.
    freshness.record_namespace_load_failures(["elsewhere", REJECTED]);
    freshness.observe_at(epoch + Duration::from_secs(35));

    let error = reload(&[REJECTED, LOAD_FAILS])
        .await
        .expect_err("no namespace refreshed, so the reload is a rejection");
    record_full_reload_rejection_namespace_failures(&freshness, &error);

    let now = epoch + Duration::from_secs(45);
    assert_eq!(
        freshness.stale_ms_for_at(LOAD_FAILS, now),
        10_000,
        "the namespace that failed to load serves cached config and must report it"
    );
    assert_eq!(
        freshness.stale_ms_for_at(REJECTED, now),
        0,
        "a rejected namespace was read from a reachable source, so its earlier load \
         failure is cleared"
    );
    assert_eq!(
        freshness.stale_ms_for_at("elsewhere", now),
        15_000,
        "a rejected reload proves nothing about namespaces it did not cover, so an \
         existing failure is kept with the date it began"
    );

    // Still failing on the next rejected reload: the first failure date stands.
    freshness.observe_at(epoch + Duration::from_secs(60));
    record_full_reload_rejection_namespace_failures(&freshness, &error);
    assert_eq!(
        freshness.stale_ms_for_at(LOAD_FAILS, epoch + Duration::from_secs(70)),
        35_000
    );
}

/// Every CP full-reload arm that records a validation rejection must first
/// record the reload's namespace load failures, so a new arm cannot drop them.
#[test]
fn every_full_reload_rejection_arm_records_namespace_load_failures() {
    let source = include_str!("../../../src/modes/control_plane.rs");
    let production = source
        .split("\n#[cfg(test)]\nmod tests")
        .next()
        .expect("production section");
    let arms: Vec<&str> = production
        .split("is_poll_validation_rejection(")
        .skip(1)
        .collect();
    let full_reload_arms: Vec<&&str> = arms
        .iter()
        .filter(|arm| {
            let window: String = arm.chars().take(1800).collect();
            window.contains("record_config_validation_rejection(")
        })
        .collect();
    assert_eq!(
        full_reload_arms.len(),
        4,
        "expected the four CP full-reload rejection arms (failover, scheduled full reload, \
         rejected-delta escalation, full fallback)"
    );
    for arm in full_reload_arms {
        let window: String = arm.chars().take(400).collect();
        assert!(
            window.contains("record_full_reload_rejection_namespace_failures("),
            "a full-reload rejection arm does not record namespace load failures:\n{window}"
        );
    }
}
