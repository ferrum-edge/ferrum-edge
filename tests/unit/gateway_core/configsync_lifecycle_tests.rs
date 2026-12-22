//! External unit tests for DP ConfigSync lifecycle policy helpers.
//!
//! Covers silent-partition/keepalive constants, multi-CP backoff continuity,
//! FULL_SNAPSHOT fencing (including complete-payload trust equivalence for the
//! older-cross-source identical-fallback exception, with Unknown trust remaining
//! non-comparable until an explicit Clear/Replace), monotonic watermarks,
//! version/`loaded_at` reconcile, subscription base gating, SemVer negotiation,
//! delta-rejection divergence, connection-state staleness preservation, and
//! namespace-qualified removal filtering surfaces exposed for deterministic
//! verification without standing up a live CP.

use ferrum_edge::FERRUM_VERSION;
use ferrum_edge::config::db_loader::{IncrementalResult, NamespacedResourceId};
use ferrum_edge::config::types::GatewayConfig;
use ferrum_edge::grpc::configsync_lifecycle::{
    AppliedSnapshotAuthority, CONFIGSYNC_HTTP2_KEEPALIVE_INTERVAL_SECS,
    CONFIGSYNC_HTTP2_KEEPALIVE_TIMEOUT_SECS, CONFIGSYNC_MAX_FUTURE_SKEW_SECS,
    CONFIGSYNC_MAX_SILENCE_SECS, CONFIGSYNC_SUBSCRIBE_ANSWER_TIMEOUT_SECS,
    CONFIGSYNC_TCP_KEEPALIVE_SECS, ConfigSyncAttemptOutcome, ConfigSyncDivergenceMetrics,
    CpConfigSourceFreshness, CpSourceFailoverState, DeltaRefuse, DeltaRejectionKind,
    DeltaRejectionStreamDisposition, FullSnapshotStreamDisposition, GatewayTrustEquivalenceState,
    MultiCpBackoffState, SnapshotFailureStreamDisposition, StaleSnapshotReject,
    SubscriberSnapshotCursor, SubscriptionApplyState, VersionCompatError, VersionReconcileError,
    advance_authority_from_committed, advance_multi_cp_backoff,
    authoritative_snapshot_payload_matches, check_config_sync_build_identity,
    check_peer_version_compatibility, config_sync_build_identity, connection_error_outcome,
    cp_endpoints_same_source, delta_rejection_stream_disposition,
    evaluate_delta_against_subscription_base, evaluate_delta_authority,
    evaluate_full_snapshot_authority, evaluate_snapshot_clock_skew,
    full_snapshot_stream_disposition, gateway_config_content_matches,
    gateway_trust_equivalence_state, grow_backoff_after_failure_sleep, heartbeat_frame_admissible,
    monotonic_watermark, reconcile_snapshot_version, record_applied_gateway_trust,
    resolve_authority_trust_after_snapshot, resource_delta_advances_authority,
    snapshot_failure_stream_disposition, snapshot_requires_older_payload_exception,
    stale_reject_from_reconcile,
};
use ferrum_edge::grpc::dp_client::{
    DpCpConnectionState, check_cp_version_compatibility, configure_configsync_endpoint,
    filter_incremental_to_namespace, refused_cp_build_identity, subscribe_admission_refusal,
    subscribe_build_mismatch,
};
use ferrum_edge::identity::{TrustBundle, TrustBundleSet as RuntimeTrustBundleSet, TrustDomain};
use ferrum_edge::time_compat::UtcTimestamp;
use ferrum_edge::util::backoff::{BACKOFF_INITIAL_SECS, BACKOFF_MAX_SECS};
use tonic::transport::Channel;

const DP_CLIENT_SOURCE: &str = include_str!("../../../src/grpc/dp_client.rs");

#[test]
fn configsync_keepalive_constants_are_bounded_and_ordered() {
    assert_eq!(CONFIGSYNC_HTTP2_KEEPALIVE_INTERVAL_SECS, 30);
    assert_eq!(CONFIGSYNC_HTTP2_KEEPALIVE_TIMEOUT_SECS, 10);
    assert_eq!(CONFIGSYNC_TCP_KEEPALIVE_SECS, 30);
    const {
        assert!(CONFIGSYNC_MAX_SILENCE_SECS > CONFIGSYNC_HTTP2_KEEPALIVE_INTERVAL_SECS);
        assert!(
            CONFIGSYNC_MAX_SILENCE_SECS
                > ferrum_edge::grpc::configsync_lifecycle::CONFIGSYNC_HEARTBEAT_INTERVAL_SECS
        );
    }
}

#[test]
fn configsync_endpoint_builder_applies_keepalive() {
    let endpoint = configure_configsync_endpoint(
        Channel::from_shared("http://127.0.0.1:50051".to_string()).expect("uri"),
    );
    // Endpoint does not expose getters; constructing with keepalive settings
    // without error is the compile/runtime contract. Re-configure to prove the
    // helper is callable and returns an Endpoint.
    let _ = endpoint.connect_timeout(std::time::Duration::from_secs(10));
}

/// Failure-sleep sequence a DP produces against `cp_count` continuously
/// failing CPs, driven through the same production state machine.
fn failure_backoff_sequence(cp_count: usize, attempts: usize) -> Vec<u64> {
    let mut state = MultiCpBackoffState::new();
    let mut sleeps = Vec::with_capacity(attempts);
    for _ in 0..attempts {
        let should_sleep = advance_multi_cp_backoff(
            &mut state,
            cp_count,
            ConfigSyncAttemptOutcome::ConnectionError,
        );
        if should_sleep {
            sleeps.push(state.backoff_secs);
            grow_backoff_after_failure_sleep(&mut state);
        }
    }
    sleeps
}

#[test]
fn multi_cp_failure_backoff_reaches_max_without_resetting_on_switch() {
    let sleeps = failure_backoff_sequence(2, 12);
    assert_eq!(sleeps.first().copied(), Some(BACKOFF_INITIAL_SECS));
    assert!(
        sleeps.contains(&BACKOFF_MAX_SECS),
        "expected multi-CP failure sequence to reach {backoff}, got {sleeps:?}",
        backoff = BACKOFF_MAX_SECS
    );
    // Switching CP must not reset: sequence is strictly non-decreasing until cap.
    for window in sleeps.windows(2) {
        assert!(window[1] >= window[0]);
    }
}

#[test]
fn zero_message_clean_close_grows_backoff_like_error() {
    let mut state = MultiCpBackoffState::new();
    assert!(advance_multi_cp_backoff(
        &mut state,
        1,
        ConfigSyncAttemptOutcome::CleanCloseWithoutConfig
    ));
    assert_eq!(state.backoff_secs, BACKOFF_INITIAL_SECS);
    grow_backoff_after_failure_sleep(&mut state);
    assert_eq!(state.backoff_secs, 2);

    let mut ok = MultiCpBackoffState {
        backoff_secs: 16,
        ..MultiCpBackoffState::new()
    };
    assert!(advance_multi_cp_backoff(
        &mut ok,
        1,
        ConfigSyncAttemptOutcome::CleanCloseAfterConfig
    ));
    assert_eq!(ok.backoff_secs, BACKOFF_INITIAL_SECS);
}

#[test]
fn connection_error_after_accepted_config_resets_backoff() {
    // Issue #2968 / root review: a transport failure after the attempt already
    // delivered accepted config counts as healthy progress for backoff.
    assert_eq!(
        connection_error_outcome(false),
        ConfigSyncAttemptOutcome::ConnectionError
    );
    assert_eq!(
        connection_error_outcome(true),
        ConfigSyncAttemptOutcome::ConnectionErrorAfterConfig
    );

    let mut before = MultiCpBackoffState {
        backoff_secs: 16,
        current_cp_index: 0,
        full_cycle_count: 0,
    };
    assert!(advance_multi_cp_backoff(
        &mut before,
        2,
        ConfigSyncAttemptOutcome::ConnectionError
    ));
    assert_eq!(before.current_cp_index, 1);
    assert_eq!(before.backoff_secs, 16);
    grow_backoff_after_failure_sleep(&mut before);
    assert_eq!(before.backoff_secs, BACKOFF_MAX_SECS);

    let mut after = MultiCpBackoffState {
        backoff_secs: 16,
        current_cp_index: 0,
        full_cycle_count: 0,
    };
    assert!(advance_multi_cp_backoff(
        &mut after,
        2,
        ConfigSyncAttemptOutcome::ConnectionErrorAfterConfig
    ));
    assert_eq!(
        after.current_cp_index, 0,
        "post-config transport failure must not fail over CP index"
    );
    assert_eq!(after.backoff_secs, BACKOFF_INITIAL_SECS);
}

/// Issue #7829: an attempt that ends without config is authority loss only once
/// the URL the loop tries next has also failed since an attempt last delivered
/// config.
#[test]
fn connect_failure_round_keeps_authority_until_every_cp_url_failed() {
    use ferrum_edge::grpc::configsync_lifecycle::ConfigSyncAttemptOutcome as Outcome;
    use ferrum_edge::grpc::configsync_lifecycle::CpConnectFailureRound;

    // A single CP: the first failure is authority loss, as before.
    let mut single = CpConnectFailureRound::new(1);
    assert!(!single.connect_failed_retains_authority(0));

    // Two CPs: the dead primary is retried first; the fallback is untried.
    let mut round = CpConnectFailureRound::new(2);
    assert!(round.connect_failed_retains_authority(0));
    round.finish_attempt(0, false, Outcome::ConnectionError);
    // The same URL failing again does not exhaust the round.
    assert!(round.connect_failed_retains_authority(0));
    assert!(
        !round.connect_failed_retains_authority(1),
        "every configured CP URL failed: authority is lost"
    );

    // An attempt that delivered config starts a new round, whatever ended it:
    // even after every URL failed, the next failure keeps authority again.
    for outcome in [
        Outcome::IntentionalDisconnect,
        Outcome::CleanCloseAfterConfig,
        Outcome::ConnectionErrorAfterConfig,
    ] {
        let mut round = CpConnectFailureRound::new(2);
        assert!(round.connect_failed_retains_authority(0));
        assert!(!round.connect_failed_retains_authority(1));
        round.finish_attempt(1, true, outcome);
        assert!(
            round.connect_failed_retains_authority(0),
            "{outcome:?} after delivered config must start a new failover round"
        );
        assert!(
            !round.connect_failed_retains_authority(1),
            "the new round still ends once both URLs failed again"
        );
    }

    // Three CPs, primary and first fallback refuse the connect, the second
    // fallback is reached next: authority holds until the list wraps back to
    // a URL that already failed.
    let mut round = CpConnectFailureRound::new(3);
    assert!(round.connect_failed_retains_authority(0));
    assert!(round.connect_failed_retains_authority(1));
    assert!(!round.connect_failed_retains_authority(2));

    // Three CPs, dead primary, first fallback connects but never sends config.
    // A primary retry jumps back to the primary, and the failure after it
    // advances to the silent fallback again, so the loop never reaches the
    // third URL: that untried URL must not keep authority alive.
    let mut round = CpConnectFailureRound::new(3);
    assert!(round.connect_failed_retains_authority(0));
    round.finish_attempt(1, false, Outcome::IntentionalDisconnect);
    assert!(
        !round.connect_failed_retains_authority(0),
        "the URL tried next already failed in this round"
    );

    // A stream that ended before delivering config fails its URL, including a
    // deliberate primary retry away from a silent fallback.
    for outcome in [
        Outcome::IntentionalDisconnect,
        Outcome::CleanCloseWithoutConfig,
        Outcome::ConnectionError,
        Outcome::BuildMismatch,
        Outcome::StaleSnapshotFenced,
        Outcome::InvalidSubscriptionBase,
        Outcome::InvalidDeltaFreshness,
        Outcome::ResyncAfterAcceptedConfig,
    ] {
        let mut round = CpConnectFailureRound::new(2);
        round.finish_attempt(1, false, outcome);
        assert!(
            !round.connect_failed_retains_authority(0),
            "{outcome:?} without config must fail the fallback URL in the round"
        );
    }

    // An admission refusal does not: that CP is alive (#4618).
    let mut round = CpConnectFailureRound::new(2);
    assert!(round.connect_failed_retains_authority(0));
    round.finish_attempt(1, false, Outcome::AdmissionRefused);
    assert!(round.connect_failed_retains_authority(0));
}

/// Issue #7829, end to end through the freshness tracker: with a dead primary
/// and a healthy fallback, a primary-retry cycle on a snapshot older than the
/// bound never latches stale; a fallback that stays connected but silent, or
/// losing the fallback too, still does, after one pass over the URL list.
#[test]
fn failed_primary_retry_with_untried_fallback_never_latches_an_aged_snapshot() {
    use ferrum_edge::dp_config_freshness::{CpAuthority, DpConfigFreshness, StaleAction};
    use ferrum_edge::grpc::configsync_lifecycle::ConfigSyncAttemptOutcome as Outcome;
    use ferrum_edge::grpc::configsync_lifecycle::CpConnectFailureRound;
    use std::time::{Duration, Instant};

    let epoch = Instant::now();
    let at = |seconds: u64| epoch + Duration::from_secs(seconds);
    let freshness =
        DpConfigFreshness::new_at(epoch, Duration::from_secs(4), StaleAction::FailClosed);
    let cp_count = 2;
    let mut backoff = MultiCpBackoffState::new();
    let mut round = CpConnectFailureRound::new(cp_count);
    // The reconnect loop's handling of a failed connect against the URL the
    // backoff state points at.
    let connect_fails =
        |round: &mut CpConnectFailureRound, backoff: &mut MultiCpBackoffState, now: Instant| {
            let index = backoff.current_cp_index;
            if round.connect_failed_retains_authority(index) {
                freshness.record_cp_reconnecting_at(now);
            } else {
                freshness.record_cp_authority_lost_at(now);
            }
            round.finish_attempt(index, false, Outcome::ConnectionError);
            advance_multi_cp_backoff(backoff, cp_count, Outcome::ConnectionError);
        };

    // Serving from the fallback (index 1); the configuration is quiet, so the
    // applied snapshot grows far older than the 4 s bound.
    backoff.current_cp_index = 1;
    freshness.record_cp_connected_at(epoch);
    freshness.record_snapshot_applied_at(epoch);

    for cycle in 0..3u64 {
        let t = 10 + cycle * 10;
        // Primary retry: the healthy fallback stream, which delivered config,
        // is dropped on purpose.
        freshness.record_cp_reconnecting_at(at(t));
        round.finish_attempt(1, true, Outcome::IntentionalDisconnect);
        backoff.current_cp_index = 0;

        // The dead primary refuses the connect. The fallback is untried.
        connect_fails(&mut round, &mut backoff, at(t));
        let window = freshness.evaluate_at(at(t + 1));
        assert!(
            !window.stale && !window.new_traffic_blocked,
            "cycle {cycle}: a failed primary with an untried fallback must not latch"
        );
        assert_eq!(freshness.cp_authority(), CpAuthority::Reconnecting);

        // The fallback answers and re-delivers the same (quiet) config.
        assert_eq!(backoff.current_cp_index, 1);
        freshness.record_cp_connected_at(at(t + 1));
    }
    assert_eq!(freshness.evaluate_at(at(41)).stale_transitions_total, 0);

    // The fallback now connects but stays silent: the primary retry ends a
    // stream that delivered nothing, which fails the fallback URL, so the next
    // dead-primary attempt exhausts the round.
    freshness.record_cp_reconnecting_at(at(50));
    round.finish_attempt(1, false, Outcome::IntentionalDisconnect);
    backoff.current_cp_index = 0;
    connect_fails(&mut round, &mut backoff, at(51));
    assert_eq!(freshness.cp_authority(), CpAuthority::Lost);
    assert!(
        freshness.evaluate_at(at(51)).stale,
        "a silent fallback must not keep an aged snapshot serving"
    );
}

/// Issue #7829: every arm for an attempt that ended without config through a
/// connect failure, clean close or transport failure consults the failover
/// round, every attempt is accounted to it before backoff advances, and the wait for
/// the Subscribe response is bounded by the stream silence budget.
#[test]
fn dp_client_connect_failure_arm_consults_the_failover_round() {
    let compact: String = DP_CLIENT_SOURCE
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    // The generic connect-failure arm, and the clean-close and transport-failure
    // arms for a stream that ended before any config.
    assert_eq!(
        compact
            .matches(
                "connect_failure_round.connect_failed_retains_authority(backoff.current_cp_index)"
            )
            .count(),
        3
    );
    assert_eq!(
        compact
            .matches(
                "letauthority_retained=received_config||(authority_held_entering_attempt&&connect_failure_round.connect_failed_retains_authority(backoff.current_cp_index));"
            )
            .count(),
        2
    );
    assert_eq!(
        compact
            .matches(
                "update_state_disconnected(&connection_state,cp_url,is_primary,authority_retained,)"
            )
            .count(),
        3
    );
    let finish = compact
        .find(
            "connect_failure_round.finish_attempt(attempt_cp_index,attempt_delivered_config,attempt_outcome,);",
        )
        .expect("every attempt outcome is accounted to the failover round");
    let advance = compact
        .find("letshould_sleep=advance_multi_cp_backoff(&mutbackoff,cp_count,attempt_outcome);")
        .expect("backoff advances after each attempt");
    assert!(finish < advance);
    assert!(
        compact
            .contains("tokio::time::timeout(timings.subscribe_answer,client.subscribe(request))"),
        "a CP that never answers Subscribe must not hold the DP in reconnecting"
    );
    // Issue #8061: nor may a CP that accepts TCP and then stalls the TLS or
    // HTTP/2 handshake, which `connect_timeout` does not bound.
    assert!(
        compact.contains(
            "tokio::time::timeout(CONFIGSYNC_CONNECT_ATTEMPT_TIMEOUT,endpoint.connect())"
        ),
        "establishing a ConfigSync connection must be bounded end to end"
    );
    // Establishing a stream records `Connected`; the authority the DP held is
    // read before the attempt so a stream that ends without config cannot lift
    // an earlier authority loss.
    let held = compact
        .find("letauthority_held_entering_attempt=")
        .expect("authority is captured before each attempt");
    let attempt = compact
        .find("letresult=connect_and_subscribe_with_startup_ready_inner(")
        .expect("the attempt itself");
    assert!(held < attempt);
}

/// Issue #7829: which stream ends start a new failover round. Every session
/// that accepted config does, including a deliberate primary retry or TLS
/// rotation away from a healthy stream; one that never accepted config, or a
/// CP whose payload this DP refused, does not.
#[test]
fn dp_stream_end_delivered_config_classifies_every_variant() {
    use ferrum_edge::grpc::dp_client::DpStreamEnd;

    for received_config in [true, false] {
        for end in [
            DpStreamEnd::Clean { received_config },
            DpStreamEnd::PrimaryRetry { received_config },
            DpStreamEnd::TlsReload { received_config },
            DpStreamEnd::TransportFailure { received_config },
        ] {
            assert_eq!(end.delivered_config(), received_config, "{end:?}");
        }
    }
    for end in [
        DpStreamEnd::Shutdown,
        DpStreamEnd::StaleSnapshotFenced,
        DpStreamEnd::InvalidDeltaFreshness,
        DpStreamEnd::InvalidSubscriptionBase,
        DpStreamEnd::ResyncAfterAcceptedConfig,
        DpStreamEnd::BuildMismatch,
    ] {
        assert!(!end.delivered_config(), "{end:?}");
    }
}

#[test]
fn reconcile_snapshot_version_requires_envelope_loaded_at_parity() {
    let loaded_at = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    assert_eq!(
        reconcile_snapshot_version(&loaded_at.to_rfc3339(), loaded_at).unwrap(),
        loaded_at
    );
    assert!(matches!(
        reconcile_snapshot_version("garbage", loaded_at),
        Err(VersionReconcileError::UnparseableEnvelope)
    ));
    let other = "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    assert!(matches!(
        reconcile_snapshot_version(&other.to_rfc3339(), loaded_at),
        Err(VersionReconcileError::Inconsistent { .. })
    ));
    assert!(matches!(
        stale_reject_from_reconcile(VersionReconcileError::UnparseableEnvelope),
        StaleSnapshotReject::UnparseableVersion
    ));
}

#[test]
fn full_snapshot_fencing_rejects_older_cross_source() {
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };
    let older = "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();

    let rejected = evaluate_full_snapshot_authority(
        Some(&authority),
        older,
        "http://cp-fallback:50051",
        false,
    );
    assert!(matches!(
        rejected,
        Err(StaleSnapshotReject::OlderThanApplied { .. })
    ));

    // Same-source recovery remains accepted, but the watermark stays monotonic
    // at the newest known ordering (does not drop to the older recovery body).
    let same_source =
        evaluate_full_snapshot_authority(Some(&authority), older, "http://cp-primary:50051", false)
            .expect("same-source recovery snapshots remain accepted");
    assert_eq!(same_source, applied);

    let newer = "2026-08-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let accepted = evaluate_full_snapshot_authority(
        Some(&authority),
        newer,
        "http://cp-fallback:50051",
        false,
    )
    .expect("newer failover snapshot is accepted");
    assert_eq!(accepted, newer);
}

#[test]
fn same_source_recovery_watermark_is_monotonic() {
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-a:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };
    let older = "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let newer = "2026-08-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();

    assert_eq!(
        evaluate_full_snapshot_authority(Some(&authority), older, "http://cp-a:50051", false,)
            .unwrap(),
        applied
    );
    assert_eq!(
        evaluate_full_snapshot_authority(Some(&authority), newer, "http://cp-a:50051", false,)
            .unwrap(),
        newer
    );
    assert_eq!(monotonic_watermark(Some(applied), older), applied);
    assert_eq!(monotonic_watermark(None, older), older);
}

#[test]
fn fenced_full_snapshot_disposition_terminates_stream() {
    // Issue #2970: a fenced cross-source snapshot must map to a stream-terminating
    // refusal, NOT a skippable message. If it were skippable, the DP would keep
    // reading from the stale fallback CP and apply its next delta against newer
    // config. This asserts the terminate contract at the pure decision seam the
    // stream loop actually calls.
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };

    match full_snapshot_stream_disposition(
        Some(&authority),
        "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
        "http://cp-fallback:50051",
        false,
    ) {
        FullSnapshotStreamDisposition::RefuseAndTerminate(
            StaleSnapshotReject::OlderThanApplied {
                applied: fenced_applied,
                incoming,
            },
        ) => {
            assert_eq!(fenced_applied, applied);
            assert_eq!(
                incoming,
                "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap()
            );
        }
        other => panic!("older cross-source snapshot must terminate the stream, got {other:?}"),
    }
}

#[test]
fn accepted_full_snapshot_disposition_applies_and_adopts_version() {
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };

    // A newer cross-source failover snapshot applies and adopts its version.
    assert_eq!(
        full_snapshot_stream_disposition(
            Some(&authority),
            "2026-08-01T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
            "http://cp-fallback:50051",
            false,
        ),
        FullSnapshotStreamDisposition::Apply {
            version: "2026-08-01T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
        }
    );

    // A same-source recovery snapshot always applies, even when older, but the
    // watermark remains at the prior high-water mark.
    assert_eq!(
        full_snapshot_stream_disposition(
            Some(&authority),
            "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
            "http://cp-primary:50051",
            false,
        ),
        FullSnapshotStreamDisposition::Apply { version: applied }
    );

    // The first snapshot (no applied authority yet) applies and adopts its
    // committed stamp.
    let first = "2026-07-20T00:00:00Z".parse::<UtcTimestamp>().unwrap();
    assert_eq!(
        full_snapshot_stream_disposition(None, first, "http://cp-a:50051", false),
        FullSnapshotStreamDisposition::Apply { version: first }
    );
}

#[test]
fn equivalent_older_cross_source_snapshot_establishes_safe_base() {
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let older = "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };
    let mut current = GatewayConfig {
        loaded_at: applied,
        ..GatewayConfig::default()
    };
    let incoming = GatewayConfig {
        loaded_at: older,
        ..current.clone()
    };

    assert!(gateway_config_content_matches(&current, &incoming));
    assert!(authoritative_snapshot_payload_matches(
        &current,
        &GatewayTrustEquivalenceState::Absent,
        &incoming,
        Some(&GatewayTrustEquivalenceState::Absent),
    ));
    assert_eq!(
        evaluate_full_snapshot_authority(
            Some(&authority),
            older,
            "http://cp-fallback:50051",
            true,
        )
        .expect("equivalent older failover snapshot establishes a safe delta base"),
        applied
    );

    current.version = "different-content".to_string();
    assert!(!gateway_config_content_matches(&current, &incoming));
    assert!(!authoritative_snapshot_payload_matches(
        &current,
        &GatewayTrustEquivalenceState::Absent,
        &incoming,
        Some(&GatewayTrustEquivalenceState::Absent),
    ));
    assert!(matches!(
        evaluate_full_snapshot_authority(
            Some(&authority),
            older,
            "http://cp-fallback:50051",
            false,
        ),
        Err(StaleSnapshotReject::OlderThanApplied { .. })
    ));
}

#[test]
fn equivalent_older_snapshot_does_not_authorize_aba_delta_rollback() {
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let snapshot = applied
        .checked_sub(::time::SignedDuration::hours(2))
        .unwrap();
    let stale_delta = applied
        .checked_sub(::time::SignedDuration::hours(1))
        .unwrap();
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };

    let watermark = evaluate_full_snapshot_authority(
        Some(&authority),
        snapshot,
        "http://cp-fallback:50051",
        true,
    )
    .expect("equivalent older snapshot is an admissible base");
    let fallback_authority = AppliedSnapshotAuthority {
        version: Some(watermark),
        source_cp_url: "http://cp-fallback:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };

    assert_eq!(
        evaluate_delta_authority(Some(&fallback_authority), stale_delta),
        Err(StaleSnapshotReject::OlderThanApplied {
            applied,
            incoming: stale_delta,
        })
    );
    assert!(evaluate_delta_authority(Some(&fallback_authority), applied).is_ok());
}

#[test]
fn delta_authority_fence_admits_equal_newer_and_unestablished_watermarks() {
    // The fence is a freshness floor, not an ordering tightener: only stamps
    // strictly older than the applied watermark are refused. A watermark that
    // was never established (no authority, or an authority with no comparable
    // version) has nothing to fence against, so the delta proceeds to the
    // subscription-base gate and the ordinary parse/validate/apply path.
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };

    // Equal: a CP re-sending at the watermark is not a rollback.
    assert!(evaluate_delta_authority(Some(&authority), applied).is_ok());
    // Newer: ordinary forward progress.
    assert!(
        evaluate_delta_authority(
            Some(&authority),
            applied
                .checked_add(::time::SignedDuration::seconds(1))
                .unwrap()
        )
        .is_ok()
    );
    // One second older is still a rollback.
    assert_eq!(
        evaluate_delta_authority(
            Some(&authority),
            applied
                .checked_sub(::time::SignedDuration::seconds(1))
                .unwrap()
        ),
        Err(StaleSnapshotReject::OlderThanApplied {
            applied,
            incoming: applied
                .checked_sub(::time::SignedDuration::seconds(1))
                .unwrap(),
        })
    );

    assert!(
        evaluate_delta_authority(
            None,
            applied
                .checked_sub(::time::SignedDuration::hours(9))
                .unwrap()
        )
        .is_ok()
    );
    let unestablished = AppliedSnapshotAuthority {
        version: None,
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Unknown,
    };
    assert!(
        evaluate_delta_authority(
            Some(&unestablished),
            applied
                .checked_sub(::time::SignedDuration::hours(9))
                .unwrap()
        )
        .is_ok()
    );
}

#[test]
fn delta_authority_fence_applies_to_the_same_source_that_holds_authority() {
    // Deliberately source-blind. After a cross-source snapshot is accepted the
    // authority's `source_cp_url` becomes that CP, so a source-exempt fence
    // would be inert exactly in the ABA case it exists to stop. A lagging CP
    // replaying its own history is fenced until it catches back up.
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-fallback:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };

    assert!(matches!(
        evaluate_delta_authority(
            Some(&authority),
            applied
                .checked_sub(::time::SignedDuration::minutes(1))
                .unwrap()
        ),
        Err(StaleSnapshotReject::OlderThanApplied { .. })
    ));
    assert!(evaluate_delta_authority(Some(&authority), applied).is_ok());
}

fn test_runtime_trust(domain: &str, ders: &[&[u8]]) -> RuntimeTrustBundleSet {
    RuntimeTrustBundleSet {
        local: TrustBundle {
            trust_domain: TrustDomain::new(domain).expect("test trust domain"),
            x509_authorities: ders.iter().map(|der| der.to_vec()).collect(),
            jwt_authorities: Vec::new(),
            refresh_hint_seconds: None,
        },
        federated: Default::default(),
    }
}

#[test]
fn older_cross_source_same_config_different_trust_is_fenced() {
    // Security: GatewayConfig-only equality must NOT bypass fencing when the
    // CP trust side channel differs (or clear-vs-present). Otherwise an older
    // fallback snapshot would apply stale trust anchors.
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let older = "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let current_trust = gateway_trust_equivalence_state(Some(&test_runtime_trust(
        "cluster.local",
        &[&[1, 2, 3, 4]],
    )));
    let stale_trust = gateway_trust_equivalence_state(Some(&test_runtime_trust(
        "cluster.local",
        &[&[9, 9, 9, 9]],
    )));
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: current_trust.clone(),
    };
    let current = GatewayConfig {
        loaded_at: applied,
        ..GatewayConfig::default()
    };
    let incoming = GatewayConfig {
        loaded_at: older,
        ..current.clone()
    };

    assert!(gateway_config_content_matches(&current, &incoming));
    assert!(
        !authoritative_snapshot_payload_matches(
            &current,
            &current_trust,
            &incoming,
            Some(&stale_trust),
        ),
        "different trust material must not match"
    );
    assert!(
        !authoritative_snapshot_payload_matches(
            &current,
            &current_trust,
            &incoming,
            Some(&GatewayTrustEquivalenceState::Absent),
        ),
        "clear-vs-present trust must not match"
    );
    assert!(
        !authoritative_snapshot_payload_matches(&current, &current_trust, &incoming, None),
        "unknown/unparseable trust side channel must fail closed"
    );

    assert!(matches!(
        evaluate_full_snapshot_authority(
            Some(&authority),
            older,
            "http://cp-fallback:50051",
            false,
        ),
        Err(StaleSnapshotReject::OlderThanApplied { .. })
    ));
    assert_eq!(
        full_snapshot_stream_disposition(
            Some(&authority),
            older,
            "http://cp-fallback:50051",
            false,
        ),
        FullSnapshotStreamDisposition::RefuseAndTerminate(StaleSnapshotReject::OlderThanApplied {
            applied,
            incoming: older,
        })
    );
}

#[test]
fn older_cross_source_same_config_equivalent_trust_establishes_safe_base() {
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let older = "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let trust_a = test_runtime_trust("cluster.local", &[&[1, 2, 3, 4], &[5, 6, 7, 8]]);
    // Same material with reordered x509 authorities must still fingerprint equal.
    let trust_b = test_runtime_trust("cluster.local", &[&[5, 6, 7, 8], &[1, 2, 3, 4]]);
    let current_trust = gateway_trust_equivalence_state(Some(&trust_a));
    let incoming_trust = gateway_trust_equivalence_state(Some(&trust_b));
    assert_eq!(current_trust, incoming_trust);

    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: current_trust.clone(),
    };
    let current = GatewayConfig {
        loaded_at: applied,
        ..GatewayConfig::default()
    };
    let incoming = GatewayConfig {
        loaded_at: older,
        ..current.clone()
    };

    assert!(authoritative_snapshot_payload_matches(
        &current,
        &current_trust,
        &incoming,
        Some(&incoming_trust),
    ));
    assert_eq!(
        evaluate_full_snapshot_authority(
            Some(&authority),
            older,
            "http://cp-fallback:50051",
            true,
        )
        .expect("complete equivalent payload establishes a safe delta base"),
        applied
    );
}

#[test]
fn trust_only_update_keeps_authority_trust_equivalence_in_sync() {
    let t0 = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let older = "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let initial_trust = gateway_trust_equivalence_state(Some(&test_runtime_trust(
        "cluster.local",
        &[&[1, 2, 3, 4]],
    )));
    let rotated_trust = gateway_trust_equivalence_state(Some(&test_runtime_trust(
        "cluster.local",
        &[&[5, 6, 7, 8]],
    )));

    let mut authority = Some(AppliedSnapshotAuthority {
        version: Some(t0),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: initial_trust.clone(),
    });

    // Accepted trust-only Replace keeps the watermark but refreshes trust view.
    record_applied_gateway_trust(&mut authority, rotated_trust.clone());
    assert_eq!(authority.as_ref().unwrap().version, Some(t0));
    assert_eq!(authority.as_ref().unwrap().gateway_trust, rotated_trust);

    let current = GatewayConfig {
        loaded_at: t0,
        ..GatewayConfig::default()
    };
    let incoming = GatewayConfig {
        loaded_at: older,
        ..current.clone()
    };

    // Stale snapshot carrying the pre-rotation trust must not match after the
    // trust-only update synchronized authority equivalence state.
    assert!(!authoritative_snapshot_payload_matches(
        &current,
        &authority.as_ref().unwrap().gateway_trust,
        &incoming,
        Some(&initial_trust),
    ));
    assert!(matches!(
        evaluate_full_snapshot_authority(
            authority.as_ref(),
            older,
            "http://cp-fallback:50051",
            false,
        ),
        Err(StaleSnapshotReject::OlderThanApplied { .. })
    ));

    // Equivalent complete trust after rotation still establishes the safe base.
    assert!(authoritative_snapshot_payload_matches(
        &current,
        &authority.as_ref().unwrap().gateway_trust,
        &incoming,
        Some(&rotated_trust),
    ));

    // Clear also stays in sync.
    record_applied_gateway_trust(&mut authority, GatewayTrustEquivalenceState::Absent);
    assert_eq!(
        authority.as_ref().unwrap().gateway_trust,
        GatewayTrustEquivalenceState::Absent
    );
    assert!(authoritative_snapshot_payload_matches(
        &current,
        &authority.as_ref().unwrap().gateway_trust,
        &incoming,
        Some(&GatewayTrustEquivalenceState::Absent),
    ));
}

#[test]
fn accepted_resource_delta_advances_authority_trust_only_and_reject_do_not() {
    let t0 = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let t1 = "2026-07-01T13:00:00Z".parse::<UtcTimestamp>().unwrap();
    let mut authority = Some(AppliedSnapshotAuthority {
        version: Some(t0),
        source_cp_url: "http://cp-a:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Unknown,
    });

    assert!(resource_delta_advances_authority(true, false));
    assert!(!resource_delta_advances_authority(true, true));
    assert!(!resource_delta_advances_authority(false, false));

    advance_authority_from_committed(&mut authority, "http://cp-a:50051", t1);
    assert_eq!(authority.as_ref().unwrap().version, Some(t1));
    assert_eq!(
        authority.as_ref().unwrap().gateway_trust,
        GatewayTrustEquivalenceState::Unknown,
        "resource-delta watermark advances must preserve Unknown trust state"
    );

    // A later older stamp must not lower the watermark.
    advance_authority_from_committed(&mut authority, "http://cp-a:50051", t0);
    assert_eq!(authority.as_ref().unwrap().version, Some(t1));
    assert_eq!(
        authority.as_ref().unwrap().gateway_trust,
        GatewayTrustEquivalenceState::Unknown
    );

    // Creating authority from a resource commit alone must not invent Absent.
    let mut fresh = None;
    advance_authority_from_committed(&mut fresh, "http://cp-b:50051", t0);
    assert_eq!(
        fresh.as_ref().unwrap().gateway_trust,
        GatewayTrustEquivalenceState::Unknown,
        "resource-delta-only authority construction must leave trust Unknown"
    );
}

#[test]
fn unchanged_full_snapshot_authority_trust_stays_unknown_not_absent() {
    // Root follow-up: an empty/Unchanged trust side channel must not record
    // Absent. Absent is established only by an accepted explicit Clear.
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let older = "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();

    let gateway_trust = resolve_authority_trust_after_snapshot(None, None);
    assert_eq!(gateway_trust, GatewayTrustEquivalenceState::Unknown);
    assert!(!gateway_trust.is_comparable());

    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-primary:50051".to_string(),
        gateway_trust: gateway_trust.clone(),
    };
    let current = GatewayConfig {
        loaded_at: applied,
        ..GatewayConfig::default()
    };
    let incoming = GatewayConfig {
        loaded_at: older,
        ..current.clone()
    };

    // Unknown authority must not treat an older explicit Clear as equivalent.
    assert!(
        !authoritative_snapshot_payload_matches(
            &current,
            &authority.gateway_trust,
            &incoming,
            Some(&GatewayTrustEquivalenceState::Absent),
        ),
        "Unknown authority must not match explicit Clear"
    );
    // Unknown authority must not treat an older explicit Replace as equivalent.
    let replace_trust = gateway_trust_equivalence_state(Some(&test_runtime_trust(
        "cluster.local",
        &[&[1, 2, 3, 4]],
    )));
    assert!(
        !authoritative_snapshot_payload_matches(
            &current,
            &authority.gateway_trust,
            &incoming,
            Some(&replace_trust),
        ),
        "Unknown authority must not match explicit Replace"
    );
    // Unknown vs Unknown is also non-comparable.
    assert!(
        !authoritative_snapshot_payload_matches(
            &current,
            &GatewayTrustEquivalenceState::Unknown,
            &incoming,
            Some(&GatewayTrustEquivalenceState::Unknown),
        ),
        "Unknown vs Unknown must fail closed"
    );
    assert!(matches!(
        evaluate_full_snapshot_authority(
            Some(&authority),
            older,
            "http://cp-fallback:50051",
            false,
        ),
        Err(StaleSnapshotReject::OlderThanApplied { .. })
    ));

    // A later Unchanged snapshot preserves Unknown rather than inventing Absent.
    let preserved = resolve_authority_trust_after_snapshot(Some(&authority), None);
    assert_eq!(preserved, GatewayTrustEquivalenceState::Unknown);
}

#[test]
fn trust_only_clear_or_replace_establishes_comparability_from_unknown() {
    let t0 = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let older = "2026-06-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let mut authority = Some(AppliedSnapshotAuthority {
        version: Some(t0),
        source_cp_url: "http://cp-primary:50051".to_string(),
        // First Unchanged full snapshot left trust unestablished.
        gateway_trust: resolve_authority_trust_after_snapshot(None, None),
    });
    assert_eq!(
        authority.as_ref().unwrap().gateway_trust,
        GatewayTrustEquivalenceState::Unknown
    );

    let current = GatewayConfig {
        loaded_at: t0,
        ..GatewayConfig::default()
    };
    let incoming = GatewayConfig {
        loaded_at: older,
        ..current.clone()
    };

    // Accepted trust-only Clear establishes Absent and enables the safe base.
    record_applied_gateway_trust(&mut authority, GatewayTrustEquivalenceState::Absent);
    assert_eq!(
        authority.as_ref().unwrap().gateway_trust,
        GatewayTrustEquivalenceState::Absent
    );
    assert!(authoritative_snapshot_payload_matches(
        &current,
        &authority.as_ref().unwrap().gateway_trust,
        &incoming,
        Some(&GatewayTrustEquivalenceState::Absent),
    ));
    assert_eq!(
        evaluate_full_snapshot_authority(
            authority.as_ref(),
            older,
            "http://cp-fallback:50051",
            true,
        )
        .expect("explicit Clear establishes comparable Absent for identical fallback"),
        t0
    );

    // Accepted trust-only Replace establishes Present and enables the safe base.
    let present = gateway_trust_equivalence_state(Some(&test_runtime_trust(
        "cluster.local",
        &[&[5, 6, 7, 8]],
    )));
    record_applied_gateway_trust(&mut authority, present.clone());
    assert!(authoritative_snapshot_payload_matches(
        &current,
        &authority.as_ref().unwrap().gateway_trust,
        &incoming,
        Some(&present),
    ));
    assert!(!authoritative_snapshot_payload_matches(
        &current,
        &authority.as_ref().unwrap().gateway_trust,
        &incoming,
        Some(&GatewayTrustEquivalenceState::Absent),
    ));
}

#[test]
fn delta_after_resource_advances_fences_older_cross_source_snapshot() {
    // Blocker 1: accepted resource deltas move the active config ahead; the
    // watermark must follow so a later cross-source snapshot between those
    // versions is refused rather than rolling config back.
    let snapshot = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let after_delta = "2026-07-01T14:00:00Z".parse::<UtcTimestamp>().unwrap();
    let stale_failover = "2026-07-01T13:00:00Z".parse::<UtcTimestamp>().unwrap();

    let mut authority = None;
    advance_authority_from_committed(&mut authority, "http://cp-primary:50051", snapshot);
    advance_authority_from_committed(&mut authority, "http://cp-primary:50051", after_delta);

    assert!(matches!(
        evaluate_full_snapshot_authority(
            authority.as_ref(),
            stale_failover,
            "http://cp-fallback:50051",
            false,
        ),
        Err(StaleSnapshotReject::OlderThanApplied { .. })
    ));
}

#[test]
fn subscription_requires_valid_snapshot_base_before_delta() {
    assert_eq!(
        evaluate_delta_against_subscription_base(false),
        Err(DeltaRefuse::BeforeSnapshotBase)
    );
    assert!(evaluate_delta_against_subscription_base(true).is_ok());

    // Unusable FULL_SNAPSHOT always terminates — including after a prior base.
    assert_eq!(
        snapshot_failure_stream_disposition(false),
        SnapshotFailureStreamDisposition::TerminateAndReconnect
    );
    assert_eq!(
        snapshot_failure_stream_disposition(true),
        SnapshotFailureStreamDisposition::TerminateAndReconnect
    );
}

#[test]
fn no_startup_flag_still_requires_full_snapshot_before_delta() {
    // Root review: `startup_ready = None` must not initialize the subscription
    // base as already applied. Library/test callers skip startup-only work, but
    // every new subscription still starts without a committed FULL_SNAPSHOT.
    let mut subscription = SubscriptionApplyState::new();
    assert!(
        !subscription.base_applied,
        "new subscriptions must start without a base even when startup_ready is absent"
    );
    assert_eq!(
        evaluate_delta_against_subscription_base(subscription.base_applied),
        Err(DeltaRefuse::BeforeSnapshotBase)
    );
    subscription.note_full_snapshot_accepted();
    assert!(subscription.base_applied);
    assert!(evaluate_delta_against_subscription_base(subscription.base_applied).is_ok());
}

#[test]
fn mid_stream_unusable_snapshot_and_delta_rejection_force_resync() {
    assert_eq!(
        delta_rejection_stream_disposition(DeltaRejectionKind::ParseFailure),
        DeltaRejectionStreamDisposition::TerminateAndResync
    );
    assert_eq!(
        delta_rejection_stream_disposition(DeltaRejectionKind::InvalidTrustSideChannel),
        DeltaRejectionStreamDisposition::TerminateAndResync
    );
    assert_eq!(
        delta_rejection_stream_disposition(DeltaRejectionKind::NonEmptyApplyRejected),
        DeltaRejectionStreamDisposition::TerminateAndResync
    );

    let mut state = MultiCpBackoffState {
        backoff_secs: 8,
        current_cp_index: 1,
        full_cycle_count: 0,
    };
    assert!(advance_multi_cp_backoff(
        &mut state,
        2,
        ConfigSyncAttemptOutcome::ResyncAfterAcceptedConfig
    ));
    assert_eq!(state.current_cp_index, 1, "resync retries the same CP");
    assert_eq!(state.backoff_secs, BACKOFF_INITIAL_SECS);
}

/// The decision seams above only constrain the client if it acts on them: the
/// DP client must end the stream through the returned disposition (an
/// exhaustive `match`), never discard it and hard-code the outcome.
#[test]
fn dp_client_acts_on_the_stream_disposition_decisions() {
    for discarded in [
        "let _ = delta_rejection_stream_disposition(",
        "let _ = snapshot_failure_stream_disposition(",
    ] {
        assert!(
            !DP_CLIENT_SOURCE.contains(discarded),
            "the DP client must not discard a stream disposition: {discarded}"
        );
    }
    assert!(DP_CLIENT_SOURCE.contains("match delta_rejection_stream_disposition(kind) {"));
    assert!(
        DP_CLIENT_SOURCE
            .contains("match snapshot_failure_stream_disposition(subscription_base_applied) {")
    );
    let compact: String = DP_CLIENT_SOURCE
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for kind in [
        "DeltaRejectionKind::ParseFailure",
        "DeltaRejectionKind::InvalidTrustSideChannel",
        "DeltaRejectionKind::NonEmptyApplyRejected",
    ] {
        // rustfmt wraps a long call with a trailing comma, which survives
        // whitespace compaction.
        let site = format!("react_to_rejected_delta({kind})");
        let wrapped_site = format!("react_to_rejected_delta({kind},)");
        assert!(
            compact.contains(&site) || compact.contains(&wrapped_site),
            "every delta rejection kind must end the stream through its disposition: {site}"
        );
    }
}

#[test]
fn rejected_resync_payload_marks_cp_authority_lost() {
    // Issue #3726: a CP that repeatedly sends unusable payloads after an
    // accepted base must not keep an arbitrarily old LKG in `Reconnecting`.
    // The refusal boundary is authority loss; a later successfully applied
    // snapshot is the only event that can recover a latched stale state.
    let arm = DP_CLIENT_SOURCE
        .split("Ok(DpStreamEnd::ResyncAfterAcceptedConfig) => {")
        .nth(1)
        .and_then(|tail| tail.split("Ok(DpStreamEnd::TransportFailure").next())
        .expect("ResyncAfterAcceptedConfig outer-loop arm");
    assert!(
        arm.contains("update_state_disconnected(&connection_state, cp_url, is_primary, false);"),
        "a refused mid-stream resync payload must mark CP authority lost"
    );
}

#[test]
fn rejected_delta_marks_divergence_until_full_snapshot_recovery() {
    // Issue #2394: rejection terminates before a later delta can apply; sticky
    // divergence clears only after an authoritative FULL_SNAPSHOT recovery.
    let metrics = ConfigSyncDivergenceMetrics::default();
    assert!(!metrics.is_diverged());
    metrics.record_rejection();
    assert!(metrics.is_diverged());
    let snap = metrics.snapshot();
    assert_eq!(snap.rejected_nonempty_deltas_total, 1);
    assert_eq!(snap.recoveries_total, 0);

    // A second rejection before recovery keeps the sticky flag and increments.
    metrics.record_rejection();
    assert!(metrics.is_diverged());
    assert_eq!(metrics.snapshot().rejected_nonempty_deltas_total, 2);

    assert!(metrics.record_recovery_after_full_snapshot());
    assert!(!metrics.is_diverged());
    assert_eq!(metrics.snapshot().recoveries_total, 1);
    // Idempotent clear when already converged.
    assert!(!metrics.record_recovery_after_full_snapshot());
    assert_eq!(metrics.snapshot().recoveries_total, 1);
}

#[test]
fn config_sync_build_identity_accepts_only_the_exact_build() {
    use ferrum_edge::grpc::configsync_lifecycle::{
        CONFIG_SYNC_BUILD_MISMATCH_PREFIX, CONFIG_SYNC_PROTOCOL_REVISION,
    };

    let local = config_sync_build_identity();
    let revision = CONFIG_SYNC_PROTOCOL_REVISION;
    let expected = format!("{FERRUM_VERSION}+configsync.r{revision}");
    assert_eq!(local, expected);
    assert!(check_config_sync_build_identity(local).is_ok());

    // Same crate version, different protocol revision: a different build.
    let next = CONFIG_SYNC_PROTOCOL_REVISION + 1;
    let other = format!("{FERRUM_VERSION}+configsync.r{next}");
    let mismatch = check_config_sync_build_identity(&other).unwrap_err();
    assert_eq!(mismatch.peer, other);
    let message = mismatch.message("DP", "CP");
    assert!(message.starts_with(CONFIG_SYNC_BUILD_MISMATCH_PREFIX));
    assert!(message.contains(local) && message.contains(&other));

    // A different crate version is a different build.
    let other_version = check_config_sync_build_identity("0.0.0+configsync.r1");
    assert!(other_version.is_err());

    // A build that sends no identity is refused too.
    let missing = check_config_sync_build_identity("").unwrap_err();
    let missing = missing.message("CP", "DP");
    assert!(missing.contains("DP reported no build identity"));

    // A hostile peer string is bounded before it reaches logs.
    let huge = "x".repeat(10_000);
    let bounded = check_config_sync_build_identity(&huge).unwrap_err();
    assert!(bounded.peer.chars().count() <= 128);
}

#[test]
fn build_mismatch_subscribe_refusal_backs_off_without_retaining_authority() {
    // The CP refuses a different build at Subscribe with FAILED_PRECONDITION.
    // The DP recognises that refusal (and only that one) as a build mismatch.
    let other = format!("{FERRUM_VERSION}+configsync.r0");
    let refusal = check_config_sync_build_identity(&other).unwrap_err();
    let status = tonic::Status::failed_precondition(refusal.message("CP", "DP"));
    let error = anyhow::Error::new(status);
    assert!(subscribe_build_mismatch(&error).is_some());
    assert!(subscribe_admission_refusal(&error).is_none());

    let status = tonic::Status::failed_precondition("namespace refused");
    let unrelated = anyhow::Error::new(status);
    assert!(subscribe_build_mismatch(&unrelated).is_none());

    // It fails over with accumulating backoff: never a hot loop, never reset.
    let mut state = MultiCpBackoffState {
        backoff_secs: 4,
        ..MultiCpBackoffState::new()
    };
    let outcome = ConfigSyncAttemptOutcome::BuildMismatch;
    assert!(advance_multi_cp_backoff(&mut state, 2, outcome));
    assert_eq!(state.current_cp_index, 1, "fails over");
    assert_eq!(state.backoff_secs, 4, "never resets backoff");
    grow_backoff_after_failure_sleep(&mut state);
    assert_eq!(state.backoff_secs, 8, "keeps growing");

    // Both the Subscribe refusal and a mismatched CP frame end in
    // BuildMismatch, and neither retains CP authority.
    let refusal_arm = DP_CLIENT_SOURCE
        .split("if let Some(status) = subscribe_build_mismatch(&e) {")
        .nth(1)
        .and_then(|tail| tail.split("subscribe_admission_refusal(&e)").next())
        .expect("build-mismatch Subscribe refusal arm");
    let frame_arm = DP_CLIENT_SOURCE
        .split("Ok(DpStreamEnd::BuildMismatch) => {")
        .nth(1)
        .and_then(|tail| tail.split("Ok(DpStreamEnd::TransportFailure").next())
        .expect("build-mismatch stream-end arm");
    let lost = "update_state_disconnected(&connection_state, cp_url, is_primary, false);";
    for arm in [refusal_arm, frame_arm] {
        assert!(arm.contains("ConfigSyncAttemptOutcome::BuildMismatch"));
        assert!(
            arm.contains(lost),
            "a build mismatch must not retain CP authority"
        );
    }
    let frame_end = "return Ok(DpStreamEnd::BuildMismatch);";
    assert!(DP_CLIENT_SOURCE.contains(frame_end));
}

/// Issue #7699: the DP logs the refusing CP's build identity, parsed from the
/// CP's own refusal text, and never echoes peer text that is not
/// identity-shaped.
#[test]
fn build_mismatch_refusal_names_the_cp_build_identity() {
    // The CP's refusal names the CP's own build first (local role "CP").
    let dp_build = format!("{FERRUM_VERSION}+configsync.r0");
    let refusal = check_config_sync_build_identity(&dp_build).unwrap_err();
    let status = tonic::Status::failed_precondition(refusal.message("CP", "DP"));
    assert_eq!(
        refused_cp_build_identity(&status),
        Some(config_sync_build_identity()),
        "the CP identity in its refusal: {}",
        status.message()
    );

    let hostile = [
        // Not identity-shaped: whitespace, quotes, control bytes, no marker.
        "ConfigSync build mismatch: CP build is \"1.1.1+configsync.r1 evil\" but DP",
        "ConfigSync build mismatch: CP build is \"secret-token-abc\" but DP",
        "ConfigSync build mismatch: CP build is \"1.1.1+configsync.r1\nx\" but DP",
        "ConfigSync build mismatch: CP build is \"\" but DP",
        // Marker present, but not `<semver>+configsync.r<u32>`.
        "ConfigSync build mismatch: CP build is \"garbage+configsync.r\" but DP",
        "ConfigSync build mismatch: CP build is \"1.1.1+configsync.rabc\" but DP",
        "ConfigSync build mismatch: CP build is \"garbage+configsync.r1\" but DP",
        "ConfigSync build mismatch: CP build is \"1.1.1+configsync.r99999999999\" but DP",
        // No closing quote, other shapes, other prefix.
        "ConfigSync build mismatch: CP build is \"1.1.1+configsync.r1",
        "ConfigSync build mismatch: DP build is \"1.1.1+configsync.r1\" but CP",
        "namespace refused",
    ];
    for message in hostile {
        let status = tonic::Status::failed_precondition(message);
        assert_eq!(refused_cp_build_identity(&status), None, "{message:?}");
    }
    let long = format!(
        "ConfigSync build mismatch: CP build is \"{}+configsync.r1\" but DP",
        "9".repeat(200)
    );
    let status = tonic::Status::failed_precondition(long);
    assert_eq!(refused_cp_build_identity(&status), None);
    // Only the FAILED_PRECONDITION refusal counts.
    let status = tonic::Status::unavailable(refusal.message("CP", "DP"));
    assert_eq!(refused_cp_build_identity(&status), None);

    // The refusal log names both identities as fields and in the message,
    // instead of the scalar-sanitized peer text.
    let refusal_arm = DP_CLIENT_SOURCE
        .split("if let Some(status) = subscribe_build_mismatch(&e) {")
        .nth(1)
        .and_then(|tail| tail.split("subscribe_admission_refusal(&e)").next())
        .expect("build-mismatch Subscribe refusal arm");
    assert!(refusal_arm.contains("refused_cp_build_identity(status)"));
    assert!(refusal_arm.contains("cp_build,") && refusal_arm.contains("dp_build,"));
    assert!(refusal_arm.contains("CP build is"));
    assert!(
        !refusal_arm.contains("sanitize_startup_cause(status.message()"),
        "peer text must not replace the identities"
    );
}

#[test]
fn semver_version_negotiation_rejects_empty_malformed_and_incompatible() {
    // Issue #2395: the MeshSubscribe version floor fails closed on
    // missing/malformed/different-major.minor versions. ConfigSync uses the
    // exact build identity instead (see the tests above).
    assert!(matches!(
        check_peer_version_compatibility(FERRUM_VERSION, ""),
        Err(VersionCompatError::Missing)
    ));
    // There is no version negotiation to upgrade to: CP and data planes must
    // run the same build, so a missing version gets the same-build wording
    // (issue #7229).
    let missing = VersionCompatError::Missing.message("CP", "DP", FERRUM_VERSION);
    assert!(
        missing.contains("must run the same Ferrum Edge build"),
        "{missing}"
    );
    assert!(!missing.contains("negotiation"), "{missing}");
    assert!(matches!(
        check_peer_version_compatibility(FERRUM_VERSION, "1"),
        Err(VersionCompatError::Malformed { .. })
    ));
    assert!(matches!(
        check_peer_version_compatibility(FERRUM_VERSION, "garbage"),
        Err(VersionCompatError::Malformed { .. })
    ));
    assert!(check_peer_version_compatibility(FERRUM_VERSION, FERRUM_VERSION).is_ok());

    let parts: Vec<&str> = FERRUM_VERSION.split('.').collect();
    assert!(parts.len() >= 2);
    let patch_ok = format!("{}.{}.99", parts[0], parts[1]);
    assert!(check_peer_version_compatibility(FERRUM_VERSION, &patch_ok).is_ok());
    let prerelease_ok = format!("{}.{}.0-rc.1", parts[0], parts[1]);
    assert!(check_peer_version_compatibility(FERRUM_VERSION, &prerelease_ok).is_ok());
    let minor_bad = format!(
        "{}.{}.0",
        parts[0],
        parts[1].parse::<u64>().unwrap_or(0) + 1
    );
    assert!(matches!(
        check_peer_version_compatibility(FERRUM_VERSION, &minor_bad),
        Err(VersionCompatError::Incompatible { .. })
    ));

    // DP helper surfaces the same policy.
    assert!(check_cp_version_compatibility("").is_err());
    assert!(check_cp_version_compatibility("1").is_err());
    assert!(check_cp_version_compatibility("garbage").is_err());
    assert!(check_cp_version_compatibility(FERRUM_VERSION).is_ok());
    assert!(check_cp_version_compatibility(&patch_ok).is_ok());
    assert!(check_cp_version_compatibility(&minor_bad).is_err());
}

#[test]
fn stale_snapshot_fenced_outcome_fails_over_without_resetting_backoff() {
    // A fenced snapshot must account like a connection failure: advance to the
    // next CP, keep sleeping, and NEVER reset backoff (a stale fallback CP is
    // not healthy progress). Contrast CleanCloseAfterConfig, which does reset.
    let fenced = ConfigSyncAttemptOutcome::StaleSnapshotFenced;
    let mut state = MultiCpBackoffState {
        backoff_secs: 8,
        ..MultiCpBackoffState::new()
    };
    assert!(advance_multi_cp_backoff(&mut state, 2, fenced));
    assert_eq!(
        state.current_cp_index, 1,
        "fencing must fail over to the next CP"
    );
    assert_eq!(state.backoff_secs, 8, "fencing must not reset backoff");
    grow_backoff_after_failure_sleep(&mut state);
    assert_eq!(
        state.backoff_secs, 16,
        "backoff must keep growing after a fence"
    );
}

#[test]
fn invalid_subscription_base_outcome_fails_over_with_backoff() {
    let mut state = MultiCpBackoffState {
        backoff_secs: 4,
        ..MultiCpBackoffState::new()
    };
    assert!(advance_multi_cp_backoff(
        &mut state,
        2,
        ConfigSyncAttemptOutcome::InvalidSubscriptionBase
    ));
    assert_eq!(state.current_cp_index, 1);
    assert_eq!(state.backoff_secs, 4);
    grow_backoff_after_failure_sleep(&mut state);
    assert_eq!(state.backoff_secs, 8);
}

#[test]
fn invalid_delta_freshness_outcome_fails_over_with_backoff() {
    let mut state = MultiCpBackoffState {
        backoff_secs: 4,
        ..MultiCpBackoffState::new()
    };
    assert!(advance_multi_cp_backoff(
        &mut state,
        2,
        ConfigSyncAttemptOutcome::InvalidDeltaFreshness
    ));
    assert_eq!(state.current_cp_index, 1);
    assert_eq!(state.backoff_secs, 4);
    grow_backoff_after_failure_sleep(&mut state);
    assert_eq!(state.backoff_secs, 8);
}

#[test]
fn repeated_fencing_reaches_backoff_cap_and_cycles_cps() {
    // A permanently stale fallback that keeps getting fenced must not busy-loop:
    // backoff still climbs to the cap and the DP still cycles across CP URLs.
    let fenced = ConfigSyncAttemptOutcome::StaleSnapshotFenced;
    let mut state = MultiCpBackoffState::new();
    let mut reached_cap = false;
    let mut cycled = false;
    for _ in 0..24 {
        assert!(advance_multi_cp_backoff(&mut state, 2, fenced));
        if state.full_cycle_count > 0 {
            cycled = true;
        }
        grow_backoff_after_failure_sleep(&mut state);
        if state.backoff_secs == BACKOFF_MAX_SECS {
            reached_cap = true;
        }
    }
    assert!(
        reached_cap,
        "repeated fencing must still reach the backoff cap"
    );
    assert!(
        cycled,
        "repeated fencing across 2 CPs must cycle back to primary"
    );
}

#[test]
fn unknown_prior_authority_still_accepts_cross_source() {
    // An authority recorded without a comparable timestamp cannot fence; a
    // real failover snapshot is accepted and its committed stamp adopted.
    let authority = AppliedSnapshotAuthority {
        version: None,
        source_cp_url: "http://cp-a:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };
    let newer = "2026-07-20T00:00:00Z".parse::<UtcTimestamp>().unwrap();
    let accepted =
        evaluate_full_snapshot_authority(Some(&authority), newer, "http://cp-b:50051", false)
            .expect("a real failover snapshot must not be fenced by an unknown authority");
    assert_eq!(accepted, newer);
}

#[test]
fn reconnect_preserves_last_config_received_at_and_divergence() {
    // Exercises the production reconnect copy (`DpCpConnectionState::reconnected`)
    // instead of mirroring the field-carry logic in the test. A reconnect
    // (including CP failover) preserves applied-config age and sticky divergence
    // while marking the new stream connected to the new target.
    let stamp = "2026-07-24T01:02:03Z".parse::<UtcTimestamp>().unwrap();
    let diverged_since = "2026-07-24T01:00:00Z".parse::<UtcTimestamp>().unwrap();
    let connected_since = "2026-07-24T02:00:00Z".parse::<UtcTimestamp>().unwrap();
    let prev = DpCpConnectionState {
        connected: false,
        cp_url: "http://cp-old:50051".to_string(),
        is_primary: true,
        last_config_received_at: Some(stamp),
        connected_since: None,
        config_diverged: true,
        config_diverged_since: Some(diverged_since),
        config_divergence_recoveries_total: 2,
    };

    let connected = prev.reconnected("http://cp-new:50051", false, connected_since);

    // Marked connected to the new (fallback) target.
    assert!(connected.connected);
    assert_eq!(connected.cp_url, "http://cp-new:50051");
    assert!(!connected.is_primary);
    assert_eq!(connected.connected_since, Some(connected_since));
    // Preserved across the reconnect — never reset by a mere transport reconnect.
    assert_eq!(connected.last_config_received_at, Some(stamp));
    assert!(connected.config_diverged);
    assert_eq!(connected.config_diverged_since, Some(diverged_since));
    assert_eq!(connected.config_divergence_recoveries_total, 2);
}

#[test]
fn namespace_qualified_removals_are_fail_closed_on_mismatch() {
    // Exercises the production defense-in-depth filter
    // (`dp_client::filter_incremental_to_namespace`) directly instead of
    // reimplementing the retain logic. A delta carrying same-id removals across
    // namespaces must keep only the DP's own namespace keys.
    let mut delta = IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![
            NamespacedResourceId::new("production", "shared-id"),
            NamespacedResourceId::new("staging", "shared-id"),
        ],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![NamespacedResourceId::new("staging", "pc1")],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![NamespacedResourceId::new("production", "u1")],
        sequence_cursor: 0,
        poll_timestamp: UtcTimestamp::now(),
    };

    let filtered = filter_incremental_to_namespace(&mut delta, "production");

    // Two staging removal keys (proxy `shared-id`, plugin_config `pc1`) dropped.
    assert_eq!(filtered, 2);
    assert_eq!(
        delta.removed_proxy_ids,
        vec![NamespacedResourceId::new("production", "shared-id")]
    );
    assert!(delta.removed_plugin_config_ids.is_empty());
    assert_eq!(
        delta.removed_upstream_ids,
        vec![NamespacedResourceId::new("production", "u1")]
    );
}

#[test]
fn future_skew_tolerance_is_bounded_and_positive() {
    // 300s (5 minutes) — the established Kerberos/JWT NTP-drift leeway. Generous
    // enough that realistic DP↔CP clock differences never false-reject a
    // legitimate snapshot, tight enough that watermark poisoning is bounded.
    assert_eq!(CONFIGSYNC_MAX_FUTURE_SKEW_SECS, 300);
    // Positivity is asserted behaviorally rather than as `assert!(CONST > 0)`,
    // which trips `clippy::assertions_on_constants` under `-D warnings`. A stamp
    // one second ahead of `now` is admitted only when the tolerance is strictly
    // positive, so this pins the same contract through the guard itself.
    let now = "2026-07-24T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    assert!(
        evaluate_snapshot_clock_skew(
            now.checked_add(::time::SignedDuration::seconds(1)).unwrap(),
            now
        )
        .is_ok()
    );
}

#[test]
fn clock_skew_guard_refuses_implausibly_future_committed_stamp() {
    // Issue M1: a CP-clock-stamped committed timestamp far in the DP's future
    // would poison the monotonic freshness watermark. Admit stamps at/behind now
    // and within tolerance; fail closed (never clamp) beyond tolerance.
    let now = "2026-07-24T12:00:00Z".parse::<UtcTimestamp>().unwrap();

    assert!(evaluate_snapshot_clock_skew(now, now).is_ok());
    let past = now
        .checked_sub(::time::SignedDuration::seconds(10_000))
        .unwrap();
    assert!(evaluate_snapshot_clock_skew(past, now).is_ok());

    // Exactly at the tolerance boundary is still admitted (realistic NTP drift).
    let within = now
        .checked_add(::time::SignedDuration::seconds(
            CONFIGSYNC_MAX_FUTURE_SKEW_SECS,
        ))
        .unwrap();
    assert!(evaluate_snapshot_clock_skew(within, now).is_ok());

    // One second beyond tolerance is refused, and the reject carries the exact
    // untrusted stamp / reference time / tolerance — never a clamped value.
    let beyond = now
        .checked_add(::time::SignedDuration::seconds(
            CONFIGSYNC_MAX_FUTURE_SKEW_SECS + 1,
        ))
        .unwrap();
    match evaluate_snapshot_clock_skew(beyond, now) {
        Err(StaleSnapshotReject::ImplausiblyFutureStamp {
            committed,
            now: reported_now,
            tolerance_secs,
        }) => {
            assert_eq!(committed, beyond);
            assert_eq!(reported_now, now);
            assert_eq!(tolerance_secs, CONFIGSYNC_MAX_FUTURE_SKEW_SECS);
        }
        other => panic!("expected ImplausiblyFutureStamp, got {other:?}"),
    }
}

#[test]
fn fenced_full_snapshot_counter_increments_independently_of_divergence() {
    // Fixed-cardinality operator signal for fenced snapshots. Fencing keeps
    // last-known-good config and must NOT raise sticky delta-rejection divergence.
    let metrics = ConfigSyncDivergenceMetrics::default();
    assert_eq!(metrics.snapshot().fenced_full_snapshots_total, 0);
    assert!(!metrics.is_diverged());

    metrics.record_fenced_snapshot();
    metrics.record_fenced_snapshot();

    let snap = metrics.snapshot();
    assert_eq!(snap.fenced_full_snapshots_total, 2);
    assert!(!snap.diverged);
    assert_eq!(snap.rejected_nonempty_deltas_total, 0);
}

#[test]
fn older_payload_exception_is_required_only_for_cross_source_strictly_older() {
    // Nit N1: the expensive complete-payload equivalence is consulted by the
    // disposition in exactly one case — a cross-source candidate strictly older
    // than a parseable applied watermark. The predicate gates the two canonical
    // JSON conversions to that case; every other case is decided without them.
    let applied = "2026-07-01T12:00:00Z".parse::<UtcTimestamp>().unwrap();
    let authority = AppliedSnapshotAuthority {
        version: Some(applied),
        source_cp_url: "http://cp-a:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };
    let older = applied
        .checked_sub(::time::SignedDuration::seconds(3600))
        .unwrap();
    let newer = applied
        .checked_add(::time::SignedDuration::seconds(3600))
        .unwrap();

    // Required: cross-source, strictly older, parseable applied version.
    assert!(snapshot_requires_older_payload_exception(
        Some(&authority),
        older,
        "http://cp-b:50051"
    ));

    // Not required for any other case (disposition ignores the flag there):
    assert!(!snapshot_requires_older_payload_exception(
        None,
        older,
        "http://cp-b:50051"
    ));
    assert!(!snapshot_requires_older_payload_exception(
        Some(&authority),
        older,
        "http://cp-a:50051/" // same source (canonicalized trailing slash)
    ));
    assert!(!snapshot_requires_older_payload_exception(
        Some(&authority),
        newer, // not strictly older
        "http://cp-b:50051"
    ));
    let unknown_version = AppliedSnapshotAuthority {
        version: None,
        source_cp_url: "http://cp-a:50051".to_string(),
        gateway_trust: GatewayTrustEquivalenceState::Absent,
    };
    assert!(!snapshot_requires_older_payload_exception(
        Some(&unknown_version),
        older,
        "http://cp-b:50051"
    ));
}

#[test]
fn cp_endpoint_same_source_canonicalizes_equivalent_spellings() {
    // Nit N3: harmless equivalent spellings are the same source; distinct
    // scheme/host/port stay distinct; malformed URLs fail closed to exact match.
    assert!(cp_endpoints_same_source(
        "http://cp-a:50051",
        "http://cp-a:50051/"
    ));
    assert!(cp_endpoints_same_source(
        "http://cp-a:50051/",
        "http://cp-a:50051"
    ));
    // Case-insensitive scheme/host.
    assert!(cp_endpoints_same_source(
        "HTTP://CP-A:50051",
        "http://cp-a:50051"
    ));
    // Implicit vs explicit default port folds.
    assert!(cp_endpoints_same_source("http://cp-a", "http://cp-a:80"));
    assert!(cp_endpoints_same_source("https://cp-a", "https://cp-a:443"));

    // Distinct host / port / scheme are never merged.
    assert!(!cp_endpoints_same_source(
        "http://cp-a:50051",
        "http://cp-b:50051"
    ));
    assert!(!cp_endpoints_same_source(
        "http://cp-a:50051",
        "http://cp-a:50052"
    ));
    assert!(!cp_endpoints_same_source(
        "http://cp-a:50051",
        "https://cp-a:50051"
    ));

    // Malformed / uncanonicalizable input: only a byte-identical spelling counts
    // as same source, so a parse failure never merges two distinct endpoints.
    assert!(!cp_endpoints_same_source("not a url", "http://cp-a:50051"));
    assert!(!cp_endpoints_same_source("not a url", "also not a url"));
    assert!(cp_endpoints_same_source("not a url", "not a url"));
}

#[test]
fn tls_reload_during_failure_backoff_preserves_accumulated_backoff() {
    // Issue L2: build the accumulated failure backoff the reconnect loop carries
    // into a sleep after repeated ConnectionErrors against a still-failing CP.
    let mut state = MultiCpBackoffState::new();
    for _ in 0..4 {
        assert!(advance_multi_cp_backoff(
            &mut state,
            1,
            ConfigSyncAttemptOutcome::ConnectionError
        ));
        grow_backoff_after_failure_sleep(&mut state);
    }
    let accumulated = state.backoff_secs;
    assert!(
        accumulated > BACKOFF_INITIAL_SECS,
        "precondition: repeated failures have grown backoff"
    );

    // A TLS material rotation mid-backoff reconnects immediately with rotated
    // material but must PRESERVE this accumulated delay. The production loop does
    // that by NOT routing the interruption through `advance_multi_cp_backoff` — it
    // just reconnects, leaving `backoff_secs` untouched. Prove the anti-regression
    // by showing the pre-fix path (IntentionalDisconnect) erases it to 1s.
    let mut regressed = state.clone();
    let should_sleep = advance_multi_cp_backoff(
        &mut regressed,
        1,
        ConfigSyncAttemptOutcome::IntentionalDisconnect,
    );
    assert!(!should_sleep);
    assert_eq!(
        regressed.backoff_secs, BACKOFF_INITIAL_SECS,
        "pre-fix IntentionalDisconnect path erased accumulated backoff (the L2 bug)"
    );

    // Post-fix: the loop leaves backoff state untouched on a TLS-reload interruption.
    assert_eq!(state.backoff_secs, accumulated);
}

#[test]
fn heartbeat_frames_require_an_accepted_snapshot_base() {
    assert!(!heartbeat_frame_admissible(false));
    assert!(heartbeat_frame_admissible(true));
}

#[test]
fn configsync_stream_timings_default_to_the_shipped_production_policy() {
    // The timing policy is a per-invocation stack value with no global or env
    // override, so a compressed test bound cannot leak into a production DP.
    // Both the explicit constructor and `Default` must be the shipped constants.
    use ferrum_edge::grpc::configsync_lifecycle::ConfigSyncStreamTimings;

    let production = ConfigSyncStreamTimings::production();
    assert_eq!(
        production.max_silence,
        std::time::Duration::from_secs(CONFIGSYNC_MAX_SILENCE_SECS)
    );
    assert_eq!(
        production.subscribe_answer,
        std::time::Duration::from_secs(CONFIGSYNC_SUBSCRIBE_ANSWER_TIMEOUT_SECS)
    );
    // An unanswered Subscribe is given up before a silent established stream,
    // whose bound has to outlast the CP's heartbeat interval.
    assert!(production.subscribe_answer < production.max_silence);
    assert_eq!(ConfigSyncStreamTimings::default(), production);
}

/// Build a delta whose removal keys are namespace-qualified for `namespace`.
fn qualified_removal_delta(namespace: &str) -> IncrementalResult {
    IncrementalResult {
        added_or_modified_proxies: vec![],
        removed_proxy_ids: vec![NamespacedResourceId::new(namespace, "p1")],
        added_or_modified_consumers: vec![],
        removed_consumer_ids: vec![NamespacedResourceId::new(namespace, "c1")],
        added_or_modified_plugin_configs: vec![],
        removed_plugin_config_ids: vec![NamespacedResourceId::new(namespace, "pc1")],
        added_or_modified_upstreams: vec![],
        removed_upstream_ids: vec![NamespacedResourceId::new(namespace, "u1")],
        sequence_cursor: 7,
        poll_timestamp: "2026-07-24T12:00:00Z".parse::<UtcTimestamp>().unwrap(),
    }
}

#[test]
fn delta_wire_body_carries_only_namespace_qualified_removal_keys() {
    // `IncrementalResult` JSON is the CP→DP DELTA body. Every removal array
    // carries `{namespace, id}` objects; there is no bare-ID or additive
    // `removed_*_keys` shape.
    let wire = serde_json::to_value(qualified_removal_delta("production")).unwrap();

    for field in [
        "removed_proxy_ids",
        "removed_consumer_ids",
        "removed_plugin_config_ids",
        "removed_upstream_ids",
    ] {
        let array = wire[field].as_array().expect(field);
        assert_eq!(array.len(), 1, "{field} must carry the removal");
        assert_eq!(array[0]["namespace"], "production", "{field}");
        assert!(array[0]["id"].is_string(), "{field}");
    }
    for retired in [
        "removed_proxy_keys",
        "removed_consumer_keys",
        "removed_plugin_config_keys",
        "removed_upstream_keys",
    ] {
        assert!(wire.get(retired).is_none(), "{retired} is retired");
    }
}

#[test]
fn delta_wire_body_round_trips_namespace_qualified_removals() {
    let original = qualified_removal_delta("production");
    let json = serde_json::to_string(&original).unwrap();
    let decoded: IncrementalResult = serde_json::from_str(&json).unwrap();

    assert_eq!(
        decoded.removed_proxy_ids,
        vec![NamespacedResourceId::new("production", "p1")]
    );
    assert_eq!(
        decoded.removed_consumer_ids,
        vec![NamespacedResourceId::new("production", "c1")]
    );
    assert_eq!(
        decoded.removed_plugin_config_ids,
        vec![NamespacedResourceId::new("production", "pc1")]
    );
    assert_eq!(
        decoded.removed_upstream_ids,
        vec![NamespacedResourceId::new("production", "u1")]
    );
    assert_eq!(decoded.sequence_cursor, 7);
}

#[test]
fn bare_id_removal_delta_is_rejected_at_decode() {
    // A removal key without a namespace can never be scoped safely, so a body
    // that carries bare ID strings fails closed instead of being applied.
    for field in [
        "removed_proxy_ids",
        "removed_consumer_ids",
        "removed_plugin_config_ids",
        "removed_upstream_ids",
    ] {
        let mut body = serde_json::to_value(qualified_removal_delta("production")).unwrap();
        body[field] = serde_json::json!(["bare-id"]);
        assert!(
            serde_json::from_value::<IncrementalResult>(body).is_err(),
            "{field} must reject a bare ID string"
        );
    }
}

#[test]
fn qualified_removal_from_a_foreign_namespace_is_filtered_out() {
    // Defense in depth (#2974): a misrouted or adversarial delta that explicitly
    // names another tenant must stay foreign so the namespace filter drops it.
    let mut delta = qualified_removal_delta("staging");
    assert_eq!(filter_incremental_to_namespace(&mut delta, "production"), 4);
    assert!(delta.is_empty());
}

// ── AdmissionRefused backoff/failover disposition (issue #4531) ───────────

/// An admission refusal must keep rotating and retrying exactly like a
/// connection error: the CP is alive but full, and another configured replica
/// may still have capacity. Only the *authority* handling differs, and that
/// lives in the DP client, not here.
#[test]
fn admission_refused_rotates_and_accumulates_like_a_connection_error() {
    let cp_count = 3;
    let mut refused = MultiCpBackoffState::new();
    let mut connection_error = MultiCpBackoffState::new();

    for _ in 0..(cp_count * 3) {
        assert!(advance_multi_cp_backoff(
            &mut refused,
            cp_count,
            ConfigSyncAttemptOutcome::AdmissionRefused
        ));
        assert!(advance_multi_cp_backoff(
            &mut connection_error,
            cp_count,
            ConfigSyncAttemptOutcome::ConnectionError
        ));
        grow_backoff_after_failure_sleep(&mut refused);
        grow_backoff_after_failure_sleep(&mut connection_error);
        assert_eq!(refused, connection_error);
    }

    assert!(
        refused.full_cycle_count > 0,
        "a refused DP must keep cycling through every configured CP"
    );
}

/// A single-CP DP still sleeps and grows backoff rather than hot-looping
/// against a saturated control plane.
#[test]
fn admission_refused_still_sleeps_with_one_cp() {
    let mut state = MultiCpBackoffState::new();
    let initial = state.backoff_secs;
    assert!(advance_multi_cp_backoff(
        &mut state,
        1,
        ConfigSyncAttemptOutcome::AdmissionRefused
    ));
    assert_eq!(state.current_cp_index, 0);
    grow_backoff_after_failure_sleep(&mut state);
    assert!(state.backoff_secs > initial);
}

/// Issue #6163: the cursor drops only broadcast positions that were queued
/// before a snapshot this stream sent was loaded. Coverage comes from channel
/// position, so timestamps play no part: a publication sent after the queued
/// count was taken is always forwarded.
#[test]
fn subscriber_snapshot_cursor_drops_only_positions_queued_before_its_snapshots() {
    // One publication was queued between subscribe and the initial load.
    let mut cursor = SubscriberSnapshotCursor::new(1);
    assert_eq!(cursor.covered_until(), 1);
    assert!(
        !cursor.admit_next(),
        "position 0 is in the initial snapshot"
    );
    assert!(cursor.admit_next(), "position 1 was sent after the load");
    assert_eq!(cursor.next_position(), 2);

    // The receiver lags: positions 2..6 are overwritten and it resumes at
    // the oldest retained position 6, with 6 and 7 still queued when the
    // recovery snapshot is loaded.
    cursor.record_lag(4);
    assert_eq!(cursor.next_position(), 6);
    cursor.record_snapshot(2);
    assert_eq!(cursor.covered_until(), 8);
    assert!(
        !cursor.admit_next(),
        "retained position 6 is in the snapshot"
    );
    assert!(
        !cursor.admit_next(),
        "retained position 7 is in the snapshot"
    );
    assert!(
        cursor.admit_next(),
        "position 8 was published after the snapshot load and must be forwarded"
    );

    // Coverage is monotonic: an empty queue never lowers it.
    let mut cursor = SubscriberSnapshotCursor::new(3);
    cursor.record_snapshot(0);
    assert_eq!(cursor.covered_until(), 3);

    // A fresh subscription with nothing queued forwards everything.
    let mut cursor = SubscriberSnapshotCursor::new(0);
    assert!(cursor.admit_next());
    assert!(cursor.admit_next());
}

// ---------------------------------------------------------------------------
// Issue #7639: CP configuration-source freshness and the failover choice.
// ---------------------------------------------------------------------------

const POLL: std::time::Duration = std::time::Duration::from_secs(30);

#[test]
fn cp_config_source_freshness_reports_zero_while_polls_keep_completing() {
    let epoch = std::time::Instant::now();
    let available = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let freshness = CpConfigSourceFreshness::new_at(epoch, available, POLL);
    freshness.observe_at(epoch + std::time::Duration::from_secs(10));
    assert_eq!(
        freshness.stale_ms_at(epoch + std::time::Duration::from_secs(100)),
        0,
        "an available source is fresh up to three poll intervals after the last poll"
    );
    assert_eq!(freshness.stale_ms_for("ferrum"), 0);
}

/// A poll hung on a database that stopped answering leaves `db_available` set;
/// once no poll has completed for three intervals the CP reports its source
/// stale anyway (review of #7639).
#[test]
fn cp_config_source_freshness_reports_a_hung_poll_after_three_intervals() {
    use std::time::Duration;
    let epoch = std::time::Instant::now();
    let available = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let freshness = CpConfigSourceFreshness::new_at(epoch, available.clone(), POLL);
    freshness.observe_at(epoch + Duration::from_secs(10));
    assert_eq!(
        freshness.stale_ms_at(epoch + Duration::from_secs(101)),
        91_000
    );
    // A short poll interval is floored at 60 s.
    let short = CpConfigSourceFreshness::new_at(epoch, available, Duration::from_secs(2));
    assert_eq!(short.stale_ms_at(epoch + Duration::from_secs(60)), 0);
    assert_eq!(short.stale_ms_at(epoch + Duration::from_secs(61)), 61_000);
}

/// A namespace whose loads keep failing while others succeed serves cached
/// configuration: only its DPs see it as stale, measured from before its
/// failures began (review of #7639).
#[test]
fn cp_config_source_freshness_reports_a_failing_namespace_to_its_dps() {
    use std::time::Duration;
    let epoch = std::time::Instant::now();
    let available = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let freshness = CpConfigSourceFreshness::new_at(epoch, available, POLL);
    freshness.observe_at(epoch + Duration::from_secs(30));
    freshness.record_namespace_load_failures(["tenant-a"]);
    freshness.observe_at(epoch + Duration::from_secs(60));
    // Still failing: the date its failures began is kept.
    freshness.record_namespace_load_failures(["tenant-a"]);
    let now = epoch + Duration::from_secs(70);
    assert_eq!(freshness.stale_ms_for_at("tenant-a", now), 40_000);
    assert_eq!(freshness.stale_ms_for_at("tenant-b", now), 0);
    // It loads again: cleared.
    freshness.record_namespace_load_failures(std::iter::empty());
    assert_eq!(freshness.stale_ms_for_at("tenant-a", now), 0);
}

#[test]
fn cp_config_source_freshness_measures_from_the_last_available_poll() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    let epoch = std::time::Instant::now();
    let available = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let freshness = CpConfigSourceFreshness::new_at(epoch, available.clone(), POLL);
    freshness.observe_at(epoch + Duration::from_secs(30));
    freshness.observe_at(epoch + Duration::from_secs(60));

    // The next poll fails: observations no longer advance the sync point.
    available.store(false, Ordering::Relaxed);
    freshness.observe_at(epoch + Duration::from_secs(90));
    assert_eq!(
        freshness.stale_ms_at(epoch + Duration::from_secs(100)),
        40_000,
        "stale since the last poll that left the source available"
    );

    // Never reports 0 (which would read as available) while unavailable.
    assert_eq!(
        freshness.stale_ms_at(epoch + Duration::from_secs(60)),
        1,
        "an unavailable source never reports 0"
    );

    // Recovery: available again, and the next poll records a new sync point.
    available.store(true, Ordering::Relaxed);
    assert_eq!(freshness.stale_ms_at(epoch + Duration::from_secs(120)), 0);
    freshness.observe_at(epoch + Duration::from_secs(120));
    available.store(false, Ordering::Relaxed);
    assert_eq!(
        freshness.stale_ms_at(epoch + Duration::from_secs(125)),
        5_000
    );
}

#[test]
fn cp_config_source_freshness_counts_from_startup_before_any_poll() {
    use std::time::Duration;
    let epoch = std::time::Instant::now();
    let available = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let freshness = CpConfigSourceFreshness::new_at(epoch, available, POLL);
    assert_eq!(freshness.stale_ms_at(epoch + Duration::from_secs(7)), 7_000);
}

#[test]
fn source_failover_never_leaves_the_only_cp() {
    let state = CpSourceFailoverState::new();
    assert!(!state.should_leave(0));
    assert!(!state.should_leave(1));
}

#[test]
fn source_failover_tries_every_cp_once_then_stays() {
    // Three CPs, all of them without their source: leave the first two, stay
    // on the third rather than churning.
    let mut state = CpSourceFailoverState::new();
    state.note_attempt(0);
    assert!(state.should_leave(3));
    state.note_attempt(1);
    assert!(state.should_leave(3));
    state.note_attempt(2);
    assert!(!state.should_leave(3), "every CP has been tried this round");
    assert_eq!(state.tried_count(), 3);

    // The re-probe interval (or usable config from a CP whose source is
    // reachable) starts a fresh round.
    state.reset();
    state.note_attempt(0);
    assert!(state.should_leave(3));

    // Two CPs: leave the first, stay on the second.
    let mut two = CpSourceFailoverState::new();
    two.note_attempt(0);
    assert!(two.should_leave(2));
    two.note_attempt(1);
    assert!(!two.should_leave(2));
}

/// Four CPs: one serves cached config without its source, the other three are
/// unreachable. Unreachable CPs count as tried, so after one round the DP
/// settles on the only usable CP instead of abandoning it on every pass
/// (review of #7639).
#[test]
fn source_failover_counts_unreachable_cps_as_tried() {
    let mut state = CpSourceFailoverState::new();
    state.note_attempt(0);
    assert!(state.should_leave(4), "untried CPs remain");
    for unreachable in 1..4 {
        state.note_attempt(unreachable);
    }
    state.note_attempt(0);
    assert!(
        !state.should_leave(4),
        "back on the source-stale CP after every other CP failed: stay"
    );
}

/// The re-probe deadline is fixed by the round's first stay and survives
/// reconnects, so a primary-retry timer shorter than the re-probe interval
/// cannot postpone it forever (review of #7639).
#[test]
fn source_failover_reprobe_deadline_survives_reconnects() {
    use std::time::Duration;
    let start = std::time::Instant::now();
    let after = Duration::from_secs(60);
    let mut state = CpSourceFailoverState::new();
    assert_eq!(state.reprobe_deadline(start, after), start + after);
    // A later stream (after a primary retry) gets the same deadline.
    assert_eq!(
        state.reprobe_deadline(start + Duration::from_secs(45), after),
        start + after
    );
    state.reset();
    let later = start + Duration::from_secs(90);
    assert_eq!(state.reprobe_deadline(later, after), later + after);
}

#[test]
fn source_unavailable_failover_moves_to_the_next_cp_without_sleeping_or_backoff() {
    let mut state = MultiCpBackoffState::new();
    state.backoff_secs = 8;
    let should_sleep =
        advance_multi_cp_backoff(&mut state, 3, ConfigSyncAttemptOutcome::CpSourceUnavailable);
    assert!(!should_sleep, "the CP is alive; move on at once");
    assert_eq!(state.current_cp_index, 1);
    assert_eq!(state.backoff_secs, 8, "backoff is neither reset nor grown");

    state.current_cp_index = 2;
    advance_multi_cp_backoff(&mut state, 3, ConfigSyncAttemptOutcome::CpSourceUnavailable);
    assert_eq!(state.current_cp_index, 0, "wraps to the primary");

    let mut single = MultiCpBackoffState::new();
    advance_multi_cp_backoff(
        &mut single,
        1,
        ConfigSyncAttemptOutcome::CpSourceUnavailable,
    );
    assert_eq!(single.current_cp_index, 0);
}
