//! Tests for circuit breaker module

use ferrum_edge::circuit_breaker::{
    BreakerOutcome, CircuitBreaker, CircuitBreakerCache, ProbeTicket, target_key,
};
use ferrum_edge::config::db_loader::IncrementalResult;
use ferrum_edge::config::types::{
    CircuitBreakerConfig, GatewayConfig, LoadBalancerAlgorithm, UpstreamTarget,
};
use ferrum_edge::proxy::{ConfigApplyOutcome, HalfOpenProbeGuard, ProxyState};
use ferrum_edge::time_compat::UtcTimestamp;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn default_config() -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_threshold: 3,
        success_threshold: 2,
        timeout_seconds: 1,
        failure_status_codes: vec![500, 502, 503],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    }
}

#[test]
fn test_closed_allows_requests() {
    let cb = CircuitBreaker::new(default_config());
    assert!(cb.can_execute().is_ok());
    assert_eq!(cb.state_name(), "closed");
}

#[test]
fn test_opens_after_threshold() {
    let cb = CircuitBreaker::new(default_config());

    cb.record_failure(500, false, false);
    cb.record_failure(500, false, false);
    assert!(cb.can_execute().is_ok()); // Still closed

    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");
    assert!(cb.can_execute().is_err());
}

#[test]
fn test_non_configured_status_treated_as_success() {
    let cb = CircuitBreaker::new(default_config());

    // 404 is not in failure_status_codes, should be treated as success
    cb.record_failure(404, false, false);
    cb.record_failure(404, false, false);
    cb.record_failure(404, false, false);
    assert_eq!(cb.state_name(), "closed");
}

#[test]
fn test_success_resets_failure_count() {
    let cb = CircuitBreaker::new(default_config());

    cb.record_failure(500, false, false);
    cb.record_failure(500, false, false);
    cb.record_success(false); // Should reset
    cb.record_failure(500, false, false);
    cb.record_failure(500, false, false);
    // Only 2 failures after reset, should still be closed
    assert_eq!(cb.state_name(), "closed");
}

#[test]
fn test_half_open_recovery() {
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 2,
        timeout_seconds: 0, // Immediate timeout for testing
        failure_status_codes: vec![500],
        half_open_max_requests: 2,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    // Trip open
    cb.record_failure(500, false, false);
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // Timeout elapsed (0 seconds), should transition to half-open
    assert!(cb.can_execute().is_ok());
    assert_eq!(cb.state_name(), "half_open");

    // Successful probes (admitted as half-open probes by can_execute)
    cb.record_success(true);
    cb.record_success(true);
    assert_eq!(cb.state_name(), "closed");
}

#[test]
fn test_half_open_probe_failure_reopens() {
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    // Trip open
    cb.record_failure(500, false, false);
    cb.record_failure(500, false, false);

    // Transition to half-open
    assert!(cb.can_execute().is_ok());

    // Probe fails (was admitted as half-open probe)
    cb.record_failure(500, false, true);
    assert_eq!(cb.state_name(), "open");
}

#[test]
fn wall_clock_jumps_do_not_change_breaker_recovery_cycles() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 10,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure_at_for_test(500, false, false, 1_000, 50_000);
    assert_eq!(cb.last_failure_tick_ms_for_test(), 1_000);
    assert_eq!(cb.last_failure_epoch_ms(), 50_000);
    assert!(cb.can_execute_at_for_test(10_999).is_err());

    // The boundary fires exactly once: the winner claims the sole probe slot,
    // and a second observation at the same monotonic tick cannot double-fire.
    assert_eq!(cb.can_execute_at_for_test(11_000).ok(), Some(true));
    assert!(cb.can_execute_at_for_test(11_000).is_err());

    // Jump wall time backwards while monotonic time continues from the exact
    // half-open boundary. The wall value remains visible for diagnostics only.
    cb.record_failure_at_for_test(500, false, true, 11_000, 1);
    assert_eq!(cb.state_name(), "open");
    assert_eq!(cb.last_failure_tick_ms_for_test(), 11_000);
    assert_eq!(cb.last_failure_epoch_ms(), 1);
    assert!(cb.can_execute_at_for_test(20_999).is_err());
    assert_eq!(cb.can_execute_at_for_test(21_000).ok(), Some(true));
    assert!(cb.can_execute_at_for_test(21_000).is_err());

    // A forward wall jump likewise cannot skip the next OPEN interval.
    cb.record_failure_at_for_test(500, false, true, 21_000, 9_000_000_000_000);
    assert_eq!(cb.last_failure_epoch_ms(), 9_000_000_000_000);
    assert!(cb.can_execute_at_for_test(30_999).is_err());
    assert_eq!(cb.can_execute_at_for_test(31_000).ok(), Some(true));
    assert!(cb.can_execute_at_for_test(31_000).is_err());
}

#[test]
fn saturated_monotonic_tick_keeps_unrepresentable_breaker_wait_closed() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 1,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure_at_for_test(500, false, false, u64::MAX - 500, 123);
    assert!(cb.can_execute_at_for_test(u64::MAX).is_err());
    assert_eq!(cb.state_name(), "open");
}

#[test]
fn open_state_half_open_straggler_does_not_refresh_recovery_timeout() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");
    let opened_at = cb.last_failure_epoch_ms();
    assert!(opened_at > 0);

    std::thread::sleep(Duration::from_millis(10));
    cb.record_failure(500, false, true);

    assert_eq!(
        cb.last_failure_epoch_ms(),
        opened_at,
        "OPEN-state half-open probe stragglers must not restart the recovery timer"
    );
}

#[test]
fn test_half_open_non_failure_status_releases_probe_slot() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    assert!(cb.can_execute().unwrap());
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 1);
    assert!(cb.can_execute().is_err());

    cb.record_failure(404, false, true);

    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(
        cb.half_open_in_flight(),
        0,
        "neutral status codes must release their half-open probe slot"
    );
    assert!(
        cb.can_execute().is_ok(),
        "released neutral probe slot should admit another half-open probe"
    );
}

#[test]
fn grpc_gateway_side_errors_are_neutral_not_failures() {
    // F04 (PR #1408): the gRPC final-record block maps client/gateway-side
    // errors (ResourceExhausted = oversized client payload, Internal = client
    // body-read / gateway TLS/URL config) to record_neutral, NOT
    // record_failure(502). Before the fix they were 502 failures, so a client
    // sending oversized payloads or cancelling RPCs could trip a HEALTHY
    // backend's breaker. record_neutral must never trip the breaker.
    let cb = CircuitBreaker::new(default_config()); // failure_threshold = 3
    for _ in 0..5 {
        cb.record_neutral(false);
    }
    assert_eq!(
        cb.state_name(),
        "closed",
        "gateway-side gRPC errors (ResourceExhausted/Internal) must not trip the backend breaker"
    );
}

#[test]
fn grpc_gateway_side_error_releases_half_open_probe_without_reopening() {
    // A gateway-side gRPC error that lands on a HALF_OPEN probe must release the
    // probe slot via record_neutral WITHOUT reopening the breaker (the old 502
    // failure would have reopened it, stalling recovery).
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);
    cb.record_failure(500, false, false);
    assert!(cb.can_execute().unwrap());
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 1);

    cb.record_neutral(true);

    assert_eq!(
        cb.state_name(),
        "half_open",
        "a gateway-side error must not reopen the breaker"
    );
    assert_eq!(
        cb.half_open_in_flight(),
        0,
        "neutral outcome must release the half-open probe slot"
    );
    assert!(
        cb.can_execute().is_ok(),
        "released slot must admit another probe"
    );
}

#[test]
fn grpc_ok_with_http_5xx_status_trips_breaker() {
    // F04: an Ok(GrpcResponseKind) carries the backend HTTP status, which can be
    // a genuine 5xx (sandwiched LB / overloaded backend). The fix classifies by
    // that status via failure_status_codes instead of recording every Ok as a
    // blanket success — so a real HTTP 5xx must count toward tripping (and a
    // HALF_OPEN probe must not close on it).
    let cb = CircuitBreaker::new(default_config()); // 503 in failure codes, threshold 3
    cb.record_failure(503, false, false);
    cb.record_failure(503, false, false);
    assert_eq!(cb.state_name(), "closed");
    cb.record_failure(503, false, false);
    assert_eq!(
        cb.state_name(),
        "open",
        "gRPC backend HTTP 503 responses must count toward tripping the breaker"
    );
}

#[test]
fn an_unsettled_half_open_probe_is_never_reclaimed_by_elapsed_time() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure_at_for_test(500, false, false, 0, 0);
    assert!(cb.can_execute_at_for_test(0).expect("first probe admitted"));
    assert_eq!(cb.half_open_in_flight(), 1);

    assert!(
        cb.can_execute_at_for_test(u64::MAX).is_err(),
        "elapsed time must not free a slot still owned by a live dispatch"
    );
    assert_eq!(cb.half_open_in_flight(), 1);
    assert_eq!(cb.state_name(), "half_open");
}

#[test]
fn test_half_open_client_disconnect_neutral_releases_probe_slot() {
    // Regression for F09 (PR #1392): the H3 oversized-upload (413) path is
    // admitted as a half-open probe and maps ErrorClass::ClientDisconnect to
    // cb.record_neutral(is_half_open_probe). Before the fix it passed
    // skip_circuit_breaker_record=true, skipping record_neutral entirely, so
    // the reserved probe slot was never released — with half_open_max_requests
    // = 1 a single oversized upload during HALF_OPEN permanently wedged the
    // breaker and black-holed the target. record_neutral must release the slot
    // without changing breaker state.
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // Transition to half-open and reserve the single probe slot.
    assert!(cb.can_execute().unwrap());
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 1);
    assert!(cb.can_execute().is_err(), "the single probe slot is taken");

    // The client-disconnect (oversized upload) outcome routes here.
    cb.record_neutral(true);

    assert_eq!(
        cb.half_open_in_flight(),
        0,
        "client-disconnect neutral outcome must release its half-open probe slot"
    );
    assert_eq!(
        cb.state_name(),
        "half_open",
        "record_neutral must not change breaker state"
    );
    assert!(
        cb.can_execute().is_ok(),
        "released probe slot must re-admit a half-open probe"
    );
}

/// Cap-2 breaker with a deliberately high success threshold, so only the slot
/// accounting moves unless a test lowers it.
fn two_probe_config(success_threshold: u32) -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 2,
        trip_on_connection_errors: true,
    }
}

const PROBE_FAILURE: BreakerOutcome = BreakerOutcome::Failure {
    status_code: 500,
    connection_error: false,
};

/// The CB-1 scenario: probes A/B admitted in one cycle, A fails and reopens,
/// the timeout admits C/D in the NEXT cycle. Returns B's (now stale) ticket.
fn stale_probe_beside_two_current_probes(cb: &CircuitBreaker) -> ProbeTicket {
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    let (a, a_generation) = cb.admit().expect("A admitted");
    let (b, b_generation) = cb.admit().expect("B admitted");
    assert!(a.is_probe() && b.is_probe(), "A and B are HALF_OPEN probes");
    assert_eq!(a_generation, b_generation, "A and B share one open cycle");
    assert_eq!(cb.half_open_in_flight(), 2);

    // A fails: the breaker reopens, clearing the old cycle's slots.
    cb.settle(a, PROBE_FAILURE);
    assert_eq!(cb.state_name(), "open");
    assert_eq!(cb.half_open_in_flight(), 0);

    // timeout_seconds = 0: the next requests start a new HALF_OPEN cycle.
    let (c, c_generation) = cb.admit().expect("C admitted");
    let (d, _) = cb.admit().expect("D admitted");
    assert!(c.is_probe() && d.is_probe(), "C and D are HALF_OPEN probes");
    assert_ne!(
        c_generation, b_generation,
        "the reopen must start a new open generation"
    );
    assert_ne!(b, c, "B's ticket names a different cycle than C's");
    assert_eq!(cb.half_open_in_flight(), 2);
    b
}

#[test]
fn stale_cycle_neutral_release_cannot_free_a_current_cycle_probe_slot() {
    // #6177: a probe's neutral release must stay bound to the open cycle that
    // admitted it. Old B drops neutrally after C/D were admitted; B's release
    // must not reduce C/D's occupancy, so E is refused.
    let cb = CircuitBreaker::new(two_probe_config(5));
    let b = stale_probe_beside_two_current_probes(&cb);

    cb.settle(b, BreakerOutcome::Neutral);
    assert_eq!(
        cb.half_open_in_flight(),
        2,
        "an old-cycle neutral release must not reduce current-cycle occupancy"
    );
    assert_eq!(cb.state_name(), "half_open");
    assert!(
        cb.can_execute().is_err(),
        "E must not be admitted while current-cycle probes C and D are active"
    );
}

#[test]
fn current_cycle_tickets_release_exactly_their_own_slots() {
    let cb = CircuitBreaker::new(two_probe_config(5));
    cb.record_failure(500, false, false);
    let (c, _) = cb.admit().expect("C admitted");
    let (d, _) = cb.admit().expect("D admitted");
    assert_eq!(cb.half_open_in_flight(), 2);

    // A current-cycle release still frees its own slot.
    cb.settle(c, BreakerOutcome::Neutral);
    assert_eq!(cb.half_open_in_flight(), 1);
    let (refill, _) = cb.admit().expect("freed slot re-admits");
    assert!(
        refill.is_probe(),
        "the slot C released admits the next probe"
    );
    assert_eq!(cb.half_open_in_flight(), 2);

    // Releases at zero are no-ops (underflow protection).
    cb.settle(d, BreakerOutcome::Neutral);
    cb.settle(refill, BreakerOutcome::Neutral);
    cb.settle(refill, BreakerOutcome::Neutral);
    assert_eq!(cb.half_open_in_flight(), 0);
    assert_eq!(cb.state_name(), "half_open");

    // A non-probe ticket never touches the count.
    let (e, _) = cb.admit().expect("E admitted");
    assert!(e.is_probe());
    cb.settle(ProbeTicket::NonProbe, BreakerOutcome::Neutral);
    assert_eq!(cb.half_open_in_flight(), 1);
}

#[test]
fn stale_cycle_success_cannot_free_a_current_slot_or_close_the_later_cycle() {
    // CB-1: the TCP relay end settled a long-lived probe's success with the
    // generation-blind `record_success(true)`. On the pre-ticket breaker the
    // stale success (1) released one of C/D's slots, so E was admitted past
    // `half_open_max_requests`, and (2) counted toward `success_threshold`,
    // closing a cycle B never probed. The ticket drops both effects.
    let cb = CircuitBreaker::new(two_probe_config(1));
    let b = stale_probe_beside_two_current_probes(&cb);

    cb.settle(b, BreakerOutcome::Success);
    assert_eq!(
        cb.state_name(),
        "half_open",
        "a stale probe's success must not close a later cycle it never probed"
    );
    assert_eq!(
        cb.half_open_in_flight(),
        2,
        "a stale probe's success must not free a current-cycle probe slot"
    );
    assert_eq!(cb.success_count(), 0, "the stale success earns no credit");
    assert!(
        cb.can_execute().is_err(),
        "E must not be admitted while current-cycle probes C and D are active"
    );
}

#[test]
fn stale_cycle_failure_cannot_reopen_the_later_cycle() {
    // CB-1, failure side (TCP relay end / setup failures used the blind
    // `record_failure(502, true, true)`): on the pre-ticket breaker a stale
    // probe's failure observed the later HALF_OPEN cycle and reopened it,
    // zeroing C/D's slots and restarting recovery on evidence from a cycle
    // that already ended.
    let cb = CircuitBreaker::new(two_probe_config(5));
    let b = stale_probe_beside_two_current_probes(&cb);
    let generation_before = cb.open_epoch();

    cb.settle(b, PROBE_FAILURE);
    assert_eq!(
        cb.state_name(),
        "half_open",
        "a stale probe's failure must not reopen a later cycle"
    );
    assert_eq!(cb.open_epoch(), generation_before);
    assert_eq!(cb.half_open_in_flight(), 2);

    // A connection-class failure is dropped the same way.
    cb.settle(
        b,
        BreakerOutcome::Failure {
            status_code: 502,
            connection_error: true,
        },
    );
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 2);
}

#[test]
fn stale_probe_outcomes_after_recovery_and_reopen_are_dropped() {
    // A probe straggler that outlives a full recovery (HALF_OPEN -> CLOSED) and
    // a later reopen still belongs to its original cycle: none of its outcomes
    // may free the current probe slot or move the current cycle's health.
    let config = two_probe_config(1);
    for outcome in [
        BreakerOutcome::Neutral,
        BreakerOutcome::Success,
        PROBE_FAILURE,
    ] {
        let cb = CircuitBreaker::new(config.clone());
        cb.record_failure(500, false, false);
        let (straggler, straggler_generation) = cb.admit().expect("straggler");
        let (closer, _) = cb.admit().expect("closer admitted");
        cb.settle(closer, BreakerOutcome::Success);
        assert_eq!(cb.state_name(), "closed");

        let (closed, _) = cb.admit().expect("closed admission");
        assert_eq!(
            closed,
            ProbeTicket::NonProbe,
            "CLOSED admission holds no probe slot"
        );

        cb.record_failure(500, false, false);
        assert_eq!(cb.state_name(), "open");
        let (probe, current_generation) = cb.admit().expect("probe");
        assert!(probe.is_probe());
        assert_ne!(current_generation, straggler_generation);
        assert_eq!(cb.half_open_in_flight(), 1);

        cb.settle(straggler, outcome);
        assert_eq!(
            cb.half_open_in_flight(),
            1,
            "{outcome:?} from a recovered cycle must not free the current probe slot"
        );
        assert_eq!(
            cb.state_name(),
            "half_open",
            "{outcome:?} from a recovered cycle must not move the current cycle"
        );
    }
}

#[test]
fn a_tcp_relay_guard_that_outlives_a_reopen_cannot_over_admit_on_success() {
    // CB-1 through the production TCP shape: the relay end resolves the
    // admitting breaker with `current_breaker` (which only checks instance
    // identity, so it still returns the breaker after a reopen) and settles the
    // guard's taken ticket. Old B's clean relay end must not over-admit.
    let config = two_probe_config(1);
    let cache = CircuitBreakerCache::new();
    let cb = cache.get_or_create("default", "tcp-proxy", None, &config);
    cb.record_failure(502, true, false);

    let admit = || {
        let (admitted_cb, probe_ticket, _) = cache
            .can_execute("default", "tcp-proxy", None, &config)
            .expect("a free probe slot admits");
        assert!(probe_ticket.is_probe());
        HalfOpenProbeGuard::for_admitted_probe(&admitted_cb, probe_ticket)
    };
    let a = admit();
    let b = admit();
    cb.settle(
        a.take_slot(),
        BreakerOutcome::Failure {
            status_code: 502,
            connection_error: true,
        },
    );
    assert_eq!(cb.state_name(), "open");
    let _c = admit();
    let _d = admit();
    assert_eq!(cb.half_open_in_flight(), 2);

    let relay_cb = b
        .current_breaker(&cache, "default", "tcp-proxy", None)
        .expect("the admitting breaker is still the cached instance");
    relay_cb.settle(b.take_slot(), BreakerOutcome::Success);
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 2);
    assert!(
        cache
            .can_execute("default", "tcp-proxy", None, &config)
            .is_err(),
        "a stale relay success must not admit a third probe past the cap of 2"
    );
}

/// A breaker that opens on one failure, needs two successes to close, and
/// admits one HALF_OPEN probe at a time.
fn straggler_config() -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    }
}

#[test]
fn closed_cycle_straggler_success_does_not_advance_half_open() {
    // #7030: in HALF_OPEN only the cycle's own probes decide. A request admitted
    // in an earlier CLOSED cycle (a `NonProbe` ticket) that completes while the
    // breaker is HALF_OPEN is dropped: it neither counts toward
    // `success_threshold` nor returns a slot it never held. (Before #7030 two
    // such successes closed the breaker; PR #1408's F04 pinned that.)
    let cb = CircuitBreaker::new(straggler_config());
    let (straggler, _) = cb.admit().expect("CLOSED admission");
    assert_eq!(straggler, ProbeTicket::NonProbe);
    cb.record_failure(500, false, false);
    let (probe, _) = cb.admit().expect("timeout 0 admits a probe");
    assert!(probe.is_probe());
    assert_eq!(cb.state_name(), "half_open");

    cb.settle(straggler, BreakerOutcome::Success);
    cb.settle(straggler, BreakerOutcome::Success);
    cb.record_success(false);
    assert_eq!(
        cb.state_name(),
        "half_open",
        "a CLOSED-cycle straggler's success must not help close a HALF_OPEN cycle"
    );
    assert_eq!(cb.success_count(), 0, "the straggler earns no credit");
    assert_eq!(cb.half_open_in_flight(), 1, "the probe's slot is untouched");

    // The cycle's own probes still decide it.
    cb.settle(probe, BreakerOutcome::Success);
    assert_eq!(cb.success_count(), 1);
    let (second, _) = cb.admit().expect("the freed slot admits");
    cb.settle(second, BreakerOutcome::Success);
    assert_eq!(cb.state_name(), "closed");
}

#[test]
fn closed_cycle_straggler_failure_does_not_reopen_half_open() {
    // #7030, failure side: a CLOSED-cycle straggler's counted failure that
    // arrives during HALF_OPEN must not reopen the cycle, restart its recovery
    // timeout, or advance the open generation.
    let cb = CircuitBreaker::new(straggler_config());
    let (straggler, _) = cb.admit().expect("CLOSED admission");
    cb.record_failure_at_for_test(500, false, false, 1_000, 1_000);
    let (probe, _) = cb.admit().expect("timeout 0 admits a probe");
    assert!(probe.is_probe());
    let generation = cb.open_epoch();
    let opened_at = cb.last_failure_tick_ms_for_test();

    for outcome in [
        BreakerOutcome::Failure {
            status_code: 500,
            connection_error: false,
        },
        BreakerOutcome::Failure {
            status_code: 502,
            connection_error: true,
        },
    ] {
        cb.settle(straggler, outcome);
        assert_eq!(
            cb.state_name(),
            "half_open",
            "a CLOSED-cycle straggler's {outcome:?} must not reopen HALF_OPEN"
        );
    }
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(
        cb.open_epoch(),
        generation,
        "no reopen advanced the generation"
    );
    assert_eq!(cb.last_failure_tick_ms_for_test(), opened_at);
    assert_eq!(cb.half_open_in_flight(), 1, "the probe's slot is untouched");

    // The cycle's own probe still reopens it.
    cb.settle(
        probe,
        BreakerOutcome::Failure {
            status_code: 500,
            connection_error: false,
        },
    );
    assert_eq!(cb.state_name(), "open");
}

#[test]
fn a_slotless_probe_outcome_still_decides_its_own_cycle() {
    // #7030: a deferred streaming probe releases its slot at header time and
    // records its outcome later. That outcome is the cycle's own probe
    // (`ProbeTicket::SlotlessProbe`), so it still closes or reopens the cycle,
    // while it returns no second slot.
    for (outcome, expected) in [
        (BreakerOutcome::Success, "closed"),
        (
            BreakerOutcome::Failure {
                status_code: 500,
                connection_error: false,
            },
            "open",
        ),
    ] {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            success_threshold: 1,
            ..straggler_config()
        });
        cb.record_failure(500, false, false);
        let (probe, _) = cb.admit().expect("probe");
        cb.settle(probe, BreakerOutcome::Neutral);
        assert_eq!(cb.half_open_in_flight(), 0, "header-time release");
        let (_next, _) = cb.admit().expect("the released slot admits the next probe");
        assert_eq!(cb.half_open_in_flight(), 1);

        let deferred = probe.without_slot();
        assert!(matches!(deferred, ProbeTicket::SlotlessProbe { .. }));
        assert!(!deferred.is_probe(), "a slotless ticket holds no slot");
        cb.settle(deferred, outcome);
        assert_eq!(cb.state_name(), expected, "{outcome:?}");
    }

    // Stale slotless outcomes are dropped like stale probes, and never free a
    // later cycle's slot.
    let cb = CircuitBreaker::new(two_probe_config(1));
    let b = stale_probe_beside_two_current_probes(&cb);
    cb.settle(b.without_slot(), BreakerOutcome::Success);
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 2);
    assert_eq!(ProbeTicket::NonProbe.without_slot(), ProbeTicket::NonProbe);
}

#[test]
fn a_stale_success_increment_is_refused_after_a_reopen_restarts_the_cycle() {
    // #7030 counter residual: a probe of cycle G checks HALF_OPEN(G), then a
    // sibling reopens and (timeout 0) a new HALF_OPEN cycle G+1 starts before
    // the first probe's increment runs. The increment carries G and is refused,
    // so it cannot close G+1 one success early.
    let cb = CircuitBreaker::new(CircuitBreakerConfig {
        half_open_max_requests: 2,
        ..straggler_config()
    });
    cb.record_failure(500, false, false);
    let (_a, checked_generation) = cb.admit().expect("A admitted");
    let (b, _) = cb.admit().expect("B admitted");
    // A's state check observed HALF_OPEN(G) here.

    cb.settle(b, PROBE_FAILURE);
    assert_eq!(cb.state_name(), "open");
    let (c, current_generation) = cb.admit().expect("C opens cycle G+1");
    assert_ne!(current_generation, checked_generation);
    assert_eq!(cb.state_name(), "half_open");

    // A's increment, with the generation its check observed, lands now.
    assert!(
        !cb.count_success_in_cycle_for_test(checked_generation),
        "an increment for a cycle older than the counter's must be refused"
    );
    assert_eq!(cb.success_count(), 0, "no stale credit in cycle G+1");

    // Cycle G+1 still needs its own two successes.
    cb.settle(c, BreakerOutcome::Success);
    assert_eq!(cb.state_name(), "half_open", "one success must not close");
    assert!(cb.count_success_in_cycle_for_test(current_generation));
    assert_eq!(cb.success_count(), 2);
}

#[test]
fn a_stale_failure_increment_is_refused_after_a_reopen_and_recovery() {
    // #7030 counter residual, CLOSED side: a failure checks CLOSED(G), then the
    // breaker opens, recovers, and the recovered CLOSED cycle zeroes the
    // counter for its own generation. The stale increment is refused and does
    // not count toward the new cycle's failure streak.
    let cb = CircuitBreaker::new(CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        ..straggler_config()
    });
    let checked_generation = cb.open_epoch();
    // The failure's state check observed CLOSED(G) here.

    cb.record_failure(500, false, false);
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");
    let (probe, recovered_generation) = cb.admit().expect("probe");
    cb.settle(probe, BreakerOutcome::Success);
    assert_eq!(cb.state_name(), "closed");
    assert_eq!(cb.failure_count(), 0);

    assert!(
        !cb.count_failure_in_cycle_for_test(checked_generation),
        "an increment for a closed cycle older than the counter's must be refused"
    );
    assert_eq!(cb.failure_count(), 0);

    // One genuine failure of the recovered cycle still does not trip it.
    assert!(cb.count_failure_in_cycle_for_test(recovered_generation));
    assert_eq!(cb.failure_count(), 1);
    assert_eq!(cb.state_name(), "closed");
}

#[test]
fn a_stalled_closed_failure_cannot_reopen_a_recovered_cycle() {
    // #7030 review: failure F counts in CLOSED(G), passes its threshold check,
    // and stalls. A sibling opens the breaker (G+1), a probe closes it back to
    // CLOSED(G+1), and that probe stalls between its close CAS and its counter
    // clear, so the counter still holds G's streak. F's CLOSED→OPEN attempt is
    // bound to G and must not open the recovered cycle.
    let cb = CircuitBreaker::new(CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        ..straggler_config()
    });
    let entry_generation = cb.open_epoch();
    assert!(cb.count_failure_in_cycle_for_test(entry_generation));
    assert!(cb.count_failure_in_cycle_for_test(entry_generation));
    // F has counted G's threshold-reaching failure and stalls here.

    // A sibling's failure opens the breaker; a probe recovers it.
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");
    let (probe, recovered_generation) = cb.admit().expect("probe");
    cb.settle(probe, BreakerOutcome::Success);
    assert_eq!(cb.state_name(), "closed");
    assert_ne!(recovered_generation, entry_generation);
    // The recovering probe has not cleared the counter yet: G's streak is
    // still in it.
    cb.stage_failure_count_for_test(entry_generation, 3);

    // F resumes.
    assert!(
        !cb.trip_after_closed_failure_for_test(entry_generation),
        "a failure counted in CLOSED(G) must not open CLOSED(G+1)"
    );
    assert_eq!(cb.state_name(), "closed");
    assert_eq!(cb.open_epoch(), recovered_generation);

    // The recovered cycle's own streak still trips it.
    cb.stage_failure_count_for_test(recovered_generation, 0);
    assert!(
        !cb.trip_after_closed_failure_for_test(recovered_generation),
        "below the threshold nothing opens"
    );
    assert!(cb.count_failure_in_cycle_for_test(recovered_generation));
    assert!(cb.count_failure_in_cycle_for_test(recovered_generation));
    assert!(cb.trip_after_closed_failure_for_test(recovered_generation));
    assert_eq!(cb.state_name(), "open");
}

#[test]
fn test_cache_creates_and_reuses() {
    let cache = CircuitBreakerCache::new();
    let config = default_config();

    let cb1 = cache.get_or_create("ferrum", "proxy-1", None, &config);
    let cb2 = cache.get_or_create("ferrum", "proxy-1", None, &config);

    // Should be the same instance
    assert!(Arc::ptr_eq(&cb1, &cb2));
}

#[test]
fn test_half_open_max_requests_enforced() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 3,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 2,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    // Trip open
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // First call transitions to half-open and admits (slot 1)
    assert!(cb.can_execute().is_ok());
    assert_eq!(cb.state_name(), "half_open");

    // Second call admits (slot 2)
    assert!(cb.can_execute().is_ok());

    // Third call should be rejected — max 2 in-flight
    assert!(cb.can_execute().is_err());
}

#[test]
fn test_half_open_slot_freed_on_success() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 3,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    // Trip open, transition to half-open
    cb.record_failure(500, false, false);
    assert!(cb.can_execute().is_ok()); // slot 1 taken

    // At max — should reject
    assert!(cb.can_execute().is_err());

    // Record success frees a slot (was admitted as half-open probe)
    cb.record_success(true);

    // Now should be able to get a slot again
    assert!(cb.can_execute().is_ok());
}

#[test]
fn test_half_open_concurrent_slots() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 10,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 5,
        trip_on_connection_errors: true,
    };
    let cb = Arc::new(CircuitBreaker::new(config));

    // Trip open
    cb.record_failure(500, false, false);

    // Spawn threads that all try to get a half-open slot
    let mut handles = Vec::new();
    for _ in 0..20 {
        let cb_clone = cb.clone();
        handles.push(std::thread::spawn(move || cb_clone.can_execute().is_ok()));
    }

    let results: Vec<bool> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let admitted = results.iter().filter(|&&r| r).count();

    // Exactly 5 should be admitted (1 CAS winner + 4 from half-open slots)
    assert_eq!(
        admitted, 5,
        "Expected exactly 5 admitted in half-open, got {}",
        admitted
    );
}

#[test]
fn test_concurrent_failure_recording() {
    let config = CircuitBreakerConfig {
        failure_threshold: 50,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = Arc::new(CircuitBreaker::new(config));

    // Spawn threads that all record failures concurrently
    let mut handles = Vec::new();
    for _ in 0..100 {
        let cb_clone = cb.clone();
        handles.push(std::thread::spawn(move || {
            cb_clone.record_failure(500, false, false);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // After 100 failures with threshold 50, circuit must be open
    assert_eq!(cb.state_name(), "open");
}

#[test]
fn test_cache_prune_removes_stale() {
    let cache = CircuitBreakerCache::new();
    let config = default_config();

    cache.get_or_create("ferrum", "proxy-1", None, &config);
    cache.get_or_create("ferrum", "proxy-2", None, &config);
    cache.get_or_create("ferrum", "proxy-3", None, &config);

    cache.prune(&[
        ferrum_edge::config::db_backend::NamespacedResourceId::new("ferrum", "proxy-1"),
        ferrum_edge::config::db_backend::NamespacedResourceId::new("ferrum", "proxy-3"),
    ]);

    // proxy-2 should still exist, proxy-1 and proxy-3 should be gone
    assert!(
        cache
            .can_execute("ferrum", "proxy-2", None, &config)
            .is_ok()
    );
    // Creating proxy-1 again should give a fresh breaker
    let cb = cache.get_or_create("ferrum", "proxy-1", None, &config);
    assert_eq!(cb.state_name(), "closed");
}

#[test]
fn test_cache_replaces_on_config_change() {
    let cache = CircuitBreakerCache::new();
    let config1 = default_config();
    let cb1 = cache.get_or_create("ferrum", "proxy-1", None, &config1);

    // Change the config
    let config2 = CircuitBreakerConfig {
        failure_threshold: 10,
        ..config1
    };
    let cb2 = cache.get_or_create("ferrum", "proxy-1", None, &config2);

    // Should be a different instance
    assert!(!Arc::ptr_eq(&cb1, &cb2));
}

// --- Per-target circuit breaker tests ---

#[test]
fn test_per_target_independent_breakers() {
    let cache = CircuitBreakerCache::new();
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };

    let tk_a = target_key("10.0.0.1", 8080);
    let tk_b = target_key("10.0.0.2", 8080);

    // Trip target A's breaker
    let cb_a = cache.get_or_create("ferrum", "proxy-1", Some(&tk_a), &config);
    cb_a.record_failure(500, false, false);
    cb_a.record_failure(500, false, false);
    assert_eq!(cb_a.state_name(), "open");

    // Target B should still be closed
    let cb_b = cache.get_or_create("ferrum", "proxy-1", Some(&tk_b), &config);
    assert_eq!(cb_b.state_name(), "closed");
    assert!(
        cache
            .can_execute("ferrum", "proxy-1", Some(&tk_b), &config)
            .is_ok()
    );

    // Target A should be rejected
    assert!(
        cache
            .can_execute("ferrum", "proxy-1", Some(&tk_a), &config)
            .is_err()
    );
}

#[test]
fn test_per_target_does_not_share_with_direct_backend() {
    let cache = CircuitBreakerCache::new();
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };

    // Trip breaker for proxy-1 with no target (direct backend)
    let cb_direct = cache.get_or_create("ferrum", "proxy-1", None, &config);
    cb_direct.record_failure(500, false, false);
    cb_direct.record_failure(500, false, false);
    assert_eq!(cb_direct.state_name(), "open");

    // Same proxy with a target key should have its own breaker (closed)
    let tk = target_key("10.0.0.1", 8080);
    let cb_target = cache.get_or_create("ferrum", "proxy-1", Some(&tk), &config);
    assert_eq!(cb_target.state_name(), "closed");
}

#[test]
fn test_interleaved_lookups_resolve_distinct_keys() {
    // Hit-path lookups reuse a thread-local key buffer; interleaving
    // namespaces, proxies, and target/no-target keys on one thread must still
    // resolve each key to its own breaker, and `peek` must agree.
    let cache = CircuitBreakerCache::new();
    let config = default_config();
    let tk = target_key("10.0.0.1", 8080);
    let keys: [(&str, &str, Option<&str>); 4] = [
        ("ferrum", "proxy-1", Some(tk.as_str())),
        ("tenant-b", "proxy-1", Some(tk.as_str())),
        ("ferrum", "proxy-1", None),
        ("ferrum", "proxy-12", Some(tk.as_str())),
    ];
    let created: Vec<_> = keys
        .iter()
        .map(|(ns, id, target)| cache.get_or_create(ns, id, *target, &config))
        .collect();
    for (i, a) in created.iter().enumerate() {
        for b in &created[i + 1..] {
            assert!(!Arc::ptr_eq(a, b));
        }
    }
    for _ in 0..2 {
        for ((ns, id, target), cb) in keys.iter().zip(&created) {
            assert!(Arc::ptr_eq(
                &cache.get_or_create(ns, id, *target, &config),
                cb
            ));
            assert!(Arc::ptr_eq(&cache.peek(ns, id, *target).unwrap(), cb));
        }
    }
    assert!(cache.peek("ferrum", "proxy-2", None).is_none());
}

#[test]
fn test_per_target_same_instance_reuse() {
    let cache = CircuitBreakerCache::new();
    let config = default_config();
    let tk = target_key("backend.local", 443);

    let cb1 = cache.get_or_create("ferrum", "proxy-1", Some(&tk), &config);
    let cb2 = cache.get_or_create("ferrum", "proxy-1", Some(&tk), &config);

    assert!(Arc::ptr_eq(&cb1, &cb2));
}

#[test]
fn test_prune_removes_all_targets_for_proxy() {
    let cache = CircuitBreakerCache::new();
    let config = default_config();

    let tk_a = target_key("10.0.0.1", 8080);
    let tk_b = target_key("10.0.0.2", 8080);

    // Create breakers for proxy-1 (two targets) and proxy-2 (one target)
    cache.get_or_create("ferrum", "proxy-1", Some(&tk_a), &config);
    cache.get_or_create("ferrum", "proxy-1", Some(&tk_b), &config);
    cache.get_or_create("ferrum", "proxy-2", Some(&tk_a), &config);

    // Prune proxy-1 — should remove both target-scoped breakers
    cache.prune(
        &[ferrum_edge::config::db_backend::NamespacedResourceId::new(
            "ferrum", "proxy-1",
        )],
    );

    // proxy-1 targets should be gone (fresh breaker on re-create)
    let cb = cache.get_or_create("ferrum", "proxy-1", Some(&tk_a), &config);
    assert_eq!(cb.state_name(), "closed");

    // proxy-2 target should still exist
    assert!(
        cache
            .can_execute("ferrum", "proxy-2", Some(&tk_a), &config)
            .is_ok()
    );
}

#[test]
fn test_target_key_format() {
    assert_eq!(target_key("10.0.0.1", 8080), "10.0.0.1:8080");
    assert_eq!(
        target_key("backend.example.com", 443),
        "backend.example.com:443"
    );
}

// --- TCP/UDP circuit breaker integration tests ---
//
// These tests verify circuit breaker cache behaviour as it is used in the
// TCP and UDP stream proxies (direct backend and upstream-based paths).

/// TCP/UDP direct backend: CB uses None target key (no upstream_id).
#[test]
fn test_tcp_direct_backend_circuit_breaker_opens() {
    let cache = CircuitBreakerCache::new();
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![502],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };

    // Simulate two backend connect failures (no upstream → None target key).
    let cb = cache.get_or_create("ferrum", "tcp-proxy-1", None, &config);
    cb.record_failure(502, true, false);
    assert!(
        cache
            .can_execute("ferrum", "tcp-proxy-1", None, &config)
            .is_ok()
    ); // Still closed after 1

    cb.record_failure(502, true, false);
    // After threshold, circuit should be open.
    assert_eq!(cb.state_name(), "open");
    assert!(
        cache
            .can_execute("ferrum", "tcp-proxy-1", None, &config)
            .is_err(),
        "Circuit breaker should reject after threshold failures"
    );
}

/// TCP/UDP with upstream: CB uses per-target key (host:port).
#[test]
fn test_tcp_upstream_backend_circuit_breaker_per_target() {
    let cache = CircuitBreakerCache::new();
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![502],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };

    let tk = target_key("backend.internal", 4000);

    // Simulate connection failures on the upstream target.
    let cb = cache.get_or_create("ferrum", "tcp-proxy-2", Some(&tk), &config);
    cb.record_failure(502, true, false);
    cb.record_failure(502, true, false);
    assert_eq!(cb.state_name(), "open");

    // Proxy without this specific target should not be affected.
    assert!(
        cache
            .can_execute("ferrum", "tcp-proxy-2", None, &config)
            .is_ok(),
        "Direct backend breaker should be independent of upstream-scoped breaker"
    );
}

/// Clean TCP connection (bidirectional copy completed) records success.
#[test]
fn test_tcp_successful_connection_records_success() {
    let cache = CircuitBreakerCache::new();
    let config = CircuitBreakerConfig {
        failure_threshold: 3,
        success_threshold: 1,
        timeout_seconds: 0, // immediate half-open
        failure_status_codes: vec![502],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };

    // Trip the breaker open.
    let cb = cache.get_or_create("ferrum", "tcp-proxy-3", None, &config);
    cb.record_failure(502, true, false);
    cb.record_failure(502, true, false);
    cb.record_failure(502, true, false);
    assert_eq!(cb.state_name(), "open");

    // Transition to half-open (timeout = 0).
    assert!(cb.can_execute().is_ok());
    assert_eq!(cb.state_name(), "half_open");

    // Simulate a successful connection: record_success closes it (half-open probe).
    cb.record_success(true);
    assert_eq!(cb.state_name(), "closed");
}

/// UDP session creation failure (socket connect error) records failure.
#[test]
fn test_udp_session_failure_records_failure() {
    let cache = CircuitBreakerCache::new();
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![502],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };

    // Simulate two UDP socket connect failures.
    let cb = cache.get_or_create("ferrum", "udp-proxy-1", None, &config);
    cb.record_failure(502, true, false);
    cb.record_failure(502, true, false);

    assert_eq!(cb.state_name(), "open");
    assert!(
        cache
            .can_execute("ferrum", "udp-proxy-1", None, &config)
            .is_err(),
        "UDP circuit breaker should be open after repeated session creation failures"
    );
}

/// UDP successful session creation records success and stays closed.
#[test]
fn test_udp_successful_session_records_success() {
    let cache = CircuitBreakerCache::new();
    let config = CircuitBreakerConfig {
        failure_threshold: 3,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![502],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };

    let cb = cache.get_or_create("ferrum", "udp-proxy-2", None, &config);
    // One failure, then success — breaker should remain closed.
    cb.record_failure(502, true, false);
    cb.record_success(false);
    cb.record_failure(502, true, false);

    // Only 1 failure after the reset — should remain closed.
    assert_eq!(cb.state_name(), "closed");
}

/// When circuit is open, `can_execute` returns error — proxy should reject
/// the connection before attempting any network I/O.
#[test]
fn test_stream_proxy_rejects_when_circuit_open() {
    let cache = CircuitBreakerCache::new();
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 60,
        failure_status_codes: vec![502],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };

    // Trip the breaker with a single failure.
    let cb = cache.get_or_create("ferrum", "stream-proxy-cb", None, &config);
    cb.record_failure(502, true, false);
    assert_eq!(cb.state_name(), "open");

    // Both TCP and UDP stream proxies call can_execute before opening sockets.
    let result = cache.can_execute("ferrum", "stream-proxy-cb", None, &config);
    assert!(
        result.is_err(),
        "can_execute must return Err when circuit is open"
    );
}

// --- trip_on_connection_errors tests ---

/// Connection errors trip the breaker when trip_on_connection_errors is true (default).
#[test]
fn test_connection_errors_trip_breaker_by_default() {
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500], // Note: 502 is NOT in the list
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    // Connection errors (connection_error=true) should count as failures
    // even though 502 is not in failure_status_codes.
    cb.record_failure(502, true, false);
    cb.record_failure(502, true, false);
    assert_eq!(cb.state_name(), "open");
}

/// Connection errors do NOT trip the breaker when trip_on_connection_errors is false.
#[test]
fn test_connection_errors_ignored_when_disabled() {
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500, 502],
        half_open_max_requests: 1,
        trip_on_connection_errors: false,
    };
    let cb = CircuitBreaker::new(config);

    // Connection errors should be ignored even though 502 is in failure_status_codes.
    cb.record_failure(502, true, false);
    cb.record_failure(502, true, false);
    cb.record_failure(502, true, false);
    assert_eq!(cb.state_name(), "closed");

    // But real HTTP 502 responses (connection_error=false) should still trip it.
    cb.record_failure(502, false, false);
    cb.record_failure(502, false, false);
    assert_eq!(cb.state_name(), "open");
}

/// Real HTTP status code failures still work when trip_on_connection_errors is false.
#[test]
fn test_status_code_failures_work_independently_of_connection_flag() {
    let config = CircuitBreakerConfig {
        failure_threshold: 2,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500, 503],
        half_open_max_requests: 1,
        trip_on_connection_errors: false,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure(500, false, false);
    cb.record_failure(503, false, false);
    assert_eq!(cb.state_name(), "open");
}

/// Connection errors in half-open state reopen the circuit when enabled.
#[test]
fn test_connection_error_reopens_half_open() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    // Trip open with a connection error
    cb.record_failure(502, true, false);
    assert_eq!(cb.state_name(), "open");

    // Transition to half-open
    assert!(cb.can_execute().is_ok());
    assert_eq!(cb.state_name(), "half_open");

    // Connection error during probe should reopen (half-open probe)
    cb.record_failure(502, true, true);
    assert_eq!(cb.state_name(), "open");
}

/// A connection-class failure on a half-open probe (e.g. DNS resolution
/// failure on the TCP passthrough path, which records
/// `record_failure(502, true, probe)` before backend connect) must release
/// the probe slot while reopening, so the next half-open cycle can admit a
/// fresh probe instead of staying wedged on a leaked `half_open_in_flight`.
#[test]
fn test_connection_error_probe_failure_releases_slot_for_next_cycle() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    // Trip open with a connection error (e.g. first DNS failure).
    cb.record_failure(502, true, false);
    assert_eq!(cb.state_name(), "open");

    // Timeout elapsed (timeout_seconds: 0) — admitted as half-open probe.
    assert!(cb.can_execute().unwrap());
    assert_eq!(cb.half_open_in_flight(), 1);

    // Probe fails before reaching the backend (DNS still unresolvable).
    cb.record_failure(502, true, true);
    assert_eq!(cb.state_name(), "open");
    assert_eq!(
        cb.half_open_in_flight(),
        0,
        "tripping connection-error probe failure must release the probe slot"
    );

    // Next half-open cycle must admit a fresh probe — not reject on a
    // leaked in-flight slot.
    assert!(
        cb.can_execute().unwrap(),
        "subsequent half-open cycle should admit a new probe"
    );
}

/// Connection errors in half-open do NOT reopen when disabled.
#[test]
fn test_connection_error_ignored_in_half_open_when_disabled() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 2,
        trip_on_connection_errors: false,
    };
    let cb = CircuitBreaker::new(config);

    // Trip open with a status code failure
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // Transition to half-open
    assert!(cb.can_execute().is_ok());
    assert_eq!(cb.state_name(), "half_open");

    // Connection error during probe should be ignored (trip_on_connection_errors=false)
    cb.record_failure(502, true, true);
    assert_eq!(cb.state_name(), "half_open");

    // But a status code failure should still reopen (half-open probe)
    cb.record_failure(500, false, true);
    assert_eq!(cb.state_name(), "open");
}

/// With trip_on_connection_errors=false, ignored connection errors during
/// half-open probes must release the in-flight slot so later probes can run.
#[test]
fn test_connection_error_ignored_in_half_open_releases_probe_slot() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: false,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    assert!(cb.can_execute().is_ok());
    assert_eq!(cb.state_name(), "half_open");

    cb.record_failure(502, true, true);
    assert_eq!(cb.state_name(), "half_open");

    assert!(
        cb.can_execute().is_ok(),
        "ignored connection error must free half-open probe admission"
    );
}

/// Connection errors with trip_on_connection_errors=false must be neutral —
/// they must NOT reset the accumulated failure count (i.e., not call record_success).
#[test]
fn test_connection_errors_disabled_do_not_reset_failure_count() {
    let config = CircuitBreakerConfig {
        failure_threshold: 3,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: false,
    };
    let cb = CircuitBreaker::new(config);

    // Accumulate 2 real failures
    cb.record_failure(500, false, false);
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "closed"); // threshold is 3

    // A connection error with trip_on_connection_errors=false should be neutral.
    // If it were incorrectly treated as a success, the failure count would reset
    // and the next failure wouldn't trip the breaker.
    cb.record_failure(502, true, false);
    assert_eq!(cb.state_name(), "closed"); // still 2 failures, neutral

    // One more real failure should now trip the breaker (2 + 1 = 3 = threshold)
    cb.record_failure(500, false, false);
    assert_eq!(
        cb.state_name(),
        "open",
        "Ignored connection error must not have reset the failure counter"
    );
}

/// Default config has trip_on_connection_errors = true.
#[test]
fn test_default_config_has_trip_on_connection_errors_true() {
    let config = CircuitBreakerConfig::default();
    assert!(config.trip_on_connection_errors);
}

// --- Cache bounding tests ---

#[test]
fn test_circuit_breaker_cache_max_entries_enforced() {
    let cache = CircuitBreakerCache::with_max_entries(3);
    let config = default_config();

    // Fill to capacity
    cache.get_or_create("ferrum", "proxy1", Some("host1:8080"), &config);
    cache.get_or_create("ferrum", "proxy2", Some("host2:8080"), &config);
    cache.get_or_create("ferrum", "proxy3", Some("host3:8080"), &config);

    // At capacity — new key returns a transient breaker (not cached)
    let _cb = cache.get_or_create("ferrum", "proxy4", Some("host4:8080"), &config);
    assert_eq!(cache.len(), 3); // Still 3, not 4

    // Existing key can still be updated (config change)
    cache.get_or_create("ferrum", "proxy1", Some("host1:8080"), &config);
    assert_eq!(cache.len(), 3);
}

#[test]
fn test_cache_replaces_existing_key_at_capacity_when_config_changes() {
    let cache = CircuitBreakerCache::with_max_entries(1);
    let config1 = default_config();
    let config2 = CircuitBreakerConfig {
        failure_threshold: 10,
        ..default_config()
    };

    let cb1 = cache.get_or_create("ferrum", "proxy1", Some("host1:8080"), &config1);
    cb1.record_failure(500, false, false);
    cb1.record_failure(500, false, false);
    cb1.record_failure(500, false, false);
    assert_eq!(cb1.state_name(), "open");
    assert_eq!(cache.len(), 1);

    let cb2 = cache.get_or_create("ferrum", "proxy1", Some("host1:8080"), &config2);

    assert_eq!(cache.len(), 1);
    assert!(!Arc::ptr_eq(&cb1, &cb2));
    assert_eq!(cb2.state_name(), "closed");
    assert_eq!(cb2.config().failure_threshold, 10);
}

#[test]
fn test_cache_capacity_transient_breakers_do_not_persist_state() {
    let cache = CircuitBreakerCache::with_max_entries(1);
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        ..default_config()
    };

    cache.get_or_create("ferrum", "cached", Some("host1:8080"), &config);
    assert_eq!(cache.len(), 1);

    let transient = cache.get_or_create("ferrum", "overflow", Some("host2:8080"), &config);
    transient.record_failure(500, false, false);
    assert_eq!(transient.state_name(), "open");
    assert_eq!(cache.len(), 1);

    let fresh_transient = cache.get_or_create("ferrum", "overflow", Some("host2:8080"), &config);
    assert_eq!(
        fresh_transient.state_name(),
        "closed",
        "overflow breakers are intentionally transient and must not retain state"
    );
    assert!(!Arc::ptr_eq(&transient, &fresh_transient));
}

#[test]
fn test_circuit_breaker_prune_stale_targets() {
    let cache = CircuitBreakerCache::new();
    let config = default_config();

    cache.get_or_create("ferrum", "proxy1", Some("10.0.0.1:8080"), &config);
    cache.get_or_create("ferrum", "proxy1", Some("10.0.0.2:8080"), &config);
    cache.get_or_create("ferrum", "proxy1", Some("10.0.0.3:8080"), &config);
    // HTTP dispatch mints a target-scoped key for direct backends too.
    cache.get_or_create(
        "ferrum",
        "proxy-direct",
        Some("backend.example:443"),
        &config,
    );
    // UDP/DTLS direct backends still use the proxy-scoped key (no "::").
    cache.get_or_create("ferrum", "proxy-udp-direct", None, &config);

    let mut active = std::collections::HashSet::new();
    active.insert("ferrum|proxy1::10.0.0.1:8080".to_string());
    active.insert("ferrum|proxy-direct::backend.example:443".to_string());
    cache.prune_stale_targets(&active);

    assert!(
        cache
            .peek("ferrum", "proxy1", Some("10.0.0.1:8080"))
            .is_some()
    );
    assert!(
        cache
            .peek("ferrum", "proxy-direct", Some("backend.example:443"))
            .is_some(),
        "dispatch-shaped direct-backend keys must survive when present in active_keys"
    );
    assert!(
        cache.peek("ferrum", "proxy-udp-direct", None).is_some(),
        "proxy-scoped keys without '::' remain managed by prune(), not target prune"
    );
    assert!(
        cache
            .peek("ferrum", "proxy1", Some("10.0.0.2:8080"))
            .is_none(),
        "retired upstream targets must still be reclaimed"
    );
    assert!(
        cache
            .peek("ferrum", "proxy1", Some("10.0.0.3:8080"))
            .is_none()
    );
    assert_eq!(cache.len(), 3);
}

#[test]
fn test_snapshot_includes_direct_and_target_scoped_breakers() {
    let cache = CircuitBreakerCache::new();
    let config = default_config();

    let direct = cache.get_or_create("ferrum", "proxy-direct", None, &config);
    direct.record_failure(500, false, false);

    let target = cache.get_or_create("ferrum", "proxy-target", Some("10.0.0.9:8080"), &config);
    target.record_failure(500, false, false);
    target.record_failure(500, false, false);
    target.record_failure(500, false, false);
    assert_eq!(target.state_name(), "open");

    let snapshot = cache.snapshot();

    assert!(snapshot.iter().any(|(key, state, failures, successes)| {
        key == "ferrum|proxy-direct" && *state == "closed" && *failures == 1 && *successes == 0
    }));
    assert!(snapshot.iter().any(|(key, state, failures, successes)| {
        key == "ferrum|proxy-target::10.0.0.9:8080"
            && *state == "open"
            && *failures == 3
            && *successes == 0
    }));
}

// ─── Timeout Boundary Tests ─────────────────────────────────────────────────

#[test]
fn test_timeout_zero_transitions_immediately_to_half_open() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 0, // Immediate transition
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // With timeout=0, can_execute should immediately transition to half_open
    assert!(cb.can_execute().is_ok());
    assert_eq!(cb.state_name(), "half_open");
}

#[test]
fn test_timeout_does_not_transition_before_elapsed() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 60, // Long timeout
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // Should still be open (60s hasn't elapsed)
    assert!(cb.can_execute().is_err());
    assert_eq!(cb.state_name(), "open");
}

// ─── Target Key Format Tests ────────────────────────────────────────────────

#[test]
fn test_target_key_ipv4() {
    let key = target_key("10.0.0.1", 8080);
    assert_eq!(key, "10.0.0.1:8080");
}

#[test]
fn test_target_key_ipv6() {
    // IPv6 addresses contain colons — verify the key format
    let key = target_key("::1", 8080);
    assert_eq!(key, "::1:8080");
}

#[test]
fn test_target_key_hostname() {
    let key = target_key("backend.example.com", 443);
    assert_eq!(key, "backend.example.com:443");
}

#[test]
fn test_cache_keys_different_proxies_same_target() {
    // Verify that different proxies with the same target get different cache keys
    let cache = CircuitBreakerCache::new();
    let config = default_config();

    let cb_a = cache.get_or_create("ferrum", "proxy-a", Some("10.0.0.1:8080"), &config);
    let cb_b = cache.get_or_create("ferrum", "proxy-b", Some("10.0.0.1:8080"), &config);

    // Trip one breaker
    cb_a.record_failure(500, false, false);
    cb_a.record_failure(500, false, false);
    cb_a.record_failure(500, false, false);
    assert_eq!(cb_a.state_name(), "open");

    // Other proxy's breaker should be unaffected
    assert_eq!(cb_b.state_name(), "closed");
}

// ─── Concurrent record_failure + record_success ─────────────────────────────

#[test]
fn test_concurrent_failure_and_success_recording() {
    use std::sync::Arc;
    use std::thread;

    let config = CircuitBreakerConfig {
        failure_threshold: 100, // High threshold to avoid state change during test
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = Arc::new(CircuitBreaker::new(config));

    let mut handles = vec![];

    // Spawn threads recording failures
    for _ in 0..10 {
        let cb = cb.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..100 {
                cb.record_failure(500, false, false);
            }
        }));
    }

    // Spawn threads recording successes
    for _ in 0..10 {
        let cb = cb.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..100 {
                cb.record_success(false);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // Should not panic or be in an inconsistent state
    let state = cb.state_name();
    assert!(
        state == "closed" || state == "open",
        "State should be valid: {}",
        state
    );
}

// ─── Concurrent Half-Open Probe Failures ────────────────────────────────────

/// Regression test: concurrent half-open probe failures must not corrupt the
/// in-flight counter. Before the fix, `record_failure` in the HALF_OPEN branch
/// would atomically decrement `half_open_in_flight` (correct) but then
/// unconditionally `store(0)`, racing with concurrent decrements from other
/// probe threads and potentially clobbering a value that hadn't been
/// decremented yet. When the breaker later re-entered HALF_OPEN, the counter
/// started from a non-zero residue and fewer than `half_open_max_requests`
/// probes could be admitted. The fix removes the redundant `store(0)`.
///
/// This test uses barriers to force the interleaving that triggers the bug:
///   1. Admit all probe slots so `half_open_in_flight == half_open_max_requests`.
///   2. Fire all probe failures concurrently via a barrier.
///   3. Assert `half_open_in_flight == 0` after all probes drain.
///   4. Transition to HALF_OPEN again and verify the full capacity is claimable.
///
/// Runs 200 iterations to maximise the chance of hitting a harmful interleaving.
#[test]
fn test_concurrent_half_open_probe_failures() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    for _ in 0..200 {
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            success_threshold: 10, // High so successes alone won't close it
            timeout_seconds: 0,    // Immediate half-open transition
            failure_status_codes: vec![500],
            half_open_max_requests: 4,
            trip_on_connection_errors: true,
        };
        let cb = Arc::new(CircuitBreaker::new(config));

        // Trip open
        cb.record_failure(500, false, false);
        assert_eq!(cb.state_name(), "open");

        // Transition to half-open and admit all 4 probe slots
        assert!(cb.can_execute().is_ok()); // slot 1 (CAS winner)
        assert!(cb.can_execute().is_ok()); // slot 2
        assert!(cb.can_execute().is_ok()); // slot 3
        assert!(cb.can_execute().is_ok()); // slot 4
        assert_eq!(cb.state_name(), "half_open");
        assert_eq!(cb.half_open_in_flight(), 4);

        // All 4 slots taken — next should be rejected
        assert!(cb.can_execute().is_err());

        // Fire all 4 probe failures concurrently via a barrier.
        // The barrier ensures all threads call record_failure at roughly the
        // same instant, maximising the window for a store-after-decrement race.
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let cb_clone = cb.clone();
            let barrier_clone = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier_clone.wait();
                cb_clone.record_failure(500, false, true);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // Must be open after all probe failures
        assert_eq!(cb.state_name(), "open");

        // ── Key assertion: the in-flight counter must have drained to 0. ──
        // With the old code (unconditional store(0)), a late store could race
        // with another thread's fetch_sub, leaving the counter at 0 even when
        // that thread's decrement hadn't been applied yet — or conversely,
        // a store(0) could run BEFORE another thread's fetch_sub, causing
        // the counter to wrap around to u32::MAX. Either way, the next
        // half-open cycle would start from a corrupt value.
        assert_eq!(
            cb.half_open_in_flight(),
            0,
            "half_open_in_flight must be 0 after all probes report failure"
        );

        // ── Verify full capacity in the next half-open cycle. ──
        // Transition to half-open again (timeout=0).
        assert!(cb.can_execute().is_ok()); // slot 1 (CAS winner)
        assert_eq!(cb.state_name(), "half_open");

        // Claim the remaining 3 slots — all must succeed if the counter reset
        // correctly. With the old buggy code, residue in the counter would
        // cause some of these to be rejected.
        assert!(cb.can_execute().is_ok()); // slot 2
        assert!(cb.can_execute().is_ok()); // slot 3
        assert!(cb.can_execute().is_ok()); // slot 4
        assert_eq!(cb.half_open_in_flight(), 4);

        // Slot 5 must be rejected — exactly at capacity.
        assert!(
            cb.can_execute().is_err(),
            "Should reject at capacity (half_open_max_requests=4)"
        );
    }
}

/// Verify that a mix of concurrent successes and failures in half-open
/// produces a valid final state (open or closed) without corruption, and
/// that the in-flight counter drains to 0 regardless of outcome.
#[test]
fn test_concurrent_half_open_mixed_success_and_failure() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    for _ in 0..200 {
        let config = CircuitBreakerConfig {
            failure_threshold: 1,
            success_threshold: 3,
            timeout_seconds: 0,
            failure_status_codes: vec![500],
            half_open_max_requests: 4,
            trip_on_connection_errors: true,
        };
        let cb = Arc::new(CircuitBreaker::new(config));

        // Trip open
        cb.record_failure(500, false, false);

        // Admit 4 probes
        for _ in 0..4 {
            assert!(cb.can_execute().is_ok());
        }
        assert_eq!(cb.state_name(), "half_open");
        assert_eq!(cb.half_open_in_flight(), 4);

        // 2 threads record failure, 2 threads record success — concurrently
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();

        for i in 0..4 {
            let cb_clone = cb.clone();
            let barrier_clone = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier_clone.wait();
                if i < 2 {
                    cb_clone.record_failure(500, false, true);
                } else {
                    cb_clone.record_success(true);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // Any failure in half-open reopens the circuit, so it must be open
        // (failures always win over successes in half-open).
        let state = cb.state_name();
        assert!(
            state == "open" || state == "closed",
            "State must be valid after concurrent mixed probes, got: {}",
            state
        );

        // The in-flight counter must be 0 after all probes have reported,
        // regardless of whether the final state is open or closed.
        assert_eq!(
            cb.half_open_in_flight(),
            0,
            "half_open_in_flight must be 0 after all probes drain (state={})",
            state
        );
    }
}

// ─── Cache Capacity Tests ───────────────────────────────────────────────────

#[test]
fn test_cache_max_entries_exceeded_returns_transient_breaker() {
    let cache = CircuitBreakerCache::with_max_entries(2);
    let config = default_config();

    // Fill the cache
    cache.get_or_create("ferrum", "p1", Some("t1"), &config);
    cache.get_or_create("ferrum", "p2", Some("t2"), &config);
    assert_eq!(cache.len(), 2);

    // Third entry should still return a breaker (transient) but not grow cache
    let cb = cache.get_or_create("ferrum", "p3", Some("t3"), &config);
    assert!(
        cb.can_execute().is_ok(),
        "Transient breaker should allow requests"
    );
    assert_eq!(cache.len(), 2, "Cache should not grow beyond max");
}

#[test]
fn test_cache_config_change_replaces_breaker() {
    let cache = CircuitBreakerCache::new();
    let config1 = default_config();
    let config2 = CircuitBreakerConfig {
        failure_threshold: 10, // Different threshold
        ..default_config()
    };

    // Create with config1 (failure_threshold=3) and trip it open
    let cb1 = cache.get_or_create("ferrum", "proxy1", Some("target1"), &config1);
    cb1.record_failure(500, false, false);
    cb1.record_failure(500, false, false);
    cb1.record_failure(500, false, false);
    assert_eq!(
        cb1.state_name(),
        "open",
        "Breaker should be open after 3 failures"
    );

    // Get with config2 — should replace the breaker (config changed)
    let cb2 = cache.get_or_create("ferrum", "proxy1", Some("target1"), &config2);

    // New breaker should be fresh (closed, not open) proving replacement
    assert_eq!(cb2.state_name(), "closed");
    assert!(cb2.can_execute().is_ok());
}

/// Concurrent same-key cold creates must share one `Arc` (no detached breakers).
#[test]
fn test_concurrent_same_key_creation_shares_arc() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    const THREADS: usize = 32;
    let cache = Arc::new(CircuitBreakerCache::with_max_entries(100));
    let config = default_config();
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let cache = Arc::clone(&cache);
        let config = config.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            cache.get_or_create("ferrum", "proxy-shared", Some("host:8080"), &config)
        }));
    }

    let results: Vec<Arc<CircuitBreaker>> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();
    let first = &results[0];
    for cb in &results[1..] {
        assert!(
            Arc::ptr_eq(first, cb),
            "concurrent same-key creates must return the same Arc"
        );
    }
    assert_eq!(cache.len(), 1);
}

/// Failures recorded across concurrent same-key callers must open one shared breaker.
#[test]
fn test_concurrent_same_key_failures_open_shared_breaker() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    const THREADS: usize = 8;
    let cache = Arc::new(CircuitBreakerCache::with_max_entries(100));
    let config = CircuitBreakerConfig {
        failure_threshold: THREADS as u32,
        ..default_config()
    };
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let cache = Arc::clone(&cache);
        let config = config.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let cb = cache.get_or_create("ferrum", "proxy-fail", Some("host:8080"), &config);
            cb.record_failure(500, false, false);
            cb
        }));
    }

    let results: Vec<Arc<CircuitBreaker>> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();
    let first = &results[0];
    for cb in &results[1..] {
        assert!(Arc::ptr_eq(first, cb));
    }
    assert_eq!(first.state_name(), "open");
    assert_eq!(cache.len(), 1);
}

/// Concurrent changed-config replacement must publish one new shared generation.
#[test]
fn test_concurrent_config_replacement_shares_new_generation() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    const THREADS: usize = 32;
    let cache = Arc::new(CircuitBreakerCache::with_max_entries(100));
    let config1 = default_config();
    let config2 = CircuitBreakerConfig {
        failure_threshold: 10,
        ..default_config()
    };

    let old = cache.get_or_create("ferrum", "proxy-replace", Some("host:8080"), &config1);
    old.record_failure(500, false, false);
    assert_eq!(old.state_name(), "closed");

    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let cache = Arc::clone(&cache);
        let config2 = config2.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            cache.get_or_create("ferrum", "proxy-replace", Some("host:8080"), &config2)
        }));
    }

    let results: Vec<Arc<CircuitBreaker>> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();
    let first = &results[0];
    for cb in &results[1..] {
        assert!(
            Arc::ptr_eq(first, cb),
            "concurrent config replacement must converge on one new Arc"
        );
    }
    assert!(!Arc::ptr_eq(&old, first));
    assert_eq!(first.config().failure_threshold, 10);
    assert_eq!(first.state_name(), "closed");
    assert_eq!(cache.len(), 1);
}

/// Concurrent distinct-key cold admits must never exceed `max_entries`.
#[test]
fn test_concurrent_distinct_key_burst_respects_max_entries() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    const MAX_ENTRIES: usize = 8;
    const THREADS: usize = 64;
    let cache = Arc::new(CircuitBreakerCache::with_max_entries(MAX_ENTRIES));
    let config = default_config();
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);
    for i in 0..THREADS {
        let cache = Arc::clone(&cache);
        let config = config.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let proxy = format!("proxy-{i}");
            let target = format!("host-{i}:8080");
            cache.get_or_create("ferrum", &proxy, Some(&target), &config)
        }));
    }

    let _results: Vec<Arc<CircuitBreaker>> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();
    assert!(
        cache.len() <= MAX_ENTRIES,
        "cache length {} exceeded max_entries {}",
        cache.len(),
        MAX_ENTRIES
    );
    assert_eq!(cache.len(), MAX_ENTRIES);
}

/// Full-cache overflow returns a fresh transient breaker that is not retained.
#[test]
fn test_full_cache_overflow_returns_uncached_transient_breaker() {
    let cache = CircuitBreakerCache::with_max_entries(1);
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        ..default_config()
    };

    let cached = cache.get_or_create("ferrum", "cached", Some("host1:8080"), &config);
    assert_eq!(cache.len(), 1);

    let transient = cache.get_or_create("ferrum", "overflow", Some("host2:8080"), &config);
    assert!(!Arc::ptr_eq(&cached, &transient));
    transient.record_failure(500, false, false);
    assert_eq!(transient.state_name(), "open");
    assert_eq!(cache.len(), 1, "overflow must not grow the cache");

    // Documented full-cache behavior: overflow breakers are not cached, so a
    // later call for the same overflow key gets a fresh closed instance.
    let again = cache.get_or_create("ferrum", "overflow", Some("host2:8080"), &config);
    assert!(!Arc::ptr_eq(&transient, &again));
    assert_eq!(again.state_name(), "closed");
    assert_eq!(cache.len(), 1);

    // Existing key remains replaceable at capacity.
    let config2 = CircuitBreakerConfig {
        failure_threshold: 9,
        ..default_config()
    };
    let replaced = cache.get_or_create("ferrum", "cached", Some("host1:8080"), &config2);
    assert!(!Arc::ptr_eq(&cached, &replaced));
    assert_eq!(replaced.config().failure_threshold, 9);
    assert_eq!(cache.len(), 1);
}

// ─── Half-open probe tracking regression tests ─────────────────────────────

/// `can_execute()` returns `Ok(false)` in CLOSED state and `Ok(true)` in HALF_OPEN.
#[test]
fn test_can_execute_returns_half_open_probe_flag() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 2,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    // CLOSED state: not a half-open probe
    assert!(!cb.can_execute().unwrap());

    // Trip open
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // Transition to HALF_OPEN: IS a half-open probe
    assert!(cb.can_execute().unwrap());
    assert_eq!(cb.state_name(), "half_open");

    // Second slot in HALF_OPEN: also a probe
    assert!(cb.can_execute().unwrap());
}

/// Regression: a request admitted in CLOSED state that completes after the
/// breaker transitions to OPEN must NOT decrement `half_open_in_flight`.
/// Before the fix, recording success/failure with `is_half_open_probe=false`
/// in STATE_OPEN would still decrement the counter, causing the next half-open
/// cycle to admit more probes than `half_open_max_requests`.
#[test]
fn test_closed_request_completing_in_open_does_not_decrement_counter() {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);

    // Request A admitted in CLOSED (is_half_open_probe=false)
    let probe_a = cb.can_execute().unwrap();
    assert!(!probe_a);

    // Meanwhile, other requests trip the breaker CLOSED -> OPEN
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // Transition to HALF_OPEN
    let probe_b = cb.can_execute().unwrap();
    assert!(probe_b); // probe B is a half-open probe
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 1);

    // At max — reject
    assert!(cb.can_execute().is_err());

    // Probe B fails, reopening the circuit (correctly decrements)
    cb.record_failure(500, false, true);
    assert_eq!(cb.state_name(), "open");

    // Request A (from CLOSED era) completes with success in OPEN state.
    // Because is_half_open_probe=false, it must NOT decrement the counter.
    cb.record_success(false);

    // The counter should be 0 (from probe B's decrement), not wrapped/negative
    assert_eq!(cb.half_open_in_flight(), 0);

    // Transition to HALF_OPEN again — full capacity should be available
    let probe_c = cb.can_execute().unwrap();
    assert!(probe_c);
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 1);

    // If the bug were present, the counter would have been decremented by
    // request A's record_success, making it u32::MAX (wrapped), and
    // no probes would be admissible.
}

/// Cache-level `can_execute` returns the half-open probe flag alongside the breaker.
#[test]
fn test_cache_can_execute_returns_probe_flag() {
    let cache = CircuitBreakerCache::new();
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };

    // CLOSED: not a probe
    let (cb, ticket, _) = cache.can_execute("ferrum", "p1", None, &config).unwrap();
    assert!(!ticket.is_probe());

    // Trip open
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // HALF_OPEN: IS a probe
    let (_cb2, ticket2, _) = cache.can_execute("ferrum", "p1", None, &config).unwrap();
    assert!(ticket2.is_probe());
}

/// Stress: race `can_execute()` against probe-failure reopens and successes,
/// asserting the half-open in-flight count never exceeds `half_open_max_requests`
/// and the breaker is never wedged.
///
/// This targets the three transition/admission races that fall out of tracking
/// `state` and the probe counter in SEPARATE atomics: over-admission during a
/// reopen (the counter is cleared while the state is still HALF_OPEN),
/// admit-after-reopen (a delayed admission increments the counter after the
/// breaker reopened), and a wedged HALF_OPEN with no admitted request to release
/// a slot. The packed `(state, count)` atomic makes every transition and
/// admission a single CAS, so the bound holds and the breaker always recovers.
///
/// Unlike the sequential-admit tests above, `can_execute()` here runs
/// CONCURRENTLY with the reopen — the only way to exercise those races.
#[test]
fn test_half_open_bound_and_no_wedge_under_admit_reopen_race_stress() {
    use std::sync::atomic::{AtomicBool, AtomicU32};
    use std::thread;

    const MAX: u32 = 4;
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1000, // keep it churning in half-open, rarely closing
        timeout_seconds: 0,      // a reopen is immediately re-admittable
        failure_status_codes: vec![500],
        half_open_max_requests: MAX,
        trip_on_connection_errors: true,
    };
    let cb = Arc::new(CircuitBreaker::new(config));
    cb.record_failure(500, false, false); // trip OPEN

    let stop = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicU32::new(0));

    // Monitor: continuously sample the in-flight count and track the peak. If
    // any admission/transition race over-admits, the peak exceeds MAX.
    let monitor = {
        let cb = cb.clone();
        let stop = stop.clone();
        let peak = peak.clone();
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                peak.fetch_max(cb.half_open_in_flight(), Ordering::Relaxed);
            }
            peak.fetch_max(cb.half_open_in_flight(), Ordering::Relaxed);
        })
    };

    // Workers: hammer the admit → release/reopen cycle so `can_execute()` races
    // concurrent reopens. Every admitted probe is released (via a success or a
    // reopening failure), so no slot is leaked across the run.
    let mut handles = Vec::new();
    for t in 0..8u32 {
        let cb = cb.clone();
        handles.push(thread::spawn(move || {
            for i in 0..20_000u32 {
                // Preserve the probe flag `can_execute()` returns: only a request
                // admitted AS a half-open probe (`Ok(true)`) may complete as one.
                // A CLOSED-state admission (`Ok(false)`) must record as a
                // non-probe — passing `true` there would release a half-open slot
                // the request never held (corrupting the in-flight count) and run
                // a closed-state failure through the probe-reopen path, masking
                // the admission bound this test validates.
                if let Ok(is_probe) = cb.can_execute() {
                    if t.wrapping_add(i) % 3 == 0 {
                        cb.record_failure(500, false, is_probe); // reopen iff a probe
                    } else {
                        cb.record_success(is_probe);
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    monitor.join().unwrap();

    let observed_peak = peak.load(Ordering::Relaxed);
    assert!(
        observed_peak <= MAX,
        "half_open_in_flight peaked at {observed_peak}, exceeding the configured \
         max {MAX} — a transition/admission race over-admitted probes"
    );

    // Every admitted probe was released, so no slot is held now. The breaker
    // must NOT be wedged: a fresh request can still be admitted (OPEN re-admits
    // immediately at timeout=0, HALF_OPEN admits a free slot, CLOSED admits as a
    // non-probe). A wedge would strand it HALF_OPEN at capacity with no holder.
    assert!(
        cb.half_open_in_flight() <= MAX,
        "post-run in_flight {} exceeds max {MAX}",
        cb.half_open_in_flight()
    );
    assert!(
        cb.can_execute().is_ok(),
        "breaker wedged after admit/reopen churn: state={} in_flight={}",
        cb.state_name(),
        cb.half_open_in_flight()
    );
}

/// A half-open probe whose failure arrives only AFTER a sibling has already
/// closed the breaker is processed against the CURRENT closed state: it counts
/// toward the closed-state `failure_threshold` and must NOT reopen the recovered
/// breaker. A probe that observes CLOSED cannot be distinguished from an
/// arbitrarily-stale straggler (one that outlived a full reopen→close cycle)
/// without per-probe half-open generation tracking, so reopening here would let
/// a long-hung straggler trip a breaker that has since recovered. The
/// reopen-on-any-probe-failure rule still applies WHILE the breaker is HALF_OPEN
/// (exercised by the admit/reopen stress test above).
#[test]
fn half_open_probe_failure_after_recovery_counts_toward_threshold_not_reopen() {
    let config = CircuitBreakerConfig {
        failure_threshold: 3, // > 1 so a single counted failure does not trip
        success_threshold: 1, // one success closes the breaker
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 2, // admit two probes so one can straggle
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);
    for _ in 0..3 {
        cb.record_failure(500, false, false);
    }
    assert_eq!(cb.state_name(), "open");

    // Admit two half-open probes.
    assert!(cb.can_execute().unwrap());
    assert!(cb.can_execute().unwrap());
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 2);

    // One probe succeeds and closes the breaker (success_threshold = 1) while the
    // other is still nominally "in flight".
    cb.record_success(true);
    assert_eq!(
        cb.state_name(),
        "closed",
        "the sibling success must recover the breaker"
    );

    // The straggler now fails, observing the breaker already CLOSED. It must be
    // counted as a single closed-state failure (1 < threshold 3) and must NOT
    // reopen the recovered breaker, nor leak its slot.
    cb.record_failure(500, false, true);
    assert_eq!(
        cb.state_name(),
        "closed",
        "a probe failure arriving after recovery must not reopen the breaker"
    );
    assert_eq!(
        cb.failure_count(),
        1,
        "the straggler failure is counted toward the closed-state threshold, not dropped"
    );
    assert_eq!(
        cb.half_open_in_flight(),
        0,
        "the straggler must not leak a slot"
    );

    // Two more closed-state failures reach the threshold and trip normally,
    // confirming the straggler genuinely counted rather than being special-cased.
    cb.record_failure(500, false, false);
    cb.record_failure(500, false, false);
    assert_eq!(
        cb.state_name(),
        "open",
        "the threshold is reached via the counted failures"
    );
}

#[test]
fn open_epoch_is_visible_to_a_probe_admitted_immediately_after_open() {
    // #1649 R5 finding 2: the open generation must be published BEFORE OPEN
    // becomes observable, so a request that observes OPEN and immediately
    // re-enters HALF_OPEN (possible because `timeout_seconds == 0`) captures the
    // NEW generation — never the pre-open value. A deferred streaming outcome
    // compares the captured generation at completion, so capturing the stale
    // generation would wrongly neutralize a valid probe and the breaker could
    // never heal/reopen. This single-threaded test asserts the observable
    // invariant the ordering fix guarantees.
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 0, // OPEN is immediately re-admissible as HALF_OPEN
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);
    assert_eq!(cb.open_epoch(), 0, "fresh breaker starts at generation 0");

    // CLOSED -> OPEN advances the generation.
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");
    let gen_after_open = cb.open_epoch();
    assert_eq!(gen_after_open, 1, "opening advances the generation");

    // A probe admitted immediately after open observes the NEW generation — the
    // increment is published with (not after) the OPEN/HALF_OPEN transition.
    assert!(
        cb.can_execute().unwrap(),
        "timeout=0 admits a probe at once"
    );
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(
        cb.open_epoch(),
        gen_after_open,
        "HALF_OPEN admission does not change the generation (same open cycle)"
    );

    // Reopening (a probe fails in HALF_OPEN) advances the generation again.
    cb.record_failure(500, false, true);
    assert_eq!(cb.state_name(), "open");
    assert_eq!(
        cb.open_epoch(),
        gen_after_open + 1,
        "reopening after a probe failure advances the generation"
    );
}

#[test]
fn peek_is_read_only_and_does_not_create_or_resurrect() {
    // #1649 R8: the deferred stale check must inspect the cached breaker WITHOUT
    // mutating the cache. `peek` returns None for an absent key (never inserting),
    // and after a config reload it returns the CURRENT cached breaker — so the
    // stale check can never write a request-scoped (old-config) breaker back in.
    let cache = CircuitBreakerCache::new();
    let cfg_a = default_config();
    let tk = target_key("10.0.0.1", 8080);

    // Absent key: peek returns None and must NOT create an entry.
    assert!(cache.peek("ferrum", "proxy-x", Some(&tk)).is_none());
    assert_eq!(cache.len(), 0, "peek must not insert a breaker");

    // After a real admission the breaker is cached and peek observes it.
    let _ = cache.can_execute("ferrum", "proxy-x", Some(&tk), &cfg_a);
    assert_eq!(cache.len(), 1);
    assert_eq!(
        cache
            .peek("ferrum", "proxy-x", Some(&tk))
            .expect("breaker is cached")
            .config()
            .failure_threshold,
        cfg_a.failure_threshold,
        "peek observes the cached breaker's config"
    );

    // A config reload replaces the cached breaker; peek returns the NEW one, and
    // the cache still holds exactly one entry (no resurrection of the old config).
    let cfg_b = CircuitBreakerConfig {
        failure_threshold: cfg_a.failure_threshold + 5,
        ..default_config()
    };
    let _new = cache.get_or_create("ferrum", "proxy-x", Some(&tk), &cfg_b);
    assert_eq!(cache.len(), 1, "reload replaces in place");
    let peeked_b = cache
        .peek("ferrum", "proxy-x", Some(&tk))
        .expect("new breaker is cached");
    assert_eq!(
        peeked_b.config().failure_threshold,
        cfg_b.failure_threshold,
        "peek returns the current (reloaded) config, never resurrecting the old one"
    );
}

#[test]
fn open_generation_is_preserved_across_non_open_transitions() {
    // #1649 R7: the generation is packed into the same atomic as state+count and
    // must be PRESERVED by every non-open transition (probe admission, slot
    // release, recovery/close) and advanced ONLY by opens. A packing bug that
    // dropped or mutated the generation on a slot release or a close would silently
    // break the deferred-streaming stale check. Drive a full open → probe →
    // recover → re-trip cycle and assert the generation only moves on opens.
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 2, // two probes recover -> exercises slot churn + close
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 2,
        trip_on_connection_errors: true,
    };
    let cb = CircuitBreaker::new(config);
    assert_eq!(cb.open_epoch(), 0);

    cb.record_failure(500, false, false); // CLOSED -> OPEN, gen 1
    assert_eq!(cb.state_name(), "open");
    assert_eq!(cb.open_epoch(), 1);

    // Admit two probes (slot acquisitions) — generation preserved.
    assert!(cb.can_execute().unwrap());
    assert!(cb.can_execute().unwrap());
    assert_eq!(cb.half_open_in_flight(), 2);
    assert_eq!(cb.open_epoch(), 1, "admission preserves the generation");

    // Two successes release slots and close the breaker (recovery) — generation
    // preserved (a close is not a new open cycle).
    cb.record_success(true);
    cb.record_success(true);
    assert_eq!(cb.state_name(), "closed");
    assert_eq!(cb.half_open_in_flight(), 0);
    assert_eq!(
        cb.open_epoch(),
        1,
        "recovery/close and slot releases preserve the generation"
    );

    // Re-trip: a brand-new open cycle advances the generation again.
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");
    assert_eq!(cb.open_epoch(), 2, "a fresh open advances the generation");
}

#[test]
fn can_execute_returns_the_admitted_generation() {
    // #1649 R6 finding 3: the admission epoch must reflect the generation the
    // request is admitted under. A CLOSED admission captures the last open
    // generation; a HALF_OPEN probe captures the generation it is probing. (The
    // value comes from the admitting atomic operation itself, so it is never NEWER
    // than the admission generation and a concurrent open can only neutralize —
    // never wrongly heal — a deferred outcome; that race is not reproducible
    // single-threaded, but the per-state values are asserted here.)
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let cache = CircuitBreakerCache::new();
    let proxy_id = "epoch-proxy";
    let tk = target_key("10.0.0.1", 8080);

    // CLOSED admission captures generation 0 and is not a probe.
    let (_cb, is_probe, epoch) = cache
        .can_execute("ferrum", proxy_id, Some(&tk), &config)
        .expect("closed admits");
    assert!(
        !is_probe.is_probe(),
        "closed-state admission is not a half-open probe"
    );
    assert_eq!(epoch, 0, "closed admission captures the current generation");

    // Trip the breaker (generation -> 1).
    let (cb, _, _) = cache
        .can_execute("ferrum", proxy_id, Some(&tk), &config)
        .expect("still closed");
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");

    // The next admission (timeout=0) is a HALF_OPEN probe and captures generation 1
    // — the cycle it is probing — not the pre-trip generation 0.
    let (_cb, is_probe, epoch) = cache
        .can_execute("ferrum", proxy_id, Some(&tk), &config)
        .expect("half-open admits a probe");
    assert!(
        is_probe.is_probe(),
        "open+timeout=0 admits a half-open probe"
    );
    assert_eq!(
        epoch, 1,
        "the probe captures the generation it is probing, not the pre-open value"
    );
}

fn trip_open(cache: &CircuitBreakerCache, namespace: &str, proxy_id: &str, target: Option<&str>) {
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        timeout_seconds: 60,
        ..default_config()
    };
    let cb = cache.get_or_create(namespace, proxy_id, target, &config);
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");
}

fn assert_open(cache: &CircuitBreakerCache, namespace: &str, proxy_id: &str, target: Option<&str>) {
    let cb = cache
        .peek(namespace, proxy_id, target)
        .unwrap_or_else(|| panic!("breaker {namespace}|{proxy_id} {target:?} must survive prune"));
    assert_eq!(
        cb.state_name(),
        "open",
        "breaker {namespace}|{proxy_id} {target:?} must remain open"
    );
}

/// An unrelated config delta must not reclaim live breakers for (a) static
/// upstream targets, (b) HTTP direct-backend host:port keys, or (c) live
/// service-discovery IPs that are not in the authored `upstream.targets`.
/// Retired targets still have to disappear (#4159).
#[tokio::test]
async fn apply_incremental_preserves_live_breaker_state_for_all_target_kinds() {
    let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
        "version": "1",
        "plugin_configs": [],
        "proxies": [
            {
                "id": "proxy-direct",
                "listen_path": "/direct",
                "backend_scheme": "http",
                "backend_host": "payments.internal",
                "backend_port": 8443,
                "circuit_breaker": { "failure_threshold": 1, "timeout_seconds": 60 }
            },
            {
                "id": "proxy-upstream",
                "listen_path": "/upstream",
                "backend_scheme": "http",
                "backend_host": "unused.local",
                "backend_port": 1,
                "upstream_id": "static-up",
                "circuit_breaker": { "failure_threshold": 1, "timeout_seconds": 60 }
            },
            {
                "id": "proxy-sd",
                "listen_path": "/sd",
                "backend_scheme": "http",
                "backend_host": "unused.local",
                "backend_port": 1,
                "upstream_id": "sd-up",
                "circuit_breaker": { "failure_threshold": 1, "timeout_seconds": 60 }
            },
            {
                "id": "proxy-unrelated",
                "listen_path": "/other",
                "backend_scheme": "http",
                "backend_host": "other.internal",
                "backend_port": 80
            }
        ],
        "upstreams": [
            {
                "id": "static-up",
                "targets": [{ "host": "10.0.0.1", "port": 8080 }]
            },
            {
                "id": "sd-up",
                "targets": [{ "host": "10.0.0.50", "port": 8080 }]
            }
        ]
    }))
    .expect("fixture config");
    config.normalize_fields();

    let dns_cache = ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default());
    let (state, _) = ProxyState::new(
        config,
        dns_cache,
        ferrum_edge::config::env_config::EnvConfig::default(),
        None,
        None,
    )
    .expect("test proxy state should build");

    let discovered: UpstreamTarget = serde_json::from_value(serde_json::json!({
        "host": "10.9.9.9",
        "port": 8080
    }))
    .expect("discovered target");
    state.load_balancer_cache.update_targets(
        "ferrum",
        "sd-up",
        vec![discovered],
        LoadBalancerAlgorithm::default(),
        None,
    );
    state
        .request_epoch
        .republish_from_runtime_parts_for_test(
            (*state.config.load_full()).clone(),
            &state.plugin_cache,
            &state.consumer_index,
            &state.load_balancer_cache,
        )
        .expect("publish live discovery targets into the request epoch");

    let ns = "ferrum";
    trip_open(
        &state.circuit_breaker_cache,
        ns,
        "proxy-direct",
        Some("payments.internal:8443"),
    );
    trip_open(
        &state.circuit_breaker_cache,
        ns,
        "proxy-upstream",
        Some("10.0.0.1:8080"),
    );
    trip_open(
        &state.circuit_breaker_cache,
        ns,
        "proxy-sd",
        Some("10.9.9.9:8080"),
    );
    trip_open(
        &state.circuit_breaker_cache,
        ns,
        "proxy-sd",
        Some("10.0.0.50:8080"),
    );
    trip_open(
        &state.circuit_breaker_cache,
        ns,
        "proxy-upstream",
        Some("10.0.0.99:8080"),
    );

    let mut unrelated = state
        .config
        .load_full()
        .proxies
        .iter()
        .find(|proxy| proxy.id == "proxy-unrelated")
        .cloned()
        .expect("unrelated proxy");
    unrelated.backend_host = "other-v2.internal".to_string();
    unrelated.updated_at = unrelated
        .updated_at
        .checked_add(::time::SignedDuration::seconds(1))
        .unwrap();

    let outcome = state
        .apply_incremental(IncrementalResult {
            added_or_modified_proxies: vec![unrelated],
            removed_proxy_ids: vec![],
            added_or_modified_consumers: vec![],
            removed_consumer_ids: vec![],
            added_or_modified_plugin_configs: vec![],
            removed_plugin_config_ids: vec![],
            added_or_modified_upstreams: vec![],
            removed_upstream_ids: vec![],
            sequence_cursor: 0,
            poll_timestamp: UtcTimestamp::now(),
        })
        .await;
    assert_eq!(outcome, ConfigApplyOutcome::Applied);

    assert_open(
        &state.circuit_breaker_cache,
        ns,
        "proxy-direct",
        Some("payments.internal:8443"),
    );
    assert_open(
        &state.circuit_breaker_cache,
        ns,
        "proxy-upstream",
        Some("10.0.0.1:8080"),
    );
    assert_open(
        &state.circuit_breaker_cache,
        ns,
        "proxy-sd",
        Some("10.9.9.9:8080"),
    );
    assert!(
        state
            .circuit_breaker_cache
            .peek(ns, "proxy-sd", Some("10.0.0.50:8080"))
            .is_none(),
        "authored SD placeholder that is not in the live LB set must be reclaimed"
    );
    assert!(
        state
            .circuit_breaker_cache
            .peek(ns, "proxy-upstream", Some("10.0.0.99:8080"))
            .is_none(),
        "retired upstream IPs must still be reclaimed on a config delta"
    );
}

fn sd_target(host: &str, port: u16) -> UpstreamTarget {
    serde_json::from_value(serde_json::json!({ "host": host, "port": port }))
        .expect("upstream target fixture")
}

/// Issue #4516 regression guard, and the #4159 over-prune guard in one test:
/// a scoped prune reclaims only the named proxy's retired targets, and leaves
/// every other proxy — including a proxy in another namespace that shares the
/// exact same `host:port` — untouched.
#[test]
fn scoped_target_prune_reclaims_only_the_named_proxys_retired_targets() {
    let cache = CircuitBreakerCache::new();
    let config = default_config();

    // Same target host:port in two namespaces, plus a second proxy in `a`.
    cache.get_or_create("a", "proxy1", Some("10.0.0.1:8080"), &config);
    cache.get_or_create("a", "proxy1", Some("10.0.0.2:8080"), &config);
    cache.get_or_create("b", "proxy1", Some("10.0.0.1:8080"), &config);
    cache.get_or_create("a", "proxy2", Some("10.0.0.1:8080"), &config);
    // Proxy-scoped UDP/DTLS key (no "::") for the pruned proxy itself.
    cache.get_or_create("a", "proxy1", None, &config);
    assert_eq!(cache.len(), 5);

    // `a|proxy1` now serves only 10.0.0.2:8080.
    cache.prune_stale_targets_for_proxies(
        "a",
        &HashSet::from(["proxy1"]),
        &[sd_target("10.0.0.2", 8080)],
    );

    assert!(
        cache.peek("a", "proxy1", Some("10.0.0.2:8080")).is_some(),
        "a live target for the pruned proxy must survive"
    );
    assert!(
        cache.peek("a", "proxy1", Some("10.0.0.1:8080")).is_none(),
        "a retired target for the pruned proxy must be reclaimed"
    );
    assert!(
        cache.peek("b", "proxy1", Some("10.0.0.1:8080")).is_some(),
        "the same host:port in another namespace must not be pruned (#4159)"
    );
    assert!(
        cache.peek("a", "proxy2", Some("10.0.0.1:8080")).is_some(),
        "another proxy in the same namespace must not be pruned (#4159)"
    );
    assert!(
        cache.peek("a", "proxy1", None).is_some(),
        "proxy-scoped keys without '::' stay managed by prune()"
    );
    assert_eq!(
        cache.len(),
        4,
        "exactly one admission slot must be released"
    );
}

/// Issue #8284: one pass prunes every proxy attached to the upstream, exactly
/// as one pass per proxy did, and leaves survivors as the same breaker.
#[test]
fn one_target_prune_covers_every_attached_proxy() {
    let cache = CircuitBreakerCache::new();
    let config = default_config();
    let live = [sd_target("10.0.0.2", 8080), sd_target("fd00::2", 8080)];

    let mut survivors = Vec::new();
    for proxy in ["proxy1", "proxy2"] {
        for target in ["10.0.0.2:8080", "fd00::2:8080"] {
            let breaker = cache.get_or_create("a", proxy, Some(target), &config);
            survivors.push(("a", proxy, Some(target), breaker));
        }
        for target in ["10.0.0.1:8080", "fd00::1:8080", "10.0.0.2:9090"] {
            cache.get_or_create("a", proxy, Some(target), &config);
        }
        let breaker = cache.get_or_create("a", proxy, None, &config);
        survivors.push(("a", proxy, None, breaker));
    }
    // Outside the scope: an unattached proxy, ids that extend or prefix an
    // attached one, and the same id in namespaces that share a prefix.
    for (namespace, proxy) in [
        ("a", "proxy3"),
        ("a", "proxy"),
        ("a", "proxy1-canary"),
        ("b", "proxy1"),
        ("a-b", "proxy1"),
    ] {
        let target = Some("10.0.0.1:8080");
        let breaker = cache.get_or_create(namespace, proxy, target, &config);
        survivors.push((namespace, proxy, target, breaker));
    }
    assert_eq!(cache.len(), survivors.len() + 6);

    // No attached proxy: nothing is in scope.
    cache.prune_stale_targets_for_proxies("a", &HashSet::new(), &live);
    assert_eq!(cache.len(), survivors.len() + 6);

    let attached = HashSet::from(["proxy1", "proxy2"]);
    // The second pass finds nothing more to release.
    for _ in 0..2 {
        cache.prune_stale_targets_for_proxies("a", &attached, &live);
        assert_eq!(
            cache.len(),
            survivors.len(),
            "each retired target releases exactly one admission slot"
        );
    }
    for (namespace, proxy, target, breaker) in &survivors {
        let kept = cache
            .peek(namespace, proxy, *target)
            .unwrap_or_else(|| panic!("{namespace}/{proxy} {target:?} must survive"));
        assert!(
            Arc::ptr_eq(&kept, breaker),
            "{namespace}/{proxy} {target:?} must keep its breaker state"
        );
    }
}

/// Once the cache is full, `get_or_create` hands out transient (uncached)
/// breakers and increments the refusal counter. After a scoped prune retires
/// the dead targets, a newly discovered live target is admitted again and its
/// breaker is stateful across calls (issue #4516).
#[test]
fn ceiling_refusals_are_counted_and_a_scoped_prune_restores_admission() {
    let cache = CircuitBreakerCache::with_max_entries(4);
    let config = default_config();

    for octet in 1..=4u8 {
        cache.get_or_create(
            "ferrum",
            "proxy1",
            Some(&target_key(&format!("10.0.0.{octet}"), 8080)),
            &config,
        );
    }
    assert_eq!(cache.len(), 4);
    assert_eq!(cache.admission_refused_total(), 0);

    // A newly discovered pod at the ceiling: refused, transient, stateless.
    let transient = cache.get_or_create("ferrum", "proxy1", Some("10.0.0.5:8080"), &config);
    assert_eq!(cache.admission_refused_total(), 1);
    assert!(
        cache
            .peek("ferrum", "proxy1", Some("10.0.0.5:8080"))
            .is_none(),
        "a refused key must not be cached"
    );
    transient.record_failure(500, false, false);
    transient.record_failure(500, false, false);
    transient.record_failure(500, false, false);
    let second_transient = cache.get_or_create("ferrum", "proxy1", Some("10.0.0.5:8080"), &config);
    assert_eq!(cache.admission_refused_total(), 2);
    assert_eq!(
        second_transient.state_name(),
        "closed",
        "a transient breaker accumulates no failures, so it can never open"
    );

    // Service discovery retires the four dead pods and publishes the new one.
    cache.prune_stale_targets_for_proxies(
        "ferrum",
        &HashSet::from(["proxy1"]),
        &[sd_target("10.0.0.5", 8080)],
    );
    assert_eq!(cache.len(), 0);

    let admitted = cache.get_or_create("ferrum", "proxy1", Some("10.0.0.5:8080"), &config);
    assert_eq!(
        cache.admission_refused_total(),
        2,
        "admission after the prune must not count as a refusal"
    );
    assert!(
        cache
            .peek("ferrum", "proxy1", Some("10.0.0.5:8080"))
            .is_some(),
        "the live target must now receive a cached breaker"
    );
    let same = cache.get_or_create("ferrum", "proxy1", Some("10.0.0.5:8080"), &config);
    assert!(
        Arc::ptr_eq(&admitted, &same),
        "the admitted breaker must be shared, not re-created per request"
    );
    admitted.record_failure(500, false, false);
    admitted.record_failure(500, false, false);
    admitted.record_failure(500, false, false);
    assert_eq!(
        cache
            .peek("ferrum", "proxy1", Some("10.0.0.5:8080"))
            .expect("cached breaker")
            .state_name(),
        "open",
        "a cached breaker accumulates failures and opens"
    );
}

/// Counts WARN events emitted by the circuit breaker module.
struct CircuitBreakerWarnCounter(Arc<AtomicUsize>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CircuitBreakerWarnCounter {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let metadata = event.metadata();
        if *metadata.level() == tracing::Level::WARN
            && metadata.target() == "ferrum_edge::circuit_breaker"
        {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A fixed overflow target refused at request rate must not warn per request:
/// the at-capacity warning is coalesced while the refusal metric stays exact
/// (issue #5787). Cached hits keep their shared breaker.
#[test]
fn ceiling_refusal_warning_is_rate_limited_but_metric_is_exact() {
    use tracing_subscriber::layer::SubscriberExt;

    const REFUSALS: u64 = 1_000;
    let cache = CircuitBreakerCache::with_max_entries(1);
    let config = default_config();
    let warnings = Arc::new(AtomicUsize::new(0));
    let subscriber =
        tracing_subscriber::registry().with(CircuitBreakerWarnCounter(Arc::clone(&warnings)));

    crate::diagnostic_test_interest::ensure_interest_floor();
    tracing::subscriber::with_default(subscriber, || {
        let cached = cache.get_or_create("audit", "p", Some("backend-a:80"), &config);
        for _ in 0..REFUSALS {
            cache.get_or_create("audit", "p", Some("backend-b:80"), &config);
        }
        let hit = cache.get_or_create("audit", "p", Some("backend-a:80"), &config);
        assert!(
            Arc::ptr_eq(&cached, &hit),
            "cached hits must keep returning the shared breaker"
        );
    });

    assert_eq!(cache.len(), 1);
    assert_eq!(
        cache.admission_refused_total(),
        REFUSALS,
        "every refused admission must be counted"
    );
    let emitted = warnings.load(Ordering::Relaxed);
    assert!(emitted >= 1, "the first refusal must still warn");
    // One emit per 1s window; the loop completes far inside a couple of windows.
    assert!(
        emitted <= 2,
        "refusal warnings must be rate-limited, got {emitted} for {REFUSALS} refusals"
    );
}

// ===========================================================================
// HALF_OPEN probe-slot ownership (GHSA-4cq4-3f3f-mq76)
//
// A request admitted as the breaker's single HALF_OPEN probe used to signal
// ownership of that slot with a bare `bool` threaded through every explicit
// `record_*` call site. None of those sites run when the client disconnects
// mid-probe — the transport drops the whole service future — so the packed
// state stayed `(HALF_OPEN, count = 1)`. There is no timer out of HALF_OPEN, so
// from that moment the gateway shed every later request to the backend.
//
// `HalfOpenProbeGuard` owns the slot instead, and these pin its four settle
// paths: an explicit outcome, a gateway-side NEUTRAL refusal, a rotated retry
// target, and `Drop`.
// ===========================================================================

fn probe_slot_breaker_config() -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        // Zero recovery delay: `can_execute` admits the HALF_OPEN probe on the
        // very next call, with no sleep and no wall-clock dependency.
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    }
}

/// An OPEN breaker with exactly one HALF_OPEN probe admitted, plus the guard
/// that owns that probe's slot.
fn breaker_with_admitted_probe() -> (Arc<CircuitBreaker>, HalfOpenProbeGuard) {
    let cb = Arc::new(CircuitBreaker::new(probe_slot_breaker_config()));
    cb.record_failure(500, false, false);
    assert_eq!(cb.state_name(), "open");
    let (probe_ticket, _) = cb.admit().expect("timeout 0 admits a probe");
    assert!(
        probe_ticket.is_probe(),
        "the admission must claim the probe slot"
    );
    assert_eq!(cb.half_open_in_flight(), 1);
    assert!(
        cb.can_execute().is_err(),
        "the single probe slot must be occupied"
    );
    let guard = HalfOpenProbeGuard::for_admitted_probe(&cb, probe_ticket);
    (cb, guard)
}

#[test]
fn dropping_the_probe_guard_releases_the_slot_without_moving_breaker_health() {
    let (cb, guard) = breaker_with_admitted_probe();

    // The reported defect: the client disconnects mid-probe and the dispatch
    // future is dropped without any `record_*` running.
    drop(guard);

    assert_eq!(
        cb.half_open_in_flight(),
        0,
        "a dropped probe must return its slot"
    );
    assert_eq!(
        cb.state_name(),
        "half_open",
        "a client disconnect is neither a backend success nor a backend failure"
    );
    assert!(
        cb.can_execute().is_ok(),
        "the next probe must be admitted instead of the breaker wedging OPEN forever"
    );
}

#[test]
fn dropping_the_udp_cache_probe_guard_releases_the_admitted_breaker_slot() {
    let cache = CircuitBreakerCache::new();
    let config = probe_slot_breaker_config();
    let target = target_key("udp-backend.internal", 5353);

    // Both UDP frontend paths admit through the cache, using a proxy-wide
    // breaker for a direct backend and a target-scoped breaker for an upstream.
    for target in [None, Some(target.as_str())] {
        let cb = cache.get_or_create("default", "udp-proxy", target, &config);
        cb.record_failure(502, true, false);
        assert_eq!(cb.state_name(), "open");
        let (admitted_cb, probe_ticket, _) = cache
            .can_execute("default", "udp-proxy", target, &config)
            .expect("timeout 0 admits the UDP setup probe");
        assert!(Arc::ptr_eq(&cb, &admitted_cb));
        assert!(probe_ticket.is_probe());
        let cb_probe = HalfOpenProbeGuard::for_admitted_probe(&admitted_cb, probe_ticket);
        assert_eq!(cb.half_open_in_flight(), 1);
        assert!(
            cache
                .can_execute("default", "udp-proxy", target, &config)
                .is_err()
        );

        // DNS/connect cancellation or an early setup error records no outcome.
        drop(cb_probe);
        assert_eq!(cb.half_open_in_flight(), 0);
        assert_eq!(cb.state_name(), "half_open");

        let (next_cb, probe_ticket, _) = cache
            .can_execute("default", "udp-proxy", target, &config)
            .expect("dropping UDP setup must allow the next probe");
        assert!(Arc::ptr_eq(&cb, &next_cb));
        assert!(probe_ticket.is_probe());
        let next_probe = HalfOpenProbeGuard::for_admitted_probe(&next_cb, probe_ticket);
        next_cb.settle(next_probe.take_slot(), BreakerOutcome::Success);
        assert_eq!(cb.half_open_in_flight(), 0);
        assert_eq!(cb.state_name(), "closed");
    }
}

#[test]
fn dropping_the_tcp_cache_probe_future_releases_the_admitted_breaker_slot() {
    let config = probe_slot_breaker_config();
    let target = target_key("tcp-backend.internal", 5432);
    let retry_target = target_key("tcp-retry.internal", 5432);

    // Both TCP paths keep the guard in their connection future, for direct
    // backends and upstream targets, including a re-admitted retry attempt.
    for target in [None, Some(target.as_str())] {
        for retry in [false, true] {
            let cache = CircuitBreakerCache::new();
            let cb = cache.get_or_create("default", "tcp-proxy", target, &config);
            cb.record_failure(502, true, false);
            let final_target = if retry {
                target.map(|_| retry_target.as_str())
            } else {
                target
            };
            let final_cb = cache.get_or_create("default", "tcp-proxy", final_target, &config);
            let mut connection = Box::pin(async {
                let (admitted_cb, probe_ticket, _) = cache
                    .can_execute("default", "tcp-proxy", target, &config)
                    .expect("timeout 0 admits the TCP setup probe");
                assert!(Arc::ptr_eq(&cb, &admitted_cb));
                assert!(probe_ticket.is_probe());
                let cb_probe = HalfOpenProbeGuard::for_admitted_probe(&admitted_cb, probe_ticket);
                if retry {
                    admitted_cb.settle(
                        cb_probe.take_slot(),
                        BreakerOutcome::Failure {
                            status_code: 502,
                            connection_error: true,
                        },
                    );
                    assert_eq!(admitted_cb.half_open_in_flight(), 0);
                    assert!(!cb_probe.holds_slot());
                    if !Arc::ptr_eq(&admitted_cb, &final_cb) {
                        final_cb.record_failure(502, true, false);
                    }
                    let (retry_cb, probe_ticket, _) = cache
                        .can_execute("default", "tcp-proxy", final_target, &config)
                        .expect("the rotated TCP target admits a probe");
                    assert!(Arc::ptr_eq(&final_cb, &retry_cb));
                    assert!(probe_ticket.is_probe());
                    cb_probe.rearm(&retry_cb, probe_ticket);
                }
                // Park during setup or relay, then cancel without an outcome.
                std::future::pending::<()>().await;
                drop(cb_probe);
            });
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(std::future::Future::poll(connection.as_mut(), &mut context).is_pending());
            assert_eq!(final_cb.half_open_in_flight(), 1);
            assert!(
                cache
                    .can_execute("default", "tcp-proxy", final_target, &config)
                    .is_err()
            );

            drop(connection);
            assert_eq!(cb.half_open_in_flight(), 0);
            assert_eq!(final_cb.half_open_in_flight(), 0);
            assert_eq!(final_cb.state_name(), "half_open");
            if !Arc::ptr_eq(&cb, &final_cb) {
                assert_eq!(cb.state_name(), "open");
            }
            let (next_cb, probe_ticket, _) = cache
                .can_execute("default", "tcp-proxy", final_target, &config)
                .expect("dropping TCP setup must allow the next probe");
            assert!(Arc::ptr_eq(&final_cb, &next_cb));
            assert!(probe_ticket.is_probe());
            let next_probe = HalfOpenProbeGuard::for_admitted_probe(&next_cb, probe_ticket);
            next_cb.settle(next_probe.take_slot(), BreakerOutcome::Success);
            assert_eq!(final_cb.half_open_in_flight(), 0);
            assert_eq!(final_cb.state_name(), "closed");
        }
    }
}

#[test]
fn taking_the_probe_slot_disarms_the_guard_so_drop_cannot_release_it_twice() {
    let (cb, guard) = breaker_with_admitted_probe();

    assert!(guard.holds_slot());
    assert!(guard.take_slot().is_probe(), "the first take owns the slot");
    assert!(!guard.holds_slot());
    assert!(
        !guard.take_slot().is_probe(),
        "a second take must not claim the same slot"
    );

    // The explicit outcome the taker recorded.
    cb.record_success(true);
    assert_eq!(cb.half_open_in_flight(), 0);
    assert_eq!(cb.state_name(), "closed", "success_threshold 1 closes");

    // Re-open and admit a fresh probe on a DIFFERENT logical request. Dropping
    // the already-taken guard must not decrement this unrelated probe's slot.
    cb.record_failure(500, false, false);
    assert!(cb.can_execute().expect("second cycle admits a probe"));
    assert_eq!(cb.half_open_in_flight(), 1);
    drop(guard);
    assert_eq!(
        cb.half_open_in_flight(),
        1,
        "a disarmed guard must never release another probe's slot"
    );
}

#[test]
fn releasing_neutrally_returns_the_slot_exactly_once() {
    let (cb, guard) = breaker_with_admitted_probe();

    guard.release_neutral();
    assert_eq!(cb.half_open_in_flight(), 0);
    assert_eq!(cb.state_name(), "half_open");

    // A second admission for a different request, then a redundant release and
    // the drop: neither may touch the new probe's slot.
    assert!(cb.can_execute().expect("next probe admitted"));
    assert_eq!(cb.half_open_in_flight(), 1);
    guard.release_neutral();
    drop(guard);
    assert_eq!(
        cb.half_open_in_flight(),
        1,
        "release_neutral and Drop must both be no-ops once the slot is settled"
    );
}

#[test]
fn a_guard_for_a_closed_state_request_owns_nothing() {
    let cb = Arc::new(CircuitBreaker::new(probe_slot_breaker_config()));
    let (probe_ticket, _) = cb.admit().expect("closed admits");
    assert!(!probe_ticket.is_probe());

    let guard = HalfOpenProbeGuard::for_admitted_probe(&cb, probe_ticket);
    assert!(!guard.holds_slot());
    assert!(!guard.take_slot().is_probe());
    guard.release_neutral();
    drop(guard);

    // Trip and admit a real probe; the CLOSED-state guard above must not have
    // left anything behind that could free it.
    cb.record_failure(500, false, false);
    assert!(cb.can_execute().expect("probe admitted"));
    assert_eq!(cb.half_open_in_flight(), 1);
}

#[test]
fn rearming_adopts_the_rotated_targets_slot_and_settles_the_previous_one() {
    let (first, guard) = breaker_with_admitted_probe();
    let (second, second_guard) = breaker_with_admitted_probe();
    // The rotated target's slot is owned by the retry's own re-admission; this
    // fixture guard for it must not also hold it.
    second_guard.take_slot();

    // A retry rotates onto `second` while `first`'s slot is still held. Rearm
    // settles the abandoned slot NEUTRALLY rather than leaking it.
    guard.rearm(
        &second,
        ProbeTicket::Probe {
            generation: u32::try_from(second.open_epoch()).expect("u32 generation"),
        },
    );
    assert_eq!(
        first.half_open_in_flight(),
        0,
        "rotating away must return the previous target's slot"
    );
    assert_eq!(
        first.state_name(),
        "half_open",
        "the rotation itself is health-neutral for the previous target"
    );
    assert!(guard.holds_slot());

    drop(guard);
    assert_eq!(
        second.half_open_in_flight(),
        0,
        "the rearmed guard must release the rotated target's slot"
    );
    assert_eq!(second.state_name(), "half_open");
}

#[test]
fn rearming_onto_a_closed_state_retry_leaves_the_guard_empty() {
    let (first, guard) = breaker_with_admitted_probe();
    let healthy = Arc::new(CircuitBreaker::new(probe_slot_breaker_config()));

    guard.rearm(&healthy, ProbeTicket::NonProbe);
    assert_eq!(first.half_open_in_flight(), 0);
    assert!(!guard.holds_slot());

    drop(guard);
    assert_eq!(
        healthy.half_open_in_flight(),
        0,
        "a CLOSED-state re-admission owns no probe slot to release"
    );
    assert_eq!(healthy.state_name(), "closed");
}

#[test]
fn a_probe_guard_that_outlives_a_reopen_cannot_free_a_current_cycle_slot() {
    // #6177 through the production guard. Cap 2: old-cycle probes A/B are
    // admitted through the cache and owned by guards, A fails and reopens, the
    // timeout admits current-cycle probes C/D, then B's guard settles NEUTRALLY
    // — by an explicit gateway-side refusal, or by a dropped future. Neither
    // may reduce C/D's occupancy, so E is refused.
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 5,
        timeout_seconds: 0,
        failure_status_codes: vec![500],
        half_open_max_requests: 2,
        trip_on_connection_errors: true,
    };
    for explicit_release in [true, false] {
        let cache = CircuitBreakerCache::new();
        let cb = cache.get_or_create("default", "probe-proxy", None, &config);
        cb.record_failure(500, false, false);
        assert_eq!(cb.state_name(), "open");

        let admit = || {
            let (admitted_cb, probe_ticket, _) = cache
                .can_execute("default", "probe-proxy", None, &config)
                .expect("a free probe slot admits");
            assert!(Arc::ptr_eq(&cb, &admitted_cb));
            assert!(probe_ticket.is_probe());
            HalfOpenProbeGuard::for_admitted_probe(&admitted_cb, probe_ticket)
        };
        let a = admit();
        let b = admit();
        assert_eq!(cb.half_open_in_flight(), 2);

        // A fails: its explicit outcome takes A's slot and reopens the breaker,
        // which clears B's slot together with the old cycle.
        cb.settle(
            a.take_slot(),
            BreakerOutcome::Failure {
                status_code: 500,
                connection_error: false,
            },
        );
        assert_eq!(cb.state_name(), "open");
        assert_eq!(cb.half_open_in_flight(), 0);
        assert!(b.holds_slot());

        let c = admit();
        let d = admit();
        assert_eq!(cb.half_open_in_flight(), 2);

        // Old-cycle B settles neutrally.
        if explicit_release {
            b.release_neutral();
            assert!(!b.holds_slot());
        }
        drop(b);
        assert_eq!(
            cb.half_open_in_flight(),
            2,
            "a stale guard's neutral release must not free a current-cycle probe slot"
        );
        assert_eq!(cb.state_name(), "half_open");
        assert!(
            cache
                .can_execute("default", "probe-proxy", None, &config)
                .is_err(),
            "E must not be admitted while current-cycle probes C and D are active"
        );

        // Current-cycle guards still release their own slots exactly once.
        drop(c);
        assert_eq!(cb.half_open_in_flight(), 1);
        d.release_neutral();
        drop(d);
        drop(a);
        assert_eq!(cb.half_open_in_flight(), 0);
        assert_eq!(cb.state_name(), "half_open");
    }
}

// ---------------------------------------------------------------------------
// Issue #6799: an attempt's outcome settles on the breaker instance that
// admitted it, and only while that instance is still the cached breaker for its
// key. Admission may replace a breaker whose config changed; a completion must
// never replace live state, nor settle on a NEW instance (A→B→A reload, prune
// and recreate) it never ran against.
// ---------------------------------------------------------------------------

/// Breaker configuration "A": the one in force when the old request was admitted.
fn stale_completion_config_a() -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_threshold: 5,
        success_threshold: 1,
        timeout_seconds: 60,
        failure_status_codes: vec![500, 502, 503],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    }
}

/// Breaker configuration "B": the reloaded one; differs from A.
fn stale_completion_config_b() -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_threshold: 2,
        ..stale_completion_config_a()
    }
}

/// A proxy state whose only proxy runs breaker config A, plus that proxy's
/// captured snapshot (what an in-flight request admitted under A holds).
fn stale_completion_state() -> (ProxyState, ferrum_edge::config::types::Proxy) {
    let mut config: GatewayConfig = serde_json::from_value(serde_json::json!({
        "version": "1",
        "consumers": [],
        "plugin_configs": [],
        "proxies": [{
            "id": "cb-stale-completion",
            "listen_path": "/",
            "backend_scheme": "http",
            "backend_host": "backend.local",
            "backend_port": 8080,
            "circuit_breaker": {
                "failure_threshold": 5,
                "success_threshold": 1,
                "timeout_seconds": 60,
                "failure_status_codes": [500, 502, 503],
                "half_open_max_requests": 1,
                "trip_on_connection_errors": true
            }
        }],
        "upstreams": []
    }))
    .expect("test config should deserialize");
    config.normalize_fields();
    let dns_cache = ferrum_edge::dns::DnsCache::new(ferrum_edge::dns::DnsConfig::default());
    let (state, _) = ProxyState::new(
        config,
        dns_cache,
        ferrum_edge::config::env_config::EnvConfig::default(),
        None,
        None,
    )
    .expect("test proxy state should build");
    let proxy_a = state.request_epoch.load().config().proxies[0].clone();
    assert_eq!(
        proxy_a.circuit_breaker.as_ref(),
        Some(&stale_completion_config_a()),
        "the fixture proxy must run breaker config A"
    );
    (state, proxy_a)
}

/// `proxy` with its breaker config replaced (a reloaded snapshot).
fn with_breaker(
    proxy: &ferrum_edge::config::types::Proxy,
    config: &CircuitBreakerConfig,
) -> ferrum_edge::config::types::Proxy {
    let mut reloaded = proxy.clone();
    reloaded.circuit_breaker = Some(config.clone());
    reloaded
}

/// One production cache admission and the guard that owns it.
fn admit(
    state: &ProxyState,
    proxy: &ferrum_edge::config::types::Proxy,
    key: &str,
) -> (Arc<CircuitBreaker>, HalfOpenProbeGuard) {
    let config = proxy.circuit_breaker.as_ref().expect("breaker configured");
    let (cb, probe_ticket, _) = state
        .circuit_breaker_cache
        .can_execute(&proxy.namespace, &proxy.id, Some(key), config)
        .expect("admission");
    let guard = HalfOpenProbeGuard::for_admitted_probe(&cb, probe_ticket);
    (cb, guard)
}

/// Settle an attempt through the shared ordinary-completion recorder.
fn complete(
    state: &ProxyState,
    proxy: &ferrum_edge::config::types::Proxy,
    key: &str,
    status: u16,
    guard: &HalfOpenProbeGuard,
) {
    ferrum_edge::_test_support::record_backend_completion_for_test(
        state,
        proxy,
        Some(key),
        status,
        false,
        None,
        guard,
    );
}

fn live(
    state: &ProxyState,
    proxy: &ferrum_edge::config::types::Proxy,
    key: &str,
) -> Arc<CircuitBreaker> {
    state
        .circuit_breaker_cache
        .peek(&proxy.namespace, &proxy.id, Some(key))
        .expect("a breaker is cached for the key")
}

#[test]
fn is_current_compares_breaker_identity_not_config() {
    let cache = CircuitBreakerCache::new();
    let cfg = stale_completion_config_a();
    let tk = target_key("10.0.0.1", 8080);

    let (first, _, _) = cache
        .can_execute("ferrum", "proxy-x", Some(&tk), &cfg)
        .expect("admits");
    assert!(cache.is_current("ferrum", "proxy-x", Some(&tk), &first));
    assert!(
        !cache.is_current("ferrum", "proxy-x", None, &first),
        "a different key is never current"
    );

    // Reclaim the key and recreate it with the SAME config: a new instance.
    cache.prune_stale_targets(&std::collections::HashSet::new());
    assert!(!cache.is_current("ferrum", "proxy-x", Some(&tk), &first));
    let (second, _, _) = cache
        .can_execute("ferrum", "proxy-x", Some(&tk), &cfg)
        .expect("admits");
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(first.config(), second.config());
    assert!(
        !cache.is_current("ferrum", "proxy-x", Some(&tk), &first),
        "an equal config does not make a retired instance current"
    );
    assert!(cache.is_current("ferrum", "proxy-x", Some(&tk), &second));
    assert_eq!(cache.len(), 1, "the check never inserts");
}

#[tokio::test]
async fn stale_ordinary_completion_cannot_reset_a_reloaded_breaker() {
    let (state, proxy_a) = stale_completion_state();
    let cfg_b = stale_completion_config_b();
    let proxy_b = with_breaker(&proxy_a, &cfg_b);
    let key = target_key("backend.local", 8080);
    let cache = &state.circuit_breaker_cache;

    // 1. A buffered request is admitted under A; its response is held.
    let (cb_a, guard_a) = admit(&state, &proxy_a, &key);

    // 2. Reload to B. The first B admission replaces the breaker and fails.
    let (cb_b, guard_b1) = admit(&state, &proxy_b, &key);
    assert!(!Arc::ptr_eq(&cb_a, &cb_b), "admission replaces on change");
    complete(&state, &proxy_b, &key, 502, &guard_b1);
    assert_eq!(cb_b.failure_count(), 1);

    // 3. B's second failure opens it.
    let (_, guard_b2) = admit(&state, &proxy_b, &key);
    complete(&state, &proxy_b, &key, 502, &guard_b2);
    assert_eq!(cb_b.state_name(), "open");

    // 4. The old A request completes successfully.
    complete(&state, &proxy_a, &key, 200, &guard_a);

    // B's Arc, config, failures and open state survive the stale completion.
    let current = live(&state, &proxy_a, &key);
    assert!(
        Arc::ptr_eq(&current, &cb_b),
        "a stale completion must not replace the live breaker"
    );
    assert_eq!(current.config(), &cfg_b);
    assert_eq!(current.state_name(), "open");
    assert_eq!(current.failure_count(), 2);
    assert_eq!(cache.len(), 1);

    // 5. The next B admission is still refused.
    assert!(
        cache
            .can_execute(&proxy_b.namespace, &proxy_b.id, Some(&key), &cfg_b)
            .is_err(),
        "B's open state must keep refusing admissions"
    );
}

#[tokio::test]
async fn stale_completion_after_an_a_b_a_reload_leaves_the_new_a_breaker_alone() {
    let (state, proxy_a) = stale_completion_state();
    let proxy_b = with_breaker(&proxy_a, &stale_completion_config_b());
    let key = target_key("backend.local", 8080);

    // Admitted under the first A instance, then the config goes A -> B -> A.
    let (cb_a1, guard_a1) = admit(&state, &proxy_a, &key);
    let _ = admit(&state, &proxy_b, &key);
    let (cb_a2, _) = admit(&state, &proxy_a, &key);
    assert!(
        !Arc::ptr_eq(&cb_a1, &cb_a2),
        "the second A is a new instance"
    );
    assert_eq!(cb_a1.config(), cb_a2.config());

    // The current A accumulates failures from its own attempts.
    for _ in 0..2 {
        let (_, guard) = admit(&state, &proxy_a, &key);
        complete(&state, &proxy_a, &key, 502, &guard);
    }
    assert_eq!(cb_a2.failure_count(), 2);

    // The old A attempt's success must not reset the new A's streak: the two
    // configs compare equal, but the completion never ran against it.
    complete(&state, &proxy_a, &key, 200, &guard_a1);
    let current = live(&state, &proxy_a, &key);
    assert!(Arc::ptr_eq(&current, &cb_a2));
    assert_eq!(
        current.failure_count(),
        2,
        "a stale success must not reset the live breaker's failures"
    );
    assert_eq!(cb_a1.failure_count(), 0, "the stale outcome is discarded");
}

#[tokio::test]
async fn stale_completion_after_prune_and_recreate_leaves_the_new_breaker_alone() {
    let (state, proxy_a) = stale_completion_state();
    let key = target_key("backend.local", 8080);

    let (cb_old, guard_old) = admit(&state, &proxy_a, &key);
    // The target is reclaimed and later rediscovered with the same config.
    state
        .circuit_breaker_cache
        .prune_stale_targets(&std::collections::HashSet::new());
    let (cb_new, _) = admit(&state, &proxy_a, &key);
    assert!(!Arc::ptr_eq(&cb_old, &cb_new));
    for _ in 0..2 {
        let (_, guard) = admit(&state, &proxy_a, &key);
        complete(&state, &proxy_a, &key, 502, &guard);
    }

    complete(&state, &proxy_a, &key, 200, &guard_old);
    let current = live(&state, &proxy_a, &key);
    assert!(Arc::ptr_eq(&current, &cb_new));
    assert_eq!(current.failure_count(), 2);
    assert_eq!(state.circuit_breaker_cache.len(), 1);
}

#[tokio::test]
async fn stale_probe_completion_releases_only_its_admitting_breakers_slot() {
    let (state, proxy) = stale_completion_state();
    let probe_config = probe_slot_breaker_config();
    let proxy_probe = with_breaker(&proxy, &probe_config);
    let proxy_b = with_breaker(&proxy, &stale_completion_config_b());
    let key = target_key("backend.local", 8080);
    let cache = &state.circuit_breaker_cache;

    // Instance 1 opens and admits a HALF_OPEN probe.
    let (first, _) = admit(&state, &proxy_probe, &key);
    first.record_failure(500, false, false);
    let (same, guard_first) = admit(&state, &proxy_probe, &key);
    assert!(Arc::ptr_eq(&first, &same));
    assert!(guard_first.holds_slot());
    assert_eq!(first.half_open_in_flight(), 1);

    // Reload away and back: instance 2 runs the same config, opens, and
    // admits its own probe.
    let _ = admit(&state, &proxy_b, &key);
    let (second, _) = admit(&state, &proxy_probe, &key);
    assert!(!Arc::ptr_eq(&first, &second));
    second.record_failure(500, false, false);
    let (same, guard_second) = admit(&state, &proxy_probe, &key);
    assert!(Arc::ptr_eq(&second, &same));
    assert!(guard_second.holds_slot());
    assert_eq!(second.half_open_in_flight(), 1);

    // Instance 1's probe completes successfully. It must neither release
    // instance 2's slot nor close it.
    complete(&state, &proxy_probe, &key, 200, &guard_first);
    assert_eq!(
        second.half_open_in_flight(),
        1,
        "a stale probe must not free the current instance's probe slot"
    );
    assert_eq!(second.state_name(), "half_open");
    assert!(
        cache
            .can_execute(
                &proxy_probe.namespace,
                &proxy_probe.id,
                Some(&key),
                &probe_config
            )
            .is_err(),
        "instance 2's only slot stays held by its own probe"
    );
    assert_eq!(
        first.half_open_in_flight(),
        0,
        "the stale probe's slot is returned on the breaker that admitted it"
    );
    drop(guard_first);
    assert_eq!(second.half_open_in_flight(), 1);

    // The current probe still settles its own breaker.
    complete(&state, &proxy_probe, &key, 200, &guard_second);
    assert_eq!(second.half_open_in_flight(), 0);
    assert_eq!(second.state_name(), "closed");
}

#[tokio::test]
async fn retry_admission_on_an_uncached_rotated_target_retains_its_failure() {
    // The HTTP/3 native and cross-protocol retry loops admit every retry
    // attempt through `admit_retry_attempt` before dialing. A rotated target
    // the cache has never seen gets its breaker at that admission, so its
    // failure is recorded and opens it (issue #6799).
    let (state, proxy) = stale_completion_state();
    let proxy = with_breaker(&proxy, &stale_completion_config_b()); // threshold 2
    let first_key = target_key("10.0.0.1", 8080);
    let rotated_key = target_key("10.0.0.2", 8080);
    let cache = &state.circuit_breaker_cache;
    let config = proxy.circuit_breaker.clone().expect("breaker configured");

    // The first attempt fails and is recorded against the first target.
    let (first, cb_probe) = admit(&state, &proxy, &first_key);
    complete(&state, &proxy, &first_key, 502, &cb_probe);
    assert_eq!(first.failure_count(), 1);
    assert!(
        cache
            .peek(&proxy.namespace, &proxy.id, Some(&rotated_key))
            .is_none()
    );

    // Retry 1 rotates onto the uncached target; retry 2 stays on it.
    for _ in 0..2 {
        assert!(ferrum_edge::_test_support::admit_retry_attempt_for_test(
            &state,
            &proxy,
            Some(&rotated_key),
            &cb_probe,
        ));
        complete(&state, &proxy, &rotated_key, 502, &cb_probe);
    }
    let rotated = live(&state, &proxy, &rotated_key);
    assert_eq!(
        rotated.failure_count(),
        2,
        "the rotated target's failures are retained"
    );
    assert_eq!(rotated.state_name(), "open");
    assert_eq!(
        first.failure_count(),
        1,
        "nothing is charged to the previous target"
    );

    // The next admission to the rotated target is refused.
    assert!(
        cache
            .can_execute(&proxy.namespace, &proxy.id, Some(&rotated_key), &config)
            .is_err()
    );
}

#[tokio::test]
async fn refused_retry_admission_retires_the_guard_so_the_outcome_settles_once() {
    let (state, proxy) = stale_completion_state();
    let proxy = with_breaker(&proxy, &stale_completion_config_b()); // threshold 2
    let key = target_key("10.0.0.1", 8080);

    // One failure recorded, then a second attempt's failure opens the breaker.
    let (cb, cb_probe) = admit(&state, &proxy, &key);
    complete(&state, &proxy, &key, 502, &cb_probe);
    assert!(ferrum_edge::_test_support::admit_retry_attempt_for_test(
        &state,
        &proxy,
        Some(&key),
        &cb_probe,
    ));
    // The retry loop records the intermediate failure itself...
    cb.settle(
        cb_probe.take_slot(),
        BreakerOutcome::Failure {
            status_code: 502,
            connection_error: true,
        },
    );
    assert_eq!(cb.state_name(), "open");
    let failures = cb.failure_count();

    // ...and the next retry is refused by the now-OPEN breaker.
    assert!(!ferrum_edge::_test_support::admit_retry_attempt_for_test(
        &state,
        &proxy,
        Some(&key),
        &cb_probe,
    ));
    assert!(!cb_probe.holds_slot());

    // The loop serves the already-recorded attempt; its terminal record must
    // not settle that outcome a second time.
    complete(&state, &proxy, &key, 502, &cb_probe);
    assert_eq!(cb.failure_count(), failures);
    assert_eq!(cb.state_name(), "open");
}

/// Drive the production synchronous record for a deferred streaming outcome
/// whose response body an `after_proxy` reject replaced.
fn record_replaced(
    state: &ProxyState,
    proxy: &ferrum_edge::config::types::Proxy,
    key: &str,
    status: u16,
    guard: &HalfOpenProbeGuard,
    skip: bool,
    admission_epoch: u64,
) {
    ferrum_edge::_test_support::record_replaced_streaming_outcome_for_test(
        state,
        proxy,
        Some(key),
        status,
        guard,
        skip,
        admission_epoch,
    );
}

/// A breaker that trips on one failure and stays OPEN for the test.
fn trips_on_one_failure() -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_threshold: 1,
        ..stale_completion_config_a()
    }
}

#[tokio::test]
async fn replaced_streaming_response_heals_the_admitting_half_open_breaker() {
    let (state, proxy) = stale_completion_state();
    let proxy = with_breaker(&proxy, &probe_slot_breaker_config());
    let key = target_key("backend.local", 8080);

    let (cb, _) = admit(&state, &proxy, &key);
    cb.record_failure(500, false, false);
    let (same, cb_probe) = admit(&state, &proxy, &key);
    assert!(Arc::ptr_eq(&cb, &same));
    assert!(cb_probe.holds_slot());
    let admission_epoch = cb.open_epoch();

    // Header time: the deferred streaming path releases the probe slot
    // without a health outcome and defers the record to body completion. The
    // guard keeps the probe's cycle (#7030), so the deferred record still
    // decides it.
    cb_probe.release_slot_deferring_outcome();
    assert!(!cb_probe.holds_slot());
    assert_eq!(cb.state_name(), "half_open");
    assert_eq!(cb.half_open_in_flight(), 0);

    // An after_proxy reject replaced the streaming body, so the synchronous
    // record is the attempt's only breaker record: the backend's success heals.
    record_replaced(&state, &proxy, &key, 200, &cb_probe, false, admission_epoch);
    assert_eq!(
        cb.state_name(),
        "closed",
        "the replaced-body record must settle the backend success on the admitting breaker"
    );
}

#[tokio::test]
async fn replaced_streaming_response_counts_a_backend_failure_once() {
    let (state, proxy) = stale_completion_state();
    let config = trips_on_one_failure();
    let proxy = with_breaker(&proxy, &config);
    let key = target_key("backend.local", 8080);

    let (cb, cb_probe) = admit(&state, &proxy, &key);
    let admission_epoch = cb.open_epoch();
    record_replaced(&state, &proxy, &key, 502, &cb_probe, false, admission_epoch);
    assert_eq!(cb.state_name(), "open");
    assert_eq!(cb.failure_count(), 1);
    assert!(
        state
            .circuit_breaker_cache
            .can_execute(&proxy.namespace, &proxy.id, Some(&key), &config)
            .is_err(),
        "the recorded failure must refuse the next admission"
    );
}

#[tokio::test]
async fn replaced_streaming_response_record_honours_skip_staleness_and_identity() {
    let (state, proxy) = stale_completion_state();
    let config = trips_on_one_failure();
    let proxy = with_breaker(&proxy, &config);
    let proxy_b = with_breaker(&proxy, &stale_completion_config_b());
    let key = target_key("backend.local", 8080);

    // An explicit skip (already recorded elsewhere) records nothing.
    let (cb, cb_probe) = admit(&state, &proxy, &key);
    let admission_epoch = cb.open_epoch();
    record_replaced(&state, &proxy, &key, 502, &cb_probe, true, admission_epoch);
    assert_eq!(cb.failure_count(), 0);
    assert_eq!(cb.state_name(), "closed");

    // The breaker opened a new cycle since admission: the outcome is stale.
    cb.record_failure(502, false, false);
    assert_eq!(cb.state_name(), "open");
    record_replaced(&state, &proxy, &key, 200, &cb_probe, false, admission_epoch);
    assert_eq!(
        cb.state_name(),
        "open",
        "a stale success must not heal a later cycle"
    );

    // A reload replaced the admitting breaker: nothing reaches the new one.
    let (cb_a, guard_a) = admit(
        &state,
        &with_breaker(&proxy, &stale_completion_config_a()),
        &key,
    );
    let epoch_a = cb_a.open_epoch();
    let (cb_b, _) = admit(&state, &proxy_b, &key);
    record_replaced(
        &state,
        &with_breaker(&proxy, &stale_completion_config_a()),
        &key,
        502,
        &guard_a,
        false,
        epoch_a,
    );
    assert_eq!(cb_b.failure_count(), 0);
    assert_eq!(cb_a.failure_count(), 0);
    assert!(Arc::ptr_eq(&live(&state, &proxy, &key), &cb_b));
}

#[tokio::test]
async fn retry_admitted_after_the_backoff_probes_a_breaker_whose_cooldown_ended() {
    // The HTTP/3 retry loops admit the next attempt AFTER the backoff, like
    // H1/H2: a breaker that opened on the failed attempt and whose cooldown
    // elapses during the backoff admits the retry as its recovery probe, and no
    // probe slot is held while the loop sleeps.
    let (state, proxy) = stale_completion_state();
    let config = CircuitBreakerConfig {
        failure_threshold: 1,
        success_threshold: 1,
        timeout_seconds: 1,
        failure_status_codes: vec![502],
        half_open_max_requests: 1,
        trip_on_connection_errors: true,
    };
    let proxy = with_breaker(&proxy, &config);
    let key = target_key("backend.local", 8080);

    let (cb, cb_probe) = admit(&state, &proxy, &key);
    complete(&state, &proxy, &key, 502, &cb_probe);
    assert_eq!(cb.state_name(), "open");
    assert!(
        !cb_probe.holds_slot(),
        "nothing is held while the loop backs off"
    );
    // Admitting before the backoff would have been refused here.
    assert!(
        state
            .circuit_breaker_cache
            .can_execute(&proxy.namespace, &proxy.id, Some(&key), &config)
            .is_err()
    );

    // The backoff outlasts the breaker's cooldown.
    tokio::time::sleep(Duration::from_millis(1_200)).await;

    assert!(ferrum_edge::_test_support::admit_retry_attempt_for_test(
        &state,
        &proxy,
        Some(&key),
        &cb_probe,
    ));
    assert!(cb_probe.holds_slot(), "the retry is the recovery probe");
    assert_eq!(cb.state_name(), "half_open");
    complete(&state, &proxy, &key, 200, &cb_probe);
    assert_eq!(cb.state_name(), "closed");
    assert_eq!(cb.half_open_in_flight(), 0);
}
