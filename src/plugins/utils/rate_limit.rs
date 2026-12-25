//! Shared rate-limit algorithms plus local/Redis/failover storage adapters.

use crate::plugins::utils::log_sampling::warn_sampled;

use async_trait::async_trait;
use dashmap::DashMap;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tracing::{info, warn};

use super::http_client::PluginHttpClient;
use super::redis_rate_limiter::{
    MAX_REDIS_ADMISSION_WINDOWS, REDIS_WINDOW_SUB_BUCKETS, RedisConfig, RedisRateLimitClient,
    RedisWindowCharges, redis_sub_bucket_nanos, sub_bucket_charge_is_settled,
};

/// Transactions ONE Redis quota decision may spend before it fails closed.
///
/// Two: the ordinary charge, plus at most one rebuild when the server clock
/// that `EXEC` returned proves the ladder rolled past the sub-bucket after the
/// one it charged. This is NOT a retry budget for failed commands — a Redis
/// error still costs exactly one round trip and is never retried — and it is
/// not reachable by client behaviour: only the server applying a transaction a
/// whole sub-bucket after its bucket was selected triggers a rebuild, and the
/// abandoned pass hands its own charge back (and waits for it) first.
const MAX_REDIS_CHARGE_PASSES: u32 = 2;

/// Root config keys every Redis-backed rate-limit plugin accepts.
///
/// This is [`super::redis_rate_limiter::REDIS_PLUGIN_CONFIG_KEYS`] plus
/// `redis_failure_policy`, which is meaningful only for enforcement plugins
/// (`request_deduplication` expresses the same choice as `on_redis_unavailable`,
/// and a cache has no enforcement decision to fail closed on). Plugins with a
/// closed root key set must union this — not the shared Redis list — with their
/// own policy keys, or a supplied `redis_failure_policy` would be rejected.
///
/// Parity with the shared list is asserted by
/// [`debug_assert_rate_limit_redis_keys`].
pub const RATE_LIMIT_REDIS_CONFIG_KEYS: &[&str] = &[
    "sync_mode",
    "redis_url",
    "redis_tls",
    "redis_key_prefix",
    "redis_pool_size",
    "redis_connect_timeout_seconds",
    "redis_health_check_interval_seconds",
    "redis_username",
    "redis_password",
    "redis_failure_policy",
];

/// HTTP status for a refusal caused by unavailable centralized enforcement.
///
/// Deliberately not `429`: the caller is not over its budget, the budget simply
/// cannot be evaluated. `503` also keeps rate-limit dashboards from counting an
/// infrastructure outage as client abuse.
pub const ENFORCEMENT_UNAVAILABLE_STATUS: u16 = 503;

/// Client-facing message for [`ENFORCEMENT_UNAVAILABLE_STATUS`]. Names no
/// endpoint, key, credential, or backend detail — an unauthenticated caller
/// must not learn that a Redis endpoint exists, let alone its state.
pub const ENFORCEMENT_UNAVAILABLE_MESSAGE: &str =
    "Rate limit enforcement is temporarily unavailable";

/// JSON body paired with [`ENFORCEMENT_UNAVAILABLE_STATUS`].
pub const ENFORCEMENT_UNAVAILABLE_BODY: &str =
    r#"{"error":"Rate limit enforcement is temporarily unavailable"}"#;

/// Config value of `redis_failure_policy`, i.e. what a Redis-backed rate-limit
/// policy does when the centralized store cannot be consulted — an outage, an
/// egress/DNS screen failure, or an endpoint rejected as an unsupported
/// topology (Redis Cluster).
///
/// `rate_limiting` defaults to local fallback for API availability. Other
/// enforcement plugins default to fail closed. Local fallback enforces one
/// independent budget per gateway process for the duration of an outage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedisFailurePolicy {
    /// Deny while centralized enforcement is unavailable.
    FailClosed,
    /// Accept per-process budgets during an outage: fall back to the
    /// in-memory limiter, which enforces the configured limit once per gateway.
    LocalFallback,
}

/// Parse `redis_failure_policy` from a plugin's root config object.
///
/// Validated even when `sync_mode` is not `"redis"` (same rationale as the
/// shared Redis field parser): toggling sync mode later must not suddenly
/// activate a value admission never checked.
pub fn parse_redis_failure_policy(
    plugin_name: &str,
    config: &Value,
) -> Result<RedisFailurePolicy, String> {
    let Some(raw) = config.get("redis_failure_policy") else {
        return Ok(if plugin_name == "rate_limiting" {
            RedisFailurePolicy::LocalFallback
        } else {
            RedisFailurePolicy::FailClosed
        });
    };
    let Some(raw) = raw.as_str() else {
        return Err(
            "rate limiting: `redis_failure_policy` must be a string (`fail_closed` or \
             `local_fallback`)"
                .to_string(),
        );
    };
    match raw {
        "fail_closed" => Ok(RedisFailurePolicy::FailClosed),
        "local_fallback" => Ok(RedisFailurePolicy::LocalFallback),
        // Value-redacted diagnostics: the root object can carry redis_url /
        // redis_password, so name the accepted shape without echoing input.
        _ => Err(
            "rate limiting: `redis_failure_policy` must be exactly `fail_closed` or \
             `local_fallback`"
                .to_string(),
        ),
    }
}

/// Debug-only parity check that [`RATE_LIMIT_REDIS_CONFIG_KEYS`] is exactly the
/// shared Redis keys plus `redis_failure_policy`.
pub fn debug_assert_rate_limit_redis_keys() {
    debug_assert!(
        super::redis_rate_limiter::REDIS_PLUGIN_CONFIG_KEYS
            .iter()
            .all(|key| RATE_LIMIT_REDIS_CONFIG_KEYS.contains(key))
            && RATE_LIMIT_REDIS_CONFIG_KEYS.contains(&"redis_failure_policy")
            && RATE_LIMIT_REDIS_CONFIG_KEYS.len()
                == super::redis_rate_limiter::REDIS_PLUGIN_CONFIG_KEYS.len() + 1
    );
}

/// Placeholder plugin-config identity for constructions that have no stable
/// resource id (config validation, direct/test construction).
///
/// Production `PluginCache` always supplies the real plugin-config resource id
/// so sibling policies never share a default Redis key space.
pub const STANDALONE_RATE_LIMIT_CONFIG_ID: &str = "standalone";

/// Largest accepted rate-limit window, in seconds (31 days).
///
/// Every window is used three ways, and this bound has to be safe for all of
/// them: as a monotonic [`Duration`] subtracted from [`Instant::now`], as a
/// signed Redis `EXPIRE` TTL derived from `window * 2 + 1`, and as the
/// stale-state retention horizon. Values near `u64::MAX` previously wrapped or
/// underflowed at each of those sites, which either aborted the process or
/// wrote a zero/negative expiry that deleted the counter and removed
/// enforcement entirely.
pub const MAX_RATE_LIMIT_WINDOW_SECONDS: u64 = 31 * 24 * 60 * 60;

/// Largest accepted request cap for one rate-limit window.
///
/// Caps configured budgets at an operationally sane ceiling so Redis counter
/// math, diagnostics, and operator-facing remaining/limit headers stay within
/// predictable ranges. Local sliding-window memory is bounded independently by
/// [`SLIDING_WINDOW_BUCKET_COUNT`] aggregate buckets per key — not by retaining
/// one timestamp per admitted request.
pub const MAX_RATE_LIMIT_MAX_REQUESTS: u64 = 1_000_000;

/// Fixed number of aggregate count buckets retained by one local sliding window.
///
/// Independent of [`MAX_RATE_LIMIT_MAX_REQUESTS`]: each hot key retains at most
/// this many `u64` counters (plus a handful of scalar fields), so sustained
/// traffic under a maximally configured identity cannot grow per-key state
/// with the admission count. The ring spans the current sub-interval plus the
/// preceding 63 sub-intervals; one configured window contains 63 sub-intervals.
/// Consequently a slot is not reused until every request in it is outside the
/// exact window. The oldest retained bucket is counted in full, so over-count
/// is bounded by one sub-interval (`ceil(window / 63)`) and enforcement remains
/// fail-closed relative to an exact timestamp log.
pub const SLIDING_WINDOW_BUCKET_COUNT: usize = 64;

/// Number of sub-intervals in one configured sliding window. One additional
/// ring slot retains the oldest partially overlapping bucket.
const SLIDING_WINDOW_INTERVALS_PER_WINDOW: u128 = (SLIDING_WINDOW_BUCKET_COUNT - 1) as u128;

/// Local windows at or below this many whole seconds use a token bucket;
/// longer windows use the bounded aggregate [`SlidingWindow`].
pub const LOCAL_TOKEN_BUCKET_MAX_WINDOW_SECONDS: u64 = 5;

/// Which local algorithm a window duration selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalWindowAlgorithm {
    TokenBucket,
    SlidingAggregate,
}

/// Map a window duration onto the local algorithm used by ordinary HTTP,
/// GraphQL, and gRPC-method shared window state.
#[inline]
pub fn local_window_algorithm(duration: Duration) -> LocalWindowAlgorithm {
    if duration.as_secs() <= LOCAL_TOKEN_BUCKET_MAX_WINDOW_SECONDS {
        LocalWindowAlgorithm::TokenBucket
    } else {
        LocalWindowAlgorithm::SlidingAggregate
    }
}

/// Reject a configured window that is zero or beyond [`MAX_RATE_LIMIT_WINDOW_SECONDS`].
///
/// `field` must be a schema-authored key. `label` can include document keys
/// (GraphQL operations or gRPC methods), so it is Debug-escaped as a whole.
pub fn validate_window_seconds(label: &str, field: &str, value: u64) -> Result<u64, String> {
    if value == 0 {
        return Err(format!("{label:?}: `{field}` must be greater than zero"));
    }
    if value > MAX_RATE_LIMIT_WINDOW_SECONDS {
        return Err(format!(
            "{label:?}: `{field}` must be <= {MAX_RATE_LIMIT_WINDOW_SECONDS} seconds, got: \"{value}\""
        ));
    }
    Ok(value)
}

/// Reject a configured request cap that is zero or beyond
/// [`MAX_RATE_LIMIT_MAX_REQUESTS`].
///
/// `field` and `label` follow the same contract as [`validate_window_seconds`].
pub fn validate_max_requests(label: &str, field: &str, value: u64) -> Result<u64, String> {
    if value == 0 {
        return Err(format!("{label:?}: `{field}` must be greater than zero"));
    }
    if value > MAX_RATE_LIMIT_MAX_REQUESTS {
        return Err(format!(
            "{label:?}: `{field}` must be <= {MAX_RATE_LIMIT_MAX_REQUESTS}, got: \"{value}\""
        ));
    }
    Ok(value)
}

/// TTL for a two-window (previous + current) Redis sliding-window pair.
///
/// Saturating rather than wrapping: admission already bounds `window_seconds`,
/// but a wrapped `window * 2 + 1` produced a zero or negative `EXPIRE` that
/// deleted the counter on every increment — silently disabling enforcement.
/// The result is additionally clamped into the signed range redis-rs sends.
pub fn two_window_ttl_seconds(window_seconds: u64) -> u64 {
    window_seconds
        .saturating_mul(2)
        .saturating_add(1)
        .min(i64::MAX as u64)
}

/// TTL for a single fixed-window Redis counter (`window + 1`), saturating.
pub fn single_window_ttl_seconds(window_seconds: u64) -> u64 {
    window_seconds.saturating_add(1).min(i64::MAX as u64)
}

/// Debug-only parity check that a plugin's closed root key set is exactly the
/// union of its policy keys and the shared Redis keys.
///
/// Keeps the documented key groups, the admission allowlist, and OpenAPI from
/// drifting apart when a field is added to only one of them.
pub fn debug_assert_closed_root_keys(full: &[&str], policy: &[&str], redis: &[&str]) {
    debug_assert!(
        policy
            .iter()
            .chain(redis.iter())
            .all(|key| full.contains(key))
            && full.len() == policy.len() + redis.len()
    );
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RateLimitOutcome {
    pub allowed: bool,
    pub remaining: Option<u64>,
    pub limit: Option<u64>,
    pub window_seconds: Option<u64>,
    pub usage: Option<u64>,
    pub metric: Option<&'static str>,
    /// Identifier of the reservation created by an `AiRateLimitOp::Reserve` in
    /// the local (in-memory) `TokenUsageWindow`. The reconciliation op carries
    /// it back so a negative correction releases the *matching* reservation
    /// rather than the newest entry — see `TokenUsageWindow::adjust_usage`.
    /// `None` for every other algorithm/op and for the Redis path (whose
    /// counter is aggregate and has no per-entry identity).
    pub reservation_id: Option<u64>,
    /// Redis sliding-window index that an `AiRateLimitOp::Reserve` credited in
    /// the centralized (Redis) path. Carried back on the reconciliation op so a
    /// negative correction debits the SAME window the reservation landed in,
    /// even when the request straddles a window rollover before reconciling —
    /// see the Redis `AdjustUsage` arm. `None` for the local path (whose
    /// per-entry timestamp already pins the correction to the right window) and
    /// for every other algorithm/op.
    pub reserved_window_index: Option<u64>,
    /// The decision was a refusal because centralized enforcement could not be
    /// consulted (`redis_failure_policy: "fail_closed"`), not because the
    /// configured budget was exhausted. Consumers surface it as `503` rather
    /// than `429` — the client is not over its limit, the limit is unprovable.
    pub enforcement_unavailable: bool,
    /// This decision used the per-process budget during a Redis outage.
    pub local_fallback: bool,
    /// Whole seconds (at least one) after which the refusing window has freed
    /// budget again, absent further traffic. Set only on request-quota
    /// refusals (`check_http_windows` / `check_http_windows_redis`); every
    /// other outcome leaves it `None`. An exact value where the algorithm
    /// knows one (token bucket, local sliding aggregate) and a conservative
    /// upper bound otherwise (the Redis sub-bucket ladder). With several
    /// refusing windows it is the longest of their waits.
    pub retry_after_seconds: Option<u64>,
}

impl RateLimitOutcome {
    pub fn allow() -> Self {
        Self {
            allowed: true,
            ..Self::default()
        }
    }

    pub fn deny() -> Self {
        Self {
            allowed: false,
            ..Self::default()
        }
    }

    /// Refusal because the centralized store could not be consulted under a
    /// fail-closed policy. Carries no remaining/limit/usage: this gateway has no
    /// authoritative view of the budget, and reporting a locally-derived number
    /// would advertise a budget nothing is enforcing.
    pub fn deny_enforcement_unavailable() -> Self {
        Self {
            allowed: false,
            enforcement_unavailable: true,
            ..Self::default()
        }
    }

    pub fn with_remaining(mut self, remaining: u64) -> Self {
        self.remaining = Some(remaining);
        self
    }

    pub fn with_limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    pub fn with_window(mut self, window_seconds: u64) -> Self {
        self.window_seconds = Some(window_seconds);
        self
    }

    pub fn with_usage(mut self, usage: u64) -> Self {
        self.usage = Some(usage);
        self
    }

    pub fn with_metric(mut self, metric: &'static str) -> Self {
        self.metric = Some(metric);
        self
    }

    pub fn with_reservation_id(mut self, reservation_id: u64) -> Self {
        self.reservation_id = Some(reservation_id);
        self
    }

    pub fn with_reserved_window_index(mut self, reserved_window_index: u64) -> Self {
        self.reserved_window_index = Some(reserved_window_index);
        self
    }

    pub fn with_retry_after(mut self, retry_after_seconds: u64) -> Self {
        self.retry_after_seconds = Some(retry_after_seconds.max(1));
        self
    }
}

/// Round a wait in nanoseconds up to whole `Retry-After` seconds, at least one.
fn retry_after_seconds_from_nanos(nanos: u128) -> u64 {
    u64::try_from(nanos.div_ceil(1_000_000_000))
        .unwrap_or(u64::MAX)
        .max(1)
}

/// One admission decision, plus WHY it was served the way it was.
///
/// A capacity refusal carries no [`RateLimitOutcome`] to mark, so its
/// provenance has to travel beside it. Reconstructing it afterwards from
/// [`RateLimitBackend::local_fallback_active`] asks a different question — "is
/// the centralized store unreachable *now*" — and the two answers diverge
/// exactly where the attribution matters: a staleness rollover, a short or
/// unpairable reply, or any other per-decision `Err(())` routes THIS request
/// onto the per-process budget while successful transactions keep the client's
/// availability signal true. The `429` an unseen identity then receives at
/// `MAX_STATE_ENTRIES` would lose both its `ratelimit_local_fallback` metadata
/// and its fallback-decision counter, leaving a degraded-enforcement refusal
/// indistinguishable from ordinary client behaviour.
#[derive(Debug, Clone, Default)]
pub struct RateLimitDecision {
    /// `None` is a capacity refusal: a previously unseen local/fallback key
    /// arrived at the configured cap and no budget was created for it.
    pub outcome: Option<RateLimitOutcome>,
    /// Whether this decision was served on the per-process fallback budget,
    /// including when it produced no outcome at all.
    pub local_fallback: bool,
}

impl RateLimitDecision {
    /// Whether this decision was served on the per-process fallback budget,
    /// by the backend's attribution or the outcome's own marker. Every
    /// admission path counts such a decision in
    /// `ferrum_rate_limit_local_fallback_decisions_total` (issue #7663).
    pub fn served_on_local_fallback(&self) -> bool {
        self.local_fallback
            || self
                .outcome
                .as_ref()
                .is_some_and(|outcome| outcome.local_fallback)
    }

    /// A decision the centralized store (or a local-only backend) produced.
    fn centralized(outcome: RateLimitOutcome) -> Self {
        Self {
            outcome: Some(outcome),
            local_fallback: false,
        }
    }

    /// A decision served on the per-process fallback budget, with or without an
    /// outcome to carry the marker itself.
    fn fallback(outcome: Option<RateLimitOutcome>) -> Self {
        Self {
            outcome,
            local_fallback: true,
        }
    }

    /// A local-only backend's decision: there is no centralized store to lose,
    /// so nothing is attributed to an outage.
    fn local_only(outcome: Option<RateLimitOutcome>) -> Self {
        Self {
            outcome,
            local_fallback: false,
        }
    }
}

#[allow(clippy::double_must_use)] // async-trait adds a bare #[must_use]
#[async_trait]
pub trait RateLimitAlgorithm: Send + Sync + 'static {
    type State: Send + Sync + 'static;
    type Op: Send + Sync;

    /// Whether this algorithm's Redis path selects its buckets on the **Redis
    /// server's** clock, and therefore needs the `TIME` command.
    ///
    /// Only request-quota admission does (`check_http_windows_redis`): its
    /// sub-bucket ladder is shared across gateways, so the instant that selects
    /// a bucket has to be the one that orders every gateway's charge. The
    /// token- and datagram-accounting algorithms reserve under a
    /// `{tag}:{window_index}` index they compute locally and never read the
    /// server clock.
    ///
    /// It is a required associated const rather than a defaulted one on
    /// purpose: a new algorithm must state which contract it is on, because the
    /// answer decides whether an operator's Redis ACL has to grant `+time`.
    /// [`RedisLimiter::new_with_config_id`] turns it into the client
    /// constructor, and `RedisRateLimitClient::charge_rate_limit_windows`
    /// fails closed if the two ever disagree.
    const REQUIRES_SERVER_CLOCK: bool;

    fn new_state(&self) -> Self::State;

    fn check_local(&self, state: &mut Self::State, op: &Self::Op, now: Instant)
    -> RateLimitOutcome;

    /// Whether [`Self::check_local_shared`] can decide an existing key's
    /// admission through a shared map reference for THIS policy. When `false`
    /// (the default) [`LocalLimiter`] never takes the shared-reference lookup,
    /// so the other algorithms keep their single exclusive-guard lookup
    /// unchanged. Return `true` only when one atomic read-modify-write decides
    /// the operation, so concurrent shared decisions still have a valid
    /// serial order.
    fn admits_shared_state_check(&self) -> bool {
        false
    }

    /// Decide an existing key's admission while holding only a SHARED map
    /// reference, so concurrent checks of one key — and of unrelated keys on
    /// its shard — do not serialize on an exclusive shard guard.
    ///
    /// Return `None` whenever the decision needs exclusive access (for
    /// example a window rollover that resets several counters together); the
    /// caller then retries through [`Self::check_local`] under the exclusive
    /// entry guard. Only consulted when [`Self::admits_shared_state_check`]
    /// is true.
    fn check_local_shared(
        &self,
        state: &Self::State,
        op: &Self::Op,
        now: Instant,
    ) -> Option<RateLimitOutcome> {
        let _ = (state, op, now);
        None
    }

    async fn check_redis(
        &self,
        redis: &Arc<RedisRateLimitClient>,
        key: &str,
        op: &Self::Op,
    ) -> Result<RateLimitOutcome, ()>;

    fn is_state_active(&self, state: &Self::State, now: Instant) -> bool;
}

pub struct LocalLimiter<K, A>
where
    K: Eq + Hash,
    A: RateLimitAlgorithm,
{
    algorithm: A,
    state: DashMap<K, A::State>,
    /// Exact resident-entry count coordinated with insert/remove. Steady-path
    /// capacity checks load this atomic instead of `DashMap::len()`, which
    /// takes a read guard on every shard.
    entry_count: AtomicUsize,
    /// Counts all-shard `DashMap::len()` observations. Production steady paths
    /// never increment this; tests assert it stays flat under admission.
    #[cfg(debug_assertions)]
    all_shard_len_calls: AtomicUsize,
    /// Counts exclusive `DashMap::entry` acquisitions. Tests assert that steady
    /// occupied-key admission for a policy whose
    /// [`RateLimitAlgorithm::admits_shared_state_check`] is true leaves it flat.
    #[cfg(debug_assertions)]
    exclusive_entry_calls: AtomicUsize,
    #[cfg(test)]
    shard_amount: usize,
}

impl<K, A> LocalLimiter<K, A>
where
    K: Eq + Hash + Clone,
    A: RateLimitAlgorithm,
{
    /// Build a local limiter whose hot-path state map uses `shard_amount`.
    ///
    /// Callers must pass an already-normalized effective shard count (for
    /// example [`PluginHttpClient::pool_shard_amount`]). This constructor does
    /// not re-normalize so `FERRUM_POOL_SHARD_AMOUNT` zero/explicit behavior is
    /// applied exactly once at the HTTP-client boundary.
    pub fn new(algorithm: A, shard_amount: usize) -> Self {
        Self {
            algorithm,
            state: DashMap::with_shard_amount(shard_amount),
            entry_count: AtomicUsize::new(0),
            #[cfg(debug_assertions)]
            all_shard_len_calls: AtomicUsize::new(0),
            #[cfg(debug_assertions)]
            exclusive_entry_calls: AtomicUsize::new(0),
            #[cfg(test)]
            shard_amount,
        }
    }

    #[cfg(test)]
    pub fn check(&self, key: K, op: &A::Op) -> RateLimitOutcome {
        self.check_at(key, op, Instant::now())
    }

    pub fn check_at(&self, key: K, op: &A::Op, now: Instant) -> RateLimitOutcome {
        self.check_at_with_capacity(key, op, now, usize::MAX)
            .unwrap_or_else(RateLimitOutcome::deny)
    }

    /// Check one key while admitting at most max_entries distinct resident
    /// keys. Existing keys continue at capacity; a vacant key must atomically
    /// reserve a slot before its state is published.
    pub fn check_at_with_capacity(
        &self,
        key: K,
        op: &A::Op,
        now: Instant,
        max_entries: usize,
    ) -> Option<RateLimitOutcome> {
        use dashmap::mapref::entry::Entry;
        // Steady occupied-key fast path for algorithms whose state is fully
        // atomic: a shared shard reference, not the exclusive entry guard.
        // A rollover (or any decision the algorithm declines to take shared)
        // falls through to the exclusive path below, which re-checks from
        // scratch. Exclusive writers cannot run while this reference is held,
        // so the shared decision never interleaves with a reset.
        if self.algorithm.admits_shared_state_check()
            && let Some(existing) = self.state.get(&key)
            && let Some(outcome) = self.algorithm.check_local_shared(existing.value(), op, now)
        {
            return Some(outcome);
        }
        #[cfg(debug_assertions)]
        self.exclusive_entry_calls.fetch_add(1, Ordering::Relaxed);
        match self.state.entry(key) {
            Entry::Occupied(mut occupied) => {
                Some(self.algorithm.check_local(occupied.get_mut(), op, now))
            }
            Entry::Vacant(vacant) => {
                if !self.try_reserve_entry_slot(max_entries) {
                    return None;
                }
                let mut state = self.algorithm.new_state();
                let outcome = self.algorithm.check_local(&mut state, op, now);
                vacant.insert(state);
                Some(outcome)
            }
        }
    }

    pub fn tracked_keys_count(&self) -> usize {
        self.entry_count.load(Ordering::Acquire)
    }

    /// Drop idle entries according to the algorithm's activity predicate.
    ///
    /// This is the only cleanup, below the cap and under capacity pressure
    /// alike: it never force-evicts still-active keys, which would reset
    /// consumed windows and weaken enforcement (GHSA-3xxf-5m26-c8pv). Hard
    /// cardinality is enforced by atomic reservation on admission
    /// ([`Self::check_at_with_capacity`] /
    /// [`RateLimitBackend::check_with_redis_key_and_local_capacity`]), which
    /// refuses previously unseen keys at the configured cap.
    pub fn prune_stale_at(&self, now: Instant) {
        self.state.retain(|_, state| {
            if self.algorithm.is_state_active(state, now) {
                true
            } else {
                self.release_entry_slot();
                false
            }
        });
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.state.contains_key(key)
    }

    /// Drop one key's state and release its reserved capacity slot.
    ///
    /// Only for a key no live caller can charge again (a finished WebSocket
    /// session's process-unique connection id). Removing a key a live caller
    /// still charges would hand it a fresh budget.
    pub fn remove_key(&self, key: &K) {
        if self.state.remove(key).is_some() {
            self.release_entry_slot();
        }
    }

    fn release_entry_slot(&self) {
        let _ = self
            .entry_count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.checked_sub(1)
            });
    }

    fn try_reserve_entry_slot(&self, max_entries: usize) -> bool {
        self.entry_count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < max_entries).then_some(count + 1)
            })
            .is_ok()
    }

    /// All-shard `DashMap::len()` for test reconciliation only. Never call from
    /// steady admission — each invocation takes every shard read lock.
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub(crate) fn map_len_for_test(&self) -> usize {
        #[cfg(debug_assertions)]
        self.all_shard_len_calls.fetch_add(1, Ordering::Relaxed);
        self.state.len()
    }

    /// Number of all-shard length observations since construction.
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub(crate) fn all_shard_len_calls_for_test(&self) -> usize {
        #[cfg(debug_assertions)]
        {
            self.all_shard_len_calls.load(Ordering::Relaxed)
        }
        #[cfg(not(debug_assertions))]
        {
            0
        }
    }

    /// Number of exclusive entry-guard acquisitions since construction.
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub(crate) fn exclusive_entry_calls_for_test(&self) -> usize {
        #[cfg(debug_assertions)]
        {
            self.exclusive_entry_calls.load(Ordering::Relaxed)
        }
        #[cfg(not(debug_assertions))]
        {
            0
        }
    }

    /// DashMap shard count for the local token-state map. Test-only so
    /// production builds do not expose limiter debug state.
    #[cfg(test)]
    pub fn shard_amount(&self) -> usize {
        self.shard_amount
    }
}

pub struct RedisLimiter<A: RateLimitAlgorithm> {
    redis_client: Arc<RedisRateLimitClient>,
    algorithm: A,
    /// Effective Redis key prefix (explicit `redis_key_prefix`, or the
    /// policy-isolated default). Retained unconditionally so isolation between
    /// sibling policies is observable from external tests; one cold `String`
    /// per plugin instance, never touched on the hot path.
    key_prefix: String,
    health_check_interval: Duration,
}

impl<A: RateLimitAlgorithm> RedisLimiter<A> {
    pub fn new(
        plugin_name: &str,
        config: &Value,
        http_client: &PluginHttpClient,
        algorithm: A,
    ) -> Result<Option<Self>, String> {
        Self::new_with_config_id(
            plugin_name,
            STANDALONE_RATE_LIMIT_CONFIG_ID,
            config,
            http_client,
            algorithm,
        )
    }

    /// Build the Redis-backed limiter with a policy-isolated default key prefix.
    ///
    /// The default prefix is `{namespace}:{plugin_name}:{config_id}`. Without
    /// `config_id`, every instance of one plugin type in a namespace shared a
    /// single key space, so two independent policies (different proxies,
    /// routes, or tenants) incremented and rejected against the same counters.
    /// The plugin-config resource id is stable across reloads and identical on
    /// every data plane serving that policy, so replicas of the *same* policy
    /// still share a distributed budget while distinct policies do not.
    ///
    /// An explicit `redis_key_prefix` still wins: it is the documented
    /// opt-in for deliberately shared budgets.
    pub fn new_with_config_id(
        plugin_name: &str,
        config_id: &str,
        config: &Value,
        http_client: &PluginHttpClient,
        algorithm: A,
    ) -> Result<Option<Self>, String> {
        crate::config::types::validate_resource_id(plugin_name)
            .map_err(|error| format!("{plugin_name:?}: invalid canonical plugin name: {error}"))?;
        crate::config::types::validate_resource_id(config_id)
            .map_err(|error| format!("{plugin_name:?}: invalid plugin config id: {error}"))?;
        crate::config::types::validate_namespace(http_client.namespace())
            .map_err(|error| format!("{plugin_name:?}: invalid Redis namespace: {error}"))?;
        let default_prefix = format!("{}:{plugin_name}:{config_id}", http_client.namespace());
        let Some(cfg) = RedisConfig::from_plugin_config_for(plugin_name, config, &default_prefix)?
        else {
            return Ok(None);
        };
        let health_check_interval = Duration::from_secs(cfg.health_check_interval_seconds.max(1));
        let key_prefix = cfg.key_prefix.clone();

        // Which client this policy gets is decided by the algorithm, not by the
        // plugin name: only the request-quota ladder selects sub-buckets on the
        // Redis server's clock, so only its connections prove `TIME`. A token,
        // frame, or datagram budget reads no clock, and making it demand
        // `+time` would take an otherwise-safe deployment out of service.
        let redis_client = Arc::new(if A::REQUIRES_SERVER_CLOCK {
            RedisRateLimitClient::for_request_quota(
                cfg,
                http_client.dns_cache().cloned(),
                http_client.tls_no_verify(),
                http_client.tls_ca_bundle_path(),
            )?
        } else {
            RedisRateLimitClient::new(
                cfg,
                http_client.dns_cache().cloned(),
                http_client.tls_no_verify(),
                http_client.tls_ca_bundle_path(),
            )?
        });
        Ok(Some(Self {
            redis_client,
            algorithm,
            key_prefix,
            health_check_interval,
        }))
    }

    // Redis command failures are intentionally collapsed to () at this boundary.
    #[allow(clippy::result_unit_err)]
    pub async fn check(&self, key: &str, op: &A::Op) -> Result<RateLimitOutcome, ()> {
        self.algorithm
            .check_redis(&self.redis_client, key, op)
            .await
    }

    pub fn warmup_hostname(&self) -> Option<String> {
        self.redis_client.warmup_hostname()
    }

    pub fn key_prefix(&self) -> &str {
        &self.key_prefix
    }

    fn is_available(&self) -> bool {
        self.redis_client.is_available()
    }

    /// Whether the configured endpoint was rejected as an unsupported topology
    /// (Redis Cluster). Surfaced in degradation diagnostics so an operator can
    /// tell a misconfiguration apart from an outage.
    fn is_topology_unsupported(&self) -> bool {
        self.redis_client.is_topology_unsupported()
    }

    fn health_check_interval(&self) -> Duration {
        self.health_check_interval
    }
}

pub struct FailoverLimiter<K, A>
where
    K: Eq + Hash,
    A: RateLimitAlgorithm,
{
    plugin_name: &'static str,
    primary: RedisLimiter<A>,
    /// Shared with every compatible plugin-cache generation for this policy
    /// identity, so a reload cannot hand callers a fresh local budget.
    fallback: Arc<LocalLimiter<K, A>>,
    /// What happens when the centralized store cannot be consulted. Under the
    /// [`RedisFailurePolicy::FailClosed`] setting the `fallback` limiter is
    /// retained but never consulted for admission — the plugin's cleanup and
    /// capacity helpers still operate on it, and a policy change rebuilds the
    /// instance.
    failure_policy: RedisFailurePolicy,
    /// Edge-detection mirror for the observer's recovery log line **only**.
    ///
    /// Admission is gated on `RedisLimiter::is_available` — the client's own
    /// semantic signal — and never on this flag. Gating on both used to latch a
    /// second recovery delay: an ordinary command failure makes the client
    /// unavailable, the client republishes availability at most one health
    /// interval later, and this independent observer needed a further interval
    /// before it mirrored the recovery. Under the fail-closed default that
    /// turned routine socket recycling into roughly two intervals of blanket
    /// refusals. The mirror is now purely a logging latch.
    observed_available: Arc<AtomicBool>,
    fallback_warned: Arc<AtomicBool>,
    /// Abort handle for the failover health observer; aborted on Drop. Set
    /// once by [`Self::start_health_observer`] from the owning plugin's
    /// `commit_background_tasks`, never by construction (issue #6616), so
    /// admin / CP validation that builds and drops a limiter spawns nothing.
    health_observer_abort: OnceLock<tokio::task::AbortHandle>,
}

impl<K, A> FailoverLimiter<K, A>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    A: RateLimitAlgorithm,
{
    pub fn new(
        plugin_name: &'static str,
        primary: RedisLimiter<A>,
        fallback: Arc<LocalLimiter<K, A>>,
        failure_policy: RedisFailurePolicy,
    ) -> Self {
        let observed_available = Arc::new(AtomicBool::new(true));
        let fallback_warned = Arc::new(AtomicBool::new(false));

        Self {
            plugin_name,
            primary,
            fallback,
            failure_policy,
            observed_available,
            fallback_warned,
            health_observer_abort: OnceLock::new(),
        }
    }

    /// Log the degradation once per outage and report whether admission may
    /// continue on per-process state.
    fn degraded_allows_local(&self) -> bool {
        let first = !self.fallback_warned.swap(true, Ordering::Relaxed);
        match self.failure_policy {
            RedisFailurePolicy::FailClosed => {
                if first {
                    warn!(
                        plugin = self.plugin_name,
                        topology_unsupported = self.primary.is_topology_unsupported(),
                        "Redis rate limiting unavailable — denying under \
                         `redis_failure_policy=fail_closed`"
                    );
                }
                false
            }
            RedisFailurePolicy::LocalFallback => {
                if first {
                    warn!(
                        plugin = self.plugin_name,
                        topology_unsupported = self.primary.is_topology_unsupported(),
                        "Redis rate limiting unavailable — falling back to local in-memory state \
                         under `redis_failure_policy=local_fallback`; the configured budget is \
                         now enforced once per gateway process"
                    );
                }
                true
            }
        }
    }

    #[cfg(test)]
    pub async fn check(&self, local_key: K, redis_key: &str, op: &A::Op) -> RateLimitOutcome {
        // Single authoritative gate: the client's own semantic availability. It
        // reads false while the topology is terminal, so a refused endpoint can
        // never be consulted, and it reads true the moment the client itself
        // recovers — no second observer interval in front of admission.
        if self.primary.is_available() {
            match self.primary.check(redis_key, op).await {
                // Re-check the terminal flag at the success boundary: a task
                // that proved an unsupported topology while this operation was
                // in flight must not be overruled by its result.
                Ok(result) if !self.primary.is_topology_unsupported() => {
                    self.fallback_warned.store(false, Ordering::Relaxed);
                    return result;
                }
                // The client marked itself unavailable (or terminal) on this
                // failure, so the next request re-reads that signal directly.
                Ok(_) | Err(()) => {}
            }
        }

        if !self.degraded_allows_local() {
            return RateLimitOutcome::deny_enforcement_unavailable();
        }

        let mut outcome = self.fallback.check(local_key, op);
        outcome.local_fallback = true;
        outcome
    }

    /// Prefer Redis when healthy; otherwise atomically cap distinct local
    /// fallback keys, reporting whether THIS decision was served on the
    /// per-process budget.
    ///
    /// The provenance is produced here rather than reconstructed by the caller
    /// because this is the only place that knows it: once the centralized arm
    /// has returned `Err(())` and control has fallen through, the client's own
    /// availability signal may already read healthy again (or never have gone
    /// unhealthy at all, as with a staleness rollover). See
    /// [`RateLimitDecision`].
    pub async fn check_with_local_capacity_attributed(
        &self,
        local_key: K,
        redis_key: &str,
        op: &A::Op,
        max_entries: usize,
    ) -> RateLimitDecision {
        // See `check`: `is_available()` is the only admission gate, and a
        // concurrent topology rejection wins over an in-flight success.
        if self.primary.is_available() {
            match self.primary.check(redis_key, op).await {
                Ok(result) if !self.primary.is_topology_unsupported() => {
                    self.fallback_warned.store(false, Ordering::Relaxed);
                    return RateLimitDecision::centralized(result);
                }
                Ok(_) | Err(()) => {}
            }
        }

        if !self.degraded_allows_local() {
            let refusal = RateLimitOutcome::deny_enforcement_unavailable();
            return RateLimitDecision::centralized(refusal);
        }

        // Past this point THIS decision is on the per-process budget, whether
        // or not it produces an outcome that can carry the marker.
        RateLimitDecision::fallback(
            self.fallback
                .check_at_with_capacity(local_key, op, Instant::now(), max_entries)
                .map(|mut outcome| {
                    outcome.local_fallback = true;
                    outcome
                }),
        )
    }

    /// See [`RateLimitBackend::local_fallback_active`].
    fn local_fallback_active(&self) -> bool {
        // `is_available()` is the same authoritative signal admission gates on,
        // and it already reads false for a terminal topology rejection, so a
        // refused endpoint counts as "in fallback" too. Under `fail_closed`
        // there is no fallback budget to attribute a refusal to: that path
        // returns `deny_enforcement_unavailable` and never reaches a capacity
        // denial.
        matches!(self.failure_policy, RedisFailurePolicy::LocalFallback)
            && !self.primary.is_available()
    }

    pub fn tracked_keys_count(&self) -> usize {
        self.fallback.tracked_keys_count()
    }

    pub fn prune_local_stale_at(&self, now: Instant) {
        self.fallback.prune_stale_at(now);
    }

    pub fn contains_local_key(&self, key: &K) -> bool {
        self.fallback.contains_key(key)
    }

    /// See [`LocalLimiter::remove_key`].
    pub fn remove_local_key(&self, key: &K) {
        self.fallback.remove_key(key);
    }

    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub(crate) fn map_len_for_test(&self) -> usize {
        self.fallback.map_len_for_test()
    }

    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub(crate) fn all_shard_len_calls_for_test(&self) -> usize {
        self.fallback.all_shard_len_calls_for_test()
    }

    pub fn warmup_hostname(&self) -> Option<String> {
        self.primary.warmup_hostname()
    }

    /// Shared Redis client Arc for lifecycle tests (strong-count / Weak proofs).
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub fn redis_client_arc_for_test(&self) -> Arc<RedisRateLimitClient> {
        Arc::clone(&self.primary.redis_client)
    }

    /// Abort handle for the failover observer, when started (tests).
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub fn health_observer_abort_for_test(&self) -> Option<tokio::task::AbortHandle> {
        self.health_observer_abort.get().cloned()
    }

    /// Log-only observer: reports the availability edge once per outage.
    ///
    /// It deliberately gates nothing. Admission reads
    /// `RedisLimiter::is_available` directly on every request, so a recovery
    /// this task has not observed yet is already eligible for centralized
    /// enforcement; the task exists so operators still get one "recovered" line
    /// per outage even for a policy that sees no traffic in between.
    ///
    /// Idempotent: a second call (or a racing one) keeps the first observer
    /// and aborts its own.
    pub fn start_health_observer(&self) {
        if self.health_observer_abort.get().is_some() {
            return;
        }
        let plugin_name = self.plugin_name;
        let observed_available = Arc::clone(&self.observed_available);
        let fallback_warned = Arc::clone(&self.fallback_warned);
        // Observe availability without retaining the full Redis client (and its
        // cached connections / credentials) after this limiter is dropped. The
        // signal is semantic: it cannot read available while the endpoint's
        // topology is terminal, so this observer can never advertise a false
        // recovery for an endpoint the client refused.
        let availability = self.primary.redis_client.availability_signal();
        let interval = self.primary.health_check_interval();

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            warn!(
                plugin = plugin_name,
                "Redis rate limiting health observer not started because no Tokio runtime is active"
            );
            return;
        };

        let join = handle.spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let is_available = availability.is_available();
                let was_healthy = observed_available.swap(is_available, Ordering::Relaxed);
                if is_available && !was_healthy {
                    fallback_warned.store(false, Ordering::Relaxed);
                    info!(plugin = plugin_name, "Redis rate limiting recovered");
                }
            }
        });
        if let Err(duplicate) = self.health_observer_abort.set(join.abort_handle()) {
            duplicate.abort();
        }
    }
}

impl<K, A> Drop for FailoverLimiter<K, A>
where
    K: Eq + Hash,
    A: RateLimitAlgorithm,
{
    fn drop(&mut self) {
        if let Some(abort) = self.health_observer_abort.take() {
            abort.abort();
        }
    }
}

/// Process registry of live local rate-limit state for one `(key, algorithm)`
/// pair, keyed by stable policy identity.
///
/// Entries are `Weak`, so a limiter survives only while a plugin instance still
/// owns it. A removed policy's counters are therefore freed as soon as its last
/// instance is dropped — nothing here keeps a strong reference.
///
/// What outlives a dropped limiter is only its dead `Weak` entry. A resolution
/// always prunes the identity it resolves, and one resolution in every
/// `live + 1` sweeps every identity, where `live` is what the previous sweep
/// retained. Dead entries of identities nobody resolves again are thus bounded
/// by that count and always reclaimed by later resolutions, while a reload of N
/// policies does O(N) liveness checks rather than N sweeps of N entries.
///
/// The lock is taken at plugin construction/reload only. The request path holds
/// the resolved `Arc` and never touches this map.
///
/// Public only because [`SharedLocalLimiterState::registry`] names it; every
/// operation on it is module-private.
pub struct LocalLimiterRegistry<K, A>
where
    K: Eq + Hash,
    A: RateLimitAlgorithm,
{
    generations: OnceLock<Mutex<RegisteredGenerations<K, A>>>,
}

/// The state behind [`LocalLimiterRegistry`]'s lock.
struct RegisteredGenerations<K, A>
where
    K: Eq + Hash,
    A: RateLimitAlgorithm,
{
    /// Policy identity -> every retained semantic generation for it, as
    /// `(compatibility fingerprint, weak limiter)`.
    #[allow(clippy::type_complexity)]
    // the shape is the contract; naming it needs a bounded alias
    by_identity: HashMap<String, Vec<(String, Weak<LocalLimiter<K, A>>)>>,
    /// Resolutions left that prune only their own identity before the next one
    /// sweeps them all.
    resolutions_until_sweep: usize,
    /// `Weak` liveness checks performed while pruning.
    #[cfg(test)]
    liveness_checks: usize,
}

impl<K, A> RegisteredGenerations<K, A>
where
    K: Eq + Hash,
    A: RateLimitAlgorithm,
{
    fn new() -> Self {
        Self {
            by_identity: HashMap::new(),
            resolutions_until_sweep: 0,
            #[cfg(test)]
            liveness_checks: 0,
        }
    }

    /// Prune ahead of resolving `identity`. That identity never holds a dead
    /// generation afterwards; the others are swept once the budget runs out.
    fn prune_for_resolution(&mut self, identity: &str) {
        if self.resolutions_until_sweep == 0 {
            self.sweep();
            return;
        }
        self.resolutions_until_sweep -= 1;
        if let Some(entries) = self.by_identity.get_mut(identity) {
            #[cfg(test)]
            {
                self.liveness_checks += entries.len();
            }
            entries.retain(|(_, weak)| weak.strong_count() > 0);
            if entries.is_empty() {
                self.by_identity.remove(identity);
            }
        }
    }

    /// Drop every generation whose limiter has no live owner, and every
    /// identity left with none.
    fn sweep(&mut self) {
        #[cfg(test)]
        {
            self.liveness_checks += self.by_identity.values().map(Vec::len).sum::<usize>();
        }
        let mut live = 0;
        self.by_identity.retain(|_, entries| {
            entries.retain(|(_, weak)| weak.strong_count() > 0);
            live += entries.len();
            !entries.is_empty()
        });
        self.resolutions_until_sweep = live;
    }
}

impl<K, A> LocalLimiterRegistry<K, A>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    A: RateLimitAlgorithm,
{
    const fn new() -> Self {
        Self {
            generations: OnceLock::new(),
        }
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, RegisteredGenerations<K, A>> {
        self.generations
            .get_or_init(|| Mutex::new(RegisteredGenerations::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Resolve the limiter for one policy identity and semantic fingerprint.
    ///
    /// A compatible reload generation inherits the live limiter, so an already
    /// consumed budget keeps rejecting. A semantic change resolves onto a fresh
    /// limiter and registers a second generation for the identity, so a retired
    /// generation's still-installed instance keeps enforcing on the state it
    /// admitted against and can never corrupt the replacement policy. Every
    /// live generation is retained (not just the last), so while A and B are
    /// concurrently live another A construction recovers A's budget rather
    /// than minting a third empty domain.
    fn resolve(
        &self,
        namespace: &str,
        plugin_name: &str,
        config_id: &str,
        fingerprint: String,
        build: impl FnOnce() -> LocalLimiter<K, A>,
    ) -> Arc<LocalLimiter<K, A>> {
        let identity = local_limiter_policy_identity(namespace, plugin_name, config_id);
        let mut guard = self.locked();
        guard.prune_for_resolution(&identity);
        if let Some(existing) = guard.by_identity.get(&identity).and_then(|generations| {
            generations
                .iter()
                .find(|(known, _)| *known == fingerprint)
                .and_then(|(_, weak)| weak.upgrade())
        }) {
            return existing;
        }
        let resets_live_budget = guard
            .by_identity
            .get(&identity)
            .is_some_and(|generations| !generations.is_empty());
        let limiter = Arc::new(build());
        if resets_live_budget {
            info!(
                namespace = %namespace,
                plugin = %plugin_name,
                config_id = %config_id,
                "Rate-limit policy semantics changed; starting a fresh local budget"
            );
        }
        guard
            .by_identity
            .entry(identity)
            .or_default()
            .push((fingerprint, Arc::downgrade(&limiter)));
        limiter
    }

    /// Number of still-live semantic generations retained for `identity`.
    fn live_generations(&self, identity: &str) -> usize {
        let mut guard = self.locked();
        guard.sweep();
        guard
            .by_identity
            .get(identity)
            .map(|generations| generations.len())
            .unwrap_or(0)
    }
}

/// A rate-limit algorithm whose local enforcement state can be inherited by a
/// compatible plugin-cache generation.
///
/// Each implementation owns a *distinct, statically typed* registry, so two
/// algorithms can never observe one another's state and no downcast is
/// involved. Two plugin kinds that happen to share one algorithm type (the
/// three `DynamicHttpRateLimitAlgorithm` consumers) are separated by the
/// plugin name carried in the policy identity — see
/// [`local_limiter_policy_identity`].
pub trait SharedLocalLimiterState: RateLimitAlgorithm + Clone + Sized {
    /// Local limiter key type this algorithm is enforced with.
    type Key: Eq + Hash + Clone + Send + Sync + 'static;

    /// The process registry for this exact `(Key, Self)` pair.
    fn registry() -> &'static LocalLimiterRegistry<Self::Key, Self>;
}

/// Stable policy identity for local rate-limit state.
///
/// The components are trusted configuration — namespace, plugin kind, and the
/// configured plugin-config resource id — never request-controlled data, an
/// allocation address, or construction order. NUL cannot appear in any of them,
/// so the joined form is unambiguous: two tenants that reuse a bare
/// plugin-config id stay in separate enforcement domains, and two limiter
/// plugin kinds that share one id never collide.
fn local_limiter_policy_identity(namespace: &str, plugin_name: &str, config_id: &str) -> String {
    format!("{namespace}\0{plugin_name}\0{config_id}")
}

/// Canonical description of one policy's **effective** local enforcement
/// semantics, built by the plugin after its own parsing, defaulting, and
/// normalization have already run.
///
/// Raw configuration syntax is deliberately not an input. Two configurations
/// that parse to the same enforcement — an omitted optional field and its
/// explicit effective default, a value the parser lower-cases or trims, an
/// omitted rate map and an explicit empty one — describe the same budget and
/// must keep the same counters, or config churn alone would mint a fresh
/// budget without changing what is enforced. Conversely any value the parser
/// keeps is encoded here, so a real enforcement change still isolates.
///
/// Fields are self-delimiting and sorted by label before hashing, so neither
/// the order a plugin records them in nor a hash-map iteration order can change
/// the result. Never record a credential, URL, username, password, or TLS
/// material: this value feeds [`local_limiter_fingerprint`], and the shared
/// Redis posture is added there rather than by a plugin.
#[derive(Debug, Default)]
pub struct LocalStateSemantics {
    fields: Vec<(&'static str, Vec<u8>)>,
}

impl LocalStateSemantics {
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, label: &'static str, encoded: Vec<u8>) {
        debug_assert!(
            !RATE_LIMIT_REDIS_CONFIG_KEYS.contains(&label),
            "local rate-limit compatibility must not record shared Redis config fields; the \
             enforcement posture is added by local_limiter_fingerprint"
        );
        debug_assert!(
            !self.fields.iter().any(|(known, _)| *known == label),
            "duplicate local rate-limit semantic label"
        );
        self.fields.push((label, encoded));
    }

    /// Record an already-normalized effective string (a parsed enum rendered
    /// canonically, not the operator's raw spelling).
    pub fn text(&mut self, label: &'static str, value: &str) {
        self.push(label, value.as_bytes().to_vec());
    }

    /// Record an effective integer parameter (the value after defaulting).
    pub fn u64(&mut self, label: &'static str, value: u64) {
        self.push(label, value.to_le_bytes().to_vec());
    }

    /// Record an effective optional integer parameter. Unset is a distinct
    /// enforcement state from any set value (an unlimited axis is not a
    /// bounded one), so it is encoded distinctly rather than as zero.
    pub fn optional_u64(&mut self, label: &'static str, value: Option<u64>) {
        let mut encoded = Vec::with_capacity(9);
        match value {
            Some(value) => {
                encoded.push(1);
                encoded.extend_from_slice(&value.to_le_bytes());
            }
            None => encoded.push(0),
        }
        self.push(label, encoded);
    }

    /// Record one window list (limit + duration per window, in the order the
    /// limiter evaluates them).
    pub fn windows(&mut self, label: &'static str, specs: &[RateLimitWindowSpec]) {
        self.push(label, encode_window_specs(specs));
    }

    /// Record a keyed set of window lists (per consumer, per operation, per
    /// method). Entries are sorted by key, so a hash-map iteration order can
    /// never change the fingerprint, and an omitted map and an explicit empty
    /// map both encode as zero entries.
    pub fn window_map<'a, I>(&mut self, label: &'static str, entries: I)
    where
        I: IntoIterator<Item = (&'a str, &'a [RateLimitWindowSpec])>,
    {
        let mut entries: Vec<(&str, &[RateLimitWindowSpec])> = entries.into_iter().collect();
        entries.sort_by_key(|(key, _)| *key);
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        for (key, specs) in entries {
            encoded.extend_from_slice(&(key.len() as u64).to_le_bytes());
            encoded.extend_from_slice(key.as_bytes());
            let specs = encode_window_specs(specs);
            encoded.extend_from_slice(&(specs.len() as u64).to_le_bytes());
            encoded.extend_from_slice(&specs);
        }
        self.push(label, encoded);
    }
}

/// Self-delimiting encoding of one window list. Durations are encoded in
/// nanoseconds so a sub-second window can never collide with a whole-second one.
fn encode_window_specs(specs: &[RateLimitWindowSpec]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(8 + specs.len() * 24);
    encoded.extend_from_slice(&(specs.len() as u64).to_le_bytes());
    for spec in specs {
        encoded.extend_from_slice(&spec.limit.to_le_bytes());
        encoded.extend_from_slice(&spec.duration.as_nanos().to_le_bytes());
    }
    encoded
}

/// Canonical, non-reversible fingerprint of everything that changes what local
/// enforcement state *means* for one policy.
///
/// Inputs are the plugin's effective enforcement semantics
/// ([`LocalStateSemantics`], built after validation) plus the shared posture
/// resolved here: whether a centralized store is authoritative, and — only when
/// it is — the outage policy that decides whether the local map is ever an
/// admission domain and any explicitly configured Redis key prefix that names
/// the counter domain. The default prefix is already determined by the stable
/// policy identity and is therefore not a separate input.
///
/// `redis_failure_policy` is deliberately *conditional*. With `sync_mode: local`
/// there is no centralized store to lose, the local map is the sole enforcement
/// domain under every posture, and the field changes nothing that is enforced —
/// so toggling it must not discard a live budget. Once Redis is enabled it
/// decides whether the local map can admit at all during an outage, which is a
/// real change in what the retained counters mean, so it isolates.
///
/// Secret-bearing configuration is never an input: `redis_url`,
/// `redis_username`, `redis_password`, and the TLS material keys are excluded
/// by construction, and [`LocalStateSemantics::push`] debug-asserts that no
/// plugin records a shared Redis config field. The output is a SHA-256 hex
/// digest: it is compared for equality only, is never logged, and carries no
/// configuration text.
fn local_limiter_fingerprint(
    plugin_name: &str,
    semantics: &LocalStateSemantics,
    redis_enabled: bool,
    failure_policy: RedisFailurePolicy,
    explicit_redis_key_prefix: Option<&str>,
) -> String {
    use crate::fips::approved::Sha256;

    let mut hasher = Sha256::new();
    // Length-prefixed framing: no component can be re-read as part of another.
    let mut absorb = |label: &str, value: &[u8]| {
        hasher.update((label.len() as u64).to_le_bytes());
        hasher.update(label.as_bytes());
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value);
    };
    absorb("v", b"ferrum-edge/rate-limit/local-state/v2");
    absorb("plugin", plugin_name.as_bytes());
    absorb("redis", if redis_enabled { b"1" } else { b"0" });
    if redis_enabled {
        absorb(
            "failure_policy",
            match failure_policy {
                RedisFailurePolicy::FailClosed => b"fail_closed".as_slice(),
                RedisFailurePolicy::LocalFallback => b"local_fallback".as_slice(),
            },
        );
        if let Some(redis_key_prefix) = explicit_redis_key_prefix {
            absorb("redis_key_prefix", redis_key_prefix.as_bytes());
        }
    }
    // Sorted by label so the order a plugin records its semantics in is not
    // itself a compatibility input.
    let mut fields: Vec<(&str, &[u8])> = semantics
        .fields
        .iter()
        .map(|(label, encoded)| (*label, encoded.as_slice()))
        .collect();
    fields.sort_by_key(|(label, _)| *label);
    for (label, encoded) in fields {
        absorb(label, encoded);
    }
    hex::encode(hasher.finalize())
}

/// Number of retained live generations for one policy identity. Test-only
/// lifecycle probe; production code never inspects the registry.
pub(crate) fn shared_local_limiter_generations_for_test<A>(
    namespace: &str,
    plugin_name: &str,
    config_id: &str,
) -> usize
where
    A: SharedLocalLimiterState,
{
    let identity = local_limiter_policy_identity(namespace, plugin_name, config_id);
    A::registry().live_generations(&identity)
}

impl SharedLocalLimiterState for DynamicHttpRateLimitAlgorithm {
    type Key = String;

    fn registry() -> &'static LocalLimiterRegistry<String, Self> {
        static REGISTRY: LocalLimiterRegistry<String, DynamicHttpRateLimitAlgorithm> =
            LocalLimiterRegistry::new();
        &REGISTRY
    }
}

impl SharedLocalLimiterState for AiTokenRateAlgorithm {
    type Key = String;

    fn registry() -> &'static LocalLimiterRegistry<String, Self> {
        static REGISTRY: LocalLimiterRegistry<String, AiTokenRateAlgorithm> =
            LocalLimiterRegistry::new();
        &REGISTRY
    }
}

impl SharedLocalLimiterState for WsFrameRateAlgorithm {
    type Key = WsRateLimitKey;

    fn registry() -> &'static LocalLimiterRegistry<WsRateLimitKey, Self> {
        static REGISTRY: LocalLimiterRegistry<WsRateLimitKey, WsFrameRateAlgorithm> =
            LocalLimiterRegistry::new();
        &REGISTRY
    }
}

impl SharedLocalLimiterState for UdpRateLimitAlgorithm {
    /// The masked client address itself (IPv4 host, IPv6 `ipv6_prefix`
    /// network): fixed-size and `Copy`, so a datagram's key is never parsed,
    /// formatted, or allocated on the hot path.
    type Key = std::net::IpAddr;

    fn registry() -> &'static LocalLimiterRegistry<std::net::IpAddr, Self> {
        static REGISTRY: LocalLimiterRegistry<std::net::IpAddr, UdpRateLimitAlgorithm> =
            LocalLimiterRegistry::new();
        &REGISTRY
    }
}

pub enum RateLimitBackend<K, A>
where
    K: Eq + Hash,
    A: RateLimitAlgorithm,
{
    Local(Arc<LocalLimiter<K, A>>),
    Failover(FailoverLimiter<K, A>),
}

impl<K, A> RateLimitBackend<K, A>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    A: RateLimitAlgorithm + Clone,
{
    #[allow(dead_code)] // direct/test construction; production factory supplies the config id
    pub fn from_plugin_config(
        plugin_name: &'static str,
        config: &Value,
        http_client: &PluginHttpClient,
        algorithm: A,
    ) -> Result<Self, String> {
        Self::from_plugin_config_with_config_id(
            plugin_name,
            STANDALONE_RATE_LIMIT_CONFIG_ID,
            config,
            http_client,
            algorithm,
        )
    }

    /// [`Self::from_plugin_config`] with the stable plugin-config resource id
    /// that isolates this policy's default Redis key space from sibling
    /// instances of the same plugin type. See [`RedisLimiter::new_with_config_id`].
    pub fn from_plugin_config_with_config_id(
        plugin_name: &'static str,
        config_id: &str,
        config: &Value,
        http_client: &PluginHttpClient,
        algorithm: A,
    ) -> Result<Self, String> {
        // Normalize once via PluginHttpClient so local-only and Redis-fallback
        // maps share the same effective FERRUM_POOL_SHARD_AMOUNT.
        let shard_amount = http_client.pool_shard_amount();
        // Validated regardless of sync_mode so a later toggle cannot activate an
        // unchecked value.
        let failure_policy = parse_redis_failure_policy(plugin_name, config)?;
        let local = Arc::new(LocalLimiter::new(algorithm.clone(), shard_amount));
        match RedisLimiter::new_with_config_id(
            plugin_name,
            config_id,
            config,
            http_client,
            algorithm,
        ) {
            Ok(Some(redis)) => Ok(Self::Failover(FailoverLimiter::new(
                plugin_name,
                redis,
                local,
                failure_policy,
            ))),
            Ok(None) => Ok(Self::Local(local)),
            Err(err) => Err(err),
        }
    }

    /// [`Self::from_plugin_config_with_config_id`] that additionally inherits
    /// live *local* enforcement state from a compatible plugin-cache
    /// generation for the same stable policy identity.
    ///
    /// Every path that reconstructs a plugin instance — a full reload
    /// (file-mode `SIGHUP`, a DP full CP snapshot, a rejected-delta fallback),
    /// a global plugin-config change or deletion anywhere in the namespace, or
    /// a change to the owning proxy's associations — used to hand every caller
    /// a brand new empty budget. The configured ceiling then became effectively
    /// unbounded for anyone able to churn configuration. State is now owned by
    /// the policy, not by the instance the cache happened to construct.
    ///
    /// `namespace` is `None` only for construction entry points that have no
    /// stable policy identity, including direct/test and standalone validation
    /// helpers. Those keep private state. Security-composition candidate
    /// validation and production [`crate::plugin_cache::PluginCache`] builds
    /// supply the config's validated identity; candidates can resolve retained
    /// state but never run traffic or mutate its counters.
    ///
    /// `semantics` carries this plugin's **effective** enforcement parameters —
    /// limit dimension, windows, maximums, algorithm parameters, and any
    /// plugin-specific shaping — as they are after the plugin's own parsing,
    /// defaulting, and normalization. It is deliberately not raw config syntax:
    /// two configurations that parse to the same enforcement keep one budget,
    /// so config churn alone cannot mint a fresh one. Together with the shared
    /// posture resolved here (`sync_mode`, and when Redis is enabled the
    /// failure posture and any explicitly configured key prefix) it forms the
    /// compatibility fingerprint: a real enforcement change isolates
    /// immediately onto fresh state, while an unrelated config, ordering, or
    /// HTTP-client rebuild inherits the live budget. Never record a
    /// secret-bearing value there (see [`local_limiter_fingerprint`]).
    pub fn from_plugin_config_with_policy_identity(
        plugin_name: &'static str,
        namespace: Option<&str>,
        config_id: &str,
        config: &Value,
        http_client: &PluginHttpClient,
        algorithm: A,
        semantics: &LocalStateSemantics,
    ) -> Result<Self, String>
    where
        A: SharedLocalLimiterState<Key = K>,
    {
        let shard_amount = http_client.pool_shard_amount();
        let failure_policy = parse_redis_failure_policy(plugin_name, config)?;
        // Resolved before any state is registered so a rejected Redis config
        // cannot register a generation for this identity at all.
        let redis = RedisLimiter::new_with_config_id(
            plugin_name,
            config_id,
            config,
            http_client,
            algorithm.clone(),
        )?;
        let explicit_redis_key_prefix = config.get("redis_key_prefix").and_then(Value::as_str);
        let local = match namespace {
            Some(namespace) => A::registry().resolve(
                namespace,
                plugin_name,
                config_id,
                local_limiter_fingerprint(
                    plugin_name,
                    semantics,
                    redis.is_some(),
                    failure_policy,
                    explicit_redis_key_prefix,
                ),
                // Shard count is the process-wide FERRUM_POOL_SHARD_AMOUNT and
                // is therefore identical for every generation in this process;
                // it is deliberately not a compatibility input, because
                // resetting a live budget is the very failure being fixed.
                || LocalLimiter::new(algorithm.clone(), shard_amount),
            ),
            None => Arc::new(LocalLimiter::new(algorithm.clone(), shard_amount)),
        };
        match redis {
            Some(redis) => Ok(Self::Failover(FailoverLimiter::new(
                plugin_name,
                redis,
                local,
                failure_policy,
            ))),
            None => Ok(Self::Local(local)),
        }
    }

    /// Whether this backend enforces on the same local state as `other`.
    ///
    /// A compatible reload generation for one policy identity must share; an
    /// unrelated policy, tenant, plugin kind, or semantically changed policy
    /// must not. Not a production API.
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub(crate) fn shares_local_state_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(self.local_state_arc(), other.local_state_arc())
    }

    /// Exclusive entry-guard acquisitions on the local/fallback map.
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub(crate) fn exclusive_entry_calls_for_test(&self) -> usize {
        self.local_state_arc().exclusive_entry_calls_for_test()
    }

    fn local_state_arc(&self) -> &Arc<LocalLimiter<K, A>> {
        match self {
            Self::Local(local) => local,
            Self::Failover(failover) => &failover.fallback,
        }
    }

    /// Effective `redis_failure_policy`, or `None` when this backend is
    /// local-only (no centralized store to lose).
    ///
    /// Exposed so external coverage can pin each plugin's effective default —
    /// `local_fallback` for `rate_limiting`, `fail_closed` for the other five
    /// rate-limit roots — and that an explicit setting reaches the backend.
    pub fn redis_failure_policy(&self) -> Option<RedisFailurePolicy> {
        match self {
            Self::Local(_) => None,
            Self::Failover(failover) => Some(failover.failure_policy),
        }
    }

    /// Whether admission is CURRENTLY being served from the per-process
    /// fallback budget: a Redis-backed policy whose centralized store cannot be
    /// consulted and whose `redis_failure_policy` admits locally.
    ///
    /// This is an OBSERVABILITY question about the backend right now, not the
    /// provenance of a decision. Do not attribute a refusal with it: a
    /// per-decision `Err(())` — a staleness rollover, a short or unpairable
    /// reply — routes that request onto the fallback budget while successful
    /// transactions keep this signal true, so the attribution would be dropped
    /// exactly where degraded enforcement is least visible. A decision's own
    /// provenance travels with it in [`RateLimitDecision::local_fallback`].
    ///
    /// A local-only backend has no centralized store to lose and reads `false`.
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub fn local_fallback_active(&self) -> bool {
        match self {
            Self::Local(_) => false,
            Self::Failover(failover) => failover.local_fallback_active(),
        }
    }

    /// Effective Redis key prefix, or `None` when this backend is local-only.
    ///
    /// Exposed so policy-isolation coverage can prove that two independent
    /// plugin configs of the same type do not share a default key space.
    pub fn redis_key_prefix(&self) -> Option<&str> {
        match self {
            Self::Local(_) => None,
            Self::Failover(failover) => Some(failover.primary.key_prefix()),
        }
    }

    /// Shard count of the local-only map or Redis-fallback map. Test-only so
    /// production builds do not expose limiter debug state.
    #[cfg(test)]
    pub fn local_map_shard_amount(&self) -> usize {
        match self {
            Self::Local(local) => local.shard_amount(),
            Self::Failover(failover) => failover.fallback.shard_amount(),
        }
    }

    /// Check through Redis when available, or reserve a bounded local/fallback
    /// entry slot atomically, reporting whether the decision was served on the
    /// per-process fallback budget.
    ///
    /// `rate_limiting` is the plugin that attributes every decision it serves
    /// on that budget — admissions, quota refusals, and the capacity `429` an
    /// unseen key gets at `MAX_STATE_ENTRIES` — so it reads the provenance
    /// here. The other five Redis-backed rate-limit roots default to
    /// `fail_closed` and publish no fallback attribution, and use
    /// [`Self::check_with_redis_key_and_local_capacity`].
    pub async fn check_with_redis_key_and_local_capacity_attributed<F>(
        &self,
        local_key: K,
        redis_key: F,
        op: &A::Op,
        max_entries: usize,
    ) -> RateLimitDecision
    where
        F: FnOnce() -> String,
    {
        match self {
            Self::Local(local) => {
                let outcome =
                    local.check_at_with_capacity(local_key, op, Instant::now(), max_entries);
                RateLimitDecision::local_only(outcome)
            }
            Self::Failover(failover) => {
                let redis_key = redis_key();
                failover
                    .check_with_local_capacity_attributed(local_key, &redis_key, op, max_entries)
                    .await
            }
        }
    }

    /// Same as [`Self::check_with_redis_key_and_local_capacity_attributed`] when
    /// the local key and Redis key are identical `String`s, avoiding an extra
    /// `String::clone()` on the local hot path.
    pub async fn check_same_key_with_local_capacity_attributed(
        &self,
        key: String,
        op: &A::Op,
        max_entries: usize,
    ) -> RateLimitDecision
    where
        K: From<String>,
    {
        match self {
            Self::Local(local) => {
                let outcome =
                    local.check_at_with_capacity(K::from(key), op, Instant::now(), max_entries);
                RateLimitDecision::local_only(outcome)
            }
            Self::Failover(failover) => {
                let redis_key = key.clone();
                failover
                    .check_with_local_capacity_attributed(K::from(key), &redis_key, op, max_entries)
                    .await
            }
        }
    }

    /// [`Self::check_with_redis_key_and_local_capacity_attributed`] without the
    /// provenance. None denies only a previously unseen local key.
    pub async fn check_with_redis_key_and_local_capacity<F>(
        &self,
        local_key: K,
        redis_key: F,
        op: &A::Op,
        max_entries: usize,
    ) -> Option<RateLimitOutcome>
    where
        F: FnOnce() -> String,
    {
        let attributed = self.check_with_redis_key_and_local_capacity_attributed(
            local_key,
            redis_key,
            op,
            max_entries,
        );
        attributed.await.outcome
    }

    pub fn tracked_keys_count(&self) -> usize {
        match self {
            Self::Local(local) => local.tracked_keys_count(),
            Self::Failover(failover) => failover.tracked_keys_count(),
        }
    }

    pub fn prune_stale_at(&self, now: Instant) {
        match self {
            Self::Local(local) => local.prune_stale_at(now),
            Self::Failover(failover) => failover.prune_local_stale_at(now),
        }
    }

    /// Seed or refresh a local/fallback key at a controllable instant.
    ///
    /// Test-support only: production admission always uses wall-clock `check`.
    pub fn check_local_at(&self, key: K, op: &A::Op, now: Instant) -> RateLimitOutcome {
        match self {
            Self::Local(local) => local.check_at(key, op, now),
            Self::Failover(failover) => failover.fallback.check_at(key, op, now),
        }
    }

    /// Local operation with an explicit hard cap. Also used for terminal AI
    /// accounting when centralized enforcement is unavailable; admission still
    /// goes through the configured failover policy.
    pub fn check_local_at_with_capacity(
        &self,
        key: K,
        op: &A::Op,
        now: Instant,
        max_entries: usize,
    ) -> Option<RateLimitOutcome> {
        match self {
            Self::Local(local) => local.check_at_with_capacity(key, op, now, max_entries),
            Self::Failover(failover) => {
                failover
                    .fallback
                    .check_at_with_capacity(key, op, now, max_entries)
            }
        }
    }

    pub fn contains_local_key(&self, key: &K) -> bool {
        match self {
            Self::Local(local) => local.contains_key(key),
            Self::Failover(failover) => failover.contains_local_key(key),
        }
    }

    /// Release one local/fallback key that can never be charged again. See
    /// [`LocalLimiter::remove_key`]; centralized Redis counters are left to
    /// their own TTL.
    pub fn remove_local_key(&self, key: &K) {
        match self {
            Self::Local(local) => local.remove_key(key),
            Self::Failover(failover) => failover.remove_local_key(key),
        }
    }

    /// All-shard map length for test reconciliation only.
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub(crate) fn map_len_for_test(&self) -> usize {
        match self {
            Self::Local(local) => local.map_len_for_test(),
            Self::Failover(failover) => failover.map_len_for_test(),
        }
    }

    /// All-shard `DashMap::len()` call counter for hot-path regression tests.
    #[allow(dead_code)] // used only by external tests; dead in binary test target
    pub fn all_shard_len_calls_for_test(&self) -> usize {
        match self {
            Self::Local(local) => local.all_shard_len_calls_for_test(),
            Self::Failover(failover) => failover.all_shard_len_calls_for_test(),
        }
    }

    pub fn warmup_hostname(&self) -> Option<String> {
        match self {
            Self::Local(_) => None,
            Self::Failover(failover) => failover.warmup_hostname(),
        }
    }

    /// Configured Redis multiplexed-connection pool size when this backend uses Redis.
    ///
    /// Test-support only: proves `redis_pool_size` flowed from plugin config into
    /// the shared [`RedisRateLimitClient`] (issue #2304).
    #[allow(dead_code)] // used by the external unit-test target
    pub fn redis_pool_size_for_test(&self) -> Option<usize> {
        match self {
            Self::Local(_) => None,
            Self::Failover(failover) => Some(failover.primary.redis_client.pool_size_for_test()),
        }
    }

    /// Shared Redis client Arc for lifecycle tests (issue #2305).
    #[allow(dead_code)] // used by the external unit-test target
    pub fn redis_client_arc_for_test(&self) -> Option<Arc<RedisRateLimitClient>> {
        match self {
            Self::Local(_) => None,
            Self::Failover(failover) => Some(failover.redis_client_arc_for_test()),
        }
    }

    /// Start the Redis failover health observer, if this backend has one.
    /// Owning plugins call it from `Plugin::commit_background_tasks`, so only
    /// an installed generation runs it (issue #6616). Idempotent.
    pub fn commit_background_tasks(&self) {
        if let Self::Failover(failover) = self {
            failover.start_health_observer();
        }
    }

    /// Failover health-observer abort handle for lifecycle tests (issue #2305).
    #[allow(dead_code)] // used by the external unit-test target
    pub fn health_observer_abort_for_test(&self) -> Option<tokio::task::AbortHandle> {
        match self {
            Self::Local(_) => None,
            Self::Failover(failover) => failover.health_observer_abort_for_test(),
        }
    }
}

/// Inline-test view of [`weighted_window_count`] over one configured limit.
///
/// No plugin constructs it; the decay tests in this module use it to exercise
/// the shared formula. Production paths call [`weighted_window_count`] directly.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct FixedWindow {
    limit: u64,
    window_seconds: u64,
}

/// The documented two-window weighted approximation
/// (`previous * (1 - elapsed_fraction) + current`).
///
/// This is the TOKEN-ACCOUNTING estimate, and it is the ONLY place the formula
/// is written down. Every production caller reasons in it through this
/// function — the three `ai_rate_limiter` `INCRBY` arms (`Check`, `Reserve`,
/// `AdjustUsage`) and the `ws_rate_limiting` frame budget, plus the inline-test
/// `FixedWindow` helper — so a change to the formula cannot leave one path on
/// the old shape and a test green on another. Those paths reserve an estimate under one
/// window index and reconcile it against that same index after the response,
/// so the count has to be a continuous function of one `(previous, current)`
/// pair.
///
/// Counters are `i64` because that is what the Redis replies are: a
/// reconciliation racing a rollback can leave a counter negative, and these
/// paths deliberately let a negative `previous` reduce the estimate rather than
/// flooring it per counter the way the request-quota fold does.
///
/// Request quotas (`rate_limiting`, `graphql`, `grpc_method_router`) do NOT use
/// it. They count a sub-bucketed trailing window in full
/// (`check_http_windows_redis`), because linear decay assumes the previous
/// bucket's traffic was spread evenly through it and therefore discounts a
/// burst clustered at its end while that burst is still inside the exact
/// trailing window.
pub(crate) fn weighted_window_count(previous: i64, current: i64, elapsed_fraction: f64) -> f64 {
    previous as f64 * (1.0 - elapsed_fraction.clamp(0.0, 1.0)) + current as f64
}

/// Whole-token usage and remaining capacity reported with a refused AI token
/// reservation: the admission-time usage, without the refused reservation, so
/// a refusal body that names the reservation never counts it twice.
///
/// `current_before` is the current window's counter before the reservation,
/// derived in integer arithmetic from the counter Redis returned and the
/// amount actually charged (the reservation saturated to `i64::MAX`), so
/// neither a reservation above `i64::MAX` nor the `f64` rounding of a large
/// post-charge total can erase or shift real usage. The previous window's
/// decayed share keeps its sign (a counter read between a decrement and its
/// compensating write can be negative, and admission counts it as such) and
/// is rounded UP; only the final usage is floored at zero (issue #7568).
///
/// The remaining capacity is measured against `current_after_rollback`, the
/// current counter the confirmed rollback left (the floor-at-zero rollback
/// can leave it above `current_before` when a negative counter was read
/// mid-compensation). It is the largest further reservation, up to the
/// integer capacity left both at admission time and at that counter, that
/// the same admission check ([`weighted_window_count`] against the ceiling,
/// in `f64`) would accept at this snapshot, so it never advertises a token
/// the budget could not admit, even where `f64` rounding makes the admission
/// check stricter than integer arithmetic. `None` means the rollback was not
/// confirmed: the reservation may still be charged, so no remaining capacity
/// is advertised.
fn refused_reservation_report(
    previous: i64,
    current_before: i64,
    elapsed_fraction: f64,
    limit: u64,
    current_after_rollback: Option<i64>,
) -> (u64, u64) {
    let previous_share = weighted_window_count(previous, 0, elapsed_fraction).ceil() as i128;
    let whole_usage = |current: i64| {
        u64::try_from((previous_share + i128::from(current)).max(0)).unwrap_or(u64::MAX)
    };
    let usage = whole_usage(current_before);
    let Some(current_now) = current_after_rollback else {
        return (usage, 0);
    };
    // Admission refuses when the weighted total exceeds the ceiling; that
    // total only grows with the reservation, so the largest admissible
    // reservation is found by bisection, capped at the integer capacity
    // `limit - usage` (where `f64` rounding makes admission more lenient, the
    // smaller integer bound is advertised).
    let capacity = limit.saturating_sub(usage.max(whole_usage(current_now)));
    let admits = |reservation: u64| {
        i64::try_from(reservation)
            .ok()
            .and_then(|reservation| current_now.checked_add(reservation))
            .is_some_and(|current| {
                weighted_window_count(previous, current, elapsed_fraction) <= limit as f64
            })
    };
    if !admits(0) {
        return (usage, 0);
    }
    if admits(capacity) {
        return (usage, capacity);
    }
    let (mut fits, mut refused) = (0_u64, capacity);
    while refused - fits > 1 {
        let middle = fits + (refused - fits) / 2;
        if admits(middle) {
            fits = middle;
        } else {
            refused = middle;
        }
    }
    (usage, fits)
}

/// `(usage, remaining)` a refused AI token reservation reports. Not a
/// production API.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn refused_reservation_report_for_test(
    previous: i64,
    current_before: i64,
    elapsed_fraction: f64,
    limit: u64,
    current_after_rollback: Option<i64>,
) -> (u64, u64) {
    refused_reservation_report(
        previous,
        current_before,
        elapsed_fraction,
        limit,
        current_after_rollback,
    )
}

#[cfg(test)]
impl FixedWindow {
    pub fn new(limit: u64, window_seconds: u64) -> Self {
        Self {
            limit,
            window_seconds: window_seconds.max(1),
        }
    }

    pub fn weighted_count(&self, previous: u64, current: u64, elapsed_fraction: f64) -> f64 {
        // Saturating rather than wrapping: a count above `i64::MAX` is already
        // astronomically over any configured limit, so both spellings refuse.
        weighted_window_count(
            u64_to_i64_saturating(previous),
            u64_to_i64_saturating(current),
            elapsed_fraction,
        )
    }

    pub fn outcome(&self, previous: u64, current: u64, elapsed_fraction: f64) -> RateLimitOutcome {
        let weighted = self.weighted_count(previous, current, elapsed_fraction);
        let remaining = (self.limit as f64 - weighted).max(0.0) as u64;
        let allowed = weighted <= self.limit as f64;
        if allowed {
            RateLimitOutcome::allow()
        } else {
            RateLimitOutcome::deny()
        }
        .with_limit(self.limit)
        .with_window(self.window_seconds)
        .with_remaining(remaining)
    }
}

#[derive(Debug)]
pub struct SlidingWindow {
    /// Ring of per-sub-interval request counts. Length is always
    /// [`SLIDING_WINDOW_BUCKET_COUNT`] and never grows with admissions.
    buckets: Box<[u64; SLIDING_WINDOW_BUCKET_COUNT]>,
    /// Absolute monotonic bucket index of the newest live slot.
    current_bucket: u64,
    /// Origin for bucket-index math; set on first admission.
    epoch: Option<Instant>,
    /// Cached sum of live bucket counts.
    total: u64,
    /// Most recent admission, used for idle/activity checks without scanning.
    last_activity: Option<Instant>,
    window_duration: Duration,
    limit: u64,
}

impl SlidingWindow {
    pub fn new(limit: u64, window_duration: Duration) -> Self {
        Self {
            // One allocation when a new key/window is admitted; steady
            // request checks reuse this fixed-size ring without allocation.
            buckets: Box::new([0; SLIDING_WINDOW_BUCKET_COUNT]),
            current_bucket: 0,
            epoch: None,
            total: 0,
            last_activity: None,
            window_duration,
            limit,
        }
    }

    /// Fixed upper bound on retained aggregate buckets for any key/window.
    #[inline]
    pub const fn bucket_capacity() -> usize {
        SLIDING_WINDOW_BUCKET_COUNT
    }

    /// Number of aggregate bucket slots retained (always [`bucket_capacity`]).
    #[inline]
    pub fn retained_buckets(&self) -> usize {
        self.buckets.len()
    }

    /// Admissions currently counted inside the live window.
    #[inline]
    pub fn counted_requests(&self) -> u64 {
        self.total
    }

    /// Check whether the window would allow a request without incrementing.
    /// Advances the bucket ring so the counted total reflects `now`.
    pub fn would_allow(&mut self, now: Instant) -> bool {
        self.advance(now);
        self.total < self.limit
    }

    /// Record a request in the window (caller must have checked `would_allow` first).
    pub fn increment(&mut self, now: Instant) {
        if self.epoch.is_none() {
            self.epoch = Some(now);
            self.current_bucket = 0;
        }
        self.advance(now);
        let slot = (self.current_bucket % SLIDING_WINDOW_BUCKET_COUNT as u64) as usize;
        self.buckets[slot] = self.buckets[slot].saturating_add(1);
        self.total = self.total.saturating_add(1);
        // `LocalLimiter::check` samples `Instant::now()` before the per-key
        // DashMap write guard, so concurrent admissions can arrive in reverse
        // timestamp order. Never move the cleanup watermark backwards: a delayed
        // older sample must not make still-live newer usage look idle.
        self.note_activity(now);
    }

    /// Advance the idle/activity watermark only forward.
    #[inline]
    fn note_activity(&mut self, now: Instant) {
        match self.last_activity {
            Some(last) if now < last => {}
            _ => self.last_activity = Some(now),
        }
    }

    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.total)
    }

    /// Whole seconds (at least one) until the oldest counted bucket leaves the
    /// ring, which frees at least one admission. Call after
    /// [`Self::would_allow`] refused at `now`, so the ring already reflects it.
    ///
    /// A refusal means `total == limit` (an increment only follows an allowed
    /// check), so dropping any non-empty bucket brings the window back under
    /// its limit. Bucket `j` is counted until the ring advances to `j + 64`,
    /// i.e. until `elapsed >= (j + 64) * window / 63`. Falls back to the full
    /// retention horizon (`ceil(window * 64 / 63)`) when there is no epoch or
    /// the clock appears to run backwards.
    pub fn retry_after_seconds(&self, now: Instant) -> u64 {
        let horizon = retry_after_seconds_from_nanos(
            sliding_window_retention(self.window_duration).as_nanos(),
        );
        let Some(epoch) = self.epoch else {
            return horizon;
        };
        let Some(elapsed) = now.checked_duration_since(epoch) else {
            return horizon;
        };
        let ring = SLIDING_WINDOW_BUCKET_COUNT as u64;
        let oldest_live = self.current_bucket.saturating_sub(ring - 1);
        let Some(oldest_counted) = (oldest_live..=self.current_bucket)
            .find(|bucket| self.buckets[(bucket % ring) as usize] > 0)
        else {
            // Nothing is counted, so the refusal is already stale.
            return 1;
        };
        let window_nanos = self.window_duration.as_nanos().max(1);
        let freed_at_nanos = u128::from(oldest_counted.saturating_add(ring))
            .saturating_mul(window_nanos)
            .div_ceil(SLIDING_WINDOW_INTERVALS_PER_WINDOW);
        retry_after_seconds_from_nanos(freed_at_nanos.saturating_sub(elapsed.as_nanos()))
            .min(horizon)
    }

    pub fn has_recent_activity(&self, now: Instant) -> bool {
        let Some(last) = self.last_activity else {
            return false;
        };
        match now.checked_duration_since(last) {
            // The aggregate algorithm intentionally retains the oldest
            // partially overlapping bucket. Cleanup must use the same
            // conservative horizon or it could drop still-counted state and
            // under-enforce on the next request.
            Some(elapsed) => elapsed < sliding_window_retention(self.window_duration),
            // `now` before `last` should not happen on a monotonic clock; treat
            // as still active so cleanup stays fail-closed.
            None => true,
        }
    }

    fn advance(&mut self, now: Instant) {
        let Some(epoch) = self.epoch else {
            return;
        };
        // Checked: a clock that appears to move backwards relative to `epoch`
        // must not panic, and leaves the current ring untouched.
        let Some(elapsed) = now.checked_duration_since(epoch) else {
            return;
        };
        let new_bucket = absolute_sliding_bucket(elapsed, self.window_duration);
        if new_bucket <= self.current_bucket {
            return;
        }
        let steps = new_bucket.saturating_sub(self.current_bucket);
        if steps >= SLIDING_WINDOW_BUCKET_COUNT as u64 {
            self.buckets.fill(0);
            self.total = 0;
        } else {
            let mut bucket = self.current_bucket;
            for _ in 0..steps {
                bucket = bucket.saturating_add(1);
                let slot = (bucket % SLIDING_WINDOW_BUCKET_COUNT as u64) as usize;
                self.total = self.total.saturating_sub(self.buckets[slot]);
                self.buckets[slot] = 0;
            }
        }
        self.current_bucket = new_bucket;
    }
}

/// Map elapsed time onto an absolute aggregate bucket index.
///
/// A configured window spans 63 sub-intervals while the ring retains 64 slots.
/// The extra slot is essential: at the first nominal-window boundary, bucket
/// zero can still contain a request exactly on the inclusive cutoff and must
/// not be reused. It is reused only at the following bucket boundary, when the
/// entire old bucket is outside the intended window.
///
/// Uses `u128` nanosecond math so `elapsed * INTERVALS` cannot wrap before the
/// division by the (admission-bounded) window length.
fn absolute_sliding_bucket(elapsed: Duration, window: Duration) -> u64 {
    let window_nanos = window.as_nanos().max(1);
    let elapsed_nanos = elapsed.as_nanos();
    let indexed = elapsed_nanos.saturating_mul(SLIDING_WINDOW_INTERVALS_PER_WINDOW) / window_nanos;
    u64::try_from(indexed).unwrap_or(u64::MAX)
}

/// Longest time one aggregate bucket may remain counted after its last event.
///
/// This is `ceil(window * 64 / 63)`: the configured window plus at most one
/// sub-interval of deliberate fail-closed over-count. Saturation keeps cleanup
/// conservative even if this helper is called outside the admission-bounded
/// production configuration path.
fn sliding_window_retention(window: Duration) -> Duration {
    let retention_nanos = window
        .as_nanos()
        .saturating_mul(SLIDING_WINDOW_BUCKET_COUNT as u128)
        .div_ceil(SLIDING_WINDOW_INTERVALS_PER_WINDOW);
    let seconds = retention_nanos / 1_000_000_000;
    let nanos = (retention_nanos % 1_000_000_000) as u32;
    match u64::try_from(seconds) {
        Ok(seconds) => Duration::new(seconds, nanos),
        Err(_) => Duration::MAX,
    }
}

#[derive(Debug)]
pub struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_rate: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn from_window(limit: u64, window: Duration) -> Self {
        let capacity = limit as f64;
        let window_secs = window.as_secs_f64().max(0.001);
        Self {
            tokens: capacity,
            capacity,
            refill_rate: capacity / window_secs,
            last_refill: Instant::now(),
        }
    }

    pub fn from_rate(capacity: f64, refill_rate: f64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_rate,
            last_refill: Instant::now(),
        }
    }

    pub fn check_and_consume(&mut self, now: Instant, weight: u64) -> bool {
        self.refill(now);
        let weight = weight as f64;
        if self.tokens >= weight {
            self.tokens -= weight;
            true
        } else {
            false
        }
    }

    /// Check whether the bucket would allow consuming `weight` tokens without
    /// actually consuming them. Refills first to ensure an accurate count.
    pub fn would_allow(&mut self, now: Instant, weight: u64) -> bool {
        self.refill(now);
        self.tokens >= weight as f64
    }

    /// Consume `weight` tokens (caller must have checked `would_allow` first).
    pub fn consume(&mut self, weight: u64) {
        self.tokens = (self.tokens - weight as f64).max(0.0);
    }

    pub fn remaining(&self) -> u64 {
        self.tokens.max(0.0) as u64
    }

    /// Whole seconds (at least one, at most `window_seconds`) until one more
    /// token has refilled. Call after [`Self::would_allow`] refused, so the
    /// bucket was just refilled to `now`.
    pub fn retry_after_seconds(&self, window_seconds: u64) -> u64 {
        let ceiling = window_seconds.max(1);
        let missing = (1.0 - self.tokens).max(0.0);
        let wait = missing / self.refill_rate;
        if !wait.is_finite() {
            return ceiling;
        }
        // `as` saturates; `wait` is finite and non-negative here.
        (wait.ceil() as u64).clamp(1, ceiling)
    }

    pub fn is_active(&self, now: Instant) -> bool {
        if self.refill_rate <= 0.0 || self.capacity <= 0.0 {
            return false;
        }
        let window_secs = self.capacity / self.refill_rate;
        now.checked_duration_since(self.last_refill)
            .is_none_or(|elapsed| elapsed.as_secs_f64() < window_secs * 2.0)
    }

    fn refill(&mut self, now: Instant) {
        // Requests capture `now` before taking the per-key DashMap write guard.
        // Concurrent requests can therefore reach this state in reverse
        // timestamp order. Moving `last_refill` backwards would count the same
        // elapsed interval twice and over-admit; leave state untouched instead.
        let Some(elapsed) = now.checked_duration_since(self.last_refill) else {
            return;
        };
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed.as_secs_f64() * self.refill_rate).min(self.capacity);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitWindowSpec {
    pub limit: u64,
    pub duration: Duration,
}

#[derive(Debug)]
pub enum HttpWindowState {
    Sliding(SlidingWindow),
    Bucket(TokenBucket),
}

impl HttpWindowState {
    fn remaining(&self) -> u64 {
        match self {
            Self::Sliding(window) => window.remaining(),
            Self::Bucket(bucket) => bucket.remaining(),
        }
    }

    fn is_active(&self, now: Instant) -> bool {
        match self {
            Self::Sliding(window) => window.has_recent_activity(now),
            Self::Bucket(bucket) => bucket.is_active(now),
        }
    }
}

fn new_http_window_states(specs: &[RateLimitWindowSpec]) -> Vec<HttpWindowState> {
    specs
        .iter()
        .map(|spec| match local_window_algorithm(spec.duration) {
            LocalWindowAlgorithm::TokenBucket => {
                HttpWindowState::Bucket(TokenBucket::from_window(spec.limit, spec.duration))
            }
            LocalWindowAlgorithm::SlidingAggregate => {
                HttpWindowState::Sliding(SlidingWindow::new(spec.limit, spec.duration))
            }
        })
        .collect()
}

fn check_http_windows(
    specs: &[RateLimitWindowSpec],
    state: &mut [HttpWindowState],
    now: Instant,
) -> RateLimitOutcome {
    // Two-pass approach to prevent phantom counter increments.
    // Without this, if window 0 allows+increments but window 1 denies,
    // window 0's counter is inflated — the request was never served but
    // the rate limit budget is consumed.

    // First pass: check all windows without modifying counters. A refusal
    // still checks the remaining windows (checking only refills / advances,
    // it never charges), so `Retry-After` can name the LONGEST wait over every
    // refusing window: retrying when only the first refusing window has freed
    // budget would be refused again by a longer one. The refusal still names
    // the first refusing window in `limit` / `window_seconds`.
    let mut refused: Option<(u64, u64, u64)> = None;
    for (idx, window) in state.iter_mut().enumerate() {
        let spec = &specs[idx];
        let allowed = match window {
            HttpWindowState::Sliding(sliding) => sliding.would_allow(now),
            HttpWindowState::Bucket(bucket) => bucket.would_allow(now, 1),
        };
        if !allowed {
            let retry_after = match window {
                HttpWindowState::Sliding(sliding) => sliding.retry_after_seconds(now),
                HttpWindowState::Bucket(bucket) => {
                    bucket.retry_after_seconds(spec.duration.as_secs())
                }
            };
            refused = Some(match refused {
                Some((limit, window_seconds, longest)) => {
                    (limit, window_seconds, longest.max(retry_after))
                }
                None => (spec.limit, spec.duration.as_secs(), retry_after),
            });
        }
    }
    if let Some((limit, window_seconds, retry_after)) = refused {
        return RateLimitOutcome::deny()
            .with_limit(limit)
            .with_window(window_seconds)
            .with_retry_after(retry_after);
    }

    // Second pass: all windows allow — now increment all counters.
    let mut tightest: Option<(u64, u64, u64)> = None;
    for (idx, window) in state.iter_mut().enumerate() {
        let spec = &specs[idx];
        match window {
            HttpWindowState::Sliding(sliding) => sliding.increment(now),
            HttpWindowState::Bucket(bucket) => bucket.consume(1),
        }

        let remaining = window.remaining();
        match tightest {
            Some((current_remaining, _, _)) if remaining >= current_remaining => {}
            _ => {
                tightest = Some((remaining, spec.limit, spec.duration.as_secs()));
            }
        }
    }

    let mut outcome = RateLimitOutcome::allow();
    if let Some((remaining, limit, window_seconds)) = tightest {
        outcome = outcome
            .with_remaining(remaining)
            .with_limit(limit)
            .with_window(window_seconds);
    }
    outcome
}

/// Run one request-quota admission ([`check_http_windows_redis`]) on its OWN
/// task, so that cancelling the request future cannot cancel the decision.
///
/// The charge transaction increments every configured window before its reply
/// is read, and only the code that reads the reply can decide that the charge
/// was over the limit and must be handed back. Plugin hooks run under
/// `tokio::time::timeout_at` (a gRPC deadline) and are dropped on a client
/// disconnect or a reload, so awaiting the transaction inline let a dropped
/// request strand an over-limit `INCR` with no compensation, no failure
/// accounting, and no `redis_failure_policy` involvement — a short-deadline
/// caller could keep re-arming a shared key's exhaustion for everyone else
/// behind it. The spawned task owns the charge, the reply, the decision, and
/// any hand-back, and the caller only awaits its result: dropping the
/// `JoinHandle` detaches the task rather than aborting it.
///
/// The task is bounded exactly as the inline path was: every command it issues
/// runs on a screened pooled connection with the per-command response deadline,
/// a rebuild is limited to `MAX_REDIS_CHARGE_PASSES`, and the hand-back is
/// itself a bounded detached transaction. A task that fails to complete (a
/// panic) is reported as a failed Redis decision, which the caller routes
/// through `redis_failure_policy`. Without a Tokio runtime (direct
/// construction under a non-Tokio executor) the decision runs inline, as the
/// compensation spawner already does; spawning would panic, and a proxy path
/// never panics.
async fn check_http_windows_redis_detached(
    specs: &Arc<[RateLimitWindowSpec]>,
    redis: &Arc<RedisRateLimitClient>,
    key: &str,
) -> Result<RateLimitOutcome, ()> {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return check_http_windows_redis(specs, redis, key).await;
    };
    let specs = Arc::clone(specs);
    let redis = Arc::clone(redis);
    let key = key.to_owned();
    let decision =
        runtime.spawn(async move { check_http_windows_redis(&specs, &redis, &key).await });
    decision.await.unwrap_or(Err(()))
}

/// Conservative `Retry-After` for a refusal the Redis server settled at
/// `settled_at` on a `window_seconds` ladder.
///
/// Settlement keeps every retained charge keyed at the server bucket it
/// executed in or the one before it, so no charge counted against this
/// request is keyed later than `server_bucket`. A reader that SELECTED bucket
/// `r` counts `[r - K - 1, r + 1]`, and settlement admits a retrying reader
/// whose selection lags its execution by one bucket (`r = exec - 1`, a
/// gateway whose learned offset trails Redis by its reply latency). So the
/// newest charge — and with it every older one — has left every settled
/// reader's ladder only once readers EXECUTE in `server_bucket + K + 3`
/// (selecting `server_bucket + K + 2`, whose ladder starts at
/// `server_bucket + 1`). That is an upper bound on when the window has budget
/// again (absent new traffic): `settled_at` lies inside `server_bucket`, so
/// the wait is more than `K + 2` and at most `K + 3` sub-buckets — up to
/// three sub-buckets (`3/16` of the window) longer than the window itself,
/// the same three-sub-bucket over-count the ladder documents.
fn redis_quota_retry_after_seconds(settled_at: Duration, window_seconds: u64) -> u64 {
    let sub_bucket_nanos = redis_sub_bucket_nanos(window_seconds);
    let settled_nanos = settled_at.as_nanos();
    let server_bucket = settled_nanos / sub_bucket_nanos;
    let freed_at_nanos = server_bucket
        .saturating_add(REDIS_WINDOW_SUB_BUCKETS as u128 + 3)
        .saturating_mul(sub_bucket_nanos);
    retry_after_seconds_from_nanos(freed_at_nanos.saturating_sub(settled_nanos))
}

/// Distributed (Redis-backed) multi-window admission check.
///
/// Charge-then-compensate on the shared pooled multiplexed connections, using
/// nothing but plain RESP commands any Redis-compatible server accepts — no
/// Lua, no `EVAL*`, no `WATCH`, no per-request connection, and no retry budget
/// a hot key can exhaust:
///
/// 1. ONE atomic `MULTI`/`EXEC` charges EVERY configured window (`GETRANGE` on each
///    older sub-bucket and on the one after the charged bucket, `INCR` +
///    `EXPIRE` on the sub-bucket this request lands in) and returns each
///    window's trailing-window count. The decision is read off the caller's own
///    increment, never off a stale read two gateways could both act on.
/// 2. If every window fits, the request is admitted and the tightest window's
///    remaining budget is reported.
/// 3. If ANY window refuses, ONE compensating atomic `MULTI`/`EXEC` hands back
///    the charge on EVERY window this request incremented — the ones that fit
///    included — and the refusal names the first refusing window. That
///    compensation is issued from a DETACHED task holding the client `Arc`, so
///    it is not tied to the lifetime of the request future that made the
///    charge.
///
/// Step 3 is what closes issue #5517. Previously a refused attempt kept the
/// increment it had just made, so a client above its rate re-armed its own
/// exhaustion on every retry and never recovered while it kept trying; with
/// one window it received nothing at all after its first allowance. It also
/// retires the documented multi-window "phantom increment": a tighter window's
/// refusal no longer consumes a looser window's budget.
///
/// # Visible semantics
///
/// Between a refused attempt's `INCR` and its compensating `DECR` the transient
/// charge IS observable: a concurrent request for the same identity may be
/// refused against a count that is about to be handed back. That error
/// direction is conservative — the limiter can refuse slightly early under
/// contention, and never over-admits — and a refusal leaves no lasting charge
/// on any window once its compensation lands. A compensation that cannot be
/// delivered (Redis went away mid-decision) leaves the charge in place until
/// the window's TTL elapses and is reported as a Redis failure, so the
/// configured `redis_failure_policy` governs the next decision.
///
/// Cancelling this request does NOT strand a charge. Production admission runs
/// this whole function on its own task ([`check_http_windows_redis_detached`]),
/// so a dropped plugin future — a gRPC deadline elapsing under `timeout_at`, a
/// client disconnect, a config reload retiring this instance — cannot cancel
/// the charge between its `INCR` and the decision that would hand it back, and
/// the hand-back itself runs on another task owning the client `Arc`
/// ([`RedisRateLimitClient::spawn_uncharge_rate_limit_windows`]). The one
/// remaining exception is a process exit between the charge and the
/// compensation: the increment is already on the server and stays until its
/// window's TTL elapses.
///
/// # Algorithm
///
/// A **sub-bucketed trailing window**. Every configured window is split into
/// `REDIS_WINDOW_SUB_BUCKETS` (`K`, currently 16) equal sub-buckets keyed
/// `{prefix:key}:{window_seconds}:{sub_index}`, and a window's count is the
/// FULL sum of the sub-bucket this request lands in, the `K + 1` before it, and
/// the one after it — every bucket at face value, no decay term. Nineteen keys
/// per window, one `MULTI`/`EXEC`, one round trip.
///
/// The trailing `K + 2` of those counters span `window + (1 + f) * (window / K)`
/// of wall clock measured from the reader's SELECTION instant, where `f` is how
/// far into its own sub-bucket the request arrived — and up to
/// `window + 3 * (window / K)` measured from the instant the server EXECUTES
/// it, because settlement admits a reader that selected `s - 1`. That bounds
/// the error in both directions against an exact trailing-window cap:
///
/// - **Counts every charge executed inside its trailing window.** Settlement
///   below is two-sided, so every charge that survives is keyed in
///   `{exec_bucket - 1, exec_bucket}`; a reader executing at server bucket `s`
///   reads `[s - K - 1, s + 1]` and therefore cannot miss one — whatever the
///   two gateways' reply latencies are. The retired
///   `previous * (1 - elapsed_fraction) + current` estimate instead assumed the
///   previous bucket's traffic was spread evenly through it, so a burst at that
///   bucket's END was discounted in proportion to how far the current window
///   had run — admitting a second burst while the first was still live.
/// - **Over-counts by at most three sub-buckets** of older history (`3 / K` of
///   a window, i.e. three sixteenths at `K = 16`). A bare `previous + current`
///   sum would instead count up to two whole windows, which settles at roughly
///   half the configured rate for every limit, indefinitely.
///
/// What it does NOT promise: that a well-behaved client always gets its nominal
/// rate (see below), and that concurrent gateways can never over-admit at all
/// (a single gateway's in-flight requests during a rebuild still can — see
/// **Residual exposure**).
///
/// ## What the over-count costs, honestly
///
/// Counting the oldest sub-buckets in full means the ladder covers MORE than
/// the exact trailing window, so a client sending at EXACTLY its configured
/// rate is throttled. The extra history counted is at most three sub-buckets —
/// up to `ceil(3 * limit / K)` requests — so the steady-state admitted fraction
/// at exactly the configured rate is at least
/// `limit / (limit + ceil(3 * limit / K))`: `1/2` at `limit = 1`, `2/3` at
/// `limit = 2`, `8/10` at `limit = 8`, about 84% at `limit = 100`.
///
/// The third sub-bucket is the reader's own PLACEMENT LAG. A charge's key is
/// its selection bucket, and settlement deliberately admits a transaction the
/// server applies one bucket later, so a reader executing at `s` may be reading
/// a ladder built around `s - 1` while the charges it counts were keyed at the
/// bucket they executed in. A stream whose requests all carry the same
/// placement lag is better off — `limit / (limit + ceil(2 * limit / K))`, so
/// `8/9` at `limit = 8` — because the widest coverage needs the reader to
/// straddle a boundary that the charges it counts did not. Every document
/// states the BOUND, not the better case.
///
/// The penalty falls hardest on small quotas, and it is inherent to any
/// bucketed counter that counts its oldest bucket at face value. It is not a
/// regression — the retired weighted estimate refused a `1/s` client polling
/// every `1.05s` every other request too — and it is deliberately not fixed by
/// decaying the oldest sub-bucket on a timestamp, which would reopen the
/// boundary-burst over-admission above. Operators who need a small quota to
/// admit its full nominal rate should configure the quota over a longer window
/// (`10` per `10s` rather than `1` per `1s`).
///
/// ## The bucket clock is Redis's, not this gateway's
///
/// Sub-buckets are only as shared as the clock that selects them. Bucket
/// selection therefore runs on `redis.server_clock()`: this process's wall
/// clock shifted by an offset learned from the `TIME` that rides inside every
/// charge transaction (`server_time − local_time_at_reply`, refreshed on every
/// successful `EXEC`, no extra round trip). Bucket selection and settlement are
/// judged on the Redis server clock; the local clock is used only through that
/// continuously corrected offset. Before the first selection of a client's life
/// the connection — and therefore its `TIME` probe — is established first
/// (`RedisRateLimitClient::ensure_clock_seeded`), so even the first request
/// selects on the server clock.
///
/// That correction is NOT exact, and the ladder does not pretend it is.
/// `server_time − local_time_at_reply` is sampled one reply latency after the
/// server read its clock, so each gateway's corrected clock lags the server's
/// by roughly its own reply latency, and two gateways sharing a quota select on
/// clocks that differ by the DIFFERENCE of their latencies. What the correction
/// buys is that the difference is bounded by round-trip times rather than by
/// NTP discipline; what makes the ladder correct in spite of it is the extra
/// old counter plus two-sided settlement, which together mean a charge's key is
/// always within one sub-bucket of the bucket the server executed it in.
///
/// ## Residual exposure
///
/// One gateway's concurrent in-flight requests during a rebuild. A request that
/// rolls over hands its charge back, waits for the confirmation, and charges
/// again; another request of the SAME gateway can select in between and, in the
/// worst case, be decided against a ladder that does not yet include the
/// abandoned pass. That is bounded by one gateway's concurrency, not by fleet
/// size or by clock discipline.
///
/// `TIME` is a hard requirement of THIS path, not a preference. The client is
/// built with `RedisRateLimitClient::for_request_quota`
/// (`RateLimitAlgorithm::REQUIRES_SERVER_CLOCK`), so a connection whose `TIME`
/// probe answers a `NOPERM`, an unknown command, a non-clock, a timeout, or a
/// transport failure is discarded unpublished and the client is marked
/// unavailable, and a deployment whose ACL omits `+time` gets exactly the
/// `redis_failure_policy` it configured — per-process budgets under
/// `local_fallback`, refusals under `fail_closed`. There is deliberately no
/// local-clock mode: a ladder selected on an uncorrected local clock is not a
/// shared budget, and serving one quietly would be enforcement in name only.
///
/// The requirement stops here. `ai_rate_limiter`, `ws_rate_limiting` and
/// `udp_rate_limiting` index their windows locally, and the replay,
/// idempotency and cache consumers of `RedisRateLimitClient` read no clock at
/// all, so their clients never probe and a restrictive ACL that withholds
/// `+time` leaves them in service. `charge_rate_limit_windows` fails closed on
/// a client that did not declare the requirement, so the two ends cannot drift
/// apart.
///
/// ## Stale and future bucket selection
///
/// Bucket selection precedes connection acquisition, so every charge is
/// slightly stale when the server executes it. One sub-bucket of that is
/// covered by the forward `GETRANGE`: a request that selected bucket `b` sees a peer
/// that selected `b + 1` and vice versa, so the pair's decision does not depend
/// on which transaction reached the server first. Past one sub-bucket it is not
/// covered, so the server clock returned by that same `EXEC` settles it, in
/// BOTH directions:
///
/// - **`server_bucket > b + 1`**: the ladder may have missed a peer's charge.
/// - **`server_bucket < b`**: this charge was placed in the FUTURE and is
///   invisible to every peer reading its own trailing window. It happens when
///   this process's clock runs ahead of Redis and the correction has not caught
///   up — a wall-clock step, or an offset learned before a server-side clock
///   change.
///
/// Either way the charge is handed back and rebuilt from that server instant
/// for exactly ONE more transaction. A second rollover fails closed. That is a
/// settlement rebuild on a SUCCESSFUL transaction, not a retry of a failed
/// command: a Redis error is still one round trip and is never retried.
///
/// The rebuild waits for its own hand-back to be CONFIRMED before it charges
/// again. The rebuilt ladder reads the sub-bucket the abandoned pass charged,
/// so a rebuild that raced ahead of its own `DECR` would count that charge
/// against the very request that abandoned it and refuse at a quota the client
/// is inside. A hand-back that fails or does not answer inside the screened
/// per-command deadline refuses through `redis_failure_policy` instead of
/// rebuilding; the stranded charge then expires with the window's TTL.
///
/// The late trigger is the server applying the transaction a whole sub-bucket
/// after the bucket was selected. How long a stall that takes is phase-dependent
/// — somewhere between one and two sub-buckets, depending on where inside its
/// own sub-bucket the request arrived, so 62.5–125ms for a one-second window
/// and 3.75–7.5s for a one-minute one. A store whose round trip regularly
/// reaches that will rebuild on most requests and eventually refuse, and those
/// refusals are routed as an unavailable centralized store
/// (`redis_failure_policy`), not as quota refusals. That is the intended
/// reading: a store that cannot answer inside one sixteenth of the window
/// cannot enforce that window.
///
/// ## Local mode is a different contract
///
/// Local mode's token bucket and 64-bucket sliding aggregate are deliberately
/// NOT replicated in Redis: reproducing them centrally costs either a
/// server-side script or a read-modify-write per request. Their contracts
/// differ and neither is the Redis one:
///
/// - Windows longer than five seconds use the bounded sliding aggregate, whose
///   oldest bucket is also counted in full, so it too is fail closed relative
///   to an exact trailing window and over-counts by at most `ceil(window / 63)`.
/// - Windows of five seconds or less use a **token bucket with continuous
///   refill**, which is a burst-plus-refill contract, NOT a trailing-window cap:
///   a `10`-per-second bucket admits ten requests immediately and another every
///   100ms after that, so more than ten can land inside one trailing second. It
///   smooths sustained traffic to the configured rate rather than bounding any
///   one-second interval.
async fn check_http_windows_redis(
    specs: &[RateLimitWindowSpec],
    redis: &Arc<RedisRateLimitClient>,
    key: &str,
) -> Result<RateLimitOutcome, ()> {
    if specs.is_empty() {
        // Admission rejects an empty window list; mirror the local path rather
        // than manufacturing an outage for a policy that limits nothing.
        return Ok(RateLimitOutcome::allow());
    }
    if specs.len() > MAX_REDIS_ADMISSION_WINDOWS {
        // Config validation already caps the presets at three windows; this is
        // the fail-closed backstop for the fixed-capacity buffers below.
        warn_sampled!(
            windows = specs.len(),
            max_windows = MAX_REDIS_ADMISSION_WINDOWS,
            "Redis rate-limit policy exceeds the supported window count"
        );
        return Err(());
    }

    // Establish (and therefore probe) a connection before the FIRST selection
    // of this client's life, so the very first request already selects on the
    // server clock instead of charging a ladder nobody else shares. No-op once
    // a `TIME` verdict is known, which is every request after the first.
    redis.ensure_clock_seeded().await;

    // ONE instant builds every window's ladder, so a policy mixing a per-second
    // and a per-minute window can never pair one window's bucket with another
    // window's instant — and it is the REDIS server's instant (this process's
    // clock plus the learned offset), so two gateways cannot disagree about
    // which sub-bucket "now" is.
    let mut sampled_at = redis.server_clock().now();
    let mut pass = 1_u32;
    let (charges, charged) = loop {
        // Fixed-capacity, allocated inline: at most `MAX_REDIS_ADMISSION_WINDOWS`
        // windows by construction, on a proxy hot path. Each window packs its
        // whole `REDIS_WINDOW_SUB_BUCKETS + 3` key ladder into one allocation.
        let mut charges = RedisWindowCharges::default();
        for spec in specs {
            let window_seconds = spec.duration.as_secs().max(1);
            let bucket = RedisRateLimitClient::sub_bucket_at(sampled_at, window_seconds);
            // Two windows' retention is comfortably longer than the `window +
            // two sub-buckets` of history the ladder reads back, so the oldest
            // bucket a decision needs is never expired out from under it.
            let charge = redis.window_charge(key, bucket, two_window_ttl_seconds(window_seconds));
            if !charges.push(charge) {
                // Unreachable behind the bound above; still fail closed rather
                // than charge a subset of the configured windows.
                return Err(());
            }
        }

        let charged = redis.charge_rate_limit_windows(charges.as_slice()).await?;
        if charged.len() != specs.len() {
            // `charge_rate_limit_windows` already refused a short reply; this
            // keeps the indexing below total rather than trusting that a second
            // time.
            return Err(());
        }

        // Settled on the SERVER's clock at `EXEC`, carried back by this same
        // transaction. The ladder already covers a peer one sub-bucket ahead;
        // this catches the two cases it cannot — a transaction the server
        // applied past `b + 1` (still inside the 500ms screened response timeout
        // for a one-second window), where a peer may have charged a bucket this
        // ladder neither read nor charged, and one applied BEFORE `b`, where
        // this charge sits in a bucket no peer's trailing window reaches.
        let Some(settled_at) = charged.settled_at() else {
            // Unreachable: `specs` is non-empty above, so the transaction
            // carried its `TIME`, and a connection that could not answer one
            // was never published. There is no local clock to stand in — that
            // is the whole point — so fail closed rather than judge a ladder
            // against no clock at all.
            return Err(());
        };
        // Two-sided: a charge the server applied BEFORE the bucket it was keyed
        // to is invisible to every peer reading its own trailing window, and a
        // charge applied more than one bucket after it may have missed a peer.
        // Both rebuild from the server instant that proved the mismatch.
        if charges
            .as_slice()
            .iter()
            .all(|charge| sub_bucket_charge_is_settled(charge.bucket(), settled_at))
        {
            break (charges, charged);
        }

        // Hand the stale charge back before rebuilding, so the abandoned pass
        // leaves no counter behind, then rebuild from the server instant that
        // just proved the rollover — no additional clock read.
        //
        // That instant is used RAW, and deliberately. It is already stale by
        // this pass's response leg (plus the hand-back below and the rebuilt
        // pass's own request leg) by the time the server applies the rebuild,
        // but every correction for that is a guess: the round trip cannot be
        // apportioned between its legs, and `clock_sample_is_prompt` refuses to
        // let a late reply move the base for exactly that reason. Raw is also
        // the safer side of the two-sided band — it can only place the rebuilt
        // charge EARLIER than the server's own execution, which settlement's
        // late end catches, never in the future, which is the unreachable
        // placement. A store slow enough for that staleness to exceed the band
        // spends its second pass and refuses below, which is the fail-closed
        // answer for a store that cannot land a transaction in the sub-bucket
        // it was keyed to.
        let compensation = Arc::clone(redis)
            .spawn_uncharge_rate_limit_windows(charges)
            .await;
        if pass >= MAX_REDIS_CHARGE_PASSES {
            // Two consecutive mis-settlements mean the process cannot get a
            // transaction to land in the bucket it was keyed to. Refusing is the
            // fail-closed answer; admitting would publish a decision derived
            // from a ladder that provably missed part of its own window. The
            // hand-back stays detached here: there is no rebuilt ladder to keep
            // honest, and the refusal must not pay its round trip.
            warn_sampled!(
                passes = pass,
                "Redis rate-limit charge kept settling outside its sub-bucket; refusing"
            );
            return Err(());
        }
        // The rebuilt ladder READS the sub-bucket the abandoned pass charged,
        // so dispatching the hand-back is not enough: without waiting for the
        // `DECR` to land, the rebuild counts this request's own abandoned
        // charge and refuses at a quota the client is inside.
        if !compensation.confirmed().await {
            warn_sampled!(
                passes = pass,
                "Redis rate-limit charge settled outside its sub-bucket and its hand-back could \
                 not be confirmed; refusing rather than rebuilding against a charge this \
                 request abandoned (it expires with the window's TTL)"
            );
            return Err(());
        }
        sampled_at = settled_at;
        pass += 1;
    };
    let counts = charged.as_slice();

    let mut tightest: Option<(u64, u64, u64)> = None;
    let mut refused: Option<&RateLimitWindowSpec> = None;
    // The longest `Retry-After` bound over EVERY refusing window, not just the
    // first: a client that waits only for the shortest refusing window to free
    // budget is refused again by a longer one.
    let settled_at = charged.settled_at();
    let mut retry_after = 0_u64;
    for (index, spec) in specs.iter().enumerate() {
        // Already the full trailing-window sum, with each sub-bucket floored at
        // zero (a counter can only be negative when a compensation raced its
        // expiry). Integer throughout: `remaining` decorates `x-ratelimit-*`, so
        // it must never be a rounded float.
        let usage = counts[index];
        if usage > spec.limit {
            if refused.is_none() {
                refused = Some(spec);
            }
            let window_seconds = spec.duration.as_secs();
            let bound = settled_at.map_or(window_seconds, |settled_at| {
                redis_quota_retry_after_seconds(settled_at, window_seconds)
            });
            retry_after = retry_after.max(bound);
            continue;
        }

        let remaining = spec.limit.saturating_sub(usage);
        match tightest {
            Some((current_remaining, _, _)) if remaining >= current_remaining => {}
            _ => {
                tightest = Some((remaining, spec.limit, spec.duration.as_secs()));
            }
        }
    }

    if let Some(spec) = refused {
        // Hand back every window this request charged, including the ones that
        // fit — from a DETACHED task holding the client `Arc`, so dropping this
        // request future (a gRPC deadline, a client disconnect) cannot strand
        // the charge, and the refused caller does not pay the second round trip
        // inline. A failed compensation is still reported through the client's
        // ordinary failure path, so `redis_failure_policy` governs the NEXT
        // decision; this one is a correct refusal either way and is returned.
        // The completion handle is dropped on purpose: dropping it cannot
        // cancel the task, and unlike the rebuild there is no ladder left to
        // keep honest, so the refusal must not wait for the `DECR`.
        let _ = Arc::clone(redis)
            .spawn_uncharge_rate_limit_windows(charges)
            .await;
        return Ok(RateLimitOutcome::deny()
            .with_limit(spec.limit)
            .with_window(spec.duration.as_secs())
            .with_retry_after(retry_after));
    }

    let mut outcome = RateLimitOutcome::allow();
    if let Some((remaining, limit, window_seconds)) = tightest {
        outcome = outcome
            .with_remaining(remaining)
            .with_limit(limit)
            .with_window(window_seconds);
    }
    Ok(outcome)
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub struct RequestUnit;

#[cfg(test)]
#[derive(Debug, Clone)]
pub struct HttpRateLimitAlgorithm {
    specs: Arc<[RateLimitWindowSpec]>,
}

#[cfg(test)]
impl HttpRateLimitAlgorithm {
    pub fn new(specs: Vec<RateLimitWindowSpec>) -> Self {
        Self {
            specs: specs.into(),
        }
    }
}

#[cfg(test)]
#[async_trait]
impl RateLimitAlgorithm for HttpRateLimitAlgorithm {
    type State = Vec<HttpWindowState>;
    type Op = RequestUnit;

    /// Request quotas charge the shared sub-bucket ladder, so the bucket clock
    /// must be the Redis server's.
    const REQUIRES_SERVER_CLOCK: bool = true;

    fn new_state(&self) -> Self::State {
        new_http_window_states(&self.specs)
    }

    fn check_local(
        &self,
        state: &mut Self::State,
        _op: &Self::Op,
        now: Instant,
    ) -> RateLimitOutcome {
        check_http_windows(&self.specs, state, now)
    }

    async fn check_redis(
        &self,
        redis: &Arc<RedisRateLimitClient>,
        key: &str,
        _op: &Self::Op,
    ) -> Result<RateLimitOutcome, ()> {
        check_http_windows_redis_detached(&self.specs, redis, key).await
    }

    fn is_state_active(&self, state: &Self::State, now: Instant) -> bool {
        state.iter().any(|window| window.is_active(now))
    }
}

#[derive(Debug, Clone)]
pub struct DynamicRateLimitOp {
    specs: Arc<[RateLimitWindowSpec]>,
}

impl DynamicRateLimitOp {
    pub fn new(specs: Vec<RateLimitWindowSpec>) -> Self {
        Self {
            specs: specs.into(),
        }
    }

    pub fn specs(&self) -> &[RateLimitWindowSpec] {
        &self.specs
    }
}

#[derive(Debug)]
pub struct DynamicHttpRateLimitState {
    specs: Arc<[RateLimitWindowSpec]>,
    windows: Vec<HttpWindowState>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DynamicHttpRateLimitAlgorithm;

impl DynamicHttpRateLimitAlgorithm {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl RateLimitAlgorithm for DynamicHttpRateLimitAlgorithm {
    type State = DynamicHttpRateLimitState;
    type Op = DynamicRateLimitOp;

    /// The request-quota sub-bucket ladder (`check_http_windows`), with the
    /// windows resolved per request. This is the only request-quota algorithm
    /// in production (`rate_limiting`, `graphql`, `grpc_method_router`); the
    /// `#[cfg(test)]` `HttpRateLimitAlgorithm` is an inline-test fixture.
    const REQUIRES_SERVER_CLOCK: bool = true;

    fn new_state(&self) -> Self::State {
        DynamicHttpRateLimitState {
            specs: Vec::new().into(),
            windows: Vec::new(),
        }
    }

    fn check_local(
        &self,
        state: &mut Self::State,
        op: &Self::Op,
        now: Instant,
    ) -> RateLimitOutcome {
        if !Arc::ptr_eq(&state.specs, &op.specs) {
            // Pointer inequality alone is NOT a spec change. Every compatible
            // plugin rebuild — a full reload, a global plugin-config change or
            // deletion, a proxy-association edit — constructs a fresh
            // `DynamicRateLimitOp` with the same window values, so keying the
            // reset on identity would discard the retained counters on the
            // first request through the rebuilt instance and defeat the
            // policy-owned local state entirely (issue #4268). Compare the
            // window values instead; only a genuinely different spec resets.
            let specs_changed = {
                let retained: &[RateLimitWindowSpec] = &state.specs;
                let requested: &[RateLimitWindowSpec] = &op.specs;
                retained != requested
            };
            if specs_changed {
                state.windows = new_http_window_states(op.specs());
            }
            // Retarget onto the caller's `Arc` either way, so the steady state
            // after a rebuild is a pointer comparison again and the value
            // compare is paid once per key. Two live cache generations that
            // alternate equal-spec `Arc`s on one key keep retargeting, which is
            // a short slice compare under the per-key write guard already held
            // — never a reset, so neither generation can over-admit.
            state.specs = Arc::clone(&op.specs);
        }
        check_http_windows(op.specs(), &mut state.windows, now)
    }

    async fn check_redis(
        &self,
        redis: &Arc<RedisRateLimitClient>,
        key: &str,
        op: &Self::Op,
    ) -> Result<RateLimitOutcome, ()> {
        check_http_windows_redis_detached(&op.specs, redis, key).await
    }

    fn is_state_active(&self, state: &Self::State, now: Instant) -> bool {
        state.windows.iter().any(|window| window.is_active(now))
    }
}

/// A single token reservation/charge within the sliding window. The `id`
/// uniquely identifies a `reserve()` so that a later out-of-order
/// reconciliation can release *its own* reservation instead of whichever entry
/// happens to be newest.
///
/// `id == 0` is the "no identity" sentinel: `allocate_id` never hands it out and
/// `adjust_usage` filters it out of reservation lookups.
#[derive(Debug, Clone, Copy)]
struct TokenEntry {
    at: Instant,
    id: u64,
    tokens: u64,
}

/// Hard ceiling on the number of `TokenEntry` records ONE identity's window may
/// retain (`GHSA-q2hx-w52w-c6r3`).
///
/// Before this bound the only limit on per-key history was the configured
/// `token_limit` itself — every retained record carries at least one token — so
/// an admitted budget of `u64::MAX` over a 31-day window (both accepted at
/// construction) let a single identity grow one deque without any practical
/// resource ceiling, and made the reconciliation scan linear in that history.
/// The hard cardinality cap (`MAX_STATE_ENTRIES`) bounds identities, not
/// records per identity.
///
/// 1,024 is far above any realistic in-flight concurrency for one consumer or
/// client IP, so ordinary traffic never coalesces at all, while the worst-case
/// retention per key becomes a small constant instead of a configuration
/// parameter.
const MAX_TOKEN_WINDOW_ENTRIES: usize = 1_024;

/// [`MAX_TOKEN_WINDOW_ENTRIES`] for external bounded-history tests.
#[doc(hidden)]
pub const fn max_token_window_entries_for_test() -> usize {
    MAX_TOKEN_WINDOW_ENTRIES
}

/// Process-wide source of local token-window reservation ids.
///
/// Ids must stay unique across the WHOLE lifetime of an identity, not just one
/// `TokenUsageWindow` value. Idle cleanup deletes a window whose last activity
/// is older than the window length even while a request it admitted is still
/// in flight; the next request for that identity then constructs a fresh
/// window. A per-window counter restarted at `1` there, so the late request's
/// correction carried an id that now named the NEW request's live
/// reservation and released it — letting the identity reserve the budget a
/// second time while the first call was still running. Drawing every id from
/// one monotonic counter means a stale id can never match a reservation it did
/// not create; it takes the documented "reservation already gone" path.
///
/// `0` is the "no reservation" sentinel and is never handed out.
static NEXT_TOKEN_RESERVATION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct TokenUsageWindow {
    entries: VecDeque<TokenEntry>,
    window_duration: Duration,
    limit: u64,
    total: u64,
    /// Newest admission/reconciliation watermark for idle cleanup. Updated only
    /// forward so reverse-ordered `now` samples (captured before the per-key
    /// write guard) cannot make still-live newer usage look stale.
    last_activity: Option<Instant>,
}

impl TokenUsageWindow {
    fn new(limit: u64, window_duration: Duration) -> Self {
        Self {
            entries: VecDeque::new(),
            window_duration,
            limit,
            total: 0,
            last_activity: None,
        }
    }

    fn current_usage(&mut self, now: Instant) -> u64 {
        // A maximum admitted window can be longer than the monotonic clock's
        // representable history. Retain all entries when subtraction is not
        // representable so cleanup remains fail-closed instead of panicking.
        let Some(cutoff) = now.checked_sub(self.window_duration) else {
            return self.total;
        };
        while let Some(entry) = self.entries.front() {
            if entry.at < cutoff {
                let expired = entry.tokens;
                self.entries.pop_front();
                self.total = self.total.saturating_sub(expired);
            } else {
                break;
            }
        }
        self.total
    }

    /// Record a charge with no caller-tracked reservation id (positive
    /// reconciliation deltas and any anonymous usage). Returns the id assigned.
    fn record_usage(&mut self, now: Instant, tokens: u64) -> u64 {
        let id = self.allocate_id();
        // Clamp reverse-ordered samples forward so the deque stays chronological
        // for window expiry and the cleanup watermark never moves backward.
        let at = match self.last_activity {
            Some(last) if now < last => last,
            _ => now,
        };
        self.last_activity = Some(at);
        self.entries.push_back(TokenEntry { at, id, tokens });
        self.total = self.total.saturating_add(tokens);
        self.coalesce_oldest_entries();
        id
    }

    /// Keep retained history within [`MAX_TOKEN_WINDOW_ENTRIES`] by AGGREGATING
    /// the two oldest records, never by dropping usage.
    ///
    /// The merged record keeps the sum of both token counts and the NEWER of
    /// the two timestamps, so the window's running total is unchanged and the
    /// merged tokens expire no EARLIER than either constituent would have —
    /// the conservative direction, and the reason this is an accounting
    /// approximation rather than an eviction. A live budget is never reduced to
    /// meet the bound.
    ///
    /// Exactly ONE identity is lost per merge — the OLDEST record's. The
    /// surviving record keeps its own `id`, so its reconciliation still applies
    /// to it normally: a correction is bounded by what THAT reservation
    /// reserved, and the absorbed tokens simply remain as retained usage. A
    /// reconciliation that still targets the absorbed reservation finds no
    /// entry and takes the existing "reservation already gone" path — a
    /// negative correction is dropped (releasing from an unrelated entry would
    /// UNDER-count the budget), a positive one is recorded as new usage.
    ///
    /// Merging from the oldest end is what makes that loss theoretical for real
    /// traffic: in-flight reservations are the NEWEST records, so an identity
    /// would have to hold more than [`MAX_TOKEN_WINDOW_ENTRIES`] unreconciled
    /// requests at once before any of them could lose its release.
    ///
    /// Each insert adds at most one record, so at most one merge runs per
    /// insert and the loop is amortised O(1).
    fn coalesce_oldest_entries(&mut self) {
        while self.entries.len() > MAX_TOKEN_WINDOW_ENTRIES {
            let Some(oldest) = self.entries.pop_front() else {
                return;
            };
            let Some(next) = self.entries.front_mut() else {
                // Cannot happen while the length exceeds a cap of at least 1,
                // but restoring the record keeps the total honest either way.
                self.entries.push_front(oldest);
                return;
            };
            next.tokens = next.tokens.saturating_add(oldest.tokens);
        }
    }

    fn allocate_id(&mut self) -> u64 {
        // One shared monotonic counter (see `NEXT_TOKEN_RESERVATION_ID`), so an
        // id outlives the window value that issued it. Skip the `0` sentinel
        // if the counter ever wraps past `u64::MAX`; a collision after 2^64
        // process-wide reservations is not a practical concern.
        loop {
            let id = NEXT_TOKEN_RESERVATION_ID.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    /// Reserve `tokens` against `limit`, the effective ceiling for this
    /// identity (the configured `token_limit`, or a per-consumer / per-model
    /// override the caller resolved).
    fn reserve(&mut self, now: Instant, tokens: u64, limit: u64) -> RateLimitOutcome {
        let usage = self.current_usage(now);
        let reserved_usage = usage.saturating_add(tokens);
        if reserved_usage > limit {
            return RateLimitOutcome::deny()
                .with_limit(limit)
                .with_window(self.window_duration.as_secs())
                .with_usage(usage)
                .with_remaining(limit.saturating_sub(usage));
        }

        let reservation_id = self.record_usage(now, tokens);
        RateLimitOutcome::allow()
            .with_limit(limit)
            .with_window(self.window_duration.as_secs())
            .with_usage(reserved_usage)
            .with_remaining(limit.saturating_sub(reserved_usage))
            .with_reservation_id(reservation_id)
    }

    /// Apply a reconciliation `delta` to the window.
    ///
    /// When `reservation_id` matches a live entry, the correction is applied to
    /// *that* entry (its token count becomes `tokens + delta`, floored at zero,
    /// removed when it reaches zero). This keeps accounting correct under
    /// concurrency: an older request's negative reconciliation no longer steals
    /// a newer request's reservation off the back of the queue. The entry's
    /// timestamp is preserved, so its usage still expires on the original
    /// reservation's schedule.
    ///
    /// When a non-zero `reservation_id` is supplied but no matching entry
    /// remains (the reservation already aged out of the window, or a non-2xx
    /// release already removed it and a later final-body rejection re-runs
    /// reconciliation), nothing is ever released and the outcome depends on
    /// `actual_tokens`:
    ///
    /// - **No actual usage (a release) → no-op.** The reservation this
    ///   correction targets is already gone, so there is nothing of *this
    ///   request's* to release. Falling through to the back-of-queue release
    ///   here would pop tokens from an unrelated, still-live reservation for
    ///   the same key and under-count the budget (the bug a stale/duplicate
    ///   reconciliation would otherwise cause). The expired reservation's own
    ///   usage was already dropped by the window/TTL or the earlier release.
    /// - **Actual usage → charged in full as fresh usage.** A request that
    ///   outlived its window still consumed `actual_tokens`, and the expired
    ///   reservation no longer counts anywhere, so the whole actual usage (not
    ///   just `actual - reserved`) is recorded at `now`. Recording only the
    ///   positive excess dropped the reserved portion entirely, and a request
    ///   whose actual usage was at or below its expired estimate was charged
    ///   nothing at all (`ai_rate_limiter-MUSE-1`). When the entry was instead
    ///   absorbed by history coalescing (more than `MAX_TOKEN_WINDOW_ENTRIES`
    ///   unreconciled requests for one identity), its reserved tokens are still
    ///   retained, so this over-counts by at most that reservation — the
    ///   conservative direction.
    ///
    /// When `reservation_id` is `None` (the legacy / anonymous path with no
    /// per-entry identity), positive deltas append a fresh entry and negative
    /// deltas release from the back of the queue, floored at zero.
    fn adjust_usage(
        &mut self,
        now: Instant,
        reservation_id: Option<u64>,
        delta: i64,
        actual_tokens: u64,
    ) {
        self.current_usage(now);

        if let Some(id) = reservation_id.filter(|id| *id != 0) {
            // PERF: linear scan (and the `retain` below on full release) over the
            // window's entries while the caller holds the per-key shard
            // write-lock. Bounded by MAX_TOKEN_WINDOW_ENTRIES rather than by the
            // key's history, so it no longer grows with `window_seconds × RPS`
            // (GHSA-q2hx-w52w-c6r3): a hot key's completed charges coalesce into
            // a fixed number of records instead of accumulating one per request.
            // This runs at most once per request (reconciliation is idempotent)
            // and off the request-admission hot path. Documented in
            // docs/plugins.md (Local-mode performance).
            if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) {
                if delta == 0 {
                    return;
                }
                let new_tokens = if delta >= 0 {
                    entry.tokens.saturating_add(delta as u64)
                } else {
                    entry.tokens.saturating_sub(delta.unsigned_abs())
                };
                let previous = entry.tokens;
                entry.tokens = new_tokens;
                if new_tokens >= previous {
                    self.total = self.total.saturating_add(new_tokens - previous);
                } else {
                    self.total = self.total.saturating_sub(previous - new_tokens);
                }
                if new_tokens == 0 {
                    self.entries.retain(|entry| entry.id != id);
                }
                return;
            }

            // A reservation id was supplied but the entry is gone. Do NOT fall
            // through to the anonymous back-of-queue release: that would steal a
            // different in-flight reservation's tokens. The expired reservation
            // no longer counts, so the request's whole actual usage is charged
            // as fresh usage; a release (`actual_tokens == 0`) is a no-op.
            if actual_tokens > 0 {
                self.record_usage(now, actual_tokens);
            }
            return;
        }

        if delta == 0 {
            return;
        }

        if delta > 0 {
            self.record_usage(now, delta as u64);
            return;
        }

        let mut remaining_release = delta.unsigned_abs();
        while remaining_release > 0 {
            let Some(entry) = self.entries.back_mut() else {
                self.total = 0;
                break;
            };

            if entry.tokens > remaining_release {
                entry.tokens -= remaining_release;
                self.total = self.total.saturating_sub(remaining_release);
                break;
            }

            remaining_release -= entry.tokens;
            self.total = self.total.saturating_sub(entry.tokens);
            self.entries.pop_back();
        }
    }

    fn remaining(&mut self, now: Instant) -> u64 {
        self.limit.saturating_sub(self.current_usage(now))
    }

    /// Records this window currently retains, and the bytes they occupy.
    ///
    /// Test/diagnostic accessor for the bounded-history guarantee
    /// (`GHSA-q2hx-w52w-c6r3`): it is what lets a deterministic test assert that
    /// records stop growing as completed requests increase, without standing up
    /// a live workload.
    #[doc(hidden)]
    pub fn retained_records_for_test(&self) -> (usize, usize) {
        (
            self.entries.len(),
            self.entries.len() * std::mem::size_of::<TokenEntry>(),
        )
    }

    fn has_recent_activity(&self, now: Instant) -> bool {
        // Prefer the forward-only watermark over `entries.back()`: concurrent
        // reverse-timestamp admissions can leave an older sample at the back
        // even when newer usage is still live.
        let Some(last) = self.last_activity else {
            return false;
        };
        now.checked_duration_since(last)
            .is_none_or(|elapsed| elapsed < self.window_duration)
    }
}

/// Which backend the original `Reserve` for a reconciliation actually landed
/// on. Carried on `AiRateLimitOp::AdjustUsage` so the reconciliation arm that
/// ends up running (which is always the *currently* healthy backend) can detect
/// a backend switch — Redis recovering, or going down, between the reservation
/// and the reconciliation — and avoid corrupting a backend that never received
/// the reservation. See the `AdjustUsage` arms of `check_local` / `check_redis`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationBackend {
    /// The reservation was made in the in-memory `TokenUsageWindow` (Redis was
    /// down at reserve time, or no Redis is configured). Identified by the
    /// outcome carrying a `reservation_id` and no `reserved_window_index`.
    Local,
    /// The reservation was made on the centralized Redis counter. Identified by
    /// the outcome carrying a `reserved_window_index` and no `reservation_id`.
    Redis,
    /// The reservation backend is unknown — the caller stored no reservation
    /// markers (e.g. the estimate was 0 tokens, so nothing was charged). In this
    /// case `delta == actual_tokens` already (`reserved == 0`), so the normal
    /// path is correct and no switch handling is needed.
    Unknown,
}

#[derive(Debug, Clone, Copy)]
pub enum AiRateLimitOp {
    CheckBudget,
    Reserve {
        tokens: u64,
    },
    /// [`Self::CheckBudget`] against an explicit ceiling instead of the
    /// algorithm's configured `token_limit` — a per-consumer or per-model
    /// budget override resolved by the caller. The identity's key already
    /// selects its own window, so only the comparison changes.
    CheckBudgetWithLimit {
        limit: u64,
    },
    /// [`Self::Reserve`] against an explicit ceiling (see
    /// [`Self::CheckBudgetWithLimit`]).
    ReserveWithLimit {
        tokens: u64,
        limit: u64,
    },
    AdjustUsage {
        /// Id returned by the `Reserve` outcome, so the local window can release
        /// the exact reservation this reconciliation belongs to. `None` (or `0`)
        /// falls back to back-of-queue release. Ignored by the Redis path, whose
        /// counter is aggregate.
        reservation_id: Option<u64>,
        /// Redis window index the `Reserve` credited (from the outcome's
        /// `reserved_window_index`). The Redis path debits THIS window so a
        /// correction for a request that straddled a rollover lands on the
        /// window that received the reservation, not the window current at
        /// reconcile time. `None` falls back to the current window (legacy
        /// behavior). Ignored by the local path, whose per-entry timestamp
        /// already pins the window.
        reserved_window_index: Option<u64>,
        /// Backend the original reservation landed on. The reconciliation arm
        /// that runs is always the currently healthy backend; when it differs
        /// from this value the reservation lives on a *different* backend, so the
        /// stale `reserved` must NOT be subtracted here (it was never charged to
        /// this backend) and the full `actual_tokens` is charged instead. See the
        /// `AdjustUsage` arms below.
        reservation_backend: ReservationBackend,
        /// Actual tokens the request consumed (`0` for a full release, e.g. a
        /// non-2xx response or `on_unmetered_response=warn`). Used to charge the
        /// FULL usage to the now-active backend when a backend switch is detected,
        /// instead of the relative `delta` (which subtracts a `reserved` that the
        /// active backend never received).
        actual_tokens: u64,
        /// `actual_tokens - reserved_tokens`, the normal same-backend correction
        /// applied when no backend switch occurred.
        delta: i64,
    },
}

fn u64_to_i64_saturating(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[derive(Debug, Clone)]
pub struct AiTokenRateAlgorithm {
    token_limit: u64,
    window_seconds: u64,
}

impl AiTokenRateAlgorithm {
    pub fn new(token_limit: u64, window_seconds: u64) -> Self {
        Self {
            token_limit,
            window_seconds: window_seconds.max(1),
        }
    }

    /// The ceiling an admission op is evaluated against: an explicit
    /// per-request override, or the configured `token_limit`.
    fn admission_limit(&self, op: &AiRateLimitOp) -> u64 {
        match *op {
            AiRateLimitOp::CheckBudgetWithLimit { limit }
            | AiRateLimitOp::ReserveWithLimit { limit, .. } => limit,
            AiRateLimitOp::CheckBudget
            | AiRateLimitOp::Reserve { .. }
            | AiRateLimitOp::AdjustUsage { .. } => self.token_limit,
        }
    }
}

#[async_trait]
impl RateLimitAlgorithm for AiTokenRateAlgorithm {
    type State = TokenUsageWindow;
    type Op = AiRateLimitOp;

    /// Token accounting reserves and reconciles under one locally computed
    /// `{tag}:{window_index}`; it never selects a shared sub-bucket.
    const REQUIRES_SERVER_CLOCK: bool = false;

    fn new_state(&self) -> Self::State {
        TokenUsageWindow::new(
            self.token_limit,
            Duration::from_secs(self.window_seconds.max(1)),
        )
    }

    fn check_local(
        &self,
        state: &mut Self::State,
        op: &Self::Op,
        now: Instant,
    ) -> RateLimitOutcome {
        let limit = self.admission_limit(op);
        match *op {
            AiRateLimitOp::CheckBudget | AiRateLimitOp::CheckBudgetWithLimit { .. } => {
                let usage = state.current_usage(now);
                let remaining = limit.saturating_sub(usage);
                let outcome = if usage >= limit {
                    RateLimitOutcome::deny()
                } else {
                    RateLimitOutcome::allow()
                };
                outcome
                    .with_limit(limit)
                    .with_window(self.window_seconds)
                    .with_usage(usage)
                    .with_remaining(remaining)
            }
            AiRateLimitOp::Reserve { tokens } | AiRateLimitOp::ReserveWithLimit { tokens, .. } => {
                state.reserve(now, tokens, limit)
            }
            AiRateLimitOp::AdjustUsage {
                reservation_id,
                // The local window pins the correction to the right window via
                // the matched entry's preserved timestamp, so the Redis window
                // index is not needed here.
                reserved_window_index: _,
                reservation_backend,
                actual_tokens,
                delta,
            } => {
                if reservation_backend == ReservationBackend::Redis {
                    // Backend switch: the reservation was charged to the Redis
                    // counter, but Redis went down between reserve and reconcile
                    // so this correction is now running against the LOCAL window.
                    // The `reserved` was never charged here, so applying the
                    // relative `delta` (which subtracts that `reserved`) would
                    // pop tokens off an unrelated local reservation and
                    // under-count the budget. Charge the FULL actual usage as
                    // fresh local usage instead; the stale Redis reservation is
                    // left to expire via its window TTL. (`reservation_id` is
                    // `None` for a Redis-origin reservation anyway.)
                    if actual_tokens > 0 {
                        state.record_usage(now, actual_tokens);
                    } else {
                        // Keep the window's expiry bookkeeping current even when
                        // there is nothing to charge (full release of a remote
                        // reservation).
                        state.current_usage(now);
                    }
                } else {
                    state.adjust_usage(now, reservation_id, delta, actual_tokens);
                }
                // Surface post-reconcile bucket state so `expose_headers` can
                // refresh `x-ai-ratelimit-usage` / `remaining` after admission.
                let usage = state.current_usage(now);
                let remaining = state.remaining(now);
                RateLimitOutcome::allow()
                    .with_limit(self.token_limit)
                    .with_window(self.window_seconds)
                    .with_usage(usage)
                    .with_remaining(remaining)
            }
        }
    }

    async fn check_redis(
        &self,
        redis: &Arc<RedisRateLimitClient>,
        key: &str,
        op: &Self::Op,
    ) -> Result<RateLimitOutcome, ()> {
        let limit = self.admission_limit(op);
        match *op {
            AiRateLimitOp::CheckBudget | AiRateLimitOp::CheckBudgetWithLimit { .. } => {
                let progress = RedisRateLimitClient::window_progress(self.window_seconds);
                let curr_idx = progress.index;
                let prev_idx = curr_idx.saturating_sub(1);
                let elapsed_fraction = progress.elapsed_fraction;
                let curr_key = redis.make_slot_key(key, &[&curr_idx.to_string()]);
                let prev_key = redis.make_slot_key(key, &[&prev_idx.to_string()]);
                let (prev_count, curr_count) = redis.get_two_counters(&prev_key, &curr_key).await?;
                let weighted = weighted_window_count(prev_count, curr_count, elapsed_fraction);
                let usage = weighted as u64;
                let remaining = limit.saturating_sub(usage);
                let outcome = if usage >= limit {
                    RateLimitOutcome::deny()
                } else {
                    RateLimitOutcome::allow()
                };
                Ok(outcome
                    .with_limit(limit)
                    .with_window(self.window_seconds)
                    .with_usage(usage)
                    .with_remaining(remaining))
            }
            AiRateLimitOp::Reserve { tokens } | AiRateLimitOp::ReserveWithLimit { tokens, .. } => {
                let progress = RedisRateLimitClient::window_progress(self.window_seconds);
                let curr_idx = progress.index;
                let prev_idx = curr_idx.saturating_sub(1);
                let elapsed_fraction = progress.elapsed_fraction;
                let curr_key = redis.make_slot_key(key, &[&curr_idx.to_string()]);
                let prev_key = redis.make_slot_key(key, &[&prev_idx.to_string()]);
                let ttl = two_window_ttl_seconds(self.window_seconds);
                let increment = u64_to_i64_saturating(tokens);
                // One `MULTI`/`EXEC` reads the previous window and charges the
                // current one: the read never depended on the charge's reply,
                // so a second round trip bought nothing. That primitive clamps
                // its amount to at least 1, so a zero reservation (public op;
                // `admit` itself sends `CheckBudget` instead) takes the
                // read-only pair and charges nothing, exactly as `INCRBY 0`
                // did. The deny rollback below therefore always subtracts
                // exactly what was added.
                let (prev_count, new_curr_count) = if increment > 0 {
                    redis
                        .sliding_window_increment_by(&prev_key, &curr_key, increment, ttl)
                        .await?
                } else {
                    redis.get_two_counters(&prev_key, &curr_key).await?
                };
                let weighted = weighted_window_count(prev_count, new_curr_count, elapsed_fraction);
                let usage = weighted.max(0.0) as u64;
                let remaining = limit.saturating_sub(usage);
                if weighted > limit as f64 {
                    // Roll back the speculative reservation we just added. Use
                    // the floor-at-zero variant (not a raw negative INCRBY): a
                    // concurrent reconciliation racing this rollback on the same
                    // window key could otherwise drive the counter negative,
                    // which later reads as zero usage and lets a consumer
                    // re-reserve the full limit — the exact bypass class the
                    // floor closes for the reconciliation path. Surface a failed
                    // rollback (Redis blip) so a leaked reservation is
                    // observable rather than silently charged until TTL. A zero
                    // reservation charged nothing, so it has nothing to hand back.
                    let mut current_after_rollback = Some(new_curr_count);
                    if increment > 0 {
                        current_after_rollback = redis
                            .incrby_with_expire_floor_zero(&curr_key, -increment, ttl)
                            .await
                            .ok();
                    }
                    if current_after_rollback.is_none() {
                        // `curr_key` embeds the caller-supplied identity
                        // dimension, so it is not logged.
                        warn_sampled!(
                            "ai_rate_limiter: failed to roll back denied Redis token reservation; \
                             estimate stays charged until the window TTL expires"
                        );
                    }
                    // Report the refusal in whole tokens rounded UP: the
                    // weighted usage is fractional, and truncating it would
                    // advertise a `remaining` the budget cannot actually
                    // admit (issue #7568). A rollback that was not confirmed
                    // may leave the reservation charged, so no capacity is
                    // advertised. The pre-reservation counter subtracts what
                    // Redis actually charged (`increment`, saturated to
                    // `i64::MAX`), not the requested estimate the refusal body
                    // names, in integer arithmetic.
                    let (refused_usage, refused_remaining) = refused_reservation_report(
                        prev_count,
                        new_curr_count.saturating_sub(increment),
                        elapsed_fraction,
                        limit,
                        current_after_rollback,
                    );
                    return Ok(RateLimitOutcome::deny()
                        .with_limit(limit)
                        .with_window(self.window_seconds)
                        .with_usage(refused_usage)
                        .with_remaining(refused_remaining));
                }
                Ok(RateLimitOutcome::allow()
                    .with_limit(limit)
                    .with_window(self.window_seconds)
                    .with_usage(usage)
                    .with_remaining(remaining)
                    // Carry the window this reservation credited so the
                    // reconciliation debits the SAME window even after a
                    // rollover. See the `AdjustUsage` arm below.
                    .with_reserved_window_index(curr_idx))
            }
            AiRateLimitOp::AdjustUsage {
                reservation_id: _,
                reserved_window_index,
                reservation_backend,
                actual_tokens,
                delta,
            } => {
                // Read both live sliding-window counters before mutating either
                // one. If this read fails, failover is still safe because Redis
                // has not been changed. A post-mutation telemetry read could
                // fail after the correction landed and then replay the same
                // operation against the local fallback.
                let progress = RedisRateLimitClient::window_progress(self.window_seconds);
                let curr_idx = progress.index;
                let prev_idx = curr_idx.saturating_sub(1);
                let elapsed_fraction = progress.elapsed_fraction;
                let curr_key = redis.make_slot_key(key, &[&curr_idx.to_string()]);
                let prev_key = redis.make_slot_key(key, &[&prev_idx.to_string()]);
                let (mut prev_count, mut curr_count) =
                    redis.get_two_counters(&prev_key, &curr_key).await?;
                let ttl = two_window_ttl_seconds(self.window_seconds);

                // `reservation_id` identifies the matching entry only in the
                // local in-memory window; the Redis counter is aggregate, so it
                // is intentionally ignored here.
                if reservation_backend == ReservationBackend::Local {
                    // Backend switch: the reservation was charged to the LOCAL
                    // in-memory window (Redis was down at reserve time) but Redis
                    // recovered before this reconciliation, so we are now running
                    // against the centralized counter. The `reserved` was never
                    // credited to Redis, so applying the relative `delta` here is
                    // wrong both ways: a negative delta would subtract from an
                    // unrelated, still-live request's Redis usage (corrupting its
                    // accounting), and a positive delta would only add
                    // `actual - reserved`, under-charging the centralized budget
                    // by the un-credited `reserved`. Charge the FULL actual usage
                    // to the current window instead; the stale local reservation
                    // is left to expire from the in-memory window on its own
                    // schedule. No `reserved_window_index` exists for a
                    // local-origin reservation, so the current window is correct.
                    if actual_tokens > 0 {
                        let increment = u64_to_i64_saturating(actual_tokens);
                        curr_count = redis.incrby_with_expire(&curr_key, increment, ttl).await?;
                    }
                    // `actual_tokens == 0` (full release of a local reservation)
                    // is a no-op against Redis — there is nothing on this backend
                    // to release, and the local reservation expires on its own.
                } else if reserved_window_index.is_some_and(|reserved| reserved < prev_idx) {
                    // The reservation's window is older than the previous
                    // window: no admission reads it any more and its key is past
                    // (or about to pass) its TTL, so the reservation no longer
                    // counts anywhere. A request that outlived two windows — a
                    // long reasoning stream is routine — must not write its
                    // correction into that dead key, or its whole positive
                    // correction is invisible to enforcement
                    // (`ai_rate_limiter-MUSE-1`). Treat it like a backend switch:
                    // charge the FULL actual usage to the current window. A
                    // release (`actual_tokens == 0`) has nothing live to debit.
                    if actual_tokens > 0 {
                        let increment = u64_to_i64_saturating(actual_tokens);
                        curr_count = redis.incrby_with_expire(&curr_key, increment, ttl).await?;
                    }
                } else if delta != 0 {
                    // Debit the window the reservation actually credited (carried
                    // back from the `Reserve` outcome) so a request that
                    // straddles a window rollover corrects the right counter. If
                    // the reserved window is unknown (e.g. an `Unknown`-origin
                    // reservation with no markers), fall back to the current
                    // window — the floor below still prevents a budget-bypass.
                    let target_idx = reserved_window_index.unwrap_or(curr_idx);
                    let redis_key = redis.make_slot_key(key, &[&target_idx.to_string()]);
                    // Floor the per-window counter at zero. Reconciliation
                    // deltas are usually negative (reserved ≫ actual; non-2xx
                    // releases the full reservation); a raw INCRBY could drive
                    // the counter negative, which later reads as zero usage and
                    // lets the consumer reserve the full limit again — defeating
                    // centralized enforcement. Matches the floor-at-zero in the
                    // local `TokenUsageWindow::adjust_usage` path.
                    let adjusted_count = redis
                        .incrby_with_expire_floor_zero(&redis_key, delta, ttl)
                        .await?;
                    if target_idx == curr_idx {
                        curr_count = adjusted_count;
                    } else if target_idx == prev_idx {
                        prev_count = adjusted_count;
                    }
                }
                // Compute post-reconcile telemetry without another fallible
                // Redis call after the mutation.
                let weighted = weighted_window_count(prev_count, curr_count, elapsed_fraction);
                let usage = weighted.max(0.0) as u64;
                let remaining = self.token_limit.saturating_sub(usage);
                Ok(RateLimitOutcome::allow()
                    .with_limit(self.token_limit)
                    .with_window(self.window_seconds)
                    .with_usage(usage)
                    .with_remaining(remaining))
            }
        }
    }

    fn is_state_active(&self, state: &Self::State, now: Instant) -> bool {
        state.has_recent_activity(now)
    }
}

/// One `ws_rate_limiting` admission decision covering `frames` physical
/// WebSocket frames.
///
/// A reassembled message can cost many wire frames: the shared relay charges
/// the completing message as one frame and charges the initial non-final frame
/// plus every intermediate continuation frame in a single batched op. Batching
/// keeps the Redis path at one round trip per read instead of one per fragment
/// (GHSA-qq94-2gv2-phh6).
#[derive(Debug, Clone, Copy)]
pub struct WsRateLimitOp {
    frames: u64,
}

impl WsRateLimitOp {
    /// A single-frame charge (one unfragmented message or control frame).
    pub const ONE: Self = Self { frames: 1 };

    /// A batched charge. Zero is normalized to one so an accidental empty
    /// batch can never be a free admission.
    pub fn frames(frames: u64) -> Self {
        Self {
            frames: frames.max(1),
        }
    }

    /// Frames this op charges; always at least one.
    pub fn frame_count(&self) -> u64 {
        self.frames.max(1)
    }
}

/// Local/fallback state key for `ws_rate_limiting`.
///
/// `Connection` is the default per-session budget, keyed by the process-local
/// monotonic WebSocket connection id (never reused within a process).
/// `Aggregate` is a budget shared by every session bound to one
/// `limit_by` identity (`consumer:…`, `ip:…`, `service:…`), captured once at
/// upgrade admission; cloning it per frame is a reference-count bump, never an
/// allocation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum WsRateLimitKey {
    Connection(u64),
    Aggregate(Arc<str>),
}

#[derive(Debug, Clone)]
pub struct WsFrameRateAlgorithm {
    frames_per_second: f64,
    burst_size: f64,
}

/// Upper bound on the Redis sliding-window length used to approximate the
/// local token bucket for `ws_rate_limiting`, in seconds.
///
/// Redis mode enforces `burst_size` admissions over a fixed window of
/// `burst_size / frames_per_second` seconds. Windows longer than this bound
/// would force multi-hour (or multi-day) per-connection key TTLs. Configs that
/// need a longer refill period are rejected at construction rather than
/// clamping the window while retaining the full burst limit — that clamp
/// previously over-admitted the configured sustained rate by orders of
/// magnitude (GHSA-cjcm-546w-696v).
pub const WS_FRAME_REDIS_MAX_WINDOW_SECONDS: u64 = 3600;

/// Validate `ws_rate_limiting` capacity/refill so local token-bucket and Redis
/// two-window enforcement share the same sustained rate and burst ceiling.
///
/// Accepted configs must:
/// - keep both values in `1..=MAX_RATE_LIMIT_MAX_REQUESTS`
/// - keep `burst_size >= frames_per_second`
/// - make `burst_size` an integer multiple of `frames_per_second` (exact
///   Redis window length; non-integral ratios under-admit on Redis)
/// - keep the derived refill window
///   (`burst_size / frames_per_second`) in `1..=WS_FRAME_REDIS_MAX_WINDOW_SECONDS`
///
/// Rejecting unrepresentable configs is fail-closed: Redis never silently
/// raises the configured frame rate, and Redis failure/recovery cannot change
/// the effective sustained-rate policy for an accepted config.
///
/// The burst/refill relations exist only for the Redis two-window
/// approximation. A `sync_mode: local` policy runs the token bucket alone and
/// validates with [`validate_ws_frame_rate_bounds`] instead.
pub fn validate_ws_frame_rate_params(
    frames_per_second: u64,
    burst_size: u64,
) -> Result<(), String> {
    validate_ws_frame_rate_bounds(frames_per_second, burst_size)?;
    if burst_size < frames_per_second {
        return Err("ws_rate_limiting: `burst_size` must be >= `frames_per_second`".to_string());
    }
    if !burst_size.is_multiple_of(frames_per_second) {
        return Err(
            "ws_rate_limiting: `burst_size` must be an integer multiple of \
             `frames_per_second` so Redis and local sustained rates match"
                .to_string(),
        );
    }
    let window_seconds = burst_size / frames_per_second;
    if window_seconds > WS_FRAME_REDIS_MAX_WINDOW_SECONDS {
        return Err(format!(
            "ws_rate_limiting: `burst_size` / `frames_per_second` refill window \
             exceeds the Redis-representable maximum of \
             {WS_FRAME_REDIS_MAX_WINDOW_SECONDS} seconds"
        ));
    }
    Ok(())
}

/// Operational bounds every `ws_rate_limiting` policy must satisfy, whatever
/// its `sync_mode`: both values in `1..=MAX_RATE_LIMIT_MAX_REQUESTS`.
///
/// A local token bucket represents any capacity/refill pair, so a
/// `sync_mode: local` policy needs nothing more; the Redis-only relations live
/// in [`validate_ws_frame_rate_params`].
pub fn validate_ws_frame_rate_bounds(
    frames_per_second: u64,
    burst_size: u64,
) -> Result<(), String> {
    if frames_per_second == 0 {
        return Err("ws_rate_limiting: `frames_per_second` must be greater than zero".to_string());
    }
    if burst_size == 0 {
        return Err("ws_rate_limiting: `burst_size` must be greater than zero".to_string());
    }
    if frames_per_second > MAX_RATE_LIMIT_MAX_REQUESTS {
        return Err(format!(
            "ws_rate_limiting: `frames_per_second` must be <= {MAX_RATE_LIMIT_MAX_REQUESTS}, got: \"{frames_per_second}\""
        ));
    }
    if burst_size > MAX_RATE_LIMIT_MAX_REQUESTS {
        return Err(format!(
            "ws_rate_limiting: `burst_size` must be <= {MAX_RATE_LIMIT_MAX_REQUESTS}, got: \"{burst_size}\""
        ));
    }
    Ok(())
}

/// Hand back a refused `ws_rate_limiting` frame charge.
///
/// Issued from a DETACHED task that owns a clone of the client `Arc`, so a
/// session teardown that drops the frame hook cannot strand the charge, and the
/// refused frame does not wait a second round trip. `INCRBY -charge` rides with
/// `EXPIRE` in one transaction so a key that expired in between is recreated
/// with a TTL (its negative value reads as zero usage). A hand-back that cannot
/// be delivered is reported through the client's ordinary command-failure path,
/// so `redis_failure_policy` governs the next decision; the refusal itself
/// already stands. Without a Tokio runtime the hand-back is awaited inline,
/// because spawning would panic.
async fn uncharge_ws_frames(
    redis: &Arc<RedisRateLimitClient>,
    current_key: String,
    charge: i64,
    ttl_seconds: u64,
) {
    let client = Arc::clone(redis);
    let refund = async move {
        let _ = client
            .incrby_with_expire(&current_key, charge.saturating_neg(), ttl_seconds)
            .await;
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn(refund);
        }
        Err(_) => refund.await,
    }
}

impl WsFrameRateAlgorithm {
    pub fn new(frames_per_second: f64, burst_size: f64) -> Self {
        Self {
            frames_per_second,
            burst_size,
        }
    }

    /// Returns `(window_seconds, limit)` for the Redis sliding-window
    /// approximation of the local token bucket.
    ///
    /// For configs admitted by [`validate_ws_frame_rate_params`], the window
    /// is exactly `burst_size / frames_per_second` and the limit is
    /// `burst_size`, so the average sustained rate matches
    /// `frames_per_second`.
    ///
    /// Defense in depth for unvalidated inputs: never raise the sustained
    /// rate above `frames_per_second`. A window that would exceed
    /// [`WS_FRAME_REDIS_MAX_WINDOW_SECONDS`] is capped and the limit is scaled
    /// down with it (`fps * window`), never left at the full burst (the
    /// GHSA-cjcm-546w-696v over-admit). Non-integral ratios still ceil the
    /// window and keep `limit <= burst`, which can only under-admit.
    fn redis_window_derivation(&self) -> (u64, u64) {
        let fps = self.frames_per_second as u64;
        let burst = self.burst_size as u64;
        if fps == 0 {
            // Unreachable after plugin construction validation; deny all.
            return (1, 0);
        }
        if burst >= fps && burst.is_multiple_of(fps) {
            let window = burst / fps;
            if (1..=WS_FRAME_REDIS_MAX_WINDOW_SECONDS).contains(&window) {
                return (window, burst);
            }
        }

        let raw_window = burst.div_ceil(fps).max(1);
        let window_seconds = raw_window.min(WS_FRAME_REDIS_MAX_WINDOW_SECONDS);
        let limit = fps.saturating_mul(window_seconds).min(burst);
        (window_seconds, limit)
    }
}

#[async_trait]
impl RateLimitAlgorithm for WsFrameRateAlgorithm {
    type State = TokenBucket;
    type Op = WsRateLimitOp;

    /// Frame budgets use the same locally indexed window as token accounting.
    const REQUIRES_SERVER_CLOCK: bool = false;

    fn new_state(&self) -> Self::State {
        TokenBucket::from_rate(self.burst_size, self.frames_per_second)
    }

    fn check_local(
        &self,
        state: &mut Self::State,
        op: &Self::Op,
        now: Instant,
    ) -> RateLimitOutcome {
        // All-or-nothing: a batch larger than the remaining budget consumes
        // nothing and is denied, which is terminal for the connection. A batch
        // larger than `burst_size` can never be admitted — that is the intended
        // fail-closed answer for a message built from more wire frames than the
        // configured burst.
        let outcome = if state.check_and_consume(now, op.frame_count()) {
            RateLimitOutcome::allow()
        } else {
            RateLimitOutcome::deny()
        };
        outcome
            .with_limit(self.burst_size as u64)
            .with_remaining(state.remaining())
    }

    async fn check_redis(
        &self,
        redis: &Arc<RedisRateLimitClient>,
        key: &str,
        op: &Self::Op,
    ) -> Result<RateLimitOutcome, ()> {
        // Approximate the local TokenBucket via a sliding two-window check
        // over the bucket's full-refill period. See `redis_window_derivation`
        // for the (window_seconds, limit) contract. The previous
        // implementation hard-coded a 1-second window with `burst_size` as
        // the limit, which silently ignored `frames_per_second` and admitted
        // up to `burst_size` frames every second indefinitely — much higher
        // than the configured sustained rate.
        let (window_seconds, limit) = self.redis_window_derivation();

        // A batch larger than the whole window budget can never be admitted
        // (the local bucket refuses it the same way), so it is refused before
        // it can touch the shared counter at all.
        if op.frame_count() > limit {
            return Ok(RateLimitOutcome::deny()
                .with_limit(limit)
                .with_window(window_seconds)
                .with_remaining(0));
        }

        let progress = RedisRateLimitClient::window_progress(window_seconds);
        let curr_idx = progress.index;
        let prev_idx = curr_idx.saturating_sub(1);
        let elapsed_fraction = progress.elapsed_fraction;
        let curr_key = redis.make_slot_key(key, &[&curr_idx.to_string()]);
        let prev_key = redis.make_slot_key(key, &[&prev_idx.to_string()]);
        let ttl = two_window_ttl_seconds(window_seconds);

        // Charge the whole batch in one round trip. `frame_count()` is bounded
        // by the relay's incomplete-message frame ceiling, so the INCRBY amount
        // cannot be driven arbitrarily high by a peer (GHSA-qq94-2gv2-phh6).
        let charge = i64::try_from(op.frame_count()).unwrap_or(i64::MAX);
        let (prev_count, curr_count) = redis
            .sliding_window_increment_by(&prev_key, &curr_key, charge, ttl)
            .await?;
        // A counter recreated by a hand-back that outlived its key reads
        // negative; it is zero usage, never credit.
        let weighted =
            weighted_window_count(prev_count.max(0), curr_count.max(0), elapsed_fraction);
        let allowed = weighted <= limit as f64;
        let remaining = ((limit as f64) - weighted).max(0.0) as u64;

        let outcome = if allowed {
            RateLimitOutcome::allow()
        } else {
            // Charge-then-compensate, like request-quota admission: the charge
            // precedes the decision so racing sessions and replicas cannot all
            // admit against one stale read, and a refusal then hands back
            // exactly what it charged. Without this, every refused batch stayed
            // on the shared counter, and on an aggregate `limit_by` key (shared
            // by reconnects and replicas) each refusal fed the next one,
            // starving the budget for every session that shares it.
            uncharge_ws_frames(redis, curr_key, charge, ttl).await;
            RateLimitOutcome::deny()
        };
        Ok(outcome
            .with_limit(limit)
            .with_window(window_seconds)
            .with_remaining(remaining))
    }

    fn is_state_active(&self, state: &Self::State, now: Instant) -> bool {
        state.is_active(now)
    }
}

pub struct UdpWindowState {
    count: AtomicU64,
    bytes: AtomicU64,
    window_epoch: AtomicU64,
    last_check_secs: AtomicU64,
}

impl UdpWindowState {
    fn new(epoch: u64, now_secs: u64) -> Self {
        Self {
            count: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            window_epoch: AtomicU64::new(epoch),
            last_check_secs: AtomicU64::new(now_secs),
        }
    }

    fn is_stale(&self, now_secs: u64, max_idle_secs: u64) -> bool {
        let last = self.last_check_secs.load(Ordering::Relaxed);
        now_secs.saturating_sub(last) > max_idle_secs
    }
}

#[derive(Debug, Clone, Copy)]
pub struct UdpRateLimitOp {
    pub datagram_size: u64,
}

#[derive(Debug, Clone)]
pub struct UdpRateLimitAlgorithm {
    datagrams_per_window: Option<u64>,
    bytes_per_window: Option<u64>,
    window_seconds: u64,
    epoch_base: Instant,
}

impl UdpRateLimitAlgorithm {
    pub fn new(
        datagrams_per_window: Option<u64>,
        bytes_per_window: Option<u64>,
        window_seconds: u64,
        epoch_base: Instant,
    ) -> Self {
        Self {
            datagrams_per_window,
            bytes_per_window,
            window_seconds: window_seconds.max(1),
            epoch_base,
        }
    }

    /// Seconds since this algorithm's epoch base, and the fixed window index
    /// they fall in.
    #[inline]
    fn window_position(&self, now: Instant) -> (u64, u64) {
        let now_secs = now.saturating_duration_since(self.epoch_base).as_secs();
        (now_secs, now_secs / self.window_seconds)
    }

    /// Charge one datagram to `state` and decide it.
    ///
    /// The rollover reset (`window_epoch` CAS, then zeroing `count` and
    /// `bytes`) is a multi-atomic step that is only race-free under the
    /// map's exclusive entry guard. [`RateLimitAlgorithm::check_local_shared`]
    /// therefore calls this only after proving no rollover is due, and
    /// rollover is never attempted while another holder has the state shared.
    fn charge_window(
        &self,
        state: &UdpWindowState,
        op: &UdpRateLimitOp,
        now_secs: u64,
        current_epoch: u64,
    ) -> RateLimitOutcome {
        let stored_epoch = state.window_epoch.load(Ordering::Acquire);

        if current_epoch > stored_epoch
            && state
                .window_epoch
                .compare_exchange(
                    stored_epoch,
                    current_epoch,
                    Ordering::Release,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            state.count.store(0, Ordering::Release);
            state.bytes.store(0, Ordering::Release);
        }

        // Same reverse-arrival hazard as SlidingWindow/`TokenBucket`: `now` is
        // sampled before the per-key write guard. `fetch_max` keeps the idle
        // watermark monotonic so a delayed older datagram cannot make newer
        // live usage look stale to cleanup.
        state.last_check_secs.fetch_max(now_secs, Ordering::Relaxed);

        let new_count = saturating_atomic_add(&state.count, 1);
        let new_bytes = saturating_atomic_add(&state.bytes, op.datagram_size);

        if let Some(max_datagrams) = self.datagrams_per_window
            && new_count > max_datagrams
        {
            return RateLimitOutcome::deny()
                .with_limit(max_datagrams)
                .with_window(self.window_seconds)
                .with_usage(new_count)
                .with_metric("count");
        }

        if let Some(max_bytes) = self.bytes_per_window
            && new_bytes > max_bytes
        {
            return RateLimitOutcome::deny()
                .with_limit(max_bytes)
                .with_window(self.window_seconds)
                .with_usage(new_bytes)
                .with_metric("bytes");
        }

        RateLimitOutcome::allow()
    }
}

#[async_trait]
impl RateLimitAlgorithm for UdpRateLimitAlgorithm {
    type State = UdpWindowState;
    type Op = UdpRateLimitOp;

    /// A plain fixed window with no previous-window term and no sub-buckets.
    const REQUIRES_SERVER_CLOCK: bool = false;

    fn new_state(&self) -> Self::State {
        UdpWindowState::new(0, 0)
    }

    fn check_local(
        &self,
        state: &mut Self::State,
        op: &Self::Op,
        now: Instant,
    ) -> RateLimitOutcome {
        let (now_secs, current_epoch) = self.window_position(now);
        self.charge_window(state, op, now_secs, current_epoch)
    }

    /// Every field of [`UdpWindowState`] is atomic, but a datagram charges the
    /// count and the byte total with two separate atomic additions. With ONE
    /// axis bounded, the decision rests on a single read-modify-write, so
    /// concurrent shared decisions serialize in that counter's order. With
    /// BOTH bounded, two datagrams could each take an earlier position on a
    /// different counter and both be refused where every serial order admits
    /// one of them, so a two-axis policy keeps the exclusive entry guard.
    fn admits_shared_state_check(&self) -> bool {
        self.datagrams_per_window.is_none() || self.bytes_per_window.is_none()
    }

    fn check_local_shared(
        &self,
        state: &Self::State,
        op: &Self::Op,
        now: Instant,
    ) -> Option<RateLimitOutcome> {
        // Defensive: a caller that skipped `admits_shared_state_check` still
        // cannot take an incoherent two-axis decision here.
        if !self.admits_shared_state_check() {
            return None;
        }
        let (now_secs, current_epoch) = self.window_position(now);
        // A due rollover resets several counters together; leave it to the
        // exclusive path. Under this shared reference no exclusive holder can
        // advance the epoch, so `charge_window` sees the same stored epoch and
        // never attempts the reset itself.
        if current_epoch > state.window_epoch.load(Ordering::Acquire) {
            return None;
        }
        Some(self.charge_window(state, op, now_secs, current_epoch))
    }

    async fn check_redis(
        &self,
        redis: &Arc<RedisRateLimitClient>,
        key: &str,
        op: &Self::Op,
    ) -> Result<RateLimitOutcome, ()> {
        let window_idx = RedisRateLimitClient::window_index(self.window_seconds);
        let ttl = single_window_ttl_seconds(self.window_seconds);

        match self.datagrams_per_window {
            Some(max_datagrams) if self.bytes_per_window.is_some() => {
                let datagram_key =
                    redis.make_slot_key(key, &["datagrams", &window_idx.to_string()]);
                let bytes_key = redis.make_slot_key(key, &["bytes", &window_idx.to_string()]);
                let (count, bytes) = redis
                    .incr_and_incrby_with_expire(
                        &datagram_key,
                        &bytes_key,
                        u64_to_i64_saturating(op.datagram_size),
                        ttl,
                    )
                    .await?;
                if count as u64 > max_datagrams {
                    return Ok(RateLimitOutcome::deny()
                        .with_limit(max_datagrams)
                        .with_window(self.window_seconds)
                        .with_usage(count as u64)
                        .with_metric("count"));
                }
                if let Some(max_bytes) = self.bytes_per_window
                    && bytes as u64 > max_bytes
                {
                    return Ok(RateLimitOutcome::deny()
                        .with_limit(max_bytes)
                        .with_window(self.window_seconds)
                        .with_usage(bytes as u64)
                        .with_metric("bytes"));
                }
            }
            Some(max_datagrams) => {
                let datagram_key =
                    redis.make_slot_key(key, &["datagrams", &window_idx.to_string()]);
                let count = redis.incr_with_expire(&datagram_key, ttl).await?;
                if count as u64 > max_datagrams {
                    return Ok(RateLimitOutcome::deny()
                        .with_limit(max_datagrams)
                        .with_window(self.window_seconds)
                        .with_usage(count as u64)
                        .with_metric("count"));
                }
            }
            None => {
                if let Some(max_bytes) = self.bytes_per_window {
                    let bytes_key = redis.make_slot_key(key, &["bytes", &window_idx.to_string()]);
                    let bytes = redis
                        .incrby_with_expire(
                            &bytes_key,
                            u64_to_i64_saturating(op.datagram_size),
                            ttl,
                        )
                        .await?;
                    if bytes as u64 > max_bytes {
                        return Ok(RateLimitOutcome::deny()
                            .with_limit(max_bytes)
                            .with_window(self.window_seconds)
                            .with_usage(bytes as u64)
                            .with_metric("bytes"));
                    }
                }
            }
        }

        Ok(RateLimitOutcome::allow())
    }

    fn is_state_active(&self, state: &Self::State, now: Instant) -> bool {
        let now_secs = now.saturating_duration_since(self.epoch_base).as_secs();
        let max_idle = self.window_seconds.saturating_mul(2).max(10);
        !state.is_stale(now_secs, max_idle)
    }
}

/// Atomically add without allowing a wrapped counter to reset enforcement.
fn saturating_atomic_add(counter: &AtomicU64, value: u64) -> u64 {
    match counter.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
        Some(current.saturating_add(value))
    }) {
        Ok(previous) => previous.saturating_add(value),
        // The closure always returns `Some`; keep the observed value as a
        // fail-closed fallback if that invariant ever changes.
        Err(current) => current,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PoolConfig;
    use crate::dns::{DnsCache, DnsConfig};
    use serde_json::json;

    #[derive(Clone)]
    struct TestAlgorithm {
        redis_ok: Arc<AtomicBool>,
    }

    #[derive(Default)]
    struct TestState {
        count: u64,
        last_seen: Option<Instant>,
    }

    #[derive(Clone, Copy)]
    struct TestOp;

    #[async_trait]
    impl RateLimitAlgorithm for TestAlgorithm {
        type State = TestState;
        type Op = TestOp;

        const REQUIRES_SERVER_CLOCK: bool = false;

        fn new_state(&self) -> Self::State {
            TestState::default()
        }

        fn check_local(
            &self,
            state: &mut Self::State,
            _op: &Self::Op,
            now: Instant,
        ) -> RateLimitOutcome {
            state.count += 1;
            state.last_seen = Some(now);
            RateLimitOutcome::allow().with_usage(state.count)
        }

        async fn check_redis(
            &self,
            _redis: &Arc<RedisRateLimitClient>,
            _key: &str,
            _op: &Self::Op,
        ) -> Result<RateLimitOutcome, ()> {
            if self.redis_ok.load(Ordering::Relaxed) {
                Ok(RateLimitOutcome::allow().with_usage(99))
            } else {
                Err(())
            }
        }

        fn is_state_active(&self, state: &Self::State, now: Instant) -> bool {
            state
                .last_seen
                .is_some_and(|last_seen| now.duration_since(last_seen) < Duration::from_secs(10))
        }
    }

    fn namespaced_http_client(namespace: &str) -> PluginHttpClient {
        http_client_with_shards(namespace, 0)
    }

    fn http_client_with_shards(namespace: &str, pool_shard_amount: usize) -> PluginHttpClient {
        PluginHttpClient::new(
            &PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            1000,
            0,
            100,
            false,
            None,
            std::sync::Arc::new(Vec::new()),
            namespace,
            crate::config::BackendEgressPolicy::unrestricted(),
            std::sync::Arc::new(Vec::new()),
            pool_shard_amount,
        )
    }

    fn test_redis_limiter(
        http_client: &PluginHttpClient,
        algorithm: TestAlgorithm,
    ) -> RedisLimiter<TestAlgorithm> {
        match RedisLimiter::new(
            "rate_limiting",
            &json!({
                "sync_mode": "redis",
                "redis_url": "redis://127.0.0.1:6379/0",
                "redis_health_check_interval_seconds": 1
            }),
            http_client,
            algorithm,
        ) {
            Ok(Some(limiter)) => limiter,
            Ok(None) => panic!("redis limiter should be enabled by sync_mode=redis"),
            Err(error) => panic!("redis limiter config should be valid: {error}"),
        }
    }

    #[test]
    fn ws_frame_rate_redis_window_derivation_normal_cases() {
        // The reviewed regression: `frames_per_second` must drive
        // `window_seconds`, not be silently dropped. Each pair is
        // `(fps, burst) -> (window_seconds, limit)`.
        //
        // burst == fps → 1-second window
        let alg = WsFrameRateAlgorithm::new(100.0, 100.0);
        assert_eq!(alg.redis_window_derivation(), (1, 100));
        // burst = 4 * fps → 4-second window
        let alg = WsFrameRateAlgorithm::new(5.0, 20.0);
        assert_eq!(alg.redis_window_derivation(), (4, 20));
        // Max representable refill window (validated at construction)
        let alg = WsFrameRateAlgorithm::new(1.0, WS_FRAME_REDIS_MAX_WINDOW_SECONDS as f64);
        assert_eq!(
            alg.redis_window_derivation(),
            (
                WS_FRAME_REDIS_MAX_WINDOW_SECONDS,
                WS_FRAME_REDIS_MAX_WINDOW_SECONDS
            )
        );
    }

    #[test]
    fn ws_frame_rate_redis_window_derivation_fail_closed_for_unvalidated_inputs() {
        // GHSA-cjcm-546w-696v: never clamp the window while retaining a limit
        // that raises the configured sustained rate. Unvalidated pathological
        // inputs scale the limit down with the capped window.
        let alg = WsFrameRateAlgorithm::new(1.0, 10_000_000.0);
        assert_eq!(
            alg.redis_window_derivation(),
            (
                WS_FRAME_REDIS_MAX_WINDOW_SECONDS,
                WS_FRAME_REDIS_MAX_WINDOW_SECONDS
            )
        );
        // Non-integral ratio: ceil window, keep limit <= burst (under-admit).
        // Construction rejects these; derivation must not over-admit if reached.
        let alg = WsFrameRateAlgorithm::new(3.0, 10.0);
        assert_eq!(alg.redis_window_derivation(), (4, 10));
    }

    #[test]
    fn validate_ws_frame_rate_params_rejects_unrepresentable_ratios() {
        assert!(validate_ws_frame_rate_params(100, 100).is_ok());
        assert!(validate_ws_frame_rate_params(50, 100).is_ok());
        assert!(validate_ws_frame_rate_params(1, WS_FRAME_REDIS_MAX_WINDOW_SECONDS).is_ok());

        let err = validate_ws_frame_rate_params(50, 75).unwrap_err();
        assert!(err.contains("integer multiple"), "{err}");

        let err =
            validate_ws_frame_rate_params(1, WS_FRAME_REDIS_MAX_WINDOW_SECONDS + 1).unwrap_err();
        assert!(err.contains("Redis-representable maximum"), "{err}");

        let err = validate_ws_frame_rate_params(1, 10_000_000).unwrap_err();
        assert!(
            err.contains("must be <=") || err.contains("Redis-representable"),
            "{err}"
        );

        let err = validate_ws_frame_rate_params(100, 50).unwrap_err();
        assert!(err.contains("must be >="), "{err}");

        let err = validate_ws_frame_rate_params(
            MAX_RATE_LIMIT_MAX_REQUESTS + 1,
            MAX_RATE_LIMIT_MAX_REQUESTS + 1,
        )
        .unwrap_err();
        assert!(err.contains("frames_per_second"), "{err}");
    }

    #[test]
    fn fixed_window_weighted_math_matches_two_window_approximation() {
        let window = FixedWindow::new(10, 60);
        let weighted = window.weighted_count(8, 4, 0.25);
        assert!((weighted - 10.0).abs() < f64::EPSILON);
        let outcome = window.outcome(8, 4, 0.25);
        assert!(outcome.allowed);
        assert_eq!(outcome.remaining, Some(0));
    }

    #[test]
    fn redis_one_second_prior_bucket_decays_instead_of_full_suppression() {
        use crate::_test_support::redis_window_progress_at;

        // TOKEN-ACCOUNTING path only (`ai_rate_limiter` budgets, `ws_rate_limiting`
        // frames): prev bucket full (10), current has the candidate request (1). At
        // fraction 0.0 the old code always denied; with subsecond decay the
        // mid-window candidate is admitted. Request quotas moved off this estimate
        // onto the sub-bucket ladder covered below.
        let window = FixedWindow::new(10, 1);
        let start = redis_window_progress_at(Duration::from_secs(50), 1);
        let mid = redis_window_progress_at(Duration::from_millis(50_500), 1);
        let near_end = redis_window_progress_at(Duration::from_nanos(50_900_000_000), 1);

        assert!(
            !window.outcome(10, 1, start.elapsed_fraction).allowed,
            "at window start a full prior bucket still suppresses (weighted=11)"
        );
        assert!(
            window.outcome(10, 1, mid.elapsed_fraction).allowed,
            "mid one-second window must decay prior bucket (weighted=6)"
        );
        assert!(
            window.outcome(10, 1, near_end.elapsed_fraction).allowed,
            "near end of one-second window prior bucket is nearly gone"
        );
        assert!(
            (window.weighted_count(10, 0, mid.elapsed_fraction) - 5.0).abs() < 1e-12,
            "half-elapsed prior bucket of 10 contributes exactly 5"
        );
    }

    #[test]
    fn local_window_algorithm_threshold_matches_http_construction() {
        assert_eq!(
            local_window_algorithm(Duration::from_secs(5)),
            LocalWindowAlgorithm::TokenBucket
        );
        assert_eq!(
            local_window_algorithm(Duration::from_secs(6)),
            LocalWindowAlgorithm::SlidingAggregate
        );
    }

    #[test]
    fn sliding_window_state_stays_bucket_bounded_under_sustained_hot_key() {
        // GHSA-jjjw-rqjm-fvf3: one hot key at a high cap must not retain one
        // Instant per admission. Aggregate buckets are a fixed ring.
        let mut window = SlidingWindow::new(100_000, Duration::from_secs(60));
        let t0 = Instant::now();
        for i in 0..50_000u64 {
            assert!(window.would_allow(t0), "admission {i} must pass");
            window.increment(t0);
            assert_eq!(window.retained_buckets(), SLIDING_WINDOW_BUCKET_COUNT);
            assert_eq!(window.retained_buckets(), SlidingWindow::bucket_capacity());
        }
        assert_eq!(window.counted_requests(), 50_000);
        assert_eq!(window.remaining(), 50_000);
        // Fill to the limit and prove deny without growing state.
        while window.would_allow(t0) {
            window.increment(t0);
            assert_eq!(window.retained_buckets(), SLIDING_WINDOW_BUCKET_COUNT);
        }
        assert!(!window.would_allow(t0));
        assert_eq!(window.counted_requests(), 100_000);
        assert_eq!(window.remaining(), 0);
        assert_eq!(window.retained_buckets(), SLIDING_WINDOW_BUCKET_COUNT);
    }

    #[test]
    fn sliding_window_enforces_limit_boundary_and_ages_out() {
        let mut window = SlidingWindow::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(window.would_allow(t0));
            window.increment(t0);
        }
        assert!(!window.would_allow(t0));
        assert_eq!(window.remaining(), 0);

        let Some(later) = t0.checked_add(Duration::from_secs(61)) else {
            return;
        };
        assert!(
            window.would_allow(later),
            "full window age-out must clear the aggregate count"
        );
        assert_eq!(window.counted_requests(), 0);
        assert_eq!(window.retained_buckets(), SLIDING_WINDOW_BUCKET_COUNT);
    }

    #[test]
    fn sliding_window_advance_uses_checked_time_arithmetic() {
        // A freshly constructed window with no epoch must not panic when
        // asked about a time that cannot subtract the full window from now.
        let mut window = SlidingWindow::new(1, Duration::from_secs(MAX_RATE_LIMIT_WINDOW_SECONDS));
        let now = Instant::now();
        assert!(window.would_allow(now));
        window.increment(now);
        assert!(!window.would_allow(now));
        assert!(window.has_recent_activity(now));
        assert_eq!(window.retained_buckets(), SLIDING_WINDOW_BUCKET_COUNT);
    }

    #[test]
    fn token_bucket_consume_saturates_at_zero() {
        let mut bucket = TokenBucket::from_window(1, Duration::from_secs(1));
        bucket.consume(2);
        assert_eq!(bucket.remaining(), 0);
    }

    #[test]
    fn ai_token_window_over_release_floors_at_zero() {
        // In-memory equivalent of the Redis reconciliation bypass: a
        // reconciliation delta more negative than the outstanding usage must
        // floor the window at zero, not leave it negative. A negative counter
        // would later read as zero usage and let the consumer reserve the full
        // limit again, defeating budget enforcement. The Redis path mirrors
        // this via `RedisRateLimitClient::incrby_with_expire_floor_zero`
        // (regression for the centralized path requires a live Redis server and
        // is covered by functional/ignored tests).
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        // Reserve 100 tokens, then over-release by reconciling -500 (e.g. a
        // full reservation release stacked on a low actual count).
        let reserved =
            algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 100 }, now);
        assert!(reserved.allowed);
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: None,
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -500,
            },
            now,
        );

        // Usage must be floored at zero, and the full limit must remain
        // available — never more than the limit (which a negative counter would
        // wrongly imply by reading as zero usage while extra capacity leaks).
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert!(budget.allowed);
        assert_eq!(budget.usage, Some(0));
        assert_eq!(budget.remaining, Some(1000));

        // A fresh full-limit reservation should succeed exactly once and then
        // deny — proving the counter is at zero, not negative.
        let full = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 1000 }, now);
        assert!(full.allowed);
        let over = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 1 }, now);
        assert!(!over.allowed);
    }

    #[test]
    fn ai_token_window_local_reserve_has_no_redis_window_index() {
        // codex P2 (reserved-window targeting): `reserved_window_index` is a
        // Redis-only concept. The local path must leave it `None` (the in-memory
        // window pins the correction via the matched entry's timestamp), so a
        // local-mode reservation never carries a stray Redis window index into
        // reconciliation.
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        let reserved =
            algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 100 }, now);
        assert!(reserved.allowed);
        assert!(
            reserved.reserved_window_index.is_none(),
            "local-mode reserve must not carry a Redis window index"
        );
        assert!(
            reserved.reservation_id.is_some(),
            "local-mode reserve must carry a per-entry reservation id"
        );
    }

    #[test]
    fn ai_token_window_local_adjust_ignores_reserved_window_index() {
        // A `reserved_window_index` carried on the op (e.g. a request that began
        // in Redis mode then fell back to local) must be harmlessly ignored by
        // the local path — accounting stays correct and pinned by reservation id.
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        let reserved =
            algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 200 }, now);
        let id = reserved.reservation_id.expect("reserve returns an id");

        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(id),
                // A non-None Redis window index must not affect the local path.
                reserved_window_index: Some(123_456),
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -50,
            },
            now,
        );

        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(150),
            "local adjust must shrink the matched reservation regardless of the Redis window index"
        );
    }

    #[test]
    fn ai_token_window_local_reconcile_of_redis_origin_reservation_charges_full_actual() {
        // codex P2 (backend switch — Redis recovery/outage between reserve and
        // reconcile): the original reservation was charged to the centralized
        // REDIS counter (`reservation_backend == Redis`), but the reconciliation
        // is now running against the LOCAL window (Redis went down before the
        // response landed). The `reserved` was never charged to this local
        // window, so the reconciliation must NOT apply the relative `delta`
        // (which subtracts that `reserved`) — that would pop tokens off an
        // unrelated, still-live local reservation and under-count the budget.
        // Instead it charges the FULL actual usage to the local window as fresh
        // usage; the stale Redis reservation is left to expire via its TTL.
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        // An unrelated, still-live LOCAL reservation for the same key. The
        // backend-switch reconciliation must leave this completely untouched.
        let live = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 200 }, now);
        let live_id = live.reservation_id.expect("local reserve returns an id");
        assert!(live.allowed);

        // Reconcile a request that reserved 100 tokens ON REDIS and actually used
        // 40. The relative delta (40 - 100 = -60) is what the SAME-backend path
        // would apply; it must be IGNORED here. `reservation_id` is `None`
        // (Redis-origin reservations carry only a window index) and
        // `reserved_window_index` is `Some` on the wire — neither is consulted on
        // the switch path.
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: None,
                reserved_window_index: Some(7),
                reservation_backend: ReservationBackend::Redis,
                actual_tokens: 40,
                delta: -60,
            },
            now,
        );

        // Local usage must be the live 200 PLUS the full 40 actual charged for
        // the switched request — never 200 - 60 = 140 (which the corrupting
        // relative-delta path would produce by stealing from the live entry).
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(240),
            "backend switch must charge the full actual (40) on top of the live 200, not subtract the stale Redis reserved"
        );

        // The live reservation is intact and still releasable by its own id.
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(live_id),
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -200,
            },
            now,
        );
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(40),
            "releasing the untouched live reservation leaves only the switched request's 40"
        );
    }

    #[test]
    fn ai_token_window_local_reconcile_of_redis_origin_full_release_is_local_noop() {
        // The release variant of the backend switch: a Redis-origin reservation
        // (`reservation_backend == Redis`) reconciled on the LOCAL window with
        // `actual_tokens == 0` (a non-2xx response or `on_unmetered_response=warn`
        // released the full reservation). There is nothing of this request's on
        // the local window, so the reconciliation must be a no-op locally — it
        // must not subtract the stale Redis `reserved` from an unrelated live
        // local reservation.
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        let live = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 150 }, now);
        assert!(live.allowed);

        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: None,
                reserved_window_index: Some(3),
                reservation_backend: ReservationBackend::Redis,
                actual_tokens: 0,
                // Full release of a 120-token Redis reservation (0 - 120).
                delta: -120,
            },
            now,
        );

        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(150),
            "a full-release reconciliation for a Redis-origin reservation must not touch local usage"
        );
    }

    // The mirror direction — a LOCAL-origin reservation reconciled on the REDIS
    // counter after Redis recovered (`check_redis` AdjustUsage arm with
    // `reservation_backend == Local`) — charges the full actual to the current
    // Redis window and never subtracts the un-credited local `reserved`. It is
    // exercised against a live Redis server in the functional/ignored suite,
    // matching the existing centralized floor-at-zero coverage note above; the
    // in-memory half of the same invariant is asserted by the two tests above.

    #[test]
    fn ai_token_window_reserve_allows_then_denies_at_limit() {
        // The `Reserve` op pre-charges the estimate against the window. A
        // reservation that fits returns `allow` with the reserved usage folded
        // into `usage`/`remaining`; the next reservation that would cross the
        // limit must `deny` WITHOUT charging (usage/remaining unchanged from the
        // pre-deny state) so the window is not corrupted by rejected attempts.
        let algorithm = AiTokenRateAlgorithm::new(100, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        let first = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 60 }, now);
        assert!(first.allowed);
        assert_eq!(first.limit, Some(100));
        assert_eq!(first.window_seconds, Some(60));
        assert_eq!(first.usage, Some(60));
        assert_eq!(first.remaining, Some(40));

        // 60 + 60 = 120 > 100 → deny. The deny outcome reports usage as the
        // already-committed 60 (the new reservation is rejected, not applied).
        let denied = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 60 }, now);
        assert!(!denied.allowed);
        assert_eq!(denied.usage, Some(60));
        assert_eq!(denied.remaining, Some(40));

        // The rejected reservation must not have been charged: a follow-up
        // CheckBudget still shows only the committed 60.
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert!(budget.allowed);
        assert_eq!(budget.usage, Some(60));
        assert_eq!(budget.remaining, Some(40));

        // A reservation that exactly fits the headroom is allowed.
        let exact = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 40 }, now);
        assert!(exact.allowed);
        assert_eq!(exact.usage, Some(100));
        assert_eq!(exact.remaining, Some(0));
    }

    #[test]
    fn ai_token_window_adjust_usage_returns_post_reconcile_usage_remaining() {
        // #2261: AdjustUsage must surface the post-reconcile bucket so expose_headers
        // can refresh x-ai-ratelimit-usage / remaining after admission.
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        let reserved =
            algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 100 }, now);
        let id = reserved.reservation_id.expect("reserve returns an id");
        assert_eq!(reserved.usage, Some(100));
        assert_eq!(reserved.remaining, Some(900));

        let adjusted = algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(id),
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 10,
                delta: -90,
            },
            now,
        );
        assert!(adjusted.allowed);
        assert_eq!(adjusted.usage, Some(10));
        assert_eq!(adjusted.remaining, Some(990));
        assert_eq!(adjusted.limit, Some(1000));
        assert_eq!(adjusted.window_seconds, Some(60));
    }

    #[test]
    fn ai_token_window_adjust_usage_positive_delta_charges_more() {
        // Reconciliation with a positive delta (actual > reserved) must add the
        // shortfall to the window — exercising the `delta > 0` branch of
        // `adjust_usage`.
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        let reserved =
            algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 100 }, now);
        assert!(reserved.allowed);

        // Actual usage came in 50 higher than the reservation.
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: None,
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 50,
                delta: 50,
            },
            now,
        );

        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(budget.usage, Some(150));
        assert_eq!(budget.remaining, Some(850));
    }

    #[test]
    fn ai_token_window_adjust_usage_zero_delta_is_noop() {
        // A zero delta must leave the committed usage untouched (the
        // `delta == 0` early-return branch of `adjust_usage`).
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        assert!(
            algorithm
                .check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 200 }, now)
                .allowed
        );
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: None,
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: 0,
            },
            now,
        );

        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(budget.usage, Some(200));
        assert_eq!(budget.remaining, Some(800));
    }

    #[test]
    fn ai_token_window_adjust_usage_partial_release_trims_last_entry() {
        // A negative delta smaller than the most-recent entry must trim that
        // entry in place rather than popping it — exercising the
        // `*tokens > remaining_release` branch of `adjust_usage` (distinct from
        // the over-release floor and full-entry pop paths).
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        // Two separate reservations create two entries in the window.
        assert!(
            algorithm
                .check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 70 }, now)
                .allowed
        );
        assert!(
            algorithm
                .check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 80 }, now)
                .allowed
        );

        // Release 30 < 80 (the last entry): only the last entry shrinks.
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: None,
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -30,
            },
            now,
        );

        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(budget.usage, Some(120));
        assert_eq!(budget.remaining, Some(880));

        // Releasing exactly the remainder of the last entry pops it, then trims
        // into the first — drives both the pop and the trim branches in one go.
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: None,
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -60,
            },
            now,
        );
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(budget.usage, Some(60));
        assert_eq!(budget.remaining, Some(940));
    }

    #[test]
    fn ai_token_window_adjust_usage_releases_matching_reservation() {
        // codex P2: a negative reconciliation carrying a reservation id must
        // release THAT reservation, not whichever entry is newest. Reproduce
        // out-of-order completion: reserve A (older) then B (newer), then
        // reconcile A's reservation downward; B's entry must be untouched.
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        let a = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 100 }, now);
        let b = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 300 }, now);
        let id_a = a.reservation_id.expect("reserve returns an id");
        let id_b = b.reservation_id.expect("reserve returns an id");
        assert_ne!(id_a, id_b, "each reservation gets a distinct id");

        // A's actual usage was 40 (delta = 40 - 100 = -60). Reconcile A.
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(id_a),
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -60,
            },
            now,
        );

        // Total must be A(40) + B(300) = 340 — B's reservation is intact.
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(340),
            "reconciling A must shrink A to 40 and leave B's 300 untouched"
        );

        // Now fully release B by its id (delta = 0 - 300). A must remain at 40.
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(id_b),
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -300,
            },
            now,
        );
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(40),
            "releasing B by id removes only B; A's 40 survives"
        );
    }

    #[test]
    fn ai_token_window_adjust_usage_unknown_reservation_id_negative_delta_is_noop() {
        // codex P1: a negative reconciliation whose reservation id no longer
        // matches a live entry (the reservation already aged out of the window,
        // or was already released by a non-2xx response and a later final-body
        // rejection re-runs reconciliation) must be a NO-OP. It must NOT fall
        // back to back-of-queue release, which would steal tokens from a
        // different, still-live reservation for the same key and under-count the
        // budget.
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        // A genuine, still-live reservation for the same key.
        let live = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 200 }, now);
        let live_id = live.reservation_id.expect("reserve returns an id");
        assert!(live.allowed);

        // Id 99_999 was never handed out (or already expired). A negative delta
        // must leave the live 200 untouched.
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(99_999),
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -50,
            },
            now,
        );
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(200),
            "an unknown reservation id with a negative delta must NOT release another reservation's usage"
        );

        // The live reservation can still be released by its own id afterwards.
        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(live_id),
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -200,
            },
            now,
        );
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(0),
            "releasing the live reservation by its own id still works"
        );
    }

    #[test]
    fn ai_token_window_adjust_usage_unknown_reservation_id_positive_delta_records_extra() {
        // A positive reconciliation whose reservation id has expired still
        // represents genuine extra usage above the (now-gone) reservation, so it
        // is recorded as fresh usage — never under-counting. This keeps the
        // budget conservative even when actual usage lands after the window
        // dropped the reservation.
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        let live = algorithm.check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 100 }, now);
        assert!(live.allowed);

        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: Some(99_999),
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 30,
                delta: 30,
            },
            now,
        );
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(130),
            "a positive delta for an expired reservation is recorded as extra usage"
        );
    }

    #[test]
    fn ai_token_window_adjust_usage_anonymous_negative_delta_releases_from_back() {
        // The anonymous path (reservation_id = None) retains the legacy
        // back-of-queue release used by callers without per-entry identity
        // (e.g. the Redis fallback or positive reconciliations with no target).
        let algorithm = AiTokenRateAlgorithm::new(1000, 60);
        let mut state = algorithm.new_state();
        let now = Instant::now();

        assert!(
            algorithm
                .check_local(&mut state, &AiRateLimitOp::Reserve { tokens: 200 }, now)
                .allowed
        );

        algorithm.check_local(
            &mut state,
            &AiRateLimitOp::AdjustUsage {
                reservation_id: None,
                reserved_window_index: None,
                reservation_backend: ReservationBackend::Local,
                actual_tokens: 0,
                delta: -50,
            },
            now,
        );
        let budget = algorithm.check_local(&mut state, &AiRateLimitOp::CheckBudget, now);
        assert_eq!(
            budget.usage,
            Some(150),
            "anonymous negative delta trims the back entry by 50"
        );
    }

    #[tokio::test]
    async fn local_http_limiter_denies_after_limit() {
        let limiter = LocalLimiter::new(
            HttpRateLimitAlgorithm::new(vec![RateLimitWindowSpec {
                limit: 2,
                duration: Duration::from_secs(60),
            }]),
            crate::util::sharding::pool_shard_amount(0),
        );
        let op = RequestUnit;

        assert!(limiter.check("ip:1".to_string(), &op).allowed);
        assert!(limiter.check("ip:1".to_string(), &op).allowed);

        let denied = limiter.check("ip:1".to_string(), &op);
        assert!(!denied.allowed);
        assert_eq!(denied.limit, Some(2));
    }

    #[test]
    fn local_limiter_prune_at_capacity_preserves_active_entries() {
        let limiter = LocalLimiter::new(
            TestAlgorithm {
                redis_ok: Arc::new(AtomicBool::new(true)),
            },
            crate::util::sharding::pool_shard_amount(0),
        );
        let op = TestOp;
        let now = Instant::now();

        for idx in 0..5 {
            let key = format!("key:{idx}");
            assert!(
                limiter
                    .check_at_with_capacity(key, &op, now, 5)
                    .expect("admit within cap")
                    .allowed
            );
        }
        assert_eq!(limiter.tracked_keys_count(), 5);
        assert!(
            limiter
                .check_at_with_capacity("key:new".to_string(), &op, now, 5)
                .is_none(),
            "previously unseen keys must deny at capacity"
        );

        // Cleanup must not delete still-active budgets to make room.
        limiter.prune_stale_at(now);
        assert_eq!(limiter.tracked_keys_count(), 5);
        for idx in 0..5 {
            assert!(limiter.contains_key(&format!("key:{idx}")));
        }
    }

    #[test]
    fn local_limiter_prune_stale_below_cap_preserves_active_keys() {
        let limiter = LocalLimiter::new(
            TestAlgorithm {
                redis_ok: Arc::new(AtomicBool::new(true)),
            },
            crate::util::sharding::pool_shard_amount(0),
        );
        let op = TestOp;
        let t0 = Instant::now();

        assert!(limiter.check_at("stale-a".to_string(), &op, t0).allowed);
        assert!(limiter.check_at("stale-b".to_string(), &op, t0).allowed);
        let t_active = t0 + Duration::from_secs(20);
        assert!(
            limiter
                .check_at("active".to_string(), &op, t_active)
                .allowed
        );
        assert_eq!(limiter.tracked_keys_count(), 3);

        // TestAlgorithm treats entries idle for >= 10s as inactive.
        limiter.prune_stale_at(t_active);
        assert_eq!(limiter.tracked_keys_count(), 1);
        assert!(limiter.contains_key(&"active".to_string()));
        assert!(!limiter.contains_key(&"stale-a".to_string()));
        assert!(!limiter.contains_key(&"stale-b".to_string()));
    }

    #[tokio::test]
    async fn failover_limiter_prunes_stale_local_fallback_below_cap() {
        let http_client = namespaced_http_client("tenant-a");
        let redis_ok = Arc::new(AtomicBool::new(false));
        let algorithm = TestAlgorithm {
            redis_ok: Arc::clone(&redis_ok),
        };
        let local = Arc::new(LocalLimiter::new(
            algorithm.clone(),
            http_client.pool_shard_amount(),
        ));
        let redis = test_redis_limiter(&http_client, algorithm);
        let limiter = FailoverLimiter::new(
            "rate_limiting",
            redis,
            local,
            RedisFailurePolicy::LocalFallback,
        );
        let op = TestOp;
        let t0 = Instant::now();

        // Redis algorithm reports unavailable, so checks land in the local
        // fallback map (the Redis-fallback consumer path).
        assert!(
            limiter
                .check("stale".to_string(), "redis:stale", &op)
                .await
                .allowed
        );
        assert!(
            limiter
                .check("active".to_string(), "redis:active", &op)
                .await
                .allowed
        );
        assert_eq!(limiter.tracked_keys_count(), 2);

        // Controllable-time refresh of only the active key, then prune past
        // TestAlgorithm's 10s idle threshold.
        let t_active = t0 + Duration::from_secs(20);
        let _ = limiter
            .fallback
            .check_at("active".to_string(), &op, t_active);
        // Ensure the stale key's last_seen is pinned at t0 even if the async
        // check path observed a slightly later Instant::now().
        let _ = limiter.fallback.check_at("stale".to_string(), &op, t0);
        limiter.prune_local_stale_at(t_active);

        assert_eq!(limiter.tracked_keys_count(), 1);
        assert!(limiter.contains_local_key(&"active".to_string()));
        assert!(!limiter.contains_local_key(&"stale".to_string()));
    }

    #[test]
    fn failover_limiter_new_without_runtime_does_not_panic() {
        let http_client = namespaced_http_client("tenant-a");
        let algorithm = TestAlgorithm {
            redis_ok: Arc::new(AtomicBool::new(true)),
        };
        let local: Arc<LocalLimiter<String, TestAlgorithm>> = Arc::new(LocalLimiter::new(
            algorithm.clone(),
            http_client.pool_shard_amount(),
        ));
        let redis = test_redis_limiter(&http_client, algorithm);

        let _limiter = FailoverLimiter::new(
            "rate_limiting",
            redis,
            local,
            RedisFailurePolicy::LocalFallback,
        );
    }

    #[tokio::test]
    async fn failover_limiter_falls_back_and_recovers() {
        let http_client = namespaced_http_client("tenant-a");
        let redis_ok = Arc::new(AtomicBool::new(true));
        let algorithm = TestAlgorithm {
            redis_ok: Arc::clone(&redis_ok),
        };
        let local = Arc::new(LocalLimiter::new(
            algorithm.clone(),
            http_client.pool_shard_amount(),
        ));
        let redis = test_redis_limiter(&http_client, algorithm);
        let limiter = FailoverLimiter::new(
            "rate_limiting",
            redis,
            local,
            RedisFailurePolicy::LocalFallback,
        );
        let op = TestOp;

        let primary = limiter.check("local".to_string(), "redis", &op).await;
        assert_eq!(primary.usage, Some(99));

        redis_ok.store(false, Ordering::Relaxed);
        let fallback = limiter.check("local".to_string(), "redis", &op).await;
        assert_eq!(fallback.usage, Some(1));

        redis_ok.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let recovered = limiter.check("local".to_string(), "redis", &op).await;
        assert_eq!(recovered.usage, Some(99));
    }

    #[test]
    fn redis_limiter_centralizes_default_namespace_prefix() {
        let default_client = namespaced_http_client("ferrum");
        let default = test_redis_limiter(
            &default_client,
            TestAlgorithm {
                redis_ok: Arc::new(AtomicBool::new(true)),
            },
        );
        let tenant_client = namespaced_http_client("tenant-a");
        let tenant = test_redis_limiter(
            &tenant_client,
            TestAlgorithm {
                redis_ok: Arc::new(AtomicBool::new(true)),
            },
        );

        assert_eq!(default.key_prefix(), "ferrum:rate_limiting:standalone");
        assert_eq!(tenant.key_prefix(), "tenant-a:rate_limiting:standalone");
    }

    #[test]
    fn from_plugin_config_local_backend_honors_explicit_http_client_shard_amount() {
        let http_client = http_client_with_shards("ferrum", 256);
        let backend: RateLimitBackend<String, TestAlgorithm> =
            RateLimitBackend::from_plugin_config(
                "rate_limiting",
                &json!({"sync_mode": "local"}),
                &http_client,
                TestAlgorithm {
                    redis_ok: Arc::new(AtomicBool::new(true)),
                },
            )
            .expect("local backend constructs");

        assert!(matches!(backend, RateLimitBackend::Local(_)));
        assert_eq!(backend.local_map_shard_amount(), 256);
        assert_eq!(
            backend.local_map_shard_amount(),
            http_client.pool_shard_amount()
        );
    }

    #[test]
    fn from_plugin_config_redis_fallback_honors_explicit_http_client_shard_amount() {
        let http_client = http_client_with_shards("ferrum", 128);
        let backend: RateLimitBackend<String, TestAlgorithm> =
            RateLimitBackend::from_plugin_config(
                "rate_limiting",
                &json!({
                    "sync_mode": "redis",
                    "redis_url": "redis://127.0.0.1:6379/0",
                }),
                &http_client,
                TestAlgorithm {
                    redis_ok: Arc::new(AtomicBool::new(true)),
                },
            )
            .expect("redis failover backend constructs");

        assert!(matches!(backend, RateLimitBackend::Failover(_)));
        assert_eq!(backend.local_map_shard_amount(), 128);
        assert_eq!(
            backend.local_map_shard_amount(),
            http_client.pool_shard_amount()
        );
    }

    #[test]
    fn from_plugin_config_normalizes_non_power_of_two_shard_override_once() {
        let http_client = http_client_with_shards("ferrum", 100);
        let expected = crate::util::sharding::pool_shard_amount(100);
        assert_eq!(expected, 128);
        assert_eq!(http_client.pool_shard_amount(), expected);

        let local: RateLimitBackend<String, TestAlgorithm> = RateLimitBackend::from_plugin_config(
            "rate_limiting",
            &json!({}),
            &http_client,
            TestAlgorithm {
                redis_ok: Arc::new(AtomicBool::new(true)),
            },
        )
        .expect("local backend constructs");
        let failover: RateLimitBackend<String, TestAlgorithm> =
            RateLimitBackend::from_plugin_config(
                "rate_limiting",
                &json!({
                    "sync_mode": "redis",
                    "redis_url": "redis://127.0.0.1:6379/0",
                }),
                &http_client,
                TestAlgorithm {
                    redis_ok: Arc::new(AtomicBool::new(true)),
                },
            )
            .expect("redis failover backend constructs");

        assert_eq!(local.local_map_shard_amount(), expected);
        assert_eq!(failover.local_map_shard_amount(), expected);
    }

    #[test]
    fn from_plugin_config_zero_shard_override_keeps_auto_behavior() {
        let http_client = http_client_with_shards("ferrum", 0);
        let expected = crate::util::sharding::pool_shard_amount(0);
        assert_eq!(http_client.pool_shard_amount(), expected);

        let backend: RateLimitBackend<String, TestAlgorithm> =
            RateLimitBackend::from_plugin_config(
                "rate_limiting",
                &json!({"sync_mode": "local"}),
                &http_client,
                TestAlgorithm {
                    redis_ok: Arc::new(AtomicBool::new(true)),
                },
            )
            .expect("local backend constructs");

        assert_eq!(backend.local_map_shard_amount(), expected);
    }

    #[test]
    fn shared_limiter_consumers_honor_explicit_http_client_shard_amount() {
        let http_client = http_client_with_shards("ferrum", 256);
        let expected = http_client.pool_shard_amount();
        assert_eq!(expected, 256);

        let rate_limiting = crate::plugins::rate_limiting::RateLimiting::new(
            &json!({
                "limits": [{
                    "scope": "default",
                    "window_seconds": 60,
                    "max_requests": 10
                }]
            }),
            http_client.clone(),
        )
        .expect("rate_limiting constructs");
        assert_eq!(rate_limiting.local_map_shard_amount(), expected);

        let ai = crate::plugins::ai_rate_limiter::AiRateLimiter::new(
            &json!({"token_limit": 1000, "window_seconds": 60}),
            http_client.clone(),
        )
        .expect("ai_rate_limiter constructs");
        assert_eq!(ai.local_map_shard_amount(), expected);

        let graphql = crate::plugins::graphql::GraphqlPlugin::new(
            &json!({
                "type_rate_limits": {
                    "query": {"max_requests": 10, "window_seconds": 60}
                }
            }),
            http_client.clone(),
        )
        .expect("graphql constructs");
        assert_eq!(graphql.local_map_shard_amount(), expected);

        let grpc = crate::plugins::grpc_method_router::GrpcMethodRouter::new(
            &json!({
                "method_rate_limits": {
                    "/pkg.Svc/Method": {"max_requests": 10, "window_seconds": 60}
                }
            }),
            http_client.clone(),
        )
        .expect("grpc_method_router constructs");
        assert_eq!(grpc.local_map_shard_amount(), expected);

        let ws = crate::plugins::ws_rate_limiting::WsRateLimiting::new(
            &json!({"frames_per_second": 100}),
            http_client.clone(),
        )
        .expect("ws_rate_limiting constructs");
        assert_eq!(ws.local_map_shard_amount(), expected);

        let udp = crate::plugins::udp_rate_limiting::UdpRateLimiting::new_with_http_client(
            &json!({"datagrams_per_second": 100}),
            http_client.clone(),
        )
        .expect("udp_rate_limiting constructs");
        assert_eq!(udp.local_map_shard_amount(), expected);
    }

    #[test]
    fn shared_limiter_consumers_redis_fallback_honors_explicit_shard_amount() {
        let http_client = http_client_with_shards("ferrum", 64);
        let expected = http_client.pool_shard_amount();
        assert_eq!(expected, 64);
        let redis = json!({
            "sync_mode": "redis",
            "redis_url": "redis://127.0.0.1:6379/0",
        });

        let rate_limiting = crate::plugins::rate_limiting::RateLimiting::new(
            &json!({
                "limits": [{
                    "scope": "default",
                    "window_seconds": 60,
                    "max_requests": 10
                }],
                "sync_mode": "redis",
                "redis_url": "redis://127.0.0.1:6379/0",
            }),
            http_client.clone(),
        )
        .expect("rate_limiting redis constructs");
        assert_eq!(rate_limiting.local_map_shard_amount(), expected);

        let mut ai_config = json!({"token_limit": 1000, "window_seconds": 60});
        ai_config
            .as_object_mut()
            .expect("object")
            .extend(redis.as_object().expect("object").clone());
        let ai =
            crate::plugins::ai_rate_limiter::AiRateLimiter::new(&ai_config, http_client.clone())
                .expect("ai_rate_limiter redis constructs");
        assert_eq!(ai.local_map_shard_amount(), expected);

        let mut graphql_config = json!({
            "type_rate_limits": {
                "query": {"max_requests": 10, "window_seconds": 60}
            }
        });
        graphql_config
            .as_object_mut()
            .expect("object")
            .extend(redis.as_object().expect("object").clone());
        let graphql =
            crate::plugins::graphql::GraphqlPlugin::new(&graphql_config, http_client.clone())
                .expect("graphql redis constructs");
        assert_eq!(graphql.local_map_shard_amount(), expected);

        let mut grpc_config = json!({
            "method_rate_limits": {
                "/pkg.Svc/Method": {"max_requests": 10, "window_seconds": 60}
            }
        });
        grpc_config
            .as_object_mut()
            .expect("object")
            .extend(redis.as_object().expect("object").clone());
        let grpc = crate::plugins::grpc_method_router::GrpcMethodRouter::new(
            &grpc_config,
            http_client.clone(),
        )
        .expect("grpc_method_router redis constructs");
        assert_eq!(grpc.local_map_shard_amount(), expected);

        let mut ws_config = json!({"frames_per_second": 100});
        ws_config
            .as_object_mut()
            .expect("object")
            .extend(redis.as_object().expect("object").clone());
        let ws =
            crate::plugins::ws_rate_limiting::WsRateLimiting::new(&ws_config, http_client.clone())
                .expect("ws_rate_limiting redis constructs");
        assert_eq!(ws.local_map_shard_amount(), expected);

        let mut udp_config = json!({"datagrams_per_second": 100});
        udp_config
            .as_object_mut()
            .expect("object")
            .extend(redis.as_object().expect("object").clone());
        let udp = crate::plugins::udp_rate_limiting::UdpRateLimiting::new_with_http_client(
            &udp_config,
            http_client,
        )
        .expect("udp_rate_limiting redis constructs");
        assert_eq!(udp.local_map_shard_amount(), expected);
    }

    #[test]
    fn local_limiter_entry_count_matches_map_under_concurrent_capped_insert_prune() {
        use std::sync::Arc;
        use std::thread;

        let limiter = Arc::new(LocalLimiter::new(
            TestAlgorithm {
                redis_ok: Arc::new(AtomicBool::new(true)),
            },
            64,
        ));
        let op = TestOp;
        let max_entries = 64usize;
        let stop = Arc::new(AtomicBool::new(false));

        let mut handles = Vec::new();
        for worker in 0..8 {
            let limiter = Arc::clone(&limiter);
            let stop = Arc::clone(&stop);
            handles.push(thread::spawn(move || {
                let mut i = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    let key = format!("w{worker}:{i}");
                    let _ = limiter.check_at_with_capacity(key, &op, Instant::now(), max_entries);
                    i = i.wrapping_add(1);
                    if i.is_multiple_of(17) {
                        limiter.prune_stale_at(Instant::now() + Duration::from_secs(30));
                    }
                    if i.is_multiple_of(23) {
                        // Pressure cleanup must only prune idle state.
                        limiter.prune_stale_at(Instant::now());
                    }
                }
            }));
        }

        thread::sleep(Duration::from_millis(150));
        stop.store(true, Ordering::Relaxed);
        for handle in handles {
            handle.join().expect("worker joins");
        }

        limiter.prune_stale_at(Instant::now());
        let tracked = limiter.tracked_keys_count();
        let map_len = limiter.map_len_for_test();
        assert_eq!(
            tracked, map_len,
            "atomic entry count must stay exact with insert/remove coordination"
        );
        assert!(
            tracked <= max_entries,
            "hard cap must hold via atomic admission reservation (tracked={tracked})"
        );
    }

    #[test]
    fn steady_admission_tracked_keys_count_does_not_scale_with_shard_count() {
        fn steady_all_shard_calls(shard_amount: usize) -> usize {
            let limiter = LocalLimiter::new(
                TestAlgorithm {
                    redis_ok: Arc::new(AtomicBool::new(true)),
                },
                shard_amount,
            );
            let op = TestOp;
            // Warm a handful of keys so later checks are occupied-entry hits.
            for idx in 0..16 {
                assert!(limiter.check(format!("steady:{idx}"), &op).allowed);
            }
            let before = limiter.all_shard_len_calls_for_test();
            for _ in 0..2_000 {
                // Occupied-key admission + capacity observation (the UDP
                // maybe_evict pattern) must stay O(1) in shard count.
                let _ = limiter.check("steady:0".to_string(), &op);
                let _ = limiter.tracked_keys_count();
            }
            limiter.all_shard_len_calls_for_test() - before
        }

        let calls_4 = steady_all_shard_calls(4);
        let calls_256 = steady_all_shard_calls(256);
        assert_eq!(
            calls_4, 0,
            "steady admission must not call DashMap::len() (4 shards)"
        );
        assert_eq!(
            calls_256, 0,
            "steady admission must not call DashMap::len() (256 shards)"
        );
        assert_eq!(
            calls_4, calls_256,
            "steady all-shard work must not scale with DashMap shard count"
        );
    }

    #[test]
    fn redis_failover_tracked_keys_count_skips_all_shard_scans() {
        let http_client = http_client_with_shards("ferrum", 128);
        let algorithm = TestAlgorithm {
            redis_ok: Arc::new(AtomicBool::new(true)),
        };
        let backend: RateLimitBackend<String, TestAlgorithm> =
            RateLimitBackend::from_plugin_config(
                "udp_rate_limiting",
                &json!({
                    "sync_mode": "redis",
                    "redis_url": "redis://127.0.0.1:9/0",
                    "redis_health_check_interval_seconds": 1
                }),
                &http_client,
                algorithm,
            )
            .expect("failover backend");
        assert!(matches!(backend, RateLimitBackend::Failover(_)));

        // Seed local fallback state the way Redis-outage / test seeding does.
        let op = TestOp;
        for idx in 0..32 {
            let _ = backend.check_local_at(format!("ip:{idx}"), &op, Instant::now());
        }
        let before = backend.all_shard_len_calls_for_test();
        for _ in 0..5_000 {
            let _ = backend.tracked_keys_count();
        }
        assert_eq!(
            backend.all_shard_len_calls_for_test(),
            before,
            "Redis-mode local fallback capacity reads must not scan all shards"
        );
        assert_eq!(backend.tracked_keys_count(), backend.map_len_for_test());
    }

    type TestRegistry = LocalLimiterRegistry<String, TestAlgorithm>;

    fn resolve_policy(
        registry: &TestRegistry,
        config_id: &str,
        fingerprint: &str,
    ) -> Arc<LocalLimiter<String, TestAlgorithm>> {
        registry.resolve(
            "ferrum",
            "rate_limiting",
            config_id,
            fingerprint.to_string(),
            || {
                LocalLimiter::new(
                    TestAlgorithm {
                        redis_ok: Arc::new(AtomicBool::new(true)),
                    },
                    4,
                )
            },
        )
    }

    #[test]
    fn registry_liveness_checks_grow_linearly_with_distinct_policies() {
        for policies in [256_usize, 1024] {
            let registry = TestRegistry::new();
            let resolve_all = || {
                (0..policies)
                    .map(|idx| resolve_policy(&registry, &format!("policy-{idx}"), "a"))
                    .collect::<Vec<_>>()
            };

            let cold = resolve_all();
            let cold_checks = registry.locked().liveness_checks;
            assert!(
                cold_checks <= 4 * policies,
                "cold build of {policies} policies made {cold_checks} liveness checks"
            );

            let rebuilt = resolve_all();
            let rebuild_checks = registry.locked().liveness_checks - cold_checks;
            assert!(
                rebuild_checks <= 4 * policies,
                "rebuild of {policies} policies made {rebuild_checks} liveness checks"
            );
            assert!(
                cold.iter()
                    .zip(&rebuilt)
                    .all(|(old, new)| Arc::ptr_eq(old, new)),
                "a compatible rebuild must inherit every live limiter"
            );
        }
    }

    #[test]
    fn registry_bounds_and_reclaims_generations_of_identities_never_resolved_again() {
        const LIVE: usize = 8;
        let registry = TestRegistry::new();
        let live: Vec<_> = (0..LIVE)
            .map(|idx| resolve_policy(&registry, &format!("live-{idx}"), "a"))
            .collect();

        // One-off validation candidates: each identity appears once and is
        // dropped at once.
        for idx in 0..1_000 {
            drop(resolve_policy(&registry, &format!("one-off-{idx}"), "a"));
            let retained = registry.locked().by_identity.len();
            assert!(
                retained <= 2 * LIVE + 1,
                "{retained} identities retained for {LIVE} live policies"
            );
        }

        // Every policy but one disappears from the configuration.
        let survivor = Arc::clone(&live[0]);
        drop(live);
        for _ in 0..=(2 * LIVE + 1) {
            assert!(Arc::ptr_eq(
                &survivor,
                &resolve_policy(&registry, "live-0", "a")
            ));
        }
        assert_eq!(
            registry.locked().by_identity.len(),
            1,
            "identities nobody resolves again must still be released"
        );
    }

    #[test]
    fn registry_prunes_the_resolved_identity_without_waiting_for_a_sweep() {
        let registry = TestRegistry::new();
        let _others: Vec<_> = (0..64)
            .map(|idx| resolve_policy(&registry, &format!("other-{idx}"), "a"))
            .collect();
        registry.locked().sweep();

        for generation in 0..32 {
            let limiter = resolve_policy(&registry, "churned", &format!("g{generation}"));
            let guard = registry.locked();
            let identity = local_limiter_policy_identity("ferrum", "rate_limiting", "churned");
            assert_eq!(
                guard.by_identity.get(&identity).map(Vec::len),
                Some(1),
                "a discarded generation must not outlive the next resolution of its identity"
            );
            drop(guard);
            drop(limiter);
        }
    }
}
