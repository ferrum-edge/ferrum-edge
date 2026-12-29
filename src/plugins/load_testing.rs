//! Load Testing Plugin
//!
//! Enables on-demand load testing of a proxy's backend by sending concurrent
//! requests through the gateway's own proxy listener. Triggered when a request
//! includes an `X-Loadtesting-Key` header matching the configured secret key.
//!
//! ## How it works
//!
//! In `before_proxy`, the plugin strips both reserved load-testing control
//! headers from the effective request before later deferred transforms (notably
//! `request_mirror`) or backends can observe them. A matching key then spawns a
//! background load test that sends concurrent requests back through the
//! gateway's local listener (`127.0.0.1:{gateway_port}`). When `gateway_port`
//! is omitted, that listener port is resolved with the same
//! environment > `ferrum.conf`/`--settings` precedence startup uses. Synthetic
//! requests omit the trigger key, so they flow through the full proxy pipeline
//! without re-triggering the load test. Native transaction logging captures
//! every synthetic request.
//!
//! The replayed header snapshot is taken from the pristine ingress view, not
//! from the already-transformed hook map, so a configured header-rule chain is
//! applied exactly once to the synthetic cohort as well.
//!
//! The triggering request itself proceeds normally through the proxy pipeline
//! and is not blocked by the load test. A trigger that declares a
//! `Content-Length` above the 10 MiB replay ceiling is not buffered: it is
//! forwarded under the ordinary request-body limits and no load test starts.
//! Known limitation: an undeclared-length (chunked) trigger body above the
//! ceiling is refused with `413`, since the ceiling also bounds collection.
//!
//! ## Multi-node fan-out
//!
//! When `gateway_addresses` is configured, the originating controller fans out
//! once with `X-Loadtesting-Fanout: 1` and the run's `X-Loadtesting-Run-Id`.
//! Peer nodes that accept a fan-out trigger start a local cohort only — they
//! never re-fanout — and terminate the control request with `204` plus
//! `X-Loadtesting-Ack: <run id>` before backend dispatch. A peer whose own
//! test is still running answers the same way but starts nothing, so only its
//! log tells the two apart. A receiver that
//! refuses the trigger because a process-wide resource budget is exhausted
//! answers `503` instead, and one whose trigger key fails answers `403`; both
//! terminate before backend dispatch. Fan-out stays fire-and-forget for the
//! application request, but any parsed HTTP outcome other than the correlated
//! acknowledgment (a rejection status, an unfollowed redirect, or a bare `204`
//! from a backend) means no remote cohort started and is reported with a
//! bounded, sanitized warning. Each fan-out call is a single attempt, bounded
//! by the run duration and cancelled with the local run.
//!
//! ## HTTPS loopback
//!
//! For deployments that disable the HTTP listener and only expose HTTPS,
//! set `gateway_tls: true` to send synthetic requests to the HTTPS port.
//! Since the gateway's frontend TLS cert is typically issued for an external
//! domain (not `127.0.0.1`), `gateway_tls_no_verify` (default `true` when
//! `gateway_tls` is enabled) skips certificate verification for the loopback
//! connection only.
//!
//! Synthetic and fan-out requests are sent over HTTP/1.1. They preserve the
//! triggering client's `Host` while dialing a different authority, and over
//! HTTP/2 that pair becomes `:authority` != `host` — which Ferrum's ingress
//! consistency check correctly rejects with 400 before routing.
//!
//! ## Caveats
//!
//! - **Auth forwarding**: Synthetic requests forward the triggering request's
//!   headers (minus the trigger key, hop-by-hop / Connection-listed headers,
//!   and client-supplied forwarding identity). For auth schemes with
//!   short-lived tokens, tokens may expire during long-duration tests.
//! - **Rate limiting**: Synthetic requests pass through rate limiting plugins
//!   on the proxy. High `concurrent_clients` values may trigger rate limits.
//!
//! Unknown top-level keys are rejected with path-qualified diagnostics.
//! Serving-mode publication uses `KeepLastKnownGood`.

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::StreamExt;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use tracing::info;
use url::Url;

use super::utils::auth_flow::constant_time_eq;
use super::{Plugin, PluginHttpClient, PluginResult, RequestContext};
use crate::dns::DnsCacheResolver;
use crate::plugins::utils::http_client::{
    DedicatedClientAlpn, DedicatedPluginClient, DedicatedVerification,
};
use crate::proxy::headers::{
    SecondaryRequestHostPolicy, field_names_equivalent_for_backends,
    filter_secondary_request_headers,
};
use crate::util::unknown_keys::reject_unknown_keys;

/// Authoritative closed set of top-level `load_testing` configuration keys.
pub const LOAD_TESTING_CONFIG_KEYS: &[&str] = &[
    "allow_plaintext",
    "concurrent_clients",
    "duration_seconds",
    "gateway_addresses",
    "gateway_port",
    "gateway_tls",
    "gateway_tls_no_verify",
    "key",
    "max_response_body_bytes",
    "ramp",
    "request_timeout_ms",
];

/// Minimum accepted trigger-key length. Keys are additionally restricted to a
/// stable printable-ASCII HTTP field value so they can traverse every frontend
/// and the reqwest fan-out path without normalization or rejection.
pub const MIN_TRIGGER_KEY_LEN: usize = 32;

/// Hard ceiling for per-request timeout (independent of run duration).
pub const MAX_REQUEST_TIMEOUT_MS: u64 = 60_000;

/// Maximum accepted one-hop fan-out peer addresses. Bounds controller fan-out
/// work and config size while remaining large enough for typical mesh cohorts.
pub const MAX_GATEWAY_ADDRESSES: usize = 32;

/// Process-wide admission budget across every effective load_testing instance.
const MAX_PROCESS_ACTIVE_CLIENTS: u64 = 10_000;

/// A matching trigger may retain one shared request body for its local cohort
/// and bounded fan-out work. Keep that retained body bounded even when the
/// global request-body limit is configured as unlimited, and cap aggregate
/// retained replay bodies across plugin instances. A trigger declaring a
/// larger `Content-Length` is forwarded without a run; an undeclared-length
/// trigger body above it is refused with `413` at collection.
pub const MAX_REPLAY_REQUEST_BODY_BYTES: usize = 10_485_760;
const MAX_PROCESS_RETAINED_BODY_BYTES: u64 = 67_108_864;

pub(crate) const HEADER_TRIGGER_KEY: &str = "x-loadtesting-key";
pub(crate) const HEADER_FANOUT: &str = "x-loadtesting-fanout";
/// Per-run correlation id the controller sends on every fan-out control
/// request. A receiver adopts a well-formed value as its own run id so peer
/// start/finish logs join the controller's, and echoes it in
/// [`HEADER_FANOUT_ACK`].
pub(crate) const HEADER_RUN_ID: &str = "x-loadtesting-run-id";
/// Response header on a peer's acknowledgment, carrying the run id of the
/// fan-out request it admitted or ignored because its own test was still
/// running. A `204` without the matching value
/// (for example one returned by an application backend) is not an ack.
pub(crate) const HEADER_FANOUT_ACK: &str = "x-loadtesting-ack";
/// Reserved request control headers, stripped from the effective request on
/// every path and from every synthetic/fan-out snapshot. Matched with
/// backend-folded equivalence (ASCII case-insensitive, `_` == `-`).
const RESERVED_CONTROL_HEADERS: [&str; 3] = [HEADER_TRIGGER_KEY, HEADER_FANOUT, HEADER_RUN_ID];
/// Every spelling of the trigger-key header a CGI-style backend folds onto
/// one variable, declared for generic request-header log redaction.
const TRIGGER_KEY_REDACTION_SPELLINGS: [&str; 4] = [
    HEADER_TRIGGER_KEY,
    "x_loadtesting_key",
    "x-loadtesting_key",
    "x_loadtesting-key",
];
const FANOUT_MARKER: &str = "1";
/// Run ids are 32 lowercase hex characters (a v4 UUID in simple form).
const RUN_ID_LEN: usize = 32;
/// The only status a peer returns when it admits a fan-out trigger, always
/// together with [`HEADER_FANOUT_ACK`]. A peer whose own test is still running
/// returns it too, without starting a cohort. Every other parsed HTTP outcome
/// means no remote cohort started.
const FANOUT_ACK_STATUS: u16 = 204;
/// The terminal response a peer returns when it refuses a fan-out trigger
/// because the process-wide active-client or retained-body budget is
/// exhausted. No cohort started, so this must never be the `204` ack.
const FANOUT_RESOURCE_REFUSAL_STATUS: u16 = 503;
/// The terminal response to a request carrying the fan-out marker whose
/// trigger key fails authentication. Such a request is a control request, not
/// application traffic, so it never reaches the backend.
const FANOUT_AUTH_REFUSAL_STATUS: u16 = 403;
/// Domain-separation label for the non-reversible key fingerprint logged with
/// run start/finish records.
const KEY_FINGERPRINT_LABEL: &[u8] = b"ferrum-edge/load_testing/key-fingerprint/v1\0";
/// Bytes of the SHA-256 digest rendered (as hex) in the key fingerprint.
const KEY_FINGERPRINT_BYTES: usize = 8;
const INVALID_ADDRESS_LABEL: &str = "invalid-gateway-address";

static PROCESS_ACTIVE_CLIENTS: AtomicU64 = AtomicU64::new(0);
static PROCESS_RETAINED_BODY_BYTES: AtomicU64 = AtomicU64::new(0);
static SHARED_STATES: OnceLock<Mutex<HashMap<String, Vec<Weak<LoadTestingState>>>>> =
    OnceLock::new();

/// Effective policy fields that determine whether a reload generation may
/// safely inherit an in-flight cohort. Deliberately has no `Debug` or
/// serialization implementation because `key` is secret-bearing.
#[derive(Clone, PartialEq, Eq)]
struct LoadTestingCompatibility {
    key: String,
    concurrent_clients: u32,
    duration_seconds: u64,
    request_timeout_ms: u64,
    ramp: bool,
    max_response_body_bytes: u64,
    gateway_base_url: String,
    gateway_addresses: Vec<String>,
    gateway_tls_no_verify: bool,
}

enum LoadTestingStateSelection {
    Isolated,
    Identity(String),
    #[cfg(test)]
    Replacement(Arc<LoadTestingState>),
}

const MIN_WORKER_ERROR_BACKOFF: Duration = Duration::from_millis(10);
const MAX_WORKER_ERROR_BACKOFF: Duration = Duration::from_millis(250);

/// Stable run-admission state shared across compatible plugin-cache generations
/// for one plugin-config identity.
///
/// Detached cohort tasks may hold `Arc<Self>` without counting as plugin
/// owners. Cancellation on plugin removal is driven by [`LoadTestingOwner`].
pub(crate) struct LoadTestingState {
    compatibility: LoadTestingCompatibility,
    is_running: AtomicBool,
    run_cancel: Mutex<CancellationToken>,
    last_result: Mutex<Option<RunResult>>,
    live_owners: AtomicU64,
}

impl LoadTestingState {
    fn new(compatibility: LoadTestingCompatibility) -> Arc<Self> {
        Arc::new(Self {
            compatibility,
            is_running: AtomicBool::new(false),
            run_cancel: Mutex::new(CancellationToken::new()),
            last_result: Mutex::new(None),
            live_owners: AtomicU64::new(0),
        })
    }

    fn begin_run(&self) -> Option<CancellationToken> {
        if self
            .is_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return None;
        }
        let token = CancellationToken::new();
        let mut guard = self
            .run_cancel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Cancel any residual token from a prior generation edge case.
        guard.cancel();
        *guard = token.clone();
        Some(token)
    }

    fn end_run(&self, result: RunResult) {
        let mut guard = self
            .last_result
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(result);
        self.is_running.store(false, Ordering::Release);
    }

    fn cancel_active_run(&self) {
        let guard = self
            .run_cancel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.cancel();
    }
}

impl Drop for LoadTestingState {
    fn drop(&mut self) {
        self.cancel_active_run();
        self.is_running.store(false, Ordering::Release);
    }
}

/// Plugin-instance ownership of a shared [`LoadTestingState`].
///
/// Task-held `Arc` clones do not create owners. When the last live plugin
/// instance for a policy identity is dropped, any active cohort is cancelled.
/// A compatible replacement generation that shares the same state does not
/// cancel the existing cohort.
struct LoadTestingOwner {
    state: Arc<LoadTestingState>,
}

impl LoadTestingOwner {
    fn acquire(state: Arc<LoadTestingState>) -> Self {
        state.live_owners.fetch_add(1, Ordering::SeqCst);
        Self { state }
    }
}

impl Drop for LoadTestingOwner {
    fn drop(&mut self) {
        // fetch_sub returns the previous value; 1 means we were the last owner.
        let previous = self.state.live_owners.fetch_sub(1, Ordering::SeqCst);
        if previous == 1 {
            self.state.cancel_active_run();
        }
    }
}

/// Aggregated completion counters for one load-test cohort.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunResult {
    pub outcome: RunOutcome,
    pub attempted_requests: u64,
    pub responses_received: u64,
    pub responses_completed: u64,
    pub responses_truncated: u64,
    pub response_body_errors: u64,
    pub request_timeouts: u64,
    pub transport_errors: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub status_other: u64,
    pub worker_failures: u64,
    pub cancelled_workers: u64,
    pub aggregation_saturated: bool,
    pub elapsed_ms: u64,
}

impl RunResult {
    /// Throughput helper for operators/tests reading a completed cohort result.
    pub fn completed_requests_per_second(&self) -> f64 {
        if self.elapsed_ms == 0 {
            return 0.0;
        }
        self.responses_completed as f64 / (self.elapsed_ms as f64 / 1000.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RunOutcome {
    #[default]
    Success,
    Degraded,
    Failed,
    Cancelled,
}

#[derive(Debug, Default)]
struct WorkerCounters {
    attempted_requests: u64,
    responses_received: u64,
    responses_completed: u64,
    responses_truncated: u64,
    response_body_errors: u64,
    request_timeouts: u64,
    transport_errors: u64,
    status_2xx: u64,
    status_3xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    status_other: u64,
}

impl WorkerCounters {
    fn saturating_add_into(&self, total: &mut Self) -> bool {
        let mut saturated = false;
        saturated |= saturating_add_assign(&mut total.attempted_requests, self.attempted_requests);
        saturated |= saturating_add_assign(&mut total.responses_received, self.responses_received);
        saturated |=
            saturating_add_assign(&mut total.responses_completed, self.responses_completed);
        saturated |=
            saturating_add_assign(&mut total.responses_truncated, self.responses_truncated);
        saturated |=
            saturating_add_assign(&mut total.response_body_errors, self.response_body_errors);
        saturated |= saturating_add_assign(&mut total.request_timeouts, self.request_timeouts);
        saturated |= saturating_add_assign(&mut total.transport_errors, self.transport_errors);
        saturated |= saturating_add_assign(&mut total.status_2xx, self.status_2xx);
        saturated |= saturating_add_assign(&mut total.status_3xx, self.status_3xx);
        saturated |= saturating_add_assign(&mut total.status_4xx, self.status_4xx);
        saturated |= saturating_add_assign(&mut total.status_5xx, self.status_5xx);
        saturated |= saturating_add_assign(&mut total.status_other, self.status_other);
        saturated
    }
}

struct WorkerResult {
    counters: WorkerCounters,
    cancelled: bool,
}

fn next_worker_error_backoff(current: Duration) -> Duration {
    if current.is_zero() {
        MIN_WORKER_ERROR_BACKOFF
    } else {
        current.saturating_mul(2).min(MAX_WORKER_ERROR_BACKOFF)
    }
}

fn record_worker_completion(
    completion: Result<WorkerResult, tokio::task::JoinError>,
    totals: &mut WorkerCounters,
    worker_failures: &mut u64,
    cancelled_workers: &mut u64,
    aggregation_saturated: &mut bool,
) {
    match completion {
        Ok(worker) => {
            *aggregation_saturated |= worker.counters.saturating_add_into(totals);
            if worker.cancelled {
                *cancelled_workers = (*cancelled_workers).saturating_add(1);
            }
        }
        Err(join_err) => {
            if join_err.is_cancelled() {
                *cancelled_workers = (*cancelled_workers).saturating_add(1);
            } else {
                *worker_failures = (*worker_failures).saturating_add(1);
            }
        }
    }
}

fn saturating_add_assign(dst: &mut u64, src: u64) -> bool {
    let (sum, overflow) = dst.overflowing_add(src);
    *dst = if overflow { u64::MAX } else { sum };
    overflow
}

enum BodyConsumeOutcome {
    Completed,
    Truncated,
    StreamError,
}

pub struct LoadTesting {
    http_client: PluginHttpClient,
    load_test_client: DedicatedPluginClient,
    key: String,
    concurrent_clients: u32,
    duration_seconds: u64,
    request_timeout_ms: u64,
    ramp: bool,
    max_response_body_bytes: u64,
    gateway_base_url: String,
    gateway_addresses: Vec<String>,
    request_headers_to_redact: Vec<String>,
    /// Non-reversible fingerprint of `key` for start/finish audit records.
    key_fingerprint: String,
    state: Arc<LoadTestingState>,
    /// Keeps plugin-instance ownership alive; must outlive task-only state refs.
    _owner: LoadTestingOwner,
}

impl LoadTesting {
    pub fn new(config: &Value, http_client: PluginHttpClient) -> Result<Self, String> {
        Self::from_parts(config, http_client, LoadTestingStateSelection::Isolated)
    }

    /// Construct with state shared across reload generations for one plugin
    /// config identity (`namespace` + `id`).
    pub(crate) fn new_with_instance_id(
        config: &Value,
        http_client: PluginHttpClient,
        namespace: &str,
        plugin_config_id: &str,
    ) -> Result<Self, String> {
        let identity = format!("{namespace}\0{plugin_config_id}");
        Self::from_parts(
            config,
            http_client,
            LoadTestingStateSelection::Identity(identity),
        )
    }

    #[cfg(test)]
    fn with_shared_state(
        config: &Value,
        http_client: PluginHttpClient,
        state: Arc<LoadTestingState>,
    ) -> Result<Self, String> {
        Self::from_parts(
            config,
            http_client,
            LoadTestingStateSelection::Replacement(state),
        )
    }

    /// Whether a cohort is currently admitted on this plugin identity.
    pub fn is_running(&self) -> bool {
        self.state.is_running.load(Ordering::Acquire)
    }

    /// Most recent completed cohort result for this plugin identity, if any.
    pub fn last_run_result(&self) -> Option<RunResult> {
        self.state
            .last_result
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn from_parts(
        config: &Value,
        http_client: PluginHttpClient,
        state_selection: LoadTestingStateSelection,
    ) -> Result<Self, String> {
        let config_obj = config
            .as_object()
            .ok_or_else(|| "load_testing: config must be an object".to_string())?;
        reject_unknown_keys(
            config_obj,
            "config",
            LOAD_TESTING_CONFIG_KEYS,
            "load_testing: `config`: ",
        )?;

        let key = optional_string(config, "key")?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "load_testing: `key` is required and must be a non-empty string".to_string()
            })?;
        if key.chars().count() < MIN_TRIGGER_KEY_LEN {
            return Err(format!(
                "load_testing: `key` must be at least {MIN_TRIGGER_KEY_LEN} characters"
            ));
        }
        if key.as_bytes().first() == Some(&b' ')
            || key.as_bytes().last() == Some(&b' ')
            || !key.bytes().all(|byte| (b' '..=b'~').contains(&byte))
        {
            return Err(
                "load_testing: `key` must contain only printable ASCII HTTP header-value characters and must not start or end with a space"
                    .to_string(),
            );
        }

        let concurrent_clients = optional_u64(config, "concurrent_clients")?
            .ok_or_else(|| "load_testing: `concurrent_clients` is required".to_string())?;
        if concurrent_clients == 0 || concurrent_clients > 10_000 {
            return Err(format!(
                "load_testing: `concurrent_clients` must be 1–10000 (got \"{}\")",
                concurrent_clients
            ));
        }

        let duration_seconds = optional_u64(config, "duration_seconds")?
            .ok_or_else(|| "load_testing: `duration_seconds` is required".to_string())?;
        if duration_seconds == 0 || duration_seconds > 3600 {
            return Err(format!(
                "load_testing: `duration_seconds` must be 1–3600 (got \"{}\")",
                duration_seconds
            ));
        }

        let ramp = optional_bool(config, "ramp")?.unwrap_or(false);

        let request_timeout_ms = optional_u64(config, "request_timeout_ms")?.unwrap_or(30_000);
        if request_timeout_ms == 0 {
            return Err("load_testing: `request_timeout_ms` must be greater than 0".to_string());
        }
        if request_timeout_ms > MAX_REQUEST_TIMEOUT_MS {
            return Err(format!(
                "load_testing: `request_timeout_ms` must be <= {MAX_REQUEST_TIMEOUT_MS} (got \"{request_timeout_ms}\")"
            ));
        }

        let max_response_body_bytes =
            optional_u64(config, "max_response_body_bytes")?.unwrap_or(1_048_576);
        if max_response_body_bytes == 0 {
            return Err(
                "load_testing: `max_response_body_bytes` must be greater than 0".to_string(),
            );
        }

        let gateway_tls = optional_bool(config, "gateway_tls")?.unwrap_or(false);
        let gateway_tls_no_verify =
            optional_bool(config, "gateway_tls_no_verify")?.unwrap_or(gateway_tls);

        let default_env_var = if gateway_tls {
            "FERRUM_PROXY_HTTPS_PORT"
        } else {
            "FERRUM_PROXY_HTTP_PORT"
        };
        let default_port: u16 = if gateway_tls { 8443 } else { 8000 };
        let listener_name = if gateway_tls {
            "HTTPS (FERRUM_PROXY_HTTPS_PORT)"
        } else {
            "HTTP (FERRUM_PROXY_HTTP_PORT)"
        };

        let gateway_port = optional_u64(config, "gateway_port")?
            .map(|p| {
                if p == 0 || p > 65535 {
                    Err(format!(
                        "load_testing: `gateway_port` must be 1–65535 (got \"{}\")",
                        p
                    ))
                } else {
                    Ok(p as u16)
                }
            })
            .transpose()?
            .unwrap_or_else(|| {
                // Startup resolves the listener ports through the conf-aware
                // `resolve_default` macro, so a bare `std::env::var` lookup
                // here would ignore `ferrum.conf` / `--settings`: identical
                // listener settings would admit differently depending only on
                // where the operator wrote them, and a non-default settings
                // file listener would leave synthetic traffic aimed at the
                // hardcoded default port. Use the same env > conf-file
                // precedence the effective listener uses (issue #5156).
                crate::config::conf_file::resolve_ferrum_var(default_env_var)
                    .and_then(|v| v.trim().parse::<u16>().ok())
                    .unwrap_or(default_port)
            });

        if gateway_port == 0 {
            return Err(format!(
                "load_testing: resolved gateway port is 0 because the selected {listener_name} \
listener is disabled; set `gateway_tls` to select an enabled listener and/or set an explicit \
`gateway_port` in 1–65535"
            ));
        }

        // Synthetic replays go straight from a dedicated client to the
        // `127.0.0.1` literal, which reqwest never hands to the policy-aware
        // DNS resolver and which never reaches the `execute*` literal-IP
        // screen, so the backend egress policy is applied to that dial here,
        // like every other plugin endpoint (`gateway_addresses` included).
        // There is no self-dial exemption: which process owns
        // `127.0.0.1:{gateway_port}` cannot be proven at construction (dynamic
        // Gateway listeners, IPv6 wildcard binds, co-bound `SO_REUSEADDR`
        // sockets). The policy is node-local, so validation clients admitting
        // config for other nodes (a control plane) check shape only; every
        // serving node enforces it when it builds the plugin.
        if http_client.is_serving_node() {
            let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
            if let Some(reason) = http_client.backend_allow_ips().deny_reason(&loopback) {
                return Err(format!(
                    "load_testing: synthetic requests dial `gateway_port` \"{gateway_port}\" on \
127.0.0.1, which the backend egress policy blocks ({reason}); permit loopback explicitly with \
FERRUM_BACKEND_ALLOW_CIDRS=127.0.0.1/32 (this re-permits every loopback port) or adjust \
FERRUM_BACKEND_ALLOW_IPS / FERRUM_BACKEND_DENY_CIDRS."
                ));
            }
        }

        let scheme = if gateway_tls { "https" } else { "http" };
        let gateway_base_url = format!("{}://127.0.0.1:{}", scheme, gateway_port);

        let dns_cache = http_client.dns_cache().cloned();
        let build_load_test_client = move |verified_tls: Option<rustls::ClientConfig>| {
            let mut load_test_builder = reqwest::Client::builder()
                // Ignore ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY process
                // state so self-directed load traffic cannot be relayed off-box by
                // inherited proxy environment (matches the shared PluginHttpClient
                // builders).
                .no_proxy()
                // Synthetic replays dial `127.0.0.1:{gateway_port}` while carrying
                // the triggering request's `Host` so host-based routing selects the
                // same virtual host. RFC 9113 §8.3.1 / RFC 9114 §4.3.1 forbid
                // `Host` and `:authority` from disagreeing, and Ferrum's own
                // ingress check correctly answers 400 before routing when they do —
                // so an ALPN-negotiated `h2` loopback (the ordinary `gateway_tls`
                // case) rejects every replay. HTTP/1.1 makes the preserved `Host`
                // the request authority, keeping the intended virtual host without
                // weakening inbound validation (issue #5155).
                .http1_only()
                .danger_accept_invalid_certs(gateway_tls_no_verify)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_millis(request_timeout_ms));
            if let Some(dns_cache) = dns_cache.clone() {
                load_test_builder =
                    load_test_builder.dns_resolver(Arc::new(DnsCacheResolver::new(dns_cache)));
            }
            // Verified HTTPS loopback traffic applies the gateway CRLs when
            // they are enforced (issue #6651).
            if let Some(tls) = verified_tls {
                load_test_builder = load_test_builder.use_preconfigured_tls(tls);
            }
            load_test_builder
                .build()
                .map_err(|_| "failed to build HTTP client".to_string())
        };
        let verification = if gateway_tls && !gateway_tls_no_verify {
            DedicatedVerification::Full
        } else {
            DedicatedVerification::Disabled
        };
        let load_test_client = http_client
            .dedicated_client(
                verification,
                None,
                None,
                DedicatedClientAlpn::Http1Only,
                build_load_test_client,
            )
            .map_err(|error| format!("load_testing: {error}"))?;

        let allow_plaintext = optional_bool(config, "allow_plaintext")?.unwrap_or(false);
        let gateway_addresses =
            parse_gateway_addresses(config, &http_client, &gateway_base_url, allow_plaintext)?;
        let compatibility = LoadTestingCompatibility {
            key: key.clone(),
            concurrent_clients: concurrent_clients as u32,
            duration_seconds,
            request_timeout_ms,
            ramp,
            max_response_body_bytes,
            gateway_base_url: gateway_base_url.clone(),
            gateway_addresses: gateway_addresses.clone(),
            gateway_tls_no_verify,
        };
        let state = match state_selection {
            LoadTestingStateSelection::Isolated => LoadTestingState::new(compatibility),
            LoadTestingStateSelection::Identity(identity) => {
                retain_shared_state(&identity, compatibility)
            }
            #[cfg(test)]
            LoadTestingStateSelection::Replacement(existing) => {
                if existing.compatibility == compatibility {
                    existing
                } else {
                    LoadTestingState::new(compatibility)
                }
            }
        };
        let owner = LoadTestingOwner::acquire(Arc::clone(&state));

        let key_fingerprint = trigger_key_fingerprint(&key);
        Ok(Self {
            http_client,
            load_test_client,
            key,
            concurrent_clients: concurrent_clients as u32,
            duration_seconds,
            request_timeout_ms,
            ramp,
            max_response_body_bytes,
            gateway_base_url,
            gateway_addresses,
            request_headers_to_redact: TRIGGER_KEY_REDACTION_SPELLINGS
                .iter()
                .map(|name| (*name).to_string())
                .collect(),
            key_fingerprint,
            state,
            _owner: owner,
        })
    }

    fn trigger_key_present_and_matches(&self, headers: &HashMap<String, String>) -> bool {
        headers
            .get(HEADER_TRIGGER_KEY)
            .map(|k| constant_time_eq(k.as_bytes(), self.key.as_bytes()))
            .unwrap_or(false)
    }

    /// Record a terminal `Failed` run for a trigger refused by a process-wide
    /// resource budget. A fan-out control request still terminates before
    /// backend dispatch, but with a refusal status the sender reports instead
    /// of the `204` admission acknowledgment; the initiating application
    /// request keeps flowing.
    fn refuse_for_resource_budget(&self, is_fanout: bool) -> PluginResult {
        self.state.end_run(RunResult {
            outcome: RunOutcome::Failed,
            ..RunResult::default()
        });
        if is_fanout {
            fanout_resource_refusal_result()
        } else {
            PluginResult::Continue
        }
    }

    fn is_fanout_control_request(headers: &HashMap<String, String>) -> bool {
        headers
            .get(HEADER_FANOUT)
            .is_some_and(|value| value == FANOUT_MARKER)
    }
}

/// Non-reversible, domain-separated fingerprint of the trigger key, so audit
/// records can show which key armed a run (and spot a rolling key mismatch
/// between nodes) without ever logging the secret.
fn trigger_key_fingerprint(key: &str) -> String {
    use crate::fips::backend::digest;
    let mut input = Vec::with_capacity(KEY_FINGERPRINT_LABEL.len() + key.len());
    input.extend_from_slice(KEY_FINGERPRINT_LABEL);
    input.extend_from_slice(key.as_bytes());
    let fingerprint = digest::digest(&digest::SHA256, &input);
    hex::encode(&fingerprint.as_ref()[..KEY_FINGERPRINT_BYTES])
}

fn new_run_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn is_valid_run_id(value: &str) -> bool {
    value.len() == RUN_ID_LEN
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `name` is one of this plugin's reserved request control headers in
/// any spelling a backend could fold onto it (case, and `_` for `-`).
fn is_reserved_control_header(name: &str) -> bool {
    RESERVED_CONTROL_HEADERS
        .iter()
        .any(|reserved| field_names_equivalent_for_backends(name, reserved))
}

/// Whether the ingress request declares a body larger than the replay
/// ceiling. Such a trigger is never buffered for replay (the primary request
/// streams on unchanged) and starts no load test.
fn declared_body_exceeds_replay_ceiling(headers: &HashMap<String, String>) -> bool {
    headers
        .get("content-length")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|declared| declared > MAX_REPLAY_REQUEST_BODY_BYTES as u64)
}

/// A peer's admission acknowledgment: the documented status AND the run id
/// this controller sent, echoed in [`HEADER_FANOUT_ACK`].
fn is_fanout_acknowledgment(response: &reqwest::Response, run_id: &str) -> bool {
    response.status().as_u16() == FANOUT_ACK_STATUS
        && response
            .headers()
            .get(HEADER_FANOUT_ACK)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value == run_id)
}

fn retain_shared_state(
    identity: &str,
    compatibility: LoadTestingCompatibility,
) -> Arc<LoadTestingState> {
    let registry = SHARED_STATES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Preserve all still-live semantic generations for one identity. This is
    // required for A -> B -> A reloads: if A still owns an active cohort, the
    // reverted generation must recover A's admission flag rather than start a
    // second run from fresh state.
    guard.retain(|_, states| {
        states.retain(|weak| weak.strong_count() > 0);
        !states.is_empty()
    });
    if let Some(existing) = guard.get(identity).and_then(|states| {
        states
            .iter()
            .filter_map(Weak::upgrade)
            .find(|state| state.compatibility == compatibility)
    }) {
        return existing;
    }
    let state = LoadTestingState::new(compatibility);
    guard
        .entry(identity.to_string())
        .or_default()
        .push(Arc::downgrade(&state));
    state
}

fn parse_gateway_addresses(
    config: &Value,
    http_client: &PluginHttpClient,
    local_base_url: &str,
    allow_plaintext: bool,
) -> Result<Vec<String>, String> {
    match config.get("gateway_addresses") {
        Some(Value::Array(addresses)) => {
            if addresses.is_empty() {
                return Err(
                    "load_testing: `gateway_addresses` must not be empty when provided".to_string(),
                );
            }
            if addresses.len() > MAX_GATEWAY_ADDRESSES {
                return Err(format!(
                    "load_testing: `gateway_addresses` must have at most {MAX_GATEWAY_ADDRESSES} entries (got {})",
                    addresses.len()
                ));
            }
            let local = Url::parse(local_base_url).map_err(|_| {
                "load_testing: internal local gateway base URL is invalid".to_string()
            })?;
            let mut urls = Vec::with_capacity(addresses.len());
            let mut seen = HashSet::new();
            for addr in addresses {
                let url = addr.as_str().ok_or_else(|| {
                    "load_testing: each `gateway_addresses` entry must be a string".to_string()
                })?;
                if url.is_empty() {
                    return Err(
                        "load_testing: `gateway_addresses` entries must not be empty".to_string(),
                    );
                }
                let parsed = validate_gateway_address(url)?;
                crate::plugins::utils::log_helpers::screen_url_host_egress(
                    "load_testing",
                    "gateway_addresses",
                    &parsed,
                    http_client.backend_allow_ips(),
                )?;
                let normalized = url.trim_end_matches('/').to_string();
                let label = sanitize_gateway_label(&normalized);
                if is_local_loopback_alias(&parsed, &local) {
                    return Err(format!(
                        "load_testing: `gateway_addresses` must not include the local loopback target of this node ({label:?})"
                    ));
                }
                if !seen.insert(label.clone()) {
                    return Err(format!(
                        "load_testing: duplicate `gateway_addresses` entry for {label:?}"
                    ));
                }
                // A fan-out control request carries the fleet trigger key plus
                // the triggering request's credentials and body. Cleartext is
                // admitted without the explicit opt-in only to a loopback IP
                // literal, matching the other credential-carrying plugin
                // endpoints (issue #6617).
                if parsed.scheme() == "http"
                    && !allow_plaintext
                    && !super::utils::socket_host::is_loopback_ip_literal_endpoint(
                        url,
                        parsed.host(),
                    )
                {
                    return Err(format!(
                        "load_testing: `gateway_addresses` entry {label:?} uses `http://` to a host that is not a loopback IP literal, which is rejected by default because fan-out sends the trigger key and the triggering request's credentials; use `https://` or set `allow_plaintext: true`"
                    ));
                }
                urls.push(normalized);
            }
            Ok(urls)
        }
        Some(Value::Null) | None => Ok(Vec::new()),
        Some(_) => Err("load_testing: `gateway_addresses` must be an array".to_string()),
    }
}

fn validate_gateway_address(url: &str) -> Result<Url, String> {
    let parsed = Url::parse(url)
        .map_err(|_| format!("load_testing: invalid gateway address ({INVALID_ADDRESS_LABEL})"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !has_non_empty_authority(url)
        || parsed.host_str().is_none()
    {
        return Err(format!(
            "load_testing: gateway address must be an http(s) URL with a host ({INVALID_ADDRESS_LABEL})"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        let label = sanitize_gateway_label(url);
        return Err(format!(
            "load_testing: gateway address must not include URL userinfo (credentials); got {label:?}"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        let label = sanitize_gateway_label(url);
        return Err(format!(
            "load_testing: gateway address must not include a query or fragment ({label:?})"
        ));
    }
    Ok(parsed)
}

fn has_non_empty_authority(raw_url: &str) -> bool {
    raw_url
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| !authority.is_empty())
}

/// Scheme/host/port label suitable for logs — never path, query, fragment,
/// userinfo, or raw parser diagnostics.
fn sanitize_gateway_label(url: &str) -> String {
    match Url::parse(url) {
        Ok(parsed) => {
            let scheme = parsed.scheme();
            let host = parsed.host_str().unwrap_or("invalid-host");
            match parsed.port_or_known_default() {
                Some(port) => format!("{scheme}://{host}:{port}"),
                None => format!("{scheme}://{host}"),
            }
        }
        Err(_) => INVALID_ADDRESS_LABEL.to_string(),
    }
}

/// Reject local-loopback aliases of the selected local target so delayed
/// self-fanout cannot start another cohort (127/8, `::1`, `localhost` when
/// scheme and effective port match).
fn is_local_loopback_alias(candidate: &Url, local: &Url) -> bool {
    if candidate.scheme() != local.scheme() {
        return false;
    }
    if candidate.port_or_known_default() != local.port_or_known_default() {
        return false;
    }
    match candidate.host() {
        Some(url::Host::Ipv4(addr)) => addr.is_loopback(),
        Some(url::Host::Ipv6(addr)) => {
            addr.is_loopback()
                || addr
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
        Some(url::Host::Domain(name)) => {
            let normalized = name.trim_end_matches('.').to_ascii_lowercase();
            normalized == "localhost" || normalized.ends_with(".localhost")
        }
        None => false,
    }
}

fn optional_bool(config: &Value, key: &str) -> Result<Option<bool>, String> {
    match config.get(key) {
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err(format!("load_testing: `{key}` must be a boolean")),
    }
}

fn optional_string(config: &Value, key: &str) -> Result<Option<String>, String> {
    match config.get(key) {
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err(format!("load_testing: `{key}` must be a string")),
    }
}

fn optional_u64(config: &Value, key: &str) -> Result<Option<u64>, String> {
    match config.get(key) {
        Some(Value::Number(value)) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("load_testing: `{key}` must be an unsigned integer")),
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err(format!("load_testing: `{key}` must be an unsigned integer")),
    }
}

fn try_reserve_process_clients(count: u64) -> bool {
    loop {
        let current = PROCESS_ACTIVE_CLIENTS.load(Ordering::Relaxed);
        if current.saturating_add(count) > MAX_PROCESS_ACTIVE_CLIENTS {
            return false;
        }
        if PROCESS_ACTIVE_CLIENTS
            .compare_exchange_weak(
                current,
                current + count,
                Ordering::SeqCst,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            return true;
        }
    }
}

fn release_process_clients(count: u64) {
    PROCESS_ACTIVE_CLIENTS.fetch_sub(count, Ordering::SeqCst);
}

fn try_reserve_process_body_bytes(count: u64) -> bool {
    loop {
        let current = PROCESS_RETAINED_BODY_BYTES.load(Ordering::Relaxed);
        if current.saturating_add(count) > MAX_PROCESS_RETAINED_BODY_BYTES {
            return false;
        }
        if PROCESS_RETAINED_BODY_BYTES
            .compare_exchange_weak(
                current,
                current + count,
                Ordering::SeqCst,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            return true;
        }
    }
}

#[async_trait]
impl Plugin for LoadTesting {
    fn name(&self) -> &str {
        "load_testing"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn priority(&self) -> u16 {
        super::priority::LOAD_TESTING
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::BEFORE_PROXY
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        super::HTTP_ONLY_PROTOCOLS
    }

    fn defer_before_proxy_until_backend_path_resolved(&self) -> bool {
        true
    }

    fn requires_request_body_before_before_proxy(&self) -> bool {
        true
    }

    fn needs_request_body_bytes(&self) -> bool {
        true
    }

    fn needs_request_body_text(&self) -> bool {
        false
    }

    /// The replay ceiling is also the trigger's collection ceiling. The
    /// generic collector reserves its whole ceiling from the aggregate
    /// request-buffer budget before reading, so without this bound even a
    /// tiny trigger would reserve the full global/route upload limit and could
    /// be refused with `503` when that limit exceeds the budget.
    ///
    /// Known limitation: a trigger body WITHOUT a declared length (chunked
    /// HTTP/1.1, HTTP/2 or HTTP/3 DATA without `Content-Length`) larger than
    /// this ceiling is refused with `413`, because the collector cannot hand
    /// the consumed prefix back to the primary stream. A trigger that declares
    /// a larger `Content-Length` is never selected for buffering (see
    /// `should_buffer_request_body`) and is forwarded without a run.
    fn request_body_buffer_limit(&self) -> Option<usize> {
        Some(MAX_REPLAY_REQUEST_BODY_BYTES)
    }

    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        // Preserve the ordinary and wrong-key hot paths: an unauthenticated
        // caller must not force body retention merely by naming the header.
        // A matching trigger that declares more than the replay ceiling can
        // never be replayed, so it keeps streaming like any other request
        // instead of being retained; `before_proxy` then skips the run.
        self.trigger_key_present_and_matches(&ctx.headers)
            && !declared_body_exceeds_replay_ceiling(&ctx.headers)
    }

    fn request_headers_to_redact(&self) -> &[String] {
        &self.request_headers_to_redact
    }

    fn modifies_request_headers(&self) -> bool {
        true
    }

    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Authentication is anchored to the original ingress map used by the
        // request-body admission decision. Requiring the effective map to match
        // as well prevents an earlier transformer from manufacturing the
        // administrative trigger or changing it after admission.
        let key_matches = self.trigger_key_present_and_matches(&ctx.headers)
            && self.trigger_key_present_and_matches(headers);
        // The one-hop marker is likewise ingress provenance: a transformer may
        // not manufacture it, and removing it must not re-enable peer fan-out.
        let is_fanout = Self::is_fanout_control_request(&ctx.headers);
        let carries_fanout_marker = ctx.headers.contains_key(HEADER_FANOUT);

        // These names are reserved control-plane inputs. Strip them on every
        // path, including a wrong key, so attacker-chosen lookalikes never reach
        // later plugins or application backends. Match every spelling a
        // CGI-style backend folds onto the same variable (`_` == `-`).
        headers.retain(|name, _| !is_reserved_control_header(name));

        if !key_matches {
            if carries_fanout_marker {
                // A fan-out control request is not application traffic. With a
                // failed key (for example a rolling key change between nodes)
                // forwarding it would execute the copied method, body, and
                // credentials against this node's backend, and a backend `204`
                // could then pass for an admission. Terminate it instead; the
                // sender reports the refusal status.
                tracing::debug!(
                    "load_testing: refusing a fan-out control request whose trigger key did not authenticate"
                );
                return fanout_auth_refusal_result();
            }
            return PluginResult::Continue;
        }

        // A peer adopts the controller's well-formed run id so start/finish
        // records on every node of one campaign share it; anything else gets
        // a fresh id.
        let run_id = if is_fanout {
            ctx.headers
                .get(HEADER_RUN_ID)
                .filter(|value| is_valid_run_id(value))
                .cloned()
                .unwrap_or_else(new_run_id)
        } else {
            new_run_id()
        };

        let Some(run_cancel) = self.state.begin_run() else {
            tracing::warn!(
                run_id = %run_id,
                "load_testing: test already in progress, ignoring trigger"
            );
            return if is_fanout {
                fanout_ack_result(&run_id)
            } else {
                PluginResult::Continue
            };
        };

        // A body this plugin declined to buffer (declared above the replay
        // ceiling), or one that another plugin buffered beyond it, cannot be
        // replayed intact. Forward the triggering request unchanged and start
        // nothing rather than replaying a missing or oversized body.
        let retained_body_len = ctx.request_body_bytes.as_ref().map_or(0, Bytes::len);
        if declared_body_exceeds_replay_ceiling(&ctx.headers)
            || retained_body_len > MAX_REPLAY_REQUEST_BODY_BYTES
        {
            tracing::warn!(
                run_id = %run_id,
                replay_body_ceiling_bytes = MAX_REPLAY_REQUEST_BODY_BYTES,
                "load_testing: triggering request body exceeds the replay ceiling; forwarding it without starting a load test"
            );
            return self.refuse_for_resource_budget(is_fanout);
        }

        if !try_reserve_process_clients(u64::from(self.concurrent_clients)) {
            tracing::warn!(
                requested = self.concurrent_clients,
                "load_testing: process-wide active client budget exhausted; ignoring trigger"
            );
            return self.refuse_for_resource_budget(is_fanout);
        }
        let client_budget = ProcessClientBudget::new(u64::from(self.concurrent_clients));
        let Some(request_body) = RetainedRequestBody::try_new(ctx.request_body_bytes.clone())
        else {
            tracing::warn!(
                requested_bytes = ctx.request_body_bytes.as_ref().map_or(0, Bytes::len),
                "load_testing: process-wide retained request-body budget exhausted; ignoring trigger"
            );
            return self.refuse_for_resource_budget(is_fanout);
        };

        let proxy_name = ctx
            .matched_proxy
            .as_ref()
            .and_then(|p| p.name.as_deref())
            .unwrap_or("unknown")
            .to_string();

        let path = ctx.path.clone();
        let raw_query = ctx.raw_query_string().map(str::to_owned);
        let method = ctx.method.clone();

        // Replay from the pristine ingress view (`ctx.headers`), never from the
        // already-transformed hook map. A synthetic request re-enters the whole
        // proxy pipeline, so every earlier header rule runs again on it: a
        // snapshot of the post-transform map applies non-idempotent chains
        // twice and the cohort stops representing the traffic under test
        // (issue #5157). `load_testing` declares `modifies_request_headers()`,
        // so the dispatcher always hands hooks a clone and `ctx.headers` stays
        // the untouched client view. Reserved control headers are stripped from
        // this snapshot by `filter_outbound_headers` regardless of which map it
        // reads.
        let mut synthetic_headers =
            filter_outbound_headers(&ctx.headers, ctx.forwarding_peer_trusted);
        if ctx.configured_real_ip_header().is_some() || ctx.rejected_real_ip_header().is_some() {
            synthetic_headers.retain(|(name, _)| !ctx.should_strip_configured_real_ip_header(name));
        }
        // Synthetic and fan-out requests carry the triggering request's gateway
        // hop count through the shared plugin-call helper instead of the copied
        // field (issue #6128), so a cohort re-entering this gateway, or a peer,
        // counts as one more hop.
        let proxy_hops = crate::proxy::hop_limit::plugin_call_proxy_hops(ctx);
        crate::proxy::hop_limit::strip_copied_proxy_hops(&mut synthetic_headers, proxy_hops);
        // Fan-out starts from the same fully sanitized snapshot and appends one
        // canonical key/marker pair below. Never preserve a transformed alias
        // of either reserved control header.
        let fanout_headers = synthetic_headers.clone();

        let concurrent_clients = self.concurrent_clients;
        let duration = Duration::from_secs(self.duration_seconds);
        let duration_secs = self.duration_seconds;
        let ramp = self.ramp;
        let max_response_body_bytes = self.max_response_body_bytes;
        let request_timeout_ms = self.request_timeout_ms;
        let gateway_base_url = self.gateway_base_url.clone();
        // One CRL generation's client for this run. A failed CRL-generation
        // rebuild leaves no usable client: refuse the run instead of reusing
        // the previous generation's pool.
        let Ok(load_test_client) = self.load_test_client.current() else {
            tracing::warn!(
                "load_testing: plugin HTTP client unavailable for the current CRL generation; ignoring trigger"
            );
            return self.refuse_for_resource_budget(is_fanout);
        };
        let state = Arc::clone(&self.state);
        let gateway_addresses = self.gateway_addresses.clone();
        let http_client = self.http_client.clone();
        let trigger_key = self.key.clone();
        let key_fingerprint = self.key_fingerprint.clone();

        // Originating controllers fan out once. Peer fan-out receivers never
        // re-forward, which collapses the previous quadratic mesh amplification.
        // Every peer call shares one admission-time deadline, so a task first
        // polled late still cannot outlive the run.
        let fanout_deadline = tokio::time::Instant::now() + duration;
        if !is_fanout && !gateway_addresses.is_empty() {
            for addr in &gateway_addresses {
                let fanout_url = build_url(addr, &path, raw_query.as_deref());
                let fanout_method = method.clone();
                let mut fanout_hdrs = fanout_headers.clone();
                fanout_hdrs.push((HEADER_TRIGGER_KEY.to_string(), trigger_key.clone()));
                fanout_hdrs.push((HEADER_FANOUT.to_string(), FANOUT_MARKER.to_string()));
                fanout_hdrs.push((HEADER_RUN_ID.to_string(), run_id.clone()));
                let client = http_client.clone();
                let remote_label = sanitize_gateway_label(addr);
                let body = Arc::clone(&request_body);
                let fanout_cancel = run_cancel.clone();
                let expected_ack = run_id.clone();

                tokio::spawn(async move {
                    // The fan-out control request preserves the triggering
                    // client's `Host` so the peer selects the same virtual host,
                    // while its URL names the peer's own authority. Over a
                    // negotiated `h2` connection to an HTTPS peer those two
                    // disagree and the peer correctly answers 400 before
                    // routing, so the trigger never reaches the remote cohort.
                    // The HTTP/1.1-pinned companion keeps the preserved `Host`
                    // the request authority (issue #5155).
                    let Ok(http) = client.get_http1() else {
                        tracing::warn!(
                            remote = %remote_label,
                            "load_testing: plugin HTTP client unavailable; skipping fan-out"
                        );
                        return;
                    };
                    let Ok(mut req) =
                        build_request(&http, &fanout_method, &fanout_url, &fanout_hdrs, proxy_hops)
                    else {
                        tracing::warn!(
                            remote = %remote_label,
                            "load_testing: failed to build fan-out request"
                        );
                        return;
                    };
                    if let Some(bytes) = &body.bytes {
                        req = req.body(bytes.clone());
                    }
                    // The control request is owned by the run: it is a single
                    // attempt (a replayed trigger could start a second cohort on
                    // a peer whose first one already ended), it is bounded by
                    // the run duration, and last-owner removal cancels it
                    // together with the local workers, dropping its retained
                    // body and key.
                    let outcome = tokio::select! {
                        _ = fanout_cancel.cancelled() => {
                            tracing::debug!(
                                remote = %remote_label,
                                "load_testing: fan-out cancelled with the local run"
                            );
                            return;
                        }
                        outcome = tokio::time::timeout_at(
                            fanout_deadline,
                            client.execute_http1_redacted_single_attempt(req, "load_testing_fanout", &remote_label),
                        ) => outcome,
                    };
                    // A parsed HTTP response is not an accepted trigger. Only
                    // `fanout_ack_result()`'s 204 carrying this run's id in
                    // `X-Loadtesting-Ack` means the peer took the trigger (it
                    // may have ignored it while its own test runs); a
                    // 4xx/5xx refusal (including a peer's 503 resource-budget
                    // or 403 key refusal), an unfollowed redirect, a bare 204
                    // from an application backend, or any other status is a
                    // silent peer failure unless it is reported (issue #5158).
                    // Log the status alone — never the key, raw path/query, or
                    // response body — and keep the originating application
                    // request fire-and-forget.
                    match outcome {
                        Ok(Ok(response)) if is_fanout_acknowledgment(&response, &expected_ack) => {}
                        Ok(Ok(response)) => {
                            tracing::warn!(
                                remote = %remote_label,
                                run_id = %expected_ack,
                                status = response.status().as_u16(),
                                expected_status = FANOUT_ACK_STATUS,
                                "load_testing: remote node did not acknowledge the fan-out \
                                 trigger; no remote cohort was started"
                            );
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(
                                remote = %remote_label,
                                run_id = %expected_ack,
                                error = %err,
                                "load_testing: failed to fan out trigger to remote node"
                            );
                        }
                        Err(_elapsed) => {
                            tracing::warn!(
                                remote = %remote_label,
                                run_id = %expected_ack,
                                "load_testing: fan-out trigger did not complete within the run \
                                 duration; abandoned"
                            );
                        }
                    }
                });
            }
        }

        // Every local worker replays the same immutable request. Share one URL,
        // method, sanitized header snapshot, and retained body across the cohort
        // instead of cloning attacker-sized metadata up to 10,000 times.
        let replay_request = Arc::new(ReplayRequest {
            url: build_url(&gateway_base_url, &path, raw_query.as_deref()),
            method,
            headers: synthetic_headers,
            body: request_body,
            proxy_hops,
        });

        // Start audit record. The key itself is never logged; the fingerprint
        // identifies which configured key armed the run.
        let fanout_peers = if is_fanout {
            0
        } else {
            gateway_addresses.len()
        };
        info!(
            proxy = %proxy_name,
            run_id = %run_id,
            key_fingerprint = %key_fingerprint,
            client_ip = %ctx.client_ip,
            consumer = ctx.effective_identity().unwrap_or("-"),
            concurrent_clients = concurrent_clients,
            duration_seconds = duration_secs,
            ramp = ramp,
            fanout_control = is_fanout,
            fanout_peers = fanout_peers,
            "load_testing: starting load test"
        );

        let run_ack_id = run_id.clone();
        tokio::spawn(async move {
            // Move the already-created guard into the future. If the runtime
            // drops this future before its first poll, the reservation is still
            // released by `Drop`.
            let _client_budget = client_budget;
            let start = Instant::now();
            let deadline = start + duration;
            let mut handles = Vec::with_capacity(concurrent_clients as usize);

            for i in 0..concurrent_clients {
                let ramp_delay = if ramp {
                    duration * i / concurrent_clients
                } else {
                    Duration::ZERO
                };

                let client = load_test_client.clone();
                let replay_request = Arc::clone(&replay_request);
                let worker_cancel = run_cancel.clone();
                let per_request_timeout = Duration::from_millis(request_timeout_ms);

                let handle = tokio::spawn(async move {
                    if !ramp_delay.is_zero() {
                        tokio::select! {
                            _ = worker_cancel.cancelled() => {
                                return WorkerResult {
                                    counters: WorkerCounters::default(),
                                    cancelled: true,
                                };
                            }
                            _ = tokio::time::sleep(ramp_delay) => {}
                        }
                    }

                    let mut counters = WorkerCounters::default();
                    let mut cancelled = false;
                    let mut error_backoff = Duration::ZERO;

                    while Instant::now() < deadline {
                        if worker_cancel.is_cancelled() {
                            cancelled = true;
                            break;
                        }

                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let attempt_timeout = per_request_timeout.min(remaining);
                        counters.attempted_requests = counters.attempted_requests.saturating_add(1);

                        let mut req = match build_request(
                            &client,
                            &replay_request.method,
                            &replay_request.url,
                            &replay_request.headers,
                            replay_request.proxy_hops,
                        ) {
                            Ok(req) => req,
                            Err(()) => {
                                counters.transport_errors =
                                    counters.transport_errors.saturating_add(1);
                                error_backoff = next_worker_error_backoff(error_backoff);
                                let remaining = deadline.saturating_duration_since(Instant::now());
                                let delay = error_backoff.min(remaining);
                                if delay.is_zero() {
                                    break;
                                }
                                tokio::select! {
                                    _ = worker_cancel.cancelled() => {
                                        cancelled = true;
                                        break;
                                    }
                                    _ = tokio::time::sleep(delay) => {}
                                }
                                continue;
                            }
                        };
                        if let Some(bytes) = &replay_request.body.bytes {
                            req = req.body(bytes.clone());
                        }

                        let send_fut = async {
                            match req.send().await {
                                Ok(resp) => {
                                    counters.responses_received =
                                        counters.responses_received.saturating_add(1);
                                    record_status(&mut counters, resp.status().as_u16());
                                    match consume_response_with_cap(resp, max_response_body_bytes)
                                        .await
                                    {
                                        BodyConsumeOutcome::Completed => {
                                            counters.responses_completed =
                                                counters.responses_completed.saturating_add(1);
                                            false
                                        }
                                        BodyConsumeOutcome::Truncated => {
                                            counters.responses_truncated =
                                                counters.responses_truncated.saturating_add(1);
                                            false
                                        }
                                        BodyConsumeOutcome::StreamError => {
                                            counters.response_body_errors =
                                                counters.response_body_errors.saturating_add(1);
                                            true
                                        }
                                    }
                                }
                                Err(err) => {
                                    // Never log the raw reqwest error (URL/query
                                    // credentials must never reach structured logs).
                                    if err.is_timeout() {
                                        counters.request_timeouts =
                                            counters.request_timeouts.saturating_add(1);
                                    } else {
                                        counters.transport_errors =
                                            counters.transport_errors.saturating_add(1);
                                    }
                                    true
                                }
                            }
                        };

                        let attempt_failed = tokio::select! {
                            _ = worker_cancel.cancelled() => {
                                cancelled = true;
                                break;
                            }
                            result = tokio::time::timeout(attempt_timeout, send_fut) => {
                                match result {
                                    Ok(attempt_failed) => attempt_failed,
                                    Err(_) => {
                                        counters.request_timeouts =
                                            counters.request_timeouts.saturating_add(1);
                                        true
                                    }
                                }
                            }
                        };

                        if attempt_failed {
                            error_backoff = next_worker_error_backoff(error_backoff);
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            let delay = error_backoff.min(remaining);
                            if delay.is_zero() {
                                break;
                            }
                            tokio::select! {
                                _ = worker_cancel.cancelled() => {
                                    cancelled = true;
                                    break;
                                }
                                _ = tokio::time::sleep(delay) => {}
                            }
                        } else {
                            error_backoff = Duration::ZERO;
                        }
                    }

                    WorkerResult {
                        counters,
                        cancelled,
                    }
                });

                handles.push(handle);
            }

            let mut totals = WorkerCounters::default();
            let mut worker_failures = 0u64;
            let mut cancelled_workers = 0u64;
            let mut aggregation_saturated = false;

            for handle in handles {
                record_worker_completion(
                    handle.await,
                    &mut totals,
                    &mut worker_failures,
                    &mut cancelled_workers,
                    &mut aggregation_saturated,
                );
            }

            let elapsed = start.elapsed();
            let cancelled = run_cancel.is_cancelled();
            let outcome = if cancelled {
                RunOutcome::Cancelled
            } else if totals.responses_completed == 0 || worker_failures > 0 {
                RunOutcome::Failed
            } else if totals.transport_errors > 0
                || totals.request_timeouts > 0
                || totals.response_body_errors > 0
                || totals.responses_truncated > 0
                || cancelled_workers > 0
                || aggregation_saturated
                || totals.status_4xx > 0
                || totals.status_5xx > 0
                || totals.status_other > 0
            {
                RunOutcome::Degraded
            } else {
                RunOutcome::Success
            };

            let completed_rps = if elapsed.as_secs_f64() > 0.0 {
                totals.responses_completed as f64 / elapsed.as_secs_f64()
            } else {
                0.0
            };
            let attempted_rps = if elapsed.as_secs_f64() > 0.0 {
                totals.attempted_requests as f64 / elapsed.as_secs_f64()
            } else {
                0.0
            };

            let result = RunResult {
                outcome,
                attempted_requests: totals.attempted_requests,
                responses_received: totals.responses_received,
                responses_completed: totals.responses_completed,
                responses_truncated: totals.responses_truncated,
                response_body_errors: totals.response_body_errors,
                request_timeouts: totals.request_timeouts,
                transport_errors: totals.transport_errors,
                status_2xx: totals.status_2xx,
                status_3xx: totals.status_3xx,
                status_4xx: totals.status_4xx,
                status_5xx: totals.status_5xx,
                status_other: totals.status_other,
                worker_failures,
                cancelled_workers,
                aggregation_saturated,
                elapsed_ms: elapsed.as_millis().min(u128::from(u64::MAX)) as u64,
            };

            info!(
                proxy = %proxy_name,
                run_id = %run_id,
                key_fingerprint = %key_fingerprint,
                concurrent_clients = concurrent_clients,
                outcome = ?result.outcome,
                attempted_requests = result.attempted_requests,
                responses_received = result.responses_received,
                responses_completed = result.responses_completed,
                responses_truncated = result.responses_truncated,
                response_body_errors = result.response_body_errors,
                request_timeouts = result.request_timeouts,
                transport_errors = result.transport_errors,
                status_2xx = result.status_2xx,
                status_3xx = result.status_3xx,
                status_4xx = result.status_4xx,
                status_5xx = result.status_5xx,
                status_other = result.status_other,
                worker_failures = result.worker_failures,
                cancelled_workers = result.cancelled_workers,
                aggregation_saturated = result.aggregation_saturated,
                elapsed_seconds = %format_args!("{:.2}", elapsed.as_secs_f64()),
                completed_requests_per_second = %format_args!("{:.1}", completed_rps),
                attempted_requests_per_second = %format_args!("{:.1}", attempted_rps),
                max_response_body_bytes = max_response_body_bytes,
                "load_testing: load test finished"
            );

            state.end_run(result);
        });

        if is_fanout {
            fanout_ack_result(&run_ack_id)
        } else {
            PluginResult::Continue
        }
    }
}

struct ProcessClientBudget {
    count: u64,
}

struct ReplayRequest {
    url: String,
    method: String,
    headers: Vec<(String, String)>,
    body: Arc<RetainedRequestBody>,
    proxy_hops: Option<u8>,
}

struct RetainedRequestBody {
    bytes: Option<Bytes>,
    reserved_bytes: u64,
}

impl RetainedRequestBody {
    fn try_new(bytes: Option<Bytes>) -> Option<Arc<Self>> {
        let reserved_bytes = bytes.as_ref().map_or(0, |body| body.len() as u64);
        if !try_reserve_process_body_bytes(reserved_bytes) {
            return None;
        }
        Some(Arc::new(Self {
            bytes,
            reserved_bytes,
        }))
    }
}

impl Drop for RetainedRequestBody {
    fn drop(&mut self) {
        PROCESS_RETAINED_BODY_BYTES.fetch_sub(self.reserved_bytes, Ordering::SeqCst);
    }
}

impl ProcessClientBudget {
    fn new(count: u64) -> Self {
        Self { count }
    }
}

impl Drop for ProcessClientBudget {
    fn drop(&mut self) {
        release_process_clients(self.count);
    }
}

fn fanout_ack_result(run_id: &str) -> PluginResult {
    PluginResult::Reject {
        status_code: FANOUT_ACK_STATUS,
        body: String::new(),
        headers: HashMap::from([(HEADER_FANOUT_ACK.to_string(), run_id.to_string())]),
    }
}

fn fanout_auth_refusal_result() -> PluginResult {
    PluginResult::Reject {
        status_code: FANOUT_AUTH_REFUSAL_STATUS,
        body: String::new(),
        headers: HashMap::new(),
    }
}

fn fanout_resource_refusal_result() -> PluginResult {
    PluginResult::Reject {
        status_code: FANOUT_RESOURCE_REFUSAL_STATUS,
        body: String::new(),
        headers: HashMap::new(),
    }
}

fn filter_outbound_headers(
    headers: &HashMap<String, String>,
    peer_trusted: bool,
) -> Vec<(String, String)> {
    // Same canonical secondary-request boundary as primary backend dispatch and
    // request_mirror. Preserve Host for host-based routing on synthetic/fan-out
    // re-entry; drop the reserved load-testing controls from the shared snapshot
    // (fan-out re-attaches the canonical key/marker pair explicitly).
    //
    // `peer_trusted` is the TRIGGERING request's verdict, not the replay's.
    // Synthetic replays are dialed at `127.0.0.1`, which an operator running a
    // local sidecar routinely lists in `FERRUM_TRUSTED_PROXIES`, so every
    // replay re-enters the gateway from a trusted peer. Carrying the original
    // client's `X-Real-IP` into that snapshot would let a trigger-key holder
    // hand `client_ip::resolve_client_ip` an attacker-chosen address on
    // backend-bound traffic and steer `ip_restriction` / `geo_restriction` /
    // IP-keyed rate limits with it (issue #4164).
    let mut snapshot = filter_secondary_request_headers(
        headers,
        SecondaryRequestHostPolicy::Preserve,
        peer_trusted,
        &RESERVED_CONTROL_HEADERS,
    );
    // The shared sanitizer matches exclusions case-insensitively only; also
    // drop the underscore spellings a CGI-style backend folds onto the same
    // control variables, so they are never replayed by any synthetic request.
    snapshot.retain(|(name, _)| !is_reserved_control_header(name));
    snapshot
}

fn record_status(counters: &mut WorkerCounters, status: u16) {
    match status {
        200..=299 => counters.status_2xx = counters.status_2xx.saturating_add(1),
        300..=399 => counters.status_3xx = counters.status_3xx.saturating_add(1),
        400..=499 => counters.status_4xx = counters.status_4xx.saturating_add(1),
        500..=599 => counters.status_5xx = counters.status_5xx.saturating_add(1),
        _ => counters.status_other = counters.status_other.saturating_add(1),
    }
}

/// Build a full URL from a base URL, path, and the original raw query string.
fn build_url(base: &str, path: &str, raw_query: Option<&str>) -> String {
    let query_len = raw_query.map(|q| q.len() + 1).unwrap_or(0);
    let mut url = String::with_capacity(base.len() + path.len() + query_len);
    url.push_str(base);
    url.push_str(path);
    if let Some(query) = raw_query.filter(|q| !q.is_empty()) {
        url.push('?');
        url.push_str(query);
    }
    url
}

fn build_request(
    client: &reqwest::Client,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    proxy_hops: Option<u8>,
) -> Result<reqwest::RequestBuilder, ()> {
    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| ())?;
    let mut req = client.request(method, url);
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_bytes());
    }
    Ok(crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(
        req, proxy_hops,
    ))
}

async fn consume_response_with_cap(resp: reqwest::Response, max_bytes: u64) -> BodyConsumeOutcome {
    let mut stream = resp.bytes_stream();
    let mut consumed: u64 = 0;
    while let Some(chunk_result) = stream.next().await {
        match chunk_result {
            Ok(chunk) => {
                let chunk_len = chunk.len() as u64;
                // Bytes beyond the cap are truncated; exactly-at-cap plus EOF
                // remains a completed response (no unbounded read).
                match consumed.checked_add(chunk_len) {
                    Some(next) if next > max_bytes => return BodyConsumeOutcome::Truncated,
                    Some(next) => consumed = next,
                    None => return BodyConsumeOutcome::Truncated,
                }
            }
            Err(_) => return BodyConsumeOutcome::StreamError,
        }
    }
    BodyConsumeOutcome::Completed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_KEY: &str = "test-load-key-0123456789abcdef!!";

    fn test_config(key: &str) -> Value {
        json!({
            "key": key,
            "concurrent_clients": 1,
            "duration_seconds": 1,
            "gateway_port": 9,
            "request_timeout_ms": 100
        })
    }

    #[test]
    fn replacement_state_shares_only_compatible_policy_and_cancels_on_last_owner() {
        let config = test_config(TEST_KEY);
        let first = LoadTesting::new(&config, PluginHttpClient::default()).expect("first plugin");
        let shared_state = Arc::clone(&first.state);
        let second = LoadTesting::with_shared_state(
            &config,
            PluginHttpClient::default(),
            Arc::clone(&shared_state),
        )
        .expect("compatible replacement");
        assert!(Arc::ptr_eq(&shared_state, &second.state));
        assert_eq!(shared_state.live_owners.load(Ordering::SeqCst), 2);

        let shared_token = shared_state.begin_run().expect("first admission");
        assert!(shared_state.begin_run().is_none());
        drop(first);
        assert!(!shared_token.is_cancelled());
        drop(second);
        assert!(shared_token.is_cancelled());
        shared_state.end_run(RunResult::default());

        let original = LoadTesting::new(&config, PluginHttpClient::default()).expect("original");
        let original_state = Arc::clone(&original.state);
        let original_token = original_state.begin_run().expect("original admission");
        let replacement = LoadTesting::with_shared_state(
            &test_config("replacement-load-key-0123456789abc!"),
            PluginHttpClient::default(),
            Arc::clone(&original_state),
        )
        .expect("incompatible replacement");
        assert!(!Arc::ptr_eq(&original_state, &replacement.state));
        drop(original);
        assert!(original_token.is_cancelled());
        assert!(!replacement.state.run_cancel.lock().unwrap().is_cancelled());
    }

    #[test]
    fn worker_error_backoff_is_bounded_and_exponential() {
        let mut backoff = Duration::ZERO;
        for expected_ms in [10, 20, 40, 80, 160, 250, 250] {
            backoff = next_worker_error_backoff(backoff);
            assert_eq!(backoff, Duration::from_millis(expected_ms));
        }
    }

    #[tokio::test]
    async fn worker_completion_counts_cooperative_cancel_join_cancel_and_join_failure() {
        let mut totals = WorkerCounters::default();
        let mut failures = 0;
        let mut cancelled = 0;
        let mut saturated = false;

        record_worker_completion(
            Ok(WorkerResult {
                counters: WorkerCounters::default(),
                cancelled: true,
            }),
            &mut totals,
            &mut failures,
            &mut cancelled,
            &mut saturated,
        );

        let cancelled_task = tokio::spawn(std::future::pending::<WorkerResult>());
        cancelled_task.abort();
        record_worker_completion(
            cancelled_task.await,
            &mut totals,
            &mut failures,
            &mut cancelled,
            &mut saturated,
        );

        let failed_task = tokio::spawn(async {
            panic!("intentional worker failure classification test");
            #[allow(unreachable_code)]
            WorkerResult {
                counters: WorkerCounters::default(),
                cancelled: false,
            }
        });
        record_worker_completion(
            failed_task.await,
            &mut totals,
            &mut failures,
            &mut cancelled,
            &mut saturated,
        );

        assert_eq!(cancelled, 2);
        assert_eq!(failures, 1);
        assert!(!saturated);
    }
}
