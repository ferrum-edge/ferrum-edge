use crate::fips::approved::Sha256;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::fips::backend::rand::{SecureRandom, SystemRandom};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use base64::Engine;
use dashmap::DashMap;
use jsonwebtoken::{Algorithm, EncodingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::watch;
use tracing::{info, warn};
use url::{Host, Url};

use crate::consumer_index::ConsumerIndex;

use super::utils::PluginHttpClient;
use super::utils::auth_attempt::AuthenticationAttempt;
use super::utils::auth_flow::{
    NumericDateBound, OIDC_AUTHENTICATION_CHALLENGE, OIDC_INVALID_SESSION_CHALLENGE, VerifyOutcome,
    auth_rejection, authentication_attempt_can_commit, commit_authentication_attempt,
    constant_time_eq, credential_deadline_from_unix_seconds, external_identity_realm_authority,
    nonblank_identity, numeric_date_seconds,
};
use super::utils::claim_header_fanout::{
    ClaimHeaderDestinations, ClaimHeaderMapping, apply_claim_headers_from_context,
    emit_claim_headers_to_attempt, parse_claim_headers, sanitize_claim_header_destinations,
};
use super::utils::claim_resolver::{extract_claim_string, extract_claim_string_exact};
use super::utils::jwks_cache::{
    JwksRefreshRequirement, LateActiveRequirement, clear_late_active_requirement,
    get_or_create_jwks_store, publish_late_active_requirement,
};
use super::utils::jwks_store::{
    DEFAULT_JWKS_MAX_STALE_SECONDS, JwksKeyStore, canonical_managed_jwks_source,
    check_managed_jwks_source, is_managed_jwks_source,
};
use super::utils::jwt_verifier::{JwtVerifyParams, verify_jwt_with_jwks};
use super::utils::log_helpers::redacted_endpoint_url_str;
use super::utils::oauth_client_auth::{self, PrivateKeyDecodeError};
use super::utils::query::query_has_repeated_credential_param;
use super::utils::response_body::read_response_body_bounded;
use super::utils::scope_role_check::{self, ScopeRoleRequirements};
use super::utils::session_cookie::{
    contains_unresolved_env_placeholder, reject_published_session_secret,
};
use super::utils::socket_host::is_loopback_ip_literal_host;
use super::{PluginResult, RequestContext};

const CLAIM_HEADER_METADATA_PREFIX: &str = "oidc_rp.claim_header.";
const DEFAULT_JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(900);
const DEFAULT_ID_TOKEN_CLOCK_SKEW_SECS: u64 = 60;
const DEFAULT_SESSION_TTL_SECS: u64 = 3600;
const DEFAULT_SESSION_IDLE_TTL_SECS: u64 = 1800;
const DEFAULT_SESSION_MAX_COOKIE_BYTES: u64 = 8000;
/// Smallest usable `session.max_cookie_bytes`.
///
/// Every sealed pending authorization flow carries a 43-character context id, a
/// 43-character `state`, an 86-character PKCE verifier, a 43-character nonce,
/// and an expiry, so its encoded size has a hard floor near 500 bytes before a
/// single byte of original URL. A smaller cap admits a fail-closed
/// authentication plugin whose browser challenge can never seal even that
/// minimum: every login answers 503 instead of the configuration being refused
/// (issue #5029).
const MIN_SESSION_MAX_COOKIE_BYTES: u64 = 1024;
/// Upper bound on a sealed session or pending-flow value accepted on *read*:
/// the largest `session.max_cookie_bytes` admission allows. The configured cap
/// governs only what this generation issues, so lowering it on a reload keeps
/// every value an earlier generation issued readable.
const MAX_SESSION_COOKIE_READ_BYTES: usize = DEFAULT_SESSION_MAX_COOKIE_BYTES as usize;
/// Largest complete session `Set-Cookie` line — `name=value` plus every
/// attribute — the plugin emits.
///
/// Browsers discard, without any server-visible signal, a cookie whose
/// name+value exceeds 4096 bytes (Chromium also bounds each attribute), and
/// RFC 6265 §6.1 only promises 4096 bytes per cookie. `session.max_cookie_bytes`
/// bounds the whole sealed session value; a value that does not fit one line of
/// this size is split across `<name>.0` … `<name>.N` chunk cookies so every
/// individual cookie stays storable (SOL-4 / MUSE-1).
const MAX_BROWSER_COOKIE_LINE_BYTES: usize = 4000;
/// Upper bound on the chunk cookies one sealed session is split across. Kept to
/// one decimal digit so the chunk index and the count prefix have fixed width.
const MAX_SESSION_COOKIE_CHUNKS: usize = 9;
/// Smallest per-chunk value budget the configured cookie name and attributes
/// may leave inside `MAX_BROWSER_COOKIE_LINE_BYTES`.
const MIN_SESSION_COOKIE_CHUNK_VALUE_BYTES: usize = 1024;
/// Width reserved in every session cookie line for the per-seal `Max-Age`
/// attribute: the digits of `MAX_SESSION_TTL_SECS`.
const SESSION_COOKIE_MAX_AGE_ATTR_BYTES: usize = "; Max-Age=31536000".len();
/// Width of a chunk cookie's name suffix (`.0` … `.8`) plus its `=`.
const SESSION_COOKIE_CHUNK_SUFFIX_BYTES: usize = ".0=".len();
/// Width of the `<count>.` prefix carried by chunk `0`.
const SESSION_COOKIE_CHUNK_COUNT_PREFIX_BYTES: usize = "2.".len();
/// Carries the session's current access token from `authenticate` to
/// `before_proxy` when `providers[].forward_access_token` is enabled. The key
/// contains "authorization" and "bearer", so transaction-log metadata
/// redaction masks its value.
const UPSTREAM_ACCESS_TOKEN_METADATA_KEY: &str = "oidc_rp.upstream_bearer_authorization";
/// Authorization-request parameters the plugin owns. A static
/// `providers[].authorization_params` entry may not replace any of them:
/// overriding these would break PKCE, state/nonce binding, the registered
/// redirect, the query response mode the callback reads, or `max_age_secs`.
const RESERVED_AUTHORIZATION_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "max_age",
    "response_mode",
    "request",
    "request_uri",
];
/// Upper bound on static `providers[].authorization_params` entries.
const MAX_AUTHORIZATION_PARAMS: usize = 16;
/// Upper bound on one static authorization parameter name or value, in bytes.
const MAX_AUTHORIZATION_PARAM_BYTES: usize = 512;
const STATE_CACHE_FULL_ERROR: &str = r#"{"error":"OIDC state cache full"}"#;
const DEFAULT_STATE_TTL_SECS: u64 = 600;
const DEFAULT_STATE_CACHE_MAX_ENTRIES: usize = 10_000;
const DEFAULT_STATE_CACHE_MAX_ENTRIES_PER_SOURCE: usize = 32;
const DEFAULT_REFRESH_SKEW_SECS: u64 = 30;
const DEFAULT_CHALLENGE_HTML_STATUS: u64 = 302;
const DEFAULT_CHALLENGE_API_STATUS: u64 = 401;
const MAX_STATE_TTL_SECS: u64 = 3600;
/// Upper bound on every configured session lifetime (`session.ttl_secs`,
/// `session.idle_ttl_secs`) and on a provider-supplied `expires_in`, in
/// seconds (365 days).
///
/// The request path adds these to a Unix timestamp. Without a finite bound an
/// operator-supplied `u64` near `i64::MAX` (or a hostile provider `expires_in`)
/// makes ordinary authenticated requests overflow that addition, and larger
/// unsigned values wrap at the `i64` cast (issue #5028). No real deployment
/// needs a longer gateway session than a year.
const MAX_SESSION_TTL_SECS: u64 = 365 * 24 * 60 * 60;
/// Upper bound on `provider[0].id_token_clock_skew_secs`, in seconds (1 hour).
/// The value is leeway added to every claims-expiry comparison; anything larger
/// is a broken clock, not a tolerance.
const MAX_ID_TOKEN_CLOCK_SKEW_SECS: u64 = 3600;
const STATE_EXPIRY_BUCKET_SECS: u64 = 1;
const SESSION_PAYLOAD_VERSION: u8 = 2;
/// Version of the normalized configuration the session/pending-flow AEAD
/// context is derived from. Version 3 binds only fields that change what a
/// sealed session asserts; presentation and admission knobs no longer
/// invalidate every outstanding session (MUSE-5).
const SESSION_CONTEXT_SEED_VERSION: u8 = 3;
const PENDING_FLOW_PAYLOAD_VERSION: u8 = 1;
const MAX_PENDING_FLOW_ORIGINAL_URL_BYTES: usize = 2048;
const MAX_PENDING_CORRELATION_COOKIES: usize = 2;
const MAX_TOKEN_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_USERINFO_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_DISCOVERY_RESPONSE_BYTES: usize = 256 * 1024;
const CONFIG_FIELDS: &[&str] = &["providers", "session", "behavior"];
const PROVIDER_FIELDS: &[&str] = &[
    "issuer",
    "discovery_url",
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "jwks_uri",
    "jwks_source",
    "end_session_endpoint",
    "client_id",
    "client_auth",
    "redirect_uri",
    "callback_path",
    "logout_path",
    "post_logout_redirect_uri",
    "scopes",
    "audiences",
    "required_scopes",
    "required_roles",
    "scope_claim",
    "role_claim",
    "consumer_identity_claim",
    "consumer_header_claim",
    "claim_headers",
    "id_token_clock_skew_secs",
    "authorization_params",
    "max_age_secs",
    "forward_access_token",
];
const CLIENT_AUTH_FIELDS: &[&str] = &[
    "method",
    "client_secret",
    "private_key_pem",
    "private_key_jwt_alg",
    "private_key_jwt_kid",
];
const SESSION_FIELDS: &[&str] = &[
    "encryption_secret",
    "encryption_secret_previous",
    "cookie_name",
    "store",
    "ttl_secs",
    "idle_ttl_secs",
    "max_cookie_bytes",
    "secure",
    "http_only",
    "same_site",
    "domain",
    "path",
    "hide_session_cookie",
];
const BEHAVIOR_FIELDS: &[&str] = &[
    "state_ttl_secs",
    "state_cache_max_entries",
    "state_cache_max_entries_per_source",
    "post_login_redirect_param",
    "trusted_redirect_hosts",
    "refresh_skew_secs",
    "challenge_html_status",
    "challenge_api_status",
    "html_accept_substrings",
    "rp_initiated_logout",
    "post_login_default_path",
];
/// Carries a committed rolling-session cookie from `authenticate` to
/// `after_proxy`, which appends it as `Set-Cookie` on the proxied response. The
/// key contains "cookie" so transaction-log metadata redaction masks its value.
const SESSION_SET_COOKIE_METADATA_KEY: &str = "oidc_rp.session_set_cookie";
/// On refresh failure, defer the next attempt by this many seconds so a flaky
/// token endpoint is not retried on every request until the session reaches its
/// ttl/idle bound.
const REFRESH_RETRY_BACKOFF_SECS: i64 = 30;
/// How long a completed refresh transition stays addressable by the refresh
/// token it spent. A request that decrypted the pre-rotation cookie before the
/// winner finished (or a browser tab that still carries it) adopts the
/// published outcome instead of re-submitting a token the provider has already
/// consumed. An `invalid_grant` record doubles as this instance's cookie-less
/// retry backoff. Kept shorter than `REFRESH_RETRY_BACKOFF_SECS` (the floor of
/// every scheduled `refresh_after`) so a provider that does not rotate refresh
/// tokens never has its next due refresh adopt its own previous record.
const REFRESH_FLIGHT_RETENTION: Duration = Duration::from_secs(25);
/// Upper bound on retained refresh transitions per plugin instance. Live
/// flights are bounded by the concurrency of refresh-due requests; completed
/// records beyond this cap evict oldest-first.
const MAX_RETAINED_REFRESH_FLIGHTS: usize = 4096;
/// Bound on a coalesced follower's wait for the leader's published outcome.
/// The leader's token-endpoint call has its own 10s timeout; a follower that
/// outlives this bound serves without a session update rather than issuing a
/// duplicate grant.
const REFRESH_FLIGHT_FOLLOWER_WAIT: Duration = Duration::from_secs(30);
/// Re-election attempts when a leader is cancelled before publishing.
const REFRESH_FLIGHT_MAX_ELECTIONS: usize = 4;

pub struct OidcRelyingParty {
    provider: Arc<ProviderRuntime>,
    session: Arc<SessionRuntime>,
    behavior: Arc<BehaviorConfig>,
    discovery_task: Option<tokio::task::JoinHandle<()>>,
    /// Set by `commit_background_tasks` once this generation is published.
    /// Discovery resolving before that must not reach readiness or metrics.
    jwks_committed: Arc<AtomicBool>,
    /// Cleared under `jwks_publication_gate` before retirement. A discovery
    /// task that finishes after cancellation must not publish a store or active
    /// requirement for a generation that has already been dropped.
    jwks_owner_live: Arc<AtomicBool>,
    /// This generation's contribution to the shared-cache active set for an
    /// asynchronously discovered JWKS endpoint. Shared with the discovery
    /// task, but always cleared by `Drop` so an aborted task cannot keep a
    /// retired generation's store visible.
    jwks_late_active: Arc<Mutex<Option<LateActiveRequirement>>>,
    /// Serializes commit against a concurrently publishing discovery task so
    /// exactly one of the two registers the contribution.
    jwks_publication_gate: Arc<Mutex<()>>,
}

/// Fixed shared-store requirement contributed by every `oidc_relying_party`
/// consumer of a discovered or configured JWKS endpoint.
///
/// The unknown-`kid` on-demand refetch is inherited from the shared store at
/// its default cooldown: this plugin has no knob of its own, and when it shares
/// an endpoint with a `jwks_auth` provider the shared store honours the
/// strictest cooldown among the active consumers.
fn oidc_jwks_requirement() -> JwksRefreshRequirement {
    JwksRefreshRequirement::new(
        DEFAULT_JWKS_REFRESH_INTERVAL,
        Duration::from_secs(DEFAULT_JWKS_MAX_STALE_SECONDS),
    )
}

struct ProviderRuntime {
    issuer: String,
    /// Verifying-authority digest (the configured issuer and the claim the
    /// identity is read from) committed with every external principal this
    /// provider vouches for.
    identity_realm_authority: [u8; 32],
    discovery: Arc<ArcSwap<Option<DiscoveryDoc>>>,
    jwks_store: Arc<ArcSwap<Option<Arc<JwksKeyStore>>>>,
    client_id: String,
    client_auth: OidcClientAuth,
    scopes: Vec<String>,
    audiences: Vec<String>,
    redirect_uri: String,
    redirect_cookie_host: CorrelationCookieHost,
    callback_path: String,
    logout_path: String,
    post_logout_redirect_uri: Option<String>,
    consumer_identity_claim: String,
    consumer_header_claim: String,
    claim_headers: Vec<ClaimHeaderMapping>,
    /// Gateway-owned `claim_headers` destination set for this provider,
    /// precomputed for the `before_proxy` sanitize step.
    claim_header_destinations: ClaimHeaderDestinations,
    required_scopes: Vec<String>,
    required_roles: Vec<String>,
    scope_claim: String,
    role_claim: String,
    id_token_clock_skew: Duration,
    /// Static extra authorization-request parameters (`prompt`,
    /// `acr_values`, `login_hint`, …), appended after the plugin-owned ones.
    authorization_params: Vec<(String, String)>,
    /// OIDC Core §3.1.2.1 `max_age`: when set, the authorization request
    /// carries it, the callback requires an ID token `auth_time` inside it,
    /// and a session whose authentication is older re-challenges.
    max_age_secs: Option<u64>,
    /// Relay the session's current access token to the backend as
    /// `Authorization: Bearer`, replacing any client-supplied value.
    forward_access_token: bool,
    http_client: PluginHttpClient,
    warmup_hostnames: Vec<String>,
}

/// Canonical host identity used for the host-only correlation cookie.
///
/// Cookies are not scoped by port, while DNS host matching is
/// case-insensitive and IP literals can have multiple equivalent spellings.
#[derive(Clone, Debug, Eq, PartialEq)]
enum CorrelationCookieHost {
    Domain(String),
    Ip(IpAddr),
}

#[derive(Clone)]
struct DiscoveryDoc {
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: Option<String>,
    jwks_uri: String,
    end_session_endpoint: Option<String>,
    revocation_endpoint: Option<String>,
}

struct SessionRuntime {
    codec: super::utils::session_cookie::SessionCookieCodec,
    /// Seals short-lived pending authorization-code flows into the host-only
    /// correlation cookie. Uses the same encryption secret(s) as sessions, but a
    /// distinct AAD so session cookies cannot be reused as pending-flow state.
    pending_codec: super::utils::session_cookie::SessionCookieCodec,
    cookie_name: String,
    cookie_attrs: String,
    context_id: String,
    correlation_cookie_name_prefix: String,
    correlation_cookie_attrs: String,
    /// Remove this plugin's own cookies from the `Cookie` header forwarded to
    /// the selected backend. On by default: the sealed session cookie is a
    /// complete, replayable gateway credential, and the upstream already
    /// receives the verified identity and claim headers.
    hide_session_cookie: bool,
    max_cookie_bytes: usize,
    /// Largest sealed-value slice one session chunk cookie may carry so its
    /// complete `Set-Cookie` line stays within `MAX_BROWSER_COOKIE_LINE_BYTES`.
    chunk_value_bytes: usize,
    ttl: Duration,
    idle_ttl: Duration,
    state_cache: Arc<StateCache>,
    /// Single-flight refresh transitions keyed by spent refresh-token digest.
    /// Instance-local, like `state_cache`: a plugin-cache rebuild starts a new
    /// map, and other replicas cannot see it (see the multi-replica notes on
    /// `maybe_refresh_session`).
    refresh_flights: RefreshFlightMap,
}

struct BehaviorConfig {
    challenge_html_status: u16,
    challenge_api_status: u16,
    html_accept_substrings: Vec<String>,
    state_ttl: Duration,
    refresh_skew: Duration,
    rp_initiated_logout: bool,
    post_login_redirect_param: Option<String>,
    post_login_default_path: String,
    trusted_redirect_hosts: Vec<String>,
}

enum OidcClientAuth {
    Basic {
        client_secret: SecretString,
    },
    Post {
        client_secret: SecretString,
    },
    PrivateKeyJwt {
        encoding_key: EncodingKey,
        alg: Algorithm,
        kid: Option<String>,
    },
    None,
}

#[derive(Clone)]
struct SecretString(String);

impl SecretString {
    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Per-instance admission/replay stub for a pending browser login.
///
/// PKCE verifier, nonce, and original redirect live only in the AEAD-sealed
/// correlation cookie so a callback can complete on any replica that shares the
/// plugin configuration and encryption secrets. This cache bounds login starts
/// on the issuing instance and provides best-effort same-instance one-time use;
/// it must never be required for a valid cross-replica callback.
#[derive(Clone)]
struct FlowState {
    sealed_binding_hash: [u8; 32],
    source_ip: String,
    expires_at: Instant,
}

struct StateCache {
    entries: DashMap<String, FlowState>,
    /// Sealed-only login starts admitted while `entries` is full. They carry no
    /// replay protection (the sealed cookie and the provider's one-time code
    /// still do), but each one stays charged to its source until it expires or
    /// its callback arrives, so the per-source cap holds even when the replay
    /// cache is saturated (MUSE-2). Bounded by `max_entries`.
    overflow: DashMap<String, FlowState>,
    active_overflow: AtomicUsize,
    /// States already accepted for callback processing on this instance. This
    /// is a bounded, best-effort local replay aid; the provider's one-time
    /// authorization code remains the cross-replica replay authority.
    spent: DashMap<String, Instant>,
    expiry_buckets: DashMap<u64, Arc<DashMap<String, ()>>>,
    per_source_entries: DashMap<String, usize>,
    active_entries: AtomicUsize,
    active_spent: AtomicUsize,
    last_evicted_bucket: AtomicU64,
    origin: Instant,
    max_entries: usize,
    max_entries_per_source: usize,
    shard_amount: usize,
    ttl: Duration,
}

/// Stateless pending authorization-code flow sealed into the correlation cookie.
#[derive(Clone, Serialize, Deserialize)]
struct PendingFlowPayload {
    version: u8,
    context_id: String,
    state: String,
    code_verifier: String,
    nonce: String,
    original_url: String,
    expires_at_unix: i64,
}

struct CreatedFlow {
    state: String,
    code_verifier: String,
    nonce: String,
    sealed_cookie: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct SessionPayload {
    version: u8,
    context_id: String,
    sub: String,
    id_token_b64: String,
    access_token_b64: String,
    refresh_token_b64: Option<String>,
    expires_at_unix: i64,
    claims_expires_at_unix: i64,
    refresh_after_unix: i64,
    issued_at_unix: i64,
    last_touch_unix: i64,
    nonce: String,
    claims: Value,
    /// The login's ID token `auth_time`, kept across refreshes (a refresh never
    /// re-authenticates the user). Present only when the callback had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_time_unix: Option<i64>,
}

/// The configuration a sealed session or pending flow is cryptographically
/// bound to.
///
/// Only fields that change what a sealed value *means* belong here: who issued
/// it and through which endpoints, which client it was minted for, which
/// claims grant identity, scopes, roles, and headers, and the cookie scope and
/// lifetimes it was issued under. Presentation and admission knobs (challenge
/// statuses, the redirect allowlist, pending-flow cache sizes, logout
/// behavior, `max_cookie_bytes`) are deliberately absent: changing one of them
/// must not log every user out (MUSE-5).
#[derive(Serialize)]
struct NormalizedSessionContextSeed {
    version: u8,
    provider: NormalizedProviderContext,
    session: NormalizedSessionContext,
}

#[derive(Serialize)]
struct NormalizedProviderContext {
    issuer: String,
    discovery_url: Option<String>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    userinfo_endpoint: Option<String>,
    jwks_uri: Option<String>,
    /// Omitted when unset so every existing session context seed (and the
    /// sessions sealed under it) is unchanged by the field's existence.
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks_source: Option<String>,
    end_session_endpoint: Option<String>,
    client_id: String,
    client_auth: NormalizedClientAuthContext,
    redirect_uri: String,
    callback_path: String,
    scopes: Vec<String>,
    audiences: Vec<String>,
    required_scopes: Vec<String>,
    required_roles: Vec<String>,
    scope_claim: String,
    role_claim: String,
    consumer_identity_claim: String,
    consumer_header_claim: String,
    claim_headers: Vec<NormalizedClaimHeaderContext>,
    id_token_clock_skew_secs: u64,
}

#[derive(Serialize)]
struct NormalizedClientAuthContext {
    method: String,
    private_key_jwt_alg: Option<String>,
    private_key_jwt_kid: Option<String>,
}

#[derive(Serialize)]
struct NormalizedClaimHeaderContext {
    claim_path: String,
    metadata_key: String,
}

#[derive(Serialize)]
struct NormalizedSessionContext {
    store: String,
    ttl_secs: u64,
    idle_ttl_secs: u64,
    secure: bool,
    http_only: bool,
    same_site: String,
    domain: Option<String>,
    path: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    id_token: String,
    token_type: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
}

/// Token endpoint response for `grant_type=refresh_token`. Unlike the
/// authorization-code response, the `id_token` is optional (OIDC Core 12.2: a
/// provider MAY omit it) and a rotated `refresh_token` MAY be returned.
#[derive(Deserialize)]
struct RefreshTokenResponse {
    access_token: String,
    #[serde(default)]
    id_token: Option<String>,
    token_type: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
}

/// Result of a `maybe_refresh_session` attempt. `mutated` drives cookie re-sealing;
/// `refreshed` is true only when the token endpoint returned and we validated a
/// fresh ID token, so the freshness gate can tell fresh claims apart from access
/// token rotation, a deferred failure, or the no-refresh-token / not-yet-due
/// cases (all of which leave claims stale).
#[derive(Clone, Copy)]
struct RefreshOutcome {
    mutated: bool,
    refreshed: bool,
    /// The refresh token this request carried is spent, or its transition
    /// outcome is unknown, so nothing about this session may be re-sealed into
    /// a `Set-Cookie` — not even an idle slide or a claims-expiry backfill.
    ///
    /// The cookie store has no shared server-side session: another replica (or
    /// another instance's flight) may already have rotated this generation and
    /// handed the browser the new cookie. Emitting the unchanged payload would
    /// overwrite that rotated cookie with the credential the provider has
    /// already consumed (issue #5025).
    must_not_reseal: bool,
}

impl RefreshOutcome {
    const UNCHANGED: Self = Self {
        mutated: false,
        refreshed: false,
        must_not_reseal: false,
    };
    /// The transition either proved this refresh token spent or left its
    /// outcome indeterminate. Same shape as `UNCHANGED`, but the request must
    /// not publish a session cookie at all.
    const SPENT_OR_UNKNOWN: Self = Self {
        mutated: false,
        refreshed: false,
        must_not_reseal: true,
    };
}

/// Why a `grant_type=refresh_token` attempt did not rotate the session.
enum RefreshFailure {
    /// RFC 6749 §5.2 `invalid_grant`: the provider rejected the refresh token
    /// itself (spent by an earlier rotation, revoked, or expired). Re-submitting
    /// it can never succeed, and re-sealing it may overwrite a rotated cookie.
    InvalidGrant,
    /// The token endpoint answered the grant with a 2xx, but the response could
    /// not be adopted: an unreadable or malformed body, a non-bearer token
    /// type, or a refreshed ID token / UserInfo result that failed validation
    /// (for example an ID token signed by a key the JWKS store has not
    /// published yet). The provider has already consumed — and with rotation,
    /// replaced — the submitted refresh token, so it must never be republished
    /// or resubmitted as live (SOL-3, RFC 9700 §4.14.2).
    Consumed(String),
    /// Any failure before the provider accepted the grant (transport error,
    /// non-2xx without `invalid_grant`). The token is not known to be spent, so
    /// the retry is deferred by `REFRESH_RETRY_BACKOFF_SECS`.
    Other(String),
}

impl From<String> for RefreshFailure {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

/// RFC 6749 §5.2 token error envelope. Only `error` is read;
/// `error_description` / `error_uri` are ignored and never logged.
#[derive(Deserialize)]
struct TokenErrorResponse {
    #[serde(default)]
    error: String,
}

/// Outcome of one refresh transition, published to every request that carries
/// the refresh token the transition spent.
enum RefreshFlightResult {
    /// The grant moved the session to a new credential state that every
    /// request carrying the spent token must adopt: either a validated
    /// rotation, or (after a consumed-but-unadoptable grant) the same session
    /// with its refresh token dropped. `sealed` is the codec-sealed payload
    /// (ciphertext, never the raw tokens) that followers open and adopt.
    Rotated {
        sealed: String,
        claims_refreshed: bool,
    },
    /// The refresh token is spent or otherwise unusable. Nothing may be
    /// re-sealed from it: the browser keeps whatever cookie it holds, which is
    /// the rotated session whenever a winner exists anywhere in the fleet.
    SpentCredential,
    /// A transient failure. The token is still the live credential, so a
    /// backoff re-seal of the unchanged payload is safe.
    Deferred,
}

struct RefreshFlightRecord {
    completed_at: Instant,
    result: RefreshFlightResult,
}

type RefreshFlightValue = Option<Arc<RefreshFlightRecord>>;

struct RefreshFlightSlot {
    rx: watch::Receiver<RefreshFlightValue>,
}

enum RefreshFlightRole {
    /// First request for this token generation: owns the sender and the slot.
    Leader {
        tx: watch::Sender<RefreshFlightValue>,
        slot: Arc<RefreshFlightSlot>,
    },
    /// A later request that found the transition in flight: awaits the leader.
    Follower(watch::Receiver<RefreshFlightValue>),
    /// The transition already completed within `REFRESH_FLIGHT_RETENTION`.
    Completed(Arc<RefreshFlightRecord>),
}

enum RefreshFlightWait {
    Published(Arc<RefreshFlightRecord>),
    /// The leader dropped its sender without publishing (cancelled request).
    LeaderGone,
    TimedOut,
}

/// Completed slots by completion time, then flight key.
type CompletedRefreshFlights = BTreeMap<(Instant, [u8; 32]), Arc<RefreshFlightSlot>>;

/// Per-instance single-flight registry for refresh-token grants.
///
/// Reached only on the refresh-due branch, so its cost never lands on requests
/// whose cookie is not due. Keys are SHA-256 digests of the refresh token, so
/// the map holds no raw credential; values are `watch` channels so followers
/// wait without any lock, and a completed record stays readable after the
/// leader's sender is dropped.
struct RefreshFlightMap {
    flights: DashMap<[u8; 32], Arc<RefreshFlightSlot>>,
    /// Completed slots, oldest completion first, so making room never walks
    /// `flights`. A record becomes visible and enters this index under one hold
    /// of the lock, so no eviction pass can find the cap reached by a record it
    /// cannot see. An entry only names an eviction candidate: a record is never
    /// served from here, and a slot leaves `flights` only while it is still the
    /// one the entry holds.
    ///
    /// Lock order: this lock, then a `flights` shard. Never take this lock while
    /// holding a shard guard.
    completed: Mutex<CompletedRefreshFlights>,
    /// How long a completed record stays adoptable (`REFRESH_FLIGHT_RETENTION`).
    retention: Duration,
    /// Retained-flight cap (`MAX_RETAINED_REFRESH_FLIGHTS`).
    max_retained: usize,
}

impl RefreshFlightMap {
    fn new(shard_amount: usize) -> Self {
        Self::with_limits(
            shard_amount,
            REFRESH_FLIGHT_RETENTION,
            MAX_RETAINED_REFRESH_FLIGHTS,
        )
    }

    /// Construct with explicit limits. Production always goes through `new`;
    /// the refresh-flight test seams shrink the limits so eviction and expiry
    /// are reachable without thousands of flights or a 25-second wait.
    #[doc(hidden)]
    fn with_limits(shard_amount: usize, retention: Duration, max_retained: usize) -> Self {
        Self {
            flights: DashMap::with_shard_amount(shard_amount),
            completed: Mutex::new(BTreeMap::new()),
            retention,
            max_retained,
        }
    }

    fn join(&self, key: [u8; 32]) -> RefreshFlightRole {
        // Make room only when this key needs a slot of its own. A key that is
        // already present adopts its live flight or its completed record, and
        // evicting on its behalf could remove that very record — the oldest
        // completed one — and turn the adopter into a second leader that
        // re-submits the token inside the retention window.
        if !self.flights.contains_key(&key) && self.flights.len() >= self.max_retained {
            self.evict_completed();
        }
        let (role, replaced) = match self.flights.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(mut occupied) => {
                // Clone out of the `watch` borrow before touching the entry so
                // no guard is alive across the replacement below.
                let latest = occupied.get().rx.borrow().clone();
                match latest {
                    None => (RefreshFlightRole::Follower(occupied.get().rx.clone()), None),
                    Some(record) if record.completed_at.elapsed() < self.retention => {
                        (RefreshFlightRole::Completed(record), None)
                    }
                    Some(record) => {
                        let (tx, rx) = watch::channel::<RefreshFlightValue>(None);
                        let slot = Arc::new(RefreshFlightSlot { rx });
                        occupied.insert(Arc::clone(&slot));
                        (
                            RefreshFlightRole::Leader { tx, slot },
                            Some(record.completed_at),
                        )
                    }
                }
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                let (tx, rx) = watch::channel::<RefreshFlightValue>(None);
                let slot = Arc::new(RefreshFlightSlot { rx });
                vacant.insert(Arc::clone(&slot));
                (RefreshFlightRole::Leader { tx, slot }, None)
            }
        };
        // The shard guard is gone, as the lock order of `completed` requires.
        // Until this removal the entry is only stale: eviction compares slots.
        if let Some(completed_at) = replaced {
            self.completed_index().remove(&(completed_at, key));
        }
        role
    }

    fn completed_index(&self) -> std::sync::MutexGuard<'_, CompletedRefreshFlights> {
        self.completed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Publish a leader's outcome to its followers and make the slot an
    /// eviction candidate, as one step under the index lock.
    fn publish(
        &self,
        key: [u8; 32],
        slot: &Arc<RefreshFlightSlot>,
        tx: &watch::Sender<RefreshFlightValue>,
        record: RefreshFlightRecord,
    ) {
        let mut completed = self.completed_index();
        let completed_at = record.completed_at;
        let _ = tx.send(Some(Arc::new(record)));
        completed.insert((completed_at, key), Arc::clone(slot));
    }

    /// Drop expired completed records, then the oldest completed record if the
    /// cap is still reached. Live flights are never evicted: removing one would
    /// let a second leader submit the same token. Returns how many completed
    /// records it examined.
    fn evict_completed(&self) -> usize {
        // Held for the whole pass, so a concurrent pass sees either none or all
        // of this one's removals when it decides on an unexpired record.
        let mut completed = self.completed_index();
        let now = Instant::now();
        let mut examined = 0usize;
        let mut cap_reached = false;
        while let Some(oldest) = completed.first_entry() {
            examined += 1;
            let (completed_at, _) = *oldest.key();
            let expired = now.saturating_duration_since(completed_at) >= self.retention;
            if !expired && !cap_reached {
                // Every expired record is gone. `len` locks each shard, so it
                // is read here once and not per record.
                if self.flights.len() < self.max_retained {
                    break;
                }
                cap_reached = true;
            }
            let ((_, key), slot) = oldest.remove_entry();
            // A replaced slot belongs to a newer flight, which stays.
            let removed = self
                .flights
                .remove_if(&key, |_, existing| Arc::ptr_eq(existing, &slot))
                .is_some();
            if removed && !expired {
                break;
            }
        }
        examined
    }
}

/// Cancellation-safe ownership of a leader's slot. Dropping without `retain`
/// (the leader was cancelled before publishing) frees the entry so followers
/// re-elect exactly one replacement; a published leader sets `retain` so the
/// completed record stays addressable for `REFRESH_FLIGHT_RETENTION`.
/// `ptr_eq` ensures only our own slot is touched, never a newer leader's.
///
/// Re-election is only safe while the grant may not have reached the
/// provider. Once the token endpoint answered `2xx`, `consumed_fallback` holds
/// the state every holder of the spent token must adopt; a leader cancelled
/// after that point (a client disconnect or gRPC deadline while the body,
/// JWKS, or UserInfo is still being awaited) publishes it as a completed record
/// instead of freeing the slot, so no follower can become a new leader and
/// resubmit the consumed refresh token (PR6833-SOL-1).
struct RefreshFlightCleanup<'a> {
    map: &'a RefreshFlightMap,
    key: [u8; 32],
    slot: Arc<RefreshFlightSlot>,
    retain: bool,
    consumed_fallback: Option<RefreshFlightResult>,
}

impl Drop for RefreshFlightCleanup<'_> {
    fn drop(&mut self) {
        if self.retain {
            return;
        }
        if let Some(result) = self.consumed_fallback.take() {
            // The leader's sender is gone, so publish through a fresh,
            // already-completed slot. Followers waiting on the old one see
            // `LeaderGone`, re-join, and adopt this record.
            let completed_at = Instant::now();
            let (_completed_tx, rx) =
                watch::channel::<RefreshFlightValue>(Some(Arc::new(RefreshFlightRecord {
                    completed_at,
                    result,
                })));
            let replacement = Arc::new(RefreshFlightSlot { rx });
            let mut completed = self.map.completed_index();
            if let Some(mut entry) = self.map.flights.get_mut(&self.key)
                && Arc::ptr_eq(entry.value(), &self.slot)
            {
                *entry.value_mut() = Arc::clone(&replacement);
                completed.insert((completed_at, self.key), replacement);
            }
            return;
        }
        self.map
            .flights
            .remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.slot));
    }
}

/// Wait for the leader's published record. `TimedOut` leaves the live leader
/// in place: the follower serves without a session update rather than stealing
/// the flight and issuing a duplicate grant.
async fn await_refresh_flight(rx: &mut watch::Receiver<RefreshFlightValue>) -> RefreshFlightWait {
    let deadline = Instant::now() + REFRESH_FLIGHT_FOLLOWER_WAIT;
    loop {
        // Bind the clone so the borrow guard drops before `changed()` below.
        let latest = rx.borrow_and_update().clone();
        if let Some(record) = latest {
            return RefreshFlightWait::Published(record);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return RefreshFlightWait::TimedOut;
        }
        match tokio::time::timeout(remaining, rx.changed()).await {
            Ok(Ok(())) => continue,
            Ok(Err(_)) => return RefreshFlightWait::LeaderGone,
            Err(_) => return RefreshFlightWait::TimedOut,
        }
    }
}

/// Classify a non-2xx token endpoint response for a refresh grant. Only the
/// bounded JSON `error` code is inspected; the body is never logged.
async fn classify_refresh_failure(response: reqwest::Response) -> RefreshFailure {
    if response.status().as_u16() == 400
        && let Ok(envelope) =
            read_bounded_json::<TokenErrorResponse>(response, MAX_TOKEN_RESPONSE_BYTES).await
        && envelope.error == "invalid_grant"
    {
        return RefreshFailure::InvalidGrant;
    }
    RefreshFailure::Other(r#"{"error":"Token refresh failed"}"#.to_string())
}

impl OidcRelyingParty {
    pub fn new(config: &Value, http_client: PluginHttpClient) -> Result<Self, String> {
        Self::new_internal(config, http_client, true)
    }

    pub(crate) fn validate_config(
        config: &Value,
        http_client: PluginHttpClient,
    ) -> Result<(), String> {
        Self::new_internal(config, http_client, false).map(drop)
    }

    /// Construct a fully parsed instance with every background worker
    /// suppressed.
    ///
    /// Candidate composition admission needs the concrete plugin's
    /// capabilities, but it also runs on the synchronous `ferrum-edge validate`
    /// CLI path, which has no Tokio reactor: the production constructor's
    /// discovery task and JWKS refresh worker abort the process there
    /// (issue #5024). Every capability that gate inspects is derived from
    /// parsed config, so this instance is an exact stand-in.
    pub(crate) fn new_without_workers(
        config: &Value,
        http_client: PluginHttpClient,
    ) -> Result<Self, String> {
        Self::new_internal(config, http_client, false)
    }

    fn new_internal(
        config: &Value,
        http_client: PluginHttpClient,
        start_background_tasks: bool,
    ) -> Result<Self, String> {
        let config_obj = config.as_object().ok_or_else(|| {
            format!(
                "oidc_relying_party: config must be an object, got: {config:?}",
                config = config.to_string()
            )
        })?;
        crate::util::unknown_keys::reject_unknown_keys(
            config_obj,
            "config",
            CONFIG_FIELDS,
            "oidc_relying_party: `config`: ",
        )?;
        let providers = config_obj
            .get("providers")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                "oidc_relying_party: `providers` must be a non-empty array".to_string()
            })?;
        if providers.len() != 1 {
            return Err(
                "oidc_relying_party: exactly one provider is supported per plugin instance"
                    .to_string(),
            );
        }
        let provider_obj = providers[0]
            .as_object()
            .ok_or_else(|| "oidc_relying_party: `provider[0]` must be an object".to_string())?;
        crate::util::unknown_keys::reject_unknown_keys(
            provider_obj,
            "provider[0]",
            PROVIDER_FIELDS,
            "oidc_relying_party: `provider[0]`: ",
        )?;
        let session_obj = config_obj
            .get("session")
            .and_then(Value::as_object)
            .ok_or_else(|| "oidc_relying_party: `session` object is required".to_string())?;
        crate::util::unknown_keys::reject_unknown_keys(
            session_obj,
            "session",
            SESSION_FIELDS,
            "oidc_relying_party: `session`: ",
        )?;
        let behavior_obj =
            match config_obj.get("behavior") {
                Some(Value::Null) | None => None,
                Some(value) => Some(value.as_object().ok_or_else(|| {
                    "oidc_relying_party: `behavior` must be an object".to_string()
                })?),
            };
        if let Some(behavior_obj) = behavior_obj {
            crate::util::unknown_keys::reject_unknown_keys(
                behavior_obj,
                "behavior",
                BEHAVIOR_FIELDS,
                "oidc_relying_party: `behavior`: ",
            )?;
        }
        if let Some(client_auth) = provider_obj.get("client_auth") {
            let client_auth = client_auth.as_object().ok_or_else(|| {
                "oidc_relying_party: `provider[0].client_auth` must be an object".to_string()
            })?;
            crate::util::unknown_keys::reject_unknown_keys(
                client_auth,
                "provider[0].client_auth",
                CLIENT_AUTH_FIELDS,
                "oidc_relying_party: `provider[0].client_auth`: ",
            )?;
        }

        let issuer = validate_url_string(
            &required_string(provider_obj, "issuer", "provider[0]")?,
            "provider[0].issuer",
            UrlAudience::Identifier,
        )?;
        let discovery_url = optional_string(provider_obj, "discovery_url", "provider[0]")?;
        let authorization_endpoint =
            optional_string(provider_obj, "authorization_endpoint", "provider[0]")?;
        let token_endpoint = optional_string(provider_obj, "token_endpoint", "provider[0]")?;
        let userinfo_endpoint = optional_string(provider_obj, "userinfo_endpoint", "provider[0]")?;
        let jwks_uri = optional_string(provider_obj, "jwks_uri", "provider[0]")?;
        let jwks_source = parse_managed_jwks_source(provider_obj)?;
        let end_session_endpoint =
            optional_string(provider_obj, "end_session_endpoint", "provider[0]")?;
        if jwks_uri.is_some() && jwks_source.is_some() {
            return Err(
                "oidc_relying_party: `provider[0]` must configure at most one of `jwks_uri` or `jwks_source`"
                    .to_string(),
            );
        }
        let explicit_complete = authorization_endpoint.is_some()
            && token_endpoint.is_some()
            && (jwks_uri.is_some() || jwks_source.is_some());
        if discovery_url.is_none() && !explicit_complete {
            return Err(
                "oidc_relying_party: `provider[0]` requires `discovery_url` or explicit `authorization_endpoint`, `token_endpoint`, and `jwks_uri` (or `jwks_source`)"
                    .to_string(),
            );
        }
        if discovery_url.is_some()
            && (authorization_endpoint.is_some()
                || token_endpoint.is_some()
                || jwks_uri.is_some()
                || jwks_source.is_some())
        {
            return Err(
                "oidc_relying_party: `provider[0]` `discovery_url` conflicts with explicit endpoints"
                    .to_string(),
            );
        }
        let discovery_url = discovery_url
            .map(|url| validate_url_string(&url, "provider[0].discovery_url", UrlAudience::Gateway))
            .transpose()?;
        let authorization_endpoint = authorization_endpoint
            .map(|url| {
                validate_url_string(
                    &url,
                    "provider[0].authorization_endpoint",
                    UrlAudience::Browser,
                )
            })
            .transpose()?;
        let token_endpoint = token_endpoint
            .map(|url| {
                validate_url_string(&url, "provider[0].token_endpoint", UrlAudience::Gateway)
            })
            .transpose()?;
        let userinfo_endpoint = userinfo_endpoint
            .map(|url| {
                validate_url_string(&url, "provider[0].userinfo_endpoint", UrlAudience::Gateway)
            })
            .transpose()?;
        let jwks_uri = jwks_uri
            .map(|url| validate_url_string(&url, "provider[0].jwks_uri", UrlAudience::Gateway))
            .transpose()?;
        // The ID-token key store is keyed by a validated http(s) `jwks_uri` or
        // by the canonical `managed://jwks/<id>#jwks` source (issue #7277).
        let jwks_uri = jwks_uri.or(jwks_source);
        let end_session_endpoint = end_session_endpoint
            .map(|url| {
                validate_url_string(
                    &url,
                    "provider[0].end_session_endpoint",
                    UrlAudience::Browser,
                )
            })
            .transpose()?;

        let client_id = required_string(provider_obj, "client_id", "provider[0]")?;
        let scopes = parse_string_array(provider_obj, "scopes", "provider[0]")?;
        if scopes.is_empty() || !scopes.iter().any(|scope| scope == "openid") {
            return Err(
                "oidc_relying_party: `provider[0].scopes` must include `openid`".to_string(),
            );
        }
        let redirect_uri = required_string(provider_obj, "redirect_uri", "provider[0]")?;
        validate_redirect_uri(&redirect_uri)?;
        let redirect_cookie_host = Url::parse(&redirect_uri)
            .ok()
            .and_then(|url| correlation_cookie_host_from_url(&url))
            .ok_or_else(|| {
                "oidc_relying_party: `redirect_uri` must include a valid cookie host".to_string()
            })?;
        let callback_path = optional_string(provider_obj, "callback_path", "provider[0]")?
            .unwrap_or_else(|| "/oauth/callback".to_string());
        validate_path_only(&callback_path, "callback_path")?;
        let redirect_path = Url::parse(&redirect_uri)
            .map_err(|e| format!("oidc_relying_party: `redirect_uri` is invalid: {e}"))?
            .path()
            .to_string();
        if redirect_path != callback_path {
            return Err(
                "oidc_relying_party: `redirect_uri` path must equal `callback_path`".to_string(),
            );
        }
        let logout_path = optional_string(provider_obj, "logout_path", "provider[0]")?
            .unwrap_or_else(|| "/oauth/logout".to_string());
        validate_path_only(&logout_path, "logout_path")?;
        // `on_request_received` tests the callback branch first, so a logout
        // path that routing delivers as the callback path is dead
        // configuration: every logout is read as an OAuth callback and answers
        // "Missing state", and the configured logout handler never runs
        // (issue #5030).
        if route_paths_collide(&logout_path, &callback_path) {
            return Err(
                "oidc_relying_party: `provider[0].logout_path` must not resolve to the same path as `callback_path`"
                    .to_string(),
            );
        }

        let id_token_clock_skew_secs = optional_u64(
            provider_obj,
            "id_token_clock_skew_secs",
            DEFAULT_ID_TOKEN_CLOCK_SKEW_SECS,
        )?;
        if id_token_clock_skew_secs > MAX_ID_TOKEN_CLOCK_SKEW_SECS {
            return Err(format!(
                "oidc_relying_party: `provider[0].id_token_clock_skew_secs` must be <= {MAX_ID_TOKEN_CLOCK_SKEW_SECS}"
            ));
        }

        let discovery_doc = if let (Some(auth), Some(token), Some(jwks)) = (
            authorization_endpoint.clone(),
            token_endpoint.clone(),
            jwks_uri.clone(),
        ) {
            Some(DiscoveryDoc {
                authorization_endpoint: auth,
                token_endpoint: token,
                userinfo_endpoint: userinfo_endpoint.clone(),
                jwks_uri: jwks,
                end_session_endpoint: end_session_endpoint.clone(),
                revocation_endpoint: None,
            })
        } else {
            None
        };
        let discovery = Arc::new(ArcSwap::from_pointee(discovery_doc.clone()));

        let context_seed = session_context_seed(provider_obj, session_obj)?;
        let domain = optional_string(session_obj, "domain", "session")?;
        let path =
            optional_string(session_obj, "path", "session")?.unwrap_or_else(|| "/".to_string());
        let secure = optional_bool(session_obj, "secure")?.unwrap_or(true);
        // These three values are concatenated into `Set-Cookie` verbatim. A
        // delimiter or control character here does not produce a broken cookie
        // the browser ignores — it injects an attribute. The demonstrated case
        // was a `;` in `session.path` that appended `Max-Age=0` and deleted
        // every session the gateway issued, leaving a login loop (issue #5027).
        validate_cookie_path(&path, "session.path")?;
        if let Some(domain) = domain.as_deref() {
            validate_cookie_domain(domain)?;
        }
        let cookie_name = match optional_string(session_obj, "cookie_name", "session")? {
            Some(explicit) => {
                validate_cookie_name(&explicit)?;
                validate_explicit_cookie_prefix(&explicit, secure, domain.as_deref(), &path)?;
                explicit
            }
            None => {
                let prefix = cookie_name_prefix(secure, domain.as_deref(), &path);
                derived_cookie_name(&format!("{prefix}ferrum_session"), &context_seed)
            }
        };
        let session_context = session_context_id(&context_seed, &cookie_name);
        let session_context_id =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(session_context);
        let mut session_aad = b"ferrum-edge/oidc-session/v2\0".to_vec();
        session_aad.extend_from_slice(&session_context);
        let mut pending_aad = b"ferrum-edge/oidc-pending-flow/v1\0".to_vec();
        pending_aad.extend_from_slice(&session_context);
        // Secure correlation cookies are root-scoped so `__Host-` gives the
        // browser-enforced host-only integrity required by the OIDC state flow.
        let correlation_prefix = if secure { "__Host-" } else { "" };
        let correlation_cookie_name_prefix = derived_cookie_name(
            &format!("{correlation_prefix}ferrum_oidc_state"),
            &session_context,
        );
        let store = optional_string(session_obj, "store", "session")?
            .unwrap_or_else(|| "cookie".to_string());
        if store != "cookie" {
            return Err("oidc_relying_party: `session.store` must be `cookie`".to_string());
        }
        let encryption_secret = required_string(session_obj, "encryption_secret", "session")?;
        let previous_secret =
            optional_string(session_obj, "encryption_secret_previous", "session")?;
        // Reject session keys Ferrum has already published: its docs
        // placeholder, its own example/test fixtures, the key Foundry's OIDC
        // template shipped, and obvious placeholders. Anyone can read those, so
        // they are not secrets. Construction fails closed, which means the
        // shared Admin/config-load validation that builds this instance does
        // too. Disabled configs are skipped by every caller, so a template may
        // still be saved before the operator supplies a unique value.
        reject_published_session_secret(&encryption_secret, "session.encryption_secret")?;
        if let Some(previous) = previous_secret.as_deref() {
            reject_published_session_secret(previous, "session.encryption_secret_previous")?;
        }
        let ttl_secs = optional_u64(session_obj, "ttl_secs", DEFAULT_SESSION_TTL_SECS)?;
        let idle_ttl_secs =
            optional_u64(session_obj, "idle_ttl_secs", DEFAULT_SESSION_IDLE_TTL_SECS)?;
        // Both lifetimes are added to a Unix timestamp on every authenticated
        // request. Reject values that cannot take part in that arithmetic here
        // rather than panicking (or wrapping) once a browser holds a session.
        for (field, value) in [("ttl_secs", ttl_secs), ("idle_ttl_secs", idle_ttl_secs)] {
            if value == 0 {
                return Err(format!(
                    "oidc_relying_party: `session.{field}` must be greater than zero"
                ));
            }
            if value > MAX_SESSION_TTL_SECS {
                return Err(format!(
                    "oidc_relying_party: `session.{field}` must be <= {MAX_SESSION_TTL_SECS}"
                ));
            }
        }
        let max_cookie_bytes = optional_u64(
            session_obj,
            "max_cookie_bytes",
            DEFAULT_SESSION_MAX_COOKIE_BYTES,
        )?;
        if max_cookie_bytes > DEFAULT_SESSION_MAX_COOKIE_BYTES {
            return Err(
                "oidc_relying_party: `session.max_cookie_bytes` must be <= 8000".to_string(),
            );
        }
        if max_cookie_bytes < MIN_SESSION_MAX_COOKIE_BYTES {
            return Err(format!(
                "oidc_relying_party: `session.max_cookie_bytes` must be >= {MIN_SESSION_MAX_COOKIE_BYTES}"
            ));
        }
        let http_only = optional_bool(session_obj, "http_only")?.unwrap_or(true);
        let same_site = optional_string(session_obj, "same_site", "session")?
            .unwrap_or_else(|| "lax".to_string())
            .to_ascii_lowercase();
        if !matches!(same_site.as_str(), "strict" | "lax" | "none") {
            return Err(
                "oidc_relying_party: `session.same_site` must be strict, lax, or none".to_string(),
            );
        }
        if same_site == "none" && !secure {
            return Err("oidc_relying_party: SameSite=None requires secure=true".to_string());
        }
        let cookie_attrs =
            build_cookie_attrs(secure, http_only, &same_site, domain.as_deref(), &path);
        // Every session cookie line — a single cookie or one chunk of a split
        // session — must fit a browser's per-cookie limit with its name, the
        // per-seal `Max-Age`, and every attribute included. A long explicit
        // name, domain, or path that leaves too little room for a usable chunk
        // is refused here instead of producing cookies a browser discards.
        let chunk_overhead = cookie_name
            .len()
            .saturating_add(SESSION_COOKIE_CHUNK_SUFFIX_BYTES)
            .saturating_add(SESSION_COOKIE_MAX_AGE_ATTR_BYTES)
            .saturating_add("; ".len())
            .saturating_add(cookie_attrs.len());
        let chunk_value_bytes = MAX_BROWSER_COOKIE_LINE_BYTES.saturating_sub(chunk_overhead);
        if chunk_value_bytes < MIN_SESSION_COOKIE_CHUNK_VALUE_BYTES {
            return Err(format!(
                "oidc_relying_party: `session.cookie_name`, `session.domain`, and `session.path` leave fewer than {MIN_SESSION_COOKIE_CHUNK_VALUE_BYTES} bytes for the sealed session inside a {MAX_BROWSER_COOKIE_LINE_BYTES}-byte browser cookie"
            ));
        }
        let state_ttl = Duration::from_secs(optional_behavior_u64(
            behavior_obj,
            "state_ttl_secs",
            DEFAULT_STATE_TTL_SECS,
        )?);
        if state_ttl.is_zero() {
            return Err(
                "oidc_relying_party: `behavior.state_ttl_secs` must be greater than zero"
                    .to_string(),
            );
        }
        if state_ttl.as_secs() > MAX_STATE_TTL_SECS {
            return Err(format!(
                "oidc_relying_party: `behavior.state_ttl_secs` must be <= {MAX_STATE_TTL_SECS}"
            ));
        }
        let state_cache_max_entries = behavior_usize(
            behavior_obj,
            "state_cache_max_entries",
            DEFAULT_STATE_CACHE_MAX_ENTRIES,
        )?;
        let state_cache_max_entries_per_source = behavior_usize(
            behavior_obj,
            "state_cache_max_entries_per_source",
            DEFAULT_STATE_CACHE_MAX_ENTRIES_PER_SOURCE,
        )?;
        if state_cache_max_entries_per_source > state_cache_max_entries {
            return Err(
                "oidc_relying_party: `behavior.state_cache_max_entries_per_source` must not exceed `state_cache_max_entries`"
                    .to_string(),
            );
        }
        let session = Arc::new(SessionRuntime {
            codec: super::utils::session_cookie::SessionCookieCodec::new_with_aad(
                &encryption_secret,
                previous_secret.as_deref(),
                max_cookie_bytes as usize,
                &session_aad,
            )?,
            pending_codec: super::utils::session_cookie::SessionCookieCodec::new_with_aad(
                &encryption_secret,
                previous_secret.as_deref(),
                max_cookie_bytes as usize,
                &pending_aad,
            )?,
            cookie_name,
            cookie_attrs,
            context_id: session_context_id,
            correlation_cookie_name_prefix,
            correlation_cookie_attrs: build_correlation_cookie_attrs(secure, &callback_path),
            hide_session_cookie: optional_bool(session_obj, "hide_session_cookie")?.unwrap_or(true),
            max_cookie_bytes: max_cookie_bytes as usize,
            chunk_value_bytes,
            ttl: Duration::from_secs(ttl_secs),
            idle_ttl: Duration::from_secs(idle_ttl_secs),
            state_cache: Arc::new(StateCache::new(
                state_cache_max_entries,
                state_cache_max_entries_per_source,
                state_ttl,
                http_client.pool_shard_amount(),
            )),
            refresh_flights: RefreshFlightMap::new(http_client.pool_shard_amount()),
        });

        let post_login_redirect_param =
            optional_behavior_string(behavior_obj, "post_login_redirect_param")?;
        // Entries are normalized to `host:effective-port` under the callback
        // scheme, exactly as `sanitize_redirect` renders a target: DNS hosts
        // lowercase, a host-only entry binds the scheme's default port, and an
        // explicit `host:443` / `host:80` names that same default port
        // (PR6833-SOL-4). Anything that is not a bare authority is refused.
        let callback_url = Url::parse(&redirect_uri)
            .map_err(|e| format!("oidc_relying_party: `redirect_uri` is invalid: {e}"))?;
        let callback_scheme = callback_url.scheme().to_string();
        let mut trusted_redirect_hosts =
            parse_behavior_string_array(behavior_obj, "trusted_redirect_hosts")?
                .iter()
                .map(|entry| normalize_trusted_redirect_origin(entry, &callback_scheme))
                .collect::<Result<Vec<_>, _>>()?;
        if post_login_redirect_param.is_some() && trusted_redirect_hosts.is_empty() {
            return Err("oidc_relying_party: `behavior.trusted_redirect_hosts` is required when `post_login_redirect_param` is set".to_string());
        }
        // The callback's own origin is always a trusted post-login target
        // (issue #7147): the browser is already on it, so returning there
        // cannot widen the open-redirect surface, and without it a deep link
        // sealed under the minimal config would always be discarded for
        // `post_login_default_path`. Same `host:effective-port` form as the
        // explicit entries.
        if let (Some(host), Some(port)) = (
            callback_url.host_str(),
            callback_url.port_or_known_default(),
        ) {
            let callback_origin = format!("{host}:{port}");
            if !trusted_redirect_hosts.contains(&callback_origin) {
                trusted_redirect_hosts.push(callback_origin);
            }
        }
        let refresh_skew_secs =
            optional_behavior_u64(behavior_obj, "refresh_skew_secs", DEFAULT_REFRESH_SKEW_SECS)?;
        if refresh_skew_secs > ttl_secs / 2 {
            return Err(
                "oidc_relying_party: `behavior.refresh_skew_secs` must be <= `session.ttl_secs` / 2"
                    .to_string(),
            );
        }

        let behavior = Arc::new(BehaviorConfig {
            challenge_html_status: parse_status(
                optional_behavior_u64(
                    behavior_obj,
                    "challenge_html_status",
                    DEFAULT_CHALLENGE_HTML_STATUS,
                )?,
                &[302, 303, 307],
                "challenge_html_status",
            )?,
            challenge_api_status: parse_status(
                optional_behavior_u64(
                    behavior_obj,
                    "challenge_api_status",
                    DEFAULT_CHALLENGE_API_STATUS,
                )?,
                &[401, 403],
                "challenge_api_status",
            )?,
            html_accept_substrings: parse_behavior_string_array(
                behavior_obj,
                "html_accept_substrings",
            )?
            .into_iter()
            .collect::<Vec<_>>()
            .pipe_default(vec!["text/html".to_string()]),
            state_ttl: session.state_cache.ttl,
            refresh_skew: Duration::from_secs(refresh_skew_secs),
            rp_initiated_logout: optional_behavior_bool(behavior_obj, "rp_initiated_logout")?
                .unwrap_or(true),
            post_login_redirect_param,
            post_login_default_path: parse_post_login_default_path(behavior_obj)?,
            trusted_redirect_hosts,
        });

        let client_auth = parse_client_auth(
            provider_obj,
            token_endpoint.as_deref().or(discovery_url.as_deref()),
        )?;
        // Validate like the other endpoint fields so a malformed or insecure
        // value is rejected at config load instead of being forwarded to the
        // IdP and browser at logout. Do this before starting runtime workers so
        // rejected plugin configs have no background side effects.
        let post_logout_redirect_uri =
            optional_string(provider_obj, "post_logout_redirect_uri", "provider[0]")?
                .map(|url| {
                    validate_url_string(
                        &url,
                        "provider[0].post_logout_redirect_uri",
                        UrlAudience::Browser,
                    )
                })
                .transpose()?;
        let initial_jwks_store = if start_background_tasks {
            jwks_uri
                .as_ref()
                .map(|uri| get_or_create_jwks_store(uri, &http_client, oidc_jwks_requirement()))
        } else {
            None
        };
        let jwks_store = Arc::new(ArcSwap::from_pointee(initial_jwks_store));
        let jwks_committed = Arc::new(AtomicBool::new(false));
        let jwks_owner_live = Arc::new(AtomicBool::new(true));
        let jwks_late_active: Arc<Mutex<Option<LateActiveRequirement>>> =
            Arc::new(Mutex::new(None));
        let jwks_publication_gate = Arc::new(Mutex::new(()));
        let explicit_userinfo_endpoint = userinfo_endpoint.clone();
        let explicit_end_session_endpoint = end_session_endpoint.clone();
        let none_auth_requires_loopback_endpoints = matches!(client_auth, OidcClientAuth::None);
        let discovery_task = if start_background_tasks {
            discovery_url.clone().map(|url| {
                spawn_oidc_discovery(
                    discovery.clone(),
                    jwks_store.clone(),
                    Arc::clone(&jwks_late_active),
                    Arc::clone(&jwks_committed),
                    Arc::clone(&jwks_owner_live),
                    Arc::clone(&jwks_publication_gate),
                    http_client.clone(),
                    url,
                    issuer.clone(),
                    explicit_userinfo_endpoint,
                    explicit_end_session_endpoint,
                    none_auth_requires_loopback_endpoints,
                )
            })
        } else {
            None
        };

        let claim_headers = parse_claim_headers(
            provider_obj,
            "claim_headers",
            "oidc_relying_party",
            CLAIM_HEADER_METADATA_PREFIX,
        )?;
        let claim_header_destinations =
            ClaimHeaderDestinations::from_mapping_groups(std::iter::once(claim_headers.as_slice()));

        let authorization_params = parse_authorization_params(provider_obj)?;
        let max_age_secs = match provider_obj.get("max_age_secs") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let max_age = value.as_u64().ok_or_else(|| {
                    "oidc_relying_party: `provider[0].max_age_secs` must be an unsigned integer"
                        .to_string()
                })?;
                // Added to a Unix timestamp on every authenticated request, so
                // it carries the same bound as the session lifetimes.
                if max_age > MAX_SESSION_TTL_SECS {
                    return Err(format!(
                        "oidc_relying_party: `provider[0].max_age_secs` must be <= {MAX_SESSION_TTL_SECS}"
                    ));
                }
                Some(max_age)
            }
        };
        let forward_access_token =
            optional_bool(provider_obj, "forward_access_token")?.unwrap_or(false);

        let consumer_identity_claim =
            optional_string(provider_obj, "consumer_identity_claim", "provider[0]")?
                .unwrap_or_else(|| "sub".to_string());
        let identity_realm_authority = external_identity_realm_authority(
            "oidc_relying_party",
            &[
                ("provider.issuer", Some(issuer.as_str())),
                (
                    "provider.identity_claim",
                    Some(consumer_identity_claim.as_str()),
                ),
            ],
        );
        let provider = Arc::new(ProviderRuntime {
            issuer,
            identity_realm_authority,
            discovery,
            jwks_store,
            client_id,
            client_auth,
            scopes,
            audiences: parse_string_array(provider_obj, "audiences", "provider[0]")?,
            redirect_uri,
            redirect_cookie_host,
            callback_path,
            logout_path,
            post_logout_redirect_uri,
            consumer_identity_claim,
            consumer_header_claim: optional_string(
                provider_obj,
                "consumer_header_claim",
                "provider[0]",
            )?
            .unwrap_or_else(|| "sub".to_string()),
            claim_headers,
            claim_header_destinations,
            required_scopes: parse_string_array(provider_obj, "required_scopes", "provider[0]")?,
            required_roles: parse_string_array(provider_obj, "required_roles", "provider[0]")?,
            scope_claim: optional_string(provider_obj, "scope_claim", "provider[0]")?
                .unwrap_or_else(|| "scope".to_string()),
            role_claim: optional_string(provider_obj, "role_claim", "provider[0]")?
                .unwrap_or_else(|| "roles".to_string()),
            id_token_clock_skew: Duration::from_secs(id_token_clock_skew_secs),
            authorization_params,
            max_age_secs,
            forward_access_token,
            http_client,
            warmup_hostnames: discovery_url
                .and_then(|url| hostname_from_url(&url))
                .into_iter()
                .collect(),
        });

        Ok(Self {
            provider,
            session,
            behavior,
            discovery_task,
            jwks_committed,
            jwks_owner_live,
            jwks_late_active,
            jwks_publication_gate,
        })
    }

    async fn handle_callback(&self, ctx: &mut RequestContext) -> PluginResult {
        // RFC 6749 §3.1: a response parameter must not appear more than once.
        // The decoded map keeps the last occurrence, so a repeated `state`,
        // `code` or `error` is refused before any state is consumed or the
        // provider is contacted, rather than resolved to one of the values.
        let raw_query = ctx.raw_query_string();
        if ["state", "code", "error"]
            .iter()
            .any(|name| query_has_repeated_credential_param(raw_query, name))
        {
            return self.callback_reject(
                400,
                r#"{"error":"Repeated callback parameter"}"#.to_string(),
                None,
            );
        }
        let Some(state) = ctx.query_params.get("state").cloned() else {
            return self.callback_reject(400, r#"{"error":"Missing state"}"#.to_string(), None);
        };
        let correlation_cookie_name = self.correlation_cookie_name(&state);
        let Some(sealed_cookie) = cookie_value(ctx, &correlation_cookie_name) else {
            return self.callback_reject(
                400,
                r#"{"error":"Invalid state"}"#.to_string(),
                Some(&state),
            );
        };
        let Some(flow) = self.open_pending_flow(sealed_cookie, &state) else {
            return self.callback_reject(
                400,
                r#"{"error":"Invalid state"}"#.to_string(),
                Some(&state),
            );
        };
        let sealed_binding_hash: [u8; 32] = Sha256::digest(sealed_cookie.as_bytes());
        if self
            .session
            .state_cache
            .admit_callback(&state, &sealed_binding_hash)
            .is_err()
        {
            return self.callback_reject(
                400,
                r#"{"error":"Invalid state"}"#.to_string(),
                Some(&state),
            );
        }
        if let Some(error) = ctx.query_params.get("error") {
            // Relay the provider's error code only when it is a short
            // token-like code (letters, digits, `_`, `-`, `.`), which covers
            // every registered RFC 6749 / OIDC error code. Anything else is
            // replaced so the callback never reflects arbitrary query text.
            let error = if oauth_error_code_is_relayable(error) {
                error.as_str()
            } else {
                "authorization_failed"
            };
            return self.callback_reject(400, json!({"error": error}).to_string(), Some(&state));
        };
        let Some(code) = ctx.query_params.get("code").cloned() else {
            return self.callback_reject(
                400,
                r#"{"error":"Missing code"}"#.to_string(),
                Some(&state),
            );
        };
        let Some(discovery) = self.provider.discovery.load().as_ref().as_ref().cloned() else {
            return self.callback_reject(
                400,
                r#"{"error":"OIDC discovery unavailable"}"#.to_string(),
                Some(&state),
            );
        };
        let proxy_hops = crate::proxy::hop_limit::plugin_call_proxy_hops(ctx);
        let token = match self
            .exchange_code(&discovery, &code, &flow.code_verifier, proxy_hops)
            .await
        {
            Ok(token) => token,
            Err(body) => return self.callback_reject(400, body, Some(&state)),
        };
        let claims = match self.verify_id_token(&token.id_token, &flow.nonce).await {
            Ok(claims) => claims,
            Err(body) => return self.callback_reject(400, body, Some(&state)),
        };
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        // `auth_time` is a protected claim, so it is read from the verified ID
        // token itself, never from UserInfo.
        let auth_time = claims
            .get("auth_time")
            .and_then(|value| numeric_date_seconds(value, NumericDateBound::Upper));
        if let Some(max_age) = self.provider.max_age_secs {
            // OIDC Core §3.1.2.1 / §3.1.3.7: with `max_age` requested the ID
            // token must carry `auth_time`, and an authentication older than
            // the requested age is refused rather than silently accepted.
            let leeway = self.provider.id_token_clock_skew.as_secs() as i64;
            let fresh = auth_time.is_some_and(|authenticated_at| {
                now <= authenticated_at
                    .saturating_add(max_age as i64)
                    .saturating_add(leeway)
            });
            if !fresh {
                return self.callback_reject(
                    400,
                    r#"{"error":"Invalid ID token auth_time"}"#.to_string(),
                    Some(&state),
                );
            }
        }
        let merged_claims = if let Some(userinfo_endpoint) = &discovery.userinfo_endpoint {
            match self
                .fetch_userinfo(userinfo_endpoint, &token.access_token, proxy_hops)
                .await
            {
                Ok(Some(userinfo)) => {
                    match merge_claims(claims.clone(), userinfo, &self.provider) {
                        Ok(claims) => claims,
                        Err(body) => return self.callback_reject(400, body, Some(&state)),
                    }
                }
                Ok(None) => claims,
                Err(error) => {
                    warn!(
                        plugin = "oidc_relying_party",
                        error = %error,
                        "OIDC userinfo fetch failed; continuing with ID token claims only"
                    );
                    claims
                }
            }
        } else {
            claims
        };
        let expires_at = expires_at_from_expires_in(token.expires_in, now, self.session.ttl);
        let claims_expires_at = claim_expiry(&merged_claims).unwrap_or(expires_at);
        let Ok(sub) = required_subject(&merged_claims, "ID token") else {
            return self.callback_reject(
                400,
                r#"{"error":"Invalid ID token"}"#.to_string(),
                Some(&state),
            );
        };
        let payload = SessionPayload {
            version: SESSION_PAYLOAD_VERSION,
            context_id: self.session.context_id.clone(),
            sub: sub.to_string(),
            id_token_b64: token.id_token,
            access_token_b64: token.access_token,
            refresh_token_b64: token.refresh_token,
            expires_at_unix: expires_at,
            claims_expires_at_unix: claims_expires_at,
            refresh_after_unix: next_refresh_after(
                expires_at.min(claims_expires_at),
                now,
                self.behavior.refresh_skew.as_secs() as i64,
            ),
            issued_at_unix: now,
            last_touch_unix: now,
            nonce: flow.nonce,
            claims: merged_claims,
            auth_time_unix: auth_time,
        };
        let cookie = match self.seal_session_cookie_for_request(
            &payload,
            ctx.headers.get("cookie").map(String::as_str),
        ) {
            Ok(cookie) => cookie,
            Err(body) => return self.callback_reject(400, body, Some(&state)),
        };
        redirect(
            302,
            &self.sanitize_redirect(&flow.original_url),
            Some(join_set_cookies(
                cookie,
                self.clear_correlation_cookie(&state),
            )),
        )
    }

    async fn exchange_code(
        &self,
        discovery: &DiscoveryDoc,
        code: &str,
        code_verifier: &str,
        proxy_hops: Option<u8>,
    ) -> Result<TokenResponse, String> {
        let params = vec![
            ("grant_type".to_string(), "authorization_code".to_string()),
            ("code".to_string(), code.to_string()),
            (
                "redirect_uri".to_string(),
                self.provider.redirect_uri.clone(),
            ),
            ("client_id".to_string(), self.provider.client_id.clone()),
            ("code_verifier".to_string(), code_verifier.to_string()),
        ];
        let response = self
            .post_token_endpoint(&discovery.token_endpoint, params, proxy_hops)
            .await
            .map_err(|_| r#"{"error":"Token exchange failed"}"#.to_string())?;
        if !response.status().is_success() {
            return Err(r#"{"error":"Token exchange failed"}"#.to_string());
        }
        let token: TokenResponse = read_bounded_json(response, MAX_TOKEN_RESPONSE_BYTES)
            .await
            .map_err(|_| r#"{"error":"Token response parse failed"}"#.to_string())?;
        if !token.token_type.eq_ignore_ascii_case("bearer") {
            return Err(r#"{"error":"Invalid token type"}"#.to_string());
        }
        Ok(token)
    }

    /// POST `application/x-www-form-urlencoded` `params` to the token endpoint,
    /// applying the configured client authentication. Shared by the
    /// authorization-code exchange, refresh-token grant, and logout revocation
    /// so all three stay in lockstep on client-auth handling.
    async fn post_token_endpoint(
        &self,
        token_endpoint: &str,
        mut params: Vec<(String, String)>,
        proxy_hops: Option<u8>,
    ) -> Result<reqwest::Response, String> {
        let mut request = self
            .provider
            .http_client
            .get()
            .map_err(|_| r#"{"error":"Token endpoint request failed"}"#.to_string())?
            .post(token_endpoint)
            .timeout(Duration::from_secs(10));
        match &self.provider.client_auth {
            OidcClientAuth::Basic { client_secret } => {
                request = request.header(
                    reqwest::header::AUTHORIZATION,
                    oauth_basic_authorization_header(
                        &self.provider.client_id,
                        client_secret.expose(),
                    )?,
                );
            }
            OidcClientAuth::Post { client_secret } => {
                params.push((
                    "client_secret".to_string(),
                    client_secret.expose().to_string(),
                ));
            }
            OidcClientAuth::PrivateKeyJwt {
                encoding_key,
                alg,
                kid,
            } => {
                let assertion = oauth_client_auth::build_client_assertion(
                    &self.provider.client_id,
                    token_endpoint,
                    encoding_key,
                    *alg,
                    kid.as_deref(),
                )
                .map_err(|e| format!("oidc_relying_party: client assertion failed: {e}"))?;
                params.push((
                    "client_assertion_type".to_string(),
                    oauth_client_auth::CLIENT_ASSERTION_TYPE_JWT_BEARER.to_string(),
                ));
                params.push(("client_assertion".to_string(), assertion));
            }
            OidcClientAuth::None => {}
        }
        // A token / revocation endpoint that resolves back to the gateway is
        // refused at the proxy hop limit like a looping route (issue #6128).
        request = crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(request, proxy_hops);
        self.provider
            .http_client
            .execute_redacted(
                with_form_body(request, &params),
                "oidc_rp_token",
                &redacted_endpoint_url_str(token_endpoint),
            )
            .await
            .map_err(|_| r#"{"error":"Token endpoint request failed"}"#.to_string())
    }

    /// Validate an ID token's signature and `iss`/`aud`/`exp` against the
    /// provider JWKS. The ID token header `kid` must select exactly one current
    /// trusted key; missing, empty, and unknown identifiers fail closed with no
    /// all-keys fallback. Nonce and subject binding are layered on by the callers.
    async fn verify_id_token_jwks(&self, id_token: &str) -> Result<Value, String> {
        let guard = self.provider.jwks_store.load();
        let Some(store) = guard.as_ref().as_ref().cloned() else {
            return Err(r#"{"error":"JWKS unavailable"}"#.to_string());
        };
        if !store.has_keys() {
            store
                .fetch_keys_if_empty()
                .await
                .map_err(|_| r#"{"error":"JWKS unavailable"}"#.to_string())?;
        }
        let mut audiences = self.provider.audiences.clone();
        if !audiences
            .iter()
            .any(|audience| audience == &self.provider.client_id)
        {
            audiences.push(self.provider.client_id.clone());
        }
        let claims = verify_jwt_with_jwks(
            id_token,
            &store,
            &JwtVerifyParams {
                issuer: Some(&self.provider.issuer),
                audiences: &audiences,
                require_exp: true,
                leeway_secs: self.provider.id_token_clock_skew.as_secs(),
                validate_nbf: true,
            },
        )
        .await
        .ok_or_else(|| r#"{"error":"Invalid ID token"}"#.to_string())?;
        validate_oidc_audience_and_azp(
            &claims,
            &self.provider.client_id,
            &self.provider.audiences,
        )?;
        Ok(claims)
    }

    async fn verify_id_token(&self, id_token: &str, nonce: &str) -> Result<Value, String> {
        let claims = self.verify_id_token_jwks(id_token).await?;
        required_subject(&claims, "ID token")?;
        let token_nonce = claims
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or_else(|| r#"{"error":"Invalid ID token nonce"}"#.to_string())?;
        if !constant_time_eq(token_nonce.as_bytes(), nonce.as_bytes()) {
            return Err(r#"{"error":"Invalid ID token nonce"}"#.to_string());
        }
        Ok(claims)
    }

    /// Validate an ID token returned by a refresh-token grant. Per OIDC Core
    /// 12.2 the refreshed ID token (when present) MUST bind to the same subject,
    /// and if it carries a `nonce` it MUST equal the original. It is NOT required
    /// to carry a nonce, so absence is accepted.
    async fn verify_refreshed_id_token(
        &self,
        id_token: &str,
        expected_sub: &str,
        expected_nonce: &str,
    ) -> Result<Value, String> {
        let claims = self.verify_id_token_jwks(id_token).await?;
        let sub = required_subject(&claims, "Refreshed ID token")?;
        if !constant_time_eq(sub.as_bytes(), expected_sub.as_bytes()) {
            return Err(r#"{"error":"Refreshed ID token subject mismatch"}"#.to_string());
        }
        if let Some(nonce_claim) = claims.get("nonce") {
            let Some(token_nonce) = nonce_claim.as_str() else {
                return Err(r#"{"error":"Refreshed ID token nonce mismatch"}"#.to_string());
            };
            if !constant_time_eq(token_nonce.as_bytes(), expected_nonce.as_bytes()) {
                return Err(r#"{"error":"Refreshed ID token nonce mismatch"}"#.to_string());
            }
        }
        Ok(claims)
    }

    async fn fetch_userinfo(
        &self,
        endpoint: &str,
        access_token: &str,
        proxy_hops: Option<u8>,
    ) -> Result<Option<Value>, String> {
        let request = self
            .provider
            .http_client
            .get()
            .map_err(|error| format!("userinfo request failed: {error}"))?
            .get(endpoint)
            .bearer_auth(access_token);
        let response = self
            .provider
            .http_client
            .execute_redacted(
                crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(request, proxy_hops),
                "oidc_rp_userinfo",
                &redacted_endpoint_url_str(endpoint),
            )
            .await
            .map_err(|error| format!("userinfo request failed: {error}"))?;
        if !response.status().is_success() {
            return Err(format!("userinfo returned HTTP {}", response.status()));
        }
        read_bounded_json(response, MAX_USERINFO_RESPONSE_BYTES)
            .await
            .map(Some)
            .map_err(|error| format!("userinfo parse failed: {error}"))
    }

    async fn run_session_auth(
        &self,
        ctx: &mut RequestContext,
        consumer_index: &ConsumerIndex,
    ) -> PluginResult {
        // Scope the (possibly reassembled) cookie value so its borrow of `ctx`
        // ends before a challenge needs `ctx` mutably.
        let opened = self
            .session_cookie_value(ctx)
            .map(|value| self.open_session(&value));
        let Some(opened) = opened else {
            return self.challenge(ctx, false);
        };
        let Some(mut payload) = opened else {
            return self.challenge(ctx, true);
        };
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        if now
            > payload
                .issued_at_unix
                .saturating_add(self.session.ttl.as_secs() as i64)
            || now
                > payload
                    .last_touch_unix
                    .saturating_add(self.session.idle_ttl.as_secs() as i64)
        {
            return self.challenge(ctx, true);
        }

        let leeway = self.provider.id_token_clock_skew.as_secs() as i64;
        // `max_age_secs` bounds how old the user's authentication may be, not
        // the session: a refresh never re-authenticates, so a session whose
        // login is older than the policy re-challenges instead of refreshing.
        if let Some(max_age) = self.provider.max_age_secs {
            let authenticated_recently = payload.auth_time_unix.is_some_and(|authenticated_at| {
                now <= authenticated_at
                    .saturating_add(max_age as i64)
                    .saturating_add(leeway)
            });
            if !authenticated_recently {
                return self.challenge(ctx, true);
            }
        }
        let claims_expires_at = effective_claims_expires_at(&payload);
        let backfilled_claims_expiry = payload.claims_expires_at_unix <= 0;
        if backfilled_claims_expiry {
            payload.claims_expires_at_unix = claims_expires_at;
        }
        let claims_expired_before_refresh = now > claims_expires_at.saturating_add(leeway);

        // Establish that this session can own the request before invoking the
        // refresh-token grant or sliding the cookie. Both operations mutate
        // requester-owned state that cannot safely be discarded after IdP
        // rotation, nor published by a principal-less/rejected/later attempt.
        let preflight_outcome = self.resolve_identity(&payload.claims, consumer_index);
        if !authentication_attempt_can_commit(ctx, &preflight_outcome, true) {
            return apply_verify_outcome(
                ctx,
                AuthenticationAttempt::new(),
                preflight_outcome,
                self.provider.identity_realm_authority,
            );
        }

        if claims_expired_before_refresh && payload.refresh_token_b64.is_some() {
            payload.refresh_after_unix = now;
        }

        // Keep the session live: refresh tokens when due (which also re-derives
        // claims from any new ID token), then slide the idle window. Any change
        // is re-sealed now, but only the accepted first principal commits the
        // cookie for `after_proxy` to emit as `Set-Cookie`. Concurrent requests
        // carrying the same refresh token share one grant, and a spent token is
        // never re-sealed (`mutated` stays false), so this request can never
        // publish the pre-rotation credential over a rotated cookie.
        let proxy_hops = crate::proxy::hop_limit::plugin_call_proxy_hops(ctx);
        let refresh = self
            .maybe_refresh_session(&mut payload, now, proxy_hops)
            .await;

        // Token-freshness gate: the ID token was validly verified at login, but
        // its claims must not be served as live authorization past their
        // effective expiry. If they are still expired after any forced/due
        // refresh attempt, fail closed and force re-auth rather than emitting
        // stale claim headers and scope/role decisions.
        //
        // The challenge clears the session cookie only when this request may
        // publish session state at all. After a spent or indeterminate refresh
        // the browser may already hold a newer rotated cookie (from another
        // replica, or from the winner of this generation's flight); deleting
        // "the" session cookie by name would delete that successor too when
        // this response is applied last (SOL-2). The request still fails
        // closed; it just leaves the browser's cookie alone.
        let claims_expires_at = effective_claims_expires_at(&payload);
        if now > claims_expires_at.saturating_add(leeway) {
            return self.challenge(ctx, !refresh.must_not_reseal);
        }

        // A spent (or indeterminate) refresh transition forbids publishing ANY
        // session cookie from this request: an idle slide or a claims-expiry
        // backfill would re-seal the pre-rotation refresh token and overwrite
        // whichever rotated cookie the browser already holds (issue #5025).
        let session_mutated = if refresh.must_not_reseal {
            false
        } else {
            let mut mutated = refresh.mutated || refresh.refreshed || backfilled_claims_expiry;
            mutated |= self.maybe_slide_session(&mut payload, now);
            mutated
        };
        let rolling_cookie = if session_mutated {
            match self.seal_session_cookie_for_request(
                &payload,
                ctx.headers.get("cookie").map(String::as_str),
            ) {
                Ok(cookie) => Some(cookie),
                Err(error) => {
                    warn!(
                        plugin = "oidc_relying_party",
                        error = %error,
                        "failed to re-seal rolling session cookie; serving with the existing session"
                    );
                    None
                }
            }
        } else {
            None
        };

        // Authorize against the effective (possibly refreshed) claims.
        if let Err((status, body)) = self.check_session_authorization(&payload.claims) {
            return self.reject_with_session_update(ctx, status, body, rolling_cookie);
        }
        let credential_valid_until = claims_expires_at
            .saturating_add(leeway)
            .min(
                payload
                    .issued_at_unix
                    .saturating_add(self.session.ttl.as_secs() as i64),
            )
            .min(
                payload
                    .last_touch_unix
                    .saturating_add(self.session.idle_ttl.as_secs() as i64),
            );
        // The session window above already clamps this to a representable
        // value, but the conversion is shared: `None` means "no bound", never
        // "expired" (issue #5420).
        let credential_deadline = credential_deadline_from_unix_seconds(credential_valid_until, 0);
        let outcome = if refresh.refreshed {
            self.resolve_identity(&payload.claims, consumer_index)
        } else {
            preflight_outcome
        }
        .with_credential_deadline(credential_deadline);
        let mut attempt = AuthenticationAttempt::new();
        if authentication_attempt_can_commit(ctx, &outcome, true) {
            if let Some(cookie) = rolling_cookie {
                attempt
                    .stage_principal_metadata(SESSION_SET_COOKIE_METADATA_KEY.to_string(), cookie);
            }
            // Staged with the principal so it only reaches `before_proxy` when
            // this session is the accepted credential. A token that is not a
            // plain RFC 6750 `b64token`-shaped visible-ASCII string is never
            // turned into a header value.
            if self.provider.forward_access_token
                && is_relayable_access_token(&payload.access_token_b64)
            {
                let mut authorization =
                    String::with_capacity("Bearer ".len() + payload.access_token_b64.len());
                authorization.push_str("Bearer ");
                authorization.push_str(&payload.access_token_b64);
                attempt.stage_principal_metadata(
                    UPSTREAM_ACCESS_TOKEN_METADATA_KEY.to_string(),
                    authorization,
                );
            }
        } else if refresh.mutated
            && let Some(cookie) = rolling_cookie
        {
            // A refreshed ID token can remove the configured identity claim
            // after the grant has already rotated requester-owned state. Keep
            // the cookie only on the authentication-rejection path; a later
            // successful credential discards it with the other rejected
            // attempt state.
            crate::proxy::stage_auth_rejection_set_cookie(ctx, cookie);
        }
        emit_claim_headers_to_attempt(
            &mut attempt,
            &payload.claims,
            &self.provider.claim_headers,
            ",",
        );
        apply_verify_outcome(
            ctx,
            attempt,
            outcome,
            self.provider.identity_realm_authority,
        )
    }

    fn check_session_authorization(&self, claims: &Value) -> Result<(), (u16, String)> {
        scope_role_check::check(
            claims,
            &ScopeRoleRequirements {
                required_scopes: &self.provider.required_scopes,
                required_roles: &self.provider.required_roles,
                scope_claim: &self.provider.scope_claim,
                role_claim: &self.provider.role_claim,
                plugin_name: "oidc_relying_party",
            },
        )
    }

    fn reject_with_session_update(
        &self,
        ctx: &mut RequestContext,
        status_code: u16,
        body: String,
        rolling_cookie: Option<String>,
    ) -> PluginResult {
        let mut headers = HashMap::new();
        if let Some(cookie) = rolling_cookie {
            // The local rejection owns this response cookie, while the
            // one-shot candidate lets multi-auth move the same sealed state
            // onto a later final rejection. The phase discards the candidate
            // if a later credential succeeds. Later rejected session attempts
            // replace candidates with the same exact cookie name, while
            // independently named session updates survive for the final
            // rejection.
            crate::proxy::stage_auth_rejection_set_cookie(ctx, cookie.clone());
            headers.insert("set-cookie".to_string(), cookie);
        }
        PluginResult::Reject {
            status_code,
            body,
            headers,
        }
    }

    /// Advance the sliding idle window. To keep the response `Set-Cookie` (and the
    /// re-seal cost) off the per-request hot path, `last_touch` advances only once
    /// half the idle window has elapsed since the last update — so an active
    /// session re-seals at most ~twice per idle window while a session idle for
    /// `idle_ttl` still expires. The absolute `ttl` cap is enforced separately.
    fn maybe_slide_session(&self, payload: &mut SessionPayload, now: i64) -> bool {
        let idle = self.session.idle_ttl.as_secs() as i64;
        if idle <= 0 {
            return false;
        }
        let touch_interval = (idle / 2).max(1);
        if now - payload.last_touch_unix >= touch_interval {
            payload.last_touch_unix = now;
            true
        } else {
            false
        }
    }

    /// Refresh the access/ID tokens via `grant_type=refresh_token` once the access
    /// token is within `refresh_skew` of expiry. Reports whether the payload changed
    /// (and therefore needs re-sealing) and, separately, whether a refresh actually
    /// produced freshly validated claims — the two differ on the deferred-failure
    /// branch and on refresh responses that rotate access tokens without returning
    /// a new ID token. The freshness gate in `run_session_auth` relies on that
    /// distinction.
    ///
    /// Refresh transitions are single-flight per refresh-token generation: the
    /// refresh token is the identity the grant spends exactly once, so every
    /// request carrying the same token (two tabs, a burst of asset fetches,
    /// a request admitted just before or just after the winner completed) shares
    /// one token-endpoint call and adopts the winner's session state. Failures
    /// are non-fatal: a transient failure defers the next attempt by
    /// `REFRESH_RETRY_BACKOFF_SECS` and re-seals the unchanged payload; an
    /// `invalid_grant` marks the credential spent, re-seals nothing, and
    /// suppresses re-submission on this instance for the same window. The
    /// freshness gate decides whether a still-expired session may keep serving.
    ///
    /// Cross-replica topology: the cookie store has no shared server-side
    /// session, so two replicas can still both receive the pre-rotation cookie
    /// and only one can win at the provider. The loser sees `invalid_grant`
    /// and emits no `Set-Cookie`, which is what keeps the browser on the
    /// winner's rotated cookie; nothing here can hand the loser the winner's
    /// tokens. Sticky routing on the session cookie removes the residual
    /// duplicate submission entirely.
    async fn maybe_refresh_session(
        &self,
        payload: &mut SessionPayload,
        now: i64,
        proxy_hops: Option<u8>,
    ) -> RefreshOutcome {
        if now < payload.refresh_after_unix {
            return RefreshOutcome::UNCHANGED;
        }
        let Some(refresh_token) = payload.refresh_token_b64.clone() else {
            return RefreshOutcome::UNCHANGED;
        };
        let Some(discovery) = self.provider.discovery.load().as_ref().as_ref().cloned() else {
            return RefreshOutcome::UNCHANGED;
        };
        // Key the transition by the token's digest so the registry never holds
        // a raw credential; every cookie sealed from the same generation hashes
        // to the same flight.
        let flight_key: [u8; 32] = Sha256::digest(refresh_token.as_bytes());
        let flights = &self.session.refresh_flights;
        for _ in 0..REFRESH_FLIGHT_MAX_ELECTIONS {
            match flights.join(flight_key) {
                RefreshFlightRole::Leader { tx, slot } => {
                    let mut cleanup = RefreshFlightCleanup {
                        map: flights,
                        key: flight_key,
                        slot,
                        retain: false,
                        consumed_fallback: None,
                    };
                    let (outcome, published) = match self
                        .refresh_tokens(
                            &discovery,
                            &refresh_token,
                            payload,
                            now,
                            proxy_hops,
                            &mut cleanup.consumed_fallback,
                        )
                        .await
                    {
                        Ok(claims_refreshed) => {
                            let outcome = RefreshOutcome {
                                mutated: true,
                                refreshed: claims_refreshed,
                                must_not_reseal: false,
                            };
                            match self.seal_session_value(payload) {
                                Ok(sealed) => (
                                    outcome,
                                    RefreshFlightResult::Rotated {
                                        sealed,
                                        claims_refreshed,
                                    },
                                ),
                                // The rotation happened but nothing can carry
                                // it; the old token is spent either way.
                                Err(_) => (outcome, RefreshFlightResult::SpentCredential),
                            }
                        }
                        Err(RefreshFailure::InvalidGrant) => {
                            warn!(
                                plugin = "oidc_relying_party",
                                "OIDC token refresh rejected as invalid_grant; the spent refresh token is not re-sealed and the freshness gate decides whether the existing session may keep serving"
                            );
                            (
                                RefreshOutcome::SPENT_OR_UNKNOWN,
                                RefreshFlightResult::SpentCredential,
                            )
                        }
                        Err(RefreshFailure::Consumed(error)) => {
                            warn!(
                                plugin = "oidc_relying_party",
                                error = %error,
                                "OIDC token refresh was accepted by the provider but its response could not be adopted; the spent refresh token is dropped from the session and the freshness gate decides whether the existing claims may keep serving"
                            );
                            // The provider consumed the submitted token, so it
                            // must never be republished or resubmitted. The
                            // session keeps its existing, still-validated
                            // claims without a refresh token: it serves until
                            // those claims expire and then re-challenges. This
                            // request ran the grant that spent the token, so
                            // no successor exists for this cookie to overwrite.
                            payload.refresh_token_b64 = None;
                            match self.seal_session_value(payload) {
                                Ok(sealed) => (
                                    RefreshOutcome {
                                        mutated: true,
                                        refreshed: false,
                                        must_not_reseal: false,
                                    },
                                    RefreshFlightResult::Rotated {
                                        sealed,
                                        claims_refreshed: false,
                                    },
                                ),
                                Err(_) => (
                                    RefreshOutcome::SPENT_OR_UNKNOWN,
                                    RefreshFlightResult::SpentCredential,
                                ),
                            }
                        }
                        Err(RefreshFailure::Other(error)) => {
                            warn!(
                                plugin = "oidc_relying_party",
                                error = %error,
                                "OIDC token refresh failed; the freshness gate decides whether the existing session may keep serving"
                            );
                            payload.refresh_after_unix = now + REFRESH_RETRY_BACKOFF_SECS;
                            (
                                RefreshOutcome {
                                    mutated: true,
                                    refreshed: false,
                                    must_not_reseal: false,
                                },
                                RefreshFlightResult::Deferred,
                            )
                        }
                    };
                    // Publish before retaining so a follower observing the
                    // record can never find the slot missing.
                    flights.publish(
                        flight_key,
                        &cleanup.slot,
                        &tx,
                        RefreshFlightRecord {
                            completed_at: Instant::now(),
                            result: published,
                        },
                    );
                    cleanup.retain = true;
                    return outcome;
                }
                RefreshFlightRole::Follower(mut rx) => match await_refresh_flight(&mut rx).await {
                    RefreshFlightWait::Published(record) => {
                        return self.adopt_refresh_flight(payload, &record, now);
                    }
                    RefreshFlightWait::LeaderGone => continue,
                    RefreshFlightWait::TimedOut => {
                        warn!(
                            plugin = "oidc_relying_party",
                            "coalesced OIDC token refresh outlived the follower wait bound; serving without a session update"
                        );
                        return RefreshOutcome::SPENT_OR_UNKNOWN;
                    }
                },
                RefreshFlightRole::Completed(record) => {
                    return self.adopt_refresh_flight(payload, &record, now);
                }
            }
        }
        warn!(
            plugin = "oidc_relying_party",
            "OIDC token refresh leader re-election budget exhausted; serving without a session update"
        );
        RefreshOutcome::SPENT_OR_UNKNOWN
    }

    /// Apply a coalesced refresh transition to a request that did not run the
    /// grant itself. A rotated winner is opened from its sealed form and its
    /// credential-bearing fields adopted; the request keeps its own issue and
    /// touch times so a newer sliding update in its cookie is not regressed.
    fn adopt_refresh_flight(
        &self,
        payload: &mut SessionPayload,
        record: &RefreshFlightRecord,
        now: i64,
    ) -> RefreshOutcome {
        match &record.result {
            RefreshFlightResult::Rotated {
                sealed,
                claims_refreshed,
            } => {
                let Some(winner) = self.open_session(sealed) else {
                    warn!(
                        plugin = "oidc_relying_party",
                        "coalesced OIDC refresh result did not open; serving without a session update"
                    );
                    // The winner rotated this generation; this request's copy
                    // of the refresh token is spent even though its state
                    // could not be adopted.
                    return RefreshOutcome::SPENT_OR_UNKNOWN;
                };
                payload.sub = winner.sub;
                payload.id_token_b64 = winner.id_token_b64;
                payload.access_token_b64 = winner.access_token_b64;
                payload.refresh_token_b64 = winner.refresh_token_b64;
                payload.expires_at_unix = winner.expires_at_unix;
                payload.claims_expires_at_unix = winner.claims_expires_at_unix;
                payload.refresh_after_unix = winner.refresh_after_unix;
                payload.last_touch_unix = payload.last_touch_unix.max(winner.last_touch_unix);
                payload.claims = winner.claims;
                RefreshOutcome {
                    mutated: true,
                    refreshed: *claims_refreshed,
                    must_not_reseal: false,
                }
            }
            RefreshFlightResult::SpentCredential => RefreshOutcome::SPENT_OR_UNKNOWN,
            RefreshFlightResult::Deferred => {
                payload.refresh_after_unix = now + REFRESH_RETRY_BACKOFF_SECS;
                RefreshOutcome {
                    mutated: true,
                    refreshed: false,
                    must_not_reseal: false,
                }
            }
        }
    }

    async fn refresh_tokens(
        &self,
        discovery: &DiscoveryDoc,
        refresh_token: &str,
        payload: &mut SessionPayload,
        now: i64,
        proxy_hops: Option<u8>,
        consumed_fallback: &mut Option<RefreshFlightResult>,
    ) -> Result<bool, RefreshFailure> {
        let params = vec![
            ("grant_type".to_string(), "refresh_token".to_string()),
            ("refresh_token".to_string(), refresh_token.to_string()),
            ("client_id".to_string(), self.provider.client_id.clone()),
        ];
        let response = self
            .post_token_endpoint(&discovery.token_endpoint, params, proxy_hops)
            .await?;
        if !response.status().is_success() {
            return Err(classify_refresh_failure(response).await);
        }
        // From here on the provider has accepted the grant: the submitted
        // refresh token is spent (and, with rotation, already replaced), so no
        // failure below may be retried with it. Arm the cancellation fallback
        // before the first post-grant await: if this request is dropped while
        // the body, JWKS, or UserInfo is pending, the flight publishes the
        // session with its refresh token dropped instead of letting a follower
        // resubmit the spent token.
        let mut dropped = payload.clone();
        dropped.refresh_token_b64 = None;
        *consumed_fallback = Some(match self.seal_session_value(&dropped) {
            Ok(sealed) => RefreshFlightResult::Rotated {
                sealed,
                claims_refreshed: false,
            },
            Err(_) => RefreshFlightResult::SpentCredential,
        });
        self.adopt_refresh_response(discovery, response, payload, now, proxy_hops)
            .await
            .map_err(RefreshFailure::Consumed)
    }

    /// Validate and adopt a 2xx refresh-grant response. Any `Err` means the
    /// grant was consumed but its result cannot be used; `payload` is mutated
    /// only after every fallible step has succeeded.
    async fn adopt_refresh_response(
        &self,
        discovery: &DiscoveryDoc,
        response: reqwest::Response,
        payload: &mut SessionPayload,
        now: i64,
        proxy_hops: Option<u8>,
    ) -> Result<bool, String> {
        let token: RefreshTokenResponse = read_bounded_json(response, MAX_TOKEN_RESPONSE_BYTES)
            .await
            .map_err(|_| r#"{"error":"Token refresh response parse failed"}"#.to_string())?;
        if !token.token_type.eq_ignore_ascii_case("bearer") {
            return Err(r#"{"error":"Invalid refresh token type"}"#.to_string());
        }
        let existing_claims_expires_at = stored_claims_expires_at(payload);
        let expires_at = expires_at_for_token(&token, now, self.session.ttl);
        // A refreshed ID token is optional; when present, re-validate it (bound to
        // the same subject, nonce only if carried) and adopt its claims so
        // scope/role checks and claim headers track current authorization.
        let claims_refreshed = if let Some(id_token) = token.id_token.as_deref() {
            let id_claims = self
                .verify_refreshed_id_token(id_token, &payload.sub, &payload.nonce)
                .await?;
            // Re-merge UserInfo with the new access token, mirroring the login
            // callback, so non-protected claims that only come from the UserInfo
            // endpoint (e.g. an `email` used in `claim_headers`) survive a refresh
            // instead of being reduced to ID-token-only claims.
            let merged = if let Some(userinfo_endpoint) = &discovery.userinfo_endpoint {
                match self
                    .fetch_userinfo(userinfo_endpoint, &token.access_token, proxy_hops)
                    .await
                {
                    Ok(Some(userinfo)) => merge_claims(id_claims, userinfo, &self.provider)?,
                    Ok(None) => id_claims,
                    Err(error) => {
                        warn!(
                            plugin = "oidc_relying_party",
                            error = %error,
                            "OIDC userinfo fetch failed during refresh; keeping refreshed ID token claims"
                        );
                        id_claims
                    }
                }
            } else {
                id_claims
            };
            payload.sub = required_subject(&merged, "Refreshed ID token")?.to_string();
            payload.id_token_b64 = id_token.to_string();
            payload.claims_expires_at_unix = claim_expiry(&merged).unwrap_or(expires_at);
            payload.claims = merged;
            true
        } else {
            payload.claims_expires_at_unix = existing_claims_expires_at.min(expires_at);
            false
        };
        payload.access_token_b64 = token.access_token;
        if let Some(rotated) = token.refresh_token {
            payload.refresh_token_b64 = Some(rotated);
        }
        payload.expires_at_unix = expires_at;
        payload.refresh_after_unix = next_refresh_after(
            expires_at.min(payload.claims_expires_at_unix),
            now,
            self.behavior.refresh_skew.as_secs() as i64,
        );
        payload.last_touch_unix = now;
        Ok(claims_refreshed)
    }

    fn resolve_identity(&self, claims: &Value, _consumer_index: &ConsumerIndex) -> VerifyOutcome {
        let identity = nonblank_identity(extract_claim_string(
            claims,
            &self.provider.consumer_identity_claim,
        ));
        let header = if self.provider.consumer_header_claim == self.provider.consumer_identity_claim
        {
            identity.clone()
        } else {
            extract_claim_string_exact(claims, &self.provider.consumer_header_claim)
                .or_else(|| identity.clone())
        };
        // OIDC subjects are provider-scoped and never map through the global
        // Consumer username index.
        let consumer = None;
        VerifyOutcome::success(consumer, identity, header)
    }

    fn challenge(&self, ctx: &mut RequestContext, clear: bool) -> PluginResult {
        if is_browser_request(ctx, &self.behavior) {
            // The sealed pending-flow cookie is deliberately host-only. Do not
            // start a flow when the configured callback host differs from the
            // host on which the browser would receive the cookie: the callback
            // could never return the sealed state, and restoring a parent Domain
            // would reintroduce sibling-host disclosure and overwrite attacks.
            let Some(request_host) = correlation_cookie_host_from_request(ctx) else {
                return reject(
                    400,
                    r#"{"error":"OIDC missing or malformed request authority"}"#.to_string(),
                );
            };
            if request_host != self.provider.redirect_cookie_host {
                return reject(
                    400,
                    r#"{"error":"OIDC callback host does not match request host"}"#.to_string(),
                );
            }
            let pending_cookies = self.pending_correlation_cookie_names(ctx);
            let created = match self.create_flow(ctx) {
                Ok(flow) => flow,
                Err(body) => return reject(503, body),
            };
            // Fail closed when no absolute IdP authorization URL can be built
            // (discovery not loaded yet or a malformed authorization_endpoint).
            // Redirecting to the relative post_login_default_path would send the
            // browser back to the protected app root and loop. Drop the just-inserted
            // state slot so an outage cannot exhaust the state cache.
            let Some(location) =
                self.authorization_url(&created.state, &created.code_verifier, &created.nonce)
            else {
                self.session.state_cache.take(&created.state);
                return reject(503, r#"{"error":"OIDC discovery unavailable"}"#.to_string());
            };
            let correlation_cookie =
                self.correlation_cookie(&created.state, &created.sealed_cookie);
            let mut cookie = correlation_cookie;
            if pending_cookies.len() >= MAX_PENDING_CORRELATION_COOKIES {
                for stale_name in pending_cookies
                    .iter()
                    .take(pending_cookies.len() - MAX_PENDING_CORRELATION_COOKIES + 1)
                {
                    cookie = join_set_cookies(
                        cookie,
                        format!(
                            "{stale_name}=; Max-Age=0; {}",
                            self.session.correlation_cookie_attrs
                        ),
                    );
                }
            }
            if clear {
                cookie = join_set_cookies(
                    cookie,
                    self.clear_session_cookies(ctx.headers.get("cookie").map(String::as_str)),
                );
            }
            redirect(self.behavior.challenge_html_status, &location, Some(cookie))
        } else {
            let mut headers = HashMap::new();
            headers.insert(
                "www-authenticate".to_string(),
                OIDC_INVALID_SESSION_CHALLENGE.to_string(),
            );
            if clear {
                headers.insert(
                    "set-cookie".to_string(),
                    self.clear_session_cookies(ctx.headers.get("cookie").map(String::as_str)),
                );
            }
            PluginResult::Reject {
                status_code: self.behavior.challenge_api_status,
                body: r#"{"error":"Authentication required"}"#.to_string(),
                headers,
            }
        }
    }

    fn create_flow(&self, ctx: &RequestContext) -> Result<CreatedFlow, String> {
        let state = random_b64(32)?;
        let code_verifier = random_b64(64)?;
        let nonce = random_b64(32)?;
        let original_url = self.pending_flow_original_url(ctx);
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let expires_at_unix = now.saturating_add(self.behavior.state_ttl.as_secs() as i64);
        let mut payload = PendingFlowPayload {
            version: PENDING_FLOW_PAYLOAD_VERSION,
            context_id: self.session.context_id.clone(),
            state: state.clone(),
            code_verifier: code_verifier.clone(),
            nonce: nonce.clone(),
            original_url,
            expires_at_unix,
        };
        // A post-login target is optional: when it would push the sealed
        // cookie past `session.max_cookie_bytes`, record the empty marker
        // (the callback then uses `post_login_default_path`) instead of
        // failing the challenge (GHSA-6rwj-gc4r-3jm9). Only a marker-only
        // payload that still does not fit, or a real serialization/sealing
        // failure, reaches the error path below.
        if !payload.original_url.is_empty() && !self.pending_flow_fits_cookie_budget(&payload) {
            payload.original_url.clear();
        }
        let sealed_cookie = self.seal_pending_flow(&payload)?;
        let sealed_binding_hash: [u8; 32] = Sha256::digest(sealed_cookie.as_bytes());
        let flow = FlowState {
            sealed_binding_hash,
            source_ip: crate::util::client_identity::rate_limit_client_ip_string(
                &ctx.client_ip,
                64,
            )
            .unwrap_or_else(|| ctx.client_ip.clone()),
            expires_at: Instant::now() + self.behavior.state_ttl,
        };
        insert_pending_flow_or_use_sealed_cookie(&self.session.state_cache, state.clone(), flow)?;
        Ok(CreatedFlow {
            state,
            code_verifier,
            nonce,
            sealed_cookie,
        })
    }

    /// Build the absolute IdP authorization URL for a browser challenge. Returns
    /// `None` when discovery has not loaded yet or the discovered
    /// `authorization_endpoint` fails to parse, so the caller fails closed instead
    /// of redirecting the browser to the protected app root (which would loop).
    fn authorization_url(&self, state: &str, code_verifier: &str, nonce: &str) -> Option<String> {
        let discovery = self.provider.discovery.load().as_ref().as_ref().cloned()?;
        let challenge = pkce_challenge(code_verifier);
        let mut url = Url::parse(&discovery.authorization_endpoint).ok()?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", &self.provider.client_id)
                .append_pair("redirect_uri", &self.provider.redirect_uri)
                .append_pair("scope", &self.provider.scopes.join(" "))
                .append_pair("state", state)
                .append_pair("nonce", nonce)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            if let Some(max_age) = self.provider.max_age_secs {
                query.append_pair("max_age", &max_age.to_string());
            }
            for (name, value) in &self.provider.authorization_params {
                query.append_pair(name, value);
            }
        }
        Some(url.to_string())
    }

    /// Whether `payload` serializes and its sealed, encoded form stays within
    /// `session.max_cookie_bytes`. `encoded_session_cookie_len` is an upper
    /// bound on the unpadded encoding the codec emits, so a payload that fits
    /// here also passes the codec's own cap.
    fn pending_flow_fits_cookie_budget(&self, payload: &PendingFlowPayload) -> bool {
        serde_json::to_vec(payload).is_ok_and(|bytes| {
            encoded_session_cookie_len(bytes.len()) <= self.session.max_cookie_bytes
        })
    }

    fn seal_pending_flow(&self, payload: &PendingFlowPayload) -> Result<String, String> {
        if payload.original_url.len() > MAX_PENDING_FLOW_ORIGINAL_URL_BYTES {
            return Err(r#"{"error":"OIDC pending redirect too large"}"#.to_string());
        }
        let bytes = serde_json::to_vec(payload)
            .map_err(|_| r#"{"error":"OIDC state creation failed"}"#.to_string())?;
        if encoded_session_cookie_len(bytes.len()) > self.session.max_cookie_bytes {
            return Err(r#"{"error":"OIDC state creation failed"}"#.to_string());
        }
        self.session.pending_codec.seal(&bytes).map_err(|error| {
            warn!(
                plugin = "oidc_relying_party",
                error = %error,
                max_cookie_bytes = self.session.max_cookie_bytes,
                "OIDC sealed pending-flow cookie exceeded max_cookie_bytes"
            );
            r#"{"error":"OIDC state creation failed"}"#.to_string()
        })
    }

    fn open_pending_flow(&self, sealed: &str, expected_state: &str) -> Option<PendingFlowPayload> {
        // Read bound, not the issuance cap: a reload that lowers
        // `max_cookie_bytes` must not fail logins already in flight.
        if sealed.is_empty() || sealed.len() > MAX_SESSION_COOKIE_READ_BYTES {
            return None;
        }
        let bytes = self.session.pending_codec.open(sealed)?;
        if bytes.len() > MAX_SESSION_COOKIE_READ_BYTES {
            return None;
        }
        let payload: PendingFlowPayload = serde_json::from_slice(&bytes).ok()?;
        if payload.version != PENDING_FLOW_PAYLOAD_VERSION
            || !constant_time_eq(
                payload.context_id.as_bytes(),
                self.session.context_id.as_bytes(),
            )
            || !constant_time_eq(payload.state.as_bytes(), expected_state.as_bytes())
            || payload.code_verifier.is_empty()
            || payload.nonce.is_empty()
            || payload.original_url.len() > MAX_PENDING_FLOW_ORIGINAL_URL_BYTES
        {
            return None;
        }
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        if payload.expires_at_unix <= now {
            return None;
        }
        Some(payload)
    }

    fn seal_session_cookie(&self, payload: &SessionPayload) -> Result<String, String> {
        self.seal_session_cookie_for_request(payload, None)
    }

    /// Seal `payload` into the newline-joined `Set-Cookie` line(s) that install
    /// it in the browser.
    ///
    /// Every line carries `Max-Age` = the session's remaining absolute
    /// lifetime, so `session.ttl_secs` survives a browser restart instead of
    /// ending with the browser session (MUSE-4). A sealed value whose single
    /// line would exceed `MAX_BROWSER_COOKIE_LINE_BYTES` is split into
    /// `<name>.0` … `<name>.N-1` chunk cookies (chunk `0` carries the `N.`
    /// count prefix); the AEAD tag over the whole value authenticates the
    /// reassembly, so a missing, reordered, or substituted chunk fails closed.
    /// `request_cookie` is the request's `Cookie` header: the representation
    /// not being emitted, and any chunk beyond the new count that the browser
    /// still holds, are expired in the same response so a stale form can never
    /// shadow the new one.
    fn seal_session_cookie_for_request(
        &self,
        payload: &SessionPayload,
        request_cookie: Option<&str>,
    ) -> Result<String, String> {
        let value = self.seal_session_value(payload)?;
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let remaining = payload
            .issued_at_unix
            .saturating_add(self.session.ttl.as_secs() as i64)
            .saturating_sub(now)
            .clamp(0, MAX_SESSION_TTL_SECS as i64);
        let name = self.session.cookie_name.as_str();
        let attrs = self.session.cookie_attrs.as_str();
        let single_line_len = name
            .len()
            .saturating_add("=".len())
            .saturating_add(value.len())
            .saturating_add(SESSION_COOKIE_MAX_AGE_ATTR_BYTES)
            .saturating_add("; ".len())
            .saturating_add(attrs.len());
        let mut lines: Vec<String> = Vec::new();
        if single_line_len <= MAX_BROWSER_COOKIE_LINE_BYTES {
            lines.push(format!("{name}={value}; Max-Age={remaining}; {attrs}"));
            for index in present_session_chunk_indices(request_cookie, name) {
                lines.push(format!(
                    "{}=; Max-Age=0; {attrs}",
                    session_chunk_cookie_name(name, index)
                ));
            }
            return Ok(lines.join("\n"));
        }

        let chunk_capacity = self.session.chunk_value_bytes;
        let first_capacity = chunk_capacity.saturating_sub(SESSION_COOKIE_CHUNK_COUNT_PREFIX_BYTES);
        if first_capacity == 0 {
            return Err(r#"{"error":"OIDC session exceeds browser cookie limits"}"#.to_string());
        }
        // The sealed value is base64url, so every byte is ASCII and any byte
        // offset is a character boundary.
        let bytes = value.as_bytes();
        let mut parts: Vec<&str> = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let capacity = if parts.is_empty() {
                first_capacity
            } else {
                chunk_capacity
            };
            let end = offset.saturating_add(capacity).min(bytes.len());
            let part = value.get(offset..end).ok_or_else(|| {
                r#"{"error":"OIDC session exceeds browser cookie limits"}"#.to_string()
            })?;
            parts.push(part);
            offset = end;
        }
        let count = parts.len();
        if !(2..=MAX_SESSION_COOKIE_CHUNKS).contains(&count) {
            warn!(
                plugin = "oidc_relying_party",
                chunks = count,
                max_chunks = MAX_SESSION_COOKIE_CHUNKS,
                "OIDC sealed session does not fit the bounded chunk-cookie count"
            );
            return Err(r#"{"error":"OIDC session exceeds browser cookie limits"}"#.to_string());
        }
        for (index, part) in parts.iter().enumerate() {
            let chunk_name = session_chunk_cookie_name(name, index);
            if index == 0 {
                lines.push(format!(
                    "{chunk_name}={count}.{part}; Max-Age={remaining}; {attrs}"
                ));
            } else {
                lines.push(format!("{chunk_name}={part}; Max-Age={remaining}; {attrs}"));
            }
        }
        // Expire the unchunked form and any longer previous chunk set.
        lines.push(format!("{name}=; Max-Age=0; {attrs}"));
        for index in present_session_chunk_indices(request_cookie, name) {
            if index >= count {
                lines.push(format!(
                    "{}=; Max-Age=0; {attrs}",
                    session_chunk_cookie_name(name, index)
                ));
            }
        }
        Ok(lines.join("\n"))
    }

    /// The request's sealed session value: the unchunked `<name>` cookie, or the
    /// value reassembled from `<name>.0` … `<name>.N-1`.
    ///
    /// `None` means the browser presented no session cookie at all. A chunk set
    /// that is incomplete, malformed, or over `session.max_cookie_bytes`
    /// yields an empty value, which never opens, so the caller challenges and
    /// clears it exactly like any other invalid session cookie. Reassembly
    /// allocates only for a chunked session.
    fn session_cookie_value<'a>(&self, ctx: &'a RequestContext) -> Option<Cow<'a, str>> {
        let header = ctx.headers.get("cookie")?;
        let name = self.session.cookie_name.as_str();
        let unchunked = cookie_value_in(header, name);
        if let Some(value) = unchunked.filter(|value| !value.is_empty()) {
            return Some(Cow::Borrowed(value));
        }
        let first_name = session_chunk_cookie_name(name, 0);
        let Some(first) = cookie_value_in(header, &first_name) else {
            return unchunked.map(Cow::Borrowed);
        };
        let Some(value) = self.reassemble_session_chunks(header, name, first) else {
            return Some(Cow::Borrowed(""));
        };
        Some(Cow::Owned(value))
    }

    fn reassemble_session_chunks(&self, header: &str, name: &str, first: &str) -> Option<String> {
        let (count, first_part) = first.split_once('.')?;
        if count.len() != 1 || !count.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let count: usize = count.parse().ok()?;
        if !(2..=MAX_SESSION_COOKIE_CHUNKS).contains(&count) {
            return None;
        }
        // Bound reassembly by the largest value any admitted configuration can
        // issue, not by this instance's issuance cap: lowering
        // `max_cookie_bytes` on a reload must not invalidate sessions an
        // earlier generation legitimately issued (PR6833-SOL-3).
        let max = MAX_SESSION_COOKIE_READ_BYTES;
        if first_part.len() > max {
            return None;
        }
        let mut value = String::with_capacity(max.min(first_part.len().saturating_mul(count)));
        value.push_str(first_part);
        for index in 1..count {
            let part = cookie_value_in(header, &session_chunk_cookie_name(name, index))?;
            if part.is_empty() || value.len().saturating_add(part.len()) > max {
                return None;
            }
            value.push_str(part);
        }
        Some(value)
    }

    /// Seal a payload to its cookie value (without name and attributes). Also
    /// the form a coalesced refresh publishes to its followers, so the shared
    /// record carries ciphertext rather than raw tokens.
    fn seal_session_value(&self, payload: &SessionPayload) -> Result<String, String> {
        let bytes = serde_json::to_vec(payload)
            .map_err(|_| r#"{"error":"Session creation failed"}"#.to_string())?;
        let estimated_cookie_value_len = encoded_session_cookie_len(bytes.len());
        if estimated_cookie_value_len > self.session.max_cookie_bytes {
            // Refuse with a named cause rather than minting a session the
            // browser cannot hold. The callback answers this instead of
            // redirecting into a login loop (SOL-4).
            warn!(
                plugin = "oidc_relying_party",
                estimated_cookie_value_len,
                max_cookie_bytes = self.session.max_cookie_bytes,
                "OIDC sealed session exceeds session.max_cookie_bytes; raise the cap or reduce the provider's token and claim sizes"
            );
            return Err(r#"{"error":"OIDC session exceeds session.max_cookie_bytes"}"#.to_string());
        }
        if estimated_cookie_value_len.saturating_mul(4) >= self.session.max_cookie_bytes * 3 {
            warn!(
                plugin = "oidc_relying_party",
                estimated_cookie_value_len,
                max_cookie_bytes = self.session.max_cookie_bytes,
                "OIDC sealed session cookie is near max_cookie_bytes"
            );
        }
        let value = self.session.codec.seal(&bytes).map_err(|error| {
            warn!(
                plugin = "oidc_relying_party",
                error = %error,
                max_cookie_bytes = self.session.max_cookie_bytes,
                "OIDC sealed session cookie exceeded max_cookie_bytes"
            );
            r#"{"error":"Session creation failed"}"#.to_string()
        })?;
        Ok(value)
    }

    pub(crate) fn sealed_refresh_session_cookie_for_tests(
        &self,
        claims: Value,
        refresh_token: Option<String>,
        refresh_due: bool,
        rolling_due: bool,
    ) -> Result<String, String> {
        let payload = self.session_payload_for_tests(
            claims,
            rolling_due,
            refresh_token.as_deref(),
            refresh_due,
        )?;
        self.seal_session_cookie(&payload)
    }

    pub(crate) fn sealed_session_cookie_for_tests(
        &self,
        claims: Value,
        require_rolling_update: bool,
    ) -> Result<String, String> {
        let payload =
            self.session_payload_for_tests(claims, require_rolling_update, None, false)?;
        self.seal_session_cookie(&payload)
    }

    pub(crate) fn sealed_due_refresh_session_cookie_for_tests(
        &self,
        claims: Value,
        refresh_token: &str,
    ) -> Result<String, String> {
        let payload = self.session_payload_for_tests(claims, false, Some(refresh_token), true)?;
        self.seal_session_cookie(&payload)
    }

    fn session_payload_for_tests(
        &self,
        claims: Value,
        require_rolling_update: bool,
        refresh_token: Option<&str>,
        refresh_due: bool,
    ) -> Result<SessionPayload, String> {
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let expires_at = claim_expiry(&claims).unwrap_or(now + 3600);
        let sub = required_subject(&claims, "ID token")?.to_string();
        let touch_age = if require_rolling_update {
            (self.session.idle_ttl.as_secs() as i64 / 2).max(1)
        } else {
            0
        };
        Ok(SessionPayload {
            version: SESSION_PAYLOAD_VERSION,
            context_id: self.session.context_id.clone(),
            sub,
            id_token_b64: "test-id-token".to_string(),
            access_token_b64: "test-access-token".to_string(),
            refresh_token_b64: refresh_token.map(str::to_string),
            expires_at_unix: expires_at,
            claims_expires_at_unix: expires_at,
            refresh_after_unix: if refresh_due { now - 1 } else { expires_at },
            issued_at_unix: now - touch_age,
            last_touch_unix: now - touch_age,
            nonce: "test-nonce".to_string(),
            auth_time_unix: claims
                .get("auth_time")
                .and_then(|value| numeric_date_seconds(value, NumericDateBound::Upper)),
            claims,
        })
    }

    pub(crate) fn open_session_cookie_for_tests(&self, cookie: &str) -> Option<Value> {
        let cookie_pair = cookie.split(';').next()?;
        let (_, value) = cookie_pair.split_once('=')?;
        let payload = self.open_session(value)?;
        serde_json::to_value(payload).ok()
    }

    pub(crate) fn session_state_from_set_cookie_for_tests(
        &self,
        set_cookie: &str,
    ) -> Option<(String, Option<String>, i64)> {
        let prefix = format!("{}=", self.session.cookie_name);
        let cookie = set_cookie
            .split('\n')
            .find(|cookie| cookie.trim_start().starts_with(&prefix))?;
        let value = cookie.split(';').next()?.split_once('=')?.1;
        let payload = self.open_session(value)?;
        Some((
            payload.access_token_b64,
            payload.refresh_token_b64,
            payload.refresh_after_unix,
        ))
    }

    /// Whether the discovery task published a document within `wait`, without
    /// consuming the plugin. A refused document is retried with backoff, so
    /// the task itself never ends on refusal.
    pub(crate) async fn discovery_published_within_for_tests(&self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if self.provider.discovery.load().as_ref().is_some() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub(crate) async fn resolved_discovery_endpoints_for_tests(
        mut self,
    ) -> Option<(Option<String>, Option<String>)> {
        if let Some(task) = self.discovery_task.take() {
            let _ = task.await;
        }
        let doc = self.provider.discovery.load();
        let doc = doc.as_ref().as_ref()?;
        Some((
            doc.userinfo_endpoint.clone(),
            doc.end_session_endpoint.clone(),
        ))
    }

    fn open_session(&self, value: &str) -> Option<SessionPayload> {
        let bytes = self.session.codec.open(value)?;
        let payload: SessionPayload = serde_json::from_slice(&bytes).ok()?;
        if payload.version != SESSION_PAYLOAD_VERSION
            || !constant_time_eq(
                payload.context_id.as_bytes(),
                self.session.context_id.as_bytes(),
            )
        {
            return None;
        }
        Some(payload)
    }

    /// Expire the session cookie, plus every chunk cookie of a split session
    /// that the request carried.
    fn clear_session_cookies(&self, request_cookie: Option<&str>) -> String {
        let name = self.session.cookie_name.as_str();
        let attrs = self.session.cookie_attrs.as_str();
        let mut cleared = format!("{name}=; Max-Age=0; {attrs}");
        for index in present_session_chunk_indices(request_cookie, name) {
            cleared.push('\n');
            cleared.push_str(&session_chunk_cookie_name(name, index));
            cleared.push_str("=; Max-Age=0; ");
            cleared.push_str(attrs);
        }
        cleared
    }

    /// Remove this plugin's own cookies from the backend-visible `Cookie`
    /// header, leaving every unrelated application cookie intact.
    ///
    /// Encryption protects the session cookie's contents but not its replay: a
    /// less-trusted or compromised backend that captures the sealed value can
    /// present it to any other route governed by the same OIDC policy and be
    /// authenticated as that user, without the encryption key and without the
    /// user ever authenticating to it. Runs in `before_proxy`, so authentication
    /// has already read whatever it needed from the original request.
    fn strip_plugin_cookies(&self, headers: &mut HashMap<String, String>) {
        let mut emptied: Vec<String> = Vec::new();
        for (name, value) in headers.iter_mut() {
            if !name.eq_ignore_ascii_case("cookie") || !self.owns_any_cookie(value) {
                continue;
            }
            let mut retained = String::with_capacity(value.len());
            for segment in value.split(';') {
                let segment = segment.trim();
                if segment.is_empty() || self.owns_cookie_segment(segment) {
                    continue;
                }
                if !retained.is_empty() {
                    retained.push_str("; ");
                }
                retained.push_str(segment);
            }
            if retained.is_empty() {
                emptied.push(name.clone());
            } else {
                *value = retained;
            }
        }
        for name in emptied {
            headers.remove(&name);
        }
    }

    /// Whether a `Cookie` header value carries any cookie this plugin owns.
    fn owns_any_cookie(&self, header_value: &str) -> bool {
        header_value
            .split(';')
            .any(|segment| self.owns_cookie_segment(segment))
    }

    /// Whether one `Cookie` header segment names a cookie this plugin instance
    /// owns: its gateway session cookie, or one of its sealed pending-flow
    /// correlation cookies (whose names all share an instance-specific prefix).
    fn owns_cookie_segment(&self, segment: &str) -> bool {
        let segment = segment.trim();
        let name = segment.split_once('=').map_or(segment, |(name, _)| name);
        name == self.session.cookie_name
            || session_chunk_index(name, &self.session.cookie_name).is_some()
            || name
                .strip_prefix(self.session.correlation_cookie_name_prefix.as_str())
                .is_some_and(is_derived_correlation_cookie_suffix)
    }

    fn correlation_cookie_name(&self, state: &str) -> String {
        let state_hash: [u8; 32] = Sha256::digest(state.as_bytes());
        derived_cookie_name(&self.session.correlation_cookie_name_prefix, &state_hash)
    }

    fn correlation_cookie(&self, state: &str, value: &str) -> String {
        format!(
            "{}={value}; Max-Age={}; {}",
            self.correlation_cookie_name(state),
            self.behavior.state_ttl.as_secs(),
            self.session.correlation_cookie_attrs
        )
    }

    fn clear_correlation_cookie(&self, state: &str) -> String {
        format!(
            "{}=; Max-Age=0; {}",
            self.correlation_cookie_name(state),
            self.session.correlation_cookie_attrs
        )
    }

    fn pending_correlation_cookie_names(&self, ctx: &RequestContext) -> Vec<String> {
        let Some(cookie) = ctx.headers.get("cookie") else {
            return Vec::new();
        };
        cookie
            .split(';')
            .filter_map(|segment| segment.trim().split_once('=').map(|(name, _)| name.trim()))
            .filter(|name| {
                name.strip_prefix(self.session.correlation_cookie_name_prefix.as_str())
                    .is_some_and(is_derived_correlation_cookie_suffix)
            })
            .map(str::to_string)
            .collect()
    }

    fn callback_reject(
        &self,
        status_code: u16,
        body: String,
        correlation_state: Option<&str>,
    ) -> PluginResult {
        let mut headers = HashMap::new();
        if let Some(state) = correlation_state {
            headers.insert(
                "set-cookie".to_string(),
                self.clear_correlation_cookie(state),
            );
        }
        PluginResult::Reject {
            status_code,
            body,
            headers,
        }
    }

    /// Decide where the browser lands after a successful callback: the
    /// trusted target recorded in the pending flow, else
    /// `behavior.post_login_default_path`.
    ///
    /// The stored target is re-validated here, not trusted because it was
    /// sealed, so pending flows issued before a policy or version change are
    /// judged by the current rules. An empty stored target (recorded when the
    /// challenge's target was refused or too large) always falls back.
    fn sanitize_redirect(&self, original: &str) -> String {
        self.trusted_redirect_target(original)
            .unwrap_or_else(|| self.behavior.post_login_default_path.clone())
    }

    /// The canonical post-login target for `original`, or `None` when it is
    /// not a trusted target.
    ///
    /// A target is trusted only as an origin, not just a host name (MUSE-6):
    /// it must use the same scheme as `redirect_uri` (so an `https` login can
    /// never be sent on to `http`), carry no userinfo, and match a
    /// `behavior.trusted_redirect_hosts` entry by host *and* effective port —
    /// an entry without a port admits only the scheme's default port, and
    /// `host:port` admits exactly that port (`host:443` is the same origin as
    /// `host` under `https`). The `redirect_uri`'s own origin is always in that
    /// list (added at construction).
    ///
    /// The value returned is the parser's canonical serialization of the URL
    /// that was validated, never the raw input (GHSA-6rwj-gc4r-3jm9), and a
    /// raw input carrying ASCII control characters or a backslash is refused
    /// before parsing because the WHATWG parser silently rewrites both.
    fn trusted_redirect_target(&self, original: &str) -> Option<String> {
        if !is_unambiguous_redirect_text(original) {
            return None;
        }
        let parsed = Url::parse(original).ok()?;
        let host = parsed.host_str()?;
        let callback_scheme = Url::parse(&self.provider.redirect_uri)
            .map(|callback| callback.scheme().to_string())
            .unwrap_or_default();
        if parsed.scheme() != callback_scheme
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return None;
        }
        // Same `host:effective-port` form the allowlist was normalized to.
        let port = parsed.port_or_known_default()?;
        let authority = format!("{host}:{port}");
        if !self.behavior.trusted_redirect_hosts.contains(&authority) {
            return None;
        }
        // Emit exactly the URL that was judged. The serialization is ASCII
        // with no controls, but verify it is a header value anyway so a
        // `Location` can never be silently dropped downstream.
        let canonical = String::from(parsed);
        let header_safe = crate::util::http_headers::header_value_from_text(&canonical).is_ok();
        header_safe.then_some(canonical)
    }

    /// The post-login target sealed into the pending flow: the canonical
    /// trusted target when it fits `MAX_PENDING_FLOW_ORIGINAL_URL_BYTES`, else
    /// the empty marker that resolves to `behavior.post_login_default_path`
    /// at the callback (`create_flow` also falls back to the marker when the
    /// target would exceed the encoded cookie budget). Refused text is never sealed, so hostile redirect
    /// parameters cannot inflate the correlation cookie past its budget, and
    /// the fallback stays the configured (relative) default path rather than
    /// an absolute URL on the challenge's authority (GHSA-6rwj-gc4r-3jm9).
    fn pending_flow_original_url(&self, ctx: &RequestContext) -> String {
        self.trusted_redirect_target(&original_url(ctx, &self.behavior))
            .filter(|target| target.len() <= MAX_PENDING_FLOW_ORIGINAL_URL_BYTES)
            .unwrap_or_default()
    }
}

impl Drop for OidcRelyingParty {
    fn drop(&mut self) {
        // Serialize retirement with the discovery task's final publication.
        // Whichever side acquires the gate second observes the other: a task
        // that lost the race sees `owner_live == false`, while retirement
        // that lost the race withdraws the contribution the task just added.
        let _publication = match self.jwks_publication_gate.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        self.jwks_owner_live.store(false, Ordering::Release);
        if let Some(task) = self.discovery_task.take() {
            task.abort();
        }
        // The discovery task shares this slot and `abort()` is not
        // synchronous, so withdraw this generation's contribution explicitly
        // rather than waiting for the task's reference to go away.
        clear_late_active_requirement(&self.jwks_late_active);
    }
}

#[async_trait]
impl super::Plugin for OidcRelyingParty {
    fn name(&self) -> &str {
        "oidc_relying_party"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }
    fn is_auth_plugin(&self) -> bool {
        true
    }
    fn authentication_challenge(&self) -> Option<&'static str> {
        Some(OIDC_AUTHENTICATION_CHALLENGE)
    }
    fn priority(&self) -> u16 {
        super::priority::OIDC_RELYING_PARTY
    }
    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        let mut hooks = crate::plugins::PluginHooks::ON_REQUEST_RECEIVED
            | crate::plugins::PluginHooks::AFTER_PROXY;
        if self.modifies_request_headers() {
            hooks |= crate::plugins::PluginHooks::BEFORE_PROXY;
        }
        hooks
    }
    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        crate::plugins::HTTP_FAMILY_PROTOCOLS
    }
    async fn on_request_received(&self, ctx: &mut RequestContext) -> PluginResult {
        if ctx.path == self.provider.callback_path {
            // The shared proxy deliberately defers query materialization until
            // after this phase. The callback is the one request-received hook
            // that needs decoded parameters, so materialize here once; the
            // later shared call is idempotent and the raw query remains intact.
            ctx.materialize_query_params();
            self.handle_callback(ctx).await
        } else if ctx.path == self.provider.logout_path {
            // Logout deletes the session, revokes its refresh token, and ends
            // the provider session, so a cross-site link or form must not be
            // able to trigger it (issue #6660). GET/HEAD require a browser
            // `Sec-Fetch-Site` proving a same-origin or user-initiated
            // navigation; POST is refused only when the browser reports a
            // cross-site or same-site (sibling-host) origin, so a non-browser
            // client can still POST. Nothing is cleared or contacted on refusal.
            if let Some(refusal) = logout_request_refusal(ctx) {
                return refusal;
            }
            let mut headers = HashMap::new();
            headers.insert(
                "set-cookie".to_string(),
                self.clear_session_cookies(ctx.headers.get("cookie").map(String::as_str)),
            );
            let payload = self
                .session_cookie_value(ctx)
                .and_then(|value| self.open_session(&value));
            let discovery = self.provider.discovery.load_full();
            if self.behavior.rp_initiated_logout
                && let Some(payload) = payload
                && let Some(discovery) = discovery.as_ref().as_ref()
            {
                if let Some(endpoint) = &discovery.revocation_endpoint
                    && let Some(token) = payload.refresh_token_b64.as_deref()
                {
                    // Best-effort RFC 7009 revocation: reuse client authentication,
                    // cap the entire operation, and never read or log response bodies.
                    let params = vec![
                        ("token".to_string(), token.to_string()),
                        ("token_type_hint".to_string(), "refresh_token".to_string()),
                        ("client_id".to_string(), self.provider.client_id.clone()),
                    ];
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        self.post_token_endpoint(
                            endpoint,
                            params,
                            crate::proxy::hop_limit::plugin_call_proxy_hops(ctx),
                        ),
                    )
                    .await;
                }
                if let Some(end_session) = &discovery.end_session_endpoint
                    && let Ok(mut url) = Url::parse(end_session)
                    && !payload.id_token_b64.is_empty()
                {
                    url.query_pairs_mut()
                        .append_pair("id_token_hint", &payload.id_token_b64)
                        .append_pair("client_id", &self.provider.client_id);
                    if let Some(redirect_uri) = &self.provider.post_logout_redirect_uri {
                        url.query_pairs_mut()
                            .append_pair("post_logout_redirect_uri", redirect_uri);
                    }
                    headers.insert("location".to_string(), url.to_string());
                    return PluginResult::Reject {
                        status_code: 302,
                        body: String::new(),
                        headers,
                    };
                }
            }
            // A reject without `content-type` is labelled `application/json`
            // by the frontend, which would make a browser show the markup.
            headers.insert(
                "content-type".to_string(),
                "text/html; charset=utf-8".to_string(),
            );
            PluginResult::Reject {
                status_code: 200,
                body: "<html><body>Logged out</body></html>".to_string(),
                headers,
            }
        } else {
            PluginResult::Continue
        }
    }
    async fn authenticate(
        &self,
        ctx: &mut RequestContext,
        consumer_index: &ConsumerIndex,
    ) -> PluginResult {
        self.run_session_auth(ctx, consumer_index).await
    }
    fn modifies_request_headers(&self) -> bool {
        self.session.hide_session_cookie
            || !self.provider.claim_headers.is_empty()
            || self.provider.forward_access_token
    }
    /// The owned claim destinations, plus `Cookie` when the session cookie is
    /// hidden from the backend (issue #6022) and `Authorization` when the
    /// session's access token is relayed upstream.
    fn modified_request_header_names(&self) -> Option<Vec<String>> {
        let mut names: Vec<String> = self
            .provider
            .claim_header_destinations
            .names()
            .map(str::to_string)
            .collect();
        if self.session.hide_session_cookie {
            names.push("cookie".to_string());
        }
        if self.provider.forward_access_token {
            names.push("authorization".to_string());
        }
        Some(names)
    }
    /// A trigger-skipped instance still strips its owned claim destinations,
    /// so a client copy is never forwarded as a gateway claim assertion. It
    /// leaves `Authorization` alone: the relayed access token is a credential
    /// the backend verifies, owned only on requests this instance runs for, so
    /// a request its trigger hands to another authenticator keeps that
    /// mechanism's `Authorization`.
    fn sanitize_owned_request_headers(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) {
        sanitize_claim_header_destinations(ctx, headers, &self.provider.claim_header_destinations);
    }
    /// Every owned claim destination, for the route's request-trailer strip
    /// list: a trailer can never restate a gateway claim assertion.
    fn owned_request_assertion_header_names(&self) -> Vec<String> {
        let destinations = &self.provider.claim_header_destinations;
        destinations.names().map(str::to_string).collect()
    }
    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Every HTTP-family dispatcher — H1/H2, the H3 cross-protocol bridge,
        // gRPC, and the WebSocket handshake — builds its backend request from
        // the header map this phase produces, so one strip covers them all.
        if self.session.hide_session_cookie {
            self.strip_plugin_cookies(headers);
        }
        apply_claim_headers_from_context(ctx, headers, &self.provider.claim_header_destinations);
        if self.provider.forward_access_token {
            // The backend `Authorization` header is gateway-owned on every
            // request this instance runs for: every client copy (any case) is
            // removed first, so a
            // request whose accepted principal is not this session — or a
            // session without a relayable token — never forwards
            // client-supplied credentials in its place.
            headers.retain(|name, _| !name.eq_ignore_ascii_case("authorization"));
            if let Some(authorization) = ctx.metadata.get(UPSTREAM_ACCESS_TOKEN_METADATA_KEY) {
                headers.insert("authorization".to_string(), authorization.clone());
            }
        }
        PluginResult::Continue
    }
    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Emit the rolling-session cookie re-sealed during `authenticate`.
        // Appended (newline-joined) so a backend `Set-Cookie` is preserved; the
        // downstream response builder splits these back into separate headers.
        if let Some(cookie) = ctx.metadata.remove(SESSION_SET_COOKIE_METADATA_KEY) {
            response_headers
                .entry("set-cookie".to_string())
                .and_modify(|existing| {
                    existing.push('\n');
                    existing.push_str(&cookie);
                })
                .or_insert(cookie);
        }
        PluginResult::Continue
    }
    /// Successful H1 Upgrade and H2/H3 Extended CONNECT handshakes bypass
    /// `after_proxy`, but `authenticate` may already have rotated the refresh
    /// token or slid the idle window for this handshake. Deliver the staged
    /// session cookie here so the browser does not keep the spent credential
    /// (SOL-1). Appended, so any other `Set-Cookie` on the handshake survives.
    fn apply_websocket_handshake_response_headers(
        &self,
        ctx: &RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) {
        if let Some(cookie) = ctx.metadata.get(SESSION_SET_COOKIE_METADATA_KEY) {
            // The staged cookie is request-scoped, not instance-scoped, and
            // this hook cannot consume it, so a second instance on the same
            // route must not append it again.
            if response_headers
                .get("set-cookie")
                .is_some_and(|existing| existing.contains(cookie.as_str()))
            {
                return;
            }
            response_headers
                .entry("set-cookie".to_string())
                .and_modify(|existing| {
                    existing.push('\n');
                    existing.push_str(cookie);
                })
                .or_insert_with(|| cookie.clone());
        }
    }
    fn applies_after_proxy_on_reject(&self) -> bool {
        // A successful OIDC attempt may have rotated the upstream refresh token
        // before a later plugin rejected the request; the client must still
        // receive the staged cookie so it does not keep replaying a now-invalid
        // token. OIDC's own scope/role rejection carries the same update in its
        // attempt-scoped rejection headers instead.
        true
    }
    fn warmup_hostnames(&self) -> Vec<String> {
        let mut hosts = self.provider.warmup_hostnames.clone();
        if let Some(discovery) = self.provider.discovery.load().as_ref().as_ref() {
            for url in [
                &discovery.authorization_endpoint,
                &discovery.token_endpoint,
                &discovery.jwks_uri,
            ] {
                // A managed JWKS source is read from the local store, never
                // dialed, so it contributes no DNS warmup host.
                if is_managed_jwks_source(url) {
                    continue;
                }
                if let Some(host) = hostname_from_url(url)
                    && !hosts.iter().any(|known| known == &host)
                {
                    hosts.push(host);
                }
            }
        }
        hosts
    }
    fn requires_decoded_query_params(&self) -> bool {
        true
    }
    fn active_jwks_uris(&self) -> Vec<String> {
        self.provider
            .jwks_store
            .load()
            .as_ref()
            .as_ref()
            .filter(|store| store.is_refreshable())
            .map(|store| vec![store.jwks_uri().to_string()])
            .unwrap_or_default()
    }
    fn active_jwks_refresh_requirements(&self) -> Vec<(String, JwksRefreshRequirement)> {
        self.active_jwks_uris()
            .into_iter()
            .map(|uri| (uri, oidc_jwks_requirement()))
            .collect()
    }

    fn commit_background_tasks(&self) {
        let _publication = match self.jwks_publication_gate.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        self.jwks_committed.store(true, Ordering::Release);
        // Close the window where discovery resolved between this generation's
        // publication reconciliation and this commit: the store is already in
        // the slot, so register its contribution here instead of waiting for
        // another reload.
        let guard = self.provider.jwks_store.load();
        if let Some(store) = guard
            .as_ref()
            .as_ref()
            .filter(|store| store.is_refreshable())
        {
            publish_late_active_requirement(
                &self.jwks_late_active,
                store.jwks_uri(),
                oidc_jwks_requirement(),
            );
        }
    }
}

impl StateCache {
    fn new(
        max_entries: usize,
        max_entries_per_source: usize,
        ttl: Duration,
        shard_amount: usize,
    ) -> Self {
        Self {
            entries: DashMap::with_shard_amount(shard_amount),
            overflow: DashMap::with_shard_amount(shard_amount),
            active_overflow: AtomicUsize::new(0),
            spent: DashMap::with_shard_amount(shard_amount),
            expiry_buckets: DashMap::with_shard_amount(shard_amount),
            per_source_entries: DashMap::with_shard_amount(shard_amount),
            active_entries: AtomicUsize::new(0),
            active_spent: AtomicUsize::new(0),
            last_evicted_bucket: AtomicU64::new(0),
            origin: Instant::now(),
            max_entries,
            max_entries_per_source,
            shard_amount,
            ttl,
        }
    }
    fn insert(&self, state: String, flow: FlowState) -> Result<(), String> {
        self.evict_expired();
        if self
            .active_entries
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < self.max_entries).then_some(active + 1)
            })
            .is_err()
        {
            return Err(STATE_CACHE_FULL_ERROR.to_string());
        }
        if !self.reserve_source(&flow.source_ip) {
            decrement_atomic(&self.active_entries);
            return Err(r#"{"error":"Too many pending OIDC logins"}"#.to_string());
        }
        let expiry_bucket = self.bucket_for(flow.expires_at);
        if let Some(replaced) = self.entries.insert(state.clone(), flow) {
            decrement_atomic(&self.active_entries);
            self.release_source(&replaced.source_ip);
            self.remove_expiry_record(&state, replaced.expires_at);
        }
        self.expiry_buckets
            .entry(expiry_bucket)
            .or_insert_with(|| Arc::new(DashMap::with_shard_amount(self.shard_amount)))
            .insert(state, ());
        Ok(())
    }
    /// Admit a login start while the replay cache is full (MUSE-2).
    ///
    /// The per-source cap is evaluated first and the slot stays charged until
    /// the flow expires or its callback arrives, so a saturated replay cache
    /// can no longer let one source start unbounded flows. The sealed-only
    /// allowance is itself bounded by `max_entries`; once both are full a new
    /// login start is refused.
    fn admit_sealed_only(&self, state: String, flow: FlowState) -> Result<(), String> {
        if !self.reserve_source(&flow.source_ip) {
            return Err(r#"{"error":"Too many pending OIDC logins"}"#.to_string());
        }
        if self
            .active_overflow
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < self.max_entries).then_some(active + 1)
            })
            .is_err()
        {
            self.release_source(&flow.source_ip);
            return Err(STATE_CACHE_FULL_ERROR.to_string());
        }
        let expiry_bucket = self.bucket_for(flow.expires_at);
        if let Some(replaced) = self.overflow.insert(state.clone(), flow) {
            decrement_atomic(&self.active_overflow);
            self.release_source(&replaced.source_ip);
            self.remove_expiry_record(&state, replaced.expires_at);
        }
        self.expiry_buckets
            .entry(expiry_bucket)
            .or_insert_with(|| Arc::new(DashMap::with_shard_amount(self.shard_amount)))
            .insert(state, ());
        Ok(())
    }

    fn take(&self, state: &str) -> Option<FlowState> {
        if let Some((_, flow)) = self.entries.remove(state) {
            self.remove_expiry_record(state, flow.expires_at);
            decrement_atomic(&self.active_entries);
            self.release_source(&flow.source_ip);
            return (flow.expires_at > Instant::now()).then_some(flow);
        }
        let (_, flow) = self.overflow.remove(state)?;
        self.remove_expiry_record(state, flow.expires_at);
        decrement_atomic(&self.active_overflow);
        self.release_source(&flow.source_ip);
        (flow.expires_at > Instant::now()).then_some(flow)
    }

    /// Admit a callback for `state` after the sealed correlation cookie has
    /// already been validated.
    ///
    /// - Missing local admission entry is success (cross-replica callback).
    /// - Matching local entry is consumed (same-instance one-time + DoS release).
    /// - Wrong binding or already-spent state fails closed without consuming a
    ///   still-valid sibling entry.
    fn admit_callback(&self, state: &str, sealed_binding_hash: &[u8]) -> Result<(), ()> {
        self.evict_expired();
        let now = Instant::now();
        if let Some(expires_at) = self.spent.get(state).map(|entry| *entry) {
            if expires_at > now {
                return Err(());
            }
            if let Some((_, removed_expiry)) =
                self.spent.remove_if(state, |_, expires| *expires <= now)
            {
                self.remove_expiry_record(state, removed_expiry);
                decrement_atomic(&self.active_spent);
            }
        }

        if let Some((_, flow)) = self.entries.remove_if(state, |_, flow| {
            flow.expires_at <= now
                || constant_time_eq(&flow.sealed_binding_hash, sealed_binding_hash)
        }) {
            self.remove_expiry_record(state, flow.expires_at);
            decrement_atomic(&self.active_entries);
            self.release_source(&flow.source_ip);
        } else if self.entries.contains_key(state) {
            // Present but binding mismatch: leave the entry for the
            // legitimate browser and reject this attempt.
            return Err(());
        }
        // A sealed-only admission carries no replay authority; its matching
        // callback just returns the source's admission slot early.
        if let Some((_, flow)) = self.overflow.remove_if(state, |_, flow| {
            flow.expires_at <= now
                || constant_time_eq(&flow.sealed_binding_hash, sealed_binding_hash)
        }) {
            self.remove_expiry_record(state, flow.expires_at);
            decrement_atomic(&self.active_overflow);
            self.release_source(&flow.source_ip);
        }

        self.record_spent_best_effort(state, now + self.ttl);
        Ok(())
    }

    /// Record a local replay marker without allowing local bookkeeping pressure
    /// to reject a valid callback that completed on another replica. The map is
    /// capped at the configured pending-flow capacity and expiry-bucketed, so a
    /// callback stream cannot grow process memory permanently. If the marker
    /// budget is full, provider-side authorization-code one-time semantics still
    /// reject a repeated token exchange.
    fn record_spent_best_effort(&self, state: &str, expires_at: Instant) {
        if self
            .active_spent
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < self.max_entries).then_some(active + 1)
            })
            .is_err()
        {
            return;
        }

        use dashmap::mapref::entry::Entry;
        match self.spent.entry(state.to_string()) {
            Entry::Vacant(entry) => {
                entry.insert(expires_at);
                self.expiry_buckets
                    .entry(self.bucket_for(expires_at))
                    .or_insert_with(|| Arc::new(DashMap::with_shard_amount(self.shard_amount)))
                    .insert(state.to_string(), ());
            }
            Entry::Occupied(_) => decrement_atomic(&self.active_spent),
        }
    }

    fn evict_expired(&self) {
        let now = Instant::now();
        let current_bucket = self.bucket_for(now);
        let previous = self
            .last_evicted_bucket
            .swap(current_bucket, Ordering::AcqRel);
        if current_bucket <= previous {
            return;
        }

        // Normal traffic advances zero or one bucket and performs O(1)
        // cleanup. After a long idle period, scan only the bounded bucket
        // index instead of looping through every empty wall-clock bucket.
        if current_bucket - previous > 1024 {
            let expired: Vec<u64> = self
                .expiry_buckets
                .iter()
                .filter_map(|entry| (*entry.key() < current_bucket).then_some(*entry.key()))
                .collect();
            for bucket in expired {
                self.evict_bucket(bucket, now);
            }
        } else {
            for bucket in previous..current_bucket {
                self.evict_bucket(bucket, now);
            }
        }
    }

    fn evict_bucket(&self, bucket: u64, now: Instant) {
        let Some((_, states)) = self.expiry_buckets.remove(&bucket) else {
            return;
        };
        for state in states.iter() {
            if let Some((_, flow)) = self
                .entries
                .remove_if(state.key(), |_, flow| flow.expires_at <= now)
            {
                decrement_atomic(&self.active_entries);
                self.release_source(&flow.source_ip);
            }
            if let Some((_, flow)) = self
                .overflow
                .remove_if(state.key(), |_, flow| flow.expires_at <= now)
            {
                decrement_atomic(&self.active_overflow);
                self.release_source(&flow.source_ip);
            }
            if self
                .spent
                .remove_if(state.key(), |_, expires_at| *expires_at <= now)
                .is_some()
            {
                decrement_atomic(&self.active_spent);
            }
        }
    }

    fn remove_expiry_record(&self, state: &str, expires_at: Instant) {
        if let Some(states) = self.expiry_buckets.get(&self.bucket_for(expires_at)) {
            states.remove(state);
        }
    }

    fn bucket_for(&self, instant: Instant) -> u64 {
        instant
            .checked_duration_since(self.origin)
            .unwrap_or_default()
            .as_secs()
            / STATE_EXPIRY_BUCKET_SECS
    }

    fn reserve_source(&self, source_ip: &str) -> bool {
        use dashmap::mapref::entry::Entry;

        match self.per_source_entries.entry(source_ip.to_string()) {
            Entry::Occupied(mut entry) => {
                if *entry.get() >= self.max_entries_per_source {
                    false
                } else {
                    *entry.get_mut() += 1;
                    true
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(1);
                true
            }
        }
    }

    fn release_source(&self, source_ip: &str) {
        let remove = if let Some(mut entry) = self.per_source_entries.get_mut(source_ip) {
            let count = entry.value_mut();
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        if remove {
            self.per_source_entries
                .remove_if(source_ip, |_, count| *count == 0);
        }
    }
}

fn insert_pending_flow_or_use_sealed_cookie(
    cache: &StateCache,
    state: String,
    flow: FlowState,
) -> Result<(), String> {
    match cache.insert(state.clone(), flow.clone()) {
        Ok(()) => Ok(()),
        Err(error) if error == STATE_CACHE_FULL_ERROR => {
            // The sealed cookie carries the complete pending flow, and
            // callbacks intentionally accept a missing local entry for
            // cross-replica completion. Preserve browser login availability
            // when this replica's optional replay cache is full — but still
            // charge the flow to its source, so the per-source cap holds.
            cache.admit_sealed_only(state, flow)
        }
        Err(error) => Err(error),
    }
}

fn decrement_atomic(value: &AtomicUsize) {
    let _ = value.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
        (current > 0).then_some(current - 1)
    });
}

trait PipeDefault {
    fn pipe_default(self, default: Vec<String>) -> Vec<String>;
}
impl PipeDefault for Vec<String> {
    fn pipe_default(self, default: Vec<String>) -> Vec<String> {
        if self.is_empty() { default } else { self }
    }
}

/// Read an optional `client_auth` string field: absent or `null` is `None`,
/// a string is `Some`, and any other JSON type is a configuration error.
fn optional_client_auth_string<'a>(
    auth: &'a Map<String, Value>,
    field: &str,
) -> Result<Option<&'a str>, String> {
    match auth.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(format!(
            "oidc_relying_party: `client_auth.{field}` must be a string"
        )),
    }
}

fn parse_client_auth(
    config: &Map<String, Value>,
    auth_endpoint: Option<&str>,
) -> Result<OidcClientAuth, String> {
    let auth = config
        .get("client_auth")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    // A non-string `method` used to fall through to the default silently, so a
    // typo such as a bare number quietly configured `client_secret_basic`
    // instead of the intended mode (issue #5035).
    let method = match auth.get("method") {
        Some(Value::Null) | None => "client_secret_basic",
        Some(value) => value.as_str().ok_or_else(|| {
            "oidc_relying_party: `provider[0].client_auth.method` must be a string".to_string()
        })?,
    };
    // The OpenAPI schema types both fields as `string | null` whatever the
    // method. A non-string value used to fall through to `RS256` / no `kid`,
    // so a typo such as `["ES384"]` signed with an algorithm the provider was
    // never registered for and `42` silently dropped the `kid` header
    // (issue #7069). `null` or absent still selects the default.
    let alg_field = optional_client_auth_string(&auth, "private_key_jwt_alg")?;
    let kid_field = optional_client_auth_string(&auth, "private_key_jwt_kid")?;
    match method {
        "client_secret_basic" => Ok(OidcClientAuth::Basic {
            client_secret: SecretString(required_client_secret(&auth)?),
        }),
        "client_secret_post" => Ok(OidcClientAuth::Post {
            client_secret: SecretString(required_client_secret(&auth)?),
        }),
        "private_key_jwt" => {
            let pem = required_string(&auth, "private_key_pem", "client_auth")?;
            let alg_name = alg_field.unwrap_or("RS256");
            let alg = oauth_client_auth::private_key_jwt_algorithm(alg_name).ok_or_else(|| {
                "oidc_relying_party: unsupported `private_key_jwt_alg`".to_string()
            })?;
            let encoding_key =
                oauth_client_auth::decode_private_key(alg, &pem).map_err(|error| {
                    match error {
                        PrivateKeyDecodeError::InvalidRsaPem => {
                            "oidc_relying_party: `client_auth.private_key_pem` is invalid RSA PEM"
                        }
                        PrivateKeyDecodeError::InvalidEcPem => {
                            "oidc_relying_party: `client_auth.private_key_pem` is invalid EC PEM"
                        }
                        PrivateKeyDecodeError::InvalidEdDsaPem => {
                            "oidc_relying_party: `client_auth.private_key_pem` is invalid EdDSA PEM"
                        }
                        // Unreachable: `alg` came from the same shared table.
                        PrivateKeyDecodeError::UnsupportedAlgorithm => {
                            "oidc_relying_party: unsupported `private_key_jwt_alg`"
                        }
                    }
                    .to_string()
                })?;
            // Parsing the PEM only proves it is a well-formed key of that
            // family, not that it supports the selected algorithm: an ES256
            // client with a P-384 key parsed cleanly and then failed to sign
            // the first client assertion, after the browser's one-time
            // authorization code had already been consumed and with the token
            // endpoint never contacted (issue #5032). Signing a throwaway
            // assertion here proves the pairing with no external I/O.
            oauth_client_auth::probe_client_assertion_signing(&encoding_key, alg)
                .map_err(|_| {
                    format!(
                        "oidc_relying_party: `client_auth.private_key_pem` cannot sign `private_key_jwt_alg` {alg_name:?}"
                    )
                })?;
            let kid = kid_field
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned);
            Ok(OidcClientAuth::PrivateKeyJwt {
                encoding_key,
                alg,
                kid,
            })
        }
        "none" => {
            if auth_endpoint.is_some_and(|url| {
                Url::parse(url)
                    .ok()
                    .and_then(|parsed| parsed.host_str().map(ToOwned::to_owned))
                    .is_none_or(|host| !is_loopback_ip_literal_host(&host))
            }) {
                return Err(
                    "oidc_relying_party: `client_auth.method`=`none` is only allowed for loopback IP-literal token endpoints"
                        .to_string(),
                );
            }
            Ok(OidcClientAuth::None)
        }
        _ => Err("oidc_relying_party: unsupported `client_auth.method`".to_string()),
    }
}

/// RFC 6749 §2.3.1 `client_secret_basic` header (shared encoder in
/// `utils::oauth_client_auth`, issue #5026). Runtime path: any failure maps to
/// the fixed token-endpoint JSON error body.
fn oauth_basic_authorization_header(
    client_id: &str,
    client_secret: &str,
) -> Result<reqwest::header::HeaderValue, String> {
    oauth_client_auth::basic_authorization_header(client_id, client_secret)
        .map_err(|_| r#"{"error":"Token endpoint request failed"}"#.to_string())
}

fn with_form_body(
    builder: reqwest::RequestBuilder,
    params: &[(String, String)],
) -> reqwest::RequestBuilder {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in params {
        serializer.append_pair(key, value);
    }
    builder
        .header("content-type", "application/x-www-form-urlencoded")
        .body(serializer.finish())
}

async fn read_bounded_json<T>(response: reqwest::Response, max_bytes: usize) -> Result<T, String>
where
    T: serde::de::DeserializeOwned,
{
    let body = read_response_body_bounded(response, max_bytes)
        .await
        .map_err(|error| error.to_string())?;
    serde_json::from_slice(&body).map_err(|error| error.to_string())
}

fn apply_verify_outcome(
    ctx: &mut RequestContext,
    mut attempt: AuthenticationAttempt,
    outcome: VerifyOutcome,
    identity_realm_authority: [u8; 32],
) -> PluginResult {
    attempt.stage_identity_realm_authority(identity_realm_authority);
    match commit_authentication_attempt(ctx, attempt, outcome, "oidc_relying_party", true) {
        Ok(_) => PluginResult::Continue,
        Err(VerifyOutcome::Forbidden(body)) => reject(403, body),
        Err(VerifyOutcome::Invalid(body))
        | Err(VerifyOutcome::InvalidFormat(body))
        | Err(VerifyOutcome::ConsumerNotFound(body))
        | Err(VerifyOutcome::VerificationFailed(body)) => {
            auth_rejection(401, body, OIDC_INVALID_SESSION_CHALLENGE)
        }
        Err(VerifyOutcome::Internal(body)) => reject(500, body),
        Err(VerifyOutcome::Success { .. }) | Err(VerifyOutcome::NotApplicable) => {
            PluginResult::Continue
        }
    }
}

fn session_context_seed(
    provider: &Map<String, Value>,
    session: &Map<String, Value>,
) -> Result<[u8; 32], String> {
    let mut claim_headers = parse_claim_headers(
        provider,
        "claim_headers",
        "oidc_relying_party",
        CLAIM_HEADER_METADATA_PREFIX,
    )?
    .into_iter()
    .map(|mapping| NormalizedClaimHeaderContext {
        claim_path: mapping.claim_path,
        metadata_key: mapping.metadata_key,
    })
    .collect::<Vec<_>>();
    claim_headers.sort_unstable_by(|left, right| {
        left.claim_path
            .cmp(&right.claim_path)
            .then_with(|| left.metadata_key.cmp(&right.metadata_key))
    });

    let normalized = NormalizedSessionContextSeed {
        version: SESSION_CONTEXT_SEED_VERSION,
        provider: NormalizedProviderContext {
            issuer: required_string(provider, "issuer", "provider[0]")?,
            discovery_url: optional_string(provider, "discovery_url", "provider[0]")?,
            authorization_endpoint: optional_string(
                provider,
                "authorization_endpoint",
                "provider[0]",
            )?,
            token_endpoint: optional_string(provider, "token_endpoint", "provider[0]")?,
            userinfo_endpoint: optional_string(provider, "userinfo_endpoint", "provider[0]")?,
            jwks_uri: optional_string(provider, "jwks_uri", "provider[0]")?,
            jwks_source: optional_string(provider, "jwks_source", "provider[0]")?,
            end_session_endpoint: optional_string(provider, "end_session_endpoint", "provider[0]")?,
            client_id: required_string(provider, "client_id", "provider[0]")?,
            client_auth: normalized_client_auth_context(provider),
            redirect_uri: required_string(provider, "redirect_uri", "provider[0]")?,
            callback_path: optional_string(provider, "callback_path", "provider[0]")?
                .unwrap_or_else(|| "/oauth/callback".to_string()),
            scopes: parse_string_array(provider, "scopes", "provider[0]")?,
            audiences: parse_string_array(provider, "audiences", "provider[0]")?,
            required_scopes: parse_string_array(provider, "required_scopes", "provider[0]")?,
            required_roles: parse_string_array(provider, "required_roles", "provider[0]")?,
            scope_claim: optional_string(provider, "scope_claim", "provider[0]")?
                .unwrap_or_else(|| "scope".to_string()),
            role_claim: optional_string(provider, "role_claim", "provider[0]")?
                .unwrap_or_else(|| "roles".to_string()),
            consumer_identity_claim: optional_string(
                provider,
                "consumer_identity_claim",
                "provider[0]",
            )?
            .unwrap_or_else(|| "sub".to_string()),
            consumer_header_claim: optional_string(
                provider,
                "consumer_header_claim",
                "provider[0]",
            )?
            .unwrap_or_else(|| "sub".to_string()),
            claim_headers,
            id_token_clock_skew_secs: optional_u64(
                provider,
                "id_token_clock_skew_secs",
                DEFAULT_ID_TOKEN_CLOCK_SKEW_SECS,
            )?,
        },
        session: NormalizedSessionContext {
            store: optional_string(session, "store", "session")?
                .unwrap_or_else(|| "cookie".to_string()),
            ttl_secs: optional_u64(session, "ttl_secs", DEFAULT_SESSION_TTL_SECS)?,
            idle_ttl_secs: optional_u64(session, "idle_ttl_secs", DEFAULT_SESSION_IDLE_TTL_SECS)?,
            secure: optional_bool(session, "secure")?.unwrap_or(true),
            http_only: optional_bool(session, "http_only")?.unwrap_or(true),
            same_site: optional_string(session, "same_site", "session")?
                .unwrap_or_else(|| "lax".to_string())
                .to_ascii_lowercase(),
            domain: optional_string(session, "domain", "session")?,
            path: optional_string(session, "path", "session")?.unwrap_or_else(|| "/".to_string()),
        },
    };
    // Struct field order plus the sorted claim-header list make the byte
    // representation deterministic, independent of input object key order.
    let serialized = serde_json::to_vec(&normalized)
        .map_err(|_| "oidc_relying_party: failed to derive session context".to_string())?;
    Ok(Sha256::digest(serialized))
}

fn normalized_client_auth_context(provider: &Map<String, Value>) -> NormalizedClientAuthContext {
    let client_auth = provider.get("client_auth").and_then(Value::as_object);
    let method = client_auth
        .and_then(|auth| auth.get("method"))
        .and_then(Value::as_str)
        .unwrap_or("client_secret_basic")
        .to_string();
    let is_private_key_jwt = method == "private_key_jwt";
    NormalizedClientAuthContext {
        method,
        private_key_jwt_alg: is_private_key_jwt.then(|| {
            client_auth
                .and_then(|auth| auth.get("private_key_jwt_alg"))
                .and_then(Value::as_str)
                .unwrap_or("RS256")
                .to_string()
        }),
        private_key_jwt_kid: if is_private_key_jwt {
            client_auth
                .and_then(|auth| auth.get("private_key_jwt_kid"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
        } else {
            None
        },
    }
}

fn session_context_id(seed: &[u8; 32], cookie_name: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ferrum-edge/oidc-session-context/v2\0");
    hasher.update(seed);
    hasher.update((cookie_name.len() as u64).to_be_bytes());
    hasher.update(cookie_name.as_bytes());
    hasher.finalize()
}

fn derived_cookie_name(prefix: &str, context_seed: &[u8; 32]) -> String {
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(context_seed);
    let suffix: String = encoded.chars().take(12).collect();
    format!("{prefix}_{suffix}")
}

fn is_derived_correlation_cookie_suffix(suffix: &str) -> bool {
    suffix.len() == 13
        && suffix.starts_with('_')
        && suffix[1..]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn behavior_usize(
    config: Option<&Map<String, Value>>,
    field: &str,
    default: usize,
) -> Result<usize, String> {
    let raw = optional_behavior_u64(config, field, default as u64)?;
    if raw == 0 {
        return Err(format!(
            "oidc_relying_party: `behavior.{field}` must be greater than zero"
        ));
    }
    usize::try_from(raw).map_err(|_| format!("oidc_relying_party: `behavior.{field}` is too large"))
}

/// `client_auth.client_secret`, refused when it holds a `${NAME}` placeholder.
/// Plugin config is never environment-expanded, so such a value would be sent
/// to the provider verbatim and every token exchange would fail with no
/// admission error pointing at the cause (issue #7275). The session secrets
/// already refuse the same shape in `reject_published_session_secret`.
fn required_client_secret(auth: &Map<String, Value>) -> Result<String, String> {
    let secret = required_string(auth, "client_secret", "client_auth")?;
    if contains_unresolved_env_placeholder(&secret) {
        return Err(
            "oidc_relying_party: `client_auth.client_secret` contains an unresolved `${NAME}` \
             placeholder; plugin config values are literal"
                .to_string(),
        );
    }
    Ok(secret)
}

fn required_string(
    config: &Map<String, Value>,
    field: &str,
    scope: &str,
) -> Result<String, String> {
    optional_string(config, field, scope)?
        .ok_or_else(|| format!("oidc_relying_party: `{scope}.{field}` is required"))
}

fn optional_string(
    config: &Map<String, Value>,
    field: &str,
    scope: &str,
) -> Result<Option<String>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let raw = value
        .as_str()
        .ok_or_else(|| format!("oidc_relying_party: `{scope}.{field}` must be a string"))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "oidc_relying_party: `{scope}.{field}` must not be empty"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn optional_u64(config: &Map<String, Value>, field: &str, default: u64) -> Result<u64, String> {
    config
        .get(field)
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| format!("oidc_relying_party: `{field}` must be an unsigned integer"))
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn optional_bool(config: &Map<String, Value>, field: &str) -> Result<Option<bool>, String> {
    config
        .get(field)
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| format!("oidc_relying_party: `{field}` must be a boolean"))
        })
        .transpose()
}

fn parse_string_array(
    config: &Map<String, Value>,
    field: &str,
    scope: &str,
) -> Result<Vec<String>, String> {
    let Some(value) = config.get(field) else {
        return Ok(Vec::new());
    };
    let arr = value
        .as_array()
        .ok_or_else(|| format!("oidc_relying_party: `{scope}.{field}` must be an array"))?;
    let mut values = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let raw = item.as_str().ok_or_else(|| {
            format!("oidc_relying_party: `{scope}.{field}[{idx}]` must be a string")
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!(
                "oidc_relying_party: `{scope}.{field}[{idx}]` must not be empty"
            ));
        }
        values.push(trimmed.to_string());
    }
    Ok(values)
}

fn optional_behavior_u64(
    config: Option<&Map<String, Value>>,
    field: &str,
    default: u64,
) -> Result<u64, String> {
    config
        .and_then(|cfg| cfg.get(field))
        .map(|value| {
            value.as_u64().ok_or_else(|| {
                format!("oidc_relying_party: `behavior.{field}` must be an unsigned integer")
            })
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn optional_behavior_bool(
    config: Option<&Map<String, Value>>,
    field: &str,
) -> Result<Option<bool>, String> {
    config
        .and_then(|cfg| cfg.get(field))
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| format!("oidc_relying_party: `behavior.{field}` must be a boolean"))
        })
        .transpose()
}

fn optional_behavior_string(
    config: Option<&Map<String, Value>>,
    field: &str,
) -> Result<Option<String>, String> {
    let Some(value) = config.and_then(|cfg| cfg.get(field)) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let raw = value
        .as_str()
        .ok_or_else(|| format!("oidc_relying_party: `behavior.{field}` must be a string"))?;
    if raw.trim().is_empty() {
        return Err(format!(
            "oidc_relying_party: `behavior.{field}` must not be empty"
        ));
    }
    Ok(Some(raw.trim().to_string()))
}

/// Whether redirect text is free of ASCII control characters and backslashes
/// (GHSA-6rwj-gc4r-3jm9). WHATWG URL parsing strips tab/CR/LF and reads `\`
/// as `/` in special schemes, so text containing either can be judged as a
/// different URL than an RFC 3986 client or header validator sees.
fn is_unambiguous_redirect_text(value: &str) -> bool {
    !value
        .bytes()
        .any(|byte| byte < 0x20 || byte == 0x7f || byte == b'\\')
}

/// `behavior.post_login_default_path` reaches `Location` verbatim, so it must
/// be valid header text: refuse control characters and backslashes in the
/// supplied value (before trimming, matching the schema pattern).
fn parse_post_login_default_path(config: Option<&Map<String, Value>>) -> Result<String, String> {
    if let Some(raw) = config
        .and_then(|cfg| cfg.get("post_login_default_path"))
        .and_then(Value::as_str)
        && !is_unambiguous_redirect_text(raw)
    {
        return Err("oidc_relying_party: `behavior.post_login_default_path` must not contain ASCII control characters or a backslash".to_string());
    }
    Ok(optional_behavior_string(config, "post_login_default_path")?
        .unwrap_or_else(|| "/".to_string()))
}

fn parse_behavior_string_array(
    config: Option<&Map<String, Value>>,
    field: &str,
) -> Result<Vec<String>, String> {
    let Some(value) = config.and_then(|cfg| cfg.get(field)) else {
        return Ok(Vec::new());
    };
    let arr = value
        .as_array()
        .ok_or_else(|| format!("oidc_relying_party: `behavior.{field}` must be an array"))?;
    let mut values = Vec::with_capacity(arr.len());
    for item in arr {
        let raw = item.as_str().ok_or_else(|| {
            format!("oidc_relying_party: `behavior.{field}` entries must be strings")
        })?;
        if raw.trim().is_empty() || !raw.is_ascii() {
            return Err(format!(
                "oidc_relying_party: `behavior.{field}` entries must be non-empty ASCII"
            ));
        }
        values.push(raw.trim().to_string());
    }
    Ok(values)
}

fn parse_status(value: u64, allowed: &[u16], field: &str) -> Result<u16, String> {
    let status = u16::try_from(value)
        .map_err(|_| format!("oidc_relying_party: `behavior.{field}` is invalid"))?;
    if allowed.contains(&status) {
        Ok(status)
    } else {
        Err(format!("oidc_relying_party: `behavior.{field}` is invalid"))
    }
}

fn validate_redirect_uri(uri: &str) -> Result<(), String> {
    let parsed =
        Url::parse(uri).map_err(|e| format!("oidc_relying_party: `redirect_uri` invalid: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "oidc_relying_party: `redirect_uri` must include a hostname".to_string())?;
    match parsed.scheme() {
        "https" => {}
        "http" if is_local_auth_host(host) => {}
        "http" => {
            return Err(
                "oidc_relying_party: `redirect_uri` must use https except for literal loopback or localhost"
                    .to_string(),
            );
        }
        scheme => {
            return Err(format!(
                "oidc_relying_party: `redirect_uri` must use http or https, got {scheme:?}"
            ));
        }
    }
    // RFC 6749 §3.1.2 forbids a fragment on a redirection endpoint. A
    // conforming provider refuses the registration outright; a lenient one
    // appends the authorization response query AFTER the fragment, so the
    // browser never transmits `state`/`code` and every callback fails
    // (issue #5031).
    if parsed.fragment().is_some() {
        return Err("oidc_relying_party: `redirect_uri` must not contain a fragment".to_string());
    }
    Ok(())
}

fn correlation_cookie_host_from_url(url: &Url) -> Option<CorrelationCookieHost> {
    match url.host()? {
        Host::Domain(hostname) if hostname.ends_with('.') => None,
        Host::Domain(hostname) => {
            Some(CorrelationCookieHost::Domain(hostname.to_ascii_lowercase()))
        }
        Host::Ipv4(address) => Some(CorrelationCookieHost::Ip(IpAddr::V4(address))),
        Host::Ipv6(address) => Some(CorrelationCookieHost::Ip(IpAddr::V6(address))),
    }
}

fn correlation_cookie_host_from_request(ctx: &RequestContext) -> Option<CorrelationCookieHost> {
    let raw = ctx.headers.get("host")?.trim();
    // Reuse the proxy's admission parser so malformed ports, user-info,
    // unbracketed IPv6, and ambiguous authority syntax fail closed here too.
    crate::proxy::normalize_request_host_for_routing(raw)?;
    let authority: http::uri::Authority = raw.parse().ok()?;
    let host = authority.host();
    if let Some(literal) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        return literal
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|address| CorrelationCookieHost::Ip(IpAddr::V6(address)));
    }
    if let Ok(address) = host.parse::<std::net::Ipv4Addr>() {
        return Some(CorrelationCookieHost::Ip(IpAddr::V4(address)));
    }
    if host.ends_with('.') {
        return None;
    }
    Some(CorrelationCookieHost::Domain(host.to_ascii_lowercase()))
}

/// Who dereferences a configured provider URL, which decides whether the name
/// `localhost` may stand in for a loopback address on plain `http://`.
#[derive(Clone, Copy)]
enum UrlAudience {
    /// The gateway itself dials it (discovery, token, UserInfo, JWKS): client
    /// credentials, tokens, and signing keys cross it, so plain `http://` is
    /// admitted only for a loopback IP literal. DNS overrides and the resolver
    /// decide where a name connects (the #6659 rule).
    Gateway,
    /// Only the user agent follows it (authorization, end-session, and
    /// post-logout redirects); the gateway never resolves it.
    Browser,
    /// A compared identifier (`issuer`), never dereferenced.
    Identifier,
}

fn validate_url_string(raw: &str, field: &str, audience: UrlAudience) -> Result<String, String> {
    let parsed =
        Url::parse(raw).map_err(|e| format!("oidc_relying_party: `{field}` invalid: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("oidc_relying_party: `{field}` must include a hostname"))?;
    let local_http = match audience {
        UrlAudience::Gateway => is_loopback_ip_literal_host(host),
        UrlAudience::Browser | UrlAudience::Identifier => is_local_auth_host(host),
    };
    match parsed.scheme() {
        "https" => {}
        "http" if local_http => {}
        "http" if matches!(audience, UrlAudience::Gateway) => {
            return Err(format!(
                "oidc_relying_party: `{field}` must use https except for a loopback IP literal"
            ));
        }
        "http" => {
            return Err(format!(
                "oidc_relying_party: `{field}` must use https except for literal loopback or localhost"
            ));
        }
        scheme => {
            return Err(format!(
                "oidc_relying_party: `{field}` must use http or https, got {scheme:?}"
            ));
        }
    }
    Ok(raw.trim().to_string())
}

/// Validate one endpoint a discovery document advertises.
///
/// The discovery document is fetched over TLS from the operator-configured
/// `discovery_url` and is trusted only after its `issuer` matched the
/// configured issuer exactly (see `fetch_discovery`). Its HTTPS endpoints may
/// then live on any origin: Google publishes its token, JWKS, and UserInfo
/// endpoints on hosts other than its issuer, and Microsoft Entra ID publishes
/// UserInfo on Microsoft Graph (MUSE-11). Plain HTTP stays confined to the
/// loopback development case, on the discovery URL's own origin, so a
/// discovery document can never steer a token or credential POST onto
/// plaintext or onto a different local service. Every provider call still goes
/// through the shared `PluginHttpClient`, whose backend egress policy screens
/// the resolved address at dial time.
fn validate_discovered_url(discovery_url: &str, raw: &str, field: &str) -> Result<String, String> {
    let discovery = Url::parse(discovery_url)
        .map_err(|e| format!("oidc_relying_party: discovery_url invalid: {e}"))?;
    let parsed = Url::parse(raw)
        .map_err(|e| format!("oidc_relying_party: discovery {field} invalid: {e}"))?;
    let endpoint_host = parsed
        .host_str()
        .ok_or_else(|| format!("oidc_relying_party: discovery {field} must include a hostname"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "oidc_relying_party: discovery {field} must not carry URL userinfo"
        ));
    }
    match parsed.scheme() {
        "https" => Ok(raw.trim().to_string()),
        "http" if is_loopback_ip_literal_host(endpoint_host) => {
            let discovery_host = discovery.host_str().ok_or_else(|| {
                "oidc_relying_party: discovery_url must include a hostname".to_string()
            })?;
            if discovery.scheme() != "http"
                || !endpoint_host.eq_ignore_ascii_case(discovery_host)
                || parsed.port_or_known_default() != discovery.port_or_known_default()
            {
                return Err(format!(
                    "oidc_relying_party: discovery {field} may use http only on the loopback discovery_url's own origin"
                ));
            }
            Ok(raw.trim().to_string())
        }
        "http" => Err(format!(
            "oidc_relying_party: discovery {field} must use https except for a loopback IP literal"
        )),
        scheme => Err(format!(
            "oidc_relying_party: discovery {field} must use http or https, got {scheme:?}"
        )),
    }
}

/// Normalize one `behavior.trusted_redirect_hosts` entry (`host` or
/// `host:port`) to `host:effective-port` under the callback scheme.
fn normalize_trusted_redirect_origin(entry: &str, scheme: &str) -> Result<String, String> {
    let invalid = || {
        "oidc_relying_party: `behavior.trusted_redirect_hosts` entries must be `host` or `host:port`"
            .to_string()
    };
    if entry.contains(['/', '?', '#', '@']) {
        return Err(invalid());
    }
    let parsed = Url::parse(&format!("{scheme}://{entry}/")).map_err(|_| invalid())?;
    let host = parsed.host_str().ok_or_else(invalid)?;
    let port = parsed.port_or_known_default().ok_or_else(invalid)?;
    Ok(format!("{host}:{port}"))
}

/// Parse `providers[].authorization_params`: static extra authorization-request
/// parameters such as `prompt`, `acr_values`, or `login_hint` (MUSE-14).
fn parse_authorization_params(
    provider: &Map<String, Value>,
) -> Result<Vec<(String, String)>, String> {
    let object = match provider.get("authorization_params") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Object(object)) => object,
        Some(_) => {
            return Err(
                "oidc_relying_party: `provider[0].authorization_params` must be an object"
                    .to_string(),
            );
        }
    };
    if object.len() > MAX_AUTHORIZATION_PARAMS {
        return Err(format!(
            "oidc_relying_party: `provider[0].authorization_params` allows at most {MAX_AUTHORIZATION_PARAMS} entries"
        ));
    }
    let mut params = Vec::with_capacity(object.len());
    for (name, value) in object {
        if name.is_empty()
            || name.len() > MAX_AUTHORIZATION_PARAM_BYTES
            || !name.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(
                "oidc_relying_party: `provider[0].authorization_params` names must be non-empty visible ASCII"
                    .to_string(),
            );
        }
        if RESERVED_AUTHORIZATION_PARAMS
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
        {
            return Err(format!(
                "oidc_relying_party: `provider[0].authorization_params.{name}` is set by the plugin and cannot be overridden"
            ));
        }
        let Some(value) = value.as_str() else {
            return Err(format!(
                "oidc_relying_party: `provider[0].authorization_params.{name}` must be a string"
            ));
        };
        if value.len() > MAX_AUTHORIZATION_PARAM_BYTES || value.chars().any(char::is_control) {
            return Err(format!(
                "oidc_relying_party: `provider[0].authorization_params.{name}` must be at most {MAX_AUTHORIZATION_PARAM_BYTES} bytes with no control characters"
            ));
        }
        params.push((name.clone(), value.to_string()));
    }
    Ok(params)
}

/// Browser-facing redirect URLs additionally accept `localhost`: the user
/// agent, not the gateway, resolves them, and browsers treat `localhost` as a
/// potentially trustworthy origin.
fn is_local_auth_host(hostname: &str) -> bool {
    let literal = hostname
        .strip_prefix('[')
        .and_then(|hostname| hostname.strip_suffix(']'))
        .unwrap_or(hostname);
    literal.eq_ignore_ascii_case("localhost")
        || literal
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn validate_path_only(path: &str, field: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.contains('?') || path.contains('#') {
        return Err(format!(
            "oidc_relying_party: `provider[0].{field}` must be a path-only value"
        ));
    }
    // `callback_path` becomes the insecure-development correlation cookie's
    // `Path` attribute (secure ones are root-scoped under `__Host-`), so it
    // carries the same delimiter and control-character rules.
    if !is_cookie_path_value(path) {
        return Err(format!(
            "oidc_relying_party: `provider[0].{field}` must not contain control characters, spaces, commas, or `;`"
        ));
    }
    // The frontend canonicalizes every request path before any plugin runs
    // and this path is compared against that canonical `ctx.path`. A spelling
    // canonicalization would change (`/oauth/%63allback`) can never match, and
    // one the frontend refuses outright (`/oauth//callback`, dot segments,
    // backslashes) is unreachable, so both are dead configuration (SOL-5).
    if let Some(reason) = crate::policy_path::non_canonical_policy_path_reason(path) {
        return Err(format!(
            "oidc_relying_party: `provider[0].{field}` must be a canonical request path ({reason})"
        ));
    }
    Ok(())
}

/// Whether two configured paths reach the same request-received branch.
///
/// Compares the way routing delivers a path rather than byte for byte:
/// duplicate slashes collapse and a single trailing slash is not significant.
fn route_paths_collide(left: &str, right: &str) -> bool {
    normalized_route_path(left) == normalized_route_path(right)
}

fn normalized_route_path(path: &str) -> String {
    let mut normalized = String::with_capacity(path.len());
    let mut previous_slash = false;
    for character in path.chars() {
        if character == '/' && previous_slash {
            continue;
        }
        previous_slash = character == '/';
        normalized.push(character);
    }
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

/// Whether `value` is usable verbatim as an RFC 6265 §4.1.1 `path-value`.
///
/// The grammar forbids CTLs and `;`. Spaces and commas are additionally
/// refused: neither belongs in a cookie path, and both are the delimiters a
/// header-folding parser would split on.
fn is_cookie_path_value(value: &str) -> bool {
    value.is_ascii() && value.chars().all(is_cookie_path_char)
}

fn is_cookie_path_char(character: char) -> bool {
    !character.is_ascii_control() && !matches!(character, ';' | ',' | ' ')
}

/// Whether `c` is an RFC 9110 `token` character, i.e. legal in an RFC 6265
/// §4.1.1 `cookie-name`.
fn is_cookie_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

fn validate_cookie_name(name: &str) -> Result<(), String> {
    if name.is_empty() || !name.chars().all(is_cookie_token_char) {
        return Err(
            "oidc_relying_party: `session.cookie_name` must be an RFC 6265 cookie-name token (ASCII, no control characters, spaces, or separators such as `;` `=` `,` or double quote)"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_cookie_path(path: &str, field: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!("oidc_relying_party: `{field}` must start with `/`"));
    }
    if !is_cookie_path_value(path) {
        return Err(format!(
            "oidc_relying_party: `{field}` must not contain control characters, spaces, commas, or `;`"
        ));
    }
    Ok(())
}

fn is_cookie_domain_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(is_cookie_domain_byte)
}

fn is_cookie_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

/// Validate an RFC 6265 §4.1.1 `domain-value`: a DNS name, optionally with the
/// legacy leading dot. A scheme, port, path, or attribute delimiter here would
/// be emitted straight into `Set-Cookie`.
fn validate_cookie_domain(domain: &str) -> Result<(), String> {
    let candidate = domain.strip_prefix('.').unwrap_or(domain);
    let valid = !candidate.is_empty()
        && candidate.len() <= 253
        && !candidate.ends_with('.')
        && candidate.split('.').all(is_cookie_domain_label);
    if !valid {
        return Err(
            "oidc_relying_party: `session.domain` must be a bare DNS name (no scheme, port, path, or attribute delimiters)"
                .to_string(),
        );
    }
    Ok(())
}

/// Enforce the browser rules an explicit `__Host-` / `__Secure-` cookie name
/// commits to. A browser silently discards a prefixed cookie whose attributes
/// violate the prefix, so admitting the combination produces a login loop with
/// no gateway-side signal.
fn validate_explicit_cookie_prefix(
    name: &str,
    secure: bool,
    domain: Option<&str>,
    path: &str,
) -> Result<(), String> {
    if name.starts_with("__Host-") {
        if !secure || domain.is_some() || path != "/" {
            return Err(
                "oidc_relying_party: a __Host- `session.cookie_name` requires `session.secure`=true, no `session.domain`, and `session.path`=`/`"
                    .to_string(),
            );
        }
    } else if name.starts_with("__Secure-") && !secure {
        return Err(
            "oidc_relying_party: a __Secure- `session.cookie_name` requires `session.secure`=true"
                .to_string(),
        );
    }
    Ok(())
}

fn build_cookie_attrs(
    secure: bool,
    http_only: bool,
    same_site: &str,
    domain: Option<&str>,
    path: &str,
) -> String {
    let mut attrs = format!("Path={path}; SameSite={same_site}");
    if let Some(domain) = domain {
        attrs.push_str("; Domain=");
        attrs.push_str(domain);
    }
    if secure {
        attrs.push_str("; Secure");
    }
    if http_only {
        attrs.push_str("; HttpOnly");
    }
    attrs
}

/// Build the fixed scope for the short-lived sealed pending-flow cookie.
///
/// Unlike the durable session cookie, this cookie must remain host-only: a
/// parent `Domain` would let sibling hosts receive or overwrite the sealed
/// authorization-code flow.
fn build_correlation_cookie_attrs(secure: bool, callback_path: &str) -> String {
    let path = if secure { "/" } else { callback_path };
    build_cookie_attrs(secure, true, "Lax", None, path)
}

/// Pick the `Set-Cookie` name prefix that matches the attributes the cookie is
/// actually emitted with.
///
/// Browsers reject a prefixed cookie whose attributes violate the prefix rules,
/// so the prefix can never be chosen independently of them: `__Secure-` demands
/// `Secure`, and `__Host-` additionally demands no `Domain` and `Path=/`. A
/// deployment that turns `session.secure` off therefore gets no prefix at all
/// rather than a name the browser silently discards.
fn cookie_name_prefix(secure: bool, domain: Option<&str>, path: &str) -> &'static str {
    if !secure {
        ""
    } else if domain.is_none() && path == "/" {
        "__Host-"
    } else {
        "__Secure-"
    }
}

fn encoded_session_cookie_len(plaintext_len: usize) -> usize {
    let sealed_len = 12 + plaintext_len + 16;
    sealed_len.div_ceil(3) * 4
}

/// Schedule the next proactive refresh `refresh_skew` before the earliest
/// token/claim expiry passed by the caller, but never sooner than
/// `REFRESH_RETRY_BACKOFF_SECS` from now. The floor stops a refresh storm when
/// a provider issues very short-lived access tokens or ID-token claims (so
/// `expires_at - refresh_skew` would already be in the past).
fn next_refresh_after(expires_at_unix: i64, now: i64, refresh_skew_secs: i64) -> i64 {
    expires_at_unix
        .saturating_sub(refresh_skew_secs)
        .max(now.saturating_add(REFRESH_RETRY_BACKOFF_SECS))
}

fn expires_at_for_token(token: &RefreshTokenResponse, now: i64, session_ttl: Duration) -> i64 {
    expires_at_from_expires_in(token.expires_in, now, session_ttl)
}

/// Resolve a provider-supplied `expires_in` (seconds) into an absolute expiry.
///
/// Token responses are untrusted input: `expires_in` is a bare JSON number, so
/// an absent, negative, or absurd value must never reach an unchecked timestamp
/// addition on the request path. A missing value falls back to the configured
/// session lifetime (itself bounded by `MAX_SESSION_TTL_SECS` at admission), and
/// the result is clamped to `[now, now + MAX_SESSION_TTL_SECS]` so a negative
/// duration fails closed as already expired instead of moving expiry backwards.
fn expires_at_from_expires_in(expires_in: Option<i64>, now: i64, session_ttl: Duration) -> i64 {
    let lifetime = expires_in.unwrap_or(session_ttl.as_secs() as i64);
    now.saturating_add(lifetime.clamp(0, MAX_SESSION_TTL_SECS as i64))
}

/// The ID token's own `exp`, in whole Unix seconds.
///
/// Read through the shared NumericDate contract so a conforming fractional
/// `exp` bounds the session exactly like an integer one. Reading it as an
/// integer only made every fractional-expiry ID token fall back to the
/// configured session/access-token lifetime, which is far longer than the
/// token's actual validity (issue #5521). Fractional seconds truncate toward
/// the past, so the session is never live past the claim.
fn claim_expiry(claims: &Value) -> Option<i64> {
    numeric_date_seconds(claims.get("exp")?, NumericDateBound::Upper)
}

fn required_subject<'a>(claims: &'a Value, token_kind: &str) -> Result<&'a str, String> {
    claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|subject| !subject.trim().is_empty())
        .ok_or_else(|| format!(r#"{{"error":"{token_kind} missing subject"}}"#))
}

fn validate_oidc_audience_and_azp(
    claims: &Value,
    client_id: &str,
    configured_audiences: &[String],
) -> Result<(), String> {
    let mut audiences = Vec::new();
    match claims.get("aud") {
        Some(Value::String(audience)) if !audience.is_empty() => audiences.push(audience.as_str()),
        Some(Value::Array(values)) => {
            for value in values {
                let Some(audience) = value.as_str().filter(|audience| !audience.is_empty()) else {
                    return Err(r#"{"error":"Invalid ID token audience"}"#.to_string());
                };
                audiences.push(audience);
            }
        }
        _ => return Err(r#"{"error":"Invalid ID token audience"}"#.to_string()),
    }
    if audiences.is_empty() || !audiences.contains(&client_id) {
        return Err(r#"{"error":"Invalid ID token audience"}"#.to_string());
    }
    if !configured_audiences.is_empty()
        && !configured_audiences
            .iter()
            .any(|expected| audiences.contains(&expected.as_str()))
    {
        return Err(r#"{"error":"Invalid ID token audience"}"#.to_string());
    }

    let azp = claims.get("azp");
    if audiences.len() > 1 || azp.is_some() {
        let Some(authorized_party) = azp.and_then(Value::as_str) else {
            return Err(r#"{"error":"Invalid ID token authorized party"}"#.to_string());
        };
        if !constant_time_eq(authorized_party.as_bytes(), client_id.as_bytes()) {
            return Err(r#"{"error":"Invalid ID token authorized party"}"#.to_string());
        }
    }
    Ok(())
}

fn effective_claims_expires_at(payload: &SessionPayload) -> i64 {
    stored_claims_expires_at(payload).min(payload.expires_at_unix)
}

/// The claim validity a sealed session carries.
///
/// The sealed `claims_expires_at_unix` field is authoritative only where it is
/// not looser than the claims it was derived from. Every path that mints or
/// refreshes a session already stores the ID token's own `exp` when there is
/// one, so the `min` is a no-op there; it exists so a cookie sealed with a
/// longer bound than its claims allow — for instance one minted before the
/// fractional-`exp` fix, which fell back to the session lifetime (issue #5521)
/// — cannot keep that validity merely because the field is present.
fn stored_claims_expires_at(payload: &SessionPayload) -> i64 {
    let embedded = claim_expiry(&payload.claims);
    if payload.claims_expires_at_unix > 0 {
        match embedded {
            Some(expiry) => payload.claims_expires_at_unix.min(expiry),
            None => payload.claims_expires_at_unix,
        }
    } else {
        embedded.unwrap_or(payload.expires_at_unix)
    }
}

/// Request-forgery screen for the state-changing logout endpoint (issue
/// #6660).
///
/// Browsers send `Sec-Fetch-Site` on every request. A logout `GET`/`HEAD` must
/// prove a `same-origin` request or a user-initiated `none` navigation (typed
/// URL, bookmark); without the header a navigation cannot be told apart from a
/// cross-site link, so it is refused. A `POST` is refused only when the browser
/// reports `cross-site` or `same-site` (a sibling host), which keeps
/// non-browser clients working. Every other method is `405`.
fn logout_request_refusal(ctx: &RequestContext) -> Option<PluginResult> {
    let fetch_site = ctx
        .headers
        .get("sec-fetch-site")
        .map(|value| value.trim().to_ascii_lowercase());
    let same_origin = matches!(fetch_site.as_deref(), Some("same-origin") | Some("none"));
    let refused = || {
        reject(
            403,
            r#"{"error":"Logout must be a same-origin request"}"#.to_string(),
        )
    };
    match ctx.method.as_str() {
        "GET" | "HEAD" if same_origin => None,
        "GET" | "HEAD" => Some(refused()),
        "POST" if fetch_site.is_none() || same_origin => None,
        "POST" => Some(refused()),
        _ => Some(PluginResult::Reject {
            status_code: 405,
            body: r#"{"error":"Method not allowed"}"#.to_string(),
            headers: HashMap::from([("allow".to_string(), "GET, HEAD, POST".to_string())]),
        }),
    }
}

fn is_browser_request(ctx: &RequestContext, behavior: &BehaviorConfig) -> bool {
    matches!(ctx.method.as_str(), "GET" | "HEAD")
        && ctx.headers.get("accept").is_some_and(|accept| {
            behavior
                .html_accept_substrings
                .iter()
                .any(|needle| accept.contains(needle))
        })
}

fn cookie_value<'a>(ctx: &'a RequestContext, name: &str) -> Option<&'a str> {
    cookie_value_in(ctx.headers.get("cookie")?, name)
}

/// First value of cookie `name` in a `Cookie` header value.
fn cookie_value_in<'a>(cookie: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie.split(';') {
        // Skip segments without '=' (valueless cookies, trailing separators)
        // instead of aborting the scan: a sibling cookie lacking '=' before the
        // session cookie would otherwise hide it and trigger a spurious re-auth.
        let Some((cookie_name, value)) = part.trim().split_once('=') else {
            continue;
        };
        if cookie_name == name {
            return Some(value);
        }
    }
    None
}

/// Name of chunk `index` of a split session cookie: `<name>.<index>`.
fn session_chunk_cookie_name(name: &str, index: usize) -> String {
    format!("{name}.{index}")
}

/// The chunk index `cookie_name` denotes for session cookie `session_name`, or
/// `None` when it is not one of that session's chunk cookies.
fn session_chunk_index(cookie_name: &str, session_name: &str) -> Option<usize> {
    let suffix = cookie_name.strip_prefix(session_name)?.strip_prefix('.')?;
    let mut digits = suffix.bytes();
    let digit = digits.next()?;
    if digits.next().is_some() || !digit.is_ascii_digit() {
        return None;
    }
    let index = usize::from(digit - b'0');
    (index < MAX_SESSION_COOKIE_CHUNKS).then_some(index)
}

/// Distinct chunk indices of session cookie `name` present in a request
/// `Cookie` header, so a response can expire exactly the chunks the browser
/// holds.
fn present_session_chunk_indices(header: Option<&str>, name: &str) -> Vec<usize> {
    let Some(header) = header else {
        return Vec::new();
    };
    let mut indices = Vec::new();
    for segment in header.split(';') {
        let Some((cookie_name, _)) = segment.trim().split_once('=') else {
            continue;
        };
        if let Some(index) = session_chunk_index(cookie_name, name)
            && !indices.contains(&index)
        {
            indices.push(index);
        }
    }
    indices
}

/// Whether an access token may be relayed verbatim as an RFC 6750 bearer
/// credential: non-empty visible ASCII with no spaces, so it can neither
/// split nor inject header content.
fn is_relayable_access_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic())
}

fn original_url(ctx: &RequestContext, behavior: &BehaviorConfig) -> String {
    if let Some(param) = &behavior.post_login_redirect_param
        && let Some(value) = ctx.query_params.get(param)
    {
        // A path-relative value resolves against the current host. `//` and
        // `/\` (which special-scheme parsing reads as `//`) are
        // scheme-relative, not paths; they and any value carrying control
        // characters or a backslash pass through unresolved so
        // `sanitize_redirect` refuses them (GHSA-6rwj-gc4r-3jm9).
        if value.starts_with('/')
            && !value.starts_with("//")
            && !value.starts_with("/\\")
            && is_unambiguous_redirect_text(value)
        {
            let scheme = frontend_scheme(ctx);
            let host = request_host(ctx);
            return format!("{scheme}://{host}{value}");
        }
        return value.clone();
    }
    let scheme = frontend_scheme(ctx);
    let host = request_host(ctx);
    let mut original = format!("{scheme}://{host}{}", ctx.path);
    if let Some(raw_query) = ctx.raw_query_string() {
        original.push('?');
        original.push_str(raw_query);
    }
    original
}

fn frontend_scheme(ctx: &RequestContext) -> &str {
    ctx.metadata
        .get("ferrum.frontend_scheme")
        .map(String::as_str)
        .unwrap_or("http")
}

fn request_host(ctx: &RequestContext) -> &str {
    ctx.headers
        .get("host")
        .map(String::as_str)
        .unwrap_or("localhost")
}

fn random_b64(len: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; len];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| r#"{"error":"Random generation failed"}"#.to_string())?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

fn pkce_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn merge_claims(
    id_claims: Value,
    userinfo: Value,
    provider: &ProviderRuntime,
) -> Result<Value, String> {
    let protected = protected_userinfo_claim_keys(provider);
    merge_claims_with_protected_keys(id_claims, userinfo, &protected)
}

fn merge_claims_with_protected_keys(
    mut id_claims: Value,
    userinfo: Value,
    protected: &HashSet<&str>,
) -> Result<Value, String> {
    let Some(userinfo_obj) = userinfo.as_object() else {
        return Err(r#"{"error":"Userinfo subject mismatch"}"#.to_string());
    };
    let Some(userinfo_sub) = userinfo_obj
        .get("sub")
        .and_then(Value::as_str)
        .filter(|subject| !subject.trim().is_empty())
    else {
        return Err(r#"{"error":"Userinfo subject mismatch"}"#.to_string());
    };
    let Some(id_sub) = id_claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|subject| !subject.trim().is_empty())
    else {
        return Err(r#"{"error":"Userinfo subject mismatch"}"#.to_string());
    };
    if !constant_time_eq(id_sub.as_bytes(), userinfo_sub.as_bytes()) {
        return Err(r#"{"error":"Userinfo subject mismatch"}"#.to_string());
    }
    if let Some(id) = id_claims.as_object_mut() {
        for (key, value) in userinfo_obj {
            if protected.contains(key.as_str()) {
                continue;
            }
            id.insert(key.clone(), value.clone());
        }
    }
    Ok(id_claims)
}

fn protected_userinfo_claim_keys(provider: &ProviderRuntime) -> HashSet<&str> {
    let mut keys = HashSet::from([
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "nbf",
        "nonce",
        "auth_time",
        "azp",
        "at_hash",
        "c_hash",
    ]);
    keys.insert(top_level_claim_key(&provider.scope_claim));
    keys.insert(top_level_claim_key(&provider.role_claim));
    keys.insert(top_level_claim_key(&provider.consumer_identity_claim));
    keys.insert(top_level_claim_key(&provider.consumer_header_claim));
    keys
}

fn top_level_claim_key(path: &str) -> &str {
    path.split(['.', '[']).next().unwrap_or(path)
}

fn redirect(status_code: u16, location: &str, set_cookie: Option<String>) -> PluginResult {
    let mut headers = HashMap::from([
        ("location".to_string(), location.to_string()),
        ("cache-control".to_string(), "no-store".to_string()),
    ]);
    if let Some(cookie) = set_cookie {
        headers.insert("set-cookie".to_string(), cookie);
    }
    PluginResult::Reject {
        status_code,
        body: String::new(),
        headers,
    }
}

fn join_set_cookies(mut first: String, second: String) -> String {
    first.push('\n');
    first.push_str(&second);
    first
}

fn reject(status_code: u16, body: String) -> PluginResult {
    PluginResult::Reject {
        status_code,
        body,
        headers: HashMap::new(),
    }
}

/// Parse `provider[0].jwks_source` (issue #7277): an admin-managed JWKS
/// record used instead of `jwks_uri` with explicit endpoints. Static only.
fn parse_managed_jwks_source(provider: &Map<String, Value>) -> Result<Option<String>, String> {
    // A present `null` is "unset", like every other optional provider string.
    let Some(value) = provider.get("jwks_source").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let Some(raw) = value.as_str() else {
        return Err(
            "oidc_relying_party: `provider[0].jwks_source` must be a `managed://jwks/<id>#jwks` string"
                .to_string(),
        );
    };
    canonical_managed_jwks_source(raw)
        .map(Some)
        .map_err(|error| format!("oidc_relying_party: `provider[0].jwks_source` {error}"))
}

/// Canonical managed JWKS source an `oidc_relying_party` config references,
/// if any. Malformed values are skipped: construction reports them.
pub fn managed_jwks_source(config: &Value) -> Option<String> {
    let raw = config
        .get("providers")?
        .as_array()?
        .first()?
        .get("jwks_source")?
        .as_str()?;
    canonical_managed_jwks_source(raw).ok()
}

/// Presence check for the managed JWKS record an `oidc_relying_party` config
/// names. Blocking: reads the managed TLS store.
pub fn managed_jwks_source_errors(config: &Value) -> Vec<String> {
    managed_jwks_source(config)
        .and_then(|source| check_managed_jwks_source(&source).err())
        .map(|error| format!("oidc_relying_party: `provider[0].jwks_source`: {error}"))
        .into_iter()
        .collect()
}

fn hostname_from_url(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    Some(match parsed.host()? {
        Host::Domain(hostname) => hostname.to_string(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_oidc_discovery(
    discovery_slot: Arc<ArcSwap<Option<DiscoveryDoc>>>,
    jwks_slot: Arc<ArcSwap<Option<Arc<JwksKeyStore>>>>,
    late_active: Arc<Mutex<Option<LateActiveRequirement>>>,
    committed: Arc<AtomicBool>,
    owner_live: Arc<AtomicBool>,
    publication_gate: Arc<Mutex<()>>,
    http_client: PluginHttpClient,
    discovery_url: String,
    expected_issuer: String,
    explicit_userinfo_endpoint: Option<String>,
    explicit_end_session_endpoint: Option<String>,
    none_auth_requires_loopback_endpoints: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        const INITIAL_BACKOFF_SECS: u64 = 2;
        const MAX_BACKOFF_SECS: u64 = 300;
        let mut attempt: u32 = 0;
        loop {
            if attempt > 0 {
                let backoff = Duration::from_secs(
                    INITIAL_BACKOFF_SECS
                        .saturating_mul(1u64 << (attempt - 1).min(7))
                        .min(MAX_BACKOFF_SECS),
                );
                tokio::time::sleep(backoff).await;
            }
            match fetch_discovery(
                &http_client,
                &discovery_url,
                &expected_issuer,
                explicit_userinfo_endpoint.is_some(),
                explicit_end_session_endpoint.is_some(),
                none_auth_requires_loopback_endpoints,
            )
            .await
            {
                Ok(doc) => {
                    let doc = apply_discovery_endpoint_overrides(
                        doc,
                        explicit_userinfo_endpoint.clone(),
                        explicit_end_session_endpoint.clone(),
                    );
                    // Store creation, local publication, and active-set
                    // registration form one retirement-fenced operation. Do
                    // not create even an inactive cache entry after the owning
                    // generation has been dropped.
                    let _publication = match publication_gate.lock() {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    if !owner_live.load(Ordering::Acquire) {
                        return;
                    }
                    let store = get_or_create_jwks_store(
                        &doc.jwks_uri,
                        &http_client,
                        oidc_jwks_requirement(),
                    );
                    let resolved_jwks_uri = store.jwks_uri().to_string();
                    let refreshable = store.is_refreshable();
                    jwks_slot.store(Arc::new(Some(store)));
                    discovery_slot.store(Arc::new(Some(doc)));
                    // Under the same gate `commit_background_tasks` takes, so
                    // exactly one of the two registers this generation's
                    // contribution and a still-staged generation registers
                    // nothing.
                    if refreshable && committed.load(Ordering::Acquire) {
                        publish_late_active_requirement(
                            &late_active,
                            &resolved_jwks_uri,
                            oidc_jwks_requirement(),
                        );
                    }
                    info!(
                        plugin = "oidc_relying_party",
                        "OIDC discovery resolved endpoints"
                    );
                    return;
                }
                Err(error) => {
                    warn!(plugin = "oidc_relying_party", error = %error, "OIDC discovery failed");
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    })
}

/// Fetch and validate a provider discovery document.
///
/// `userinfo_overridden` / `end_session_overridden` say whether the operator
/// configured an explicit value that
/// [`apply_discovery_endpoint_overrides`] will substitute. An advertised value
/// this deployment will never call is then not read or validated at all:
/// validating it first made a valid explicit override unusable, because the
/// whole discovery fetch failed on an advertisement that was about to be
/// discarded (issue #5033). Endpoints that are actually selected keep their
/// fail-closed validation in [`validate_discovered_url`].
///
/// OpenID Connect Discovery §4.3: the document's `issuer` must be exactly the
/// configured issuer, or nothing it advertises is used. Without that check a
/// copy-paste error pairing one tenant's issuer with another tenant's
/// discovery URL sent users — and the client credential — to the wrong
/// tenant's endpoints before ID-token validation failed (MUSE-3).
/// `none_auth_requires_loopback_endpoints` carries `client_auth.method: none`: an
/// unauthenticated token exchange is admitted only against a loopback
/// IP-literal token endpoint, and a discovered one must satisfy the same rule
/// as a configured one (construction can only check the discovery URL).
async fn fetch_discovery(
    http_client: &PluginHttpClient,
    discovery_url: &str,
    expected_issuer: &str,
    userinfo_overridden: bool,
    end_session_overridden: bool,
    none_auth_requires_loopback_endpoints: bool,
) -> Result<DiscoveryDoc, String> {
    let client = http_client
        .get()
        .map_err(|e| format!("discovery request failed: {e}"))?;
    let response = http_client
        .execute_redacted(
            client.get(discovery_url),
            "oidc_rp_discovery",
            &redacted_endpoint_url_str(discovery_url),
        )
        .await
        .map_err(|e| format!("discovery request failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("discovery returned HTTP {}", response.status()));
    }
    let body: Value = read_bounded_json(response, MAX_DISCOVERY_RESPONSE_BYTES)
        .await
        .map_err(|e| format!("discovery parse failed: {e}"))?;
    match body.get("issuer").and_then(Value::as_str) {
        Some(issuer) if issuer == expected_issuer => {}
        Some(_) => {
            return Err("discovery issuer does not match the configured issuer".to_string());
        }
        None => return Err("missing discovery issuer".to_string()),
    }
    let authorization_endpoint = body
        .get("authorization_endpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing authorization_endpoint".to_string())
        .and_then(|url| validate_discovered_url(discovery_url, url, "authorization_endpoint"))?;
    let token_endpoint = body
        .get("token_endpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing token_endpoint".to_string())
        .and_then(|url| validate_discovered_url(discovery_url, url, "token_endpoint"))?;
    if none_auth_requires_loopback_endpoints
        && !Url::parse(&token_endpoint)
            .ok()
            .and_then(|url| url.host_str().map(is_loopback_ip_literal_host))
            .unwrap_or(false)
    {
        return Err(
            "discovered token_endpoint must be a loopback IP literal when client_auth.method is none"
                .to_string(),
        );
    }
    let userinfo_endpoint = if userinfo_overridden {
        None
    } else {
        body.get("userinfo_endpoint")
            .and_then(Value::as_str)
            .map(|url| validate_discovered_url(discovery_url, url, "userinfo_endpoint"))
            .transpose()?
    };
    let jwks_uri = body
        .get("jwks_uri")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing jwks_uri".to_string())
        .and_then(|url| validate_discovered_url(discovery_url, url, "jwks_uri"))?;
    let end_session_endpoint = if end_session_overridden {
        None
    } else {
        body.get("end_session_endpoint")
            .and_then(Value::as_str)
            .map(|url| validate_discovered_url(discovery_url, url, "end_session_endpoint"))
            .transpose()?
    };
    let mut revocation_endpoint = body
        .get("revocation_endpoint")
        .and_then(Value::as_str)
        .map(|url| validate_discovered_url(discovery_url, url, "revocation_endpoint"))
        .transpose()?;
    // Logout revocation POSTs the session refresh token through the same
    // unauthenticated `none` exchange, so it obeys the token endpoint's rule.
    // Revocation is optional and best-effort, so a named endpoint is dropped
    // (logout then skips revocation) rather than refusing the whole document,
    // which would take login offline too.
    if none_auth_requires_loopback_endpoints
        && revocation_endpoint.as_deref().is_some_and(|endpoint| {
            !Url::parse(endpoint)
                .ok()
                .and_then(|url| url.host_str().map(is_loopback_ip_literal_host))
                .unwrap_or(false)
        })
    {
        warn!(
            plugin = "oidc_relying_party",
            "Ignoring a discovered revocation_endpoint that is not a loopback IP literal under client_auth.method none; logout will not revoke refresh tokens"
        );
        revocation_endpoint = None;
    }
    Ok(DiscoveryDoc {
        authorization_endpoint,
        token_endpoint,
        userinfo_endpoint,
        jwks_uri,
        end_session_endpoint,
        revocation_endpoint,
    })
}

/// Overlay operator-supplied `userinfo_endpoint` / `end_session_endpoint` onto
/// a fetched discovery document. Explicit configuration always wins over
/// whatever the provider's discovery document advertises, so operators can
/// supply the two optional endpoints for providers whose discovery document
/// omits them. Unset overrides leave the discovered value intact.
fn apply_discovery_endpoint_overrides(
    mut doc: DiscoveryDoc,
    explicit_userinfo_endpoint: Option<String>,
    explicit_end_session_endpoint: Option<String>,
) -> DiscoveryDoc {
    if explicit_userinfo_endpoint.is_some() {
        doc.userinfo_endpoint = explicit_userinfo_endpoint;
    }
    if explicit_end_session_endpoint.is_some() {
        doc.end_session_endpoint = explicit_end_session_endpoint;
    }
    doc
}

/// External coverage seams for the issue #4761 discovery endpoint overrides.
///
/// Reached only through the lib target's `_test_support` shim by external unit
/// tests; the module-scoped `allow(dead_code)` covers seams that shim does not
/// re-export.
/// Nothing here is on a request path.
#[allow(dead_code)]
#[doc(hidden)]
pub(crate) mod discovery_test_seams {
    use super::{PluginHttpClient, apply_discovery_endpoint_overrides, fetch_discovery};

    /// The two discovery endpoints an external unit test can assert after
    /// resolving a discovery document with optional operator overrides.
    pub(crate) struct ResolvedDiscoveryEndpoints {
        pub(crate) userinfo_endpoint: Option<String>,
        pub(crate) end_session_endpoint: Option<String>,
    }

    /// Fetch a live discovery document and apply operator-supplied endpoint
    /// overrides, mirroring the resolution `spawn_oidc_discovery` performs for
    /// a credentialed client (no `client_auth.method: none` token-endpoint
    /// rule; that wiring is pinned through `discovery_published_within_for_tests`).
    pub(crate) async fn resolve_discovery_for_test(
        http_client: &PluginHttpClient,
        discovery_url: &str,
        expected_issuer: &str,
        explicit_userinfo_endpoint: Option<String>,
        explicit_end_session_endpoint: Option<String>,
    ) -> Result<ResolvedDiscoveryEndpoints, String> {
        let doc = fetch_discovery(
            http_client,
            discovery_url,
            expected_issuer,
            explicit_userinfo_endpoint.is_some(),
            explicit_end_session_endpoint.is_some(),
            false,
        )
        .await?;
        let doc = apply_discovery_endpoint_overrides(
            doc,
            explicit_userinfo_endpoint,
            explicit_end_session_endpoint,
        );
        Ok(ResolvedDiscoveryEndpoints {
            userinfo_endpoint: doc.userinfo_endpoint,
            end_session_endpoint: doc.end_session_endpoint,
        })
    }
}

/// External coverage seams for the issue #4640 refresh single-flight registry.
///
/// Reached only through the lib target's `_test_support` shims by external unit
/// tests; the module-scoped `allow(dead_code)` covers seams those shims do not
/// re-export.
/// Nothing here is on a request path.
#[allow(dead_code)]
#[doc(hidden)]
pub(crate) mod refresh_flight_test_seams {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::sync::watch;

    use super::{
        RefreshFailure, RefreshFlightCleanup, RefreshFlightMap, RefreshFlightRecord,
        RefreshFlightResult, RefreshFlightRole, RefreshFlightValue, RefreshFlightWait,
        await_refresh_flight,
    };

    /// Shard count for the harness map; `DashMap` requires a power of two.
    const HARNESS_SHARD_AMOUNT: usize = 4;

    /// A `RefreshFlightMap` with caller-chosen retention and cap.
    pub(crate) struct RefreshFlightHarness {
        map: RefreshFlightMap,
    }

    pub(crate) enum RefreshFlightJoin<'a> {
        Leader(RefreshFlightLeader<'a>),
        Follower(RefreshFlightFollower),
        Completed,
    }

    /// Owns a leader's slot exactly as the request path does: dropping it
    /// without publishing runs the cancelled-leader cleanup.
    pub(crate) struct RefreshFlightLeader<'a> {
        tx: watch::Sender<RefreshFlightValue>,
        cleanup: RefreshFlightCleanup<'a>,
    }

    pub(crate) struct RefreshFlightFollower {
        rx: watch::Receiver<RefreshFlightValue>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum RefreshFlightWaitOutcome {
        Published,
        LeaderGone,
        TimedOut,
    }

    impl RefreshFlightHarness {
        pub(crate) fn new(retention: Duration, max_retained: usize) -> Self {
            Self {
                map: RefreshFlightMap::with_limits(HARNESS_SHARD_AMOUNT, retention, max_retained),
            }
        }

        pub(crate) fn join(&self, key: [u8; 32]) -> RefreshFlightJoin<'_> {
            match self.map.join(key) {
                RefreshFlightRole::Leader { tx, slot } => {
                    RefreshFlightJoin::Leader(RefreshFlightLeader {
                        tx,
                        cleanup: RefreshFlightCleanup {
                            map: &self.map,
                            key,
                            slot,
                            retain: false,
                            consumed_fallback: None,
                        },
                    })
                }
                RefreshFlightRole::Follower(rx) => {
                    RefreshFlightJoin::Follower(RefreshFlightFollower { rx })
                }
                RefreshFlightRole::Completed(_) => RefreshFlightJoin::Completed,
            }
        }

        pub(crate) fn evict_completed(&self) -> usize {
            self.map.evict_completed()
        }

        /// Run `body` while the completion index is locked. `body` may join only
        /// keys with an unexpired flight; anything else needs the lock itself.
        pub(crate) fn with_completion_index_held<R>(&self, body: impl FnOnce() -> R) -> R {
            let _completed = self.map.completed_index();
            body()
        }

        /// Whether the completion index holds exactly the completed slots.
        pub(crate) fn completion_index_matches(&self) -> bool {
            let completed = self.map.completed_index();
            let indexed = completed.iter().all(|((completed_at, key), slot)| {
                self.map.flights.get(key).is_some_and(|flight| {
                    Arc::ptr_eq(flight.value(), slot)
                        && slot
                            .rx
                            .borrow()
                            .as_ref()
                            .is_some_and(|record| record.completed_at == *completed_at)
                })
            });
            let completed_slots = self
                .map
                .flights
                .iter()
                .filter(|flight| flight.value().rx.borrow().is_some())
                .count();
            indexed && completed.len() == completed_slots
        }

        pub(crate) fn flight_count(&self) -> usize {
            self.map.flights.len()
        }

        pub(crate) fn contains(&self, key: &[u8; 32]) -> bool {
            self.map.flights.contains_key(key)
        }
    }

    impl RefreshFlightLeader<'_> {
        /// Publish a deferred outcome whose `completed_at` lies `age` in the
        /// past, then retain the slot as a published leader does. Fails only
        /// when the monotonic clock cannot represent that instant.
        pub(crate) fn publish_completed_ago(self, age: Duration) -> Result<(), String> {
            let completed_at = Instant::now()
                .checked_sub(age)
                .ok_or_else(|| "monotonic clock cannot represent the requested age".to_string())?;
            self.publish_completed_at(completed_at);
            Ok(())
        }

        /// As [`Self::publish_completed_ago`], completed at a given instant.
        pub(crate) fn publish_completed_at(mut self, completed_at: Instant) {
            self.cleanup.map.publish(
                self.cleanup.key,
                &self.cleanup.slot,
                &self.tx,
                RefreshFlightRecord {
                    completed_at,
                    result: RefreshFlightResult::Deferred,
                },
            );
            self.cleanup.retain = true;
        }

        /// Cancel a leader whose grant the provider already accepted.
        pub(crate) fn cancel_after_grant(mut self) {
            self.cleanup.consumed_fallback = Some(RefreshFlightResult::SpentCredential);
        }
    }

    impl RefreshFlightFollower {
        pub(crate) async fn wait(&mut self) -> RefreshFlightWaitOutcome {
            match await_refresh_flight(&mut self.rx).await {
                RefreshFlightWait::Published(_) => RefreshFlightWaitOutcome::Published,
                RefreshFlightWait::LeaderGone => RefreshFlightWaitOutcome::LeaderGone,
                RefreshFlightWait::TimedOut => RefreshFlightWaitOutcome::TimedOut,
            }
        }
    }

    /// `From<String>` classification: `Some(error)` when it lands in `Other`,
    /// `None` when it is treated as a spent credential.
    pub(crate) fn refresh_failure_from_string(error: String) -> Option<String> {
        match RefreshFailure::from(error) {
            RefreshFailure::Other(error) => Some(error),
            RefreshFailure::InvalidGrant | RefreshFailure::Consumed(_) => None,
        }
    }
}

/// Upper bound on a relayed provider `error` code. Registered codes are well
/// under this length.
const MAX_RELAYED_OAUTH_ERROR_CODE_BYTES: usize = 64;

/// `true` when a callback `error` value is a plausible RFC 6749 error code.
fn oauth_error_code_is_relayable(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= MAX_RELAYED_OAUTH_ERROR_CODE_BYTES
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    #[test]
    fn callback_error_relay_admits_only_short_token_codes() {
        use super::oauth_error_code_is_relayable;
        for code in [
            "access_denied",
            "invalid_request",
            "login_required",
            "consent_required",
            "temporarily_unavailable",
        ] {
            assert!(oauth_error_code_is_relayable(code), "{code}");
        }
        assert!(!oauth_error_code_is_relayable(""));
        assert!(!oauth_error_code_is_relayable("access denied"));
        assert!(!oauth_error_code_is_relayable("<script>alert(1)</script>"));
        assert!(!oauth_error_code_is_relayable(&"a".repeat(65)));
    }

    /// A per-process session secret for these tests. Published literals are
    /// refused by `reject_published_session_secret`, so tests never use one.
    fn test_session_secret() -> String {
        static SECRET: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        SECRET
            .get_or_init(|| {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_nanos());
                format!("t{nanos:032x}{:08x}", std::process::id())
            })
            .clone()
    }
    use super::*;
    use crate::consumer_index::ConsumerIndex;
    use crate::plugins::Plugin;
    use serde_json::json;
    use std::collections::HashMap;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn userinfo_cannot_override_reserved_id_token_claims() {
        let protected = HashSet::from(["sub", "iss", "scope", "roles"]);
        let merged = merge_claims_with_protected_keys(
            json!({
                "sub": "user-1",
                "iss": "https://issuer.example.com",
                "scope": "read",
                "roles": ["admin"],
                "email": "old@example.com"
            }),
            json!({
                "sub": "user-1",
                "iss": "https://evil.example.com",
                "scope": "admin",
                "roles": ["root"],
                "email": "new@example.com"
            }),
            &protected,
        )
        .expect("matching sub should merge");

        assert_eq!(merged["sub"], "user-1");
        assert_eq!(merged["iss"], "https://issuer.example.com");
        assert_eq!(merged["scope"], "read");
        assert_eq!(merged["roles"], json!(["admin"]));
        assert_eq!(merged["email"], "new@example.com");
    }

    #[test]
    fn userinfo_sub_must_match_id_token_sub() {
        let protected = HashSet::from(["sub"]);
        assert!(
            merge_claims_with_protected_keys(
                json!({"sub": "user-1"}),
                json!({"sub": "user-2"}),
                &protected,
            )
            .is_err()
        );
    }

    #[test]
    fn userinfo_requires_a_non_empty_string_subject() {
        let protected = HashSet::from(["sub"]);
        for userinfo in [
            json!({"email": "unbound@example.com"}),
            json!({"sub": null, "email": "unbound@example.com"}),
            json!({"sub": [], "email": "unbound@example.com"}),
            json!({"sub": "", "email": "unbound@example.com"}),
            json!([{"sub": "user-1"}]),
        ] {
            assert!(
                merge_claims_with_protected_keys(json!({"sub": "user-1"}), userinfo, &protected,)
                    .is_err()
            );
        }
    }

    #[test]
    fn discovered_urls_may_leave_the_discovery_origin_only_over_https() {
        let discovery = "https://issuer.example.com/.well-known/openid-configuration";
        // Issuer-validated HTTPS endpoints may live on another origin, as
        // Google's and Microsoft Entra ID's discovery documents require.
        for endpoint in [
            "https://oauth2.googleapis.com/token",
            "https://issuer.example.com:8443/token",
            "https://issuer.example.com/token",
        ] {
            assert_eq!(
                validate_discovered_url(discovery, endpoint, "token_endpoint")
                    .expect("HTTPS discovered endpoint"),
                endpoint
            );
        }
        for endpoint in [
            "http://issuer.example.com/token",
            "http://evil.example.com/token",
            "file:///etc/passwd",
            "https://user:pass@issuer.example.com/token",
        ] {
            assert!(validate_discovered_url(discovery, endpoint, "token_endpoint").is_err());
        }
    }

    #[test]
    fn discovered_plaintext_endpoints_stay_on_the_loopback_discovery_origin() {
        let discovery = "http://127.0.0.1:8080/.well-known/openid-configuration";
        assert!(
            validate_discovered_url(discovery, "http://127.0.0.1:8080/token", "token_endpoint")
                .is_ok()
        );
        for endpoint in [
            "http://127.0.0.1:6379/token",
            "http://localhost:8080/token",
            "http://idp.example.com/token",
        ] {
            assert!(validate_discovered_url(discovery, endpoint, "token_endpoint").is_err());
        }
        // A discovered plaintext endpoint must share the loopback IP-literal
        // discovery origin, so even a browser-followed one can never name
        // `localhost`; HTTPS browser endpoints stay unrestricted.
        assert!(
            validate_discovered_url(
                discovery,
                "http://localhost:8080/authorize",
                "authorization_endpoint"
            )
            .is_err()
        );
        assert!(
            validate_discovered_url(
                discovery,
                "https://localhost:8443/authorize",
                "authorization_endpoint"
            )
            .is_ok()
        );
        // An HTTPS discovery document cannot downgrade to a loopback HTTP
        // endpoint either.
        assert!(
            validate_discovered_url(
                "https://issuer.example.com/.well-known/openid-configuration",
                "http://127.0.0.1:8080/token",
                "token_endpoint",
            )
            .is_err()
        );
    }

    /// `client_auth.method: none` admits an unauthenticated token exchange
    /// only against a loopback IP-literal token endpoint. Construction can
    /// only check the discovery URL, so a discovered token endpoint must meet
    /// the same rule before the document is published.
    #[tokio::test]
    async fn discovered_token_endpoint_honors_none_client_auth_loopback_rule() {
        async fn serve(token_endpoint: &str) -> MockServer {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/.well-known/openid-configuration"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "issuer": server.uri(),
                    "authorization_endpoint": format!("{}/authorize", server.uri()),
                    "token_endpoint": token_endpoint.replace("{origin}", &server.uri()),
                    "jwks_uri": format!("{}/jwks", server.uri()),
                })))
                .mount(&server)
                .await;
            server
        }
        let fetch = |server: &MockServer, none: bool| {
            let discovery_url = format!("{}/.well-known/openid-configuration", server.uri());
            let issuer = server.uri();
            async move {
                fetch_discovery(
                    &PluginHttpClient::default(),
                    &discovery_url,
                    &issuer,
                    false,
                    false,
                    none,
                )
                .await
            }
        };

        let named = serve("https://localhost:8443/token").await;
        let error = fetch(&named, true)
            .await
            .err()
            .expect("none must refuse a named discovered token endpoint");
        assert!(error.contains("loopback IP literal"), "{error}");
        assert!(
            fetch(&named, false).await.is_ok(),
            "a credentialed provider keeps cross-origin HTTPS discovery"
        );

        let literal = serve("{origin}/token").await;
        assert!(fetch(&literal, true).await.is_ok());

        // Logout revocation carries the refresh token through the same
        // unauthenticated exchange. Under `none` a named revocation endpoint is
        // dropped (revocation is best-effort) while the document still
        // publishes; a credentialed provider keeps it.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": server.uri(),
                "authorization_endpoint": format!("{}/authorize", server.uri()),
                "token_endpoint": format!("{}/token", server.uri()),
                "revocation_endpoint": "https://revoke.example.com/revoke",
                "jwks_uri": format!("{}/jwks", server.uri()),
            })))
            .mount(&server)
            .await;
        let Ok(doc) = fetch(&server, true).await else {
            panic!("a named revocation endpoint must not refuse the document");
        };
        assert!(doc.revocation_endpoint.is_none());
        let Ok(doc) = fetch(&server, false).await else {
            panic!("a credentialed provider keeps cross-origin HTTPS revocation");
        };
        assert_eq!(
            doc.revocation_endpoint.as_deref(),
            Some("https://revoke.example.com/revoke")
        );

        // A loopback IP-literal revocation endpoint on the discovery origin
        // stays admitted under `none`.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "issuer": server.uri(),
                "authorization_endpoint": format!("{}/authorize", server.uri()),
                "token_endpoint": format!("{}/token", server.uri()),
                "revocation_endpoint": format!("{}/revoke", server.uri()),
                "jwks_uri": format!("{}/jwks", server.uri()),
            })))
            .mount(&server)
            .await;
        let Ok(doc) = fetch(&server, true).await else {
            panic!("a loopback IP-literal revocation endpoint is admitted under none");
        };
        assert_eq!(
            doc.revocation_endpoint.as_deref(),
            Some(format!("{}/revoke", server.uri()).as_str())
        );
    }

    #[test]
    fn gateway_urls_allow_http_only_for_loopback_ip_literals_and_browser_urls_keep_localhost() {
        for allowed in [
            "http://127.0.0.1:8080/token",
            "http://[::1]:8080/token",
            "https://idp.example.com/token",
        ] {
            assert!(validate_url_string(allowed, "token_endpoint", UrlAudience::Gateway).is_ok());
        }
        for denied in [
            "http://localhost:8080/token",
            "http://api.localhost:8080/token",
            "http://idp.example.com/token",
            "http://127.0.0.1.example.com/token",
            "ftp://localhost/token",
        ] {
            assert!(validate_url_string(denied, "token_endpoint", UrlAudience::Gateway).is_err());
        }
        // Browser-followed redirects keep the `localhost` development case.
        for allowed in [
            "http://localhost:8080/authorize",
            "http://127.0.0.1:8080/authorize",
        ] {
            assert!(
                validate_url_string(allowed, "authorization_endpoint", UrlAudience::Browser)
                    .is_ok()
            );
        }
        assert!(
            validate_url_string(
                "http://idp.example.com/authorize",
                "authorization_endpoint",
                UrlAudience::Browser
            )
            .is_err()
        );
    }

    #[test]
    fn path_relative_redirect_param_resolves_against_current_host() {
        let behavior = BehaviorConfig {
            challenge_html_status: 302,
            challenge_api_status: 401,
            html_accept_substrings: vec!["text/html".to_string()],
            state_ttl: Duration::from_secs(600),
            refresh_skew: Duration::from_secs(30),
            rp_initiated_logout: true,
            post_login_redirect_param: Some("rd".to_string()),
            post_login_default_path: "/".to_string(),
            trusted_redirect_hosts: vec!["app.example.com".to_string()],
        };
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/login".into());
        ctx.headers
            .insert("host".to_string(), "app.example.com".to_string());
        ctx.metadata
            .insert("ferrum.frontend_scheme".to_string(), "https".to_string());
        ctx.query_params
            .insert("rd".to_string(), "/protected".to_string());
        assert_eq!(
            original_url(&ctx, &behavior),
            "https://app.example.com/protected"
        );
    }

    fn default_redirect_behavior() -> BehaviorConfig {
        BehaviorConfig {
            challenge_html_status: 302,
            challenge_api_status: 401,
            html_accept_substrings: vec!["text/html".to_string()],
            state_ttl: Duration::from_secs(600),
            refresh_skew: Duration::from_secs(30),
            rp_initiated_logout: true,
            post_login_redirect_param: None,
            post_login_default_path: "/".to_string(),
            trusted_redirect_hosts: vec!["app.example.com".to_string()],
        }
    }

    #[test]
    fn default_original_url_preserves_raw_query_exactly() {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/orders".into());
        ctx.headers
            .insert("host".to_string(), "app.example.com".to_string());
        ctx.metadata
            .insert("ferrum.frontend_scheme".to_string(), "https".to_string());
        ctx.set_raw_query_string(
            "filter=open&page=2&tag=a&tag=b&encoded=%2Fkeep%20raw".to_string(),
        );
        ctx.materialize_query_params();

        assert_eq!(
            original_url(&ctx, &default_redirect_behavior()),
            "https://app.example.com/orders?filter=open&page=2&tag=a&tag=b&encoded=%2Fkeep%20raw"
        );
    }

    #[test]
    fn default_original_url_without_query_has_no_question_mark() {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/orders".into());
        ctx.headers
            .insert("host".to_string(), "app.example.com".to_string());
        ctx.metadata
            .insert("ferrum.frontend_scheme".to_string(), "https".to_string());

        assert_eq!(
            original_url(&ctx, &default_redirect_behavior()),
            "https://app.example.com/orders"
        );
    }

    #[test]
    fn cookie_value_skips_segments_without_equals() {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
        // A valueless sibling cookie precedes the session cookie; it must not
        // abort the scan.
        ctx.headers.insert(
            "cookie".to_string(),
            "consent; ferrum_session=abc123; theme=dark".to_string(),
        );
        assert_eq!(cookie_value(&ctx, "ferrum_session"), Some("abc123"));
    }

    #[test]
    fn cookie_value_absent_returns_none() {
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/".into());
        ctx.headers
            .insert("cookie".to_string(), "theme=dark; consent".to_string());
        assert_eq!(cookie_value(&ctx, "ferrum_session"), None);
    }

    fn plugin_config_without_optional_defaults(redirect_uri: &str) -> Value {
        json!({
            "providers": [{
                "issuer": "https://idp.example.com",
                "client_id": "client-1",
                "authorization_endpoint": "https://idp.example.com/authorize",
                "token_endpoint": "https://idp.example.com/token",
                "jwks_uri": "https://idp.example.com/jwks",
                "scopes": ["openid"],
                "redirect_uri": redirect_uri,
                "client_auth": {"client_secret": "shhh"}
            }],
            "session": {
                "encryption_secret": test_session_secret()
            }
        })
    }

    fn build_plugin_without_workers(config: &Value) -> OidcRelyingParty {
        OidcRelyingParty::new_internal(config, PluginHttpClient::default(), false)
            .expect("OIDC test config is valid")
    }

    #[test]
    fn oidc_identity_resolution_rejects_blank_principals() {
        let config =
            plugin_config_without_optional_defaults("https://app.example.com/oauth/callback");
        let plugin = build_plugin_without_workers(&config);

        for claims in [
            json!({}),
            json!({"sub": null}),
            json!({"sub": 42}),
            json!({"sub": ""}),
            json!({"sub": "   \t"}),
        ] {
            let VerifyOutcome::Success {
                consumer,
                external_identity,
                external_identity_header,
                ..
            } = plugin.resolve_identity(&claims, &ConsumerIndex::new(&[]))
            else {
                panic!("identity resolution should remain non-rejecting");
            };
            assert!(consumer.is_none());
            assert!(external_identity.is_none());
            assert!(external_identity_header.is_none());
        }
    }

    #[test]
    fn concurrent_browser_challenges_keep_distinct_state_bindings() {
        let config =
            plugin_config_without_optional_defaults("https://app.example.com/oauth/callback");
        let plugin = build_plugin_without_workers(&config);
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/app".into());
        ctx.headers
            .insert("accept".to_string(), "text/html".to_string());
        ctx.headers
            .insert("host".to_string(), "app.example.com".to_string());

        let mut issue_challenge = || {
            let PluginResult::Reject {
                status_code,
                headers,
                ..
            } = plugin.challenge(&mut ctx, false)
            else {
                panic!("browser challenge must redirect");
            };
            assert_eq!(status_code, 302);
            let location = headers.get("location").expect("challenge location");
            let state = Url::parse(location)
                .expect("absolute authorization URL")
                .query_pairs()
                .find_map(|(name, value)| (name == "state").then(|| value.into_owned()))
                .expect("state query parameter");
            let cookie_pair = headers
                .get("set-cookie")
                .expect("correlation cookie")
                .split(';')
                .next()
                .expect("cookie pair");
            let (name, value) = cookie_pair.split_once('=').expect("named cookie");
            (state, name.to_string(), value.to_string())
        };

        let first = issue_challenge();
        let second = issue_challenge();
        assert_ne!(first.0, second.0);
        assert_ne!(first.1, second.1, "each state needs its own cookie name");
        assert_eq!(first.1, plugin.correlation_cookie_name(&first.0));
        assert_eq!(second.1, plugin.correlation_cookie_name(&second.0));

        let mut callback =
            RequestContext::new("127.0.0.1".into(), "GET".into(), "/oauth/callback".into());
        callback.headers.insert(
            "cookie".to_string(),
            format!("{}={}; {}={}", first.1, first.2, second.1, second.2),
        );
        assert_eq!(cookie_value(&callback, &first.1), Some(first.2.as_str()));
        assert_eq!(cookie_value(&callback, &second.1), Some(second.2.as_str()));

        let first_hash: [u8; 32] = Sha256::digest(first.2.as_bytes());
        let second_hash: [u8; 32] = Sha256::digest(second.2.as_bytes());
        assert!(
            plugin
                .session
                .state_cache
                .admit_callback(&second.0, &first_hash)
                .is_err(),
            "wrong sealed binding must fail closed without consuming the sibling"
        );
        assert!(
            plugin
                .session
                .state_cache
                .admit_callback(&first.0, &first_hash)
                .is_ok()
        );
        assert!(
            plugin
                .session
                .state_cache
                .admit_callback(&second.0, &second_hash)
                .is_ok(),
            "consuming one browser-bound flow must not evict its sibling"
        );
        assert!(
            plugin
                .session
                .state_cache
                .admit_callback(&first.0, &first_hash)
                .is_err(),
            "same-instance admission must reject replay of a spent state"
        );
    }

    #[test]
    fn session_context_is_stable_across_omitted_and_explicit_defaults() {
        let omitted_config =
            plugin_config_without_optional_defaults("https://app.example.com/oauth/callback");
        let explicit_config = json!({
            "providers": [{
                "issuer": "https://idp.example.com",
                "discovery_url": null,
                "authorization_endpoint": "https://idp.example.com/authorize",
                "token_endpoint": "https://idp.example.com/token",
                "userinfo_endpoint": null,
                "jwks_uri": "https://idp.example.com/jwks",
                "end_session_endpoint": null,
                "client_id": "client-1",
                "client_auth": {
                    "method": "client_secret_basic",
                    "client_secret": "shhh"
                },
                "redirect_uri": "https://app.example.com/oauth/callback",
                "callback_path": "/oauth/callback",
                "logout_path": "/oauth/logout",
                "post_logout_redirect_uri": null,
                "scopes": ["openid"],
                "audiences": [],
                "required_scopes": [],
                "required_roles": [],
                "scope_claim": "scope",
                "role_claim": "roles",
                "consumer_identity_claim": "sub",
                "consumer_header_claim": "sub",
                "claim_headers": {},
                "id_token_clock_skew_secs": 60
            }],
            "session": {
                "encryption_secret": test_session_secret(),
                "encryption_secret_previous": null,
                "store": "cookie",
                "ttl_secs": 3600,
                "idle_ttl_secs": 1800,
                "max_cookie_bytes": 8000,
                "secure": true,
                "http_only": true,
                "same_site": "lax",
                "domain": null,
                "path": "/"
            },
            "behavior": {
                "state_ttl_secs": 600,
                "state_cache_max_entries": 10000,
                "state_cache_max_entries_per_source": 32,
                "post_login_redirect_param": null,
                "trusted_redirect_hosts": [],
                "refresh_skew_secs": 30,
                "challenge_html_status": 302,
                "challenge_api_status": 401,
                "html_accept_substrings": [],
                "rp_initiated_logout": true,
                "post_login_default_path": "/"
            }
        });
        let omitted = build_plugin_without_workers(&omitted_config);
        let explicit = build_plugin_without_workers(&explicit_config);

        assert_eq!(omitted.session.cookie_name, explicit.session.cookie_name);
        assert_eq!(omitted.session.context_id, explicit.session.context_id);

        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let mut payload = session_payload(now - 10, now - 10, None, now + 1000);
        payload.context_id = omitted.session.context_id.clone();
        let cookie = omitted
            .seal_session_cookie(&payload)
            .expect("omitted-default context seals");
        assert!(
            explicit
                .open_session(sealed_cookie_value(&cookie))
                .is_some(),
            "an explicitly defaulted reload must retain the same session AAD"
        );
    }

    #[test]
    fn localhost_http_callback_honors_insecure_correlation_cookie_setting() {
        for redirect_uri in [
            "http://localhost/oauth/callback",
            "http://127.0.0.1/oauth/callback",
            "http://[::1]/oauth/callback",
        ] {
            let mut config = plugin_config_without_optional_defaults(redirect_uri);
            config["session"]["secure"] = Value::Bool(false);
            let plugin = build_plugin_without_workers(&config);
            let correlation_cookie = plugin.correlation_cookie("state", "browser-binding");

            assert!(!plugin.session.cookie_attrs.contains("; Secure"));
            assert!(
                !correlation_cookie.contains("; Secure"),
                "local HTTP callback cookie must match session.secure=false for {redirect_uri}"
            );
            // A cookie without `Secure` cannot carry a prefix at all: the browser
            // would discard it outright.
            assert!(
                !plugin.session.cookie_name.starts_with("__"),
                "an insecure session cookie must not claim a prefix for {redirect_uri}"
            );
            assert!(
                correlation_cookie.starts_with("ferrum_oidc_state_"),
                "an insecure correlation cookie must not claim a prefix for {redirect_uri}"
            );
            assert!(correlation_cookie.contains("; HttpOnly"));
            assert!(correlation_cookie.contains("SameSite=Lax"));
        }
    }

    #[test]
    fn cookie_name_prefix_follows_the_attributes_it_will_be_emitted_with() {
        assert_eq!(cookie_name_prefix(true, None, "/"), "__Host-");
        assert_eq!(
            cookie_name_prefix(true, Some("example.com"), "/"),
            "__Secure-"
        );
        assert_eq!(cookie_name_prefix(true, None, "/app"), "__Secure-");
        assert_eq!(
            cookie_name_prefix(true, Some("example.com"), "/app"),
            "__Secure-"
        );
        for domain in [None, Some("example.com")] {
            for path in ["/", "/app"] {
                assert_eq!(cookie_name_prefix(false, domain, path), "");
            }
        }
    }

    #[test]
    fn secure_correlation_cookie_is_host_prefixed_regardless_of_the_callback_path() {
        // `__Host-` is what makes the browser refuse a sibling-host cookie of
        // the same name, so a secure correlation cookie always earns it: it is
        // root-scoped (`Path=/`) and domain-less even when the callback path
        // is deeper than `/`.
        for callback_path in ["/", "/oauth/callback"] {
            let mut config = plugin_config_without_optional_defaults(&format!(
                "https://app.example.com{callback_path}"
            ));
            config["providers"][0]["callback_path"] = Value::String(callback_path.to_string());
            let plugin = build_plugin_without_workers(&config);
            let correlation_cookie = plugin.correlation_cookie("state", "browser-binding");
            let session_name = &plugin.session.cookie_name;

            assert!(
                correlation_cookie.starts_with("__Host-ferrum_oidc_state_"),
                "unexpected correlation cookie name: {correlation_cookie}"
            );
            assert!(correlation_cookie.contains("; Secure"));
            assert!(!correlation_cookie.contains("Domain="));
            assert!(correlation_cookie.contains("Path=/;"));
            assert!(!correlation_cookie.contains("Path=/oauth/callback"));
            assert!(
                session_name.starts_with("__Host-ferrum_session_"),
                "unexpected session cookie name: {session_name}"
            );
        }
    }

    #[test]
    fn next_refresh_after_floors_at_backoff() {
        // Normal: refresh `refresh_skew` before expiry.
        assert_eq!(next_refresh_after(4600, 1000, 30), 4570);
        // Very short-lived token: floored at now + backoff to avoid a refresh storm.
        assert_eq!(
            next_refresh_after(1005, 1000, 30),
            1000 + REFRESH_RETRY_BACKOFF_SECS
        );
    }

    #[test]
    fn oidc_audience_and_authorized_party_rules_fail_closed() {
        let configured = vec!["api://orders".to_string()];
        assert!(
            validate_oidc_audience_and_azp(
                &json!({"aud": ["client-1", "api://orders"], "azp": "client-1"}),
                "client-1",
                &configured,
            )
            .is_ok()
        );
        for claims in [
            json!({"aud": "other-client"}),
            json!({"aud": ["client-1", "api://orders"]}),
            json!({"aud": ["client-1", "api://orders"], "azp": "other-client"}),
            json!({"aud": ["client-1"], "azp": 7}),
            json!({"aud": ["client-1"]}),
        ] {
            let result = validate_oidc_audience_and_azp(&claims, "client-1", &configured);
            if claims == json!({"aud": ["client-1"]}) {
                assert!(
                    result.is_err(),
                    "configured resource audience is also required"
                );
            } else {
                assert!(result.is_err(), "claims should be rejected: {claims}");
            }
        }
    }

    #[test]
    fn id_token_subject_must_be_a_non_empty_string() {
        assert_eq!(
            required_subject(&json!({"sub": "user-1"}), "ID token").ok(),
            Some("user-1")
        );
        for claims in [
            json!({}),
            json!({"sub": null}),
            json!({"sub": 7}),
            json!({"sub": ""}),
            json!({"sub": "   "}),
        ] {
            assert!(required_subject(&claims, "ID token").is_err());
        }
    }

    fn build_plugin(token_endpoint: &str) -> OidcRelyingParty {
        build_plugin_with_client(token_endpoint, "client-1")
    }

    fn build_claim_identity_plugin(required_scopes: &[&str]) -> OidcRelyingParty {
        OidcRelyingParty::new(
            &json!({
                "providers": [{
                    "issuer": "https://idp.example.com",
                    "client_id": "client-1",
                    "authorization_endpoint": "https://idp.example.com/authorize",
                    "token_endpoint": "https://idp.example.com/token",
                    "jwks_uri": "https://idp.example.com/jwks",
                    "scopes": ["openid"],
                    "redirect_uri": "https://app.example.com/oauth/callback",
                    "callback_path": "/oauth/callback",
                    "client_auth": {"method": "client_secret_basic", "client_secret": "shhh"},
                    "consumer_identity_claim": "email",
                    "consumer_header_claim": "display_name",
                    "claim_headers": {"tenant": "X-Tenant"},
                    "required_scopes": required_scopes
                }],
                "session": {
                    "encryption_secret": test_session_secret(),
                    "ttl_secs": 3600,
                    "idle_ttl_secs": 1800
                }
            }),
            PluginHttpClient::default(),
        )
        .expect("OIDC claim identity config is valid")
    }

    fn build_plugin_with_client(token_endpoint: &str, client_id: &str) -> OidcRelyingParty {
        OidcRelyingParty::new(
            &json!({
                "providers": [{
                    "issuer": "https://idp.example.com",
                    "client_id": client_id,
                    "authorization_endpoint": "https://idp.example.com/authorize",
                    "token_endpoint": token_endpoint,
                    "jwks_uri": "https://idp.example.com/jwks",
                    "scopes": ["openid", "offline_access"],
                    "redirect_uri": "https://app.example.com/oauth/callback",
                    "callback_path": "/oauth/callback",
                    "client_auth": {"method": "client_secret_basic", "client_secret": "shhh"}
                }],
                "session": {
                    "encryption_secret": test_session_secret(),
                    "ttl_secs": 3600,
                    "idle_ttl_secs": 1800
                }
            }),
            PluginHttpClient::default(),
        )
        .expect("oidc plugin config is valid")
    }

    fn session_payload(
        issued: i64,
        last_touch: i64,
        refresh_token: Option<&str>,
        refresh_after: i64,
    ) -> SessionPayload {
        SessionPayload {
            version: SESSION_PAYLOAD_VERSION,
            context_id: String::new(),
            sub: "user-1".to_string(),
            id_token_b64: "old-id".to_string(),
            access_token_b64: "old-at".to_string(),
            refresh_token_b64: refresh_token.map(str::to_string),
            expires_at_unix: refresh_after + 30,
            claims_expires_at_unix: refresh_after + 30,
            refresh_after_unix: refresh_after,
            issued_at_unix: issued,
            last_touch_unix: last_touch,
            nonce: "nonce-1".to_string(),
            claims: json!({"sub": "user-1"}),
            auth_time_unix: None,
        }
    }

    fn ctx_with_session(plugin: &OidcRelyingParty, payload: &SessionPayload) -> RequestContext {
        let mut payload = payload.clone();
        payload.version = SESSION_PAYLOAD_VERSION;
        payload.context_id = plugin.session.context_id.clone();
        let set_cookie = plugin.seal_session_cookie(&payload).expect("seal session");
        // "name=value; attrs..." -> request "Cookie: name=value".
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/app".into());
        ctx.headers.insert("cookie".to_string(), cookie_pair);
        ctx
    }

    fn emitted_session_payload(
        plugin: &OidcRelyingParty,
        response_headers: &HashMap<String, String>,
    ) -> Option<SessionPayload> {
        let set_cookie = response_headers.get("set-cookie")?;
        let prefix = format!("{}=", plugin.session.cookie_name);
        let cookie = set_cookie
            .split('\n')
            .find(|c| c.trim_start().starts_with(&prefix))?;
        let value = cookie.split(';').next()?.split_once('=')?.1;
        plugin.open_session(value)
    }

    fn sealed_cookie_value(set_cookie: &str) -> &str {
        set_cookie
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(_, value)| value)
            .expect("sealed cookie value")
    }

    #[tokio::test]
    async fn session_cookie_is_bound_to_provider_context_and_version() {
        let first = build_plugin_with_client("https://idp.example.com/token", "client-1");
        let second = build_plugin_with_client("https://idp.example.com/token", "client-2");
        assert_ne!(first.session.cookie_name, second.session.cookie_name);
        assert_ne!(first.session.context_id, second.session.context_id);

        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let mut payload = session_payload(now - 10, now - 10, None, now + 1000);
        payload.context_id = first.session.context_id.clone();
        let first_cookie = first
            .seal_session_cookie(&payload)
            .expect("first context seals");
        assert!(
            second
                .open_session(sealed_cookie_value(&first_cookie))
                .is_none(),
            "a shared secret must not make cookies portable across client contexts"
        );

        payload.version = SESSION_PAYLOAD_VERSION.saturating_add(1);
        let wrong_version = first
            .seal_session_cookie(&payload)
            .expect("test payload seals");
        assert!(
            first
                .open_session(sealed_cookie_value(&wrong_version))
                .is_none(),
            "unknown payload versions must fail closed"
        );
    }

    fn flow_for(source_ip: &str, expires_at: Instant) -> FlowState {
        FlowState {
            sealed_binding_hash: [7; 32],
            source_ip: source_ip.to_string(),
            expires_at,
        }
    }

    #[test]
    fn state_cache_capacity_reservation_is_atomic_under_concurrency() {
        let cache = Arc::new(StateCache::new(10, 10, Duration::from_secs(600), 16));
        let mut workers = Vec::new();
        for idx in 0..40 {
            let cache = Arc::clone(&cache);
            workers.push(std::thread::spawn(move || {
                cache
                    .insert(
                        format!("state-{idx}"),
                        flow_for(
                            &format!("192.0.2.{idx}"),
                            Instant::now() + Duration::from_secs(60),
                        ),
                    )
                    .is_ok()
            }));
        }
        let admitted = workers
            .into_iter()
            .map(|worker| worker.join().expect("worker completes"))
            .filter(|admitted| *admitted)
            .count();

        assert_eq!(admitted, 10);
        assert_eq!(cache.active_entries.load(Ordering::Acquire), 10);
        assert_eq!(cache.entries.len(), 10);
    }

    #[test]
    fn state_cache_releases_global_and_source_capacity_on_take() {
        let cache = StateCache::new(1, 1, Duration::from_secs(600), 16);
        cache
            .insert(
                "first".to_string(),
                flow_for("192.0.2.1", Instant::now() + Duration::from_secs(60)),
            )
            .expect("first flow admitted");
        assert!(
            cache
                .insert(
                    "blocked".to_string(),
                    flow_for("192.0.2.2", Instant::now() + Duration::from_secs(60)),
                )
                .is_err()
        );
        assert!(cache.take("first").is_some());
        cache
            .insert(
                "replacement".to_string(),
                flow_for("192.0.2.1", Instant::now() + Duration::from_secs(60)),
            )
            .expect("released capacity is reusable");
    }

    #[test]
    fn full_pending_flow_cache_falls_back_to_the_sealed_cookie() {
        let cache = StateCache::new(1, 1, Duration::from_secs(600), 16);
        cache
            .insert(
                "cached-state".to_string(),
                flow_for("192.0.2.1", Instant::now() + Duration::from_secs(60)),
            )
            .expect("first flow admitted");

        insert_pending_flow_or_use_sealed_cookie(
            &cache,
            "sealed-only-state".to_string(),
            flow_for("192.0.2.2", Instant::now() + Duration::from_secs(60)),
        )
        .expect("a full optional cache must not refuse the sealed flow");

        assert!(cache.entries.contains_key("cached-state"));
        assert!(cache.admit_callback("sealed-only-state", &[8; 32]).is_ok());
    }

    #[test]
    fn spent_markers_are_bounded_without_blocking_cross_replica_callbacks() {
        let cache = StateCache::new(2, 2, Duration::from_secs(600), 16);

        for index in 0..32 {
            assert!(
                cache
                    .admit_callback(&format!("remote-state-{index}"), &[7; 32])
                    .is_ok(),
                "local replay-marker pressure must not reject a valid cross-replica callback"
            );
        }

        assert_eq!(cache.spent.len(), 2);
        assert_eq!(cache.active_spent.load(Ordering::Acquire), 2);
    }

    #[test]
    fn expired_spent_markers_are_reclaimed_from_expiry_buckets() {
        let cache = StateCache::new(2, 2, Duration::from_millis(1), 16);
        cache
            .admit_callback("remote-state", &[7; 32])
            .expect("cross-replica callback is admitted");
        let expires_at = *cache.spent.get("remote-state").expect("spent marker");

        std::thread::sleep(Duration::from_millis(5));
        cache.evict_bucket(cache.bucket_for(expires_at), Instant::now());

        assert!(cache.spent.is_empty());
        assert_eq!(cache.active_spent.load(Ordering::Acquire), 0);
        assert!(
            cache.admit_callback("replacement-state", &[8; 32]).is_ok(),
            "reclaimed replay-marker capacity must be reusable"
        );
    }

    fn discovery_config(discovery_url: &str) -> Value {
        json!({
            "providers": [{
                "issuer": "http://127.0.0.1:9",
                "discovery_url": discovery_url,
                "client_id": "client-1",
                "scopes": ["openid"],
                "redirect_uri": "http://localhost/oauth/callback",
                "callback_path": "/oauth/callback",
                "client_auth": {"method": "client_secret_basic", "client_secret": "secret"}
            }],
            "session": {
                "encryption_secret": test_session_secret()
            }
        })
    }

    #[tokio::test]
    async fn validation_skips_workers_and_runtime_drop_aborts_discovery() {
        let config = discovery_config("http://127.0.0.1:9/.well-known/openid-configuration");
        let validated = OidcRelyingParty::new_internal(&config, PluginHttpClient::default(), false)
            .expect("shape-only validation succeeds");
        assert!(validated.discovery_task.is_none());
        assert!(validated.provider.jwks_store.load().is_none());
        validated
            .provider
            .jwks_store
            .store(Arc::new(Some(Arc::new(JwksKeyStore::new(
                "http://127.0.0.1:9/jwks".to_string(),
                PluginHttpClient::default(),
            )))));
        assert_eq!(
            validated.active_jwks_uris(),
            vec!["http://127.0.0.1:9/jwks".to_string()]
        );

        let runtime = OidcRelyingParty::new_internal(&config, PluginHttpClient::default(), true)
            .expect("runtime construction succeeds");
        let abort_handle = runtime
            .discovery_task
            .as_ref()
            .expect("runtime discovery task")
            .abort_handle();
        drop(runtime);
        for _ in 0..10 {
            if abort_handle.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(abort_handle.is_finished());
    }

    // tokio runtime required: building the plugin spawns the background JWKS
    // refresh task even though maybe_slide_session itself is synchronous.
    #[tokio::test]
    async fn maybe_slide_respects_touch_interval() {
        // idle_ttl 1800 -> touch_interval 900.
        let plugin = build_plugin("https://idp.example.com/token");
        let now = 100_000;
        let mut stale = session_payload(now - 2000, now - 1000, None, now + 100_000);
        assert!(plugin.maybe_slide_session(&mut stale, now));
        assert_eq!(stale.last_touch_unix, now);

        let mut fresh = session_payload(now - 2000, now - 100, None, now + 100_000);
        assert!(!plugin.maybe_slide_session(&mut fresh, now));
        assert_eq!(fresh.last_touch_unix, now - 100);
    }

    #[tokio::test]
    async fn accepted_principal_session_slides_and_emits_rolling_cookie() {
        let plugin = build_plugin("https://idp.example.com/token");
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        // last_touch 1000s ago (> touch_interval 900) but within idle/absolute ttl;
        // no refresh token so only the slide path runs.
        let payload = session_payload(now - 1000, now - 1000, None, now + 100_000);
        let mut ctx = ctx_with_session(&plugin, &payload);
        assert!(matches!(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
            PluginResult::Continue
        ));
        assert_eq!(ctx.authenticated_identity.as_deref(), Some("user-1"));
        assert_eq!(ctx.auth_method, Some("oidc_relying_party"));
        assert!(ctx.metadata.contains_key(SESSION_SET_COOKIE_METADATA_KEY));
        let mut response_headers = HashMap::new();
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        let rolled = emitted_session_payload(&plugin, &response_headers)
            .expect("rolling session cookie emitted");
        assert!(rolled.last_touch_unix >= now);
        assert!(!ctx.metadata.contains_key(SESSION_SET_COOKIE_METADATA_KEY));
    }

    #[tokio::test]
    async fn later_accepted_session_does_not_commit_rolling_cookie() {
        let plugin = build_plugin("https://idp.example.com/token");
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let payload = session_payload(now - 1000, now - 1000, None, now + 100_000);
        let mut ctx = ctx_with_session(&plugin, &payload);
        ctx.authenticated_identity = Some("first@example.com".to_string());
        ctx.auth_method = Some("jwks_auth");

        assert!(matches!(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
            PluginResult::Continue
        ));
        assert_eq!(
            ctx.authenticated_identity.as_deref(),
            Some("first@example.com")
        );
        assert_eq!(ctx.auth_method, Some("jwks_auth"));
        assert!(!ctx.metadata.contains_key(SESSION_SET_COOKIE_METADATA_KEY));

        let mut response_headers = HashMap::new();
        assert!(matches!(
            plugin
                .after_proxy(&mut ctx, 200, &mut response_headers)
                .await,
            PluginResult::Continue
        ));
        assert!(!response_headers.contains_key("set-cookie"));
    }

    #[tokio::test]
    async fn fresh_session_is_not_re_sealed() {
        let plugin = build_plugin("https://idp.example.com/token");
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let payload = session_payload(now - 100, now - 100, None, now + 100_000);
        let mut ctx = ctx_with_session(&plugin, &payload);
        assert!(matches!(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
            PluginResult::Continue
        ));
        let mut response_headers = HashMap::new();
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        assert!(!response_headers.contains_key("set-cookie"));
    }

    #[tokio::test]
    async fn idle_expired_session_challenges() {
        let plugin = build_plugin("https://idp.example.com/token");
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        // last_touch 2000s ago > idle_ttl 1800 -> re-auth. Non-browser request -> 401.
        let payload = session_payload(now - 2500, now - 2000, None, now + 100_000);
        let mut ctx = ctx_with_session(&plugin, &payload);
        match plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await
        {
            PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 401),
            other => panic!("expected challenge reject, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn due_refresh_updates_tokens_and_re_seals() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "new-at",
                "token_type": "Bearer",
                "refresh_token": "rt-2",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;
        let plugin = build_plugin(&format!("{}/token", server.uri()));
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        // refresh_after in the past -> due; refresh token present; session live.
        let payload = session_payload(now - 100, now - 100, Some("rt-1"), now - 10);
        let mut ctx = ctx_with_session(&plugin, &payload);
        assert!(matches!(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
            PluginResult::Continue
        ));
        let mut response_headers = HashMap::new();
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        let refreshed = emitted_session_payload(&plugin, &response_headers)
            .expect("refreshed session cookie emitted");
        assert_eq!(refreshed.access_token_b64, "new-at");
        assert_eq!(refreshed.refresh_token_b64.as_deref(), Some("rt-2"));
        assert!(refreshed.refresh_after_unix > now);
    }

    #[tokio::test]
    async fn oversized_provider_json_responses_are_rejected_before_deserialization() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b' ';
                MAX_TOKEN_RESPONSE_BYTES
                    + 1
            ]))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b' ';
                MAX_USERINFO_RESPONSE_BYTES
                    + 1
            ]))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b' ';
                MAX_DISCOVERY_RESPONSE_BYTES
                    + 1
            ]))
            .mount(&server)
            .await;

        let plugin = build_plugin(&format!("{}/token", server.uri()));
        let discovery = plugin
            .provider
            .discovery
            .load()
            .as_ref()
            .as_ref()
            .cloned()
            .expect("explicit discovery document");
        assert!(
            plugin
                .exchange_code(&discovery, "code", "verifier", None)
                .await
                .is_err()
        );
        assert!(
            plugin
                .fetch_userinfo(&format!("{}/userinfo", server.uri()), "access-token", None)
                .await
                .is_err()
        );
        assert!(
            fetch_discovery(
                &PluginHttpClient::default(),
                &format!("{}/.well-known/openid-configuration", server.uri()),
                "https://idp.example.com",
                false,
                false,
                false,
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn expired_claims_with_refresh_without_id_token_re_challenge() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "new-at",
                "token_type": "Bearer",
                "refresh_token": "rt-2",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;
        let plugin = build_plugin(&format!("{}/token", server.uri()));
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let payload = session_payload(now - 2500, now - 100, Some("rt-1"), now - 200);
        assert!(payload.expires_at_unix < now - 60);
        let mut ctx = ctx_with_session(&plugin, &payload);

        match plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await
        {
            PluginResult::Reject { status_code, .. } => assert_eq!(status_code, 401),
            other => panic!("expected challenge reject, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn failed_refresh_keeps_session_and_backs_off() {
        let server = MockServer::start().await;
        // A transient failure keeps the token live and persists the backoff in
        // the cookie; `invalid_grant` is the spent-credential contract covered
        // by the external unit tests and re-seals nothing.
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(503)
                    .set_body_json(json!({"error":"temporarily_unavailable"})),
            )
            .mount(&server)
            .await;
        let plugin = build_plugin(&format!("{}/token", server.uri()));
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let payload = session_payload(now - 100, now - 100, Some("rt-1"), now - 10);
        let mut ctx = ctx_with_session(&plugin, &payload);
        // Refresh failure is non-fatal: the existing session still authenticates.
        assert!(matches!(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
            PluginResult::Continue
        ));
        let mut response_headers = HashMap::new();
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        let after = emitted_session_payload(&plugin, &response_headers)
            .expect("session re-sealed with deferred refresh");
        // Tokens unchanged, next refresh deferred so the IdP is not hammered.
        assert_eq!(after.access_token_b64, "old-at");
        assert_eq!(after.refresh_token_b64.as_deref(), Some("rt-1"));
        assert!(after.refresh_after_unix >= now + REFRESH_RETRY_BACKOFF_SECS - 5);
    }

    #[tokio::test]
    async fn after_proxy_preserves_backend_set_cookie() {
        let plugin = build_plugin("https://idp.example.com/token");
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/app".into());
        ctx.metadata.insert(
            SESSION_SET_COOKIE_METADATA_KEY.to_string(),
            "ferrum_session=rolled; Path=/; HttpOnly".to_string(),
        );
        let mut response_headers =
            HashMap::from([("set-cookie".to_string(), "backend=1; Path=/".to_string())]);
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        let value = response_headers
            .get("set-cookie")
            .expect("set-cookie present");
        assert!(value.contains("backend=1"));
        assert!(value.contains("ferrum_session=rolled"));
        assert!(value.contains('\n'), "cookies must be newline-joined");
        // Metadata is consumed so it does not linger into logging.
        assert!(!ctx.metadata.contains_key(SESSION_SET_COOKIE_METADATA_KEY));
    }

    fn sign_rs256(claims: &Value) -> String {
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key-1".to_string());
        encode(
            &header,
            claims,
            &EncodingKey::from_rsa_pem(include_bytes!("../../tests/fixtures/test_rsa_private.pem"))
                .unwrap(),
        )
        .unwrap()
    }

    /// Build an RS256 JWKS document from an SPKI public-key PEM fixture so the
    /// refresh path can validate a freshly signed ID token without a live IdP.
    fn rsa_jwks_from_public_pem(pem: &[u8]) -> Value {
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        let pem = std::str::from_utf8(pem).unwrap();
        let der: Vec<u8> = STANDARD
            .decode(
                pem.lines()
                    .filter(|line| !line.starts_with("-----"))
                    .collect::<String>(),
            )
            .unwrap();
        let (n, e) = rsa_spki_modulus_exponent(&der);
        json!({"keys": [{
            "kty": "RSA",
            "kid": "test-key-1",
            "use": "sig",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(&n),
            "e": URL_SAFE_NO_PAD.encode(&e),
        }]})
    }

    fn rsa_spki_modulus_exponent(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        fn asn1_len(d: &[u8]) -> (usize, usize) {
            if d[0] < 0x80 {
                (d[0] as usize, 1)
            } else {
                let nb = (d[0] & 0x7f) as usize;
                let mut len = 0usize;
                for &b in &d[1..=nb] {
                    len = (len << 8) | b as usize;
                }
                (len, 1 + nb)
            }
        }
        let mut p = 0;
        assert_eq!(der[p], 0x30); // outer SEQUENCE
        p += 1;
        let (_, c) = asn1_len(&der[p..]);
        p += c;
        assert_eq!(der[p], 0x30); // AlgorithmIdentifier SEQUENCE
        p += 1;
        let (algo, c) = asn1_len(&der[p..]);
        p += c + algo;
        assert_eq!(der[p], 0x03); // BIT STRING
        p += 1;
        let (_, c) = asn1_len(&der[p..]);
        p += c + 1; // skip the unused-bits byte
        assert_eq!(der[p], 0x30); // RSAPublicKey SEQUENCE
        p += 1;
        let (_, c) = asn1_len(&der[p..]);
        p += c;
        assert_eq!(der[p], 0x02); // modulus INTEGER
        p += 1;
        let (n_len, c) = asn1_len(&der[p..]);
        p += c;
        let mut n = der[p..p + n_len].to_vec();
        p += n_len;
        if n.first() == Some(&0) {
            n.remove(0); // drop the ASN.1 sign byte
        }
        assert_eq!(der[p], 0x02); // exponent INTEGER
        p += 1;
        let (e_len, c) = asn1_len(&der[p..]);
        p += c;
        let e = der[p..p + e_len].to_vec();
        (n, e)
    }

    #[tokio::test]
    async fn id_token_validation_rejects_future_nbf_missing_sub_and_bad_azp() {
        let server = MockServer::start().await;
        let jwks =
            rsa_jwks_from_public_pem(include_bytes!("../../tests/fixtures/test_rsa_public.pem"));
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks))
            .mount(&server)
            .await;
        let plugin = OidcRelyingParty::new(
            &json!({
                "providers": [{
                    "issuer": "https://idp.example.com",
                    "client_id": "client-1",
                    "authorization_endpoint": "https://idp.example.com/authorize",
                    "token_endpoint": "https://idp.example.com/token",
                    "jwks_uri": format!("{}/jwks", server.uri()),
                    "scopes": ["openid"],
                    "redirect_uri": "https://app.example.com/oauth/callback",
                    "callback_path": "/oauth/callback",
                    "client_auth": {"method": "client_secret_basic", "client_secret": "shhh"}
                }],
                "session": {
                    "encryption_secret": test_session_secret()
                }
            }),
            PluginHttpClient::default(),
        )
        .expect("OIDC config");
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();

        let future_nbf = sign_rs256(&json!({
            "iss": "https://idp.example.com",
            "aud": "client-1",
            "sub": "user-1",
            "nonce": "nonce-1",
            "exp": now + 3600,
            "nbf": now + 600,
        }));
        assert!(
            plugin
                .verify_id_token(&future_nbf, "nonce-1")
                .await
                .is_err()
        );

        let missing_sub = sign_rs256(&json!({
            "iss": "https://idp.example.com",
            "aud": "client-1",
            "nonce": "nonce-1",
            "exp": now + 3600,
        }));
        assert!(
            plugin
                .verify_id_token(&missing_sub, "nonce-1")
                .await
                .is_err()
        );

        let wrong_azp = sign_rs256(&json!({
            "iss": "https://idp.example.com",
            "aud": ["client-1", "api://orders"],
            "azp": "other-client",
            "sub": "user-1",
            "nonce": "nonce-1",
            "exp": now + 3600,
        }));
        assert!(plugin.verify_id_token(&wrong_azp, "nonce-1").await.is_err());
    }

    #[tokio::test]
    async fn refresh_re_merges_userinfo_claims() {
        // Regression: a refresh that returns a new ID token must not drop claims
        // that only come from UserInfo (e.g. an `email` used in claim_headers).
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let jwks =
            rsa_jwks_from_public_pem(include_bytes!("../../tests/fixtures/test_rsa_public.pem"));
        let id_token = sign_rs256(&json!({
            "iss": "https://idp.example.com",
            "aud": "client-1",
            "sub": "user-1",
            "exp": now + 3600,
        }));

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "new-at",
                "token_type": "Bearer",
                "refresh_token": "rt-2",
                "expires_in": 3600,
                "id_token": id_token,
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sub": "user-1",
                "email": "refreshed@example.com",
            })))
            .mount(&server)
            .await;

        let plugin = OidcRelyingParty::new(
            &json!({
                "providers": [{
                    "issuer": "https://idp.example.com",
                    "client_id": "client-1",
                    "authorization_endpoint": "https://idp.example.com/authorize",
                    "token_endpoint": format!("{}/token", server.uri()),
                    "jwks_uri": format!("{}/jwks", server.uri()),
                    "userinfo_endpoint": format!("{}/userinfo", server.uri()),
                    "scopes": ["openid", "offline_access"],
                    "redirect_uri": "https://app.example.com/oauth/callback",
                    "callback_path": "/oauth/callback",
                    "client_auth": {"method": "client_secret_basic", "client_secret": "shhh"},
                    "claim_headers": {"email": "X-User-Email"}
                }],
                "session": {
                    "encryption_secret": test_session_secret(),
                    "ttl_secs": 3600,
                    "idle_ttl_secs": 1800
                }
            }),
            PluginHttpClient::default(),
        )
        .expect("oidc plugin config is valid");

        // Session with no UserInfo claim yet and refresh due.
        let payload = session_payload(now - 100, now - 100, Some("rt-1"), now - 10);
        let mut ctx = ctx_with_session(&plugin, &payload);
        assert!(matches!(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
            PluginResult::Continue
        ));
        let mut response_headers = HashMap::new();
        plugin
            .after_proxy(&mut ctx, 200, &mut response_headers)
            .await;
        let refreshed = emitted_session_payload(&plugin, &response_headers)
            .expect("refreshed session cookie emitted");
        assert_eq!(
            refreshed.claims.get("email").and_then(Value::as_str),
            Some("refreshed@example.com"),
            "UserInfo-only claim must survive a token refresh"
        );
        assert_eq!(refreshed.access_token_b64, "new-at");
    }

    // Finding #6 regression: a session whose access/ID token has expired must not
    // keep serving cached claims when no refresh token is available. Before the
    // freshness gate this returned Continue (stale authorization) for the full
    // absolute ttl; now it re-challenges.
    #[tokio::test]
    async fn expired_token_without_refresh_token_re_challenges() {
        let plugin = build_plugin("https://idp.example.com/token");
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        // Within absolute/idle ttl, but expires_at_unix is well past now+leeway
        // (default id_token_clock_skew is 60s; refresh_after + 30 = now - 170), and
        // there is no refresh token so maybe_refresh_session cannot refresh.
        let payload = session_payload(now - 100, now - 100, None, now - 200);
        assert!(
            payload.expires_at_unix < now - 60,
            "fixture must place the token past expiry + leeway"
        );
        let mut ctx = ctx_with_session(&plugin, &payload);
        match plugin
            .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
            .await
        {
            // Non-browser request -> 401 challenge, cookie cleared.
            PluginResult::Reject {
                status_code,
                headers,
                ..
            } => {
                assert_eq!(status_code, 401);
                assert!(
                    headers
                        .get("set-cookie")
                        .is_some_and(|c| c.contains("Max-Age=0")),
                    "expired session cookie must be cleared on re-challenge"
                );
            }
            other => panic!("expected re-challenge on expired token, got {other:?}"),
        }
    }

    // Finding #6: a session still within token expiry keeps its
    // validly-verified-at-login behavior even without a refresh token.
    #[tokio::test]
    async fn unexpired_token_without_refresh_token_still_authenticates() {
        let plugin = build_plugin("https://idp.example.com/token");
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        // expires_at_unix = now + 100_030 (refresh_after + 30), comfortably in future.
        let payload = session_payload(now - 100, now - 100, None, now + 100_000);
        assert!(payload.expires_at_unix > now);
        let mut ctx = ctx_with_session(&plugin, &payload);
        assert!(matches!(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
            PluginResult::Continue
        ));
    }

    #[tokio::test]
    async fn principal_less_session_discards_claim_and_rolling_cookie_state() {
        let plugin = build_claim_identity_plugin(&[]);
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();

        for email in [None, Some("   ")] {
            let mut payload = session_payload(now - 1000, now - 1000, None, now + 100_000);
            payload.claims = json!({
                "sub": "user-1",
                "display_name": "Header Without Principal",
                "tenant": "unaccepted-tenant"
            });
            if let Some(email) = email {
                payload.claims["email"] = json!(email);
            }
            let mut ctx = ctx_with_session(&plugin, &payload);

            assert!(matches!(
                plugin
                    .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                    .await,
                PluginResult::Continue
            ));
            assert!(ctx.identified_consumer.is_none());
            assert!(ctx.authenticated_identity.is_none());
            assert!(ctx.authenticated_identity_header.is_none());
            assert!(ctx.auth_method.is_none());
            assert!(!ctx.metadata.contains_key(SESSION_SET_COOKIE_METADATA_KEY));
            assert!(
                !ctx.metadata
                    .values()
                    .any(|value| value == "unaccepted-tenant")
            );

            let mut headers = HashMap::new();
            assert!(matches!(
                plugin.before_proxy(&mut ctx, &mut headers).await,
                PluginResult::Continue
            ));
            assert!(!headers.contains_key("x-tenant"));

            let mut response_headers = HashMap::new();
            assert!(matches!(
                plugin
                    .after_proxy(&mut ctx, 200, &mut response_headers)
                    .await,
                PluginResult::Continue
            ));
            assert!(!response_headers.contains_key("set-cookie"));
        }
    }

    #[tokio::test]
    async fn accepted_session_preserves_identity_and_claim_header_exactly() {
        let plugin = build_claim_identity_plugin(&[]);
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let mut payload = session_payload(now - 100, now - 100, None, now + 100_000);
        payload.claims = json!({
            "sub": "user-1",
            "email": " accepted@example.com ",
            "display_name": "   ",
            "tenant": " tenant-original "
        });
        let mut ctx = ctx_with_session(&plugin, &payload);

        assert!(matches!(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
            PluginResult::Continue
        ));
        assert_eq!(
            ctx.authenticated_identity.as_deref(),
            Some(" accepted@example.com ")
        );
        assert!(ctx.authenticated_identity_header.is_none());
        assert_eq!(
            ctx.backend_authenticated_identity(),
            Some(" accepted@example.com ")
        );

        let mut headers = HashMap::new();
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        assert_eq!(
            headers.get("x-tenant").map(String::as_str),
            Some(" tenant-original ")
        );
    }

    #[tokio::test]
    async fn rejected_session_authorization_leaves_no_claim_or_rolling_cookie_state() {
        let plugin = build_claim_identity_plugin(&["admin"]);
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let mut payload = session_payload(now - 1000, now - 1000, None, now + 100_000);
        payload.claims = json!({
            "sub": "user-1",
            "email": "accepted@example.com",
            "display_name": "Accepted User",
            "tenant": "must-not-commit",
            "scope": "read"
        });
        let mut ctx = ctx_with_session(&plugin, &payload);

        assert!(matches!(
            plugin
                .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
                .await,
            PluginResult::Reject {
                status_code: 403,
                ..
            }
        ));
        assert!(ctx.authenticated_identity.is_none());
        assert!(ctx.authenticated_identity_header.is_none());
        assert!(ctx.auth_method.is_none());
        assert!(!ctx.metadata.contains_key(SESSION_SET_COOKIE_METADATA_KEY));

        let mut headers = HashMap::new();
        assert!(matches!(
            plugin.before_proxy(&mut ctx, &mut headers).await,
            PluginResult::Continue
        ));
        assert!(!headers.contains_key("x-tenant"));

        let mut response_headers = HashMap::new();
        assert!(matches!(
            plugin
                .after_proxy(&mut ctx, 403, &mut response_headers)
                .await,
            PluginResult::Continue
        ));
        assert!(!response_headers.contains_key("set-cookie"));
    }

    // Finding #36 regression: during a discovery outage a browser challenge must
    // fail closed with 503 rather than 302-redirecting to the relative
    // post_login_default_path (the protected app root), which would loop. The
    // wasted state-cache slot must also be reclaimed.
    #[tokio::test]
    async fn browser_challenge_fails_closed_when_discovery_unavailable() {
        let plugin = build_plugin("https://idp.example.com/token");
        // Simulate a discovery outage: clear the loaded discovery snapshot.
        plugin.provider.discovery.store(Arc::new(None));
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/app".into());
        ctx.headers
            .insert("accept".to_string(), "text/html".to_string());
        ctx.headers
            .insert("host".to_string(), "app.example.com".to_string());
        let before = plugin.session.state_cache.entries.len();
        match plugin.challenge(&mut ctx, false) {
            PluginResult::Reject {
                status_code,
                body,
                headers,
            } => {
                assert_eq!(status_code, 503);
                assert_eq!(body, r#"{"error":"OIDC discovery unavailable"}"#);
                assert!(
                    !headers.contains_key("location"),
                    "must not redirect to the app root during a discovery outage"
                );
            }
            other => panic!("expected 503 fail-closed, got {other:?}"),
        }
        assert_eq!(
            plugin.session.state_cache.entries.len(),
            before,
            "the unused state slot must be reclaimed on the fail-closed path"
        );
    }

    // Finding #36: when discovery is loaded, a browser challenge still 302-redirects
    // to the absolute IdP authorization URL (no regression to the happy path).
    #[tokio::test]
    async fn browser_challenge_redirects_to_idp_when_discovery_loaded() {
        let plugin = build_plugin("https://idp.example.com/token");
        let mut ctx = RequestContext::new("127.0.0.1".into(), "GET".into(), "/app".into());
        ctx.headers
            .insert("accept".to_string(), "text/html".to_string());
        ctx.headers
            .insert("host".to_string(), "app.example.com".to_string());
        match plugin.challenge(&mut ctx, false) {
            PluginResult::Reject {
                status_code,
                headers,
                ..
            } => {
                assert_eq!(status_code, 302);
                let location = headers.get("location").expect("location header");
                assert!(
                    location.starts_with("https://idp.example.com/authorize?"),
                    "must redirect to the IdP authorization endpoint, got {location}"
                );
            }
            other => panic!("expected 302 redirect to IdP, got {other:?}"),
        }
    }

    // Finding #35: post_logout_redirect_uri is validated like the other endpoints.
    // tokio runtime required: building the plugin spawns the background JWKS task.
    #[tokio::test]
    async fn invalid_post_logout_redirect_uri_is_rejected_at_construction() {
        for bad in [
            "javascript:alert(1)",
            "/relative/path",
            "not a url",
            "http://", // no host
        ] {
            let result = OidcRelyingParty::new(
                &json!({
                    "providers": [{
                        "issuer": "https://idp.example.com",
                        "client_id": "client-1",
                        "authorization_endpoint": "https://idp.example.com/authorize",
                        "token_endpoint": "https://idp.example.com/token",
                        "jwks_uri": "https://idp.example.com/jwks",
                        "scopes": ["openid"],
                        "redirect_uri": "https://app.example.com/oauth/callback",
                        "callback_path": "/oauth/callback",
                        "post_logout_redirect_uri": bad,
                        "client_auth": {"method": "client_secret_basic", "client_secret": "shhh"}
                    }],
                    "session": {"encryption_secret": test_session_secret()}
                }),
                PluginHttpClient::default(),
            );
            assert!(
                result.is_err(),
                "post_logout_redirect_uri {bad:?} should be rejected"
            );
        }
    }

    // Finding #35: a valid https post_logout_redirect_uri is accepted.
    #[tokio::test]
    async fn valid_post_logout_redirect_uri_is_accepted() {
        let result = OidcRelyingParty::new(
            &json!({
                "providers": [{
                    "issuer": "https://idp.example.com",
                    "client_id": "client-1",
                    "authorization_endpoint": "https://idp.example.com/authorize",
                    "token_endpoint": "https://idp.example.com/token",
                    "jwks_uri": "https://idp.example.com/jwks",
                    "scopes": ["openid"],
                    "redirect_uri": "https://app.example.com/oauth/callback",
                    "callback_path": "/oauth/callback",
                    "post_logout_redirect_uri": "https://app.example.com/goodbye",
                    "client_auth": {"method": "client_secret_basic", "client_secret": "shhh"}
                }],
                "session": {"encryption_secret": test_session_secret()}
            }),
            PluginHttpClient::default(),
        );
        assert!(
            result.is_ok(),
            "valid https post_logout_redirect_uri should be accepted"
        );
    }
}
