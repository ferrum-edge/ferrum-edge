use crate::plugins::utils::log_sampling::warn_sampled;

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use dashmap::DashMap;
use http::HeaderValue;
use http::header::{AUTHORIZATION, HeaderName};
use jsonwebtoken::{Algorithm, EncodingKey};
use serde_json::{Map, Value};
use tokio::sync::{OnceCell, Semaphore};
use tracing::{debug, info, warn};
use url::{Host, Url};

use crate::consumer_index::ConsumerIndex;

use super::utils::PluginHttpClient;
use super::utils::auth_attempt::AuthenticationAttempt;
use super::utils::auth_flow::{
    ExtractedCredential, VerifyOutcome, commit_authentication_attempt, constant_time_eq,
    credential_deadline_from_unix_seconds, external_identity_realm_authority, nonblank_identity,
    refine_external_identity_realm_authority,
};
use super::utils::cert_hash::sha256_base64url_no_pad;
use super::utils::claim_header_fanout::{
    ClaimHeaderDestinations, ClaimHeaderMapping, apply_claim_headers_from_context,
    normalized_claim_header_values, parse_claim_headers, sanitize_claim_header_destinations,
};
use super::utils::claim_resolver::{
    extract_claim_string, extract_claim_string_exact, parse_claim_path_value,
};
use super::utils::introspection_cache::{
    CacheLookup, CachedAuthorization, CachedAuthorizationError, CachedClaimHeader,
    DEFAULT_MAX_CACHE_ENTRIES, DEFAULT_MAX_CACHE_ENTRY_BYTES, DEFAULT_MAX_CACHE_TOTAL_BYTES,
    HARD_MAX_CACHE_ENTRIES, HARD_MAX_CACHE_ENTRY_BYTES, HARD_MAX_CACHE_TOTAL_BYTES,
    IntrospectionCache, MIN_MAX_CACHE_ENTRIES, MIN_MAX_CACHE_ENTRY_BYTES,
    MIN_MAX_CACHE_TOTAL_BYTES, TokenKey,
};
use super::utils::oauth_client_auth::{self, BasicCredentialsError, PrivateKeyDecodeError};
use super::utils::response_body::read_response_body_bounded;
use super::utils::scope_role_check::{self, ScopeRoleRequirements};
use super::utils::session_cookie::contains_unresolved_env_placeholder;
use super::utils::token_extract::{
    AMBIGUOUS_QUERY_TOKEN_BODY, STRIP_QUERY_PARAM_METADATA_PREFIX, TokenHeaderLocation,
    TokenLocation, TokenLocationExtract, extract_authorization_bearer, extract_from_location,
    mark_provider_query_credential_locations, push_stripped_credential_header_names,
    query_locations_are_ambiguous,
};
use super::{PluginResult, RequestContext, strip_auth_scheme};

const STRIP_AUTHORIZATION_METADATA_KEY: &str = "oauth2_introspection.strip_authorization";
const STRIP_HEADER_METADATA_PREFIX: &str = "oauth2_introspection.strip_header.";
const CLAIM_HEADER_METADATA_PREFIX: &str = "oauth2_introspection.claim_header.";
const MAX_PROVIDERS: usize = 16;
const MAX_TOKEN_BYTES: usize = 8 * 1024;
const MAX_INTROSPECTION_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_DISCOVERY_RESPONSE_BYTES: usize = 128 * 1024;
/// Default `providers[].max_concurrent_introspections`.
const DEFAULT_PROVIDER_CONCURRENT_INTROSPECTIONS: u64 = 32;
/// Default plugin-level `max_concurrent_introspections` (every provider of one
/// plugin instance together).
const DEFAULT_INSTANCE_CONCURRENT_INTROSPECTIONS: u64 = 128;
/// Largest value either `max_concurrent_introspections` knob accepts.
const MAX_CONFIGURED_CONCURRENT_INTROSPECTIONS: u64 = 1_024;
/// Fixed process-wide ceiling across every `oauth2_introspection` instance and
/// reload generation. Not configurable: it is the outer guard that keeps the
/// sum of many instances' configured budgets from becoming unbounded egress.
const MAX_PROCESS_CONCURRENT_INTROSPECTIONS: usize = 1_024;
/// Default `providers[].discovery_refresh_interval_secs`.
const DEFAULT_DISCOVERY_REFRESH_INTERVAL_SECS: u64 = 900;
const MIN_DISCOVERY_REFRESH_INTERVAL_SECS: u64 = 1;
const MAX_DISCOVERY_REFRESH_INTERVAL_SECS: u64 = 86_400;
/// RFC 7800 confirmation member this plugin can verify: the SHA-256 thumbprint
/// of the frontend client certificate a token is bound to (RFC 8705 §3.1).
const CERTIFICATE_THUMBPRINT_CONFIRMATION: &str = "x5t#S256";
const SENDER_CONSTRAINED_UNSUPPORTED_BODY: &str =
    r#"{"error":"Sender-constrained tokens are not supported"}"#;
const MTLS_BINDING_MISMATCH_BODY: &str = r#"{"error":"mTLS binding mismatch"}"#;

static PROCESS_INTROSPECTION_LIMIT: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn process_introspection_limit() -> Arc<Semaphore> {
    Arc::clone(
        PROCESS_INTROSPECTION_LIMIT
            .get_or_init(|| Arc::new(Semaphore::new(MAX_PROCESS_CONCURRENT_INTROSPECTIONS))),
    )
}

type InFlightResult = Result<Arc<CachedAuthorization>, IntrospectionDecision>;
type InFlightCell = OnceCell<InFlightResult>;

struct InFlightEntryGuard {
    entries: Arc<DashMap<TokenKey, Arc<InFlightCell>>>,
    key: TokenKey,
    cell: Arc<InFlightCell>,
}

impl Drop for InFlightEntryGuard {
    fn drop(&mut self) {
        self.entries
            .remove_if(&self.key, |_, current| Arc::ptr_eq(current, &self.cell));
    }
}

pub struct Oauth2Introspection {
    providers: Vec<IntrospectionProvider>,
    http_client: PluginHttpClient,
    /// Plugin-level `max_concurrent_introspections` budget shared by every
    /// provider of this instance.
    instance_introspection_limit: Arc<Semaphore>,
    /// Fixed process-wide ceiling shared by every instance and generation.
    process_introspection_limit: Arc<Semaphore>,
    global_scope_claim: String,
    global_role_claim: String,
    consumer_identity_claim: String,
    /// Unset means each provider displays its effective identity claim.
    consumer_header_claim: Option<String>,
    strip_authorization_on_success: bool,
    has_custom_query_token_locations: bool,
    /// Some provider does not forward the original token and some provider
    /// has a query token location, so this instance may strip a query
    /// parameter before the backend request: an accepted token (every
    /// configured occurrence, across providers) or a `;` alias marked during
    /// discovery (GHSA-c259-vchc-3vgr).
    strips_query_tokens: bool,
    request_headers_to_redact: Vec<String>,
    allow_provider_fanout: bool,
    /// Complete gateway-owned `claim_headers` destination set across every
    /// provider. Precomputed so `before_proxy` can sanitize without walking the
    /// provider list.
    claim_header_destinations: ClaimHeaderDestinations,
    discovery_tasks: Mutex<Option<Vec<tokio::task::JoinHandle<()>>>>,
}

struct IntrospectionProvider {
    issuer: Option<String>,
    introspection_endpoint: Arc<ArcSwap<Option<ResolvedEndpoint>>>,
    discovery: Option<ResolvedEndpoint>,
    /// How long a resolved discovery endpoint is used before the discovery
    /// document is fetched again.
    discovery_refresh_interval: Duration,
    /// Discovery attempts (successful or failed) whose outcome the worker has
    /// fully processed — published or kept the endpoint, or logged the
    /// failure — before it sleeps. Observability for deterministic tests.
    discovery_attempts_completed: Arc<AtomicU64>,
    /// Admit RFC 8705 certificate-bound tokens (`cnf."x5t#S256"`) when the
    /// frontend client certificate matches the bound thumbprint.
    accept_mtls_bound_tokens: bool,
    audiences: Vec<String>,
    token_locations: Vec<TokenLocation>,
    required_scopes: Vec<String>,
    required_roles: Vec<String>,
    scope_claim: Option<String>,
    role_claim: Option<String>,
    consumer_identity_claim: Option<String>,
    consumer_header_claim: Option<String>,
    forward_original_token: bool,
    client_auth: ClientAuth,
    cache: Arc<IntrospectionCache>,
    request_timeout: Duration,
    token_hint_param: Option<String>,
    claim_headers: Vec<ClaimHeaderMapping>,
    warmup_hostnames: Vec<String>,
    introspection_limit: Arc<Semaphore>,
    in_flight: Arc<DashMap<TokenKey, Arc<InFlightCell>>>,
    /// Verifying-authority digest (pinned issuer, introspection or discovery
    /// endpoint, and the claim the identity is read from) committed with every
    /// external principal this provider vouches for. A provider that pins no
    /// issuer additionally binds each response's `iss`
    /// ([`IntrospectionProvider::identity_realm_authority_for`]).
    identity_realm_authority: [u8; 32],
}

impl IntrospectionProvider {
    /// Realm authority for one active introspection response.
    ///
    /// A provider that pins no `issuer` can front an introspection service
    /// that answers for several issuers, and RFC 7662 §2.2 / RFC 7519 §4.1.2
    /// make `sub` unique only within its issuer. Equal subjects asserted for
    /// different issuers must therefore not collapse into one principal: the
    /// response's `iss` joins the realm. A response without a string `iss`
    /// keeps the provider's configured realm.
    fn identity_realm_authority_for(&self, claims: &Value) -> [u8; 32] {
        if self.issuer.is_some() {
            return self.identity_realm_authority;
        }
        match claims.get("iss").and_then(Value::as_str) {
            Some(issuer) => refine_external_identity_realm_authority(
                &self.identity_realm_authority,
                "response.iss",
                Some(issuer),
            ),
            None => self.identity_realm_authority,
        }
    }
}

/// An introspection endpoint together with the only rendering of it that may
/// reach a log line.
///
/// `introspection_endpoint` accepts a path and a query, and operators do put
/// reusable credentials there. The redacted form is computed once — at
/// construction, or when discovery resolves the endpoint — so no request-path
/// diagnostic has to re-derive it and none can accidentally use `url`
/// (GHSA-4ghp-v85j-5hvq).
struct ResolvedEndpoint {
    url: String,
    redacted: String,
}

impl ResolvedEndpoint {
    fn new(url: String) -> Self {
        let redacted = super::utils::redacted_endpoint_url_str(&url);
        Self { url, redacted }
    }
}

enum ClientAuth {
    Basic {
        authorization: HeaderValue,
    },
    Post {
        client_id: String,
        client_secret: SecretString,
    },
    PrivateKeyJwt {
        client_id: String,
        encoding_key: EncodingKey,
        alg: Algorithm,
        kid: Option<String>,
        /// Explicit `client_assertion_audience`; `None` uses the resolved
        /// introspection endpoint URL.
        audience: Option<String>,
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

impl Drop for Oauth2Introspection {
    fn drop(&mut self) {
        let tasks = match self.discovery_tasks.get_mut() {
            Ok(tasks) => tasks,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(tasks) = tasks.take() {
            for task in tasks {
                task.abort();
            }
        }
    }
}

enum Oauth2ExtractedCredential {
    BearerToken {
        token: String,
        candidates: Vec<ProviderCandidate>,
    },
    InvalidFormat(String),
    Missing,
}

#[derive(Clone, Copy)]
struct ProviderCandidate {
    provider_idx: usize,
    source: CredentialSource,
}

#[derive(Clone, Copy)]
enum CredentialSource {
    Authorization,
    ProviderLocation(usize),
}

impl Oauth2Introspection {
    pub fn new(config: &Value, http_client: PluginHttpClient) -> Result<Self, String> {
        let config_obj = config.as_object().ok_or_else(|| {
            format!(
                "oauth2_introspection: config must be an object, got: {config:?}",
                config = config.to_string()
            )
        })?;
        crate::util::unknown_keys::reject_unknown_keys(
            config_obj,
            "config",
            &[
                "providers",
                "scope_claim",
                "role_claim",
                "consumer_identity_claim",
                "consumer_header_claim",
                "allow_provider_fanout",
                "max_concurrent_introspections",
            ],
            "oauth2_introspection: `config`: ",
        )?;
        let allow_provider_fanout =
            optional_top_level_bool(config_obj, "allow_provider_fanout", "oauth2_introspection")?
                .unwrap_or(false);
        let instance_concurrent_introspections = ranged_top_level_usize(
            config_obj,
            "max_concurrent_introspections",
            DEFAULT_INSTANCE_CONCURRENT_INTROSPECTIONS,
            1,
            MAX_CONFIGURED_CONCURRENT_INTROSPECTIONS,
        )?;
        let global_scope_claim =
            optional_claim_path(config_obj, "scope_claim", "scope", "oauth2_introspection")?;
        let global_role_claim =
            optional_claim_path(config_obj, "role_claim", "roles", "oauth2_introspection")?;
        let consumer_identity_claim = optional_claim_path(
            config_obj,
            "consumer_identity_claim",
            "username",
            "oauth2_introspection",
        )?;
        let consumer_header_claim = match config_obj.get("consumer_header_claim") {
            Some(value) => {
                let claim =
                    parse_claim_path_value("consumer_header_claim", value, "oauth2_introspection")?;
                Some(claim)
            }
            None => None,
        };

        let global_identity_claim = consumer_identity_claim.as_str();
        let providers_val = config_obj.get("providers").unwrap_or(&Value::Null);
        let Some(providers_arr) = providers_val.as_array() else {
            return Err("oauth2_introspection: `providers` must be a non-empty array".to_string());
        };
        if providers_arr.is_empty() {
            return Err("oauth2_introspection: `providers` array must not be empty".to_string());
        }
        if providers_arr.len() > MAX_PROVIDERS {
            return Err(format!(
                "oauth2_introspection: `providers` must contain at most {MAX_PROVIDERS} entries"
            ));
        }

        let shard_amount = http_client.pool_shard_amount();
        let mut providers = Vec::with_capacity(providers_arr.len());
        for (idx, prov_cfg) in providers_arr.iter().enumerate() {
            let prov_obj = prov_cfg.as_object().ok_or_else(|| {
                format!(
                    "oauth2_introspection: `provider[{idx}]` must be an object, got: {prov_cfg:?}",
                    prov_cfg = prov_cfg.to_string()
                )
            })?;
            crate::util::unknown_keys::reject_unknown_keys(
                prov_obj,
                &format!("provider[{idx}]"),
                &[
                    "introspection_endpoint",
                    "discovery_url",
                    "issuer",
                    "audiences",
                    "client_auth",
                    "from_headers",
                    "from_params",
                    "forward_original_token",
                    "positive_cache_ttl_secs",
                    "negative_cache_ttl_secs",
                    "request_timeout_ms",
                    "max_cache_entries",
                    "max_cache_entry_bytes",
                    "max_cache_total_bytes",
                    "token_hint_param",
                    "required_scopes",
                    "required_roles",
                    "scope_claim",
                    "role_claim",
                    "consumer_identity_claim",
                    "consumer_header_claim",
                    "claim_headers",
                    "max_concurrent_introspections",
                    "discovery_refresh_interval_secs",
                    "accept_mtls_bound_tokens",
                ],
                &format!("oauth2_introspection: `provider[{idx}]`: "),
            )?;

            let endpoint = parse_url_field(prov_obj, "introspection_endpoint", idx)?;
            let discovery = parse_url_field(prov_obj, "discovery_url", idx)?;
            if endpoint.is_none() && discovery.is_none() {
                return Err(format!(
                    "oauth2_introspection: `provider[{idx}]` requires `introspection_endpoint` or `discovery_url`"
                ));
            }
            if endpoint.is_some() && discovery.is_some() {
                return Err(format!(
                    "oauth2_introspection: `provider[{idx}]` must not configure both `introspection_endpoint` and `discovery_url`"
                ));
            }

            let issuer = optional_non_empty_string(prov_obj, "issuer", idx)?;
            // Canonicalize audiences so equivalent policies behave identically.
            let mut audiences = parse_string_array(prov_obj, "audiences", idx)?;
            audiences.sort();
            audiences.dedup();
            let required_scopes = parse_string_array(prov_obj, "required_scopes", idx)?;
            let required_roles = parse_string_array(prov_obj, "required_roles", idx)?;
            let scope_claim = optional_provider_claim_path(prov_obj, "scope_claim", idx)?;
            let role_claim = optional_provider_claim_path(prov_obj, "role_claim", idx)?;
            let consumer_identity_claim =
                optional_provider_claim_path(prov_obj, "consumer_identity_claim", idx)?;
            let consumer_header_claim =
                optional_provider_claim_path(prov_obj, "consumer_header_claim", idx)?;
            let token_locations = parse_token_locations(prov_obj, idx)?;
            let forward_original_token =
                optional_provider_bool(prov_obj, "forward_original_token", idx)?.unwrap_or(true);
            let positive_cache_ttl_secs =
                ranged_provider_u64(prov_obj, "positive_cache_ttl_secs", idx, 60, 0, 86_400)?;
            let negative_cache_ttl_secs =
                ranged_provider_u64(prov_obj, "negative_cache_ttl_secs", idx, 10, 0, 300)?;
            let request_timeout_ms =
                ranged_provider_u64(prov_obj, "request_timeout_ms", idx, 5_000, 100, 30_000)?;
            let provider_concurrent_introspections = ranged_provider_usize(
                prov_obj,
                "max_concurrent_introspections",
                idx,
                DEFAULT_PROVIDER_CONCURRENT_INTROSPECTIONS as usize,
                1,
                MAX_CONFIGURED_CONCURRENT_INTROSPECTIONS as usize,
            )?;
            if discovery.is_none() && prov_obj.contains_key("discovery_refresh_interval_secs") {
                return Err(format!(
                    "oauth2_introspection: `provider[{idx}].discovery_refresh_interval_secs` is only meaningful with `discovery_url`"
                ));
            }
            let discovery_refresh_interval_secs = ranged_provider_u64(
                prov_obj,
                "discovery_refresh_interval_secs",
                idx,
                DEFAULT_DISCOVERY_REFRESH_INTERVAL_SECS,
                MIN_DISCOVERY_REFRESH_INTERVAL_SECS,
                MAX_DISCOVERY_REFRESH_INTERVAL_SECS,
            )?;
            let accept_mtls_bound_tokens =
                optional_provider_bool(prov_obj, "accept_mtls_bound_tokens", idx)?.unwrap_or(false);
            let max_cache_entries = ranged_provider_usize(
                prov_obj,
                "max_cache_entries",
                idx,
                DEFAULT_MAX_CACHE_ENTRIES,
                MIN_MAX_CACHE_ENTRIES,
                HARD_MAX_CACHE_ENTRIES,
            )?;
            let max_cache_entry_bytes = ranged_provider_usize(
                prov_obj,
                "max_cache_entry_bytes",
                idx,
                DEFAULT_MAX_CACHE_ENTRY_BYTES,
                MIN_MAX_CACHE_ENTRY_BYTES,
                HARD_MAX_CACHE_ENTRY_BYTES,
            )?;
            let max_cache_total_bytes = ranged_provider_usize(
                prov_obj,
                "max_cache_total_bytes",
                idx,
                DEFAULT_MAX_CACHE_TOTAL_BYTES,
                MIN_MAX_CACHE_TOTAL_BYTES,
                HARD_MAX_CACHE_TOTAL_BYTES,
            )?;
            let minimum_total_bytes = IntrospectionCache::minimum_total_bytes(max_cache_entries)
                .saturating_add(max_cache_entry_bytes);
            if max_cache_total_bytes < minimum_total_bytes {
                return Err(format!(
                    "oauth2_introspection: `provider[{idx}].max_cache_total_bytes` must be at least \"{minimum_total_bytes}\" for `max_cache_entries`=\"{max_cache_entries}\" and `max_cache_entry_bytes`=\"{max_cache_entry_bytes}\""
                ));
            }
            let token_hint_param = optional_nullable_string(prov_obj, "token_hint_param", idx)?;
            let claim_headers = parse_claim_headers(
                prov_obj,
                "claim_headers",
                "oauth2_introspection",
                CLAIM_HEADER_METADATA_PREFIX,
            )?;
            let client_auth =
                parse_client_auth(prov_obj, idx, endpoint.as_ref().or(discovery.as_ref()))?;

            let endpoint_slot = Arc::new(ArcSwap::from_pointee(
                endpoint
                    .as_ref()
                    .map(|parsed| ResolvedEndpoint::new(parsed.url.clone())),
            ));
            let cache = Arc::new(IntrospectionCache::new(
                max_cache_entries,
                max_cache_entry_bytes,
                max_cache_total_bytes,
                Duration::from_secs(positive_cache_ttl_secs),
                Duration::from_secs(negative_cache_ttl_secs),
                shard_amount,
            ));
            let mut warmup_hostnames = Vec::new();
            if let Some(endpoint) = endpoint.as_ref() {
                warmup_hostnames.push(endpoint.hostname.clone());
            }
            if let Some(discovery) = discovery.as_ref()
                && !warmup_hostnames
                    .iter()
                    .any(|host| host == &discovery.hostname)
            {
                warmup_hostnames.push(discovery.hostname.clone());
            }

            let identity_claim = consumer_identity_claim
                .as_deref()
                .unwrap_or(global_identity_claim);
            let identity_realm_authority = external_identity_realm_authority(
                "oauth2_introspection",
                &[
                    ("provider.issuer", issuer.as_deref()),
                    (
                        "provider.introspection_endpoint",
                        endpoint.as_ref().map(|parsed| parsed.url.as_str()),
                    ),
                    (
                        "provider.discovery_url",
                        discovery.as_ref().map(|parsed| parsed.url.as_str()),
                    ),
                    ("provider.identity_claim", Some(identity_claim)),
                ],
            );

            providers.push(IntrospectionProvider {
                issuer,
                introspection_endpoint: endpoint_slot,
                discovery: discovery
                    .as_ref()
                    .map(|parsed| ResolvedEndpoint::new(parsed.url.clone())),
                discovery_refresh_interval: Duration::from_secs(discovery_refresh_interval_secs),
                discovery_attempts_completed: Arc::new(AtomicU64::new(0)),
                accept_mtls_bound_tokens,
                audiences,
                token_locations,
                required_scopes,
                required_roles,
                scope_claim,
                role_claim,
                consumer_identity_claim,
                consumer_header_claim,
                forward_original_token,
                client_auth,
                cache,
                request_timeout: Duration::from_millis(request_timeout_ms),
                token_hint_param,
                claim_headers,
                warmup_hostnames,
                introspection_limit: Arc::new(Semaphore::new(provider_concurrent_introspections)),
                in_flight: Arc::new(DashMap::with_shard_amount(shard_amount)),
                identity_realm_authority,
            });
        }

        if !allow_provider_fanout {
            let mut location_owners: HashMap<String, usize> = HashMap::new();
            for (provider_idx, provider) in providers.iter().enumerate() {
                if provider.token_locations.is_empty() {
                    register_provider_location(
                        &mut location_owners,
                        "authorization-bearer".to_string(),
                        provider_idx,
                    )?;
                }
                for location in &provider.token_locations {
                    register_provider_location(
                        &mut location_owners,
                        token_location_routing_key(location),
                        provider_idx,
                    )?;
                }
            }
        }

        let strip_authorization_on_success = providers
            .iter()
            .any(|provider| !provider.forward_original_token);
        // Instance-wide: a provider that hides its accepted token strips every
        // configured occurrence of it, including another provider's query
        // location, so any non-forwarding provider plus any query location
        // may rewrite the query.
        let strips_query_tokens = providers
            .iter()
            .any(|provider| !provider.forward_original_token)
            && providers.iter().any(|provider| {
                provider
                    .token_locations
                    .iter()
                    .any(|location| matches!(location, TokenLocation::QueryParam(_)))
            });
        let has_custom_query_token_locations = providers.iter().any(|provider| {
            provider
                .token_locations
                .iter()
                .any(|location| matches!(location, TokenLocation::QueryParam(_)))
        });
        let mut request_headers_to_redact = Vec::new();
        for provider in &providers {
            if provider.token_locations.is_empty()
                && !request_headers_to_redact
                    .iter()
                    .any(|known: &String| known == "authorization")
            {
                request_headers_to_redact.push("authorization".to_string());
            }
            for location in &provider.token_locations {
                let TokenLocation::Header(header) = location else {
                    continue;
                };
                if !request_headers_to_redact
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(&header.name))
                {
                    request_headers_to_redact.push(header.name.clone());
                }
            }
        }

        let claim_header_destinations = ClaimHeaderDestinations::from_mapping_groups(
            providers
                .iter()
                .map(|provider| provider.claim_headers.as_slice()),
        );

        Ok(Self {
            providers,
            http_client,
            instance_introspection_limit: Arc::new(Semaphore::new(
                instance_concurrent_introspections,
            )),
            process_introspection_limit: process_introspection_limit(),
            global_scope_claim,
            global_role_claim,
            consumer_identity_claim,
            consumer_header_claim,
            strip_authorization_on_success,
            has_custom_query_token_locations,
            strips_query_tokens,
            request_headers_to_redact,
            allow_provider_fanout,
            claim_header_destinations,
            discovery_tasks: Mutex::new(None),
        })
    }

    /// Per provider, how many discovery attempts the background worker has
    /// fully processed (`0` for a provider without `discovery_url`). Lets
    /// external tests wait for a refresh outcome instead of sleeping.
    pub fn completed_discovery_attempts(&self) -> Vec<u64> {
        self.providers
            .iter()
            .map(|provider| {
                provider
                    .discovery_attempts_completed
                    .load(Ordering::Acquire)
            })
            .collect()
    }

    async fn authenticate_request(
        &self,
        ctx: &mut RequestContext,
        consumer_index: &ConsumerIndex,
    ) -> PluginResult {
        match self.extract_credential(ctx) {
            Oauth2ExtractedCredential::Missing => {
                debug!("oauth2_introspection: no credential present");
                PluginResult::Continue
            }
            Oauth2ExtractedCredential::InvalidFormat(body) => {
                reject_bearer(401, body, "invalid_request")
            }
            Oauth2ExtractedCredential::BearerToken { token, candidates } => {
                if token.len() > MAX_TOKEN_BYTES {
                    return reject_bearer(
                        401,
                        r#"{"error":"Bearer token exceeds maximum length"}"#.to_string(),
                        "invalid_request",
                    );
                }
                let proxy_hops = crate::proxy::hop_limit::plugin_call_proxy_hops(ctx);
                let (authorization, candidate) =
                    match self.validate_token(&token, &candidates, proxy_hops).await {
                        Ok(result) => result,
                        Err(rejection) => return rejection.into_plugin_result(),
                    };
                let provider = &self.providers[candidate.provider_idx];
                // RFC 8705 §3: a certificate-bound token is usable only on a
                // connection presenting the bound client certificate. Checked
                // on every use — cache hits and coalesced lookups included —
                // and before any cached scope/role verdict, so a token holder
                // without the certificate learns nothing about its grants.
                if let Some(expected) = authorization.certificate_thumbprint.as_deref()
                    && !client_certificate_matches(ctx, expected)
                {
                    return reject_bearer(
                        401,
                        MTLS_BINDING_MISMATCH_BODY.to_string(),
                        "invalid_token",
                    );
                }
                if let Some(error) = &authorization.authorization_error {
                    return reject(error.status_code, error.body.to_string());
                }
                let mut attempt = AuthenticationAttempt::new();
                attempt.stage_identity_realm_authority(authorization.identity_realm_authority);
                self.stage_claim_headers(&mut attempt, &authorization, provider);
                if !provider.forward_original_token {
                    self.stage_original_token_stripping(&mut attempt, ctx, &token, candidate);
                }
                // `and_then`, not `map`: an introspection `exp` the monotonic
                // clock cannot express publishes no bound rather than an
                // already-elapsed one (issue #5420).
                let deadline = authorization
                    .expires_at_unix
                    .and_then(|expiry| credential_deadline_from_unix_seconds(expiry, 0));
                let outcome = self
                    .resolve_identity(&authorization, consumer_index)
                    .with_credential_deadline(deadline);
                apply_verify_outcome(ctx, attempt, outcome, "oauth2_introspection")
            }
        }
    }

    async fn validate_token(
        &self,
        token: &str,
        candidates: &[ProviderCandidate],
        proxy_hops: Option<u8>,
    ) -> Result<(Arc<CachedAuthorization>, ProviderCandidate), IntrospectionRejection> {
        // Fan-out is only reachable after explicit shared-trust opt-in or when
        // the request carried the same token in multiple provider-specific
        // locations. If no provider accepts, an unavailable candidate takes
        // precedence: that provider might have accepted the token if healthy,
        // so reporting an authoritative invalid-token result would be false.
        let mut first_auth_error: Option<IntrospectionDecision> = None;
        let mut provider_unavailable = false;
        for &candidate in candidates {
            let Some(provider) = self.providers.get(candidate.provider_idx) else {
                continue;
            };
            match self
                .introspect_with_provider(token, provider, candidate.provider_idx, proxy_hops)
                .await
            {
                Ok(claims) => return Ok((claims, candidate)),
                Err(IntrospectionDecision::Unavailable) => provider_unavailable = true,
                Err(decision) => {
                    if first_auth_error.is_none() {
                        first_auth_error = Some(decision);
                    }
                }
            }
        }
        if provider_unavailable {
            return Err(IntrospectionDecision::Unavailable.into_rejection());
        }
        Err(first_auth_error
            .unwrap_or_else(|| {
                IntrospectionDecision::Unauthorized(
                    r#"{"error":"Invalid or unrecognized token"}"#.to_string(),
                )
            })
            .into_rejection())
    }

    async fn introspect_with_provider(
        &self,
        token: &str,
        provider: &IntrospectionProvider,
        provider_idx: usize,
        proxy_hops: Option<u8>,
    ) -> Result<Arc<CachedAuthorization>, IntrospectionDecision> {
        let now = Instant::now();
        match provider.cache.get(token, now) {
            CacheLookup::Active(credential) => {
                return usable_cached_credential(credential);
            }
            CacheLookup::Negative => return Err(IntrospectionDecision::Inactive),
            CacheLookup::Miss => {}
        }

        let token_key = TokenKey::from_token(token);
        let proposed = Arc::new(InFlightCell::new());
        let cell = provider
            .in_flight
            .entry(token_key.clone())
            .or_insert_with(|| Arc::clone(&proposed))
            .clone();
        let _cleanup = Arc::ptr_eq(&cell, &proposed).then(|| InFlightEntryGuard {
            entries: Arc::clone(&provider.in_flight),
            key: token_key,
            cell: Arc::clone(&cell),
        });
        let lookup = || self.introspect_uncached(token, provider, provider_idx, proxy_hops);
        cell.get_or_init(lookup).await.clone()
    }

    async fn introspect_uncached(
        &self,
        token: &str,
        provider: &IntrospectionProvider,
        provider_idx: usize,
        proxy_hops: Option<u8>,
    ) -> Result<Arc<CachedAuthorization>, IntrospectionDecision> {
        let now = Instant::now();
        // Another completed request can populate the cache between the caller's
        // initial lookup and installation of a new in-flight cell.
        match provider.cache.get(token, now) {
            CacheLookup::Active(credential) => {
                return usable_cached_credential(credential);
            }
            CacheLookup::Negative => return Err(IntrospectionDecision::Inactive),
            CacheLookup::Miss => {}
        }

        let guard = provider.introspection_endpoint.load();
        let Some(resolved) = guard.as_ref().as_ref() else {
            warn_sampled!(
                plugin = "oauth2_introspection",
                provider_idx,
                "introspection endpoint unresolved"
            );
            return Err(IntrospectionDecision::Unavailable);
        };
        let endpoint = resolved.url.clone();
        let redacted_endpoint = resolved.redacted.clone();

        let _provider_permit = provider
            .introspection_limit
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                warn_sampled!(
                    plugin = "oauth2_introspection",
                    provider_idx,
                    "provider introspection concurrency limit reached"
                );
                IntrospectionDecision::Unavailable
            })?;
        let _instance_permit = self
            .instance_introspection_limit
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                warn_sampled!(
                    plugin = "oauth2_introspection",
                    provider_idx,
                    "plugin introspection concurrency limit reached"
                );
                IntrospectionDecision::Unavailable
            })?;
        let _process_permit = self
            .process_introspection_limit
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                warn_sampled!(
                    plugin = "oauth2_introspection",
                    provider_idx,
                    "process introspection concurrency limit reached"
                );
                IntrospectionDecision::Unavailable
            })?;

        let mut params: Vec<(String, String)> = vec![("token".to_string(), token.to_string())];
        if let Some(hint) = &provider.token_hint_param {
            params.push(("token_type_hint".to_string(), hint.clone()));
        }
        let client = self
            .http_client
            .get()
            .map_err(|_| IntrospectionDecision::Unavailable)?;
        let request = match &provider.client_auth {
            ClientAuth::Basic { authorization } => client
                .post(&endpoint)
                .timeout(provider.request_timeout)
                .header(AUTHORIZATION, authorization.clone())
                .with_form_body(&params)?,
            ClientAuth::Post {
                client_id,
                client_secret,
            } => {
                params.push(("client_id".to_string(), client_id.clone()));
                params.push((
                    "client_secret".to_string(),
                    client_secret.expose().to_string(),
                ));
                client
                    .post(&endpoint)
                    .timeout(provider.request_timeout)
                    .with_form_body(&params)?
            }
            ClientAuth::PrivateKeyJwt {
                client_id,
                encoding_key,
                alg,
                kid,
                audience,
            } => {
                // The assertion audience is independent of the response
                // `issuer` pin: many authorization servers require the
                // endpoint the assertion is presented to (RFC 7523 §3).
                let assertion_audience = audience.as_deref().unwrap_or(endpoint.as_str());
                let assertion = oauth_client_auth::build_client_assertion(
                    client_id,
                    assertion_audience,
                    encoding_key,
                    *alg,
                    kid.as_deref(),
                )
                .map_err(|_| IntrospectionDecision::Unavailable)?;
                params.push(("client_id".to_string(), client_id.clone()));
                params.push((
                    "client_assertion_type".to_string(),
                    oauth_client_auth::CLIENT_ASSERTION_TYPE_JWT_BEARER.to_string(),
                ));
                params.push(("client_assertion".to_string(), assertion));
                client
                    .post(&endpoint)
                    .timeout(provider.request_timeout)
                    .with_form_body(&params)?
            }
            ClientAuth::None => client
                .post(&endpoint)
                .timeout(provider.request_timeout)
                .with_form_body(&params)?,
        };
        // An introspection endpoint that resolves back to the gateway is
        // refused at the proxy hop limit like a looping route (issue #6128).
        // A coalesced in-flight lookup carries the hop count of the request
        // that started it.
        let request = crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(request, proxy_hops);

        // Redacted execution: the shared client's slow-call, retry, and
        // egress-denial diagnostics must record the endpoint ORIGIN, never a
        // credential an operator embedded in the configured path or query
        // (GHSA-4ghp-v85j-5hvq). The wire request still uses the full URL.
        let response = self
            .http_client
            .execute_with_redacted_url(request, "oauth2_introspection", &redacted_endpoint)
            .await
            .map_err(|e| {
                warn_sampled!(
                    plugin = "oauth2_introspection",
                    provider_idx,
                    error_class = %crate::retry::classify_reqwest_error(&e),
                    "token introspection transport failure"
                );
                IntrospectionDecision::Unavailable
            })?;
        if !response.status().is_success() {
            warn_sampled!(
                plugin = "oauth2_introspection",
                provider_idx,
                status = response.status().as_u16(),
                "token introspection endpoint returned non-success"
            );
            return Err(IntrospectionDecision::Unavailable);
        }
        let body = read_response_body_bounded(response, MAX_INTROSPECTION_RESPONSE_BYTES)
            .await
            .map_err(|e| {
                warn_sampled!(
                    plugin = "oauth2_introspection",
                    provider_idx,
                    error = %e,
                    "token introspection response body read failed"
                );
                IntrospectionDecision::Unavailable
            })?;
        let claims: Value = serde_json::from_slice(&body).map_err(|e| {
            warn_sampled!(
                plugin = "oauth2_introspection",
                provider_idx,
                error = %e,
                "token introspection response parse failed"
            );
            IntrospectionDecision::Unavailable
        })?;
        match claims.get("active").and_then(Value::as_bool) {
            Some(true) => {}
            Some(false) => {
                provider.cache.insert_negative(token, now);
                return Err(IntrospectionDecision::Inactive);
            }
            None => {
                warn_sampled!(
                    plugin = "oauth2_introspection",
                    provider_idx,
                    "token introspection response has a missing or non-boolean active member"
                );
                return Err(IntrospectionDecision::Unavailable);
            }
        }
        let certificate_thumbprint =
            certificate_binding(&claims, provider.accept_mtls_bound_tokens)?;
        // A JSON `null` is how many authorization servers serialize an optional
        // member they did not set, so a null `token_type` reads as omitted,
        // exactly like the null temporal members below.
        match claims.get("token_type").filter(|value| !value.is_null()) {
            None => {}
            Some(Value::String(token_type)) if token_type.eq_ignore_ascii_case("bearer") => {}
            Some(Value::String(_)) => {
                return Err(IntrospectionDecision::Unauthorized(
                    r#"{"error":"Unsupported introspected token type"}"#.to_string(),
                ));
            }
            Some(_) => {
                warn_sampled!(
                    plugin = "oauth2_introspection",
                    provider_idx,
                    "token introspection response has a non-string token_type member"
                );
                return Err(IntrospectionDecision::Unavailable);
            }
        }
        if let Some(issuer) = &provider.issuer
            && claims.get("iss").and_then(Value::as_str) != Some(issuer.as_str())
        {
            return Err(IntrospectionDecision::Unauthorized(
                r#"{"error":"Invalid token issuer"}"#.to_string(),
            ));
        }
        if !audience_matches(&claims, &provider.audiences) {
            return Err(IntrospectionDecision::Unauthorized(
                r#"{"error":"Invalid token audience"}"#.to_string(),
            ));
        }
        // The complete temporal window is settled before normalization, so a
        // contradictory response never reaches identity resolution or the
        // positive cache. A future `nbf` is rejected without caching anything,
        // so the token authenticates normally once its window opens.
        let not_before_unix = validated_introspection_not_before(&claims)?;
        let expires_at_unix = validated_introspection_expiry(&claims)?;
        let authorization = Arc::new(self.normalize_authorization(
            &claims,
            provider,
            expires_at_unix,
            not_before_unix,
            certificate_thumbprint,
        ));
        provider
            .cache
            .insert_active(token, Arc::clone(&authorization), now);
        Ok(authorization)
    }

    fn check_claims_authorization(
        &self,
        claims: &Value,
        provider: &IntrospectionProvider,
    ) -> Result<(), (u16, String)> {
        let scope_claim = provider
            .scope_claim
            .as_deref()
            .unwrap_or(&self.global_scope_claim);
        let role_claim = provider
            .role_claim
            .as_deref()
            .unwrap_or(&self.global_role_claim);
        scope_role_check::check(
            claims,
            &ScopeRoleRequirements {
                required_scopes: &provider.required_scopes,
                required_roles: &provider.required_roles,
                scope_claim,
                role_claim,
                plugin_name: "oauth2_introspection",
            },
        )
    }

    fn normalize_authorization(
        &self,
        claims: &Value,
        provider: &IntrospectionProvider,
        expires_at_unix: Option<i64>,
        not_before_unix: Option<i64>,
        certificate_thumbprint: Option<Box<str>>,
    ) -> CachedAuthorization {
        let identity_realm_authority = provider.identity_realm_authority_for(claims);
        if let Err((status_code, body)) = self.check_claims_authorization(claims, provider) {
            return CachedAuthorization {
                authorization_error: Some(CachedAuthorizationError {
                    status_code,
                    body: body.into_boxed_str(),
                }),
                identity: None,
                identity_header: None,
                claim_headers: Box::default(),
                expires_at_unix,
                not_before_unix,
                identity_realm_authority,
                certificate_thumbprint,
            };
        }
        let identity_claim = provider
            .consumer_identity_claim
            .as_deref()
            .unwrap_or(&self.consumer_identity_claim);
        let header_claim = provider
            .consumer_header_claim
            .as_deref()
            .or(self.consumer_header_claim.as_deref())
            .unwrap_or(identity_claim);
        let identity = nonblank_identity(extract_claim_string(claims, identity_claim));
        let header_value = if header_claim == identity_claim {
            identity.clone()
        } else {
            extract_claim_string_exact(claims, header_claim).or_else(|| identity.clone())
        };
        let claim_headers = normalized_claim_header_values(claims, &provider.claim_headers, ",")
            .into_iter()
            .map(|(mapping_index, value)| CachedClaimHeader {
                mapping_index,
                value: value.into_boxed_str(),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        CachedAuthorization {
            authorization_error: None,
            identity: identity.map(String::into_boxed_str),
            identity_header: header_value.map(String::into_boxed_str),
            claim_headers,
            expires_at_unix,
            not_before_unix,
            identity_realm_authority,
            certificate_thumbprint,
        }
    }

    fn resolve_identity(
        &self,
        authorization: &CachedAuthorization,
        _consumer_index: &ConsumerIndex,
    ) -> VerifyOutcome {
        let identity = authorization.identity.as_deref().map(str::to_string);
        let header_value = authorization.identity_header.as_deref().map(str::to_string);
        // Provider claims do not implicitly resolve through the global
        // Consumer username index.
        let consumer = None;
        VerifyOutcome::success(consumer, identity, header_value)
    }

    fn stage_claim_headers(
        &self,
        attempt: &mut AuthenticationAttempt,
        authorization: &CachedAuthorization,
        provider: &IntrospectionProvider,
    ) {
        for header in authorization.claim_headers.iter() {
            let Some(mapping) = provider.claim_headers.get(header.mapping_index) else {
                continue;
            };
            attempt.stage_claim_header(mapping.metadata_key.clone(), header.value.to_string());
        }
    }

    fn stage_original_token_stripping(
        &self,
        attempt: &mut AuthenticationAttempt,
        ctx: &RequestContext,
        accepted_token: &str,
        candidate: ProviderCandidate,
    ) {
        let Some(provider) = self.providers.get(candidate.provider_idx) else {
            warn!(
                plugin = "oauth2_introspection",
                provider_idx = candidate.provider_idx,
                "accepted token provider no longer exists"
            );
            return;
        };
        stage_credential_source_stripping(attempt, provider, candidate.source);

        // A client can repeat one credential in several supported locations.
        // Stripping only the location selected during routing would leave an
        // equivalent copy available to the backend, so remove every configured
        // occurrence of the accepted token while preserving unrelated values.
        if authorization_bearer_matches(ctx, accepted_token) {
            stage_authorization_stripping(attempt);
        }
        for provider in &self.providers {
            for location in &provider.token_locations {
                if token_location_matches(location, ctx, accepted_token) {
                    stage_token_location_stripping(attempt, location);
                }
            }
        }
    }

    fn extract_credential(&self, ctx: &RequestContext) -> Oauth2ExtractedCredential {
        // A `;`-aliased or repeated query token at ANY configured query
        // location is terminal for this instance, before any header,
        // `Authorization`, or fallback source is read (issue #6579,
        // GHSA-c259-vchc-3vgr): a valid token elsewhere must not mask a
        // credential Ferrum and the backend read differently. With this rule, an
        // accepted token can never leave an aliased copy behind for
        // accepted-token stripping to miss.
        if self.has_custom_query_token_locations
            && query_locations_are_ambiguous(
                ctx,
                self.providers
                    .iter()
                    .flat_map(|provider| provider.token_locations.iter()),
            )
        {
            return Oauth2ExtractedCredential::InvalidFormat(
                AMBIGUOUS_QUERY_TOKEN_BODY.to_string(),
            );
        }
        let mut first_invalid_format = None;
        for (idx, provider) in self.providers.iter().enumerate() {
            for (location_idx, location) in provider.token_locations.iter().enumerate() {
                match extract_provider_token_location(location, ctx) {
                    TokenLocationExtract::Missing => {}
                    TokenLocationExtract::Credential(ExtractedCredential::InvalidFormat(body)) => {
                        first_invalid_format.get_or_insert(body);
                    }
                    TokenLocationExtract::Credential(ExtractedCredential::BearerToken(token)) => {
                        if self.allow_provider_fanout && is_authorization_bearer_location(location)
                        {
                            let candidates = self
                                .providers
                                .iter()
                                .enumerate()
                                .map(|(provider_idx, provider)| ProviderCandidate {
                                    provider_idx,
                                    source: provider_location_extracting_token(
                                        &provider.token_locations,
                                        ctx,
                                        &token,
                                    )
                                    .map(CredentialSource::ProviderLocation)
                                    .unwrap_or(CredentialSource::Authorization),
                                })
                                .collect();
                            return Oauth2ExtractedCredential::BearerToken { token, candidates };
                        }
                        let mut candidates = vec![ProviderCandidate {
                            provider_idx: idx,
                            source: CredentialSource::ProviderLocation(location_idx),
                        }];
                        if self.allow_provider_fanout {
                            for (other_idx, other_provider) in self.providers.iter().enumerate() {
                                if other_idx != idx
                                    && let Some(other_location_idx) =
                                        provider_location_extracting_token(
                                            &other_provider.token_locations,
                                            ctx,
                                            &token,
                                        )
                                {
                                    candidates.push(ProviderCandidate {
                                        provider_idx: other_idx,
                                        source: CredentialSource::ProviderLocation(
                                            other_location_idx,
                                        ),
                                    });
                                }
                            }
                        }
                        candidates.sort_unstable_by_key(|candidate| candidate.provider_idx);
                        candidates.dedup_by_key(|candidate| candidate.provider_idx);
                        return Oauth2ExtractedCredential::BearerToken { token, candidates };
                    }
                    TokenLocationExtract::Credential(_) => {}
                }
            }
        }

        match extract_authorization_bearer(ctx) {
            ExtractedCredential::Missing => first_invalid_format
                .map(Oauth2ExtractedCredential::InvalidFormat)
                .unwrap_or(Oauth2ExtractedCredential::Missing),
            ExtractedCredential::InvalidFormat(body) => first_invalid_format
                .map(Oauth2ExtractedCredential::InvalidFormat)
                .unwrap_or(Oauth2ExtractedCredential::InvalidFormat(body)),
            ExtractedCredential::BearerToken(token) => {
                let provider_indices: Vec<usize> = if self.allow_provider_fanout {
                    (0..self.providers.len()).collect()
                } else {
                    self.providers
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, provider)| {
                            provider.token_locations.is_empty().then_some(idx)
                        })
                        .collect()
                };
                let provider_indices = if provider_indices.is_empty() && self.providers.len() == 1 {
                    vec![0]
                } else {
                    provider_indices
                };
                if provider_indices.is_empty() {
                    return Oauth2ExtractedCredential::InvalidFormat(
                        r#"{"error":"Bearer token does not identify an introspection provider"}"#
                            .to_string(),
                    );
                }
                Oauth2ExtractedCredential::BearerToken {
                    token,
                    candidates: provider_indices
                        .into_iter()
                        .map(|provider_idx| ProviderCandidate {
                            provider_idx,
                            source: CredentialSource::Authorization,
                        })
                        .collect(),
                }
            }
            _ => Oauth2ExtractedCredential::Missing,
        }
    }
}

fn provider_location_extracting_token(
    token_locations: &[TokenLocation],
    ctx: &RequestContext,
    expected_token: &str,
) -> Option<usize> {
    token_locations
        .iter()
        .enumerate()
        .find_map(
            |(location_idx, location)| match extract_provider_token_location(location, ctx) {
                TokenLocationExtract::Credential(ExtractedCredential::BearerToken(token))
                    if token == expected_token =>
                {
                    Some(location_idx)
                }
                _ => None,
            },
        )
}

fn extract_provider_token_location(
    location: &TokenLocation,
    ctx: &RequestContext,
) -> TokenLocationExtract {
    if is_authorization_bearer_location(location) {
        return match extract_authorization_bearer(ctx) {
            ExtractedCredential::Missing => TokenLocationExtract::Missing,
            credential => TokenLocationExtract::Credential(credential),
        };
    }
    extract_from_location(location, ctx)
}

fn register_provider_location(
    location_owners: &mut HashMap<String, usize>,
    key: String,
    provider_idx: usize,
) -> Result<(), String> {
    if let Some(previous_provider_idx) = location_owners.insert(key, provider_idx)
        && previous_provider_idx != provider_idx
    {
        return Err(
            "oauth2_introspection: provider token locations must be distinct unless `allow_provider_fanout` explicitly enables a shared trust boundary"
                .to_string(),
        );
    }
    Ok(())
}

fn token_location_routing_key(location: &TokenLocation) -> String {
    match location {
        TokenLocation::Header(_) if is_authorization_bearer_location(location) => {
            "authorization-bearer".to_string()
        }
        TokenLocation::Header(header) => {
            let prefix = header.prefix.as_deref().unwrap_or("");
            let mut key = String::with_capacity(
                "header:".len() + header.name.len() + prefix.len().saturating_add(1),
            );
            key.push_str("header:");
            key.push_str(&header.name);
            key.push(':');
            key.push_str(prefix);
            key
        }
        TokenLocation::QueryParam(name) => {
            let mut key = String::with_capacity("query:".len() + name.len());
            key.push_str("query:");
            key.push_str(name);
            key
        }
    }
}

fn is_authorization_bearer_location(location: &TokenLocation) -> bool {
    let TokenLocation::Header(header) = location else {
        return false;
    };
    if !header.name.eq_ignore_ascii_case("authorization") {
        return false;
    }
    match header.prefix.as_deref() {
        None => true,
        Some(prefix) => prefix
            .strip_suffix(' ')
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer")),
    }
}

#[derive(Clone)]
enum IntrospectionDecision {
    Inactive,
    Unauthorized(String),
    Unavailable,
}

/// Generic rejection body for a token whose advertised validity window has not
/// opened yet. Carries no provider response content.
const NOT_YET_VALID_BODY: &str = r#"{"error":"Token is not yet valid"}"#;

/// Re-check a cached authorization's temporal window at USE time.
///
/// Both ends are absolute instants resolved once at the provider-response
/// boundary, but a positive cache entry outlives that response, so the window
/// has to be re-evaluated on every hit rather than trusted from the fetch that
/// populated it (issue #5523).
fn usable_cached_credential(
    credential: Arc<CachedAuthorization>,
) -> Result<Arc<CachedAuthorization>, IntrospectionDecision> {
    match cached_window_decision(
        credential.expires_at_unix,
        credential.not_before_unix,
        crate::time_compat::UtcTimestamp::now().unix_timestamp(),
    ) {
        Some(decision) => Err(decision),
        None => Ok(credential),
    }
}

/// Classify an absolute validity window at an explicit instant. `None` means
/// the credential is usable now.
fn cached_window_decision(
    expires_at_unix: Option<i64>,
    not_before_unix: Option<i64>,
    now: i64,
) -> Option<IntrospectionDecision> {
    if expires_at_unix.is_some_and(|expiry| expiry <= now) {
        return Some(IntrospectionDecision::Inactive);
    }
    if not_before_unix.is_some_and(|not_before| not_before > now) {
        return Some(IntrospectionDecision::Unauthorized(
            NOT_YET_VALID_BODY.to_string(),
        ));
    }
    None
}

/// The HTTP status [`cached_window_decision`] maps to, for the external
/// regression suite. `None` means the window admits the credential.
pub(crate) fn cached_window_status(
    expires_at_unix: Option<i64>,
    not_before_unix: Option<i64>,
    now: i64,
) -> Option<u16> {
    cached_window_decision(expires_at_unix, not_before_unix, now)
        .map(|decision| decision.into_rejection().status_code)
}

/// Resolve an introspection response's `nbf`, the opening of the same validity
/// window [`validated_introspection_expiry`] closes.
///
/// RFC 7662 §2.2 defines `nbf` as the integer time before which the token MUST
/// NOT be accepted. A conforming authorization server already accounts for it
/// when it answers `active`, so a returned future `nbf` is a contradictory
/// response; Ferrum enforces it independently as defense in depth rather than
/// authenticating on the provider's `active` alone (issue #5523).
///
/// A malformed value is a broken dependency response, classified like malformed
/// expiry data ([`IntrospectionDecision::Unavailable`], 503). A well-formed
/// future value is an ordinary bearer rejection.
///
/// A JSON `null` is how a large family of authorization servers serializes an
/// optional member it did not set, so it is read as "no `nbf` in this response"
/// rather than as malformed data: an omitted `nbf` is fully supported, and
/// serializing that omission explicitly must not turn a provider that
/// authenticates today into a permanent 503. Every other present non-integer
/// shape is still a broken dependency response.
///
/// The comparison carries no clock leeway, matching this plugin's
/// long-standing `exp` handling; it has no skew knob, so operators keep the
/// authorization server and the gateway synchronized.
fn validated_introspection_not_before(
    claims: &Value,
) -> Result<Option<i64>, IntrospectionDecision> {
    validated_introspection_not_before_at(
        claims,
        crate::time_compat::UtcTimestamp::now().unix_timestamp(),
    )
}

fn validated_introspection_not_before_at(
    claims: &Value,
    now: i64,
) -> Result<Option<i64>, IntrospectionDecision> {
    let Some(value) = claims.get("nbf").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let not_before = value
        .as_i64()
        .or_else(|| value.as_u64()?.try_into().ok())
        .ok_or(IntrospectionDecision::Unavailable)?;
    if not_before > now {
        return Err(IntrospectionDecision::Unauthorized(
            NOT_YET_VALID_BODY.to_string(),
        ));
    }
    Ok(Some(not_before))
}

/// Resolve an introspection credential's authoritative validity once, at the
/// provider-response boundary. Relative `expires_in` is converted immediately
/// so cache hits and single-flight followers cannot slide the deadline.
///
/// A JSON `null` in `exp`, `active_until` or `expires_in` is read as an omitted
/// member, exactly as [`validated_introspection_not_before`] reads a null
/// `nbf` (issue #6611). Authorization servers that serialize unset optional
/// members as `null` would otherwise fail every authentication with a 503.
/// Every other present non-integer shape is still a broken dependency response.
fn validated_introspection_expiry(claims: &Value) -> Result<Option<i64>, IntrospectionDecision> {
    validated_introspection_expiry_at(
        claims,
        crate::time_compat::UtcTimestamp::now().unix_timestamp(),
    )
}

fn validated_introspection_expiry_at(
    claims: &Value,
    now: i64,
) -> Result<Option<i64>, IntrospectionDecision> {
    let mut deadline: Option<i64> = None;
    for field in ["exp", "active_until"] {
        let Some(value) = claims.get(field).filter(|value| !value.is_null()) else {
            continue;
        };
        let expiry = value
            .as_i64()
            .or_else(|| value.as_u64()?.try_into().ok())
            .ok_or(IntrospectionDecision::Unavailable)?;
        deadline = Some(deadline.map_or(expiry, |current| current.min(expiry)));
    }
    if let Some(value) = claims.get("expires_in").filter(|value| !value.is_null()) {
        let seconds = value
            .as_i64()
            .or_else(|| value.as_u64()?.try_into().ok())
            .filter(|seconds| *seconds > 0)
            .ok_or(IntrospectionDecision::Unavailable)?;
        let expiry = now
            .checked_add(seconds)
            .ok_or(IntrospectionDecision::Unavailable)?;
        deadline = Some(deadline.map_or(expiry, |current| current.min(expiry)));
    }
    if deadline.is_some_and(|expiry| expiry <= now) {
        return Err(IntrospectionDecision::Inactive);
    }
    Ok(deadline)
}

impl IntrospectionDecision {
    fn into_rejection(self) -> IntrospectionRejection {
        match self {
            Self::Inactive => IntrospectionRejection::bearer(
                401,
                r#"{"error":"Inactive token"}"#.to_string(),
                "invalid_token",
            ),
            Self::Unauthorized(body) => IntrospectionRejection::bearer(401, body, "invalid_token"),
            Self::Unavailable => IntrospectionRejection::plain(
                503,
                r#"{"error":"Token introspection unavailable"}"#.to_string(),
            ),
        }
    }
}

struct IntrospectionRejection {
    status_code: u16,
    body: String,
    bearer_error: Option<&'static str>,
}

impl IntrospectionRejection {
    fn plain(status_code: u16, body: String) -> Self {
        Self {
            status_code,
            body,
            bearer_error: None,
        }
    }

    fn bearer(status_code: u16, body: String, error: &'static str) -> Self {
        Self {
            status_code,
            body,
            bearer_error: Some(error),
        }
    }

    fn into_plugin_result(self) -> PluginResult {
        match self.bearer_error {
            Some(error) => reject_bearer(self.status_code, self.body, error),
            None => reject(self.status_code, self.body),
        }
    }
}

trait FormBodyExt {
    fn with_form_body(
        self,
        params: &[(String, String)],
    ) -> Result<reqwest::RequestBuilder, IntrospectionDecision>;
}

impl FormBodyExt for reqwest::RequestBuilder {
    fn with_form_body(
        self,
        params: &[(String, String)],
    ) -> Result<reqwest::RequestBuilder, IntrospectionDecision> {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in params {
            serializer.append_pair(key, value);
        }
        let body = serializer.finish();
        Ok(self
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body))
    }
}

#[async_trait]
impl super::Plugin for Oauth2Introspection {
    fn name(&self) -> &str {
        "oauth2_introspection"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    fn is_auth_plugin(&self) -> bool {
        true
    }

    fn authentication_challenge(&self) -> Option<&'static str> {
        Some("Bearer")
    }

    fn start_background_tasks(&self) -> Result<(), String> {
        let mut task_slot = self
            .discovery_tasks
            .lock()
            .map_err(|_| "oauth2_introspection: discovery task state lock poisoned".to_string())?;
        if task_slot.is_some() {
            return Ok(());
        }

        let discoveries: Vec<_> = self
            .providers
            .iter()
            .filter_map(|provider| {
                provider.discovery.as_ref().map(|discovery| DiscoveryTask {
                    endpoint_slot: Arc::clone(&provider.introspection_endpoint),
                    discovery_url: discovery.url.clone(),
                    redacted_discovery_url: discovery.redacted.clone(),
                    refresh_interval: provider.discovery_refresh_interval,
                    attempts_completed: Arc::clone(&provider.discovery_attempts_completed),
                })
            })
            .collect();
        if discoveries.is_empty() {
            *task_slot = Some(Vec::new());
            return Ok(());
        }

        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            "oauth2_introspection: live discovery startup requires a Tokio runtime".to_string()
        })?;
        let tasks = discoveries
            .into_iter()
            .map(|discovery| spawn_discovery_task(&runtime, self.http_client.clone(), discovery))
            .collect();
        *task_slot = Some(tasks);
        Ok(())
    }

    fn priority(&self) -> u16 {
        super::priority::OAUTH2_INTROSPECTION
    }

    fn supports_request_header_passthrough(&self) -> bool {
        !self.requires_decoded_query_params()
            && !self.modifies_request_headers()
            && !self
                .request_headers_to_redact()
                .iter()
                .any(|name| name.eq_ignore_ascii_case("host"))
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        if self.modifies_request_headers() {
            crate::plugins::PluginHooks::BEFORE_PROXY
        } else {
            crate::plugins::PluginHooks::NONE
        }
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        crate::plugins::HTTP_FAMILY_PROTOCOLS
    }

    async fn authenticate(
        &self,
        ctx: &mut RequestContext,
        consumer_index: &ConsumerIndex,
    ) -> PluginResult {
        self.authenticate_request(ctx, consumer_index).await
    }

    /// Mark every present query token location — in the decoded map or behind
    /// a `;` sub-parameter — for policy redaction. A provider that does not
    /// forward the original token also marks a `;` alias for removal here,
    /// before multi-auth can stop at another mechanism (GHSA-c259-vchc-3vgr).
    fn mark_query_credentials_for_redaction(&self, ctx: &mut RequestContext) {
        for provider in &self.providers {
            mark_provider_query_credential_locations(
                ctx,
                &provider.token_locations,
                provider.forward_original_token,
            );
        }
    }

    fn has_query_credential_locations(&self) -> bool {
        self.has_custom_query_token_locations
    }

    fn repeated_query_credential_rejection(&self, ctx: &RequestContext) -> Option<PluginResult> {
        // Header-only providers have no query name to repeat.
        if !self.has_custom_query_token_locations {
            return None;
        }
        crate::plugins::utils::token_extract::query_locations_are_repeated(
            ctx,
            self.providers
                .iter()
                .flat_map(|provider| provider.token_locations.iter()),
        )
        .then(|| {
            reject_bearer(
                401,
                AMBIGUOUS_QUERY_TOKEN_BODY.to_string(),
                "invalid_request",
            )
        })
    }

    fn request_headers_to_redact(&self) -> &[String] {
        &self.request_headers_to_redact
    }

    /// A provider that does not forward the original token strips every
    /// configured query occurrence of the accepted token (across providers)
    /// on success, and its own `;` aliases from the pre-authentication
    /// discovery hook, whichever mechanism wins.
    fn modifies_request_query(&self) -> bool {
        self.strips_query_tokens
    }

    fn modifies_request_headers(&self) -> bool {
        self.strip_authorization_on_success
            || self
                .providers
                .iter()
                .any(|provider| !provider.claim_headers.is_empty())
    }

    /// The owned claim destinations, plus the credential headers stripping
    /// may remove. An accepted token is stripped from every provider's header
    /// locations it appears in, so all of them count (issue #6022).
    fn modified_request_header_names(&self) -> Option<Vec<String>> {
        let mut names: Vec<String> = self
            .claim_header_destinations
            .names()
            .map(str::to_string)
            .collect();
        if self.strip_authorization_on_success {
            let locations = self
                .providers
                .iter()
                .flat_map(|provider| &provider.token_locations);
            push_stripped_credential_header_names(&mut names, locations);
        }
        Some(names)
    }

    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        if self.strip_authorization_on_success {
            let strip_authorization = ctx
                .metadata
                .remove(STRIP_AUTHORIZATION_METADATA_KEY)
                .is_some();
            let strip_headers: Vec<String> = ctx
                .metadata
                .keys()
                .filter_map(|key| key.strip_prefix(STRIP_HEADER_METADATA_PREFIX))
                .map(ToOwned::to_owned)
                .collect();
            if strip_authorization || !strip_headers.is_empty() {
                headers.retain(|name, _| {
                    let strip_current = (strip_authorization
                        && name.eq_ignore_ascii_case("authorization"))
                        || strip_headers.iter().any(|header| {
                            crate::proxy::headers::field_names_equivalent_for_backends(name, header)
                        });
                    !strip_current
                });
            }
            for header in strip_headers {
                ctx.metadata
                    .remove(&format!("{STRIP_HEADER_METADATA_PREFIX}{header}"));
            }
        }
        apply_claim_headers_from_context(ctx, headers, &self.claim_header_destinations);
        PluginResult::Continue
    }

    /// A trigger-skipped instance still strips its owned claim destinations,
    /// so a client copy is never forwarded as a gateway claim assertion.
    fn sanitize_owned_request_headers(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) {
        sanitize_claim_header_destinations(ctx, headers, &self.claim_header_destinations);
    }

    /// Every owned claim destination, for the route's request-trailer strip
    /// list: a trailer can never restate a gateway claim assertion.
    fn owned_request_assertion_header_names(&self) -> Vec<String> {
        let destinations = &self.claim_header_destinations;
        destinations.names().map(str::to_string).collect()
    }

    fn warmup_hostnames(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        for provider in &self.providers {
            hosts.extend(provider.warmup_hostnames.iter().cloned());
            let guard = provider.introspection_endpoint.load();
            if let Some(endpoint) = guard.as_ref().as_ref()
                && let Some(host) = hostname_from_url(&endpoint.url)
                && !hosts.iter().any(|known| known == &host)
            {
                hosts.push(host);
            }
        }
        hosts
    }

    fn requires_decoded_query_params(&self) -> bool {
        self.has_custom_query_token_locations
    }
}

fn apply_verify_outcome(
    ctx: &mut RequestContext,
    attempt: AuthenticationAttempt,
    outcome: VerifyOutcome,
    auth_method: &'static str,
) -> PluginResult {
    match commit_authentication_attempt(ctx, attempt, outcome, auth_method, true) {
        Ok(_) => PluginResult::Continue,
        Err(VerifyOutcome::Forbidden(body)) => reject(403, body),
        Err(VerifyOutcome::InvalidFormat(body)) => reject_bearer(401, body, "invalid_request"),
        Err(VerifyOutcome::Invalid(body))
        | Err(VerifyOutcome::ConsumerNotFound(body))
        | Err(VerifyOutcome::VerificationFailed(body)) => reject_bearer(401, body, "invalid_token"),
        Err(VerifyOutcome::Internal(body)) => reject(500, body),
        Err(VerifyOutcome::Success { .. }) | Err(VerifyOutcome::NotApplicable) => {
            PluginResult::Continue
        }
    }
}

/// Every key `client_auth` accepts. All seven are string-typed regardless of
/// the selected `method`.
const CLIENT_AUTH_STRING_FIELDS: [&str; 7] = [
    "method",
    "client_id",
    "client_secret",
    "private_key_pem",
    "private_key_jwt_alg",
    "private_key_jwt_kid",
    "client_assertion_audience",
];

fn parse_client_auth(
    config: &Map<String, Value>,
    provider_idx: usize,
    endpoint: Option<&ParsedEndpoint>,
) -> Result<ClientAuth, String> {
    let auth = match config.get("client_auth") {
        Some(value) => value.as_object().cloned().ok_or_else(|| {
            format!(
                "oauth2_introspection: `provider[{provider_idx}].client_auth` must be an object"
            )
        })?,
        None => Map::new(),
    };
    crate::util::unknown_keys::reject_unknown_keys(
        &auth,
        &format!("provider[{provider_idx}].client_auth"),
        &CLIENT_AUTH_STRING_FIELDS,
        &format!("oauth2_introspection: `provider[{provider_idx}].client_auth`: "),
    )?;
    // Every accepted `client_auth` key is a string, whether or not the selected
    // method reads it. Type-checking the whole object here — instead of only
    // the fields the chosen branch happens to consume — keeps admission equal
    // to the published schema, so `{"method": "none", "client_secret": 123}`
    // cannot pass config load while every schema validator rejects it.
    for field in CLIENT_AUTH_STRING_FIELDS {
        if auth.get(field).is_some_and(|value| !value.is_string()) {
            return Err(format!(
                "oauth2_introspection: `provider[{provider_idx}].client_auth.{field}` must be a string"
            ));
        }
    }
    let method = match auth.get("method") {
        Some(value) => value.as_str().ok_or_else(|| {
            format!(
                "oauth2_introspection: `provider[{provider_idx}].client_auth.method` must be a string"
            )
        })?,
        None => "client_secret_basic",
    }
    .trim();
    let client_id = match auth.get("client_id") {
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| {
                    format!(
                        "oauth2_introspection: `provider[{provider_idx}].client_auth.client_id` must be a string"
                    )
                })?
                .trim(),
        ),
        None => None,
    }
    .filter(|value| !value.is_empty())
    .map(ToOwned::to_owned);
    // Type-checked above; a present value must also be non-blank, whatever the
    // method, so admission matches the published `\S` schema pattern.
    let client_assertion_audience = match auth.get("client_assertion_audience") {
        Some(value) => {
            let trimmed = value.as_str().map(str::trim).unwrap_or_default();
            if trimmed.is_empty() {
                return Err(format!(
                    "oauth2_introspection: `provider[{provider_idx}].client_auth.client_assertion_audience` must not be empty"
                ));
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    // Credentialed methods transmit client credentials to the provider:
    // `client_secret_basic` puts Base64(client_id:client_secret) in the
    // Authorization header, `client_secret_post` puts `client_secret` in the
    // form body, and `private_key_jwt` puts a signed `client_assertion` (a
    // bearer credential the IdP accepts) in the form body. Reject configs that
    // would send any of these over plaintext to a non-loopback host. Loopback
    // `http://` is still permitted for local development, mirroring the
    // `method='none'` gate below.
    if matches!(
        method,
        "client_secret_basic" | "client_secret_post" | "private_key_jwt"
    ) && endpoint.is_some_and(is_insecure_credentialed_endpoint)
    {
        return Err(format!(
            "oauth2_introspection: `provider[{provider_idx}].client_auth.method`={method:?} requires an https introspection_endpoint/discovery_url (http is only allowed for a loopback IP-literal host)"
        ));
    }

    match method {
        "client_secret_basic" => {
        let client_id = client_id.ok_or_else(|| {
                format!(
                    "oauth2_introspection: `provider[{provider_idx}].client_auth.client_id` is required"
                )
            })?;
            let client_secret = required_client_secret(&auth, provider_idx)?;
            Ok(ClientAuth::Basic {
                authorization: oauth_basic_authorization_header(&client_id, &client_secret)?,
            })
        }
        "client_secret_post" => Ok(ClientAuth::Post {
            client_id: client_id.ok_or_else(|| {
                format!(
                    "oauth2_introspection: `provider[{provider_idx}].client_auth.client_id` is required"
                )
            })?,
            client_secret: SecretString(required_client_secret(&auth, provider_idx)?),
        }),
        "private_key_jwt" => {
        let client_id = client_id.ok_or_else(|| {
                format!(
                    "oauth2_introspection: `provider[{provider_idx}].client_auth.client_id` is required"
                )
            })?;
            let pem = required_auth_string(&auth, "private_key_pem", provider_idx)?;
            let alg = parse_private_key_alg(auth.get("private_key_jwt_alg"), provider_idx)?;
            let encoding_key = oauth_client_auth::decode_private_key(alg, &pem).map_err(|error| {
                let family = match error {
                    PrivateKeyDecodeError::InvalidRsaPem => "RSA",
                    PrivateKeyDecodeError::InvalidEcPem => "EC",
                    PrivateKeyDecodeError::InvalidEdDsaPem => "EdDSA",
                    PrivateKeyDecodeError::UnsupportedAlgorithm => {
                        return format!(
                            "oauth2_introspection: `provider[{provider_idx}].client_auth.private_key_jwt_alg` is unsupported"
                        );
                    }
                };
                format!(
                    "oauth2_introspection: `provider[{provider_idx}].client_auth.private_key_pem` is invalid {family} PEM"
                )
            })?;
            let kid = match auth.get("private_key_jwt_kid") {
                Some(value) => Some(value.as_str().ok_or_else(|| {
                    format!(
                        "oauth2_introspection: `provider[{provider_idx}].client_auth.private_key_jwt_kid` must be a string"
                    )
                })?),
                None => None,
            }
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned);
            // A PEM parse is not proof the key can sign with the selected
            // algorithm: a P-384 key decodes as a valid EC PEM under ES256 too,
            // and the mismatch only surfaces when the first request tries to
            // sign — every authentication attempt then returns
            // dependency-unavailable 503 without ever reaching the provider, on
            // a configuration `validate` reported as good (issue #5015). Sign
            // one throwaway assertion here: no I/O, no background task, no
            // provider call, and the result is a field-specific configuration
            // error instead of a permanently unusable runtime. The same probe
            // rejects an RSA key below the signing backend's minimum modulus.
            oauth_client_auth::probe_client_assertion_signing(&encoding_key, alg).map_err(|_| {
                format!(
                    "oauth2_introspection: `provider[{provider_idx}].client_auth.private_key_pem` cannot sign with private_key_jwt_alg=\"{alg:?}\" (key type, curve, or size mismatch)"
                )
            })?;
            Ok(ClientAuth::PrivateKeyJwt {
                client_id,
                encoding_key,
                alg,
                kid,
                audience: client_assertion_audience,
            })
        }
        "none" => {
            if endpoint.is_some_and(|endpoint| !is_local_introspection_host(&endpoint.hostname)) {
                return Err(format!(
                    "oauth2_introspection: `provider[{provider_idx}].client_auth.method`=`none` is only allowed for loopback IP-literal endpoints"
                ));
            }
            Ok(ClientAuth::None)
        }
        _ => Err(format!(
            "oauth2_introspection: `provider[{provider_idx}].client_auth.method` is unsupported"
        )),
    }
}

fn required_auth_string(
    auth: &Map<String, Value>,
    field: &str,
    provider_idx: usize,
) -> Result<String, String> {
    let value = auth.get(field).ok_or_else(|| {
        format!("oauth2_introspection: `provider[{provider_idx}].client_auth.{field}` is required")
    })?;
    let raw = value.as_str().ok_or_else(|| {
        format!(
            "oauth2_introspection: `provider[{provider_idx}].client_auth.{field}` must be a string"
        )
    })?;
    if raw.is_empty() {
        return Err(format!(
            "oauth2_introspection: `provider[{provider_idx}].client_auth.{field}` must not be empty"
        ));
    }
    Ok(raw.to_string())
}

/// `client_auth.client_secret`, refused when it holds a `${NAME}` placeholder.
/// Plugin config is never environment-expanded, so such a value would be sent
/// to the provider verbatim and every introspection call would fail with no
/// admission error pointing at the cause (issue #7275).
fn required_client_secret(
    auth: &Map<String, Value>,
    provider_idx: usize,
) -> Result<String, String> {
    let secret = required_auth_string(auth, "client_secret", provider_idx)?;
    if contains_unresolved_env_placeholder(&secret) {
        return Err(format!(
            "oauth2_introspection: `provider[{provider_idx}].client_auth.client_secret` contains \
             an unresolved `${{NAME}}` placeholder; plugin config values are literal"
        ));
    }
    Ok(secret)
}

fn oauth_basic_authorization_header(
    client_id: &str,
    client_secret: &str,
) -> Result<HeaderValue, String> {
    oauth_client_auth::basic_authorization_header(client_id, client_secret).map_err(|error| {
        match error {
            BasicCredentialsError::FormEncode => {
                "oauth2_introspection: failed to form-encode client credentials"
            }
            BasicCredentialsError::HeaderValue => {
                "oauth2_introspection: failed to encode client credentials"
            }
        }
        .to_string()
    })
}

fn parse_private_key_alg(value: Option<&Value>, provider_idx: usize) -> Result<Algorithm, String> {
    let algorithm = match value {
        Some(value) => value.as_str().ok_or_else(|| {
            format!(
                "oauth2_introspection: `provider[{provider_idx}].client_auth.private_key_jwt_alg` must be a string"
            )
        })?,
        None => "RS256",
    };
    oauth_client_auth::private_key_jwt_algorithm(algorithm).ok_or_else(|| {
        format!(
            "oauth2_introspection: `provider[{provider_idx}].client_auth.private_key_jwt_alg` is unsupported"
        )
    })
}

fn parse_token_locations(
    config: &Map<String, Value>,
    provider_idx: usize,
) -> Result<Vec<TokenLocation>, String> {
    let mut locations = Vec::new();
    if let Some(value) = config.get("from_headers") {
        let headers = value.as_array().ok_or_else(|| {
            format!(
                "oauth2_introspection: `provider[{provider_idx}].from_headers` must be an array"
            )
        })?;
        for (idx, header) in headers.iter().enumerate() {
            let object = header.as_object().ok_or_else(|| {
                format!(
                    "oauth2_introspection: `provider[{provider_idx}].from_headers[{idx}]` must be an object"
                )
            })?;
            crate::util::unknown_keys::reject_unknown_keys(
                object,
                &format!("provider[{provider_idx}].from_headers[{idx}]"),
                &["name", "prefix"],
                &format!("oauth2_introspection: `provider[{provider_idx}].from_headers[{idx}]`: "),
            )?;
            let raw_name = object.get("name").and_then(Value::as_str).ok_or_else(|| {
                format!(
                    "oauth2_introspection: `provider[{provider_idx}].from_headers[{idx}].name` is required"
                )
            })?;
            let name = raw_name.trim().to_ascii_lowercase();
            if name.is_empty() {
                return Err(format!(
                    "oauth2_introspection: `provider[{provider_idx}].from_headers[{idx}].name` must not be empty"
                ));
            }
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| {
                    format!(
                        "oauth2_introspection: `provider[{provider_idx}].from_headers[{idx}].name` is invalid: {e}"
                    )
                })?
                .as_str()
                .to_string();
            let prefix = match object.get("prefix") {
                Some(Value::String(raw)) if raw.is_empty() => None,
                Some(Value::String(raw)) => Some(raw.clone()),
                Some(Value::Null) | None => None,
                Some(_value) => {
                    return Err(format!(
                        "oauth2_introspection: `provider[{provider_idx}].from_headers[{idx}].prefix` must be a string"
                    ));
                }
            };
            locations.push(TokenLocation::Header(TokenHeaderLocation { name, prefix }));
        }
    }
    for param in parse_string_array(config, "from_params", provider_idx)? {
        locations.push(TokenLocation::QueryParam(param));
    }
    Ok(locations)
}

fn optional_claim_path(
    config: &Map<String, Value>,
    field: &str,
    default_value: &str,
    plugin: &str,
) -> Result<String, String> {
    match config.get(field) {
        Some(value) => parse_claim_path_value(field, value, plugin),
        None => Ok(default_value.to_string()),
    }
}

fn optional_top_level_bool(
    config: &Map<String, Value>,
    field: &str,
    plugin: &str,
) -> Result<Option<bool>, String> {
    config
        .get(field)
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| format!("{plugin}: `{field}` must be a boolean"))
        })
        .transpose()
}

fn ranged_top_level_usize(
    config: &Map<String, Value>,
    field: &str,
    default_value: u64,
    min: u64,
    max: u64,
) -> Result<usize, String> {
    let value = config
        .get(field)
        .map(|value| {
            value.as_u64().ok_or_else(|| {
                format!("oauth2_introspection: `{field}` must be an unsigned integer")
            })
        })
        .transpose()?
        .unwrap_or(default_value);
    if value < min || value > max {
        return Err(format!(
            "oauth2_introspection: `{field}` must be between {min} and {max}"
        ));
    }
    usize::try_from(value).map_err(|_| format!("oauth2_introspection: `{field}` is too large"))
}

fn optional_provider_claim_path(
    config: &Map<String, Value>,
    field: &str,
    provider_idx: usize,
) -> Result<Option<String>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    parse_claim_path_value(
        &format!("provider[{provider_idx}].{field}"),
        value,
        "oauth2_introspection",
    )
    .map(Some)
}

fn optional_non_empty_string(
    config: &Map<String, Value>,
    field: &str,
    provider_idx: usize,
) -> Result<Option<String>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let raw = value.as_str().ok_or_else(|| {
        format!(
            "oauth2_introspection: `provider[{provider_idx}].{field}` must be a string, got: {value:?}",
            value = value.to_string()
        )
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "oauth2_introspection: `provider[{provider_idx}].{field}` must not be empty"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn optional_provider_bool(
    config: &Map<String, Value>,
    field: &str,
    provider_idx: usize,
) -> Result<Option<bool>, String> {
    config
        .get(field)
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                format!(
                    "oauth2_introspection: `provider[{provider_idx}].{field}` must be a boolean"
                )
            })
        })
        .transpose()
}

fn optional_nullable_string(
    config: &Map<String, Value>,
    field: &str,
    provider_idx: usize,
) -> Result<Option<String>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let raw = value.as_str().ok_or_else(|| {
        format!("oauth2_introspection: `provider[{provider_idx}].{field}` must be a string or null")
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "oauth2_introspection: `provider[{provider_idx}].{field}` must not be empty"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_string_array(
    config: &Map<String, Value>,
    field: &str,
    provider_idx: usize,
) -> Result<Vec<String>, String> {
    let Some(value) = config.get(field) else {
        return Ok(Vec::new());
    };
    let arr = value.as_array().ok_or_else(|| {
        format!("oauth2_introspection: `provider[{provider_idx}].{field}` must be an array")
    })?;
    let mut values = Vec::with_capacity(arr.len());
    for (idx, entry) in arr.iter().enumerate() {
        let raw = entry.as_str().ok_or_else(|| {
            format!(
                "oauth2_introspection: `provider[{provider_idx}].{field}[{idx}]` must be a string"
            )
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!(
                "oauth2_introspection: `provider[{provider_idx}].{field}[{idx}]` must not be empty"
            ));
        }
        values.push(trimmed.to_string());
    }
    Ok(values)
}

fn ranged_provider_u64(
    config: &Map<String, Value>,
    field: &str,
    provider_idx: usize,
    default_value: u64,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    let value = config
        .get(field)
        .map(|value| {
            value.as_u64().ok_or_else(|| {
                format!(
                    "oauth2_introspection: `provider[{provider_idx}].{field}` must be an unsigned integer"
                )
            })
        })
        .transpose()?
        .unwrap_or(default_value);
    if value < min || value > max {
        return Err(format!(
            "oauth2_introspection: `provider[{provider_idx}].{field}` must be between {min} and {max}"
        ));
    }
    Ok(value)
}

fn ranged_provider_usize(
    config: &Map<String, Value>,
    field: &str,
    provider_idx: usize,
    default_value: usize,
    min: usize,
    max: usize,
) -> Result<usize, String> {
    let value = ranged_provider_u64(
        config,
        field,
        provider_idx,
        default_value as u64,
        min as u64,
        max as u64,
    )?;
    usize::try_from(value).map_err(|_| {
        format!("oauth2_introspection: `provider[{provider_idx}].{field}` is too large")
    })
}

struct ParsedEndpoint {
    url: String,
    hostname: String,
    scheme: String,
}

fn parse_url_field(
    config: &Map<String, Value>,
    field: &str,
    provider_idx: usize,
) -> Result<Option<ParsedEndpoint>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let raw = value.as_str().ok_or_else(|| {
        format!("oauth2_introspection: `provider[{provider_idx}].{field}` must be a URL string")
    })?;
    let url = raw.trim();
    if url.is_empty() {
        return Err(format!(
            "oauth2_introspection: `provider[{provider_idx}].{field}` must not be empty"
        ));
    }
    let parsed = Url::parse(url).map_err(|e| {
        format!("oauth2_introspection: `provider[{provider_idx}].{field}` is invalid: {e}")
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "oauth2_introspection: `provider[{provider_idx}].{field}` must use http or https, got: {scheme:?}"
            ));
        }
    }
    let hostname = hostname_from_parsed_url(&parsed).ok_or_else(|| {
        format!("oauth2_introspection: `provider[{provider_idx}].{field}` must include a hostname")
    })?;
    Ok(Some(ParsedEndpoint {
        url: url.to_string(),
        hostname,
        scheme: parsed.scheme().to_string(),
    }))
}

fn hostname_from_parsed_url(parsed: &Url) -> Option<String> {
    Some(match parsed.host()? {
        Host::Domain(hostname) => hostname.to_string(),
        Host::Ipv4(address) => address.to_string(),
        Host::Ipv6(address) => address.to_string(),
    })
}

fn hostname_from_url(url: &str) -> Option<String> {
    Url::parse(url)
        .ok()
        .and_then(|parsed| hostname_from_parsed_url(&parsed))
}

/// `true` only for a loopback IP literal (`127.0.0.0/8`, `::1`). `hostname` is
/// the parsed URL host, so an IP literal is already normalized. A name —
/// `localhost` included — never qualifies: DNS overrides and the resolver
/// decide where a name connects, so it does not prove the client credential
/// stays on this machine (the #6659 rule for credentialed cleartext endpoints).
fn is_local_introspection_host(hostname: &str) -> bool {
    super::utils::socket_host::is_loopback_ip_literal_host(hostname)
}

/// True when the endpoint would transmit client credentials over plaintext to a
/// non-loopback host (`http://` scheme + remote host). Loopback `http://` is
/// permitted for local development, mirroring the `client_auth.method='none'`
/// gate. The scheme comparison is case-insensitive because `url` lowercases
/// schemes on parse, but we stay defensive.
fn is_insecure_credentialed_endpoint(endpoint: &ParsedEndpoint) -> bool {
    endpoint.scheme.eq_ignore_ascii_case("http") && !is_local_introspection_host(&endpoint.hostname)
}

fn audience_matches(claims: &Value, audiences: &[String]) -> bool {
    if audiences.is_empty() {
        return true;
    }
    match claims.get("aud") {
        Some(Value::String(aud)) => audiences.iter().any(|expected| expected == aud),
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(Value::as_str)
            .any(|aud| audiences.iter().any(|expected| expected.as_str() == aud)),
        _ => false,
    }
}

/// Classify an active response's RFC 7800 `cnf` confirmation.
///
/// An omitted or JSON-`null` `cnf` is an ordinary bearer token: a null is how
/// many authorization servers serialize an unset optional member, and a token
/// actually bound to a key or certificate carries an object. With
/// `accept_mtls_bound_tokens`, a confirmation consisting of exactly one
/// non-empty `x5t#S256` string returns that RFC 8705 certificate thumbprint for
/// per-request verification. Every other confirmation (DPoP `jkt`, `jwk`,
/// additional or unknown members, a malformed shape) stays fail-closed: this
/// plugin cannot prove possession for it, and ignoring one member of a
/// multi-member confirmation would accept a token whose other constraint was
/// never checked.
fn certificate_binding(
    claims: &Value,
    accept_mtls_bound_tokens: bool,
) -> Result<Option<Box<str>>, IntrospectionDecision> {
    let Some(confirmation) = claims.get("cnf").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    if accept_mtls_bound_tokens
        && let Some(members) = confirmation.as_object()
        && members.len() == 1
        && let Some(Value::String(thumbprint)) = members.get(CERTIFICATE_THUMBPRINT_CONFIRMATION)
        && !thumbprint.is_empty()
    {
        return Ok(Some(Box::from(thumbprint.as_str())));
    }
    Err(IntrospectionDecision::Unauthorized(
        SENDER_CONSTRAINED_UNSUPPORTED_BODY.to_string(),
    ))
}

/// Whether the request's frontend client certificate has the bound RFC 8705
/// `x5t#S256` thumbprint (base64url SHA-256 of the DER certificate). A request
/// without a verified client certificate never matches.
fn client_certificate_matches(ctx: &RequestContext, expected_thumbprint: &str) -> bool {
    ctx.tls_client_cert_der.as_ref().is_some_and(|der| {
        let actual = sha256_base64url_no_pad(der.as_slice());
        constant_time_eq(actual.as_bytes(), expected_thumbprint.as_bytes())
    })
}

fn stage_credential_source_stripping(
    attempt: &mut AuthenticationAttempt,
    provider: &IntrospectionProvider,
    source: CredentialSource,
) {
    match source {
        CredentialSource::Authorization => stage_authorization_stripping(attempt),
        CredentialSource::ProviderLocation(location_idx) => {
            let Some(location) = provider.token_locations.get(location_idx) else {
                warn!(
                    plugin = "oauth2_introspection",
                    location_idx, "accepted token source no longer exists"
                );
                return;
            };
            stage_token_location_stripping(attempt, location);
        }
    }
}

fn authorization_bearer_matches(ctx: &RequestContext, expected_token: &str) -> bool {
    ctx.headers
        .get("authorization")
        .and_then(|value| strip_auth_scheme(value, "Bearer"))
        .is_some_and(|token| token == expected_token)
}

fn token_location_matches(
    location: &TokenLocation,
    ctx: &RequestContext,
    expected_token: &str,
) -> bool {
    if is_authorization_bearer_location(location) {
        return authorization_bearer_matches(ctx, expected_token);
    }
    match location {
        TokenLocation::Header(header) => ctx.headers.get(&header.name).is_some_and(|value| {
            let token = match header.prefix.as_deref() {
                Some(prefix) => value.strip_prefix(prefix),
                None => Some(value.as_str()),
            };
            token == Some(expected_token)
        }),
        TokenLocation::QueryParam(name) => ctx
            .query_params
            .get(name)
            .is_some_and(|token| token == expected_token),
    }
}

fn stage_authorization_stripping(attempt: &mut AuthenticationAttempt) {
    attempt.stage_stripping_metadata(STRIP_AUTHORIZATION_METADATA_KEY.to_string());
}

fn stage_token_location_stripping(attempt: &mut AuthenticationAttempt, location: &TokenLocation) {
    match location {
        TokenLocation::Header(header) => {
            attempt
                .stage_stripping_metadata(format!("{STRIP_HEADER_METADATA_PREFIX}{}", header.name));
        }
        TokenLocation::QueryParam(name) => {
            attempt.stage_query_param_strip(
                format!("{STRIP_QUERY_PARAM_METADATA_PREFIX}{name}"),
                name.clone(),
            );
        }
    }
}

fn reject(status_code: u16, body: String) -> PluginResult {
    PluginResult::Reject {
        status_code,
        body,
        headers: HashMap::new(),
    }
}

fn reject_bearer(status_code: u16, body: String, error: &'static str) -> PluginResult {
    let mut headers = HashMap::new();
    headers.insert(
        "www-authenticate".to_string(),
        format!(r#"Bearer error="{error}""#),
    );
    PluginResult::Reject {
        status_code,
        body,
        headers,
    }
}

/// One provider's discovery worker inputs.
struct DiscoveryTask {
    endpoint_slot: Arc<ArcSwap<Option<ResolvedEndpoint>>>,
    discovery_url: String,
    redacted_discovery_url: String,
    refresh_interval: Duration,
    attempts_completed: Arc<AtomicU64>,
}

/// Resolve, then keep refreshing, one provider's introspection endpoint.
///
/// The first resolution retries with capped exponential backoff until it
/// succeeds. After that the discovery document is re-fetched every
/// `refresh_interval`, so an endpoint the authorization server moves is picked
/// up without a reload. A failed refresh keeps serving the last known endpoint
/// (it was validated against the same discovery origin) and retries with the
/// same backoff; a successful refresh publishes a changed endpoint atomically,
/// so an in-flight lookup sees either the old or the new endpoint.
fn spawn_discovery_task(
    runtime: &tokio::runtime::Handle,
    http_client: PluginHttpClient,
    task: DiscoveryTask,
) -> tokio::task::JoinHandle<()> {
    runtime.spawn(async move {
        const INITIAL_BACKOFF_SECS: u64 = 2;
        const MAX_BACKOFF_SECS: u64 = 300;
        let DiscoveryTask {
            endpoint_slot,
            discovery_url,
            redacted_discovery_url,
            refresh_interval,
            attempts_completed,
        } = task;
        let mut failures: u32 = 0;
        loop {
            match discover_introspection_endpoint(
                &http_client,
                &discovery_url,
                &redacted_discovery_url,
            )
            .await
            {
                Ok(endpoint) => {
                    failures = 0;
                    let changed = match endpoint_slot.load().as_ref().as_ref() {
                        Some(current) => current.url != endpoint,
                        None => true,
                    };
                    if changed {
                        info!(
                            plugin = "oauth2_introspection",
                            "OIDC discovery resolved introspection endpoint"
                        );
                        endpoint_slot.store(Arc::new(Some(ResolvedEndpoint::new(endpoint))));
                    } else {
                        debug!(
                            plugin = "oauth2_introspection",
                            "OIDC discovery refresh kept the introspection endpoint"
                        );
                    }
                    attempts_completed.fetch_add(1, Ordering::Release);
                    tokio::time::sleep(refresh_interval).await;
                }
                Err(error) => {
                    let retained_last_known_endpoint = endpoint_slot.load().is_some();
                    warn!(
                        plugin = "oauth2_introspection",
                        error = %error,
                        retained_last_known_endpoint,
                        "OIDC discovery failed"
                    );
                    attempts_completed.fetch_add(1, Ordering::Release);
                    failures = failures.saturating_add(1);
                    let backoff = Duration::from_secs(
                        INITIAL_BACKOFF_SECS
                            .saturating_mul(1u64 << (failures - 1).min(7))
                            .min(MAX_BACKOFF_SECS),
                    );
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    })
}

/// Resolve `introspection_endpoint` from an OIDC discovery document.
///
/// Every error this returns is surfaced by the retry worker's `warn!`, so none
/// of them may carry the discovery URL: a `reqwest::Error` prints the complete
/// request URL through `Display`, and `discovery_url` accepts a path and query
/// an operator may have put a credential in. `execute_redacted` sanitizes the
/// transport error to an error class plus `redacted_discovery_url`, and
/// `BoundedReadError`'s own `Display` renders only the error class
/// (GHSA-4ghp-v85j-5hvq).
async fn discover_introspection_endpoint(
    http_client: &PluginHttpClient,
    discovery_url: &str,
    redacted_discovery_url: &str,
) -> Result<String, String> {
    let client = http_client.get().map_err(|_| {
        format!(
            "discovery request failed: {} calling {redacted_discovery_url}",
            crate::retry::ErrorClass::ConnectionPoolError
        )
    })?;
    let response = http_client
        .execute_redacted(
            client.get(discovery_url),
            "oauth2_introspection_discovery",
            redacted_discovery_url,
        )
        .await
        .map_err(|e| format!("discovery request failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("discovery returned HTTP {}", response.status()));
    }
    let bytes = read_response_body_bounded(response, MAX_DISCOVERY_RESPONSE_BYTES)
        .await
        .map_err(|e| format!("discovery response body read failed: {e}"))?;
    let body: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("discovery parse failed: {e}"))?;
    let endpoint = body
        .get("introspection_endpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| "discovery document missing introspection_endpoint".to_string())?;
    validate_discovered_endpoint(discovery_url, endpoint, "introspection_endpoint")
}

fn validate_discovered_endpoint(
    discovery_url: &str,
    endpoint: &str,
    field: &str,
) -> Result<String, String> {
    let discovery = Url::parse(discovery_url)
        .map_err(|e| format!("discovery_url should already be valid: {e}"))?;
    let parsed = Url::parse(endpoint).map_err(|e| format!("discovery {field} is invalid: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "discovery {field} must use http or https, got: {scheme:?}"
            ));
        }
    }
    let discovery_host = hostname_from_parsed_url(&discovery)
        .ok_or_else(|| "discovery_url must include a hostname".to_string())?;
    let endpoint_host = hostname_from_parsed_url(&parsed)
        .ok_or_else(|| format!("discovery {field} must include a hostname"))?;
    // A non-loopback discovered endpoint must be https: client credentials may
    // be sent to it, and an https discovery document advertising a plaintext
    // introspection endpoint would otherwise downgrade the credential exchange
    // to cleartext. Loopback http stays allowed for local development, mirroring
    // the config-load gate in `parse_client_auth`.
    if parsed.scheme().eq_ignore_ascii_case("http") && !is_local_introspection_host(&endpoint_host)
    {
        return Err(format!(
            "discovery {field} must use https for non-loopback hosts"
        ));
    }
    if !endpoint_host.eq_ignore_ascii_case(&discovery_host) {
        return Err(format!(
            "discovery {field} host must match discovery_url host"
        ));
    }
    if !parsed.scheme().eq_ignore_ascii_case(discovery.scheme())
        || parsed.port_or_known_default() != discovery.port_or_known_default()
    {
        return Err(format!(
            "discovery {field} origin must match discovery_url origin"
        ));
    }
    Ok(endpoint.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn introspection_expiry_uses_earliest_authoritative_bound_once() {
        let claims = json!({
            "exp": 1_300,
            "active_until": 1_200,
            "expires_in": 50
        });
        match validated_introspection_expiry_at(&claims, 1_000) {
            Ok(expiry) => assert_eq!(expiry, Some(1_050)),
            Err(_) => panic!("valid authoritative expiry claims must be accepted"),
        }
    }

    #[test]
    fn introspection_expiry_reads_null_members_as_omitted() {
        for claims in [
            json!({"exp": null}),
            json!({"active_until": null}),
            json!({"expires_in": null}),
            json!({"exp": null, "active_until": null, "expires_in": null}),
        ] {
            assert!(
                matches!(validated_introspection_expiry_at(&claims, 1_000), Ok(None)),
                "null expiry members must read as omitted: {claims}"
            );
        }
        // A null member never hides a sibling bound.
        assert!(matches!(
            validated_introspection_expiry_at(
                &json!({"exp": null, "active_until": 1_200, "expires_in": null}),
                1_000
            ),
            Ok(Some(1_200))
        ));
        assert!(matches!(
            validated_introspection_expiry_at(&json!({"exp": 900, "active_until": null}), 1_000),
            Err(IntrospectionDecision::Inactive)
        ));
    }

    #[test]
    fn introspection_expiry_rejects_exact_boundary_and_malformed_values() {
        assert!(matches!(
            validated_introspection_expiry_at(&json!({"exp": 1_000}), 1_000),
            Err(IntrospectionDecision::Inactive)
        ));
        assert!(matches!(
            validated_introspection_expiry_at(&json!({"expires_in": "secret"}), 1_000),
            Err(IntrospectionDecision::Unavailable)
        ));
    }

    #[test]
    fn local_introspection_host_accepts_loopback_ip_literals_only() {
        assert!(!is_local_introspection_host("localhost"));
        assert!(!is_local_introspection_host("api.localhost"));
        assert!(is_local_introspection_host("127.42.0.9"));
        assert!(is_local_introspection_host("::1"));
        assert!(!is_local_introspection_host("idp.local"));
        assert!(!is_local_introspection_host("auth.example.com"));
    }

    #[test]
    fn discovered_introspection_endpoint_must_match_discovery_host() {
        assert!(
            validate_discovered_endpoint(
                "https://issuer.example.com/.well-known/openid-configuration",
                "https://issuer.example.com/introspect",
                "introspection_endpoint",
            )
            .is_ok()
        );
        assert!(
            validate_discovered_endpoint(
                "https://issuer.example.com/.well-known/openid-configuration",
                "https://evil.example.com/introspect",
                "introspection_endpoint",
            )
            .is_err()
        );
        assert!(
            validate_discovered_endpoint(
                "https://issuer.example.com/.well-known/openid-configuration",
                "file:///etc/passwd",
                "introspection_endpoint",
            )
            .is_err()
        );
    }

    #[test]
    fn private_key_jwt_accepts_eddsa_alg_name() {
        assert_eq!(
            parse_private_key_alg(Some(&Value::String("EdDSA".to_string())), 0).unwrap(),
            Algorithm::EdDSA
        );
    }

    #[test]
    fn oauth_basic_header_is_form_encoded_and_sensitive() {
        let header = oauth_basic_authorization_header("client:id", "s%cret").unwrap();
        assert_eq!(header.as_bytes(), b"Basic Y2xpZW50JTNBaWQ6cyUyNWNyZXQ=");
        assert!(header.is_sensitive());
    }

    #[test]
    fn discovery_downgrade_to_http_remote_endpoint_is_rejected() {
        // An https discovery document must not be allowed to downgrade the
        // credential exchange to a plaintext non-loopback introspection
        // endpoint (finding #34 bypass via discovery).
        assert!(
            validate_discovered_endpoint(
                "https://issuer.example.com/.well-known/openid-configuration",
                "http://issuer.example.com/introspect",
                "introspection_endpoint",
            )
            .is_err()
        );
        // Loopback http remains acceptable for local development.
        assert!(
            validate_discovered_endpoint(
                "http://127.0.0.1:9000/.well-known/openid-configuration",
                "http://127.0.0.1:9000/introspect",
                "introspection_endpoint",
            )
            .is_ok()
        );
    }

    #[test]
    fn discovered_endpoint_requires_exact_effective_origin() {
        assert!(
            validate_discovered_endpoint(
                "https://issuer.example.com/.well-known/openid-configuration",
                "https://issuer.example.com:443/introspect",
                "introspection_endpoint",
            )
            .is_ok()
        );
        assert!(
            validate_discovered_endpoint(
                "https://issuer.example.com/.well-known/openid-configuration",
                "https://issuer.example.com:8443/introspect",
                "introspection_endpoint",
            )
            .is_err()
        );
        assert!(
            validate_discovered_endpoint(
                "https://[2001:db8::1]:443/.well-known/openid-configuration",
                "https://[2001:db8::1]/introspect",
                "introspection_endpoint",
            )
            .is_ok()
        );
        assert!(
            validate_discovered_endpoint(
                "https://[2001:db8::1]:443/.well-known/openid-configuration",
                "https://[2001:db8::1]:9443/introspect",
                "introspection_endpoint",
            )
            .is_err()
        );
    }
}
