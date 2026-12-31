//! AI Federation Plugin
//!
//! Universal AI gateway that translates OpenAI Chat Completions format to any
//! of the supported AI providers and normalizes responses back to OpenAI format.
//!
//! Uses the "terminate and respond" pattern: runs from the final HTTP request
//! body hook after request transforms, makes its own HTTP call to the matched
//! AI provider through the shared plugin client, and returns
//! `PluginResult::RejectBinary` with the normalized response. The normal proxy
//! dispatch is skipped entirely. Native gRPC is deliberately outside this
//! OpenAI Chat Completions JSON contract.
//!
//! ## Streaming Chat Completions (issue #3298)
//!
//! `"stream": true` is served by a SECOND execution path that never buffers the
//! generation. Enabling the root `streaming` block makes `before_proxy` claim a
//! streaming request, commit exactly one provider, rewrite the routing decision
//! through `RequestContext.route_override_*`, and let the ordinary proxy
//! dispatch relay the provider's SSE incrementally. Time to first token,
//! cancellation, byte budgets, and shutdown accounting therefore come from the
//! shared streaming response machinery rather than a plugin-private relay.
//!
//! **The commit boundary is fail-closed.** Provider fallback happens only inside
//! `before_proxy`, before any downstream-visible byte exists: an open circuit, an
//! ineligible provider, or an unusable endpoint moves to the next matching
//! provider. Once the claim is written the provider, credential, destination,
//! backend TLS, DNS decision, and backend-visible query are committed exactly
//! once. After that:
//!
//! * a non-2xx provider response still has a real status and is relayed as the
//!   provider's own error envelope — no second provider is tried;
//! * a failure once body bytes are committed can only TRUNCATE. For a fault the
//!   SSE contract guard finds, it emits one gateway-authored terminal `error`
//!   event and ends the body. A second provider is never spliced into the same logical stream.
//!
//! **Eligibility is narrow by construction.** A provider may serve a stream only
//! when its NATIVE streaming wire format already is the OpenAI Chat Completions
//! SSE contract (`openai`, `mistral`, `xai`, `deepseek`, `meta_llama`,
//! `hugging_face`, `azure_openai`) and its credential is a static request header.
//! Providers with a provider-native event representation (`anthropic`,
//! `google_gemini`, `google_vertex`, `aws_bedrock`, `cohere`) and providers
//! authenticating with AWS SigV4 or refreshed Google OAuth2 are fail-closed with
//! a field-specific `501`: SigV4 signs the exact final body that only exists
//! after the claim, and OAuth2 has no per-attempt refresh boundary here. Use
//! `ai_stream_router` for Anthropic/Gemini streaming translation.
//!
//! **Bounds.** The streaming path retains at most one partial SSE event per
//! response — or, once the provider frames its completion, the single terminal
//! event alone — capped by `streaming.max_event_bytes`; it creates no queues, no
//! channels, and no detached tasks of its own. Oversized events, data after the
//! terminal marker, a duplicated terminal marker, a truncated stream, a
//! content-coded stream, and a non-event-stream 2xx all fail closed with
//! fixed-cardinality reasons that never echo a provider byte.
//!
//! **The terminal marker is held until upstream EOF.** Ordinary events stream
//! out as soon as they are complete, so time to first token is unchanged, but
//! `data: [DONE]` is retained until the provider's body actually ends. A client
//! following the OpenAI contract may stop reading at `[DONE]`, so releasing it
//! before EOF would let a client accept a successful completion and never see a
//! post-terminal violation reported afterwards. Any provider byte after that
//! retained marker fails the stream closed and the marker is dropped: the client
//! receives the gateway-authored `error` event and no completion marker.
//!
//! Enabling `streaming` makes this plugin declare a backend-boundary header
//! policy and request header/destination mutation, so it can no longer be
//! composed with `request_deduplication` or `response_caching` on the same
//! proxy — a before-proxy fingerprint cannot witness the final provider
//! boundary. Non-streaming federation behavior is unchanged when the block is
//! absent.
//!
//! ## Supported Providers
//!
//! **OpenAI-compatible** (send OpenAI format directly, auth differs):
//! - OpenAI, Mistral, xAI (Grok), DeepSeek, Meta Llama, Hugging Face, Azure OpenAI
//!
//! **Requires request translation**:
//! - Anthropic (Messages API), Google Gemini, Google Vertex AI, AWS Bedrock (Converse API), Cohere v2
//!
//! ## Cross-Plugin Synergy
//!
//! Works with the full AI plugin chain on the same proxy:
//! ```text
//! ai_prompt_shield (2925) → ai_request_guard (2975) → ai_prompt_compressor (4055) → ai_federation (4060)
//!                                                        ↓ writes token metadata
//! ai_rate_limiter after_proxy (applies_after_proxy_on_reject=true)
//!                                                        ↓
//! logging plugins see all metadata
//! ```
//!
//! Successful synthetic responses pass through response-side guardrail hooks
//! before the client receives them. This plugin also writes token metadata
//! directly into `ctx.metadata` using the same keys as `ai_token_metrics`, so
//! federation token accounting works even though normal backend dispatch is
//! skipped.

use crate::plugins::utils::log_sampling::warn_sampled;

use crate::time_compat::UtcTimestamp;
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bytes::Bytes;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, info, warn};
use url::{Host, Url};

use super::ai_stream_router::{
    AiStreamRouterClaim, ExternalProviderClaimParts, mint_external_provider_claim,
    next_provider_claim_owner_id, remove_header_ci, strip_client_credentials,
    strip_gateway_identity_assertions,
};
use super::utils::ai_model_glob::{
    MAX_MODEL_PATTERN_BYTES, MAX_MODEL_PATTERNS_PER_PROVIDER, is_valid_model_pattern,
    matches_model_glob,
};
use super::utils::ai_translation::{
    self, ControlRefusal, MAX_TOOL_CALL_ID_BYTES, ToolCallIdError, present_tool_calls,
    read_tool_call_id, refuse_untranslatable_controls, screen_gemini_strict_schema_document,
    valid_tool_call_id, valid_tool_name,
};
use super::utils::ambient_cloud_credentials::{
    ALLOW_CUSTOM_ENDPOINT_WITH_AMBIENT_CREDENTIALS, AmbientAwsEndpointScope, AwsCredentialSources,
    AwsService, aws_partition_dns_suffix,
};
use super::utils::aws_sigv4;
use super::utils::body_transform::{is_event_stream_content_type, is_json_content_type};
use super::utils::byte_budget::BoundedJsonWriter;
use super::utils::json_member_case::request_case_conflict;
use super::utils::openai_error::openai_error_body;
use super::utils::plugin_secret_env::resolve_plugin_secret_env;
use super::utils::response_body::{BoundedReadError, read_response_body_bounded};
use super::{
    AiUsageExport, EXTERNAL_OPERATION_COMPLETED_METADATA_KEY, Plugin, PluginHttpClient,
    PluginResult, RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY, RequestContext, ResponseStreamAction,
    ResponseStreamInspector, ResponseStreamInspectorStage, SUPPRESS_CONSUMER_IDENTITY_HEADERS_KEY,
};
use crate::config::types::{BackendScheme, BackendTlsConfig};

const DEFAULT_MAX_PROVIDER_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PROVIDER_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_TRANSLATED_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_OAUTH_RESPONSE_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 64;
const MAX_CONCURRENT_REQUESTS: usize = 4096;
const MAX_STOP_SEQUENCES: usize = 4;
/// Anthropic `max_tokens` forwarded when the OpenAI request sets neither
/// `max_tokens` nor `max_completion_tokens`. Anthropic requires an output bound;
/// the other translated providers apply their own model default.
const ANTHROPIC_DEFAULT_MAX_TOKENS: u64 = 4096;
const MAX_STOP_SEQUENCE_CHARS: usize = 1024;
const MAX_MODEL_IDENTIFIER_BYTES: usize = 256;
const MAX_PROVIDERS: usize = 128;
/// Upper bound on a provider's weighted-selection `weight`.
const MAX_PROVIDER_WEIGHT: u32 = 1000;
const MAX_MODEL_MAPPINGS_PER_PROVIDER: usize = 1024;
const MAX_FORWARDED_PROVIDER_HEADERS: usize = 32;
const MAX_FORWARDED_PROVIDER_HEADER_VALUE_BYTES: usize = 1024;

// --- Streaming (issue #3298) -----------------------------------------------

/// Azure OpenAI `api-version` used when a provider does not set one.
const DEFAULT_AZURE_API_VERSION: &str = "2024-06-01";

/// Default ceiling for one buffered SSE event on the streaming path.
const DEFAULT_MAX_STREAM_EVENT_BYTES: usize = 256 * 1024;
/// Hard upper bound an operator may configure for one SSE event.
const MAX_STREAM_EVENT_BYTES: usize = 1024 * 1024;
/// Hard lower bound: below this a legitimate tool-call delta cannot fit.
const MIN_STREAM_EVENT_BYTES: usize = 4 * 1024;
/// Upper bound an operator may configure for the streaming whole-exchange
/// budget (24 hours). `0` means no gateway-imposed bound at all.
const MAX_STREAM_READ_TIMEOUT_SECONDS: u64 = 86_400;
/// Ceiling on a provider's `connect_timeout_seconds` / `read_timeout_seconds`.
const MAX_PROVIDER_TIMEOUT_SECONDS: u64 = 86_400;
/// Retained-state ceiling for one claimed stream is exactly one event — either
/// the partial event being assembled or the held terminal marker, never both —
/// so the whole streaming path costs O(max_event_bytes) regardless of how long
/// the provider streams. Asserted here so a later edit cannot quietly widen it.
const _: () = assert!(MAX_STREAM_EVENT_BYTES <= 4 * 1024 * 1024);

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Supported AI provider types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderType {
    OpenAi,
    Anthropic,
    GoogleGemini,
    GoogleVertex,
    AzureOpenAi,
    AwsBedrock,
    Mistral,
    Cohere,
    Xai,
    DeepSeek,
    MetaLlama,
    HuggingFace,
}

impl ProviderType {
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "openai" => Ok(Self::OpenAi),
            "anthropic" => Ok(Self::Anthropic),
            "google_gemini" => Ok(Self::GoogleGemini),
            "google_vertex" => Ok(Self::GoogleVertex),
            "azure_openai" => Ok(Self::AzureOpenAi),
            "aws_bedrock" => Ok(Self::AwsBedrock),
            "mistral" => Ok(Self::Mistral),
            "cohere" => Ok(Self::Cohere),
            "xai" => Ok(Self::Xai),
            "deepseek" => Ok(Self::DeepSeek),
            "meta_llama" => Ok(Self::MetaLlama),
            "hugging_face" => Ok(Self::HuggingFace),
            _ => Err("ai_federation: unknown `provider_type`".to_string()),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::GoogleGemini => "google_gemini",
            Self::GoogleVertex => "google_vertex",
            Self::AzureOpenAi => "azure_openai",
            Self::AwsBedrock => "aws_bedrock",
            Self::Mistral => "mistral",
            Self::Cohere => "cohere",
            Self::Xai => "xai",
            Self::DeepSeek => "deepseek",
            Self::MetaLlama => "meta_llama",
            Self::HuggingFace => "hugging_face",
        }
    }

    /// Whether this provider uses the OpenAI request/response format natively.
    fn is_openai_compatible(self) -> bool {
        matches!(
            self,
            Self::OpenAi
                | Self::Mistral
                | Self::Xai
                | Self::DeepSeek
                | Self::MetaLlama
                | Self::HuggingFace
                | Self::AzureOpenAi
        )
    }
}

/// Authentication method for a provider.
#[derive(Clone)]
enum AuthMethod {
    /// `Authorization: Bearer {api_key}`
    BearerToken { api_key: String },
    /// Custom header (e.g., `x-api-key` for Anthropic, `api-key` for Azure)
    CustomHeader {
        header_name: String,
        api_key: String,
    },
    /// AWS SigV4 request signing
    AwsSigV4 { config: aws_sigv4::AwsSigV4Config },
    /// Google OAuth2 via service account JWT
    GoogleOAuth2 { cache: Arc<OAuth2Cache> },
}

/// How ai_federation handles OpenAI content parts that are not plain text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MultimodalMode {
    /// Reject matched requests with non-text content parts before dispatch.
    Reject,
    /// Translate non-text parts into provider-native request shapes when this
    /// plugin has an explicit preservation mapping.
    Translate,
    /// Drop non-text parts intentionally, send only text, and record metadata
    /// so downstream logs make the omission visible.
    TextOnlyWithWarning,
}

impl MultimodalMode {
    fn from_str(s: &str, provider_name: &str) -> Result<Self, String> {
        match s {
            "reject" => Ok(Self::Reject),
            "translate" => Ok(Self::Translate),
            "text_only_with_warning" => Ok(Self::TextOnlyWithWarning),
            other => Err(format!(
                "ai_federation: provider {provider_name:?} unknown `multimodal_mode` {other:?} (expected `reject`, `translate`, or `text_only_with_warning`)"
            )),
        }
    }

    fn default_for_provider(provider_type: ProviderType) -> Self {
        if provider_type.is_openai_compatible() || provider_type == ProviderType::Cohere {
            Self::Translate
        } else {
            Self::Reject
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::Translate => "translate",
            Self::TextOnlyWithWarning => "text_only_with_warning",
        }
    }
}

/// Cached OAuth2 access token with expiry.
#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires_at: std::time::Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthFailureImpact {
    /// Local configuration, key parsing, or signing failed before any
    /// provider-owned dependency was contacted.
    CircuitNeutral,
    /// The provider's OAuth dependency could not supply a usable token.
    ProviderUnavailable,
}

struct AuthFailure {
    impact: AuthFailureImpact,
    message: String,
}

impl AuthFailure {
    fn local(message: String) -> Self {
        Self {
            impact: AuthFailureImpact::CircuitNeutral,
            message,
        }
    }

    fn provider_unavailable(message: String) -> Self {
        Self {
            impact: AuthFailureImpact::ProviderUnavailable,
            message,
        }
    }
}

/// Thread-safe OAuth2 token cache for Google Vertex AI.
struct OAuth2Cache {
    cache: ArcSwapOption<CachedToken>,
    refresh_lock: Mutex<()>,
    client_email: String,
    private_key_pem: String,
    token_uri: String,
}

impl OAuth2Cache {
    fn new(service_account_json: String) -> Result<Self, String> {
        let service_account: Value = serde_json::from_str(&service_account_json).map_err(|_| {
            "ai_federation: invalid `google_service_account_json`: invalid JSON".to_string()
        })?;
        let client_email = service_account["client_email"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or("ai_federation: service account JSON missing `client_email`")?
            .to_string();
        let private_key_pem = service_account["private_key"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or("ai_federation: service account JSON missing `private_key`")?
            .to_string();
        let token_uri = service_account["token_uri"]
            .as_str()
            .unwrap_or("https://oauth2.googleapis.com/token")
            .to_string();
        validate_google_token_uri(&token_uri)?;
        jsonwebtoken::EncodingKey::from_rsa_pem(private_key_pem.as_bytes()).map_err(|_| {
            "ai_federation: invalid service account `private_key`: invalid RSA private key"
                .to_string()
        })?;

        Ok(Self {
            cache: ArcSwapOption::empty(),
            refresh_lock: Mutex::new(()),
            client_email,
            private_key_pem,
            token_uri,
        })
    }

    async fn get_token(
        &self,
        http_client: &PluginHttpClient,
        latency_accumulator: &AtomicU64,
    ) -> Result<String, AuthFailure> {
        // Hot path: lock-free cache read. Refresh coordination only happens
        // when the cached token is absent or close to expiry.
        if let Some(token) = self.cache.load_full()
            && token.expires_at > std::time::Instant::now() + Duration::from_secs(60)
        {
            return Ok(token.token.clone());
        }

        let _refresh = self.refresh_lock.lock().await;

        // Double-check after acquiring the refresh lock.
        if let Some(token) = self.cache.load_full()
            && token.expires_at > std::time::Instant::now() + Duration::from_secs(60)
        {
            return Ok(token.token.clone());
        }

        let token = self.refresh_token(http_client, latency_accumulator).await?;
        let result = token.token.clone();
        self.cache.store(Some(Arc::new(token)));
        Ok(result)
    }

    async fn refresh_token(
        &self,
        http_client: &PluginHttpClient,
        latency_accumulator: &AtomicU64,
    ) -> Result<CachedToken, AuthFailure> {
        let now = crate::time_compat::UtcTimestamp::now().unix_timestamp();
        let claims = json!({
            "iss": self.client_email,
            "scope": "https://www.googleapis.com/auth/cloud-platform",
            "aud": self.token_uri,
            "iat": now,
            "exp": now + 3600,
        });

        let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(self.private_key_pem.as_bytes())
            .map_err(|e| {
                AuthFailure::local(format!("ai_federation: invalid RSA private key: {e}"))
            })?;
        let jwt = jsonwebtoken::encode(&header, &claims, &key)
            .map_err(|e| AuthFailure::local(format!("ai_federation: JWT signing failed: {e}")))?;

        let body = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}",
            jwt
        );

        let req = http_client
            .get()
            .map_err(|e| {
                AuthFailure::local(format!("ai_federation: OAuth2 token request failed: {e}"))
            })?
            .post(&self.token_uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body);
        let resp = http_client
            .execute_redacted_tracked(
                req,
                "ai_federation_oauth2",
                "https://oauth2.googleapis.com/<redacted>",
                latency_accumulator,
            )
            .await
            .map_err(|e| {
                AuthFailure::provider_unavailable(format!(
                    "ai_federation: OAuth2 token request failed: {e}"
                ))
            })?;

        let status = resp.status().as_u16();
        let body_read_started = std::time::Instant::now();
        let body_result = read_response_body_bounded(resp, MAX_OAUTH_RESPONSE_BYTES).await;
        add_external_io_elapsed(latency_accumulator, body_read_started);
        let resp_body = body_result.map_err(|error| {
            AuthFailure::provider_unavailable(match error {
                BoundedReadError::LimitExceeded { .. } => format!(
                    "ai_federation: OAuth2 response exceeded {MAX_OAUTH_RESPONSE_BYTES} byte limit"
                ),
                BoundedReadError::Stream(error) => format!(
                    "ai_federation: OAuth2 response read failed: {}",
                    crate::retry::classify_reqwest_error(&error)
                ),
            })
        })?;

        if status != 200 {
            return Err(AuthFailure::provider_unavailable(format!(
                "ai_federation: OAuth2 token endpoint returned status {status}"
            )));
        }

        let token_resp: Value = serde_json::from_slice(&resp_body).map_err(|e| {
            AuthFailure::provider_unavailable(format!(
                "ai_federation: OAuth2 response parse failed: {e}"
            ))
        })?;

        let access_token = token_resp["access_token"]
            .as_str()
            .filter(|value| !value.is_empty() && value.len() <= MAX_OAUTH_RESPONSE_BYTES)
            .ok_or_else(|| {
                AuthFailure::provider_unavailable(
                    "ai_federation: OAuth2 response missing access_token".to_string(),
                )
            })?
            .to_string();
        let expires_in = match token_resp.get("expires_in") {
            None => 3600,
            Some(value) => value
                .as_u64()
                .filter(|seconds| (1..=86_400).contains(seconds))
                .ok_or_else(|| {
                    AuthFailure::provider_unavailable(
                        "ai_federation: OAuth2 expires_in must be an integer between 1 and 86400"
                            .to_string(),
                    )
                })?,
        };

        Ok(CachedToken {
            token: access_token,
            expires_at: std::time::Instant::now() + Duration::from_secs(expires_in),
        })
    }
}

/// Token usage counts extracted from a provider response.
#[derive(Debug, Default)]
struct TokenCounts {
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    total_tokens: Option<u64>,
    model: Option<String>,
}

/// Request metadata `ai_federation` sets to `"true"` only on the successful
/// buffered return of a provider answer whose ORIGINAL response headers allowed
/// a shared cache to retain it: no `Cache-Control: no-store` / `private`
/// (bare or qualified) and no `Set-Cookie` / `Set-Cookie2`. The client-visible
/// header map is sanitized before normalization and drops those fields, so
/// `ai_semantic_cache` relies on this marker (and stores nothing without it).
/// It is cleared whenever this plugin starts a provider dispatch.
pub(crate) const PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY: &str =
    "ferrum:provider_response_retainable";

struct ProviderResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Bytes,
    /// Whether the provider's original (pre-sanitization) headers permitted
    /// shared-cache retention; see [`PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY`].
    retainable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderCallFailureKind {
    /// The request was proven not to have reached the provider and is safe to
    /// replay on a fallback provider.
    PreWire,
    /// The provider may have processed the POST. Replaying is disabled unless
    /// an operator explicitly accepts duplicate model invocations.
    Ambiguous,
    /// A response exceeded its configured bound. Never replay: the same or a
    /// larger response from another provider would amplify attacker work.
    ResponseTooLarge,
}

struct ProviderCallFailure {
    kind: ProviderCallFailureKind,
    error_class: crate::retry::ErrorClass,
    headers: HashMap<String, String>,
    circuit_failure: bool,
}

enum BoundedJsonSerializationError {
    LimitExceeded,
    Serialization,
}

fn serialize_json_bounded(
    value: &Value,
    limit: usize,
) -> Result<Vec<u8>, BoundedJsonSerializationError> {
    let mut writer = BoundedJsonWriter::new(limit);
    if serde_json::to_writer(&mut writer, value).is_err() {
        return if writer.limit_exceeded {
            Err(BoundedJsonSerializationError::LimitExceeded)
        } else {
            Err(BoundedJsonSerializationError::Serialization)
        };
    }
    Ok(writer.bytes)
}

fn serialize_translated_request(value: &Value, provider: &str) -> Result<Vec<u8>, String> {
    match serialize_json_bounded(value, MAX_TRANSLATED_REQUEST_BYTES) {
        Ok(body) => Ok(body),
        Err(BoundedJsonSerializationError::LimitExceeded) => Err(format!(
            "ai_federation: translated {provider} request exceeded {MAX_TRANSLATED_REQUEST_BYTES} bytes"
        )),
        Err(BoundedJsonSerializationError::Serialization) => Err(format!(
            "ai_federation: failed to serialize translated {provider} request"
        )),
    }
}

/// A pre-resolved provider ready for request dispatch.
struct ResolvedProvider {
    name: String,
    provider_type: ProviderType,
    auth: AuthMethod,
    priority: u32,
    /// Optional weighted-selection share among equal-priority providers.
    /// `None` when the operator did not configure one (counts as `1` once any
    /// provider of the same priority group is weighted).
    weight: Option<u32>,
    model_patterns: Vec<String>,
    model_mapping: HashMap<String, String>,
    default_model: Option<String>,
    multimodal_mode: MultimodalMode,
    /// Per-provider connect deadline applied via Ferrum's patched reqwest
    /// per-request override.
    connect_timeout: Duration,
    /// Overall per-request deadline applied via reqwest's `.timeout()`.
    read_timeout: Duration,
    max_response_body_bytes: usize,
    /// Shared so a claimed STREAM can hold its admission across hooks and into
    /// the response-stream inspector, which outlives every borrow of the plugin
    /// instance (it is driven by a detached body task).
    circuit: Option<Arc<ProviderCircuit>>,
    /// Pre-computed URL template — built once at config-load time so
    /// per-request URL construction is one `String` concatenation, not a
    /// multi-arg `format!()` call. Provider-specific config (azure_*,
    /// google_*, aws_region, base_url) is consumed when this is built and
    /// then discarded — we don't need the raw fields at request time.
    url_template: UrlTemplate,
    /// Set for an `aws_bedrock` provider whose SigV4 credentials came from the
    /// process environment without the explicit opt-out: the only endpoints
    /// those credentials may be signed for (issue #6111). Re-checked against
    /// the rendered URL before every provider call.
    ambient_endpoint_scope: Option<AmbientAwsEndpointScope>,
}

#[derive(Debug, Clone, Copy)]
struct ProviderCircuitConfig {
    failure_threshold: u32,
    cooldown: Duration,
    success_threshold: u32,
}

struct ProviderCircuit {
    config: ProviderCircuitConfig,
    consecutive_failures: AtomicU32,
    /// Packed [`CircuitState`]: cooldown deadline, half-open successes, and
    /// open-cycle epoch. Every transition is one atomic update of this word.
    state: AtomicU64,
    /// What the gauges currently publish for this circuit. Updated only by
    /// [`ProviderCircuit::reconcile_metrics`], under this lock, from the
    /// CURRENT state word, so concurrent close/reopen transitions cannot leave
    /// the published gauge disagreeing with the circuit. Touched only on cold
    /// open/close transitions and drop, never on admission.
    metrics_published: std::sync::Mutex<CircuitMetricsPublication>,
    /// Count of committed half-open-to-closed transitions, bumped right after
    /// the closing compare-and-exchange and before publication, so a reconcile
    /// that finds the circuit open again can still record the interposed close.
    close_commits: AtomicU64,
    /// Owned by the single admitted half-open probe: set only by `admit()`'s
    /// false-to-true compare-and-exchange and cleared only by that probe's own
    /// outcome or release. `open()` never clears it, so a delayed failure from
    /// an older `Closed` admission cannot hand a second probe the slot while
    /// the first is still live.
    half_open_in_flight: AtomicBool,
    /// Exact `state` word the current probe was admitted under. Written and
    /// read only by the probe that owns `half_open_in_flight`. The probe's
    /// outcome commits by compare-and-exchange against this word, so a reopen
    /// after admission (issue #6311) makes the commit fail rather than be
    /// overwritten.
    half_open_probe_state: AtomicU64,
    /// Configured provider name for the per-provider circuit series. `None`
    /// only for directly constructed test circuits, which then publish the
    /// aggregate series alone.
    metrics_provider: Option<Arc<str>>,
}

/// The gauge/counter view a circuit last published.
#[derive(Debug, Default)]
struct CircuitMetricsPublication {
    open: bool,
    close_commits_seen: u64,
}

/// `ProviderCircuit::state` layout: the open-until deadline (0 = closed) in
/// the low 40 bits, half-open successes in the next 8, and the open-cycle
/// epoch in the top 16. Keeping all three in one word lets a half-open probe
/// validate its cycle and commit its outcome in a single atomic transition.
/// 40 bits of milliseconds cover ~34 years of process uptime; a deadline past
/// that saturates.
const CIRCUIT_OPEN_UNTIL_MASK: u64 = (1 << 40) - 1;
const CIRCUIT_SUCCESSES_SHIFT: u32 = 40;
const CIRCUIT_SUCCESSES_MASK: u64 = 0xff;
const CIRCUIT_EPOCH_SHIFT: u32 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CircuitState {
    open_until: u64,
    successes: u32,
    epoch: u16,
}

impl CircuitState {
    fn unpack(word: u64) -> Self {
        Self {
            open_until: word & CIRCUIT_OPEN_UNTIL_MASK,
            successes: ((word >> CIRCUIT_SUCCESSES_SHIFT) & CIRCUIT_SUCCESSES_MASK) as u32,
            epoch: (word >> CIRCUIT_EPOCH_SHIFT) as u16,
        }
    }

    fn pack(self) -> u64 {
        (u64::from(self.epoch) << CIRCUIT_EPOCH_SHIFT)
            | (u64::from(self.successes).min(CIRCUIT_SUCCESSES_MASK) << CIRCUIT_SUCCESSES_SHIFT)
            | self.open_until.min(CIRCUIT_OPEN_UNTIL_MASK)
    }
}

/// A half-open probe outcome computed against the state word the probe was
/// admitted under. Committing is one compare-and-exchange, so a reopen that
/// lands between computing and committing makes the commit fail.
#[derive(Debug, Clone, Copy)]
struct HalfOpenTransition {
    probed: u64,
    next: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CircuitAdmission {
    Closed,
    HalfOpenProbe,
    Open,
}

/// Cancellation-safe lease for a half-open probe. Provider dispatch awaits
/// DNS, connect, response headers, and body reads; dropping that future must
/// not leave the circuit's single probe slot permanently occupied.
struct HalfOpenProbeGuard<'a> {
    circuit: &'a ProviderCircuit,
    release_on_drop: bool,
}

impl<'a> HalfOpenProbeGuard<'a> {
    fn new(circuit: &'a ProviderCircuit) -> Self {
        Self {
            circuit,
            release_on_drop: true,
        }
    }

    /// An outcome was recorded by the circuit state machine, so dropping this
    /// cancellation lease must not release a slot that a later probe acquired.
    fn resolve(&mut self) {
        self.release_on_drop = false;
    }

    /// Release an admitted probe that stopped before provider I/O produced a
    /// circuit outcome, then disarm the cancellation fallback.
    fn release(&mut self) {
        if self.release_on_drop {
            self.circuit.release_probe(CircuitAdmission::HalfOpenProbe);
            self.release_on_drop = false;
        }
    }
}

impl Drop for HalfOpenProbeGuard<'_> {
    fn drop(&mut self) {
        if self.release_on_drop {
            self.circuit.release_probe(CircuitAdmission::HalfOpenProbe);
        }
    }
}

impl ProviderCircuit {
    fn new(config: ProviderCircuitConfig) -> Self {
        Self {
            config,
            consecutive_failures: AtomicU32::new(0),
            state: AtomicU64::new(0),
            metrics_published: std::sync::Mutex::new(CircuitMetricsPublication::default()),
            close_commits: AtomicU64::new(0),
            half_open_in_flight: AtomicBool::new(false),
            half_open_probe_state: AtomicU64::new(0),
            metrics_provider: None,
        }
    }

    /// Attach the configured provider name used as the `provider` label of the
    /// per-provider circuit series.
    fn with_metrics_provider(mut self, provider_name: &str) -> Self {
        self.metrics_provider = Some(Arc::from(provider_name));
        self
    }

    fn admit(&self) -> CircuitAdmission {
        let observed = self.state.load(Ordering::Acquire);
        let open_until = CircuitState::unpack(observed).open_until;
        if open_until == 0 {
            return CircuitAdmission::Closed;
        }
        if circuit_monotonic_millis() < open_until {
            return CircuitAdmission::Open;
        }
        if self
            .half_open_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // A reopen between the load and the slot claim would leave this
            // probe scoring a superseded cycle; hand the slot straight back.
            if self.state.load(Ordering::Acquire) != observed {
                self.half_open_in_flight.store(false, Ordering::Release);
                return CircuitAdmission::Open;
            }
            self.half_open_probe_state
                .store(observed, Ordering::Release);
            super::prometheus_metrics::global_registry().record_ai_federation_half_open_probe();
            CircuitAdmission::HalfOpenProbe
        } else {
            CircuitAdmission::Open
        }
    }

    fn may_admit(&self) -> bool {
        let open_until = CircuitState::unpack(self.state.load(Ordering::Acquire)).open_until;
        open_until == 0
            || (circuit_monotonic_millis() >= open_until
                && !self.half_open_in_flight.load(Ordering::Acquire))
    }

    fn record_success(&self, provider_name: &str, admission: CircuitAdmission) {
        self.consecutive_failures.store(0, Ordering::Release);
        if admission != CircuitAdmission::HalfOpenProbe {
            return;
        }
        let transition = self.half_open_success_transition();
        self.commit_half_open_success(provider_name, transition);
    }

    fn half_open_success_transition(&self) -> HalfOpenTransition {
        let probed = self.half_open_probe_state.load(Ordering::Acquire);
        let state = CircuitState::unpack(probed);
        let successes = state.successes.saturating_add(1);
        let next = if successes >= self.config.success_threshold {
            CircuitState {
                open_until: 0,
                successes: 0,
                epoch: state.epoch,
            }
        } else {
            // Re-arm with an already-expired deadline so the next request may
            // take the following probe of this same cycle.
            CircuitState {
                open_until: circuit_monotonic_millis(),
                successes,
                epoch: state.epoch,
            }
        };
        HalfOpenTransition {
            probed,
            next: next.pack(),
        }
    }

    /// Returns whether the success scored the cycle its probe was admitted
    /// under. Either way the probe's slot is returned.
    fn commit_half_open_success(
        &self,
        provider_name: &str,
        transition: HalfOpenTransition,
    ) -> bool {
        let committed = self.commit_half_open_transition(transition);
        if committed && CircuitState::unpack(transition.next).open_until == 0 {
            self.close_commits.fetch_add(1, Ordering::AcqRel);
            self.reconcile_metrics();
            info!(
                provider = provider_name,
                "ai_federation: provider circuit closed after successful half-open probe"
            );
        }
        self.half_open_in_flight.store(false, Ordering::Release);
        committed
    }

    fn record_failure(&self, provider_name: &str, admission: CircuitAdmission) {
        if admission == CircuitAdmission::HalfOpenProbe {
            let transition = self.half_open_failure_transition();
            self.commit_half_open_failure(provider_name, transition);
            return;
        }

        let failures = self
            .consecutive_failures
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if failures >= self.config.failure_threshold {
            self.open(provider_name, "failure_threshold_reached");
        }
    }

    fn half_open_failure_transition(&self) -> HalfOpenTransition {
        let probed = self.half_open_probe_state.load(Ordering::Acquire);
        HalfOpenTransition {
            probed,
            next: self.reopened_state(probed),
        }
    }

    /// Returns whether the failure reopened the cycle its probe was admitted
    /// under. Either way the probe's slot is returned.
    fn commit_half_open_failure(
        &self,
        provider_name: &str,
        transition: HalfOpenTransition,
    ) -> bool {
        let committed = self.commit_half_open_transition(transition);
        if committed {
            self.publish_open(provider_name, "half_open_probe_failed");
        }
        self.half_open_in_flight.store(false, Ordering::Release);
        committed
    }

    fn commit_half_open_transition(&self, transition: HalfOpenTransition) -> bool {
        // Validation and commit are one atomic step: if the circuit reopened
        // after this probe was admitted, the word no longer matches and a stale
        // outcome can neither heal, re-arm, nor extend the newer cycle.
        self.state
            .compare_exchange(
                transition.probed,
                transition.next,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    fn release_probe(&self, admission: CircuitAdmission) {
        if admission == CircuitAdmission::HalfOpenProbe {
            self.half_open_in_flight.store(false, Ordering::Release);
        }
    }

    /// A fresh open cycle: new cooldown, no half-open successes, and an
    /// advanced epoch so any probe admitted under `current` is superseded.
    fn reopened_state(&self, current: u64) -> u64 {
        let cooldown_ms = self.config.cooldown.as_millis().min(u128::from(u64::MAX)) as u64;
        CircuitState {
            open_until: circuit_monotonic_millis().saturating_add(cooldown_ms),
            successes: 0,
            epoch: CircuitState::unpack(current).epoch.wrapping_add(1),
        }
        .pack()
    }

    fn open(&self, provider_name: &str, reason: &'static str) {
        // The closure always returns `Some`, so this update cannot fail.
        let reopen = |current| Some(self.reopened_state(current));
        let _ = self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, reopen);
        self.publish_open(provider_name, reason);
    }

    fn publish_open(&self, provider_name: &str, reason: &'static str) {
        self.consecutive_failures.store(0, Ordering::Release);
        // Deliberately leave `half_open_in_flight` alone: a live probe keeps
        // its slot until its own outcome or release returns it.
        self.reconcile_metrics();
        warn!(
            provider = provider_name,
            reason,
            cooldown_seconds = self.config.cooldown.as_secs(),
            "ai_federation: provider circuit opened"
        );
    }
}

impl ProviderCircuit {
    /// Bring the published gauges and transition counters in line with the
    /// CURRENT circuit state.
    ///
    /// Called after every state transition (open, reopen, half-open close).
    /// The state word changes first and publication follows, so two
    /// transitions can interleave between their state change and their
    /// publication (a half-open close preempted while a late failure reopens
    /// the circuit). Publishing a delta per transition then left the gauges
    /// claiming "closed" for a circuit that was open. Here every publication
    /// is serialized and derived from the latest state, so the last reconcile
    /// always publishes the true state; an interposed close that the circuit
    /// already reopened from is still counted (closed then opened) through
    /// `close_commits`. A poisoned lock (impossible: nothing here panics)
    /// skips publication rather than panicking.
    fn reconcile_metrics(&self) {
        let Ok(mut published) = self.metrics_published.lock() else {
            return;
        };
        let open_now = CircuitState::unpack(self.state.load(Ordering::Acquire)).open_until != 0;
        let close_commits = self.close_commits.load(Ordering::Acquire);
        let closed_since = close_commits != published.close_commits_seen;
        published.close_commits_seen = close_commits;
        let registry = super::prometheus_metrics::global_registry();
        let provider = self.metrics_provider.as_deref();
        let record_opened = || {
            registry.record_ai_federation_circuit_opened();
            if let Some(provider) = provider {
                registry.record_ai_federation_provider_circuit_opened(provider);
            }
        };
        let record_closed = || {
            registry.record_ai_federation_circuit_closed();
            if let Some(provider) = provider {
                registry.record_ai_federation_provider_circuit_closed(provider);
            }
        };
        match (published.open, open_now) {
            (false, true) => record_opened(),
            (true, false) => record_closed(),
            // Closed and reopened between two publications: the gauges stay
            // open, and both transitions are counted.
            (true, true) if closed_since => {
                record_closed();
                record_opened();
            }
            _ => {}
        }
        published.open = open_now;
    }
}

impl Drop for ProviderCircuit {
    fn drop(&mut self) {
        let published_open = match self.metrics_published.get_mut() {
            Ok(published) => published.open,
            Err(poisoned) => poisoned.into_inner().open,
        };
        if published_open {
            let registry = super::prometheus_metrics::global_registry();
            registry.release_ai_federation_open_circuit();
            if let Some(provider) = self.metrics_provider.as_deref() {
                registry.release_ai_federation_provider_open_circuit(provider);
            }
        }
    }
}

fn circuit_monotonic_millis() -> u64 {
    // Reserve zero as the circuit's closed-state sentinel. The shared clock is
    // backed by `Instant`, so cooldown admission cannot be extended or
    // shortened by NTP corrections or an operator changing the wall clock.
    crate::socket_opts::monotonic_now_ms().saturating_add(1)
}

fn add_external_io_elapsed(accumulator: &AtomicU64, started: std::time::Instant) {
    let nanos = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
    accumulator.fetch_add(nanos, Ordering::Relaxed);
}

/// How a provider's request URL is assembled.
///
/// Built once at config-load time so the per-request hot path avoids the
/// `format!()` machinery and only does one `String` allocation.
#[derive(Debug, Clone)]
enum UrlTemplate {
    /// Fully static URL — used when the URL does not depend on the request
    /// model (Azure with deployment, OpenAI default, generic base_url).
    Static(Arc<str>),
    /// Static prefix + per-request `model` + static suffix.
    /// Used by Gemini, Vertex AI, and Bedrock where the model name is
    /// embedded in the path.
    PrefixModelSuffix { prefix: Arc<str>, suffix: Arc<str> },
}

impl UrlTemplate {
    /// Render the URL for a specific resolved model.
    fn render(&self, model: &str) -> String {
        match self {
            UrlTemplate::Static(url) => url.to_string(),
            UrlTemplate::PrefixModelSuffix { prefix, suffix } => {
                let mut s = String::with_capacity(prefix.len() + model.len() + suffix.len());
                s.push_str(prefix);
                s.push_str(model);
                s.push_str(suffix);
                s
            }
        }
    }
}

/// Validate an operator-supplied `base_url` against scheme + IP allowlist policy.
///
/// SSRF defense: an admin-API attacker who compromises plugin config can
/// otherwise point `base_url` at an internal endpoint (`http://127.0.0.1`,
/// AWS IMDS `http://169.254.169.254/latest/meta-data/`, an RFC 1918 host
/// inside the gateway's VPC). This guard runs at plugin construction so
/// the misconfigured provider never ships requests.
///
/// Rules:
/// - Must parse as a URL.
/// - Scheme is `https` by default. `http` is only allowed when the
///   per-provider `allow_plaintext: true` opt-in is set.
/// - If the host is a literal IP, it is checked against the gateway-wide
///   `FERRUM_BACKEND_ALLOW_IPS` policy via [`check_backend_ip_allowed`].
/// - If the host is a hostname, no compile-time IP check is possible —
///   runtime DNS resolution flows through `DnsCacheResolver`, which
///   re-applies the same policy before each request lands.
fn validate_base_url(
    provider_name: &str,
    base_url: &str,
    allow_plaintext: bool,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<(), String> {
    let parsed = Url::parse(base_url).map_err(|_| {
        format!("ai_federation: provider {provider_name:?} has an invalid `base_url`")
    })?;
    if !base_url.starts_with("https://") && !base_url.starts_with("http://") {
        return Err(format!(
            "ai_federation: provider {provider_name:?} `base_url` must use a lowercase explicit `https://` or `http://` scheme"
        ));
    }

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !allow_plaintext {
                return Err(format!(
                    "ai_federation: provider {provider_name:?} `base_url` uses `http://` which is rejected by default; set `allow_plaintext: true` on the provider to override"
                ));
            }
        }
        other => {
            return Err(format!(
                "ai_federation: provider {provider_name:?} `base_url` has unsupported scheme {other:?} (expected `https` or `http` with `allow_plaintext`)"
            ));
        }
    }

    if !has_non_empty_authority(base_url) {
        return Err(format!(
            "ai_federation: provider {provider_name:?} `base_url` has no host"
        ));
    }

    let host = normalized_url_hostname(&parsed).ok_or_else(|| {
        format!("ai_federation: provider {provider_name:?} `base_url` has no host")
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "ai_federation: provider {provider_name:?} `base_url` must not contain URL userinfo; use the dedicated provider credential fields"
        ));
    }
    if parsed.query().is_some() {
        return Err(format!(
            "ai_federation: provider {provider_name:?} `base_url` must not contain a query string; use dedicated provider fields instead"
        ));
    }
    if parsed.fragment().is_some() {
        return Err(format!(
            "ai_federation: provider {provider_name:?} `base_url` must not contain a fragment"
        ));
    }

    // If the host is a literal IP, enforce the gateway IP policy at config
    // time. Hostnames are checked at runtime by `DnsCacheResolver`.
    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && !backend_allow_ips.is_allowed(&ip)
    {
        return Err(format!(
            "ai_federation: provider {provider_name:?} `base_url` IP \"{ip}\" denied by backend egress policy"
        ));
    }

    Ok(())
}

fn validate_google_token_uri(token_uri: &str) -> Result<(), String> {
    let parsed = Url::parse(token_uri)
        .map_err(|_| "ai_federation: service account `token_uri` is not a valid URL".to_string())?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("oauth2.googleapis.com")
        || parsed.port().is_some()
        || parsed.path() != "/token"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(
            "ai_federation: service account `token_uri` must be exactly `https://oauth2.googleapis.com/token`"
                .to_string(),
        );
    }
    Ok(())
}

fn redacted_endpoint_for_log(url: &str) -> &'static str {
    if url.starts_with("http://") {
        "http://<redacted>"
    } else {
        "https://<redacted>"
    }
}

fn has_non_empty_authority(raw_url: &str) -> bool {
    raw_url
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| !authority.is_empty())
}

fn normalized_url_hostname(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(host) if !host.is_empty() => Some(host.to_string()),
        Host::Ipv4(host) => Some(host.to_string()),
        Host::Ipv6(host) => Some(host.to_string()),
        _ => None,
    }
}

/// Build the URL template for a provider at config-load time.
///
/// The eight-argument shape is intentional: each field comes from a
/// different optional config key and bundling them into a struct would
/// just move the same data through an extra layer of plumbing.
#[allow(clippy::too_many_arguments)]
fn build_url_template(
    provider_type: ProviderType,
    base_url: Option<&str>,
    azure_resource: Option<&str>,
    azure_deployment: Option<&str>,
    azure_api_version: &str,
    google_region: Option<&str>,
    google_project_id: Option<&str>,
    aws_region: Option<&str>,
) -> Result<UrlTemplate, String> {
    if let Some(value) = azure_resource {
        validate_dns_label("azure_resource", value, 2, 64)?;
    }
    if let Some(value) = azure_deployment {
        validate_url_path_component("azure_deployment", value, 64)?;
    }
    validate_url_path_component("azure_api_version", azure_api_version, 64)?;
    if let Some(value) = google_region {
        validate_dns_label("google_region", value, 1, 63)?;
    }
    if let Some(value) = google_project_id {
        validate_url_path_component("google_project_id", value, 128)?;
    }
    if let Some(value) = aws_region {
        validate_dns_label("aws_region", value, 1, 63)?;
    }
    if let Some(base) = base_url {
        return Ok(UrlTemplate::Static(Arc::from(base)));
    }

    let template = match provider_type {
        ProviderType::AzureOpenAi => {
            let resource = azure_resource.unwrap_or("default");
            let deployment = azure_deployment.unwrap_or("default");
            let url = format!(
                "https://{}.openai.azure.com/openai/deployments/{}/chat/completions?api-version={}",
                resource, deployment, azure_api_version
            );
            UrlTemplate::Static(Arc::from(url))
        }

        ProviderType::GoogleGemini => UrlTemplate::PrefixModelSuffix {
            prefix: Arc::from("https://generativelanguage.googleapis.com/v1beta/models/"),
            suffix: Arc::from(":generateContent"),
        },

        ProviderType::GoogleVertex => {
            let region = google_region.unwrap_or("us-central1");
            let project = google_project_id.unwrap_or("default");
            let prefix = format!(
                "https://{}-aiplatform.googleapis.com/v1/projects/{}/locations/{}/publishers/google/models/",
                region, project, region
            );
            UrlTemplate::PrefixModelSuffix {
                prefix: Arc::from(prefix),
                suffix: Arc::from(":generateContent"),
            }
        }

        ProviderType::AwsBedrock => {
            let region = aws_region.unwrap_or("us-east-1");
            let prefix = format!(
                "https://bedrock-runtime.{region}.{}/model/",
                aws_partition_dns_suffix(region)
            );
            UrlTemplate::PrefixModelSuffix {
                prefix: Arc::from(prefix),
                suffix: Arc::from("/converse"),
            }
        }

        // Providers with one fixed public endpoint. These literals are static
        // `https://` strings; only an operator `base_url` (handled above) needs
        // the SSRF validation in `validate_base_url`.
        ProviderType::OpenAi => {
            UrlTemplate::Static(Arc::from("https://api.openai.com/v1/chat/completions"))
        }
        ProviderType::Anthropic => {
            UrlTemplate::Static(Arc::from("https://api.anthropic.com/v1/messages"))
        }
        ProviderType::Mistral => {
            UrlTemplate::Static(Arc::from("https://api.mistral.ai/v1/chat/completions"))
        }
        ProviderType::Xai => UrlTemplate::Static(Arc::from("https://api.x.ai/v1/chat/completions")),
        ProviderType::DeepSeek => {
            UrlTemplate::Static(Arc::from("https://api.deepseek.com/v1/chat/completions"))
        }
        ProviderType::MetaLlama => {
            UrlTemplate::Static(Arc::from("https://api.llama.com/v1/chat/completions"))
        }
        ProviderType::HuggingFace => UrlTemplate::Static(Arc::from(
            "https://router.huggingface.co/v1/chat/completions",
        )),
        ProviderType::Cohere => UrlTemplate::Static(Arc::from("https://api.cohere.com/v2/chat")),
    };
    Ok(template)
}

fn validate_dns_label(field: &str, value: &str, min: usize, max: usize) -> Result<(), String> {
    let valid_length = value.len() >= min && value.len() <= max;
    let valid_edges = value
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && value
            .as_bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric());
    if !valid_length
        || !valid_edges
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(format!(
            "ai_federation: `{field}` must be an ASCII DNS label between {min} and {max} characters"
        ));
    }
    Ok(())
}

fn validate_url_path_component(field: &str, value: &str, max: usize) -> Result<(), String> {
    if value.is_empty()
        || value.len() > max
        || value.contains("..")
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || byte == b'.'
                || byte == b'_'
                || byte == b'-'
                || byte == b':'
        })
    {
        return Err(format!(
            "ai_federation: `{field}` contains characters that are unsafe in a provider endpoint component"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Main plugin struct
// ---------------------------------------------------------------------------

pub struct AiFederation {
    providers: Vec<ResolvedProvider>,
    fallback_enabled: bool,
    fallback_status_codes: HashSet<u16>,
    fallback_on_network_errors: bool,
    fallback_on_protocol_errors: bool,
    fallback_on_ambiguous_errors: bool,
    fail_on_missing_model: bool,
    fail_on_no_matching_provider: bool,
    /// `max_concurrent_requests`. Shared so a claimed STREAM can hold an OWNED
    /// permit for the whole life of the response — the buffered path's borrowed
    /// permit cannot outlive `dispatch_finalized_request_egress`, but a stream's
    /// provider chain outlives every hook.
    request_slots: Arc<Semaphore>,
    http_client: PluginHttpClient,
    /// Incremental provider streaming policy (issue #3298).
    streaming: StreamingPolicy,
    /// Opaque per-INSTANCE provider-claim ownership token
    /// (`GHSA-xhp5-hqj8-3mwg`). Allocated from the same process-wide counter
    /// `ai_stream_router` uses, so no two claim owners of either plugin type can
    /// collide. Never rendered into metadata, logs, configuration, or a
    /// response. Allocated even when streaming is disabled: it costs one relaxed
    /// atomic increment at construction and keeps the ownership check total.
    stream_owner_id: u64,
    /// Whether any provider configured `weight`. When false the provider order
    /// is the deterministic priority/configuration order and no random roll is
    /// ever drawn.
    weighted_selection: bool,
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

impl AiFederation {
    pub fn new(config: &Value, http_client: PluginHttpClient) -> Result<Self, String> {
        let config_object = config
            .as_object()
            .ok_or_else(|| "ai_federation: config must be an object".to_string())?;
        reject_unsupported_streaming_config(config, "config", true)?;
        crate::util::unknown_keys::reject_unknown_keys(
            config_object,
            "config",
            AI_FEDERATION_CONFIG_KEYS,
            "ai_federation: `config`: ",
        )?;
        let streaming = parse_streaming_policy(config)?;

        let providers_val = config
            .get("providers")
            .and_then(|v| v.as_array())
            .ok_or("ai_federation: `providers` must be a non-empty array")?;

        if providers_val.is_empty() {
            return Err("ai_federation: `providers` array must not be empty".to_string());
        }
        if providers_val.len() > MAX_PROVIDERS {
            return Err(format!(
                "ai_federation: `providers` supports at most {MAX_PROVIDERS} entries"
            ));
        }

        let mut providers = Vec::with_capacity(providers_val.len());
        let mut provider_names = HashSet::with_capacity(providers_val.len());

        // Use the already-resolved gateway IP allowlist policy so provider
        // validation honors CLI/env/conf/default precedence.
        let backend_allow_ips = http_client.backend_allow_ips().clone();

        for (i, pv) in providers_val.iter().enumerate() {
            let provider_object = pv
                .as_object()
                .ok_or_else(|| format!("ai_federation: `providers[{i}]` must be an object"))?;
            reject_unsupported_streaming_config(pv, &format!("provider[{i}]"), false)?;
            crate::util::unknown_keys::reject_unknown_keys(
                provider_object,
                &format!("provider[{i}]"),
                AI_FEDERATION_PROVIDER_KEYS,
                &format!("ai_federation: `provider[{i}]`: "),
            )?;

            let name = optional_str(pv, "name")?
                .ok_or(format!("ai_federation: `providers[{i}]` missing `name`"))?
                .to_string();

            if name.is_empty()
                || name.len() > 128
                || !name.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-'
                })
            {
                return Err(format!(
                    "ai_federation: `providers[{i}]` `name` must contain 1 to 128 ASCII alphanumeric, dot, underscore, or hyphen characters"
                ));
            }
            if !provider_names.insert(name.clone()) {
                return Err(format!(
                    "ai_federation: provider name {name:?} is duplicated"
                ));
            }

            validate_provider_field_types(pv)?;

            let provider_type_str = optional_str(pv, "provider_type")?.ok_or(format!(
                "ai_federation: provider {name:?} missing `provider_type`"
            ))?;
            let provider_type = ProviderType::from_str(provider_type_str)?;

            let priority_u64 = optional_u64(pv, "priority")?.unwrap_or((i as u64) + 1);
            let priority = u32::try_from(priority_u64)
                .map_err(|_| format!("ai_federation: provider {name:?} `priority` is too large"))?;
            let weight = match optional_u64(pv, "weight")? {
                None => None,
                Some(raw) if (1..=u64::from(MAX_PROVIDER_WEIGHT)).contains(&raw) => {
                    // Range-checked above, so the narrowing cannot fail.
                    Some(u32::try_from(raw).unwrap_or(MAX_PROVIDER_WEIGHT))
                }
                Some(_) => {
                    return Err(format!(
                        "ai_federation: provider {name:?} `weight` must be between 1 and {MAX_PROVIDER_WEIGHT}"
                    ));
                }
            };

            let model_patterns = optional_string_vec(pv, "model_patterns")?.unwrap_or_default();
            if model_patterns.len() > MAX_MODEL_PATTERNS_PER_PROVIDER {
                return Err(format!(
                    "ai_federation: provider {name:?} `model_patterns` must contain at most {MAX_MODEL_PATTERNS_PER_PROVIDER} model globs"
                ));
            }
            // Report an invalid entry by index (never by value) so the
            // diagnostic names the rule that failed rather than the count.
            if let Some(index) = model_patterns
                .iter()
                .position(|pattern| !is_valid_model_pattern(pattern))
            {
                return Err(format!(
                    "ai_federation: provider {name:?} `model_patterns[{index}]` is not a valid model glob: \
                     1-{MAX_MODEL_PATTERN_BYTES} ASCII bytes of letters, digits, `.`, `_`, `:`, \
                     `/`, `+`, `-` and the `*` wildcard, with no `..`"
                ));
            }

            let model_mapping = optional_string_map(pv, "model_mapping")?.unwrap_or_default();
            if model_mapping.len() > MAX_MODEL_MAPPINGS_PER_PROVIDER {
                return Err(format!(
                    "ai_federation: provider {name:?} `model_mapping` must contain at most {MAX_MODEL_MAPPINGS_PER_PROVIDER} entries"
                ));
            }
            if model_mapping
                .keys()
                .any(|model| !is_valid_model_identifier(model))
            {
                return Err(format!(
                    "ai_federation: provider {name:?} `model_mapping` has a key that is not a valid client model identifier"
                ));
            }

            let default_model = optional_str(pv, "default_model")?.map(String::from);
            if default_model
                .as_deref()
                .is_some_and(|model| !is_valid_model_identifier(model))
                || model_mapping
                    .values()
                    .any(|model| !is_valid_model_identifier(model))
            {
                return Err(format!(
                    "ai_federation: provider {name:?} has an invalid provider-native model identifier"
                ));
            }
            if provider_embeds_model_in_url(provider_type)
                && (default_model
                    .as_deref()
                    .is_some_and(|model| !is_valid_url_model_component(model))
                    || model_mapping
                        .values()
                        .any(|model| !is_valid_url_model_component(model)))
            {
                return Err(format!(
                    "ai_federation: provider {name:?} has a model identifier that is unsafe in its endpoint path"
                ));
            }
            let multimodal_mode = match optional_str(pv, "multimodal_mode")? {
                Some(mode) => MultimodalMode::from_str(mode, &name)?,
                None => MultimodalMode::default_for_provider(provider_type),
            };

            let connect_timeout_seconds = optional_u64(pv, "connect_timeout_seconds")?.unwrap_or(5);
            let read_timeout_seconds = optional_u64(pv, "read_timeout_seconds")?.unwrap_or(60);
            if connect_timeout_seconds == 0 || read_timeout_seconds == 0 {
                return Err(format!(
                    "ai_federation: provider {name:?} timeout values must be greater than zero"
                ));
            }
            // Same 24 h ceiling as `streaming.read_timeout_seconds` and the
            // circuit cooldown: an unbounded per-call budget lets one hanging
            // provider hold a non-queuing `max_concurrent_requests` permit
            // indefinitely, exhausting the instance for every model.
            if connect_timeout_seconds > MAX_PROVIDER_TIMEOUT_SECONDS
                || read_timeout_seconds > MAX_PROVIDER_TIMEOUT_SECONDS
            {
                return Err(format!(
                    "ai_federation: provider {name:?} `connect_timeout_seconds` and `read_timeout_seconds` must be between 1 and {MAX_PROVIDER_TIMEOUT_SECONDS}"
                ));
            }
            let connect_timeout = Duration::from_secs(connect_timeout_seconds);
            let read_timeout = Duration::from_secs(read_timeout_seconds);
            let max_response_body_bytes = parse_provider_response_limit(pv, &name)?;
            let circuit = parse_provider_circuit(pv, &name)?
                .map(|config| Arc::new(ProviderCircuit::new(config).with_metrics_provider(&name)));

            let base_url = optional_str(pv, "base_url")?.map(String::from);
            let allow_plaintext = optional_bool(pv, "allow_plaintext")?.unwrap_or(false);

            // SSRF guard: validate operator-supplied base_url before it becomes
            // the provider's URL template. The built-in endpoints in
            // `build_url_template` are static `https://` literals and are
            // inherently safe; only the operator override needs runtime
            // validation.
            if let Some(ref url) = base_url {
                validate_base_url(&name, url, allow_plaintext, &backend_allow_ips)?;
            }

            let azure_resource = optional_str(pv, "azure_resource")?.map(String::from);
            let azure_deployment = optional_str(pv, "azure_deployment")?.map(String::from);
            let azure_api_version = optional_str(pv, "azure_api_version")?
                .unwrap_or(DEFAULT_AZURE_API_VERSION)
                .to_string();

            let google_project_id = optional_str(pv, "google_project_id")?.map(String::from);
            let google_region = optional_str(pv, "google_region")?.map(String::from);
            let aws_region = config_or_env_str(pv, "aws_region", Some(AWS_REGION_ENV));

            // Validate provider-specific required fields
            validate_provider_config(provider_type, &name, pv)?;

            // Pre-compute the URL template once so per-request URL building
            // is a single allocation (concat of pre-built Arc<str> parts)
            // rather than a multi-arg `format!()` call per request.
            let url_template = build_url_template(
                provider_type,
                base_url.as_deref(),
                azure_resource.as_deref(),
                azure_deployment.as_deref(),
                &azure_api_version,
                google_region.as_deref(),
                google_project_id.as_deref(),
                aws_region.as_deref(),
            )?;
            // Validate endpoint material before parsing or retaining
            // credentials. Unsafe authorities therefore fail deterministically
            // even when the same provider also has malformed auth material.
            let (auth, credential_sources) = build_auth(provider_type, pv, &name)?;
            let ambient_endpoint_scope = resolve_ambient_endpoint_scope(
                pv,
                &name,
                credential_sources,
                aws_region.as_deref(),
                &url_template,
            )?;

            providers.push(ResolvedProvider {
                name,
                provider_type,
                auth,
                priority,
                weight,
                model_patterns,
                model_mapping,
                default_model,
                multimodal_mode,
                connect_timeout,
                read_timeout,
                max_response_body_bytes,
                circuit,
                url_template,
                ambient_endpoint_scope,
            });
        }

        // Sort by priority (ascending — lower = tried first). The sort is
        // stable, so equal priorities keep configuration order.
        providers.sort_by_key(|p| p.priority);
        let weighted_selection = providers.iter().any(|p| p.weight.is_some());

        let fallback_enabled = optional_bool(config, "fallback_enabled")?.unwrap_or(true);

        let fallback_status_codes = optional_status_code_set(config, "fallback_on_status_codes")?
            .unwrap_or_else(|| [429, 500, 502, 503].into_iter().collect());

        let fallback_on_network_errors =
            optional_bool(config, "fallback_on_network_errors")?.unwrap_or(true);
        let fallback_on_protocol_errors =
            optional_bool(config, "fallback_on_protocol_errors")?.unwrap_or(true);
        let fallback_on_ambiguous_errors =
            optional_bool(config, "fallback_on_ambiguous_errors")?.unwrap_or(false);

        let fail_on_missing_model = optional_bool(config, "fail_on_missing_model")?.unwrap_or(true);
        let fail_on_no_matching_provider =
            optional_bool(config, "fail_on_no_matching_provider")?.unwrap_or(true);
        let max_concurrent_requests = usize::try_from(
            optional_u64(config, "max_concurrent_requests")?
                .unwrap_or(DEFAULT_MAX_CONCURRENT_REQUESTS as u64),
        )
        .map_err(|_| "ai_federation: `max_concurrent_requests` is too large".to_string())?;
        if max_concurrent_requests == 0 || max_concurrent_requests > MAX_CONCURRENT_REQUESTS {
            return Err(format!(
                "ai_federation: `max_concurrent_requests` must be between 1 and {MAX_CONCURRENT_REQUESTS}"
            ));
        }

        Ok(Self {
            providers,
            fallback_enabled,
            fallback_status_codes,
            fallback_on_network_errors,
            fallback_on_protocol_errors,
            fallback_on_ambiguous_errors,
            fail_on_missing_model,
            fail_on_no_matching_provider,
            request_slots: Arc::new(Semaphore::new(max_concurrent_requests)),
            http_client,
            streaming,
            stream_owner_id: next_provider_claim_owner_id(),
            weighted_selection,
        })
    }
}

const AI_FEDERATION_CONFIG_KEYS: &[&str] = &[
    "providers",
    "fallback_enabled",
    "fallback_on_status_codes",
    "fallback_on_network_errors",
    "fallback_on_protocol_errors",
    "fallback_on_ambiguous_errors",
    "fail_on_missing_model",
    "fail_on_no_matching_provider",
    "max_concurrent_requests",
    "streaming",
];

/// Accepted keys inside the root `streaming` block (issue #3298).
const AI_FEDERATION_STREAMING_KEYS: &[&str] =
    &["enabled", "max_event_bytes", "read_timeout_seconds"];

const AI_FEDERATION_PROVIDER_KEYS: &[&str] = &[
    "name",
    "provider_type",
    "api_key",
    "priority",
    "weight",
    "model_patterns",
    "model_mapping",
    "default_model",
    "multimodal_mode",
    "connect_timeout_seconds",
    "read_timeout_seconds",
    "max_response_body_bytes",
    "base_url",
    "allow_plaintext",
    "azure_resource",
    "azure_deployment",
    "azure_api_version",
    "google_project_id",
    "google_region",
    "google_service_account_json",
    "aws_region",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "allow_custom_endpoint_with_ambient_credentials",
    "circuit_breaker",
];

const PROVIDER_CIRCUIT_KEYS: &[&str] =
    &["failure_threshold", "cooldown_seconds", "success_threshold"];

fn validate_provider_field_types(provider: &Value) -> Result<(), String> {
    for field in [
        "api_key",
        "base_url",
        "azure_resource",
        "azure_deployment",
        "azure_api_version",
        "google_project_id",
        "google_region",
        "google_service_account_json",
        "aws_region",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
    ] {
        optional_str(provider, field)?;
    }
    optional_bool(provider, "allow_plaintext")?;
    optional_bool(provider, ALLOW_CUSTOM_ENDPOINT_WITH_AMBIENT_CREDENTIALS)?;
    Ok(())
}

fn parse_provider_response_limit(provider: &Value, name: &str) -> Result<usize, String> {
    let limit = usize::try_from(
        optional_u64(provider, "max_response_body_bytes")?
            .unwrap_or(DEFAULT_MAX_PROVIDER_RESPONSE_BYTES as u64),
    )
    .map_err(|_| {
        format!("ai_federation: provider {name:?} `max_response_body_bytes` is too large")
    })?;
    if limit == 0 || limit > MAX_PROVIDER_RESPONSE_BYTES {
        return Err(format!(
            "ai_federation: provider {name:?} `max_response_body_bytes` must be between 1 and {MAX_PROVIDER_RESPONSE_BYTES}"
        ));
    }
    Ok(limit)
}

fn parse_provider_circuit(
    provider: &Value,
    name: &str,
) -> Result<Option<ProviderCircuitConfig>, String> {
    let Some(value) = provider.get("circuit_breaker") else {
        return Ok(None);
    };
    let object = value.as_object().ok_or_else(|| {
        format!("ai_federation: provider {name:?} `circuit_breaker` must be an object")
    })?;
    crate::util::unknown_keys::reject_unknown_keys(
        object,
        "config.providers[].circuit_breaker",
        PROVIDER_CIRCUIT_KEYS,
        "ai_federation: `config.providers[].circuit_breaker`: ",
    )?;

    let failure_threshold = u32::try_from(optional_u64(value, "failure_threshold")?.unwrap_or(3))
        .map_err(|_| {
        format!("ai_federation: provider {name:?} circuit `failure_threshold` is too large")
    })?;
    let cooldown_seconds = optional_u64(value, "cooldown_seconds")?.unwrap_or(30);
    let success_threshold = u32::try_from(optional_u64(value, "success_threshold")?.unwrap_or(1))
        .map_err(|_| {
        format!("ai_federation: provider {name:?} circuit `success_threshold` is too large")
    })?;

    if failure_threshold == 0 || failure_threshold > 100 {
        return Err(format!(
            "ai_federation: provider {name:?} circuit `failure_threshold` must be between 1 and 100"
        ));
    }
    if cooldown_seconds == 0 || cooldown_seconds > 86_400 {
        return Err(format!(
            "ai_federation: provider {name:?} circuit `cooldown_seconds` must be between 1 and 86400"
        ));
    }
    if success_threshold == 0 || success_threshold > 100 {
        return Err(format!(
            "ai_federation: provider {name:?} circuit `success_threshold` must be between 1 and 100"
        ));
    }

    Ok(Some(ProviderCircuitConfig {
        failure_threshold,
        cooldown: Duration::from_secs(cooldown_seconds),
        success_threshold,
    }))
}

/// Reject the ambiguous streaming toggles that never existed.
///
/// The one supported spelling is the root `streaming` OBJECT (issue #3298).
/// `allow_streaming_block` is true only at root scope; per-provider streaming is
/// not configurable, so a provider entry still rejects all four names with a
/// field-specific diagnostic rather than silently ignoring them.
fn reject_unsupported_streaming_config(
    config: &Value,
    scope: &str,
    allow_streaming_block: bool,
) -> Result<(), String> {
    const UNSUPPORTED_STREAMING_FIELDS: &[&str] =
        &["stream", "streaming_enabled", "enable_streaming"];

    for field in UNSUPPORTED_STREAMING_FIELDS {
        if config.get(*field).is_some() {
            return Err(format!(
                "ai_federation: `{scope}` field `{field}` is unsupported; configure incremental provider streaming with the root `streaming` object (`enabled: true`)"
            ));
        }
    }
    match config.get("streaming") {
        None => {}
        Some(Value::Object(_)) if allow_streaming_block => {}
        Some(_) if allow_streaming_block => {
            return Err(format!(
                "ai_federation: `{scope}` field `streaming` must be an object with keys: `{}`",
                AI_FEDERATION_STREAMING_KEYS.join("`, `")
            ));
        }
        Some(_) => {
            return Err(format!(
                "ai_federation: `{scope}` field `streaming` is unsupported; streaming is configured once at the root of the plugin config, not per provider"
            ));
        }
    }

    Ok(())
}

/// Root streaming policy (issue #3298).
#[derive(Debug, Clone, Copy)]
struct StreamingPolicy {
    enabled: bool,
    /// Ceiling on one retained partial SSE event. Bounds every buffer the
    /// streaming path keeps: there is exactly one carry buffer per response.
    max_event_bytes: usize,
    /// Streaming-only override for the WHOLE-EXCHANGE provider budget.
    ///
    /// `None` inherits the selected provider's `read_timeout_seconds`. `Some(0)`
    /// removes the gateway-imposed bound entirely, which is the only way to
    /// serve a generation that legitimately runs longer than the per-call budget
    /// configured for the same provider's buffered requests.
    read_timeout_seconds: Option<u64>,
}

impl Default for StreamingPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_event_bytes: DEFAULT_MAX_STREAM_EVENT_BYTES,
            read_timeout_seconds: None,
        }
    }
}

fn parse_streaming_policy(config: &Value) -> Result<StreamingPolicy, String> {
    let Some(value) = config.get("streaming") else {
        return Ok(StreamingPolicy::default());
    };
    let object = value
        .as_object()
        .ok_or_else(|| "ai_federation: `streaming` must be an object".to_string())?;
    crate::util::unknown_keys::reject_unknown_keys(
        object,
        "streaming",
        AI_FEDERATION_STREAMING_KEYS,
        "ai_federation: `streaming`: ",
    )?;

    let enabled = optional_bool(value, "enabled")?.unwrap_or(false);
    let max_event_bytes = match optional_u64(value, "max_event_bytes")? {
        None => DEFAULT_MAX_STREAM_EVENT_BYTES,
        Some(raw) => usize::try_from(raw).map_err(|_| {
            format!(
                "ai_federation: `streaming.max_event_bytes` must be between {MIN_STREAM_EVENT_BYTES} and {MAX_STREAM_EVENT_BYTES}"
            )
        })?,
    };
    if !(MIN_STREAM_EVENT_BYTES..=MAX_STREAM_EVENT_BYTES).contains(&max_event_bytes) {
        return Err(format!(
            "ai_federation: `streaming.max_event_bytes` must be between {MIN_STREAM_EVENT_BYTES} and {MAX_STREAM_EVENT_BYTES}"
        ));
    }
    let read_timeout_seconds = optional_u64(value, "read_timeout_seconds")?;
    if let Some(seconds) = read_timeout_seconds
        && seconds > MAX_STREAM_READ_TIMEOUT_SECONDS
    {
        return Err(format!(
            "ai_federation: `streaming.read_timeout_seconds` must be between 0 (unbounded) and {MAX_STREAM_READ_TIMEOUT_SECONDS}"
        ));
    }

    Ok(StreamingPolicy {
        enabled,
        max_event_bytes,
        read_timeout_seconds,
    })
}

fn optional_u64(config: &Value, field: &'static str) -> Result<Option<u64>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_u64()
        .map(Some)
        .ok_or_else(|| format!("ai_federation: `{field}` must be an unsigned integer"))
}

fn optional_bool(config: &Value, field: &'static str) -> Result<Option<bool>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| format!("ai_federation: `{field}` must be a boolean"))
}

fn optional_str<'a>(config: &'a Value, field: &'static str) -> Result<Option<&'a str>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or_else(|| format!("ai_federation: `{field}` must be a string"))
}

fn optional_string_vec(config: &Value, field: &'static str) -> Result<Option<Vec<String>>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let Some(values) = value.as_array() else {
        return Err(format!("ai_federation: `{field}` must be an array"));
    };
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let Some(value) = value.as_str() else {
            return Err(format!(
                "ai_federation: `{field}` must contain only strings"
            ));
        };
        out.push(value.to_string());
    }
    Ok(Some(out))
}

fn optional_string_map(
    config: &Value,
    field: &'static str,
) -> Result<Option<HashMap<String, String>>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let Some(values) = value.as_object() else {
        return Err(format!("ai_federation: `{field}` must be an object"));
    };
    let mut out = HashMap::with_capacity(values.len());
    for (key, value) in values {
        let Some(value) = value.as_str() else {
            return Err(format!("ai_federation: `{field}` values must be strings"));
        };
        out.insert(key.clone(), value.to_string());
    }
    Ok(Some(out))
}

fn optional_status_code_set(
    config: &Value,
    field: &'static str,
) -> Result<Option<HashSet<u16>>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let Some(values) = value.as_array() else {
        return Err(format!("ai_federation: `{field}` must be an array"));
    };
    let mut out = HashSet::with_capacity(values.len());
    for value in values {
        let Some(value) = value.as_u64() else {
            return Err(format!(
                "ai_federation: `{field}` must contain integer status codes"
            ));
        };
        let status = u16::try_from(value).map_err(|_| {
            format!("ai_federation: `{field}` status code \"{value}\" is too large")
        })?;
        if !(100..=599).contains(&status) {
            return Err(format!(
                "ai_federation: `{field}` contains invalid HTTP status code \"{status}\""
            ));
        }
        if (200..300).contains(&status) {
            return Err(format!(
                "ai_federation: `{field}` cannot replay committed success status \"{status}\""
            ));
        }
        out.insert(status);
    }
    Ok(Some(out))
}

/// Reject a static provider credential that cannot become an HTTP header value.
///
/// `build_auth_headers` and `apply_stream_boundary_headers` hand these strings
/// straight to the request builder, so a credential carrying a newline or a
/// control character was only discovered at dispatch: every request to that
/// provider failed with a `502` the operator could not diagnose, and `validate`
/// reported the configuration as good (issue #5259). Screening the FINAL header
/// value here — after secret/environment resolution and with the `Bearer `
/// prefix already applied — turns an operator typo into a configuration error.
/// The credential itself is never echoed.
fn validate_static_credential_header(
    provider: &str,
    field: &str,
    value: &str,
) -> Result<(), String> {
    if crate::util::http_headers::header_value_from_text(value).is_err() {
        return Err(format!(
            "ai_federation: provider {provider:?} `{field}` is not a valid HTTP header value"
        ));
    }
    Ok(())
}

/// Resolve a required static API key and prove it can be sent as a header value.
fn required_api_key(config: &Value, name: &str) -> Result<String, String> {
    let api_key = config_secret_or_env_str(config, name, "api_key", None)?.ok_or(format!(
        "ai_federation: provider {name:?} missing `api_key`"
    ))?;
    // Header-value validity is a per-byte property, so proving the key itself
    // is sendable also proves the `Bearer {api_key}` form the bearer providers
    // build is sendable.
    validate_static_credential_header(name, "api_key", &api_key)?;
    Ok(api_key)
}

/// Build the authentication method for a provider, together with where each
/// AWS credential came from (all `false` for every provider but
/// `aws_bedrock`), so the endpoint scope is decided from the values this
/// resolution actually used (issue #6111).
fn build_auth(
    provider_type: ProviderType,
    config: &Value,
    name: &str,
) -> Result<(AuthMethod, AwsCredentialSources), String> {
    let auth = match provider_type {
        // Bearer token providers
        ProviderType::OpenAi
        | ProviderType::Mistral
        | ProviderType::Xai
        | ProviderType::DeepSeek
        | ProviderType::MetaLlama
        | ProviderType::HuggingFace
        | ProviderType::Cohere => AuthMethod::BearerToken {
            api_key: required_api_key(config, name)?,
        },

        ProviderType::Anthropic => AuthMethod::CustomHeader {
            header_name: "x-api-key".to_string(),
            api_key: required_api_key(config, name)?,
        },

        ProviderType::AzureOpenAi => AuthMethod::CustomHeader {
            header_name: "api-key".to_string(),
            api_key: required_api_key(config, name)?,
        },

        ProviderType::GoogleGemini => AuthMethod::CustomHeader {
            header_name: "x-goog-api-key".to_string(),
            api_key: required_api_key(config, name)?,
        },

        ProviderType::GoogleVertex => {
            let sa_json =
                config_secret_or_env_str(config, name, "google_service_account_json", None)?
                    .ok_or(format!(
                        "ai_federation: provider {name:?} missing `google_service_account_json`"
                    ))?;
            AuthMethod::GoogleOAuth2 {
                cache: Arc::new(OAuth2Cache::new(sa_json).map_err(|error| {
                    format!("ai_federation: provider {name:?} OAuth configuration failed: {error}")
                })?),
            }
        }

        ProviderType::AwsBedrock => {
            let region = config_or_env_str(config, "aws_region", Some(AWS_REGION_ENV)).ok_or(
                format!("ai_federation: provider {name:?} missing `aws_region`"),
            )?;
            let mut sources = AwsCredentialSources {
                access_key_id_from_env: !config_str_present(config, "aws_access_key_id"),
                secret_access_key_from_env: !config_str_present(config, "aws_secret_access_key"),
                session_token_from_env: false,
            };
            let access_key_id = config_secret_or_env_str(
                config,
                name,
                "aws_access_key_id",
                Some(&["AWS_ACCESS_KEY_ID"]),
            )?
            .ok_or(format!(
                "ai_federation: provider {name:?} missing `aws_access_key_id`"
            ))?;
            let secret_access_key = config_secret_or_env_str(
                config,
                name,
                "aws_secret_access_key",
                Some(&["AWS_SECRET_ACCESS_KEY"]),
            )?
            .ok_or(format!(
                "ai_federation: provider {name:?} missing `aws_secret_access_key`"
            ))?;
            // An STS session token is bound to its access key, so
            // `AWS_SESSION_TOKEN` only completes a key pair that also resolved
            // from the environment; a config key pair uses only the config
            // `aws_session_token` (issue #6111).
            let session_token_env = sources
                .may_use_environment_session_token()
                .then_some(AWS_SESSION_TOKEN_ENV);
            let session_token =
                config_secret_or_env_str(config, name, "aws_session_token", session_token_env)?;
            sources.session_token_from_env =
                session_token.is_some() && !config_str_present(config, "aws_session_token");
            // SigV4 embeds the access key id in the `Authorization` value and
            // sends the session token as `x-amz-security-token`, so both are
            // static header values and fail the same way at dispatch.
            validate_static_credential_header(name, "aws_access_key_id", &access_key_id)?;
            if let Some(token) = session_token.as_deref() {
                validate_static_credential_header(name, "aws_session_token", token)?;
            }

            let auth = AuthMethod::AwsSigV4 {
                config: aws_sigv4::AwsSigV4Config {
                    region,
                    access_key_id,
                    secret_access_key,
                    session_token,
                },
            };
            return Ok((auth, sources));
        }
    };
    Ok((auth, AwsCredentialSources::default()))
}

/// Environment fallback for `aws_session_token`, consulted only when the
/// `aws_bedrock` key pair also resolved from the environment.
const AWS_SESSION_TOKEN_ENV: &[&str] = &["AWS_SESSION_TOKEN"];

/// Environment fallback for `aws_region`. Shared by the constructor and
/// [`stream_route_plan`] so both resolve the field identically.
const AWS_REGION_ENV: &[&str] = &["AWS_DEFAULT_REGION", "AWS_REGION"];

/// Read a string value from config, falling back to environment variables.
///
/// An empty string counts as absent, both in config and in the environment.
fn config_or_env_str(config: &Value, field: &str, env_vars: Option<&[&str]>) -> Option<String> {
    if let Some(s) = config.get(field).and_then(|v| v.as_str())
        && !s.is_empty()
    {
        return Some(s.to_string());
    }
    if let Some(vars) = env_vars {
        for var in vars {
            if let Ok(val) = std::env::var(var)
                && !val.is_empty()
            {
                return Some(val);
            }
        }
    }
    None
}

/// Read a credential-bearing provider field.
///
/// A whole-value `${FERRUM_PLUGIN_SECRET_<NAME>}` reference resolves against the
/// process environment through the shared plugin-secret namespace boundary
/// ([`resolve_plugin_secret_env`]), so a provider key, a Google service-account
/// JSON document, or AWS secrets need not be stored as configuration rows. A
/// `${...}` reference to any other variable is refused before anything is read,
/// so a config writer cannot route an unrelated process secret to a provider
/// endpoint it chose. A reference counts as CONFIG-sourced (the operator placed
/// the value in the plugin namespace deliberately), so it never triggers the
/// ambient-AWS endpoint scope. Absent or empty config values keep the
/// field-specific environment fallback of [`config_or_env_str`]. Diagnostics
/// never echo the reference or its value.
fn config_secret_or_env_str(
    config: &Value,
    provider: &str,
    field: &str,
    env_vars: Option<&[&str]>,
) -> Result<Option<String>, String> {
    if let Some(raw) = config.get(field).and_then(Value::as_str)
        && !raw.is_empty()
    {
        if let Some(var) = raw
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
        {
            let label = format!("ai_federation: provider {provider:?} `{field}`");
            return resolve_plugin_secret_env(&label, var).map(Some);
        }
        return Ok(Some(raw.to_string()));
    }
    Ok(config_or_env_str(config, field, env_vars))
}

/// Whether the provider config itself carries a non-empty value for `field`,
/// the same rule [`config_or_env_str`] applies before an environment fallback.
fn config_str_present(config: &Value, field: &str) -> bool {
    config
        .get(field)
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
}

/// Scope the process-environment AWS credentials of an `aws_bedrock` provider
/// to official Bedrock Runtime endpoints (issue #6111).
///
/// `credential_sources` is what `build_auth` actually resolved (all `false` for
/// other providers). A credential from the environment belongs to the gateway
/// process, not to the config author, so the endpoint that config selects
/// (`base_url`, or the host derived from `aws_region`) must be the service
/// itself unless `allow_custom_endpoint_with_ambient_credentials` is set.
/// Returns the scope the request path re-checks, or `None` when the
/// credentials are the config's own or the operator opted out.
fn resolve_ambient_endpoint_scope(
    config: &Value,
    name: &str,
    credential_sources: AwsCredentialSources,
    aws_region: Option<&str>,
    url_template: &UrlTemplate,
) -> Result<Option<AmbientAwsEndpointScope>, String> {
    if !credential_sources.is_ambient() {
        return Ok(None);
    }
    if optional_bool(config, ALLOW_CUSTOM_ENDPOINT_WITH_AMBIENT_CREDENTIALS)?.unwrap_or(false) {
        info!(
            provider = %name,
            "ai_federation: process-environment AWS credentials may be sent to a custom Bedrock endpoint (`allow_custom_endpoint_with_ambient_credentials` is true)"
        );
        return Ok(None);
    }

    let region = aws_region.ok_or(format!(
        "ai_federation: provider {name:?} missing `aws_region`"
    ))?;
    let scope = AmbientAwsEndpointScope::new(AwsService::BedrockRuntime, region);
    // The model is a validated path component appended after the authority,
    // so any placeholder renders the same scheme, host, and port.
    let rendered = url_template.render("model");
    if let Ok(url) = Url::parse(&rendered)
        && scope.permits_url(&url)
    {
        return Ok(Some(scope));
    }
    Err(format!(
        "ai_federation: provider {name:?} resolves {} from the process environment, so its \
         endpoint must be an official Amazon Bedrock Runtime endpoint for the configured region \
         over HTTPS on the default port (`https://bedrock-runtime[-fips].<region>.amazonaws.com`, \
         `https://bedrock-runtime[-fips].<region>.api.aws`, or an interface VPC endpoint \
         `https://vpce-<id>[-<az>].bedrock-runtime[-fips].<region>.vpce.amazonaws.com`, where \
         `<region>` is a commercial or GovCloud region; a `cn-*` region uses `amazonaws.com.cn` \
         and the dual-stack `api.amazonwebservices.com.cn` instead); set the AWS credentials in \
         the provider config, or set `{ALLOW_CUSTOM_ENDPOINT_WITH_AMBIENT_CREDENTIALS}: true` on \
         the provider to send the process credentials to this endpoint deliberately",
        credential_sources.ambient_field_list()
    ))
}

/// Validate provider-specific required config fields.
fn validate_provider_config(
    provider_type: ProviderType,
    name: &str,
    config: &Value,
) -> Result<(), String> {
    match provider_type {
        ProviderType::AzureOpenAi => {
            if config["azure_resource"].as_str().is_none() {
                return Err(format!(
                    "ai_federation: provider {name:?} (azure_openai) missing `azure_resource`"
                ));
            }
            if config["azure_deployment"].as_str().is_none() {
                return Err(format!(
                    "ai_federation: provider {name:?} (azure_openai) missing `azure_deployment`"
                ));
            }
        }
        ProviderType::GoogleVertex => {
            if config["google_project_id"].as_str().is_none() {
                return Err(format!(
                    "ai_federation: provider {name:?} (google_vertex) missing `google_project_id`"
                ));
            }
            if config["google_region"].as_str().is_none() {
                return Err(format!(
                    "ai_federation: provider {name:?} (google_vertex) missing `google_region`"
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Model routing
// ---------------------------------------------------------------------------

// Model globs are matched by the shared `utils::ai_model_glob` helper: the
// pattern is anchored to both ends of the model name and a `*` window may not
// consume a URL-structural separator or whitespace. The matcher lives in
// `plugins::utils` rather than here because `ai_stream_router` carries the same
// contract, and the two private copies drifted into the same defect twice
// (issue #5255 here, issues #5297 / #5392 there). Identifier admission still
// caps client model names and operator patterns at `MAX_MODEL_IDENTIFIER_BYTES`.

/// Validate that a resolved model name is safe to substitute into a URL
/// path component.
///
/// Three providers (Google Gemini, Google Vertex AI, AWS Bedrock) embed
/// the resolved model directly in the URL path (`prefix + model +
/// suffix`). Without validation, a user-supplied `model` field can steer
/// the request to a different provider API path on the operator's API
/// key — e.g. `gemini-../streamGenerateContent?key=stolen` collapses to
/// a different endpoint after URL normalization.
///
/// Allowed charset: `[A-Za-z0-9._:-]`. The colon is required for AWS
/// Bedrock model identifiers like
/// `anthropic.claude-3-5-sonnet-20240620-v1:0`. The dot is required for
/// every provider's versioning scheme. The hyphen and underscore cover
/// the rest of the legitimate model-name space across all three.
///
/// Additionally, `..` is rejected outright — even though both `.`
/// characters are in the allowed set individually, the sequence is the
/// canonical path-traversal token after URL normalization.
fn is_valid_url_model_component(model: &str) -> bool {
    if model.is_empty() {
        return false;
    }
    if model.contains("..") {
        return false;
    }
    model
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b':')
}

fn is_valid_model_identifier(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= MAX_MODEL_IDENTIFIER_BYTES
        && !model.contains("..")
        && model.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':' | b'/' | b'+')
        })
}

/// Whether a provider embeds the resolved model directly in the URL path.
///
/// Only these providers are vulnerable to URL injection via the `model`
/// field — for OpenAI-compatible / Anthropic / Cohere providers the
/// model goes into the request body, not the URL.
/// Record a provider skipped because its circuit is open: bump
/// `ai_federation_circuit_open_skips` and name it as the last circuit seen.
/// Shared by the buffered loop and the streaming claim so both publish the
/// same keys (issue #7125).
fn record_circuit_open_skip(ctx: &mut RequestContext, provider_name: &str) {
    let skips = ctx
        .metadata
        .get("ai_federation_circuit_open_skips")
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_add(1);
    ctx.metadata.insert(
        "ai_federation_circuit_open_skips".to_string(),
        skips.to_string(),
    );
    ctx.metadata.insert(
        "ai_federation_circuit_last_provider".to_string(),
        provider_name.to_string(),
    );
    ctx.metadata.insert(
        "ai_federation_circuit_last_state".to_string(),
        "open".to_string(),
    );
}

/// Record the circuit admission of a provider the request is sent to (the
/// buffered loop's attempt, or the streaming claim's committed provider), and
/// count a half-open probe. A provider without a circuit records nothing.
fn record_circuit_admission(
    ctx: &mut RequestContext,
    provider: &ResolvedProvider,
    admission: CircuitAdmission,
) {
    if provider.circuit.is_none() {
        return;
    }
    ctx.metadata.insert(
        "ai_federation_circuit_last_provider".to_string(),
        provider.name.clone(),
    );
    ctx.metadata.insert(
        "ai_federation_circuit_last_state".to_string(),
        match admission {
            CircuitAdmission::Closed => "closed",
            CircuitAdmission::HalfOpenProbe => "half_open_probe",
            CircuitAdmission::Open => "open",
        }
        .to_string(),
    );
    if admission == CircuitAdmission::HalfOpenProbe {
        let probes = ctx
            .metadata
            .get("ai_federation_circuit_half_open_probes")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_add(1);
        ctx.metadata.insert(
            "ai_federation_circuit_half_open_probes".to_string(),
            probes.to_string(),
        );
        info!(
            provider = %provider.name,
            "ai_federation: provider circuit admitted a half-open probe"
        );
    }
}

fn provider_embeds_model_in_url(provider_type: ProviderType) -> bool {
    matches!(
        provider_type,
        ProviderType::GoogleGemini | ProviderType::GoogleVertex | ProviderType::AwsBedrock
    )
}

impl AiFederation {
    /// Find all providers matching a model name, in attempt order.
    /// `eligible` is the weighted-selection eligibility rule (see
    /// [`Self::ordered_provider_indices`]); it never filters the list.
    fn find_providers_for_model(
        &self,
        model: &str,
        eligible: impl Fn(&ResolvedProvider) -> bool,
    ) -> Vec<&ResolvedProvider> {
        if !self.weighted_selection {
            // The common unweighted case keeps its single allocation.
            return self
                .providers
                .iter()
                .filter(|provider| provider_matches_model(provider, model))
                .collect();
        }
        self.ordered_provider_indices(model, eligible)
            .into_iter()
            .filter_map(|index| self.providers.get(index))
            .collect()
    }

    /// Indices of every provider matching `model`, in attempt order.
    ///
    /// The base order is ascending `priority`, configuration order within a
    /// priority (empty `model_patterns` is a catch-all). When a provider
    /// configures `weight`, the FIRST attempt among the leading equal-priority
    /// group is chosen by weighted random selection; every later attempt keeps
    /// the deterministic order. Shared by the buffered and streaming paths so
    /// both select the same way.
    ///
    /// `eligible` excludes providers the calling path could not serve this
    /// request with (a request shape the provider cannot take, a
    /// `multimodal_mode` that refuses its content parts, and on the streaming
    /// claim also its stream-eligibility rule), so their
    /// share is renormalized among the providers that can serve it instead of
    /// transferring wholesale to the next one in order.
    fn ordered_provider_indices(
        &self,
        model: &str,
        eligible: impl Fn(&ResolvedProvider) -> bool,
    ) -> Vec<usize> {
        let mut order: Vec<usize> = self
            .providers
            .iter()
            .enumerate()
            .filter(|(_, provider)| provider_matches_model(provider, model))
            .map(|(index, _)| index)
            .collect();
        if self.weighted_selection {
            apply_weighted_first_choice(
                &self.providers,
                &mut order,
                eligible,
                weighted_selection_roll,
            );
        }
        order
    }

    /// Check the shapes of a request for every provider that matches `model`.
    fn admit_request<'a>(&self, openai_body: &'a Value, model: &str) -> RequestAdmission<'a> {
        RequestAdmission::new(
            openai_body,
            self.providers
                .iter()
                .filter(|provider| provider_matches_model(provider, model)),
        )
    }

    /// Whether the buffered path would call `provider`: the request passes every
    /// check that an attempt makes before it.
    fn would_call_provider(
        provider: &ResolvedProvider,
        openai_body: &Value,
        model: &str,
        request_admission: &RequestAdmission<'_>,
        multimodal_usage: &MultimodalUsage,
    ) -> bool {
        let Ok(tools) = request_admission.for_provider(provider) else {
            return false;
        };
        let resolved_model = Self::resolve_model(provider, model);
        (!provider_embeds_model_in_url(provider.provider_type)
            || is_valid_url_model_component(&resolved_model))
            && validate_multimodal_policy(provider, openai_body, multimodal_usage).is_ok()
            && translate_request(provider, openai_body, tools, &resolved_model).is_ok()
    }

    /// Resolve the actual model name to send to the provider.
    fn resolve_model(provider: &ResolvedProvider, model: &str) -> String {
        if let Some(mapped) = provider.model_mapping.get(model) {
            return mapped.clone();
        }
        if let Some(ref default) = provider.default_model {
            return default.clone();
        }
        model.to_string()
    }
}

/// Move the weighted-random pick among the leading equal-priority group of
/// `order` to the front, keeping every other candidate's relative order.
///
/// Only a group in which at least one provider configured `weight` is
/// reordered (an unweighted group keeps configuration order); providers without
/// a `weight` count as `1`. A provider whose circuit cannot currently admit
/// competes with weight `0`, because the attempt loop would only skip it and
/// hand its share to the next provider in configuration order; so does one the
/// caller marks ineligible. `roll` produces the random draw and is invoked only
/// when at least two providers of the group have a positive share, so a
/// request whose selection cannot change draws nothing; it is injected so
/// selection is deterministic under test.
fn apply_weighted_first_choice(
    providers: &[ResolvedProvider],
    order: &mut [usize],
    eligible: impl Fn(&ResolvedProvider) -> bool,
    roll: impl FnOnce() -> u64,
) {
    let Some(lead_priority) = order
        .first()
        .and_then(|index| providers.get(*index))
        .map(|provider| provider.priority)
    else {
        return;
    };
    let group_len = order
        .iter()
        .take_while(|index| {
            providers
                .get(**index)
                .is_some_and(|provider| provider.priority == lead_priority)
        })
        .count();
    if group_len < 2 {
        return;
    }
    let group = &order[..group_len];
    if !group.iter().any(|index| {
        providers
            .get(*index)
            .is_some_and(|provider| provider.weight.is_some())
    }) {
        return;
    }
    let weights: Vec<u64> = group
        .iter()
        .map(|index| {
            providers
                .get(*index)
                .filter(|provider| {
                    eligible(provider)
                        && provider
                            .circuit
                            .as_ref()
                            .is_none_or(|circuit| circuit.may_admit())
                })
                .map_or(0, |provider| u64::from(provider.weight.unwrap_or(1)))
        })
        .collect();
    if weights.iter().filter(|weight| **weight > 0).count() < 2 {
        // Zero or one provider can take the first attempt: the order cannot
        // change (a lone positive share is moved to the front without a draw).
        if let Some(position) = weights.iter().position(|weight| *weight > 0) {
            order[..=position].rotate_right(1);
        }
        return;
    }
    // At most MAX_PROVIDERS * MAX_PROVIDER_WEIGHT, far below u64::MAX.
    let total: u64 = weights.iter().sum();
    let mut target = roll() % total;
    let mut chosen = 0;
    for (position, weight) in weights.iter().enumerate() {
        if target < *weight {
            chosen = position;
            break;
        }
        target -= *weight;
    }
    order[..=chosen].rotate_right(1);
}

/// One random draw for weighted provider selection. Taken only when a
/// provider configured `weight`. Falls back to the monotonic clock if the
/// system RNG is unavailable, which still spreads selection.
fn weighted_selection_roll() -> u64 {
    use crate::fips::backend::rand::SecureRandom as _;
    let mut bytes = [0u8; 8];
    if crate::fips::backend::rand::SystemRandom::new()
        .fill(&mut bytes)
        .is_ok()
    {
        return u64::from_ne_bytes(bytes);
    }
    crate::socket_opts::monotonic_now_ms()
}

// ---------------------------------------------------------------------------
// Request translation
// ---------------------------------------------------------------------------

/// Translation result: (url, extra_headers, body_bytes)
type TranslatedRequest = (String, Vec<(String, String)>, Vec<u8>);

/// Detect whether an OpenAI-format request asks for a streamed response.
///
/// This is the claim predicate of the streaming path (`streaming.enabled`):
/// only a request it accepts can be claimed for a streamed provider call, and
/// a claimed request whose final body no longer asks for a stream is refused.
/// The buffered "terminate and respond" path makes a single non-streaming
/// provider call and normalizes one JSON document, so an unclaimed streaming
/// request that reaches `dispatch_finalized_request_egress` is refused there
/// with a clear, OpenAI-shaped error rather than forwarded. Only
/// `stream: true` (a real boolean) is streaming. A missing field requests the
/// buffered path; any present non-boolean value is rejected by request-shape
/// validation before provider I/O.
fn request_wants_streaming(openai_body: &Value) -> bool {
    openai_body["stream"].as_bool() == Some(true)
}

/// How far [`validate_openai_request`] leaves the shapes of a request to one
/// provider. The default is the set that every adapter can translate, so a
/// request that passes it passes every other combination too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct RequestShapeRules {
    /// The provider implements the Chat Completions API and receives the
    /// client's own body, so it decides about a content part, a tool, a tool
    /// call, or a `tool_choice` of a type this plugin does not know, and about
    /// the legacy function messages.
    forwarded: bool,
    /// The provider's `multimodal_mode` drops every part that is not text, so
    /// those parts are not inspected.
    drops_non_text: bool,
}

impl RequestShapeRules {
    fn for_provider(provider: &ResolvedProvider) -> Self {
        Self {
            forwarded: provider.provider_type.is_openai_compatible(),
            drops_non_text: provider.multimodal_mode == MultimodalMode::TextOnlyWithWarning,
        }
    }
}

/// What [`validate_openai_request`] says about one request under one set of
/// [`RequestShapeRules`].
type AdmissionOutcome<'a> = Result<Option<Vec<OpenAiTool<'a>>>, String>;

/// The request-shape decision for every provider that matches a request.
struct RequestAdmission<'a> {
    /// The outcome under the default rules. A pass holds for every provider.
    common: AdmissionOutcome<'a>,
    /// Filled only when `common` refuses: one entry for each other rule set
    /// among the matching providers, so a long provider list does not repeat
    /// the check of a large body.
    relaxed: Vec<(RequestShapeRules, AdmissionOutcome<'a>)>,
}

impl<'a> RequestAdmission<'a> {
    fn new<'p>(
        openai_body: &'a Value,
        providers: impl Iterator<Item = &'p ResolvedProvider>,
    ) -> Self {
        let common = validate_openai_request(openai_body, RequestShapeRules::default());
        let mut relaxed: Vec<(RequestShapeRules, AdmissionOutcome<'a>)> = Vec::new();
        if common.is_err() {
            for provider in providers {
                let rules = RequestShapeRules::for_provider(provider);
                if rules != RequestShapeRules::default()
                    && !relaxed.iter().any(|(checked, _)| *checked == rules)
                {
                    relaxed.push((rules, validate_openai_request(openai_body, rules)));
                }
            }
        }
        Self { common, relaxed }
    }

    /// The parsed `tools` list for `provider`, or why it cannot take the
    /// request.
    fn for_provider(&self, provider: &ResolvedProvider) -> Result<Option<&[OpenAiTool<'a>]>, &str> {
        let rules = RequestShapeRules::for_provider(provider);
        let outcome = self
            .relaxed
            .iter()
            .find(|(checked, _)| *checked == rules)
            .map_or(&self.common, |(_, outcome)| outcome);
        match outcome {
            Ok(tools) => Ok(tools.as_deref()),
            Err(message) => Err(message),
        }
    }

    /// The first provider's refusal when none of `providers` can take the
    /// request.
    fn refusal<'p>(&self, providers: impl Iterator<Item = &'p ResolvedProvider>) -> Option<&str> {
        let mut first = None;
        for provider in providers {
            match self.for_provider(provider) {
                Ok(_) => return None,
                Err(message) => first = first.or(Some(message)),
            }
        }
        first
    }
}

/// Validate the client's OpenAI Chat Completions request and return its parsed
/// `tools` list, which the caller hands to every provider translation so the
/// list is parsed once per request.
fn validate_openai_request(openai_body: &Value, rules: RequestShapeRules) -> AdmissionOutcome<'_> {
    let object = openai_body
        .as_object()
        .ok_or("ai_federation: request body must be a JSON object")?;
    // The provider is chosen by the exact `model`, and unknown members are
    // forwarded, so a provider that also accepts `Model` could serve another.
    if request_case_conflict(openai_body).is_some() {
        return Err(
            "ai_federation: request spells a member name in another letter case".to_string(),
        );
    }
    if object
        .get("stream")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err("ai_federation: 'stream' must be a boolean when present".to_string());
    }
    let messages = object
        .get("messages")
        .and_then(Value::as_array)
        .ok_or("ai_federation: request missing 'messages' array")?;
    if messages.is_empty() {
        return Err("ai_federation: 'messages' array must not be empty".to_string());
    }

    let mut tool_call_ids = HashSet::new();
    for (index, message) in messages.iter().enumerate() {
        let message_object = message
            .as_object()
            .ok_or_else(|| format!("ai_federation: messages[{index}] must be an object"))?;
        let role = message_object
            .get("role")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("ai_federation: messages[{index}] missing string role"))?;
        let is_function_result = rules.forwarded && role == "function";
        if !matches!(role, "system" | "developer" | "user" | "assistant" | "tool")
            && !is_function_result
        {
            let role = bounded_error_value(role);
            return Err(format!(
                "ai_federation: messages[{index}] has unsupported role '{role}'"
            ));
        }

        // `"tool_calls": null` is absent, as on the streaming route (#7070).
        let has_tool_calls = present_tool_calls(message).is_some();
        let function_call = present_non_null(message, "function_call");
        if function_call.is_some() && !rules.forwarded {
            return Err(format!(
                "ai_federation: messages[{index}] uses the legacy function_call; use tool_calls"
            ));
        }
        let has_function_call = function_call.is_some_and(Value::is_object);
        let content_is_optional =
            is_function_result || (role == "assistant" && (has_tool_calls || has_function_call));
        match message_object.get("content") {
            Some(Value::String(_)) => {}
            Some(content @ Value::Array(_)) => {
                validate_openai_content_parts(content, index, rules)?;
            }
            Some(Value::Null) | None if content_is_optional => {}
            _ => {
                return Err(format!(
                    "ai_federation: messages[{index}] content must be a string or content-parts array"
                ));
            }
        }

        if role == "assistant" {
            for id in admitted_tool_call_ids(message, index, rules)? {
                if !tool_call_ids.insert(id) {
                    return Err(format!(
                        "ai_federation: messages[{index}] repeats a tool-call id"
                    ));
                }
            }
        } else if has_tool_calls {
            return Err(format!(
                "ai_federation: messages[{index}] tool_calls are only valid on assistant messages"
            ));
        }

        if role == "tool" {
            let tool_call_id = read_tool_call_id(message_object.get("tool_call_id")).map_err(
                |error| match error {
                    ToolCallIdError::Missing => format!(
                        "ai_federation: messages[{index}] tool message missing tool_call_id"
                    ),
                    ToolCallIdError::InvalidLength => format!(
                        "ai_federation: messages[{index}] tool_call_id must be 1-{MAX_TOOL_CALL_ID_BYTES} bytes"
                    ),
                },
            )?;
            if !tool_call_ids.contains(tool_call_id) {
                return Err(format!(
                    "ai_federation: messages[{index}] tool_call_id has no preceding assistant tool call"
                ));
            }
            tool_result_text(message_object.get("content").unwrap_or(&Value::Null))?;
        }
    }

    let tools = parse_openai_tools(openai_body, rules)?;
    validate_openai_tool_choice(openai_body, tools.as_deref(), rules)?;
    normalized_stop_sequences(openai_body)?;
    openai_max_output_tokens(openai_body)?;
    for field in ["temperature", "top_p"] {
        openai_sampling_number(openai_body, field)?;
    }
    Ok(tools)
}

fn validate_openai_content_parts(
    content: &Value,
    message_index: usize,
    rules: RequestShapeRules,
) -> Result<(), String> {
    let parts = content.as_array().ok_or_else(|| {
        format!("ai_federation: messages[{message_index}] content must be an array")
    })?;
    if parts.is_empty() {
        return Err(format!(
            "ai_federation: messages[{message_index}] content-parts array must not be empty"
        ));
    }
    for (part_index, part) in parts.iter().enumerate() {
        let part = part.as_object().ok_or_else(|| {
            format!(
                "ai_federation: messages[{message_index}].content[{part_index}] must be an object"
            )
        })?;
        let part_type = part
            .get("type")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                format!(
                    "ai_federation: messages[{message_index}].content[{part_index}] missing non-empty type"
                )
            })?;
        if rules.drops_non_text && part_type != "text" {
            continue;
        }
        match part_type {
            "text" => {
                if part.get("text").and_then(Value::as_str).is_none() {
                    return Err(format!(
                        "ai_federation: messages[{message_index}].content[{part_index}] text part missing string text"
                    ));
                }
            }
            "image_url" => {
                if part
                    .get("image_url")
                    .and_then(Value::as_object)
                    .and_then(|image| image.get("url"))
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .is_none()
                {
                    return Err(format!(
                        "ai_federation: messages[{message_index}].content[{part_index}] image_url part missing non-empty image_url.url"
                    ));
                }
            }
            "input_audio" => {
                let audio = part.get("input_audio").and_then(Value::as_object);
                let has_data = audio
                    .and_then(|audio| audio.get("data"))
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty());
                let has_format = audio
                    .and_then(|audio| audio.get("format"))
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty());
                if !has_data || !has_format {
                    return Err(format!(
                        "ai_federation: messages[{message_index}].content[{part_index}] input_audio part requires non-empty input_audio.data and input_audio.format"
                    ));
                }
            }
            _ if rules.forwarded => {}
            _ => {
                return Err(format!(
                    "ai_federation: messages[{message_index}].content[{part_index}] has an unsupported content-part type"
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
struct ParsedToolCall {
    id: String,
    name: String,
    arguments: Value,
    /// Opaque Gemini/Vertex thought signature carried on the OpenAI tool call
    /// as `extra_content.google.thought_signature` (Google's OpenAI
    /// compatibility convention). Restored on the reconstructed native
    /// `functionCall` part; never logged.
    thought_signature: Option<String>,
}

/// Upper bound on one opaque Gemini/Vertex thought signature carried through a
/// tool call. Real signatures are a few KiB of base64; the bound keeps a
/// hostile transcript from smuggling an unbounded blob through the extension.
const MAX_THOUGHT_SIGNATURE_BYTES: usize = 64 * 1024;

/// Read the `extra_content.google.thought_signature` extension of an OpenAI
/// tool call. Absent or `null` at any level is `None`; a present but malformed value is
/// an error so a continuation is never silently sent unsigned. The value is
/// never echoed in a diagnostic.
fn parse_tool_call_thought_signature(
    call_object: &serde_json::Map<String, Value>,
    scope: &str,
) -> Result<Option<String>, String> {
    // `null` at any level is an unset optional field, not a malformed one:
    // serializers that emit explicit nulls must not turn an unsigned call
    // into a rejected transcript.
    let Some(extra) = call_object
        .get("extra_content")
        .filter(|value| !value.is_null())
    else {
        return Ok(None);
    };
    let extra = extra
        .as_object()
        .ok_or_else(|| format!("ai_federation: {scope} extra_content must be an object"))?;
    let Some(google) = extra.get("google").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let google = google
        .as_object()
        .ok_or_else(|| format!("ai_federation: {scope} extra_content.google must be an object"))?;
    let Some(signature) = google
        .get("thought_signature")
        .filter(|value| !value.is_null())
    else {
        return Ok(None);
    };
    match signature.as_str() {
        Some(value) if !value.is_empty() && value.len() <= MAX_THOUGHT_SIGNATURE_BYTES => {
            Ok(Some(value.to_string()))
        }
        _ => Err(format!(
            "ai_federation: {scope} extra_content.google.thought_signature must be a non-empty string of at most {MAX_THOUGHT_SIGNATURE_BYTES} bytes"
        )),
    }
}

struct ProviderToolCall<'a> {
    id: &'a str,
    name: &'a str,
    arguments: &'a str,
}

/// Parse an assistant message's `tool_calls` through the shared OpenAI
/// admission rules (issue #7070: `null` is absent, ids are bounded), reading
/// this adapter's Gemini `thought_signature` extension right after each
/// entry's common fields, so diagnostics keep per-call order.
fn parse_openai_tool_calls(
    message: &Value,
    message_index: usize,
) -> Result<Vec<ParsedToolCall>, String> {
    let entries = openai_tool_call_entries(message, message_index)?;
    let mut parsed = Vec::with_capacity(entries.len());
    for (tool_index, entry) in entries.iter().enumerate() {
        parsed.push(parse_openai_tool_call(entry, message_index, tool_index)?);
    }
    Ok(parsed)
}

fn openai_tool_call_entries(message: &Value, message_index: usize) -> Result<&[Value], String> {
    ai_translation::openai_tool_call_entries(message, message_index)
        .map_err(|error| format!("ai_federation: {error}"))
}

fn parse_openai_tool_call(
    entry: &Value,
    message_index: usize,
    tool_index: usize,
) -> Result<ParsedToolCall, String> {
    let call = ai_translation::parse_openai_tool_call(entry, message_index, tool_index)
        .map_err(|error| format!("ai_federation: {error}"))?;
    let thought_signature = match entry.as_object() {
        Some(call_object) => parse_tool_call_thought_signature(
            call_object,
            &format!("messages[{message_index}].tool_calls[{tool_index}]"),
        )?,
        None => None,
    };
    Ok(ParsedToolCall {
        id: call.id,
        name: call.name,
        arguments: call.arguments,
        thought_signature,
    })
}

/// Whether a tool, a tool call, or a `tool_choice` names a type other than
/// `function`. An entry without a usable type does not.
fn has_provider_defined_type(entry: &Value) -> bool {
    entry
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| !kind.is_empty() && kind != "function")
}

/// The ids of an assistant message's tool calls, which later tool messages
/// refer to. Of a call type that only the provider defines (`custom`, for
/// example), nothing but the id is read.
fn admitted_tool_call_ids(
    message: &Value,
    message_index: usize,
    rules: RequestShapeRules,
) -> Result<Vec<String>, String> {
    let entries = openai_tool_call_entries(message, message_index)?;
    let mut ids = Vec::with_capacity(entries.len());
    for (tool_index, entry) in entries.iter().enumerate() {
        ids.push(if rules.forwarded && has_provider_defined_type(entry) {
            ai_translation::openai_tool_call_id(entry, message_index, tool_index)
                .map_err(|error| format!("ai_federation: {error}"))?
                .to_string()
        } else {
            parse_openai_tool_call(entry, message_index, tool_index)?.id
        });
    }
    Ok(ids)
}

/// The entries of a provider message's `tool_calls`. Providers write "no calls"
/// as an absent member, as `null`, or as an empty array.
fn provider_tool_call_entries<'a>(
    message: &'a serde_json::Map<String, Value>,
    choice_index: usize,
    provider: &str,
) -> Result<&'a [Value], String> {
    match message.get("tool_calls") {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(tool_calls)) => Ok(tool_calls),
        Some(_) => Err(format!(
            "ai_federation: {provider} choices[{choice_index}].message.tool_calls must be an array"
        )),
    }
}

fn parse_provider_tool_calls<'a>(
    message: &'a serde_json::Map<String, Value>,
    choice_index: usize,
    provider: &str,
) -> Result<Vec<ProviderToolCall<'a>>, String> {
    let tool_calls = provider_tool_call_entries(message, choice_index, provider)?;
    let mut parsed = Vec::with_capacity(tool_calls.len());
    for (tool_index, call) in tool_calls.iter().enumerate() {
        let scope = format!("{provider} choices[{choice_index}].message.tool_calls[{tool_index}]");
        parsed.push(parse_provider_tool_call(call, &scope)?);
    }
    Ok(parsed)
}

fn provider_tool_call_id<'a>(call: &'a Value, scope: &str) -> Result<&'a str, String> {
    call.get("id")
        .and_then(Value::as_str)
        .filter(|value| valid_tool_call_id(value))
        .ok_or_else(|| format!("ai_federation: {scope} has an invalid id"))
}

fn parse_provider_tool_call<'a>(
    call: &'a Value,
    scope: &str,
) -> Result<ProviderToolCall<'a>, String> {
    if !call.is_object() {
        return Err(format!("ai_federation: {scope} must be an object"));
    }
    if call.get("type").and_then(Value::as_str) != Some("function") {
        return Err(format!("ai_federation: {scope} must have type 'function'"));
    }
    let id = provider_tool_call_id(call, scope)?;
    let function = call
        .get("function")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("ai_federation: {scope} missing function object"))?;
    let (name, arguments) = provider_function(function, scope)?;
    Ok(ProviderToolCall {
        id,
        name,
        arguments,
    })
}

/// Check an OpenAI `custom` call. Its input is free text, not a JSON document.
fn validate_provider_custom_call(call: &Value, scope: &str) -> Result<(), String> {
    provider_tool_call_id(call, scope)?;
    let custom = call
        .get("custom")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("ai_federation: {scope} missing custom object"))?;
    if !custom
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(valid_tool_name)
    {
        return Err(format!(
            "ai_federation: {scope} has an invalid custom tool name"
        ));
    }
    if !custom.get("input").is_some_and(Value::is_string) {
        return Err(format!("ai_federation: {scope} input must be a string"));
    }
    Ok(())
}

/// The name and arguments of a generated function call. The arguments are
/// generated text, not trusted request input, so even partial or invalid JSON
/// is kept for the caller to validate.
fn provider_function<'a>(
    function: &'a serde_json::Map<String, Value>,
    scope: &str,
) -> Result<(&'a str, &'a str), String> {
    let name = function
        .get("name")
        .and_then(Value::as_str)
        .filter(|value| valid_tool_name(value))
        .ok_or_else(|| format!("ai_federation: {scope} has an invalid function name"))?;
    let arguments = function
        .get("arguments")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("ai_federation: {scope} arguments must be a string"))?;
    Ok((name, arguments))
}

/// Check the calls of an OpenAI-compatible message and return the finish reason
/// that announces them, or `None` for a message without calls. The message is
/// relayed as it is, so only the call types whose text `ai_response_guard` and
/// `ai_semantic_firewall` read are accepted.
fn openai_call_finish_reason(
    message: &serde_json::Map<String, Value>,
    choice_index: usize,
) -> Result<Option<&'static str>, String> {
    let tool_calls = provider_tool_call_entries(message, choice_index, "OpenAI-compatible")?;
    for (tool_index, call) in tool_calls.iter().enumerate() {
        let scope =
            format!("OpenAI-compatible choices[{choice_index}].message.tool_calls[{tool_index}]");
        if call.get("type").and_then(Value::as_str) == Some("custom") {
            validate_provider_custom_call(call, &scope)?;
        } else {
            parse_provider_tool_call(call, &scope)?;
        }
    }
    let legacy = match message.get("function_call") {
        None | Some(Value::Null) => None,
        Some(Value::Object(function)) => {
            let scope = format!("OpenAI-compatible choices[{choice_index}].message.function_call");
            provider_function(function, &scope)?;
            Some("function_call")
        }
        Some(_) => {
            return Err(format!(
                "ai_federation: OpenAI-compatible choices[{choice_index}].message.function_call must be an object"
            ));
        }
    };
    Ok(if tool_calls.is_empty() {
        legacy
    } else {
        Some("tool_calls")
    })
}

/// One validated OpenAI `tools[]` entry, borrowed from the request body.
///
/// Validation and every provider translation share one parse of the tool
/// list (issue #7125): nothing here copies a tool schema, so the only clone of
/// `parameters` is the one a translator writes into its native request.
struct OpenAiTool<'a> {
    name: &'a str,
    description: Option<&'a str>,
    /// `None` when the client omitted `parameters`; translators substitute
    /// the empty object schema.
    parameters: Option<&'a Value>,
}

impl OpenAiTool<'_> {
    fn name_value(&self) -> Value {
        Value::String(self.name.to_string())
    }

    fn parameters_value(&self) -> Value {
        self.parameters
            .cloned()
            .unwrap_or_else(|| json!({ "type": "object", "properties": {} }))
    }

    /// Insert `name` and (when present) `description` into a native tool
    /// object.
    fn insert_name_and_description(&self, native: &mut serde_json::Map<String, Value>) {
        native.insert("name".to_string(), self.name_value());
        if let Some(description) = self.description {
            native.insert(
                "description".to_string(),
                Value::String(description.to_string()),
            );
        }
    }
}

/// Parse the function tools of a request. With `rules.forwarded`, a tool of
/// another type is left to the provider and is not part of the result.
fn parse_openai_tools(openai_body: &Value, rules: RequestShapeRules) -> AdmissionOutcome<'_> {
    let Some(value) = openai_body.get("tools") else {
        return Ok(None);
    };
    let tools = value
        .as_array()
        .ok_or("ai_federation: 'tools' must be an array")?;
    if tools.is_empty() {
        return Err("ai_federation: 'tools' must not be empty when present".to_string());
    }

    let mut parsed = Vec::with_capacity(tools.len());
    let mut names = HashSet::with_capacity(tools.len());
    for (index, tool) in tools.iter().enumerate() {
        let object = tool
            .as_object()
            .ok_or_else(|| format!("ai_federation: tools[{index}] must be an object"))?;
        if rules.forwarded && has_provider_defined_type(tool) {
            continue;
        }
        if object.get("type").and_then(Value::as_str) != Some("function") {
            return Err(format!(
                "ai_federation: tools[{index}] must have type 'function'"
            ));
        }
        let function = object
            .get("function")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("ai_federation: tools[{index}] missing function object"))?;
        let name = function
            .get("name")
            .and_then(Value::as_str)
            .filter(|value| valid_tool_name(value))
            .ok_or_else(|| format!("ai_federation: tools[{index}] has invalid function name"))?;
        if !names.insert(name) {
            return Err(format!(
                "ai_federation: tools[{index}] repeats function name {name:?}"
            ));
        }
        let description = match function.get("description") {
            None => None,
            Some(Value::String(value)) => Some(value.as_str()),
            Some(_) => {
                return Err(format!(
                    "ai_federation: tools[{index}].function.description must be a string"
                ));
            }
        };
        let parameters = function.get("parameters");
        if parameters.is_some_and(|parameters| !parameters.is_object()) {
            return Err(format!(
                "ai_federation: tools[{index}].function.parameters must be an object"
            ));
        }
        parsed.push(OpenAiTool {
            name,
            description,
            parameters,
        });
    }
    Ok(Some(parsed))
}

fn validate_openai_tool_choice(
    openai_body: &Value,
    tools: Option<&[OpenAiTool<'_>]>,
    rules: RequestShapeRules,
) -> Result<(), String> {
    let Some(choice) = openai_body.get("tool_choice") else {
        return Ok(());
    };
    let named_choice = match choice {
        Value::String(value) if matches!(value.as_str(), "none" | "auto" | "required") => Ok(None),
        Value::Object(object) if object.get("type").and_then(Value::as_str) == Some("function") => {
            let name = object
                .get("function")
                .and_then(Value::as_object)
                .and_then(|function| function.get("name"))
                .and_then(Value::as_str)
                .filter(|name| valid_tool_name(name))
                .ok_or("ai_federation: named tool_choice has an invalid function name")?;
            Ok(Some(name))
        }
        Value::Object(_) if rules.forwarded && has_provider_defined_type(choice) => Ok(None),
        _ => Err(
            "ai_federation: 'tool_choice' must be none, auto, required, or a named function"
                .to_string(),
        ),
    }?;

    if choice.as_str() != Some("none") && tools.is_none() {
        return Err("ai_federation: tool_choice requires a non-empty tools array".to_string());
    }
    if let Some(name) = named_choice
        && !tools.is_some_and(|tools| tools.iter().any(|tool| tool.name == name))
    {
        return Err(format!(
            "ai_federation: named tool_choice {name:?} does not match any declared tool"
        ));
    }
    Ok(())
}

fn tool_result_text(content: &Value) -> Result<String, String> {
    ai_translation::tool_result_text(content).map_err(|error| format!("ai_federation: {error}"))
}

/// The client's output bound (`max_tokens`, else `max_completion_tokens`;
/// `null` is absent, any other non-positive-integer is rejected).
fn openai_max_output_tokens(openai_body: &Value) -> Result<Option<u64>, String> {
    ai_translation::openai_max_output_tokens(openai_body)
        .map_err(|error| format!("ai_federation: {error}"))
}

/// A sampling number (`temperature`, `top_p`; `null` is absent, any other
/// non-number is rejected).
fn openai_sampling_number<'a>(
    openai_body: &'a Value,
    field: &str,
) -> Result<Option<&'a Value>, String> {
    ai_translation::openai_sampling_number(openai_body, field)
        .map_err(|error| format!("ai_federation: {error}"))
}

fn normalized_stop_sequences(openai_body: &Value) -> Result<Option<Value>, String> {
    let Some(stop) = openai_body.get("stop") else {
        return Ok(None);
    };
    if stop.is_null() {
        return Ok(None);
    }
    let values = match stop {
        Value::String(value) => vec![value.clone()],
        Value::Array(values) => {
            let mut strings = Vec::with_capacity(values.len());
            for value in values {
                strings.push(
                    value
                        .as_str()
                        .ok_or("ai_federation: 'stop' array must contain only strings")?
                        .to_string(),
                );
            }
            strings
        }
        _ => {
            return Err(
                "ai_federation: 'stop' must be a string, an array of strings, or null".to_string(),
            );
        }
    };
    if values.len() > MAX_STOP_SEQUENCES {
        return Err(format!(
            "ai_federation: 'stop' supports at most {MAX_STOP_SEQUENCES} sequences"
        ));
    }
    for value in &values {
        if value.is_empty() || value.chars().count() > MAX_STOP_SEQUENCE_CHARS {
            return Err(format!(
                "ai_federation: every stop sequence must contain 1 to {MAX_STOP_SEQUENCE_CHARS} characters"
            ));
        }
    }
    if values.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Value::Array(
            values.into_iter().map(Value::String).collect(),
        )))
    }
}

fn tool_names_by_id(messages: &[Value]) -> Result<HashMap<String, String>, String> {
    let mut names = HashMap::new();
    for (message_index, message) in messages.iter().enumerate() {
        if message.get("role").and_then(Value::as_str) != Some("assistant") {
            continue;
        }
        for call in parse_openai_tool_calls(message, message_index)? {
            if names.insert(call.id, call.name).is_some() {
                return Err(format!(
                    "ai_federation: messages[{message_index}] repeats a tool-call id"
                ));
            }
        }
    }
    Ok(names)
}

/// A translating adapter that rebuilds the provider request from an explicit
/// field set (as opposed to the OpenAI-compatible and Cohere adapters, which
/// forward the client body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeAdapter {
    Anthropic,
    Gemini,
    Bedrock,
}

impl NativeAdapter {
    fn label(self) -> &'static str {
        match self {
            Self::Anthropic => "Anthropic",
            Self::Gemini => "Gemini",
            Self::Bedrock => "Bedrock",
        }
    }
}

/// The client's requested output mode (`response_format`).
#[derive(Debug, Clone, PartialEq)]
enum ResponseFormatMode {
    /// Absent, `null`, or `{"type":"text"}`: unconstrained text.
    Text,
    /// `{"type":"json_object"}`.
    JsonObject,
    /// `{"type":"json_schema", "json_schema": {"schema": {...}, "strict": ..}}`.
    /// The schema is required: a schema-less `json_schema` is malformed under
    /// the OpenAI contract and is refused rather than downgraded to JSON mode.
    JsonSchema { schema: Value, strict: bool },
}

/// OpenAI generation controls beyond the base set (messages, token limit,
/// temperature, top_p, stop, tools, tool_choice) that a translating adapter
/// must either map natively or refuse.
///
/// Rebuilding a native body from a fixed field set used to DROP these
/// silently, so a caller asking for JSON-schema output, several choices, a
/// seed, or penalties received a `200` that did not honour the request. Each
/// control is now either carried to its native equivalent or refused before any
/// provider I/O with a translation error, which lets fallback reach a provider
/// that can represent it and otherwise answers `400
/// provider_translation_failed`. Neutral values (`n: 1`, zero penalties,
/// `logprobs: false`, an empty `logit_bias`, `parallel_tool_calls: true`,
/// `strict: false`) are accepted everywhere.
#[derive(Debug, Clone, PartialEq)]
struct TranslatedGenerationControls {
    response_format: ResponseFormatMode,
    /// `Some(n)` only when the client asked for more than one choice.
    candidate_count: Option<u64>,
    seed: Option<Value>,
    /// Non-zero penalties only; zero is the provider default.
    presence_penalty: Option<Value>,
    frequency_penalty: Option<Value>,
    /// `parallel_tool_calls: false` on a request that declares tools.
    disable_parallel_tool_use: bool,
}

fn present_non_null<'a>(body: &'a Value, field: &str) -> Option<&'a Value> {
    body.get(field).filter(|value| !value.is_null())
}

fn unrepresentable_control(adapter: NativeAdapter, field: &str, detail: &str) -> String {
    format!(
        "ai_federation: {} cannot represent `{field}` ({detail}); route this request to a provider that supports it",
        adapter.label()
    )
}

fn parse_response_format(body: &Value) -> Result<ResponseFormatMode, String> {
    let Some(format) = present_non_null(body, "response_format") else {
        return Ok(ResponseFormatMode::Text);
    };
    let object = format
        .as_object()
        .ok_or("ai_federation: 'response_format' must be an object")?;
    match object.get("type").and_then(Value::as_str) {
        Some("text") => Ok(ResponseFormatMode::Text),
        Some("json_object") => Ok(ResponseFormatMode::JsonObject),
        Some("json_schema") => {
            let spec = object
                .get("json_schema")
                .and_then(Value::as_object)
                .ok_or("ai_federation: 'response_format.json_schema' must be an object")?;
            if spec.get("name").is_some_and(|name| !name.is_string()) {
                return Err(
                    "ai_federation: 'response_format.json_schema.name' must be a string"
                        .to_string(),
                );
            }
            let strict = match spec.get("strict") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(strict)) => *strict,
                Some(_) => {
                    return Err(
                        "ai_federation: 'response_format.json_schema.strict' must be a boolean"
                            .to_string(),
                    );
                }
            };
            match spec.get("schema") {
                Some(schema @ Value::Object(_)) => Ok(ResponseFormatMode::JsonSchema {
                    schema: schema.clone(),
                    strict,
                }),
                _ => Err(
                    "ai_federation: 'response_format.json_schema.schema' must be a JSON Schema object"
                        .to_string(),
                ),
            }
        }
        _ => Err(
            "ai_federation: 'response_format.type' must be text, json_object, or json_schema"
                .to_string(),
        ),
    }
}

fn non_zero_penalty(body: &Value, field: &str) -> Result<Option<Value>, String> {
    let Some(value) = present_non_null(body, field) else {
        return Ok(None);
    };
    let number = value
        .as_f64()
        .ok_or_else(|| format!("ai_federation: '{field}' must be a number"))?;
    if number == 0.0 {
        Ok(None)
    } else {
        Ok(Some(value.clone()))
    }
}

/// Parse and gate the extended generation controls for one translating
/// adapter. See [`TranslatedGenerationControls`] for the support matrix.
fn translated_generation_controls(
    body: &Value,
    adapter: NativeAdapter,
) -> Result<TranslatedGenerationControls, String> {
    let response_format = parse_response_format(body)?;
    let candidate_count = match present_non_null(body, "n") {
        None => None,
        Some(value) => match value.as_u64() {
            Some(0) | None => {
                return Err("ai_federation: 'n' must be a positive integer".to_string());
            }
            Some(1) => None,
            Some(n) => Some(n),
        },
    };
    let seed = match present_non_null(body, "seed") {
        None => None,
        Some(value) if value.is_i64() || value.is_u64() => Some(value.clone()),
        Some(_) => return Err("ai_federation: 'seed' must be an integer".to_string()),
    };
    let presence_penalty = non_zero_penalty(body, "presence_penalty")?;
    let frequency_penalty = non_zero_penalty(body, "frequency_penalty")?;
    let declares_tools = body
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| !tools.is_empty());
    let disable_parallel_tool_use = match present_non_null(body, "parallel_tool_calls") {
        None => false,
        Some(Value::Bool(parallel)) => !parallel && declares_tools,
        Some(_) => {
            return Err("ai_federation: 'parallel_tool_calls' must be a boolean".to_string());
        }
    };

    // Controls no translating adapter can honour: the normalized response has
    // no slot for them, or the provider has no equivalent.
    match present_non_null(body, "logprobs") {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => {
            return Err(unrepresentable_control(
                adapter,
                "logprobs",
                "token log probabilities are not returned by this adapter",
            ));
        }
        Some(_) => return Err("ai_federation: 'logprobs' must be a boolean".to_string()),
    }
    if present_non_null(body, "top_logprobs").is_some() {
        return Err(unrepresentable_control(
            adapter,
            "top_logprobs",
            "token log probabilities are not returned by this adapter",
        ));
    }
    if present_non_null(body, "logit_bias")
        .is_some_and(|bias| bias.as_object().is_none_or(|map| !map.is_empty()))
    {
        return Err(unrepresentable_control(
            adapter,
            "logit_bias",
            "no native token-bias control",
        ));
    }
    // Reasoning depth maps to model-family-specific thinking budgets or levels
    // on these adapters, so translating it would substitute a setting the
    // client never chose.
    if present_non_null(body, "reasoning_effort").is_some() {
        return Err(unrepresentable_control(
            adapter,
            "reasoning_effort",
            "no translated equivalent",
        ));
    }
    refuse_untranslatable_controls(body).map_err(|refusal| match refusal {
        ControlRefusal::Unrepresentable { field, detail, .. } => {
            unrepresentable_control(adapter, &field, detail)
        }
        ControlRefusal::Malformed { message, .. } => format!("ai_federation: {message}"),
    })?;

    // Controls only the Gemini/Vertex `generationConfig` represents.
    if adapter != NativeAdapter::Gemini {
        match &response_format {
            ResponseFormatMode::Text => {}
            ResponseFormatMode::JsonObject => {
                return Err(unrepresentable_control(
                    adapter,
                    "response_format",
                    "no native JSON output mode",
                ));
            }
            ResponseFormatMode::JsonSchema { .. } => {
                return Err(unrepresentable_control(
                    adapter,
                    "response_format",
                    "no native JSON-schema output mode",
                ));
            }
        }
        if candidate_count.is_some() {
            return Err(unrepresentable_control(
                adapter,
                "n",
                "only one choice per request is supported",
            ));
        }
        if seed.is_some() {
            return Err(unrepresentable_control(
                adapter,
                "seed",
                "no native sampling seed",
            ));
        }
        if presence_penalty.is_some() {
            return Err(unrepresentable_control(
                adapter,
                "presence_penalty",
                "no native presence penalty",
            ));
        }
        if frequency_penalty.is_some() {
            return Err(unrepresentable_control(
                adapter,
                "frequency_penalty",
                "no native frequency penalty",
            ));
        }
    }
    // A STRICT schema is a promise that every constraint is enforced. Gemini
    // and Vertex enforce only a documented JSON Schema subset and silently
    // ignore the rest (`minLength`/`maxLength`, property counts,
    // `uniqueItems`, `contains`, ...), so a strict schema outside that subset
    // is refused here rather than weakened. A non-strict schema is guidance
    // and is forwarded unchanged.
    if adapter == NativeAdapter::Gemini
        && let ResponseFormatMode::JsonSchema {
            schema,
            strict: true,
        } = &response_format
        && let Err(refusal) = screen_gemini_strict_schema_document(schema)
    {
        // The shared screen (issue #7070) decides; this adapter's diagnostic
        // names an unenforced keyword, bounded.
        let detail = match refusal.unenforced_keyword() {
            Some(keyword) => format!(
                "strict json_schema uses `{}`, which Gemini does not enforce",
                bounded_error_value(keyword)
            ),
            None => refusal.to_string(),
        };
        return Err(unrepresentable_control(adapter, "response_format", &detail));
    }
    // Anthropic alone can disable parallel tool use (`tool_choice`).
    if disable_parallel_tool_use && adapter != NativeAdapter::Anthropic {
        return Err(unrepresentable_control(
            adapter,
            "parallel_tool_calls",
            "parallel tool use cannot be disabled",
        ));
    }

    Ok(TranslatedGenerationControls {
        response_format,
        candidate_count,
        seed,
        presence_penalty,
        frequency_penalty,
        disable_parallel_tool_use,
    })
}

/// Translate an OpenAI Chat Completions request to the provider's native format.
///
/// `tools` is the list [`validate_openai_request`] already parsed from
/// `openai_body`; OpenAI-compatible providers and Cohere forward the client's
/// `tools` unchanged and ignore it.
fn translate_request(
    provider: &ResolvedProvider,
    openai_body: &Value,
    tools: Option<&[OpenAiTool<'_>]>,
    resolved_model: &str,
) -> Result<TranslatedRequest, String> {
    match provider.provider_type {
        ProviderType::OpenAi
        | ProviderType::AzureOpenAi
        | ProviderType::Mistral
        | ProviderType::Xai
        | ProviderType::DeepSeek
        | ProviderType::MetaLlama
        | ProviderType::HuggingFace => {
            translate_openai_compatible(provider, openai_body, resolved_model)
        }
        ProviderType::Anthropic => {
            translate_to_anthropic(provider, openai_body, tools, resolved_model)
        }
        ProviderType::GoogleGemini | ProviderType::GoogleVertex => {
            translate_to_gemini(provider, openai_body, tools, resolved_model)
        }
        ProviderType::AwsBedrock => {
            translate_to_bedrock(provider, openai_body, tools, resolved_model)
        }
        ProviderType::Cohere => translate_to_cohere(provider, openai_body, resolved_model),
    }
}

fn translate_openai_compatible(
    provider: &ResolvedProvider,
    openai_body: &Value,
    resolved_model: &str,
) -> Result<TranslatedRequest, String> {
    let mut body = if provider.multimodal_mode == MultimodalMode::TextOnlyWithWarning {
        text_only_openai_body(openai_body)
    } else {
        openai_body.clone()
    };
    canonicalize_openai_tool_arguments(&mut body)?;
    body["model"] = Value::String(resolved_model.to_string());

    // For Azure, strip the model field — the deployment is in the URL
    if provider.provider_type == ProviderType::AzureOpenAi
        && let Some(obj) = body.as_object_mut()
    {
        obj.remove("model");
    }

    let url = build_provider_url(provider, resolved_model);
    let headers = vec![("content-type".to_string(), "application/json".to_string())];
    let body_bytes = serialize_translated_request(&body, "OpenAI-compatible")?;

    Ok((url, headers, body_bytes))
}

/// Replace assistant tool-call argument strings with the JSON object Ferrum
/// actually validated. This prevents duplicate object keys (or other alternate
/// JSON spellings) from being interpreted one way by gateway policy and another
/// way by an OpenAI-compatible provider.
fn canonicalize_openai_tool_arguments(body: &mut Value) -> Result<(), String> {
    let messages = body
        .get_mut("messages")
        .and_then(Value::as_array_mut)
        .ok_or("ai_federation: request missing 'messages' array")?;

    for (message_index, message) in messages.iter_mut().enumerate() {
        if message.get("role").and_then(Value::as_str) != Some("assistant")
            || present_tool_calls(message).is_none()
        {
            continue;
        }

        openai_tool_call_entries(message, message_index)?;
        let tool_calls = message
            .get_mut("tool_calls")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| {
                format!("ai_federation: messages[{message_index}].tool_calls must be an array")
            })?;
        for (tool_index, tool_call) in tool_calls.iter_mut().enumerate() {
            // Only a `function` call carries a JSON object in a string.
            if has_provider_defined_type(tool_call) {
                continue;
            }
            let parsed = parse_openai_tool_call(tool_call, message_index, tool_index)?;
            let function = tool_call
                .get_mut("function")
                .and_then(Value::as_object_mut)
                .ok_or_else(|| {
                    format!(
                        "ai_federation: messages[{message_index}].tool_calls[{tool_index}] missing function"
                    )
                })?;
            let arguments = serde_json::to_string(&parsed.arguments).map_err(|error| {
                format!(
                    "ai_federation: messages[{message_index}].tool_calls[{tool_index}] arguments could not be canonicalized: {error}"
                )
            })?;
            function.insert("arguments".to_string(), Value::String(arguments));
        }
    }

    Ok(())
}

/// OpenAI chat-completions messages accept `content` as either a plain
/// string OR an array of content parts (`[{"type":"text","text":"..."},
/// {"type":"image_url","image_url":{...}}, ...]`). This helper extracts
/// text parts only. Callers must run the explicit multimodal policy first:
/// it is used for instruction text and the opt-in `text_only_with_warning`
/// path, not as an implicit fallback.
fn flatten_openai_message_text(content: &Value) -> String {
    if let Some(s) = content.as_str() {
        return s.to_string();
    }
    if let Some(parts) = content.as_array() {
        let mut out = String::new();
        for part in parts {
            // OpenAI's spec: `{"type": "text", "text": "..."}`.
            if part.get("type").and_then(Value::as_str) == Some("text")
                && let Some(text) = part.get("text").and_then(Value::as_str)
                && !text.is_empty()
            {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(text);
            }
        }
        return out;
    }
    String::new()
}

fn text_only_openai_body(openai_body: &Value) -> Value {
    let mut body = openai_body.clone();
    if let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) {
        for message in messages {
            if let Some(obj) = message.as_object_mut()
                && obj.get("content").is_some()
            {
                let text = flatten_openai_message_text(&obj["content"]);
                obj.insert("content".to_string(), Value::String(text));
            }
        }
    }
    body
}

const MAX_MULTIMODAL_ERROR_VALUE_CHARS: usize = 64;
const MAX_MULTIMODAL_ERROR_VALUES: usize = 8;

#[derive(Debug, Clone)]
struct MultimodalUsage {
    non_text_parts: usize,
    types: BTreeSet<String>,
    roles: BTreeSet<String>,
}

impl MultimodalUsage {
    fn is_empty(&self) -> bool {
        self.non_text_parts == 0
    }

    fn types_csv(&self) -> String {
        bounded_values_csv(&self.types)
    }

    fn roles_csv(&self) -> String {
        bounded_values_csv(&self.roles)
    }
}

fn bounded_error_value(value: &str) -> String {
    let mut end = value.len();
    let mut chars = 0;
    for (idx, _) in value.char_indices() {
        if chars == MAX_MULTIMODAL_ERROR_VALUE_CHARS {
            end = idx;
            break;
        }
        chars += 1;
    }

    if chars <= MAX_MULTIMODAL_ERROR_VALUE_CHARS && end == value.len() {
        value.to_string()
    } else {
        format!(
            "{}…<truncated:{} chars>",
            &value[..end],
            value.chars().count()
        )
    }
}

fn bounded_values_csv(values: &BTreeSet<String>) -> String {
    let mut rendered = values
        .iter()
        .take(MAX_MULTIMODAL_ERROR_VALUES)
        .cloned()
        .collect::<Vec<_>>();
    let remaining = values.len().saturating_sub(MAX_MULTIMODAL_ERROR_VALUES);
    if remaining > 0 {
        rendered.push(format!("…<{} more>", remaining));
    }
    rendered.join(",")
}

fn analyze_multimodal_usage(openai_body: &Value) -> MultimodalUsage {
    let mut usage = MultimodalUsage {
        non_text_parts: 0,
        types: BTreeSet::new(),
        roles: BTreeSet::new(),
    };

    let Some(messages) = openai_body.get("messages").and_then(Value::as_array) else {
        return usage;
    };

    for message in messages {
        let role = message
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let Some(parts) = message.get("content").and_then(Value::as_array) else {
            continue;
        };

        let parts_before = usage.non_text_parts;
        for part in parts {
            if part.get("type").and_then(Value::as_str) == Some("text")
                && part.get("text").and_then(Value::as_str).is_some()
            {
                continue;
            }

            usage.non_text_parts += 1;
            usage.types.insert(bounded_error_value(
                part.get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
            ));
        }
        if usage.non_text_parts > parts_before {
            usage.roles.insert(bounded_error_value(role));
        }
    }

    usage
}

fn is_instruction_role(role: &str) -> bool {
    role == "system" || role == "developer"
}

fn multimodal_unsupported_message(
    provider: &ResolvedProvider,
    usage: &MultimodalUsage,
    reason: &str,
) -> String {
    format!(
        "Multimodal content cannot be sent to ai_federation provider '{}' ({}) with multimodal_mode='{}': {reason}; found {} non-text content part(s), types [{}], roles [{}]",
        provider.name,
        provider.provider_type.as_str(),
        provider.multimodal_mode.as_str(),
        usage.non_text_parts,
        usage.types_csv(),
        usage.roles_csv()
    )
}

fn validate_multimodal_policy(
    provider: &ResolvedProvider,
    openai_body: &Value,
    usage: &MultimodalUsage,
) -> Result<(), String> {
    if usage.is_empty() {
        return Ok(());
    }

    match provider.multimodal_mode {
        MultimodalMode::Reject => Err(multimodal_unsupported_message(
            provider,
            usage,
            "the provider is configured to reject non-text content",
        )),
        MultimodalMode::TextOnlyWithWarning => Ok(()),
        MultimodalMode::Translate => validate_multimodal_translate_support(provider, openai_body)
            .map_err(|reason| multimodal_unsupported_message(provider, usage, &reason)),
    }
}

fn validate_multimodal_translate_support(
    provider: &ResolvedProvider,
    openai_body: &Value,
) -> Result<(), String> {
    if provider.provider_type.is_openai_compatible()
        || provider.provider_type == ProviderType::Cohere
    {
        return Ok(());
    }

    let messages = openai_body["messages"]
        .as_array()
        .ok_or_else(|| "request missing 'messages' array".to_string())?;

    for message in messages {
        let role = message
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let Some(parts) = message.get("content").and_then(Value::as_array) else {
            continue;
        };

        for part in parts {
            if part.get("type").and_then(Value::as_str) == Some("text") {
                if part.get("text").and_then(Value::as_str).is_some() {
                    continue;
                }
                return Err("text content part missing text field".to_string());
            }

            let part_type = part
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if is_instruction_role(role) {
                return Err(format!(
                    "non-text content part '{}' is not supported in {} messages for provider-native translation",
                    bounded_error_value(part_type),
                    bounded_error_value(role)
                ));
            }
            if role != "user" && role != "assistant" {
                return Err(format!(
                    "non-text content part '{}' is not supported for role '{}'",
                    bounded_error_value(part_type),
                    bounded_error_value(role)
                ));
            }
            if part_type != "image_url" {
                return Err(format!(
                    "non-text content part '{}' has no provider-native translation",
                    bounded_error_value(part_type)
                ));
            }

            // Bedrock only allows image (and document) content blocks on
            // `user` messages — the Converse `Message` API rejects images in
            // `assistant` messages. Reject here so it is a clean gate 400
            // instead of an upstream 502 that the default fallback never
            // retries. (Instruction roles are already rejected above; this
            // narrows the remaining user/assistant set to user-only.)
            if provider.provider_type == ProviderType::AwsBedrock && role != "user" {
                return Err(format!(
                    "AWS Bedrock Converse only allows image content in user messages, not '{}' messages",
                    bounded_error_value(role)
                ));
            }

            match provider.provider_type {
                // Anthropic's Messages API accepts both base64 data URLs and
                // remote `https`/`http` image sources. Validate the data-URL
                // media type here (jpeg/png/gif/webp only) so an unsupported
                // type like `image/svg+xml` is a clean gate 400 rather than an
                // upstream 502 the default fallback never retries; remote URLs
                // carry no media type, so only their scheme is checked.
                ProviderType::Anthropic => {
                    let url = image_url_value(part)?;
                    if url.starts_with("data:") {
                        let parsed = parse_image_data_url(url)?;
                        anthropic_image_media_type(parsed.media_type)?;
                    } else {
                        validate_openai_image_url(part)?;
                    }
                }
                // Gemini/Vertex translation accepts a base64 data URL
                // (`inlineData`) or a provider-fetchable URI — a `gs://` GCS URI
                // or a Files API URI (`.../v1beta/files/...`) emitted as
                // `fileData.fileUri`. This plugin does not fetch/inline arbitrary
                // public `http(s)` URLs, so those are rejected at the gate
                // instead of producing an opaque provider rejection (502).
                ProviderType::GoogleGemini | ProviderType::GoogleVertex => {
                    classify_gemini_image_url(part)?;
                }
                ProviderType::AwsBedrock => {
                    let url = image_url_value(part)?;
                    let parsed = parse_image_data_url(url).map_err(|e| {
                        format!("AWS Bedrock Converse only supports image_url data URLs: {e}")
                    })?;
                    // Validate the concrete format here so the gate (a clean
                    // 400) is the single source of truth — otherwise an
                    // unsupported format (e.g. svg+xml/bmp/tiff) passes the
                    // gate and fails later in `openai_content_to_bedrock_blocks`
                    // via the translation-error path as a 502.
                    bedrock_image_format(parsed.media_type)?;
                }
                _ => {}
            }
        }
    }

    Ok(())
}

fn validate_openai_image_url(part: &Value) -> Result<(), String> {
    let url = image_url_value(part)?;

    if url.starts_with("data:") {
        parse_image_data_url(url)?;
        return Ok(());
    }

    let parsed = Url::parse(url).map_err(|e| format!("image_url.url is not a valid URL: {e}"))?;
    match parsed.scheme() {
        "https" | "http" => Ok(()),
        other => Err(format!(
            "image_url.url scheme '{}' is unsupported (expected https, http, or data)",
            bounded_error_value(other)
        )),
    }
}

struct ParsedImageDataUrl<'a> {
    media_type: &'a str,
    data: &'a str,
}

/// Decode a base64 image payload from a `data:` URL. Padding is indifferent
/// (clients sometimes strip trailing `=`); the alphabet is the standard `+/`
/// set so a URL-safe payload is rejected rather than silently corrupting the
/// image bytes on the provider side.
fn decode_image_base64(data: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::Engine as _;
    use base64::alphabet;
    use base64::engine::DecodePaddingMode;
    use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

    const DECODER: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_encode_padding(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    DECODER.decode(data.as_bytes())
}

fn parse_image_data_url(url: &str) -> Result<ParsedImageDataUrl<'_>, String> {
    let rest = url
        .strip_prefix("data:")
        .ok_or("image_url.url is not a data URL")?;
    let (metadata, data) = rest
        .split_once(',')
        .ok_or("image_url data URL missing comma separator")?;
    let metadata = metadata
        .strip_suffix(";base64")
        .ok_or("image_url data URL must be base64 encoded")?;

    // The media type may carry parameters (e.g. `image/png;charset=utf-8`).
    // Strip them so the bare type is what providers receive and what
    // per-provider media-type checks see — Anthropic/Bedrock reject an
    // unexpected parameterized `media_type`/`mimeType` string.
    let media_type = metadata.split(';').next().unwrap_or(metadata).trim();

    if !media_type.starts_with("image/") {
        return Err(format!(
            "image_url data URL media type '{}' is not an image",
            bounded_error_value(media_type)
        ));
    }
    if data.is_empty() {
        return Err("image_url data URL has empty image data".to_string());
    }
    // Validate the payload is actually base64 so a malformed value
    // (e.g. `not@@base64`) is a clean policy-gate 400 instead of an opaque
    // provider 502 — the translators copy `data` verbatim into the provider
    // request (Anthropic `source.data`, Gemini `inlineData.data`, Bedrock
    // `source.bytes`), all of which expect valid base64 image bytes. Padding is
    // indifferent (some clients strip trailing `=`); the alphabet stays
    // standard (`+/`) so we never silently accept a URL-safe payload that would
    // corrupt the image on the provider side.
    decode_image_base64(data)
        .map_err(|e| format!("image_url data URL has invalid base64 image data: {e}"))?;

    Ok(ParsedImageDataUrl { media_type, data })
}

fn image_url_value(part: &Value) -> Result<&str, String> {
    part.get("image_url")
        .and_then(Value::as_object)
        .and_then(|image_url| image_url.get("url"))
        .and_then(Value::as_str)
        .ok_or_else(|| "image_url content part must include image_url.url".to_string())
}

fn openai_content_to_anthropic(content: &Value, mode: MultimodalMode) -> Result<Value, String> {
    if mode == MultimodalMode::TextOnlyWithWarning {
        return Ok(Value::String(flatten_openai_message_text(content)));
    }
    if let Some(text) = content.as_str() {
        return Ok(Value::String(text.to_string()));
    }
    let Some(parts) = content.as_array() else {
        return Ok(Value::String(String::new()));
    };

    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        match part.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(text) = part.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    out.push(json!({ "type": "text", "text": text }));
                }
            }
            Some("image_url") => {
                let url = image_url_value(part)?;
                if url.starts_with("data:") {
                    let parsed = parse_image_data_url(url).map_err(|e| {
                        format!("ai_federation: invalid image_url data URL for Anthropic translation: {e}")
                    })?;
                    // Defense-in-depth: the policy gate already rejects
                    // unsupported media types, but re-validate so the translator
                    // never emits an Anthropic `media_type` the API will reject.
                    let media_type = anthropic_image_media_type(parsed.media_type)?;
                    out.push(json!({
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": media_type,
                            "data": parsed.data
                        }
                    }));
                } else {
                    out.push(json!({
                        "type": "image",
                        "source": {
                            "type": "url",
                            "url": url
                        }
                    }));
                }
            }
            Some(other) => {
                return Err(format!(
                    "ai_federation: unsupported multimodal content part '{other}' for Anthropic translation"
                ));
            }
            None => {
                return Err(
                    "ai_federation: content part missing 'type' for Anthropic translation"
                        .to_string(),
                );
            }
        }
    }

    Ok(Value::Array(out))
}

fn openai_content_to_gemini_parts(
    content: &Value,
    mode: MultimodalMode,
) -> Result<Vec<Value>, String> {
    if mode == MultimodalMode::TextOnlyWithWarning {
        return Ok(vec![
            json!({ "text": flatten_openai_message_text(content) }),
        ]);
    }
    if let Some(text) = content.as_str() {
        return Ok(vec![json!({ "text": text })]);
    }
    let Some(parts) = content.as_array() else {
        return Ok(vec![json!({ "text": "" })]);
    };

    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        match part.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    out.push(json!({ "text": text }));
                }
            }
            Some("image_url") => {
                // Data URLs inline as `inlineData`; `gs://` GCS URIs and Files
                // API URIs pass through as `fileData.fileUri`; arbitrary public
                // `http(s)` URLs are rejected (Gemini cannot fetch them and this
                // plugin does not fetch/inline them). The policy gate normally
                // catches an unsupported URL first; this keeps the translator
                // honest if it is ever called on its own.
                match classify_gemini_image_url(part).map_err(|e| format!("ai_federation: {e}"))? {
                    GeminiImageRef::Inline { parsed, mime_type } => {
                        out.push(json!({
                            "inlineData": {
                                "mimeType": mime_type,
                                "data": parsed.data
                            }
                        }));
                    }
                    GeminiImageRef::FileUri { uri, mime_type } => {
                        // Google's `FileData` requires `mimeType` whenever
                        // `fileUri` is set; emit the inferred type alongside it.
                        out.push(json!({
                            "fileData": {
                                "mimeType": mime_type,
                                "fileUri": uri
                            }
                        }));
                    }
                }
            }
            Some(other) => {
                return Err(format!(
                    "ai_federation: unsupported multimodal content part '{other}' for Gemini translation"
                ));
            }
            None => {
                return Err(
                    "ai_federation: content part missing 'type' for Gemini translation".to_string(),
                );
            }
        }
    }

    if out.is_empty() {
        out.push(json!({ "text": "" }));
    }
    Ok(out)
}

/// How a Gemini/Vertex `image_url` should be translated.
enum GeminiImageRef<'a> {
    /// `data:` URL → inlined as `inlineData` (base64 bytes). Carries the
    /// validated/canonical Gemini `mimeType`.
    Inline {
        parsed: ParsedImageDataUrl<'a>,
        mime_type: &'static str,
    },
    /// `gs://` GCS URI or Files API URI → passed through as `fileData.fileUri`.
    /// Google's `FileData` requires `mimeType` whenever `fileUri` is set, so we
    /// infer it from the URI's file extension.
    FileUri {
        uri: &'a str,
        mime_type: &'static str,
    },
}

/// Classify a Gemini/Vertex `image_url` content part. Gemini `generateContent`
/// accepts base64-inlined images (`inlineData`) and provider-fetchable URIs
/// (`fileData.fileUri`): a `gs://` GCS URI or a Files API URI
/// (`https://generativelanguage.googleapis.com/v1beta/files/...`). It does NOT
/// fetch arbitrary public `http(s)` URLs, and this plugin never fetches/inlines
/// them either, so those are rejected.
///
/// For both forms the MIME type is validated/derived here so the gate (a clean
/// 400) is the single source of truth: an inline data URL with an unsupported
/// type (e.g. `image/svg+xml`) and a `fileData` URI whose `mimeType` cannot be
/// determined are rejected before dispatch instead of producing an opaque
/// upstream 400 the default fallback never retries.
///
/// For `fileData` URIs the `mimeType` is resolved from (1) an explicit
/// `image_url.mime_type` field on the part, else (2) the URI's file extension.
/// Files API URIs (`files/abc123`) carry no extension, so callers reference them
/// by adding `mime_type` to the `image_url` object.
fn classify_gemini_image_url(part: &Value) -> Result<GeminiImageRef<'_>, String> {
    let url = image_url_value(part)?;
    if url.starts_with("data:") {
        let parsed = parse_image_data_url(url).map_err(|e| {
            format!("Gemini/Vertex image translation: invalid image_url data URL: {e}")
        })?;
        let mime_type = gemini_image_mime_type(parsed.media_type)?;
        return Ok(GeminiImageRef::Inline { parsed, mime_type });
    }
    if url.starts_with("gs://") || is_gemini_files_api_uri(url) {
        let mime_type = gemini_file_uri_mime_type(part, url)?;
        return Ok(GeminiImageRef::FileUri {
            uri: url,
            mime_type,
        });
    }
    Err(format!(
        "Gemini/Vertex image translation only supports image_url data URLs, gs:// GCS URIs, or Files API URIs (arbitrary remote URL '{}' is not fetched/inlined)",
        bounded_error_value(url)
    ))
}

/// Gemini's `generateContent` vision input accepts a limited set of image MIME
/// types. Returns the canonical `mimeType` string to send upstream, or an error
/// for anything else (e.g. `image/svg+xml`, `image/bmp`, `image/tiff`).
fn gemini_image_mime_type(media_type: &str) -> Result<&'static str, String> {
    match media_type {
        "image/jpeg" | "image/jpg" => Ok("image/jpeg"),
        "image/png" => Ok("image/png"),
        "image/webp" => Ok("image/webp"),
        "image/heic" => Ok("image/heic"),
        "image/heif" => Ok("image/heif"),
        other => Err(format!(
            "ai_federation: unsupported Gemini image media type '{}' (expected jpeg, png, webp, heic, or heif)",
            bounded_error_value(other)
        )),
    }
}

/// Resolve the Gemini `fileData.mimeType` for a `gs://`/Files API URI. Google's
/// `FileData` requires `mimeType` whenever `fileUri` is set, but the URI itself
/// carries no declared type, so it is resolved from an explicit
/// `image_url.mime_type` field first, then the URI's file extension. When
/// neither is available (e.g. an extensionless Files API URI without an explicit
/// `mime_type`) the request is rejected at the gate rather than emitting a
/// `fileData` block the provider rejects.
fn gemini_file_uri_mime_type(part: &Value, uri: &str) -> Result<&'static str, String> {
    if let Some(explicit) = part
        .get("image_url")
        .and_then(Value::as_object)
        .and_then(|image_url| image_url.get("mime_type"))
        .and_then(Value::as_str)
    {
        return gemini_image_mime_type(explicit);
    }

    // Strip any query/fragment, then take the segment after the last '.'.
    let path = uri
        .split(['?', '#'])
        .next()
        .unwrap_or(uri)
        .trim_end_matches('/');
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|seg| seg.rsplit_once('.').map(|(_, ext)| ext))
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("jpg") | Some("jpeg") => Ok("image/jpeg"),
        Some("png") => Ok("image/png"),
        Some("webp") => Ok("image/webp"),
        Some("heic") => Ok("image/heic"),
        Some("heif") => Ok("image/heif"),
        _ => Err(format!(
            "Gemini/Vertex image translation: cannot determine a supported image mimeType for fileData URI '{}' (add an explicit image_url.mime_type, or use a .jpg/.jpeg/.png/.webp/.heic/.heif extension)",
            bounded_error_value(uri)
        )),
    }
}

/// True for a Gemini Files API URI, e.g.
/// `https://generativelanguage.googleapis.com/v1beta/files/abc123`. The host
/// must be the Generative Language API and the path must reference `/files/`.
fn is_gemini_files_api_uri(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    if parsed.host_str() != Some("generativelanguage.googleapis.com") {
        return false;
    }
    parsed.path().contains("/files/")
}

fn bedrock_image_format(media_type: &str) -> Result<&'static str, String> {
    match media_type {
        "image/png" => Ok("png"),
        "image/jpeg" | "image/jpg" => Ok("jpeg"),
        "image/gif" => Ok("gif"),
        "image/webp" => Ok("webp"),
        other => Err(format!(
            "ai_federation: unsupported Bedrock image media type '{}'",
            bounded_error_value(other)
        )),
    }
}

/// Anthropic's Messages API only accepts JPEG, PNG, GIF, and WebP image media
/// types. Returns the canonical `media_type` string to send upstream, or an
/// error for anything else (e.g. `image/svg+xml`, `image/bmp`).
fn anthropic_image_media_type(media_type: &str) -> Result<&'static str, String> {
    match media_type {
        "image/jpeg" | "image/jpg" => Ok("image/jpeg"),
        "image/png" => Ok("image/png"),
        "image/gif" => Ok("image/gif"),
        "image/webp" => Ok("image/webp"),
        other => Err(format!(
            "ai_federation: unsupported Anthropic image media type '{}' (expected jpeg, png, gif, or webp)",
            bounded_error_value(other)
        )),
    }
}

fn openai_content_to_bedrock_blocks(
    content: &Value,
    mode: MultimodalMode,
) -> Result<Vec<Value>, String> {
    if mode == MultimodalMode::TextOnlyWithWarning {
        return Ok(vec![
            json!({ "text": flatten_openai_message_text(content) }),
        ]);
    }
    if let Some(text) = content.as_str() {
        return Ok(vec![json!({ "text": text })]);
    }
    let Some(parts) = content.as_array() else {
        return Ok(vec![json!({ "text": "" })]);
    };

    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        match part.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    out.push(json!({ "text": text }));
                }
            }
            Some("image_url") => {
                let url = image_url_value(part)?;
                let parsed = parse_image_data_url(url).map_err(|e| {
                    format!(
                        "ai_federation: AWS Bedrock Converse image_url translation requires a data URL: {e}"
                    )
                })?;
                out.push(json!({
                    "image": {
                        "format": bedrock_image_format(parsed.media_type)?,
                        "source": {
                            "bytes": parsed.data
                        }
                    }
                }));
            }
            Some(other) => {
                return Err(format!(
                    "ai_federation: unsupported multimodal content part '{other}' for Bedrock translation"
                ));
            }
            None => {
                return Err(
                    "ai_federation: content part missing 'type' for Bedrock translation"
                        .to_string(),
                );
            }
        }
    }

    if out.is_empty() {
        out.push(json!({ "text": "" }));
    }
    Ok(out)
}

fn translate_to_anthropic(
    provider: &ResolvedProvider,
    openai_body: &Value,
    tools: Option<&[OpenAiTool<'_>]>,
    resolved_model: &str,
) -> Result<TranslatedRequest, String> {
    let messages = openai_body["messages"]
        .as_array()
        .ok_or("ai_federation: request missing 'messages' array")?;
    let controls = translated_generation_controls(openai_body, NativeAdapter::Anthropic)?;

    // Extract system messages into a single string. System content may
    // be either a plain string or an OpenAI-style content parts array
    // (multimodal); flatten both forms so guardrails aren't silently
    // dropped.
    let system_parts: Vec<String> = messages
        .iter()
        .filter(|m| m["role"].as_str().is_some_and(is_instruction_role))
        .map(|m| flatten_openai_message_text(&m["content"]))
        .filter(|s| !s.is_empty())
        .collect();

    let mut filtered_messages = Vec::with_capacity(messages.len());
    let mut message_index = 0;
    while message_index < messages.len() {
        let message = &messages[message_index];
        let role = message["role"].as_str().unwrap_or("");
        if is_instruction_role(role) {
            message_index += 1;
            continue;
        }
        if role == "tool" {
            let mut tool_results = Vec::new();
            while message_index < messages.len()
                && messages[message_index]["role"].as_str() == Some("tool")
            {
                let tool_message = &messages[message_index];
                let tool_use_id = tool_message["tool_call_id"].as_str().ok_or_else(|| {
                    format!(
                        "ai_federation: messages[{message_index}] tool message missing tool_call_id"
                    )
                })?;
                tool_results.push(json!({
                    "type": "tool_result",
                    "tool_use_id": tool_use_id,
                    "content": tool_result_text(&tool_message["content"])?
                }));
                message_index += 1;
            }
            filtered_messages.push(json!({
                "role": "user",
                "content": tool_results
            }));
            continue;
        }

        let translated_content =
            openai_content_to_anthropic(&message["content"], provider.multimodal_mode)?;
        let tool_calls = if role == "assistant" {
            parse_openai_tool_calls(message, message_index)?
        } else {
            Vec::new()
        };
        let content = if tool_calls.is_empty() {
            let representable = match &translated_content {
                Value::String(text) => !text.is_empty(),
                Value::Array(blocks) => !blocks.is_empty(),
                _ => false,
            };
            if !representable {
                return Err(format!(
                    "ai_federation: messages[{message_index}] has no Anthropic-representable content"
                ));
            }
            // Anthropic accepts either a string or a content-block array. Keep
            // the client's string shape when no tool block has to be appended.
            translated_content
        } else {
            let mut content = anthropic_content_blocks(translated_content);
            for call in tool_calls {
                content.push(json!({
                    "type": "tool_use",
                    "id": call.id,
                    "name": call.name,
                    "input": call.arguments,
                }));
            }
            Value::Array(content)
        };
        filtered_messages.push(json!({
            "role": role,
            "content": content,
        }));
        message_index += 1;
    }

    let max_tokens = openai_max_output_tokens(openai_body)?.unwrap_or(ANTHROPIC_DEFAULT_MAX_TOKENS);

    let mut body = json!({
        "model": resolved_model,
        "messages": filtered_messages,
        "max_tokens": max_tokens,
    });

    if !system_parts.is_empty() {
        body["system"] = Value::String(system_parts.join("\n\n"));
    }

    // Map optional fields
    if let Some(temp) = openai_sampling_number(openai_body, "temperature")? {
        body["temperature"] = temp.clone();
    }
    if let Some(top_p) = openai_sampling_number(openai_body, "top_p")? {
        body["top_p"] = top_p.clone();
    }
    if let Some(stop) = normalized_stop_sequences(openai_body)? {
        body["stop_sequences"] = stop;
    }
    if let Some(tools) = tools {
        body["tools"] = Value::Array(
            tools
                .iter()
                .map(|tool| {
                    let mut native = serde_json::Map::new();
                    tool.insert_name_and_description(&mut native);
                    native.insert("input_schema".to_string(), tool.parameters_value());
                    Value::Object(native)
                })
                .collect(),
        );
    }
    let tool_choice = match anthropic_tool_choice(openai_body)? {
        Some(choice) => Some(choice),
        // `parallel_tool_calls: false` lives on Anthropic's `tool_choice`, so
        // an absent choice becomes the explicit default (`auto`).
        None if controls.disable_parallel_tool_use => Some(json!({ "type": "auto" })),
        None => None,
    };
    if let Some(mut choice) = tool_choice {
        if controls.disable_parallel_tool_use
            && choice.get("type").and_then(Value::as_str) != Some("none")
        {
            choice["disable_parallel_tool_use"] = Value::Bool(true);
        }
        body["tool_choice"] = choice;
    }

    let url = build_provider_url(provider, resolved_model);
    let headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("anthropic-version".to_string(), "2023-06-01".to_string()),
    ];
    let body_bytes = serialize_translated_request(&body, "Anthropic")?;

    Ok((url, headers, body_bytes))
}

fn anthropic_content_blocks(content: Value) -> Vec<Value> {
    match content {
        Value::String(text) if text.is_empty() => Vec::new(),
        Value::String(text) => vec![json!({ "type": "text", "text": text })],
        Value::Array(blocks) => blocks,
        _ => Vec::new(),
    }
}

fn anthropic_tool_choice(openai_body: &Value) -> Result<Option<Value>, String> {
    let Some(choice) = openai_body.get("tool_choice") else {
        return Ok(None);
    };
    let translated = match choice {
        Value::String(value) if value == "none" => json!({ "type": "none" }),
        Value::String(value) if value == "auto" => json!({ "type": "auto" }),
        Value::String(value) if value == "required" => json!({ "type": "any" }),
        Value::Object(object) => json!({
            "type": "tool",
            "name": object["function"]["name"],
        }),
        _ => return Err("ai_federation: unsupported Anthropic tool_choice".to_string()),
    };
    Ok(Some(translated))
}

fn translate_to_gemini(
    provider: &ResolvedProvider,
    openai_body: &Value,
    tools: Option<&[OpenAiTool<'_>]>,
    resolved_model: &str,
) -> Result<TranslatedRequest, String> {
    let messages = openai_body["messages"]
        .as_array()
        .ok_or("ai_federation: request missing 'messages' array")?;
    let controls = translated_generation_controls(openai_body, NativeAdapter::Gemini)?;

    // Extract system messages → systemInstruction. Content may be a
    // string or a multimodal parts array; flatten to text either way.
    let system_parts: Vec<Value> = messages
        .iter()
        .filter(|m| m["role"].as_str().is_some_and(is_instruction_role))
        .map(|m| flatten_openai_message_text(&m["content"]))
        .filter(|s| !s.is_empty())
        .map(|text| json!({ "text": text }))
        .collect();

    let tool_names = tool_names_by_id(messages)?;
    let mut contents = Vec::with_capacity(messages.len());
    let mut message_index = 0;
    while message_index < messages.len() {
        let message = &messages[message_index];
        let role = message["role"].as_str().unwrap_or("");
        if is_instruction_role(role) {
            message_index += 1;
            continue;
        }
        if role == "tool" {
            let mut parts = Vec::new();
            while message_index < messages.len()
                && messages[message_index]["role"].as_str() == Some("tool")
            {
                let tool_message = &messages[message_index];
                let tool_call_id = tool_message["tool_call_id"].as_str().ok_or_else(|| {
                    format!(
                        "ai_federation: messages[{message_index}] tool message missing tool_call_id"
                    )
                })?;
                let tool_name = tool_names.get(tool_call_id).ok_or_else(|| {
                    format!(
                        "ai_federation: messages[{message_index}] tool_call_id has no matching assistant tool call"
                    )
                })?;
                let text = tool_result_text(&tool_message["content"])?;
                let response = match serde_json::from_str::<Value>(&text) {
                    Ok(Value::Object(object)) => Value::Object(object),
                    Ok(value) => json!({ "output": value }),
                    Err(_) => json!({ "output": text }),
                };
                parts.push(json!({
                    "functionResponse": {
                        "name": tool_name,
                        "response": response,
                    }
                }));
                message_index += 1;
            }
            contents.push(json!({
                "role": "user",
                "parts": parts
            }));
            continue;
        }

        let native_role = if role == "assistant" { "model" } else { role };
        let mut parts =
            openai_content_to_gemini_parts(&message["content"], provider.multimodal_mode)?;
        let tool_calls = if role == "assistant" {
            parse_openai_tool_calls(message, message_index)?
        } else {
            Vec::new()
        };
        if !tool_calls.is_empty()
            && parts.len() == 1
            && parts[0].get("text").and_then(Value::as_str) == Some("")
        {
            parts.clear();
        }
        for call in tool_calls {
            let mut part = json!({
                "functionCall": {
                    "name": call.name,
                    "args": call.arguments,
                }
            });
            // Gemini 3 rejects a function-calling continuation whose signed
            // `functionCall` part lost its signature, so the signature the
            // normalizer exported is restored on the same part.
            if let Some(signature) = call.thought_signature {
                part["thoughtSignature"] = Value::String(signature);
            }
            parts.push(part);
        }
        if parts.is_empty() {
            return Err(format!(
                "ai_federation: messages[{message_index}] has no Gemini-representable content"
            ));
        }
        contents.push(json!({ "role": native_role, "parts": parts }));
        message_index += 1;
    }

    let mut body = json!({ "contents": contents });

    if !system_parts.is_empty() {
        body["systemInstruction"] = json!({ "parts": system_parts });
    }

    // generationConfig
    let mut gen_config = serde_json::Map::new();
    if let Some(max_tokens) = openai_max_output_tokens(openai_body)? {
        gen_config.insert("maxOutputTokens".to_string(), json!(max_tokens));
    }
    if let Some(temp) = openai_sampling_number(openai_body, "temperature")? {
        gen_config.insert("temperature".to_string(), temp.clone());
    }
    if let Some(top_p) = openai_sampling_number(openai_body, "top_p")? {
        gen_config.insert("topP".to_string(), top_p.clone());
    }
    if let Some(stop) = normalized_stop_sequences(openai_body)? {
        gen_config.insert("stopSequences".to_string(), stop);
    }
    // Structured output: `responseMimeType` selects JSON mode and
    // `responseJsonSchema` carries the client's JSON Schema unchanged (both
    // Gemini API and Vertex AI accept it alongside `responseMimeType`).
    match controls.response_format {
        ResponseFormatMode::Text => {}
        ResponseFormatMode::JsonObject => {
            gen_config.insert(
                "responseMimeType".to_string(),
                Value::String("application/json".to_string()),
            );
        }
        ResponseFormatMode::JsonSchema { schema, .. } => {
            gen_config.insert(
                "responseMimeType".to_string(),
                Value::String("application/json".to_string()),
            );
            gen_config.insert("responseJsonSchema".to_string(), schema);
        }
    }
    if let Some(count) = controls.candidate_count {
        gen_config.insert("candidateCount".to_string(), Value::from(count));
    }
    if let Some(seed) = controls.seed {
        gen_config.insert("seed".to_string(), seed);
    }
    if let Some(penalty) = controls.presence_penalty {
        gen_config.insert("presencePenalty".to_string(), penalty);
    }
    if let Some(penalty) = controls.frequency_penalty {
        gen_config.insert("frequencyPenalty".to_string(), penalty);
    }
    if !gen_config.is_empty() {
        body["generationConfig"] = Value::Object(gen_config);
    }

    if let Some(tools) = tools {
        let declarations = tools
            .iter()
            .map(|tool| {
                let mut declaration = serde_json::Map::new();
                tool.insert_name_and_description(&mut declaration);
                declaration.insert("parameters".to_string(), tool.parameters_value());
                Value::Object(declaration)
            })
            .collect::<Vec<_>>();
        body["tools"] = json!([{ "functionDeclarations": declarations }]);
    }
    if let Some(choice) = gemini_tool_choice(openai_body)? {
        body["toolConfig"] = json!({ "functionCallingConfig": choice });
    }

    let url = build_provider_url(provider, resolved_model);
    let headers = vec![("content-type".to_string(), "application/json".to_string())];
    let body_bytes = serialize_translated_request(&body, "Gemini")?;

    Ok((url, headers, body_bytes))
}

fn gemini_tool_choice(openai_body: &Value) -> Result<Option<Value>, String> {
    let Some(choice) = openai_body.get("tool_choice") else {
        return Ok(None);
    };
    let translated = match choice {
        Value::String(value) if value == "none" => json!({ "mode": "NONE" }),
        Value::String(value) if value == "auto" => json!({ "mode": "AUTO" }),
        Value::String(value) if value == "required" => json!({ "mode": "ANY" }),
        Value::Object(object) => json!({
            "mode": "ANY",
            "allowedFunctionNames": [object["function"]["name"].clone()],
        }),
        _ => return Err("ai_federation: unsupported Gemini tool_choice".to_string()),
    };
    Ok(Some(translated))
}

fn translate_to_bedrock(
    provider: &ResolvedProvider,
    openai_body: &Value,
    tools: Option<&[OpenAiTool<'_>]>,
    resolved_model: &str,
) -> Result<TranslatedRequest, String> {
    let messages = openai_body["messages"]
        .as_array()
        .ok_or("ai_federation: request missing 'messages' array")?;
    // Bedrock Converse has no slot for any extended control; this only gates.
    translated_generation_controls(openai_body, NativeAdapter::Bedrock)?;

    // Extract system messages. Content may be string or multimodal
    // parts array; flatten both forms.
    let system_blocks: Vec<Value> = messages
        .iter()
        .filter(|m| m["role"].as_str().is_some_and(is_instruction_role))
        .map(|m| flatten_openai_message_text(&m["content"]))
        .filter(|s| !s.is_empty())
        .map(|text| json!({ "text": text }))
        .collect();

    let mut bedrock_messages = Vec::with_capacity(messages.len());
    let mut message_index = 0;
    while message_index < messages.len() {
        let message = &messages[message_index];
        let role = message["role"].as_str().unwrap_or("");
        if is_instruction_role(role) {
            message_index += 1;
            continue;
        }
        if role == "tool" {
            let mut tool_results = Vec::new();
            while message_index < messages.len()
                && messages[message_index]["role"].as_str() == Some("tool")
            {
                let tool_message = &messages[message_index];
                let tool_use_id = tool_message["tool_call_id"].as_str().ok_or_else(|| {
                    format!(
                        "ai_federation: messages[{message_index}] tool message missing tool_call_id"
                    )
                })?;
                let text = tool_result_text(&tool_message["content"])?;
                let result_content = match serde_json::from_str::<Value>(&text) {
                    Ok(value) => json!([{ "json": value }]),
                    Err(_) => json!([{ "text": text }]),
                };
                tool_results.push(json!({
                    "toolResult": {
                        "toolUseId": tool_use_id,
                        "content": result_content,
                    }
                }));
                message_index += 1;
            }
            bedrock_messages.push(json!({
                "role": "user",
                "content": tool_results
            }));
            continue;
        }

        let mut content =
            openai_content_to_bedrock_blocks(&message["content"], provider.multimodal_mode)?;
        let tool_calls = if role == "assistant" {
            parse_openai_tool_calls(message, message_index)?
        } else {
            Vec::new()
        };
        if !tool_calls.is_empty()
            && content.len() == 1
            && content[0].get("text").and_then(Value::as_str) == Some("")
        {
            content.clear();
        }
        for call in tool_calls {
            content.push(json!({
                "toolUse": {
                    "toolUseId": call.id,
                    "name": call.name,
                    "input": call.arguments,
                }
            }));
        }
        if content.is_empty() {
            return Err(format!(
                "ai_federation: messages[{message_index}] has no Bedrock-representable content"
            ));
        }
        bedrock_messages.push(json!({ "role": role, "content": content }));
        message_index += 1;
    }

    let mut body = json!({ "messages": bedrock_messages });

    if !system_blocks.is_empty() {
        body["system"] = Value::Array(system_blocks);
    }

    // inferenceConfig
    let mut inference_config = serde_json::Map::new();
    if let Some(max_tokens) = openai_max_output_tokens(openai_body)? {
        inference_config.insert("maxTokens".to_string(), json!(max_tokens));
    }
    if let Some(temp) = openai_sampling_number(openai_body, "temperature")? {
        inference_config.insert("temperature".to_string(), temp.clone());
    }
    if let Some(top_p) = openai_sampling_number(openai_body, "top_p")? {
        inference_config.insert("topP".to_string(), top_p.clone());
    }
    if let Some(stop) = normalized_stop_sequences(openai_body)? {
        inference_config.insert("stopSequences".to_string(), stop);
    }
    if !inference_config.is_empty() {
        body["inferenceConfig"] = Value::Object(inference_config);
    }

    let tool_choice = bedrock_tool_choice(openai_body)?;
    match (tools, tool_choice) {
        (_, BedrockToolChoice::Disabled) => {}
        (Some(tools), BedrockToolChoice::Enabled(choice)) => {
            let native_tools = tools
                .iter()
                .map(|tool| {
                    let mut spec = serde_json::Map::new();
                    tool.insert_name_and_description(&mut spec);
                    spec.insert(
                        "inputSchema".to_string(),
                        json!({ "json": tool.parameters_value() }),
                    );
                    json!({ "toolSpec": Value::Object(spec) })
                })
                .collect::<Vec<_>>();
            let mut tool_config = json!({ "tools": native_tools });
            if let Some(choice) = choice {
                tool_config["toolChoice"] = choice;
            }
            body["toolConfig"] = tool_config;
        }
        (None, BedrockToolChoice::Enabled(Some(_))) => {
            return Err("ai_federation: Bedrock tool_choice requires tools".to_string());
        }
        (None, BedrockToolChoice::Enabled(None)) => {}
    }

    let url = build_provider_url(provider, resolved_model);
    let headers = vec![("content-type".to_string(), "application/json".to_string())];
    let body_bytes = serialize_translated_request(&body, "Bedrock")?;

    Ok((url, headers, body_bytes))
}

enum BedrockToolChoice {
    Disabled,
    Enabled(Option<Value>),
}

fn bedrock_tool_choice(openai_body: &Value) -> Result<BedrockToolChoice, String> {
    let Some(choice) = openai_body.get("tool_choice") else {
        return Ok(BedrockToolChoice::Enabled(None));
    };
    let translated = match choice {
        // Bedrock Converse has no native disabled choice. Omitting the entire
        // toolConfig is the lossless representation: no tools are available.
        Value::String(value) if value == "none" => return Ok(BedrockToolChoice::Disabled),
        Value::String(value) if value == "auto" => json!({ "auto": {} }),
        Value::String(value) if value == "required" => json!({ "any": {} }),
        Value::Object(object) => json!({
            "tool": { "name": object["function"]["name"].clone() }
        }),
        _ => return Err("ai_federation: unsupported Bedrock tool_choice".to_string()),
    };
    Ok(BedrockToolChoice::Enabled(Some(translated)))
}

/// Translate an OpenAI `tool_choice` to the Cohere v2 representation.
///
/// Cohere v2 accepts only `REQUIRED` and `NONE`; automatic selection is
/// represented by OMITTING the field, and there is no native named-function
/// choice. Forwarding OpenAI's lowercase strings unchanged made every explicit
/// selection fail the provider's own validation (issue #5257), so the enum is
/// translated here and a choice Cohere cannot represent is refused before
/// dispatch instead of being silently downgraded to a different selection.
fn cohere_tool_choice(openai_body: &Value) -> Result<Option<Value>, String> {
    let Some(choice) = openai_body.get("tool_choice") else {
        return Ok(None);
    };
    match choice {
        // Cohere's own default is automatic selection.
        Value::String(value) if value == "auto" => Ok(None),
        Value::String(value) if value == "required" => Ok(Some(json!("REQUIRED"))),
        Value::String(value) if value == "none" => {
            // `none` with no tools declared is already the native shape:
            // there is nothing for `NONE` to disable, and Cohere rejects the
            // field on a request that declares no tools.
            let has_tools = openai_body
                .get("tools")
                .and_then(Value::as_array)
                .is_some_and(|tools| !tools.is_empty());
            if has_tools {
                Ok(Some(json!("NONE")))
            } else {
                Ok(None)
            }
        }
        Value::Object(_) => {
            Err("ai_federation: Cohere cannot represent a named tool_choice".to_string())
        }
        _ => Err("ai_federation: unsupported Cohere tool_choice".to_string()),
    }
}

fn translate_to_cohere(
    provider: &ResolvedProvider,
    openai_body: &Value,
    resolved_model: &str,
) -> Result<TranslatedRequest, String> {
    // Cohere v2 Chat API accepts OpenAI-style messages, but with its own model field
    let mut body = if provider.multimodal_mode == MultimodalMode::TextOnlyWithWarning {
        text_only_openai_body(openai_body)
    } else {
        openai_body.clone()
    };
    body["model"] = Value::String(resolved_model.to_string());

    // Remove the OpenAI spellings of every field Cohere names differently or
    // does not accept, and the copied output bound and temperature so a JSON
    // `null` is never forwarded. Each one is re-added below under its native
    // name; a removal with no re-add would silently discard the client's
    // setting.
    if let Some(obj) = body.as_object_mut() {
        obj.remove("max_tokens");
        obj.remove("max_completion_tokens");
        obj.remove("temperature");
        obj.remove("stop");
        obj.remove("top_p");
        obj.remove("tool_choice");
    }
    // Cohere's output bound is `max_tokens`. `max_completion_tokens` is the
    // same bound under OpenAI's newer name, so it must be translated rather
    // than dropped (issue #5256) — dropping it silently handed the request to
    // the provider's model-specific default generation length. When a client
    // supplies both, `max_tokens` wins, exactly as the Bedrock adapter
    // resolves the same pair. A `null` field is absent, so
    // `{"max_tokens": null, "max_completion_tokens": 256}` forwards 256.
    if let Some(limit) = openai_max_output_tokens(openai_body)? {
        body["max_tokens"] = json!(limit);
    }
    if let Some(temp) = openai_sampling_number(openai_body, "temperature")? {
        body["temperature"] = temp.clone();
    }
    // Cohere spells nucleus sampling `p` (issue #5258). The value is forwarded
    // unchanged — clamping it into Cohere's accepted range would substitute a
    // setting the client never asked for, so an out-of-range value is the
    // provider's own validation error.
    if let Some(top_p) = openai_sampling_number(openai_body, "top_p")? {
        body["p"] = top_p.clone();
    }
    if let Some(choice) = cohere_tool_choice(openai_body)? {
        body["tool_choice"] = choice;
    }
    if let Some(stop) = normalized_stop_sequences(openai_body)? {
        body["stop_sequences"] = stop;
    }

    let url = build_provider_url(provider, resolved_model);
    let headers = vec![("content-type".to_string(), "application/json".to_string())];
    let body_bytes = serialize_translated_request(&body, "Cohere")?;

    Ok((url, headers, body_bytes))
}

/// Record that a provider operation has a committed (or possibly executed)
/// outcome: the request is no longer retry-safe, so the release-on-commit
/// marker is replaced with the non-replayable external-operation marker that
/// `request_deduplication` and `ai_semantic_cache` consume.
fn mark_external_operation_completed(ctx: &mut RequestContext) {
    ctx.metadata.remove(RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY);
    ctx.metadata.insert(
        EXTERNAL_OPERATION_COMPLETED_METADATA_KEY.to_string(),
        "true".to_string(),
    );
}

/// Build the provider-specific URL by rendering the pre-computed template.
///
/// The template is constructed once per provider at config-load time
/// (see `build_url_template`), so the only per-request work here is one
/// `String` allocation that concatenates the cached prefix, the request
/// model, and the cached suffix.
fn build_provider_url(provider: &ResolvedProvider, model: &str) -> String {
    provider.url_template.render(model)
}

// ---------------------------------------------------------------------------
// Response normalization
// ---------------------------------------------------------------------------

/// Maximum number of characters of the client-supplied `model` reflected back
/// in a no-match error body.
///
/// The unmatched-model 404 echoes the requested model so operators can see what
/// failed to route, but the value is fully client-controlled and only bounded by
/// the request-body limit. Capping it keeps a hostile caller from forcing the
/// gateway to clone and serialize a multi-megabyte string into the error
/// response. Any real model id is far shorter than this.
const MAX_ECHOED_MODEL_CHARS: usize = 128;

/// Bound the client-supplied `model` string echoed back in error responses.
///
/// Truncates on a UTF-8 character boundary (not a byte boundary) so the result
/// is always valid UTF-8, and appends an ellipsis marker when the value was
/// shortened so the message stays unambiguous. The returned string is still
/// JSON-escaped by `serde_json` when serialized into the error body.
fn truncate_model_for_error(model: &str) -> String {
    if model.chars().count() <= MAX_ECHOED_MODEL_CHARS {
        return model.to_string();
    }
    let truncated: String = model.chars().take(MAX_ECHOED_MODEL_CHARS).collect();
    format!("{truncated}… (truncated)")
}

/// Why a provider success body was refused.
struct NormalizationFailure {
    message: String,
    /// The body is no answer of the provider API: not JSON, not an object, or an
    /// error envelope. `false` for an answer object in a shape this gateway
    /// cannot represent: the request shapes the answer, so it says nothing about
    /// the provider's health.
    circuit_failure: bool,
}

impl NormalizationFailure {
    fn provider_fault(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            circuit_failure: true,
        }
    }
}

/// Whether `body`, which the `Value` parser refused, is a JSON object without an
/// error envelope by the grammar alone.
///
/// That parser also refuses valid JSON: nesting past its depth limit, or a
/// character escape cut in half. Both can come from what the caller asked for, so
/// they are no provider fault. Skipping a value checks neither. It does not check
/// UTF-8 either, so that comes first.
fn is_answer_object_grammar(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Envelope {
        error: Option<serde::de::IgnoredAny>,
    }
    std::str::from_utf8(body).is_ok_and(|body| {
        body.trim_ascii_start().starts_with('{')
            && serde_json::from_str::<Envelope>(body).is_ok_and(|envelope| envelope.error.is_none())
    })
}

/// Normalize a provider response to OpenAI Chat Completions format.
fn normalize_response(
    provider_type: ProviderType,
    status: u16,
    body: &[u8],
    resolved_model: &str,
) -> Result<(Value, TokenCounts), NormalizationFailure> {
    // Only 2xx responses may enter a provider success normalizer. Redirects
    // are never followed by PluginHttpClient and remain redirects; treating a
    // JSON 3xx body as a completion would rewrite it into a false 200.
    if !(200..300).contains(&status) {
        return Ok((
            openai_error_body(
                &format!("Upstream provider returned status {status}"),
                "upstream_error",
                None,
                Some("upstream_error"),
            ),
            TokenCounts::default(),
        ));
    }

    let resp: Value = serde_json::from_slice(body).map_err(|e| NormalizationFailure {
        message: format!("ai_federation: failed to parse provider response: {e}"),
        circuit_failure: !is_answer_object_grammar(body),
    })?;

    let response_object = resp.as_object().ok_or_else(|| {
        NormalizationFailure::provider_fault(
            "ai_federation: provider success response must be a JSON object",
        )
    })?;
    if response_object
        .get("error")
        .is_some_and(|error| !error.is_null())
    {
        return Err(NormalizationFailure::provider_fault(
            "ai_federation: provider returned an error envelope with a success status",
        ));
    }

    let normalized = match provider_type {
        ProviderType::OpenAi
        | ProviderType::AzureOpenAi
        | ProviderType::Mistral
        | ProviderType::Xai
        | ProviderType::DeepSeek
        | ProviderType::MetaLlama
        | ProviderType::HuggingFace => normalize_from_openai_compatible(&resp),
        ProviderType::Anthropic => normalize_from_anthropic(&resp, resolved_model),
        ProviderType::GoogleGemini | ProviderType::GoogleVertex => {
            normalize_from_gemini(&resp, resolved_model)
        }
        ProviderType::AwsBedrock => normalize_from_bedrock(&resp, resolved_model),
        ProviderType::Cohere => normalize_from_cohere(&resp, resolved_model),
    };
    normalized.map_err(|message| NormalizationFailure {
        message,
        circuit_failure: false,
    })
}

fn normalize_from_openai_compatible(resp: &Value) -> Result<(Value, TokenCounts), String> {
    required_non_empty_string(resp, "id", "OpenAI-compatible response")?;
    required_model_identifier(resp, "model", "OpenAI-compatible response")?;
    if resp["object"].as_str() != Some("chat.completion") {
        return Err(
            "ai_federation: OpenAI-compatible response object must be 'chat.completion'"
                .to_string(),
        );
    }
    let choices = resp["choices"]
        .as_array()
        .filter(|choices| !choices.is_empty())
        .ok_or("ai_federation: OpenAI-compatible response missing non-empty choices array")?;
    let mut reported_finish_reasons = Vec::new();
    for (index, choice) in choices.iter().enumerate() {
        let choice_object = choice.as_object().ok_or_else(|| {
            format!("ai_federation: OpenAI-compatible choices[{index}] must be an object")
        })?;
        if choice_object.get("index").and_then(Value::as_u64).is_none() {
            return Err(format!(
                "ai_federation: OpenAI-compatible choices[{index}] missing non-negative integer index"
            ));
        }
        let message = choice_object
            .get("message")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                format!("ai_federation: OpenAI-compatible choices[{index}] missing message object")
            })?;
        if message.get("role").and_then(Value::as_str) != Some("assistant") {
            return Err(format!(
                "ai_federation: OpenAI-compatible choices[{index}] message role must be assistant"
            ));
        }
        let finish_reason = choice_object
            .get("finish_reason")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!("ai_federation: OpenAI-compatible choices[{index}] missing finish_reason")
            })?;
        if !matches!(
            finish_reason,
            "stop" | "length" | "tool_calls" | "content_filter" | "function_call"
        ) {
            return Err(format!(
                "ai_federation: OpenAI-compatible choices[{index}] has unsupported finish_reason"
            ));
        }
        let call_finish_reason = openai_call_finish_reason(message, index)?;
        let has_refusal = match message.get("refusal") {
            None | Some(Value::Null) => false,
            Some(Value::String(refusal)) => !refusal.is_empty(),
            Some(_) => {
                return Err(format!(
                    "ai_federation: OpenAI-compatible choices[{index}] refusal must be a string or null"
                ));
            }
        };
        let has_non_empty_content = match message.get("content") {
            None | Some(Value::Null) => false,
            Some(Value::String(content)) => !content.is_empty(),
            Some(_) => {
                return Err(format!(
                    "ai_federation: OpenAI-compatible choices[{index}] content must be a string or null"
                ));
            }
        };
        let has_filtered_content_shape = finish_reason == "content_filter"
            && matches!(
                message.get("content"),
                None | Some(Value::Null) | Some(Value::String(_))
            );
        if !has_non_empty_content
            && call_finish_reason.is_none()
            && !has_filtered_content_shape
            && !has_refusal
        {
            return Err(format!(
                "ai_federation: OpenAI-compatible choices[{index}] has neither text content, tool calls, nor refusal"
            ));
        }
        match call_finish_reason {
            // A generation that reached its output bound can end in a call.
            Some(expected) if finish_reason == expected || finish_reason == "length" => {}
            // A call that the request forced ends with `stop`.
            Some(expected) if finish_reason == "stop" => {
                reported_finish_reasons.push((index, expected));
            }
            None if !matches!(finish_reason, "tool_calls" | "function_call") => {}
            _ => {
                return Err(format!(
                    "ai_federation: OpenAI-compatible choices[{index}] tool calls and finish_reason disagree"
                ));
            }
        }
    }

    validate_optional_usage_object(
        resp.get("usage"),
        &["prompt_tokens", "completion_tokens", "total_tokens"],
    )?;
    let tokens = TokenCounts {
        prompt_tokens: resp["usage"]["prompt_tokens"].as_u64(),
        completion_tokens: resp["usage"]["completion_tokens"].as_u64(),
        total_tokens: resp["usage"]["total_tokens"].as_u64(),
        model: resp["model"].as_str().map(String::from),
    };
    let mut normalized = resp.clone();
    // Request admission refuses an empty list, so a client could not send the
    // message back as history.
    for message in normalized["choices"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .filter_map(|choice| choice.get_mut("message")?.as_object_mut())
    {
        let has_no_calls = message
            .get("tool_calls")
            .is_some_and(|calls| calls.as_array().is_none_or(Vec::is_empty));
        if has_no_calls {
            message.remove("tool_calls");
        }
    }
    for (index, finish_reason) in reported_finish_reasons {
        normalized["choices"][index]["finish_reason"] = Value::from(finish_reason);
    }
    Ok((normalized, tokens))
}

fn validate_optional_usage_object(usage: Option<&Value>, fields: &[&str]) -> Result<(), String> {
    let Some(usage) = usage.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let usage = usage
        .as_object()
        .ok_or("ai_federation: response usage must be an object")?;
    for field in fields {
        if usage.get(*field).is_some_and(|value| !value.is_u64()) {
            return Err(format!(
                "ai_federation: response usage.{field} must be a non-negative integer"
            ));
        }
    }
    Ok(())
}

fn required_non_empty_string<'a>(
    value: &'a Value,
    key: &str,
    scope: &str,
) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("ai_federation: {scope} missing non-empty {key}"))
}

fn required_model_identifier<'a>(
    value: &'a Value,
    key: &str,
    scope: &str,
) -> Result<&'a str, String> {
    let model = required_non_empty_string(value, key, scope)?;
    if !is_valid_model_identifier(model) {
        return Err(format!(
            "ai_federation: {scope} contains an invalid model identifier"
        ));
    }
    Ok(model)
}

fn required_tool_name<'a>(value: &'a Value, key: &str, scope: &str) -> Result<&'a str, String> {
    let name = required_non_empty_string(value, key, scope)?;
    if !valid_tool_name(name) {
        return Err(format!(
            "ai_federation: {scope} {key} must contain 1-64 alphanumeric, underscore, or hyphen characters"
        ));
    }
    Ok(name)
}

fn openai_tool_call(id: &str, name: &str, arguments: &Value) -> Result<Value, String> {
    if id.is_empty() || id.len() > 128 {
        return Err(
            "ai_federation: provider tool-call id must contain 1-128 characters".to_string(),
        );
    }
    if !valid_tool_name(name) {
        return Err(
            "ai_federation: provider tool-call name contains unsupported characters".to_string(),
        );
    }
    if !arguments.is_object() {
        return Err("ai_federation: provider tool-call arguments must be an object".to_string());
    }
    let arguments = match serialize_json_bounded(arguments, MAX_PROVIDER_RESPONSE_BYTES) {
        Ok(arguments) => String::from_utf8(arguments).map_err(|_| {
            "ai_federation: tool-call arguments serialization produced invalid UTF-8".to_string()
        })?,
        Err(BoundedJsonSerializationError::LimitExceeded) => {
            return Err(
                "ai_federation: provider tool-call arguments exceeded the global response limit"
                    .to_string(),
            );
        }
        Err(BoundedJsonSerializationError::Serialization) => {
            return Err("ai_federation: tool-call arguments serialization failed".to_string());
        }
    };
    Ok(json!({
        "id": id,
        "type": "function",
        "function": {
            "name": name,
            "arguments": arguments,
        }
    }))
}

fn native_usage_pair(
    usage: Option<&Value>,
    input_key: &str,
    output_key: &str,
    provider: &str,
) -> Result<(Option<u64>, Option<u64>), String> {
    let Some(usage) = usage.filter(|value| !value.is_null()) else {
        return Ok((None, None));
    };
    let usage = usage
        .as_object()
        .ok_or_else(|| format!("ai_federation: {provider} usage must be an object"))?;
    for key in [input_key, output_key] {
        // ProtoJSON (and Anthropic's nullable counters) define `null` as unset.
        if usage
            .get(key)
            .is_some_and(|value| !value.is_null() && !value.is_u64())
        {
            return Err(format!(
                "ai_federation: {provider} usage.{key} must be a non-negative integer"
            ));
        }
    }
    Ok((
        usage.get(input_key).and_then(Value::as_u64),
        usage.get(output_key).and_then(Value::as_u64),
    ))
}

/// Fold optional provider token categories into a reported base count.
///
/// Every present category must be a non-negative integer (the same contract
/// [`native_usage_pair`] applies to the base pair); an omitted or `null` one
/// contributes nothing (Anthropic types its cache counters as nullable).
/// Without a base, a category never invents one — except for Gemini
/// (`zero_omitted_base`), whose proto3 JSON omits a zero base counter, so a
/// reported sibling category means the base was zero. This is the same rule
/// the shared `UsageCategories` fold applies on every other metering surface.
fn fold_native_usage_categories(
    usage: Option<&Value>,
    base: Option<u64>,
    categories: &[&str],
    zero_omitted_base: bool,
    provider: &str,
) -> Result<Option<u64>, String> {
    let usage = usage.and_then(Value::as_object);
    let mut folded = base;
    for key in categories {
        let value = match usage.and_then(|usage| usage.get(*key)) {
            None | Some(Value::Null) => continue,
            Some(value) => value,
        };
        let count = value.as_u64().ok_or_else(|| {
            format!("ai_federation: {provider} usage.{key} must be a non-negative integer")
        })?;
        folded = match folded {
            Some(current) => Some(current.checked_add(count).ok_or_else(|| {
                format!("ai_federation: {provider} token usage total overflowed")
            })?),
            None if zero_omitted_base => Some(count),
            // A category without the base the provider always sends is not a
            // usable count; refuse it like any other malformed usage.
            None => {
                return Err(format!(
                    "ai_federation: {provider} usage.{key} is reported without its base count"
                ));
            }
        };
    }
    Ok(folded)
}

/// A reported provider total, never below the sum of every counter the same
/// response reports (`floor`, which includes categories whose base was
/// omitted); without one, only both components make a total.
fn clamped_reported_total(
    reported: Option<u64>,
    input: Option<u64>,
    output: Option<u64>,
    floor: u64,
    provider: &str,
) -> Result<Option<u64>, String> {
    let Some(reported) = reported else {
        return summed_usage(input, output, provider);
    };
    let known = input
        .unwrap_or(0)
        .checked_add(output.unwrap_or(0))
        .ok_or_else(|| format!("ai_federation: {provider} token usage total overflowed"))?
        .max(floor);
    // A total below the reported counters can only be raised to them when
    // both components are known; otherwise it is an inconsistent partial
    // report, not a complete total.
    if reported >= known || (input.is_some() && output.is_some()) {
        Ok(Some(reported.max(known)))
    } else {
        Ok(None)
    }
}

/// Checked sum of every listed counter present in `usage` (absent and `null`
/// contribute nothing; anything else must be a non-negative integer).
fn native_usage_floor(
    usage: Option<&Value>,
    fields: &[&str],
    provider: &str,
) -> Result<u64, String> {
    let usage = usage.and_then(Value::as_object);
    let mut floor = 0u64;
    for key in fields {
        let value = match usage.and_then(|usage| usage.get(*key)) {
            None | Some(Value::Null) => continue,
            Some(value) => value,
        };
        let count = value.as_u64().ok_or_else(|| {
            format!("ai_federation: {provider} usage.{key} must be a non-negative integer")
        })?;
        floor = floor
            .checked_add(count)
            .ok_or_else(|| format!("ai_federation: {provider} token usage total overflowed"))?;
    }
    Ok(floor)
}

fn summed_usage(
    input: Option<u64>,
    output: Option<u64>,
    provider: &str,
) -> Result<Option<u64>, String> {
    match (input, output) {
        (Some(input), Some(output)) => input
            .checked_add(output)
            .map(Some)
            .ok_or_else(|| format!("ai_federation: {provider} token usage total overflowed")),
        _ => Ok(None),
    }
}

fn insert_normalized_usage(
    normalized: &mut Value,
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    total_tokens: Option<u64>,
) {
    let mut usage = serde_json::Map::new();
    if let Some(value) = prompt_tokens {
        usage.insert("prompt_tokens".to_string(), Value::from(value));
    }
    if let Some(value) = completion_tokens {
        usage.insert("completion_tokens".to_string(), Value::from(value));
    }
    if let Some(value) = total_tokens {
        usage.insert("total_tokens".to_string(), Value::from(value));
    }
    if !usage.is_empty() {
        normalized["usage"] = Value::Object(usage);
    }
}

/// Whether a native terminal reason fits the calls in the message: `call_reason`
/// announces calls and appears only with them, and a generation that ran into
/// one of the `cut_reasons` may have made calls before it ended.
fn native_calls_agree(
    has_calls: bool,
    reason: &str,
    call_reason: &str,
    cut_reasons: &[&str],
) -> bool {
    if has_calls {
        reason == call_reason || cut_reasons.contains(&reason)
    } else {
        reason != call_reason
    }
}

/// Shared buffered/streamed Anthropic terminal-reason mapping.
pub(crate) fn map_anthropic_stop_reason(reason: &str) -> Result<&'static str, &'static str> {
    match reason {
        "end_turn" | "stop_sequence" | "pause_turn" => Ok("stop"),
        "max_tokens" => Ok("length"),
        "tool_use" => Ok("tool_calls"),
        "refusal" => Ok("content_filter"),
        _ => Err("upstream provider sent an unsupported Anthropic stop_reason"),
    }
}

fn normalize_from_anthropic(resp: &Value, _model: &str) -> Result<(Value, TokenCounts), String> {
    if resp["type"].as_str() != Some("message") || resp["role"].as_str() != Some("assistant") {
        return Err(
            "ai_federation: Anthropic success response must be an assistant message".to_string(),
        );
    }
    let id = required_non_empty_string(resp, "id", "Anthropic response")?;
    let resp_model = required_model_identifier(resp, "model", "Anthropic response")?;
    let stop_reason = required_non_empty_string(resp, "stop_reason", "Anthropic response")?;
    let content_blocks = resp["content"]
        .as_array()
        .filter(|blocks| !blocks.is_empty())
        .ok_or("ai_federation: Anthropic response missing non-empty content array")?;

    let mut text = String::new();
    let mut tool_calls = Vec::new();
    for (index, block) in content_blocks.iter().enumerate() {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                text.push_str(block.get("text").and_then(Value::as_str).ok_or_else(|| {
                    format!("ai_federation: Anthropic content[{index}] text block missing text")
                })?)
            }
            Some("tool_use") => {
                let tool_id = required_non_empty_string(
                    block,
                    "id",
                    &format!("Anthropic content[{index}] tool_use"),
                )?;
                let tool_name = required_tool_name(
                    block,
                    "name",
                    &format!("Anthropic content[{index}] tool_use"),
                )?;
                let input = block.get("input").filter(|value| value.is_object()).ok_or_else(|| {
                    format!(
                        "ai_federation: Anthropic content[{index}] tool_use input must be an object"
                    )
                })?;
                tool_calls.push(openai_tool_call(tool_id, tool_name, input)?);
            }
            Some(_) => {
                return Err(format!(
                    "ai_federation: Anthropic content[{index}] has a block type that cannot be represented by Chat Completions"
                ));
            }
            None => {
                return Err(format!(
                    "ai_federation: Anthropic content[{index}] missing block type"
                ));
            }
        }
    }
    if text.is_empty() && tool_calls.is_empty() {
        return Err(
            "ai_federation: Anthropic response has no non-empty text or tool calls".to_string(),
        );
    }

    if !native_calls_agree(
        !tool_calls.is_empty(),
        stop_reason,
        "tool_use",
        &["max_tokens"],
    ) {
        return Err(
            "ai_federation: Anthropic tool_use content and stop_reason disagree".to_string(),
        );
    }
    let finish_reason = map_anthropic_stop_reason(stop_reason).map_err(|_| {
        "ai_federation: Anthropic response has an unsupported stop_reason".to_string()
    })?;

    let (input_tokens, output_tokens) = native_usage_pair(
        resp.get("usage"),
        "input_tokens",
        "output_tokens",
        "Anthropic",
    )?;
    // Every reported counter must sum without overflow, even when the input
    // base is absent and the cache categories therefore do not fold into it.
    native_usage_floor(
        resp.get("usage"),
        &[
            "input_tokens",
            "cache_creation_input_tokens",
            "cache_read_input_tokens",
            "output_tokens",
        ],
        "Anthropic",
    )?;
    // `input_tokens` excludes prompt-cache writes and reads; the billed input
    // is the sum of all three, so budgets and cost see the whole prompt.
    let input_tokens = fold_native_usage_categories(
        resp.get("usage"),
        input_tokens,
        &["cache_creation_input_tokens", "cache_read_input_tokens"],
        false,
        "Anthropic",
    )?;
    let total = summed_usage(input_tokens, output_tokens, "Anthropic")?;

    let mut message = json!({
        "role": "assistant",
        "content": if text.is_empty() { Value::Null } else { Value::String(text) },
    });
    if !tool_calls.is_empty() {
        message["tool_calls"] = Value::Array(tool_calls);
    }
    let mut normalized = json!({
        "id": id,
        "object": "chat.completion",
        "created": crate::time_compat::UtcTimestamp::now().unix_timestamp(),
        "model": resp_model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": finish_reason
        }]
    });
    insert_normalized_usage(&mut normalized, input_tokens, output_tokens, total);

    let tokens = TokenCounts {
        prompt_tokens: input_tokens,
        completion_tokens: output_tokens,
        total_tokens: total,
        model: Some(resp_model.to_string()),
    };

    Ok((normalized, tokens))
}

fn gemini_prompt_is_blocked(resp: &Value) -> Result<bool, String> {
    let Some(feedback) = resp.get("promptFeedback") else {
        return Ok(false);
    };
    let feedback = feedback
        .as_object()
        .ok_or("ai_federation: Gemini promptFeedback must be an object")?;
    let Some(reason) = feedback.get("blockReason") else {
        return Ok(false);
    };
    match reason.as_str() {
        Some(
            "SAFETY" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "MODEL_ARMOR" | "IMAGE_SAFETY"
            | "JAILBREAK" | "OTHER",
        ) => Ok(true),
        Some("BLOCK_REASON_UNSPECIFIED" | "BLOCKED_REASON_UNSPECIFIED") => Ok(false),
        _ => Err("ai_federation: Gemini promptFeedback has an unsupported blockReason".to_string()),
    }
}

/// The opaque `thoughtSignature` a Gemini/Vertex part carries, if any.
///
/// Gemini 3 thinking models attach it to (the first) `functionCall` part and
/// require it back on that part in the next request. It is exported on the
/// OpenAI tool call as `extra_content.google.thought_signature`. A present but
/// unusable value fails normalization rather than being dropped, because a
/// dropped signature only surfaces as a provider `400` on the client's next
/// turn. Never logged or echoed.
fn gemini_part_thought_signature<'a>(
    part: &'a Value,
    scope: &str,
) -> Result<Option<&'a str>, String> {
    let Some(signature) = part
        .get("thoughtSignature")
        .or_else(|| part.get("thought_signature"))
        .filter(|value| !value.is_null())
    else {
        return Ok(None);
    };
    match signature.as_str() {
        Some(value) if !value.is_empty() && value.len() <= MAX_THOUGHT_SIGNATURE_BYTES => {
            Ok(Some(value))
        }
        _ => Err(format!(
            "ai_federation: {scope} thoughtSignature must be a non-empty string of at most {MAX_THOUGHT_SIGNATURE_BYTES} bytes"
        )),
    }
}

fn normalize_from_gemini(resp: &Value, model: &str) -> Result<(Value, TokenCounts), String> {
    let prompt_is_blocked = gemini_prompt_is_blocked(resp)?;
    let candidates: &[Value] = match resp.get("candidates") {
        Some(Value::Array(candidates)) => candidates,
        None if prompt_is_blocked => &[],
        _ => return Err("ai_federation: Gemini response candidates must be an array".to_string()),
    };
    if candidates.is_empty() && !prompt_is_blocked {
        return Err(
            "ai_federation: Gemini response missing non-empty candidates array".to_string(),
        );
    }
    let response_id = match resp.get("responseId") {
        Some(Value::String(value)) if !value.is_empty() && value.len() <= 128 => value.clone(),
        Some(_) => {
            return Err(
                "ai_federation: Gemini response contains an invalid responseId".to_string(),
            );
        }
        None => format!("chatcmpl-fed-{}", generate_short_id()),
    };
    let call_id_prefix = generate_short_id();
    let mut choices = Vec::with_capacity(candidates.len().max(1));

    if candidates.is_empty() {
        choices.push(json!({
            "index": 0,
            "message": {
                "role": "assistant",
                "content": Value::Null,
            },
            "finish_reason": "content_filter",
        }));
    }

    for (candidate_index, candidate) in candidates.iter().enumerate() {
        let candidate = candidate.as_object().ok_or_else(|| {
            format!("ai_federation: Gemini candidates[{candidate_index}] must be an object")
        })?;
        let native_finish = candidate
            .get("finishReason")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!("ai_federation: Gemini candidates[{candidate_index}] missing finishReason")
            })?;
        let base_finish_reason = match native_finish {
            "STOP" | "OTHER" => "stop",
            "MAX_TOKENS" => "length",
            "SAFETY"
            | "RECITATION"
            | "LANGUAGE"
            | "BLOCKLIST"
            | "PROHIBITED_CONTENT"
            | "SPII"
            | "MODEL_ARMOR"
            | "MALFORMED_FUNCTION_CALL"
            | "IMAGE_SAFETY"
            | "IMAGE_PROHIBITED_CONTENT"
            | "IMAGE_OTHER"
            | "NO_IMAGE"
            | "IMAGE_RECITATION"
            | "UNEXPECTED_TOOL_CALL" => "content_filter",
            _ => {
                return Err(
                    "ai_federation: Gemini candidate has an unsupported finishReason".to_string(),
                );
            }
        };
        let parts: &[Value] = match candidate.get("content") {
            Some(Value::Object(content)) => {
                match content.get("role") {
                    Some(Value::String(role)) if role == "model" => {}
                    None if base_finish_reason == "content_filter" => {}
                    _ => {
                        return Err(format!(
                            "ai_federation: Gemini candidates[{candidate_index}] content role must be model"
                        ));
                    }
                }
                match content.get("parts") {
                    Some(Value::Array(parts)) if !parts.is_empty() => parts,
                    Some(Value::Array(_)) | None if base_finish_reason == "content_filter" => &[],
                    _ => {
                        return Err(format!(
                            "ai_federation: Gemini candidates[{candidate_index}] missing non-empty content.parts"
                        ));
                    }
                }
            }
            None | Some(Value::Null) if base_finish_reason == "content_filter" => &[],
            _ => {
                return Err(format!(
                    "ai_federation: Gemini candidates[{candidate_index}] missing content object"
                ));
            }
        };
        let mut text = String::new();
        let mut tool_calls = Vec::new();
        for (part_index, part) in parts.iter().enumerate() {
            match (
                part.get("text").and_then(Value::as_str),
                part.get("functionCall"),
            ) {
                (Some(part_text), None) => text.push_str(part_text),
                (None, Some(function_call)) => {
                    let name = required_tool_name(
                        function_call,
                        "name",
                        &format!(
                            "Gemini candidates[{candidate_index}].parts[{part_index}].functionCall"
                        ),
                    )?;
                    let args = function_call
                        .get("args")
                        .filter(|value| value.is_object())
                        .ok_or_else(|| {
                            format!(
                                "ai_federation: Gemini candidates[{candidate_index}].parts[{part_index}] functionCall args must be an object"
                            )
                        })?;
                    let call_id =
                        format!("call_fed_{call_id_prefix}_{candidate_index}_{part_index}");
                    let mut call = openai_tool_call(&call_id, name, args)?;
                    if let Some(signature) = gemini_part_thought_signature(
                        part,
                        &format!("Gemini candidates[{candidate_index}].parts[{part_index}]"),
                    )? {
                        call["extra_content"] =
                            json!({ "google": { "thought_signature": signature } });
                    }
                    tool_calls.push(call);
                }
                _ => {
                    return Err(format!(
                        "ai_federation: Gemini candidates[{candidate_index}].parts[{part_index}] must contain exactly one supported text or functionCall value"
                    ));
                }
            }
        }
        let finish_reason = if !tool_calls.is_empty() {
            if native_finish != "STOP" {
                return Err(format!(
                    "ai_federation: Gemini candidates[{candidate_index}] function calls and finishReason disagree"
                ));
            }
            "tool_calls"
        } else {
            base_finish_reason
        };
        if text.is_empty() && tool_calls.is_empty() && finish_reason != "content_filter" {
            return Err(format!(
                "ai_federation: Gemini candidates[{candidate_index}] has no non-empty text or function calls"
            ));
        }
        let mut message = json!({
            "role": "assistant",
            "content": if text.is_empty() { Value::Null } else { Value::String(text) },
        });
        if !tool_calls.is_empty() {
            message["tool_calls"] = Value::Array(tool_calls);
        }
        choices.push(json!({
            "index": candidate_index,
            "message": message,
            "finish_reason": finish_reason,
        }));
    }

    let (prompt_tokens, completion_tokens) = native_usage_pair(
        resp.get("usageMetadata"),
        "promptTokenCount",
        "candidatesTokenCount",
        "Gemini",
    )?;
    // `completionTokenCount` is the alternate spelling the shared extractor
    // and the stream router also accept when the canonical field is absent.
    // Validated even when the canonical field is present, like the router.
    let alternate_completion = native_usage_pair(
        resp.get("usageMetadata"),
        "promptTokenCount",
        "completionTokenCount",
        "Gemini",
    )?
    .1;
    let completion_tokens = completion_tokens.or(alternate_completion);
    // Same folding as the `ai_stream_router` Gemini normalizer: tool-use
    // prompting is input-side, and thinking tokens are billed output that is
    // not part of `candidatesTokenCount`.
    let prompt_tokens = fold_native_usage_categories(
        resp.get("usageMetadata"),
        prompt_tokens,
        &["toolUsePromptTokenCount"],
        true,
        "Gemini",
    )?;
    let completion_tokens = fold_native_usage_categories(
        resp.get("usageMetadata"),
        completion_tokens,
        &["thoughtsTokenCount"],
        true,
        "Gemini",
    )?;
    // The provider total stays authoritative but never below the components
    // it reports, even when only one side is present.
    // Gemini folds zero-omitted bases, so every reported counter is already
    // inside the folded sides and their sum is the floor.
    let floor = 0;
    let total = clamped_reported_total(
        resp["usageMetadata"]["totalTokenCount"].as_u64(),
        prompt_tokens,
        completion_tokens,
        floor,
        "Gemini",
    )?;

    if resp
        .get("usageMetadata")
        .and_then(|usage| usage.get("totalTokenCount"))
        .is_some_and(|value| !value.is_null() && !value.is_u64())
    {
        return Err(
            "ai_federation: Gemini usageMetadata.totalTokenCount must be an integer".to_string(),
        );
    }
    let resp_model = match resp.get("modelVersion") {
        Some(Value::String(value)) if is_valid_model_identifier(value) => value.as_str(),
        Some(_) => {
            return Err(
                "ai_federation: Gemini response contains an invalid modelVersion".to_string(),
            );
        }
        None => model,
    };

    let mut normalized = json!({
        "id": response_id,
        "object": "chat.completion",
        "created": crate::time_compat::UtcTimestamp::now().unix_timestamp(),
        "model": resp_model,
        "choices": choices,
    });
    insert_normalized_usage(&mut normalized, prompt_tokens, completion_tokens, total);

    let tokens = TokenCounts {
        prompt_tokens,
        completion_tokens,
        total_tokens: total,
        model: Some(resp_model.to_string()),
    };

    Ok((normalized, tokens))
}

fn normalize_from_bedrock(resp: &Value, model: &str) -> Result<(Value, TokenCounts), String> {
    let message = resp["output"]["message"]
        .as_object()
        .ok_or("ai_federation: Bedrock response missing output.message")?;
    if message.get("role").and_then(Value::as_str) != Some("assistant") {
        return Err("ai_federation: Bedrock output.message role must be assistant".to_string());
    }
    let blocks = message
        .get("content")
        .and_then(Value::as_array)
        .filter(|blocks| !blocks.is_empty())
        .ok_or("ai_federation: Bedrock response missing non-empty output.message.content")?;
    let mut text = String::new();
    let mut tool_calls = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        match (
            block.get("text").and_then(Value::as_str),
            block.get("toolUse"),
        ) {
            (Some(block_text), None) => text.push_str(block_text),
            (None, Some(tool_use)) => {
                let tool_id = required_non_empty_string(
                    tool_use,
                    "toolUseId",
                    &format!("Bedrock content[{index}].toolUse"),
                )?;
                let tool_name = required_tool_name(
                    tool_use,
                    "name",
                    &format!("Bedrock content[{index}].toolUse"),
                )?;
                let input = tool_use
                    .get("input")
                    .filter(|value| value.is_object())
                    .ok_or_else(|| {
                        format!(
                            "ai_federation: Bedrock content[{index}].toolUse input must be an object"
                        )
                    })?;
                tool_calls.push(openai_tool_call(tool_id, tool_name, input)?);
            }
            _ => {
                return Err(format!(
                    "ai_federation: Bedrock content[{index}] must contain exactly one supported text or toolUse value"
                ));
            }
        }
    }
    if text.is_empty() && tool_calls.is_empty() {
        return Err(
            "ai_federation: Bedrock response has no non-empty text or tool calls".to_string(),
        );
    }

    let stop_reason = required_non_empty_string(resp, "stopReason", "Bedrock response")?;
    if !native_calls_agree(
        !tool_calls.is_empty(),
        stop_reason,
        "tool_use",
        &["max_tokens", "model_context_window_exceeded"],
    ) {
        return Err("ai_federation: Bedrock toolUse content and stopReason disagree".to_string());
    }
    let finish_reason = match stop_reason {
        "end_turn" | "stop_sequence" => "stop",
        "max_tokens" | "model_context_window_exceeded" => "length",
        "guardrail_intervened"
        | "content_filtered"
        | "malformed_model_output"
        | "malformed_tool_use" => "content_filter",
        "tool_use" => "tool_calls",
        _ => {
            return Err(
                "ai_federation: Bedrock response has an unsupported stopReason".to_string(),
            );
        }
    };

    let (input_tokens, output_tokens) =
        native_usage_pair(resp.get("usage"), "inputTokens", "outputTokens", "Bedrock")?;
    // Converse `inputTokens` excludes prompt-cache reads and writes (AWS:
    // `total input tokens = inputTokens + cacheReadInputTokens +
    // cacheWriteInputTokens`).
    let input_tokens = fold_native_usage_categories(
        resp.get("usage"),
        input_tokens,
        &["cacheReadInputTokens", "cacheWriteInputTokens"],
        false,
        "Bedrock",
    )?;
    let floor = native_usage_floor(
        resp.get("usage"),
        &[
            "inputTokens",
            "outputTokens",
            "cacheReadInputTokens",
            "cacheWriteInputTokens",
        ],
        "Bedrock",
    )?;
    let total = clamped_reported_total(
        resp["usage"]["totalTokens"].as_u64(),
        input_tokens,
        output_tokens,
        floor,
        "Bedrock",
    )?;

    if resp
        .get("usage")
        .and_then(|usage| usage.get("totalTokens"))
        .is_some_and(|value| !value.is_null() && !value.is_u64())
    {
        return Err("ai_federation: Bedrock usage.totalTokens must be an integer".to_string());
    }
    let mut openai_message = json!({
        "role": "assistant",
        "content": if text.is_empty() { Value::Null } else { Value::String(text) },
    });
    if !tool_calls.is_empty() {
        openai_message["tool_calls"] = Value::Array(tool_calls);
    }
    let mut normalized = json!({
        "id": format!("chatcmpl-fed-{}", generate_short_id()),
        "object": "chat.completion",
        "created": crate::time_compat::UtcTimestamp::now().unix_timestamp(),
        "model": model,
        "choices": [{
            "index": 0,
            "message": openai_message,
            "finish_reason": finish_reason
        }]
    });
    insert_normalized_usage(&mut normalized, input_tokens, output_tokens, total);

    let tokens = TokenCounts {
        prompt_tokens: input_tokens,
        completion_tokens: output_tokens,
        total_tokens: total,
        model: Some(model.to_string()),
    };

    Ok((normalized, tokens))
}

fn normalize_from_cohere(resp: &Value, model: &str) -> Result<(Value, TokenCounts), String> {
    let id = required_non_empty_string(resp, "id", "Cohere response")?;
    let message = resp["message"]
        .as_object()
        .ok_or("ai_federation: Cohere response missing message object")?;
    if message.get("role").and_then(Value::as_str) != Some("assistant") {
        return Err("ai_federation: Cohere response message role must be assistant".to_string());
    }
    // A message that only calls tools has no `content`.
    let content_blocks: &[Value] = match message.get("content") {
        None | Some(Value::Null) => &[],
        Some(Value::Array(blocks)) => blocks,
        Some(_) => {
            return Err(
                "ai_federation: Cohere response message.content must be an array".to_string(),
            );
        }
    };
    let mut text = String::new();
    for (index, block) in content_blocks.iter().enumerate() {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                text.push_str(block.get("text").and_then(Value::as_str).ok_or_else(|| {
                    format!("ai_federation: Cohere message.content[{index}] missing text")
                })?);
            }
            // Reasoning is not part of the answer, and Chat Completions has no
            // member for it.
            Some("thinking") => {}
            _ => {
                return Err(format!(
                    "ai_federation: Cohere message.content[{index}] has unsupported block type"
                ));
            }
        }
    }
    let tool_calls = parse_provider_tool_calls(message, 0, "Cohere")?;
    if text.is_empty() && tool_calls.is_empty() {
        return Err(
            "ai_federation: Cohere response has no non-empty text or tool calls".to_string(),
        );
    }

    let native_finish_reason = required_non_empty_string(resp, "finish_reason", "Cohere response")?;
    if !native_calls_agree(
        !tool_calls.is_empty(),
        native_finish_reason,
        "TOOL_CALL",
        &["MAX_TOKENS"],
    ) {
        return Err("ai_federation: Cohere tool calls and finish_reason disagree".to_string());
    }
    let finish_reason = match native_finish_reason {
        "COMPLETE" | "STOP_SEQUENCE" => "stop",
        "MAX_TOKENS" => "length",
        "TOOL_CALL" => "tool_calls",
        "ERROR" | "TIMEOUT" => "content_filter",
        _ => {
            return Err(
                "ai_federation: Cohere response has an unsupported finish_reason".to_string(),
            );
        }
    };

    let (input_tokens, output_tokens) = native_usage_pair(
        resp.get("usage").and_then(|usage| usage.get("tokens")),
        "input_tokens",
        "output_tokens",
        "Cohere",
    )?;
    let total = summed_usage(input_tokens, output_tokens, "Cohere")?;

    let resp_model = match resp.get("model") {
        Some(Value::String(value)) if is_valid_model_identifier(value) => value.as_str(),
        Some(_) => {
            return Err("ai_federation: Cohere response contains an invalid model".to_string());
        }
        None => model,
    };

    let mut openai_message = json!({
        "role": "assistant",
        "content": if text.is_empty() { Value::Null } else { Value::String(text) },
    });
    if !tool_calls.is_empty() {
        openai_message["tool_calls"] = Value::Array(
            tool_calls
                .into_iter()
                .map(|call| {
                    json!({
                        "id": call.id,
                        "type": "function",
                        "function": {
                            "name": call.name,
                            "arguments": call.arguments,
                        }
                    })
                })
                .collect(),
        );
    }
    let mut normalized = json!({
        "id": id,
        "object": "chat.completion",
        "created": crate::time_compat::UtcTimestamp::now().unix_timestamp(),
        "model": resp_model,
        "choices": [{
            "index": 0,
            "message": openai_message,
            "finish_reason": finish_reason
        }]
    });
    insert_normalized_usage(&mut normalized, input_tokens, output_tokens, total);

    let tokens = TokenCounts {
        prompt_tokens: input_tokens,
        completion_tokens: output_tokens,
        total_tokens: total,
        model: Some(resp_model.to_string()),
    };

    Ok((normalized, tokens))
}

/// Generate a short random ID for synthetic response IDs.
fn generate_short_id() -> String {
    use std::time::SystemTime;
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:x}", nanos)
}

// ---------------------------------------------------------------------------
// HTTP execution
// ---------------------------------------------------------------------------

impl AiFederation {
    /// Whether the circuit counts a provider status as a failure: a configured
    /// fallback status or a redirect.
    fn status_is_provider_failure(&self, status: u16) -> bool {
        self.fallback_status_codes.contains(&status) || (300..400).contains(&status)
    }

    /// Call a provider with bounded response collection and replay-safety
    /// classification for this non-idempotent POST.
    async fn call_provider(
        &self,
        provider: &ResolvedProvider,
        url: &str,
        extra_headers: Vec<(String, String)>,
        body: &[u8],
        latency_accumulator: &AtomicU64,
        proxy_hops: Option<u8>,
    ) -> Result<ProviderResponse, ProviderCallFailure> {
        let parsed_url = validate_dispatch_url(url).map_err(|_| ProviderCallFailure {
            kind: ProviderCallFailureKind::PreWire,
            error_class: crate::retry::ErrorClass::DispatchPolicyRejected,
            headers: HashMap::new(),
            circuit_failure: false,
        })?;
        // Process-environment AWS credentials are scoped to official Bedrock
        // Runtime endpoints (issue #6111). Construction already refused any
        // other endpoint; this re-check keeps the invariant at the signing
        // boundary and fails closed before any byte is sent.
        if let Some(scope) = provider.ambient_endpoint_scope.as_ref()
            && !scope.permits_url(&parsed_url)
        {
            warn_sampled!(
                provider = %provider.name,
                "ai_federation: refused to sign a provider request with process-environment AWS credentials for an endpoint outside the official Amazon Bedrock Runtime scope"
            );
            return Err(ProviderCallFailure {
                kind: ProviderCallFailureKind::PreWire,
                error_class: crate::retry::ErrorClass::DispatchPolicyRejected,
                headers: HashMap::new(),
                circuit_failure: false,
            });
        }
        let auth_headers = self
            .build_auth_headers(provider, url, body, latency_accumulator)
            .await
            .map_err(|failure| {
                debug!(
                    provider = %provider.name,
                    error = %failure.message,
                    "ai_federation: provider authentication preparation failed"
                );
                ProviderCallFailure {
                    kind: ProviderCallFailureKind::PreWire,
                    error_class: crate::retry::ErrorClass::RequestError,
                    headers: HashMap::new(),
                    circuit_failure: failure.impact == AuthFailureImpact::ProviderUnavailable,
                }
            })?;

        let mut req = self
            .http_client
            .get()
            .map_err(|_| ProviderCallFailure {
                kind: ProviderCallFailureKind::PreWire,
                error_class: crate::retry::ErrorClass::ConnectionPoolError,
                headers: HashMap::new(),
                circuit_failure: false,
            })?
            .post(url)
            .connect_timeout(provider.connect_timeout)
            .timeout(provider.read_timeout);

        for (k, v) in &auth_headers {
            req = req.header(k.as_str(), v.as_bytes());
        }
        for (k, v) in &extra_headers {
            req = req.header(k.as_str(), v.as_bytes());
        }
        // A provider URL that resolves back to the gateway is refused at the
        // proxy hop limit like a looping route (issue #6128).
        req = crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(req, proxy_hops);
        req = req.body(Bytes::copy_from_slice(body));

        let resp = self
            .http_client
            .execute_redacted_tracked_classified(
                req,
                "ai_federation",
                redacted_endpoint_for_log(url),
                latency_accumulator,
            )
            .await
            .map_err(|failure| ProviderCallFailure {
                kind: if failure.request_reached_wire {
                    ProviderCallFailureKind::Ambiguous
                } else {
                    ProviderCallFailureKind::PreWire
                },
                error_class: failure.error_class,
                headers: HashMap::new(),
                circuit_failure: failure.error_class
                    != crate::retry::ErrorClass::DispatchPolicyRejected,
            })?;

        let status = resp.status().as_u16();
        let retainable = provider_response_headers_allow_retention(resp.headers());
        let headers = safe_provider_response_headers(resp.headers());
        let body_read_started = std::time::Instant::now();
        let body_result = read_response_body_bounded(resp, provider.max_response_body_bytes).await;
        add_external_io_elapsed(latency_accumulator, body_read_started);
        let resp_body = body_result.map_err(|error| match error {
            BoundedReadError::LimitExceeded { .. } => ProviderCallFailure {
                kind: ProviderCallFailureKind::ResponseTooLarge,
                error_class: crate::retry::ErrorClass::ResponseBodyTooLarge,
                headers: headers.clone(),
                // The request can shape how long an answer is, so the size says
                // nothing about the provider's health. Its status still does.
                circuit_failure: self.status_is_provider_failure(status),
            },
            BoundedReadError::Stream(error) => ProviderCallFailure {
                kind: ProviderCallFailureKind::Ambiguous,
                error_class: crate::retry::classify_reqwest_error(&error),
                headers: headers.clone(),
                circuit_failure: true,
            },
        })?;

        Ok(ProviderResponse {
            status,
            headers,
            body: resp_body,
            retainable,
        })
    }

    /// Build authentication headers for a provider.
    async fn build_auth_headers(
        &self,
        provider: &ResolvedProvider,
        url: &str,
        payload: &[u8],
        latency_accumulator: &AtomicU64,
    ) -> Result<Vec<(String, String)>, AuthFailure> {
        match &provider.auth {
            AuthMethod::BearerToken { api_key } => Ok(vec![(
                "authorization".to_string(),
                format!("Bearer {api_key}"),
            )]),

            AuthMethod::CustomHeader {
                header_name,
                api_key,
            } => Ok(vec![(header_name.clone(), api_key.clone())]),

            AuthMethod::AwsSigV4 { config } => {
                let now = UtcTimestamp::now();
                aws_sigv4::sign_request(
                    config,
                    "bedrock",
                    "POST",
                    url,
                    "application/json",
                    payload,
                    &now,
                )
                .map_err(AuthFailure::local)
            }

            AuthMethod::GoogleOAuth2 { cache } => {
                let token = cache
                    .get_token(&self.http_client, latency_accumulator)
                    .await?;
                Ok(vec![(
                    "authorization".to_string(),
                    format!("Bearer {token}"),
                )])
            }
        }
    }
}

fn validate_dispatch_url(url: &str) -> Result<Url, String> {
    let parsed = Url::parse(url)
        .map_err(|_| "ai_federation: rendered provider endpoint is invalid".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err("ai_federation: rendered provider endpoint violates URL policy".to_string());
    }
    Ok(parsed)
}

/// Whether a provider's ORIGINAL response headers allow a shared cache to
/// retain the answer. Conservative: an unreadable `Cache-Control` value, any
/// `no-store` / `private` member (members split on every comma, so a quoted
/// comma can only add a refusal), or any `Set-Cookie` / `Set-Cookie2` refuses.
fn provider_response_headers_allow_retention(headers: &reqwest::header::HeaderMap) -> bool {
    if headers.contains_key(reqwest::header::SET_COOKIE) || headers.contains_key("set-cookie2") {
        return false;
    }
    headers
        .get_all(reqwest::header::CACHE_CONTROL)
        .iter()
        .all(|value| {
            value.to_str().is_ok_and(|value| {
                !value.split(',').any(|member| {
                    let name = member.split('=').next().unwrap_or("").trim();
                    name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("private")
                })
            })
        })
}

fn safe_provider_response_headers(headers: &reqwest::header::HeaderMap) -> HashMap<String, String> {
    let mut safe = HashMap::new();
    for (name, value) in headers {
        let name = name.as_str();
        if !is_safe_provider_response_header(name) {
            continue;
        }
        if let Ok(value) = value.to_str() {
            if value.len() > MAX_FORWARDED_PROVIDER_HEADER_VALUE_BYTES {
                continue;
            }
            // These allowlisted fields are singular protocol/correlation
            // metadata. Keep the first value and drop duplicates instead of
            // creating an ambiguous comma-folded Retry-After or request ID.
            if safe.len() < MAX_FORWARDED_PROVIDER_HEADERS {
                safe.entry(name.to_string())
                    .or_insert_with(|| value.to_string());
            }
        }
    }
    safe
}

fn is_safe_provider_response_header(name: &str) -> bool {
    matches!(
        name,
        "retry-after"
            | "request-id"
            | "x-request-id"
            | "x-ms-request-id"
            | "x-goog-request-id"
            | "anthropic-request-id"
            | "openai-request-id"
            | "ratelimit"
    ) || name.starts_with("x-ratelimit-")
        || name.starts_with("ratelimit-")
        || name.starts_with("anthropic-ratelimit-")
}

// ---------------------------------------------------------------------------
// Incremental provider streaming (issue #3298)
// ---------------------------------------------------------------------------

/// Shared metadata marker telling response-side plugins that this request asked
/// for a streamed response even without `Accept: text/event-stream`.
const META_STREAMING_SHARED: &str = "ai_request_streaming";
const META_STREAM_CLAIMED: &str = "ai_federation.streaming_claimed";
const META_STREAM_PROVIDER_TYPE: &str = "ai_federation.streaming_provider_type";
const META_STREAM_ATTEMPTS: &str = "ai_federation.streaming_provider_attempts";
const META_STREAM_OUTCOME: &str = "ai_federation.streaming_outcome";

/// How a committed streaming provider chain finished.
///
/// Exactly one of these is recorded per claim, by whichever terminal point wins
/// the reservation. A non-2xx provider status known at response headers is
/// staged first and applied when the body ends or the lifecycle drops, so a
/// client disconnect after those headers still scores the provider verdict
/// rather than falling through to [`StreamOutcome::Released`]. Only paths with
/// no staged provider verdict — including a dropped request context before
/// headers, a dropped inspector with no header verdict, and a pre-dispatch
/// fail-closed rejection — land on [`StreamOutcome::Released`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamOutcome {
    /// The provider proved a complete generation: a 2xx event stream terminated
    /// by exactly one valid `[DONE]` marker, or a non-2xx envelope the buffered
    /// path would also have scored as a provider success.
    Succeeded,
    /// The provider produced a fault: a configured fallback status, a redirect,
    /// an unusable 2xx representation, or a stream that never proved a valid
    /// terminal marker.
    Failed,
    /// No provider verdict exists. Client disconnect before headers, a
    /// downstream policy cut of an unresolved 2xx body, one event over
    /// `streaming.max_event_bytes` before the terminal marker, a pre-dispatch
    /// fail-closed rejection, and plain cancellation all land here: capacity
    /// and the half-open probe slot are returned WITHOUT scoring the circuit,
    /// because scoring an outcome the provider never produced would either
    /// open a healthy circuit or close a broken one.
    Released,
}

/// Whether a terminated stream body ended on a PROVIDER transport fault.
///
/// Mirrors proxy core's own body-phase breaker rule
/// (`error_class_is_post_wire_backend_failure`: read timeout, reset, close,
/// protocol error, oversized body), so the federation circuit and the core
/// breaker cannot drift apart on the same exchange. On top of that, a cut the
/// gateway's own policy made is not evidence about the provider and stays
/// neutral: a client disconnect (including a client RPC deadline, which the
/// body wrapper reports as a disconnect), an authorization-lifetime
/// termination, and a route-rule total request deadline
/// ([`body_outcome_is_route_policy_cut`]).
fn body_outcome_is_provider_fault(outcome: &crate::proxy::deferred_log::BodyOutcome) -> bool {
    !outcome.client_disconnected
        && outcome.authorization_termination.is_none()
        && crate::proxy::backend_dispatch::error_class_is_post_wire_backend_failure(
            outcome.body_error_class,
        )
        && !body_outcome_is_route_policy_cut(outcome)
}

/// Whether the matched route rule's deadline, not the provider, ended this
/// body.
///
/// Consumes the exact fired flag proxy core settles the same cut with: the
/// transport marks [`crate::proxy::deferred_log::BodyOutcome::route_policy_cut`]
/// when the route wrapper (the earlier of the rule's total request deadline
/// and the committed attempt's budget) cut the body, on the H1/H2 body
/// wrapper, the native HTTP/3 relays, and the HTTP/3 cross-protocol bridge.
/// Nothing is inferred from clocks: a provider fault the transport recorded
/// without that flag is the provider's, however late this hook runs.
fn body_outcome_is_route_policy_cut(outcome: &crate::proxy::deferred_log::BodyOutcome) -> bool {
    outcome.route_policy_cut
}

impl StreamOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Released => "released",
        }
    }
}

/// The capacity and circuit admission a committed stream holds until it reaches
/// a terminal state.
///
/// Held inside [`FederationStreamLifecycle`] and taken exactly once, so the
/// permit is returned and the circuit is scored at most once no matter how many
/// terminal paths fire.
struct FederationStreamReservation {
    /// `max_concurrent_requests` slot. Returned by DROP, so every cancellation
    /// path frees it without needing to run any code of ours.
    _permit: tokio::sync::OwnedSemaphorePermit,
    circuit: Option<Arc<ProviderCircuit>>,
    /// The admission the circuit actually granted. A `HalfOpenProbe` admission
    /// owns the circuit's single probe slot until this reservation resolves.
    admission: CircuitAdmission,
    provider_name: Arc<str>,
}

/// Cancellation-safe, clone-safe lifecycle reservation for ONE committed
/// streaming provider chain (issue #3298).
///
/// The claim holds an `Arc` of this and so does the response-stream inspector,
/// which the proxy moves into a detached body task. Both may be dropped in any
/// order; whichever terminal point runs first resolves the reservation, and the
/// last `Arc` to drop releases anything still unresolved. That makes the
/// concurrency permit and the circuit's half-open probe slot exactly-once under
/// client disconnect, downstream policy cuts, pre-header cancellation, and a
/// dropped request context alike.
///
/// A non-2xx provider status is staged at response headers without taking the
/// reservation: the permit stays held while the error body streams, and the
/// staged verdict is applied exactly once when the body ends or this lifecycle
/// drops (so a client disconnect after those headers still scores the provider,
/// never a gateway-neutral release).
///
/// Nothing here is serialized, logged, or exposed: it is reached only through
/// the private claim, and only after an owner match.
struct FederationStreamLifecycle {
    /// `None` once resolved. The mutex is touched only at terminal points — a
    /// claim, a header decision, a stream terminal, or a drop — never per chunk.
    reservation: std::sync::Mutex<Option<FederationStreamReservation>>,
    /// Provider outcome known from non-2xx response headers before the body
    /// ends. Consumed exactly once when [`Self::resolve`] takes the reservation.
    staged_outcome: std::sync::Mutex<Option<StreamOutcome>>,
    /// The outcome that actually resolved the reservation, for the terminal
    /// metadata write-back. Written under the same take.
    resolved_outcome: std::sync::Mutex<Option<StreamOutcome>>,
}

impl FederationStreamLifecycle {
    fn new(reservation: FederationStreamReservation) -> Self {
        Self {
            reservation: std::sync::Mutex::new(Some(reservation)),
            staged_outcome: std::sync::Mutex::new(None),
            resolved_outcome: std::sync::Mutex::new(None),
        }
    }

    /// Stage a provider outcome known from response headers without releasing
    /// capacity or scoring the circuit yet.
    ///
    /// Used for non-2xx envelopes whose body may still be streaming. First stage
    /// wins; later stages and stages after a resolve are no-ops.
    fn stage(&self, outcome: StreamOutcome) {
        let still_open = match self.reservation.lock() {
            Ok(slot) => slot.is_some(),
            Err(_) => return,
        };
        if !still_open {
            return;
        }
        if let Ok(mut staged) = self.staged_outcome.lock()
            && staged.is_none()
        {
            *staged = Some(outcome);
        }
    }

    /// Resolve the reservation exactly once.
    ///
    /// When a non-2xx provider verdict was staged at headers, that staged
    /// outcome wins over `outcome` so body termination and Drop apply the
    /// already-known circuit score instead of converting it to
    /// [`StreamOutcome::Released`]. Later calls are no-ops, so a stream that
    /// terminates through the inspector and is then dropped never
    /// double-releases capacity nor scores the circuit twice. A poisoned mutex
    /// cannot occur (nothing here can panic while holding it) but is handled
    /// without `unwrap` regardless: the permit is then returned by the
    /// reservation's own drop instead.
    fn resolve(&self, outcome: StreamOutcome) {
        self.resolve_inner(outcome, true);
    }

    /// Resolve the reservation exactly once as a provider FAILURE, overriding
    /// any verdict staged at response headers.
    ///
    /// Used when the provider's body died on a transport fault (read timeout,
    /// reset, protocol error) after headers: whatever status those headers
    /// carried, the provider did not deliver the response, so a staged
    /// "answered correctly" verdict must not be the one scored. Same
    /// exactly-once take as [`Self::resolve`].
    fn resolve_provider_fault(&self) {
        self.resolve_inner(StreamOutcome::Failed, false);
    }

    fn resolve_inner(&self, outcome: StreamOutcome, prefer_staged: bool) {
        let taken = match self.reservation.lock() {
            Ok(mut slot) => slot.take(),
            Err(_) => return,
        };
        let Some(reservation) = taken else {
            return;
        };
        let outcome = match self.staged_outcome.lock() {
            Ok(mut staged) => {
                let staged = staged.take();
                if prefer_staged {
                    staged.unwrap_or(outcome)
                } else {
                    outcome
                }
            }
            Err(_) => outcome,
        };
        if let Ok(mut recorded) = self.resolved_outcome.lock() {
            *recorded = Some(outcome);
        }
        if let Some(circuit) = reservation.circuit.as_ref() {
            match outcome {
                StreamOutcome::Succeeded => {
                    circuit.record_success(&reservation.provider_name, reservation.admission);
                }
                StreamOutcome::Failed => {
                    circuit.record_failure(&reservation.provider_name, reservation.admission);
                }
                StreamOutcome::Released => {
                    // No provider verdict: give the single half-open probe slot
                    // back so the next request can probe, and leave the failure
                    // and success counters exactly where they were.
                    circuit.release_probe(reservation.admission);
                }
            }
        }
        // `reservation` drops here, returning the concurrency permit.
    }

    /// The outcome this lifecycle resolved to, if it already resolved.
    fn outcome(&self) -> Option<StreamOutcome> {
        self.resolved_outcome.lock().ok().and_then(|slot| *slot)
    }
}

impl Drop for FederationStreamLifecycle {
    fn drop(&mut self) {
        // Cancellation / body-end backstop. Reached when the request context and
        // any inspector are both gone. A staged non-2xx provider verdict is
        // preserved by [`Self::resolve`]; only an unresolved claim releases
        // without scoring.
        self.resolve(StreamOutcome::Released);
    }
}

/// Why a matched provider cannot serve an INCREMENTAL stream.
///
/// Streaming commits exactly one provider before the first downstream byte, so
/// an ineligible provider is skipped during the pre-commit selection loop and,
/// if no provider survives, the request fails closed with the last reason. Every
/// variant is fixed-cardinality and echoes no configuration value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamIneligibility {
    /// The provider speaks a native streaming representation that is not the
    /// OpenAI Chat Completions SSE contract (Anthropic Messages events, Gemini
    /// `streamGenerateContent`, Bedrock `application/vnd.amazon.eventstream`,
    /// Cohere v2 events). Relaying it unchanged would break the documented
    /// client contract, and translating it belongs to `ai_stream_router`.
    Representation,
    /// The provider's credential is not a static request header, so it cannot be
    /// committed at claim time: AWS SigV4 signs the exact final body (which the
    /// dispatch layer produces after the claim), and Google OAuth2 resolves a
    /// short-lived token whose refresh has no per-attempt boundary here.
    Auth,
    /// The rendered provider endpoint cannot be decomposed into a committed
    /// scheme / host / port / absolute path destination.
    Endpoint,
}

impl StreamIneligibility {
    fn code(self) -> &'static str {
        match self {
            Self::Representation => "streaming_provider_representation_unsupported",
            Self::Auth => "streaming_provider_auth_unsupported",
            Self::Endpoint => "streaming_provider_endpoint_unsupported",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Representation => {
                "No ai_federation provider for this model can stream the OpenAI Chat Completions SSE contract; providers with a native non-OpenAI streaming representation are not eligible"
            }
            Self::Auth => {
                "No ai_federation provider for this model can stream; the matched providers authenticate with request signing or a refreshed OAuth2 token, which cannot be committed before the stream starts"
            }
            Self::Endpoint => {
                "No ai_federation provider for this model can stream; the configured provider endpoint could not be committed as a streaming destination"
            }
        }
    }
}

/// The destination a streaming claim commits to, derived from the provider's
/// already SSRF-validated rendered endpoint.
struct CommittedStreamTarget {
    scheme: BackendScheme,
    /// Dial host, normalized (no brackets, no port).
    host: String,
    port: u16,
    /// Absolute backend path. Any endpoint-configured query (for example Azure's
    /// `api-version`) is already folded in.
    path: String,
    /// `Host` / `:authority` exactly as committed.
    authority: String,
    /// Whether the endpoint carried its own query, in which case the claim
    /// commits an EMPTY appendable query so a later generic query rule cannot
    /// append a normal-backend secret to the third-party URL.
    endpoint_owns_query: bool,
}

/// Decide whether `provider` can serve an incremental stream and, if so, what
/// destination the claim would commit.
///
/// Fail-closed by construction: every unsupported provider shape returns an
/// error rather than falling through to a best-effort relay.
fn stream_target_for(
    provider: &ResolvedProvider,
    resolved_model: &str,
) -> Result<CommittedStreamTarget, StreamIneligibility> {
    // Only providers whose NATIVE streaming wire format already is the OpenAI
    // Chat Completions SSE contract are eligible. Everything else needs a
    // provider-native SSE normalizer, which lives in `ai_stream_router`.
    if !provider.provider_type.is_openai_compatible() {
        return Err(StreamIneligibility::Representation);
    }
    match &provider.auth {
        AuthMethod::BearerToken { .. } | AuthMethod::CustomHeader { .. } => {}
        AuthMethod::AwsSigV4 { .. } | AuthMethod::GoogleOAuth2 { .. } => {
            return Err(StreamIneligibility::Auth);
        }
    }

    let rendered = build_provider_url(provider, resolved_model);
    // Re-run the dispatch URL policy: the buffered path checks it per request,
    // and a streaming claim must not be weaker.
    let url = validate_dispatch_url(&rendered).map_err(|_| StreamIneligibility::Endpoint)?;
    let scheme = match url.scheme() {
        "https" => BackendScheme::Https,
        "http" => BackendScheme::Http,
        _ => return Err(StreamIneligibility::Endpoint),
    };
    let host = normalized_url_hostname(&url).ok_or(StreamIneligibility::Endpoint)?;
    let port = url
        .port_or_known_default()
        .ok_or(StreamIneligibility::Endpoint)?;
    // `Url::host_str` keeps IPv6 brackets, which is exactly what a `Host`
    // header needs; the dial host above is the unbracketed form.
    let host_for_authority = url.host_str().ok_or(StreamIneligibility::Endpoint)?;
    let default_port = matches!(
        (scheme, port),
        (BackendScheme::Https, 443) | (BackendScheme::Http, 80)
    );
    let authority = if default_port {
        host_for_authority.to_string()
    } else {
        format!("{host_for_authority}:{port}")
    };

    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    let endpoint_owns_query = match url.query() {
        Some(query) if !query.is_empty() => {
            path.push('?');
            path.push_str(query);
            true
        }
        _ => false,
    };

    Ok(CommittedStreamTarget {
        scheme,
        host,
        port,
        path,
        authority,
        endpoint_owns_query,
    })
}

// ---------------------------------------------------------------------------
// Streaming route destinations (adaptive_concurrency route fingerprints)
// ---------------------------------------------------------------------------

/// The `route_override_*` routing plan a streaming-enabled config can commit,
/// derived without constructing the plugin.
///
/// `adaptive_concurrency` keys limiter state by the destination proxy dispatch
/// actually dials, and a claimed stream dispatches to the committed provider
/// (issue #3298), so that policy's reload compatibility needs every provider
/// destination a stream could commit. Buffered federation makes its own
/// plugin-client call outside proxy dispatch and contributes nothing.
///
/// The plan is the configured route definition only. Health-driven movement is
/// deliberately outside it: a provider `circuit_breaker` (its presence or its
/// thresholds) and `fallback_on_status_codes` decide at request time whether a
/// stream skips to the next provider, but every provider that could take the
/// stream is already a destination here, so that movement never reaches an
/// untracked key and adding, editing, or removing a breaker keeps the learned
/// limits (issue #7018).
#[derive(Debug, serde::Serialize)]
pub(crate) struct StreamRoutePlan {
    pub(crate) fallback_enabled: bool,
    pub(crate) fail_on_missing_model: bool,
    pub(crate) fail_on_no_matching_provider: bool,
    /// In the constructor's dispatch order: ascending priority, ties in
    /// configuration order.
    pub(crate) providers: Vec<StreamRouteProvider>,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct StreamRouteProvider {
    pub(crate) priority: u64,
    pub(crate) weight: Option<u64>,
    pub(crate) model_patterns: Vec<String>,
    /// Effective `multimodal_mode`: it decides whether a provider may take a
    /// stream with non-text content or yields it to the next one.
    pub(crate) multimodal_mode: Option<&'static str>,
    /// `None` when this provider can never be committed for a stream.
    pub(crate) destination: Option<StreamRouteDestination>,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct StreamRouteDestination {
    pub(crate) scheme: &'static str,
    /// The dial host exactly as [`stream_target_for`] commits it.
    pub(crate) host: String,
    pub(crate) port: u16,
}

/// Whether an `ai_federation` config enables `streaming`, the only mode in
/// which it writes `route_override_*`. Exactly the condition under which
/// [`stream_route_plan`] returns a plan, without resolving any provider, so a
/// caller can gate on it before paying for the plan.
pub(crate) fn streaming_enabled(config: &Value) -> bool {
    parse_streaming_policy(config).is_ok_and(|policy| policy.enabled)
}

/// Resolve the streaming routing plan of an `ai_federation` config, or `None`
/// when `streaming` is not enabled and the plugin never writes a route
/// override.
///
/// Uses the same endpoint resolution as the constructor and
/// [`stream_target_for`]: provider-type defaults, `base_url`, and the Azure
/// resource/deployment are rendered through [`build_url_template`]. Malformed
/// fields resolve to no destination rather than an error because the
/// constructor rejects the same config before it can publish.
pub(crate) fn stream_route_plan(config: &Value) -> Option<StreamRoutePlan> {
    if !streaming_enabled(config) {
        return None;
    }
    let flag = |field: &'static str| optional_bool(config, field).ok().flatten();
    let mut providers: Vec<StreamRouteProvider> = config
        .get("providers")
        .and_then(Value::as_array)
        .map(|providers| {
            providers
                .iter()
                .enumerate()
                .map(|(index, provider)| StreamRouteProvider {
                    priority: optional_u64(provider, "priority")
                        .ok()
                        .flatten()
                        .unwrap_or((index as u64).saturating_add(1)),
                    weight: optional_u64(provider, "weight").ok().flatten(),
                    model_patterns: optional_string_vec(provider, "model_patterns")
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                    multimodal_mode: stream_route_multimodal_mode(provider),
                    destination: stream_route_destination(provider),
                })
                .collect()
        })
        .unwrap_or_default();
    providers.sort_by_key(|provider| provider.priority);
    Some(StreamRoutePlan {
        fallback_enabled: flag("fallback_enabled").unwrap_or(true),
        fail_on_missing_model: flag("fail_on_missing_model").unwrap_or(true),
        fail_on_no_matching_provider: flag("fail_on_no_matching_provider").unwrap_or(true),
        providers,
    })
}

fn stream_route_multimodal_mode(provider: &Value) -> Option<&'static str> {
    let mode = match optional_str(provider, "multimodal_mode").ok()? {
        Some(mode) => MultimodalMode::from_str(mode, "").ok()?,
        None => MultimodalMode::default_for_provider(
            ProviderType::from_str(optional_str(provider, "provider_type").ok()??).ok()?,
        ),
    };
    Some(mode.as_str())
}

fn stream_route_destination(provider: &Value) -> Option<StreamRouteDestination> {
    let provider_type =
        ProviderType::from_str(optional_str(provider, "provider_type").ok()??).ok()?;
    // Same eligibility gate as `stream_target_for`. Every OpenAI-compatible
    // provider type authenticates with a static header, so the representation
    // check alone decides whether a stream can ever be committed.
    if !provider_type.is_openai_compatible() {
        return None;
    }
    let field = |name: &'static str| optional_str(provider, name).ok().flatten();
    // `aws_region` resolves exactly as the constructor resolves it: an empty
    // string is absent and the AWS region environment variables fill it.
    // Reading the raw field would fail `validate_dns_label` on `""` and hide a
    // destination the constructor accepts and dials (issue #7018).
    let aws_region = config_or_env_str(provider, "aws_region", Some(AWS_REGION_ENV));
    let template = build_url_template(
        provider_type,
        field("base_url"),
        field("azure_resource"),
        field("azure_deployment"),
        field("azure_api_version").unwrap_or(DEFAULT_AZURE_API_VERSION),
        field("google_region"),
        field("google_project_id"),
        aws_region.as_deref(),
    )
    .ok()?;
    // Every eligible provider renders a model-independent endpoint; a
    // model-templated one would have no single destination to key.
    let UrlTemplate::Static(endpoint) = template else {
        return None;
    };
    let url = validate_dispatch_url(&endpoint).ok()?;
    let scheme = match url.scheme() {
        "https" => "https",
        "http" => "http",
        _ => return None,
    };
    Some(StreamRouteDestination {
        scheme,
        host: normalized_url_hostname(&url)?,
        port: url.port_or_known_default()?,
    })
}

/// Whether the FINAL provider-visible body of a claimed stream may still carry
/// non-text content.
///
/// `reject` forbids it outright and `text_only_with_warning` promised to remove
/// it, so for both modes any surviving non-text part is a policy violation.
/// `translate` keeps the parts, but only the ones this provider can actually
/// represent — the same support check the buffered path applies before it
/// builds a provider request.
fn stream_multimodal_content_allowed(provider: &ResolvedProvider, body: &Value) -> bool {
    if provider.multimodal_mode != MultimodalMode::Translate {
        return false;
    }
    let supported = validate_multimodal_translate_support(provider, body);
    supported.is_ok()
}

/// Whether the model still satisfies this provider's configured pattern policy.
///
/// Same rule as [`AiFederation::find_providers_for_model`] (empty patterns are a
/// deliberate catch-all), factored out so the final backend-visible revalidation
/// re-applies exactly the selection policy rather than a lookalike.
fn provider_matches_model(provider: &ResolvedProvider, model: &str) -> bool {
    provider.model_patterns.is_empty()
        || provider
            .model_patterns
            .iter()
            .any(|pattern| matches_model_glob(pattern, model))
}

/// The complete set of request headers a streaming claim owns at the provider
/// boundary (`GHSA-xhp5-hqj8-3mwg`).
///
/// Applied twice by design: once when `before_proxy` claims the request, and
/// again over the FINAL backend-visible header map after every later generic
/// header transform. Idempotent, and it never logs a value.
///
/// Unlike the buffered path — which builds a fresh provider request and never
/// exposes the client's own header map to the provider — this route-override
/// path forwards the client's headers, so client credentials and gateway
/// identity assertions must be stripped every time.
fn apply_stream_boundary_headers(
    provider: &ResolvedProvider,
    authority: &str,
    headers: &mut HashMap<String, String>,
) {
    strip_client_credentials(headers);
    strip_gateway_identity_assertions(headers);
    match &provider.auth {
        AuthMethod::BearerToken { api_key } => {
            // `strip_client_credentials` already removed every case variant of
            // `authorization`, so this insert is the canonical one.
            headers.insert("authorization".to_string(), format!("Bearer {api_key}"));
        }
        AuthMethod::CustomHeader {
            header_name,
            api_key,
        } => {
            remove_header_ci(headers, header_name);
            headers.insert(header_name.clone(), api_key.clone());
        }
        // Unreachable for a claimed request: `stream_target_for` refuses these
        // auth methods before a claim exists. Installing nothing is the
        // fail-closed choice — the provider rejects the unauthenticated call
        // rather than the gateway forwarding a client credential.
        AuthMethod::AwsSigV4 { .. } | AuthMethod::GoogleOAuth2 { .. } => {}
    }
    remove_header_ci(headers, "host");
    headers.insert("host".to_string(), authority.to_string());
    remove_header_ci(headers, "content-type");
    headers.insert("content-type".to_string(), "application/json".to_string());
    remove_header_ci(headers, "accept");
    headers.insert("accept".to_string(), "text/event-stream".to_string());
    // The SSE contract guard parses line-delimited plaintext events. Ask for
    // identity so a content coding can never be misread as event bytes;
    // `after_proxy` still fails closed if the provider ignores this.
    remove_header_ci(headers, "accept-encoding");
    headers.insert("accept-encoding".to_string(), "identity".to_string());
}

/// Fixed-cardinality client-visible reasons for a post-commit streaming
/// failure. None of them echoes a provider byte, header, model, or URL.
const STREAM_REASON_OVERSIZED_EVENT: &str =
    "upstream provider emitted an oversized server-sent event";
const STREAM_REASON_TRUNCATED: &str =
    "upstream provider stream ended before the terminal completion marker";
const STREAM_REASON_AFTER_TERMINAL: &str =
    "upstream provider emitted stream data after the terminal completion marker";
const STREAM_REASON_UNSUPPORTED_MEDIA: &str =
    "upstream provider returned a successful response that is not an event stream";
const STREAM_REASON_UNSUPPORTED_ENCODING: &str =
    "upstream provider returned a content-encoded stream";
const STREAM_REASON_MALFORMED_EVENT: &str =
    "upstream provider emitted a malformed server-sent event";

/// Build the single terminal SSE error frame emitted when a committed stream
/// fails after the response was already committed downstream.
///
/// Post-commit there is no status left to change and no second provider that may
/// be spliced into the same logical stream, so the only protocol-correct action
/// is one OpenAI-shaped error event followed by end of body. Deliberately does
/// NOT emit `data: [DONE]`: a client must be able to tell a completed generation
/// from a truncated one.
fn stream_error_frame(reason: &'static str) -> Bytes {
    let payload = json!({
        "error": {
            "message": reason,
            "type": "upstream_error",
            "param": Value::Null,
            "code": "provider_stream_failed",
        }
    });
    // `reason` is one of the fixed constants above and the envelope is built by
    // `serde_json`, so this string is bounded and fully gateway-authored.
    let mut frame = String::with_capacity(reason.len() + 128);
    frame.push_str("event: error\ndata: ");
    frame.push_str(&payload.to_string());
    frame.push_str("\n\n");
    Bytes::from(frame)
}

/// Terminal marker of the OpenAI Chat Completions SSE contract.
const SSE_DONE_PAYLOAD: &str = "[DONE]";

/// Return the drained carry allocation to the allocator once it exceeds this
/// size, so one early large event cannot pin memory for the whole stream.
const SSE_CARRY_COMPACT_BYTES: usize = 8 * 1024;

/// Longest legal blank-line terminator (`\r\n\r\n`). Used only as slack for the
/// per-byte early refusal; every authoritative ceiling check is exact.
const SSE_TERMINATOR_MAX_BYTES: usize = 4;

/// Incremental blank-line recognition over an SSE byte stream (WHATWG
/// `server-sent events` §9.2.4).
///
/// A line terminator is CRLF, CR, or LF, and an event ends at the first EMPTY
/// line — so `\n\n`, `\r\r`, `\r\n\r\n`, `\r\n\n`, `\n\r\n`, and `\r\r\n` are all
/// legal boundaries. Matching a fixed set of two/four-byte needles misses the
/// mixed forms and rescans the retained buffer from the front for every event,
/// which is quadratic on a chunk carrying many events. This state machine is fed
/// each byte exactly once and never rescans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SseFrameState {
    /// Inside a line (including the very start of an event).
    Text,
    /// Saw CR inside a line: undecided between a CR terminator and CRLF.
    TextCr,
    /// A complete line terminator was just consumed. Another terminator here
    /// means an empty line, which ends the event.
    LineStart,
    /// At a line start and saw CR. The empty line is already established, so the
    /// event ends either way; only the byte count differs (CRLF vs bare CR).
    LineStartCr,
}

/// What feeding one byte to [`SseFrameState`] decided.
enum SseFrameStep {
    /// Keep accumulating.
    Continue,
    /// The event ends INCLUDING this byte.
    EndInclusive,
    /// The event ends BEFORE this byte; the byte starts the next event and must
    /// be fed again from [`SseFrameState::Text`].
    EndExclusive,
}

impl SseFrameState {
    fn step(&mut self, byte: u8) -> SseFrameStep {
        match (*self, byte) {
            (Self::Text, b'\r') => {
                *self = Self::TextCr;
                SseFrameStep::Continue
            }
            (Self::Text, b'\n') => {
                *self = Self::LineStart;
                SseFrameStep::Continue
            }
            (Self::Text, _) => SseFrameStep::Continue,
            // CRLF: one terminator, so the next line has not started empty yet.
            (Self::TextCr, b'\n') => {
                *self = Self::LineStart;
                SseFrameStep::Continue
            }
            // Bare CR terminated the line; this CR opens the empty line's own
            // terminator.
            (Self::TextCr, b'\r') => {
                *self = Self::LineStartCr;
                SseFrameStep::Continue
            }
            (Self::TextCr, _) => {
                *self = Self::Text;
                SseFrameStep::Continue
            }
            (Self::LineStart, b'\n') => {
                *self = Self::Text;
                SseFrameStep::EndInclusive
            }
            (Self::LineStart, b'\r') => {
                *self = Self::LineStartCr;
                SseFrameStep::Continue
            }
            (Self::LineStart, _) => {
                *self = Self::Text;
                SseFrameStep::Continue
            }
            // The empty line was terminated by CRLF.
            (Self::LineStartCr, b'\n') => {
                *self = Self::Text;
                SseFrameStep::EndInclusive
            }
            // The empty line was terminated by the bare CR already consumed.
            (Self::LineStartCr, _) => {
                *self = Self::Text;
                SseFrameStep::EndExclusive
            }
        }
    }
}

/// Terminal / data classification of one COMPLETE raw event block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SseEventKind {
    /// The combined `data` payload is exactly the terminal marker.
    Terminal,
    /// The event dispatches a non-empty `data` payload that is not the marker.
    Data,
    /// Comments (`: keep-alive`), bare `id`/`retry`/`event` fields, and empty
    /// blocks: forwarded verbatim, but they are not stream data.
    NonData,
}

/// Parse a complete raw event block per the SSE field grammar.
///
/// Returns `None` for a block that is not valid UTF-8, which fails the stream
/// closed rather than forwarding bytes whose field structure cannot be decided.
///
/// The terminal decision is made on the CONCATENATED data payload, not on any
/// single line: SSE joins every `data` field of one event with `\n`, so
/// `data: [DONE]\ndata: <attacker>` dispatches `[DONE]\n<attacker>` and is NOT
/// the terminal event. Treating any `[DONE]` line as terminal would let a
/// provider (or anything that can inject one event) end the client's stream
/// while smuggling a further payload past the post-terminal check.
fn classify_sse_event(event: &[u8]) -> Option<SseEventKind> {
    let text = std::str::from_utf8(event).ok()?;
    let terminal = SSE_DONE_PAYLOAD.as_bytes();
    let mut data_len = 0usize;
    let mut matches_terminal = true;
    let mut saw_data_field = false;
    for line in split_sse_lines(text) {
        if line.is_empty() || line.starts_with(':') {
            // Blank line (the event terminator) or a comment.
            continue;
        }
        let (field, raw_value) = match line.find(':') {
            Some(index) => (&line[..index], &line[index + 1..]),
            // A field line with no colon is the field name with an empty value.
            None => (line, ""),
        };
        if field != "data" {
            continue;
        }
        // Exactly one leading SPACE is removed, per spec. No other trimming:
        // `data:  [DONE]` is a two-space payload and is deliberately not the
        // terminal marker.
        let value = raw_value.strip_prefix(' ').unwrap_or(raw_value);
        if saw_data_field {
            matches_terminal &= terminal.get(data_len) == Some(&b'\n');
            data_len = data_len.saturating_add(1);
        }
        saw_data_field = true;
        for byte in value.bytes() {
            matches_terminal &= terminal.get(data_len) == Some(&byte);
            data_len = data_len.saturating_add(1);
        }
    }
    if !saw_data_field || data_len == 0 {
        return Some(SseEventKind::NonData);
    }
    if matches_terminal && data_len == terminal.len() {
        return Some(SseEventKind::Terminal);
    }
    Some(SseEventKind::Data)
}

/// Split an event block into lines on CRLF, CR, or LF.
///
/// `str::lines` only splits on LF (tolerating a trailing CR), so a CR-delimited
/// provider would collapse every field of an event onto one line.
fn split_sse_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        match rest.find(['\r', '\n']) {
            Some(index) => {
                let line = &rest[..index];
                let skip = if rest.as_bytes()[index] == b'\r'
                    && rest.as_bytes().get(index + 1) == Some(&b'\n')
                {
                    2
                } else {
                    1
                };
                rest = &rest[index + skip..];
                Some(line)
            }
            None => {
                let line = rest;
                rest = "";
                Some(line)
            }
        }
    })
}

/// Bounded, incremental guard over an OpenAI Chat Completions SSE stream.
///
/// The eligible providers already emit the client-visible contract, so this
/// inspector forwards events verbatim and in order — preserving time to first
/// token — while enforcing the parts of the contract a relay must not lose:
///
/// * every event, complete or partial, is checked against `max_event_bytes`
///   BEFORE any of its bytes are retained or released, so neither a single huge
///   event nor a single huge transport chunk can be allocated first and refused
///   afterwards;
/// * the ONE terminal event whose combined `data` payload is `[DONE]` is
///   RETAINED rather than forwarded, until upstream EOF proves it was the last
///   thing the provider wrote. An OpenAI streaming client is entitled to stop
///   reading at `[DONE]`, so releasing a success-shaped marker before that proof
///   would let it accept a completed generation and never observe an error
///   appended afterwards — the fail-closed terminal contract below would be
///   advisory rather than enforced;
/// * consequently ANY provider byte that follows the retained terminal — a
///   second terminal, a data event, a comment / `id` / `retry` line, an
///   oversized or structurally undecidable block, or a trailing partial line at
///   EOF — fails the stream closed, and the retained `[DONE]` is dropped instead
///   of released. The client sees the gateway-authored `error` event and no
///   completion marker at all;
/// * a non-UTF-8 / structurally undecidable event fails closed rather than being
///   forwarded;
/// * a truncated stream (clean EOF with no terminal marker, or a trailing
///   partial event) fails closed with one gateway-authored error frame.
///
/// Retained state is independent of stream length AND of transport chunk size:
/// at most one partial event OR the single retained terminal event, each
/// hard-capped at the configured ceiling. The two are never held together —
/// the first byte after the terminal ends the stream — so retention stays at one
/// ceiling. The release buffer is proportional only to the bytes released in the
/// current call.
struct FederationSseGuard {
    /// Bytes of the current, not-yet-complete event. Never exceeds
    /// `max_event_bytes`.
    carry: Vec<u8>,
    /// Blank-line recognition state carried across the carry/chunk boundary, so
    /// no byte is ever scanned twice.
    frame: SseFrameState,
    max_event_bytes: usize,
    /// The provider's own terminal event, held verbatim until EOF proves it
    /// final. `Some` implies `carry` is empty and no further provider byte has
    /// been seen.
    retained_terminal: Option<Vec<u8>>,
    terminated: bool,
    /// Shared reservation; resolved exactly once from the COMPLETE body outcome.
    lifecycle: Option<Arc<FederationStreamLifecycle>>,
}

impl FederationSseGuard {
    fn new(max_event_bytes: usize, lifecycle: Option<Arc<FederationStreamLifecycle>>) -> Self {
        Self {
            carry: Vec::new(),
            frame: SseFrameState::Text,
            max_event_bytes,
            retained_terminal: None,
            terminated: false,
            lifecycle,
        }
    }

    /// Drop retained provider bytes and record the terminal outcome exactly
    /// once.
    ///
    /// This includes a retained terminal event: every path that reaches here
    /// without having already released it is a path on which the client must not
    /// receive a completion marker.
    fn finish(&mut self, outcome: StreamOutcome) {
        self.terminated = true;
        self.carry = Vec::new();
        self.retained_terminal = None;
        if let Some(lifecycle) = self.lifecycle.as_ref() {
            lifecycle.resolve(outcome);
        }
    }

    /// Terminate the stream with one gateway-authored error frame. `released`
    /// carries bytes already cleared for the client in this same call; they are
    /// still delivered, with the error frame appended.
    fn fail_closed(&mut self, reason: &'static str, released: Vec<u8>) -> ResponseStreamAction {
        // A provider that violated the SSE contract IS a provider fault, so the
        // circuit is scored against it. The length of one event is not: the
        // request can shape it. After the terminal event any further byte is.
        let outcome = if reason == STREAM_REASON_OVERSIZED_EVENT && self.retained_terminal.is_none()
        {
            StreamOutcome::Released
        } else {
            StreamOutcome::Failed
        };
        self.finish(outcome);
        let frame = stream_error_frame(reason);
        if released.is_empty() {
            return ResponseStreamAction::Terminate(Some(frame));
        }
        let mut out = released;
        out.extend_from_slice(&frame);
        ResponseStreamAction::Terminate(Some(Bytes::from(out)))
    }

    /// Admit one COMPLETE event whose bytes are `carry` + `tail`.
    ///
    /// The ceiling is enforced before anything is copied anywhere. A terminal
    /// event is retained instead of released; every other kind is released in
    /// order.
    fn admit_event(&mut self, tail: &[u8], released: &mut Vec<u8>) -> Result<(), &'static str> {
        let total = self.carry.len().saturating_add(tail.len());
        if total > self.max_event_bytes {
            return Err(STREAM_REASON_OVERSIZED_EVENT);
        }
        if self.retained_terminal.is_some() {
            // NOTHING may follow the terminal event — not a second terminal, not
            // data, not even a comment or a bare `id:` line. Forwarding a repeat
            // would emit two completions, and dropping any of them would
            // silently accept a provider that cannot frame its own stream.
            // Refused here, BEFORE the retained `[DONE]` was ever released, so
            // the client cannot have already accepted the generation.
            return Err(STREAM_REASON_AFTER_TERMINAL);
        }
        // Avoid a second copy in the common case where the whole event arrived
        // inside this chunk.
        let kind = if self.carry.is_empty() {
            classify_sse_event(tail)
        } else {
            self.carry.extend_from_slice(tail);
            classify_sse_event(&self.carry)
        };
        let Some(kind) = kind else {
            return Err(STREAM_REASON_MALFORMED_EVENT);
        };
        match kind {
            // Held verbatim, bounded by the same ceiling every other event is
            // checked against, until `on_end` proves the provider wrote nothing
            // after it.
            SseEventKind::Terminal => {
                let event = if self.carry.is_empty() {
                    tail.to_vec()
                } else {
                    std::mem::take(&mut self.carry)
                };
                self.retained_terminal = Some(event);
            }
            SseEventKind::Data | SseEventKind::NonData => {
                if self.carry.is_empty() {
                    released.extend_from_slice(tail);
                } else {
                    released.extend_from_slice(&self.carry);
                }
            }
        }
        self.carry.clear();
        // A single early large event must not pin the ceiling for the rest of
        // the stream.
        if self.carry.capacity() > SSE_CARRY_COMPACT_BYTES {
            self.carry = Vec::new();
        }
        Ok(())
    }
}

#[async_trait]
impl ResponseStreamInspector for FederationSseGuard {
    fn stage(&self) -> ResponseStreamInspectorStage {
        // Provider/protocol contract adapter: run before policy inspectors so a
        // guardrail sees exactly the client-visible event sequence.
        ResponseStreamInspectorStage::Normalize
    }

    async fn on_chunk(&mut self, chunk: &Bytes) -> ResponseStreamAction {
        if self.terminated {
            return ResponseStreamAction::Forward(Bytes::new());
        }
        if self.retained_terminal.is_some() && !chunk.is_empty() {
            // The provider kept writing after the completion marker it already
            // framed. Refuse the whole stream while `[DONE]` is still retained,
            // so no success-shaped terminal ever precedes this error.
            return self.fail_closed(STREAM_REASON_AFTER_TERMINAL, Vec::new());
        }
        let mut released: Vec<u8> = Vec::new();
        // Start of the current event's bytes WITHIN this chunk. Everything
        // before it has already been released or refused.
        let mut segment_start = 0usize;
        let mut index = 0usize;
        while index < chunk.len() {
            // Refuse as soon as the CURRENT partial event exceeds the ceiling,
            // so a hostile chunk with no event terminator is not even scanned to
            // its end. One terminator's worth of slack keeps an event of exactly
            // the ceiling from being refused by this early exit; the exact bound
            // is applied by `admit_event` and by the trailing check below, both
            // of which run BEFORE any of these bytes are copied anywhere.
            let pending = self.carry.len().saturating_add(index + 1 - segment_start);
            if pending
                > self
                    .max_event_bytes
                    .saturating_add(SSE_TERMINATOR_MAX_BYTES)
            {
                return self.fail_closed(STREAM_REASON_OVERSIZED_EVENT, released);
            }
            match self.frame.step(chunk[index]) {
                SseFrameStep::Continue => {
                    index += 1;
                }
                SseFrameStep::EndInclusive => {
                    let end = index + 1;
                    if let Err(reason) = self.admit_event(&chunk[segment_start..end], &mut released)
                    {
                        return self.fail_closed(reason, released);
                    }
                    segment_start = end;
                    index = end;
                }
                SseFrameStep::EndExclusive => {
                    // This byte belongs to the NEXT event; re-feed it from a
                    // fresh state without advancing.
                    if let Err(reason) =
                        self.admit_event(&chunk[segment_start..index], &mut released)
                    {
                        return self.fail_closed(reason, released);
                    }
                    segment_start = index;
                }
            }
        }

        let trailing = chunk.len() - segment_start;
        if trailing > 0 && self.retained_terminal.is_some() {
            // A partial event opened after the terminal event completed in this
            // same chunk. Same refusal as a complete post-terminal event, and it
            // keeps the retained-terminal invariant: `retained_terminal` is only
            // ever held with an empty carry.
            return self.fail_closed(STREAM_REASON_AFTER_TERMINAL, released);
        }
        if self.carry.len().saturating_add(trailing) > self.max_event_bytes {
            return self.fail_closed(STREAM_REASON_OVERSIZED_EVENT, released);
        }
        if trailing > 0 {
            self.carry.extend_from_slice(&chunk[segment_start..]);
        }
        ResponseStreamAction::Forward(Bytes::from(released))
    }

    async fn on_end(&mut self) -> ResponseStreamAction {
        if self.terminated {
            return ResponseStreamAction::Forward(Bytes::new());
        }
        let mut released: Vec<u8> = Vec::new();
        // EOF resolves the ONE framing state a byte stream cannot decide on its
        // own: a bare CR at a line start terminates the blank line unless a LF
        // follows it, and end of body proves no LF is coming. The retained event
        // is therefore complete rather than truncated.
        if self.frame == SseFrameState::LineStartCr && !self.carry.is_empty() {
            self.frame = SseFrameState::Text;
            let complete = std::mem::take(&mut self.carry);
            if let Err(reason) = self.admit_event(&complete, &mut released) {
                return self.fail_closed(reason, released);
            }
        }
        // A trailing partial event or a missing terminal marker both mean the
        // client would otherwise be unable to distinguish a complete generation
        // from a cut connection. Either way `finish` drops any retained
        // terminal, so the client never receives a completion marker here.
        if !self.carry.is_empty() {
            return self.fail_closed(STREAM_REASON_TRUNCATED, released);
        }
        let Some(terminal) = self.retained_terminal.take() else {
            return self.fail_closed(STREAM_REASON_TRUNCATED, released);
        };
        // Terminal proof: clean EOF, nothing retained, and exactly one terminal
        // event. Only now is the provider's ORIGINAL marker released verbatim,
        // and this is the only path that scores the stream as a provider
        // success.
        released.extend_from_slice(&terminal);
        self.finish(StreamOutcome::Succeeded);
        ResponseStreamAction::Forward(Bytes::from(released))
    }

    fn on_downstream_terminated(&mut self) {
        // A LATER inspector cut the chain (a guardrail, a byte budget, a client
        // disconnect). The provider produced no verdict we may score, so the
        // reservation is released rather than failed.
        self.finish(StreamOutcome::Released);
    }
}

/// Emit exactly one gateway-authored terminal error frame and end the body.
///
/// Used when a claimed 2xx response is already committed downstream but is not a
/// usable event stream (wrong media type, or a content coding the guard refuses
/// to parse). Headers are gone by then, so truncation with a typed error event
/// is the only protocol-correct answer.
struct FederationImmediateStreamError {
    reason: &'static str,
    emitted: bool,
    lifecycle: Option<Arc<FederationStreamLifecycle>>,
}

impl FederationImmediateStreamError {
    fn new(reason: &'static str, lifecycle: Option<Arc<FederationStreamLifecycle>>) -> Self {
        Self {
            reason,
            emitted: false,
            lifecycle,
        }
    }

    fn take(&mut self) -> ResponseStreamAction {
        if self.emitted {
            return ResponseStreamAction::Forward(Bytes::new());
        }
        self.emitted = true;
        if let Some(lifecycle) = self.lifecycle.as_ref() {
            lifecycle.resolve(StreamOutcome::Failed);
        }
        ResponseStreamAction::Terminate(Some(stream_error_frame(self.reason)))
    }
}

#[async_trait]
impl ResponseStreamInspector for FederationImmediateStreamError {
    fn stage(&self) -> ResponseStreamInspectorStage {
        ResponseStreamInspectorStage::Normalize
    }

    async fn on_chunk(&mut self, _chunk: &Bytes) -> ResponseStreamAction {
        self.take()
    }

    async fn on_end(&mut self) -> ResponseStreamAction {
        self.take()
    }

    fn on_downstream_terminated(&mut self) {
        if self.emitted {
            return;
        }
        self.emitted = true;
        if let Some(lifecycle) = self.lifecycle.as_ref() {
            lifecycle.resolve(StreamOutcome::Released);
        }
    }
}

impl AiFederation {
    /// Resolve the provider claim owned by THIS instance, if any.
    ///
    /// Ownership comes from the private typed claim, never from
    /// `ai_federation_provider` metadata: multiple `ai_federation` instances may
    /// be effective on one proxy and two of them may carry the same provider
    /// NAME with different endpoints and different keys, so a name match would
    /// let the losing instance install the wrong credential
    /// (`GHSA-xhp5-hqj8-3mwg`).
    fn owned_stream_claim<'a>(
        &'a self,
        ctx: &'a RequestContext,
    ) -> Option<(&'a AiStreamRouterClaim, &'a ResolvedProvider)> {
        let claim = ctx.ai_stream_router_claim.as_deref()?;
        if claim.owner() != self.stream_owner_id {
            return None;
        }
        let provider = self.providers.get(claim.provider_index())?;
        Some((claim, provider))
    }

    /// The lifecycle reservation attached to THIS instance's claim.
    ///
    /// Reached only through the private claim and only after the ownership
    /// match, then downcast to this plugin's own private type — a foreign
    /// owner's reservation can never be resolved by us.
    fn owned_stream_lifecycle(
        &self,
        ctx: &RequestContext,
    ) -> Option<Arc<FederationStreamLifecycle>> {
        let (claim, _) = self.owned_stream_claim(ctx)?;
        claim
            .lifecycle()
            .and_then(|lifecycle| Arc::clone(lifecycle).downcast().ok())
    }

    /// Resolve THIS instance's streaming reservation, if the request carries
    /// one. A no-op when the reservation was already resolved.
    fn resolve_owned_stream(&self, ctx: &RequestContext, outcome: StreamOutcome) {
        if let Some(lifecycle) = self.owned_stream_lifecycle(ctx) {
            lifecycle.resolve(outcome);
        }
    }

    /// Stage a known provider outcome on THIS instance's streaming reservation
    /// without releasing capacity. A no-op when already resolved or staged.
    fn stage_owned_stream(&self, ctx: &RequestContext, outcome: StreamOutcome) {
        if let Some(lifecycle) = self.owned_stream_lifecycle(ctx) {
            lifecycle.stage(outcome);
        }
    }

    /// Fail a claimed stream closed and hand its reservation back immediately.
    ///
    /// Every gateway-side refusal of a committed claim comes through here so the
    /// concurrency permit and the half-open probe slot are returned at the
    /// moment the request stops, rather than lingering until the last `Arc` to
    /// the claim happens to drop. The circuit is NOT scored: the gateway, not the
    /// provider, made this decision — except where the caller already resolved a
    /// provider fault before calling.
    fn reject_claimed_stream(
        &self,
        ctx: &RequestContext,
        status: u16,
        message: &str,
        error_type: &str,
        param: Option<&str>,
        code: &str,
    ) -> PluginResult {
        let outcome = if status == 502 {
            // A refused provider representation IS a provider fault.
            StreamOutcome::Failed
        } else {
            StreamOutcome::Released
        };
        self.resolve_owned_stream(ctx, outcome);
        self.openai_error_response(status, message, error_type, param, Some(code))
    }

    /// Pre-commit provider selection and route commitment for a streaming
    /// request (issue #3298).
    ///
    /// THE COMMIT BOUNDARY: everything in this function runs before a single
    /// downstream-visible response byte exists, so trying the next matching
    /// provider here is safe and is the ONLY place federation fallback may
    /// happen for a stream. Once the claim is written the routing decision, the
    /// credential, and the destination are committed exactly once and consumed
    /// by the ordinary dispatch path; no later phase may splice a second
    /// provider into the same logical stream.
    fn claim_streaming_request(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        openai_body: &Value,
        model: &str,
    ) -> PluginResult {
        // Index-based selection: the claim records an INDEX into this
        // instance's own provider list (a name could be duplicated across
        // instances), so selection must yield indices rather than borrows.
        // Same predicate and same attempt order (priority, then the optional
        // weighted first choice) as [`AiFederation::find_providers_for_model`].
        // `multimodal_mode` is a PROVIDER-boundary policy, not a
        // client-representation rule, so the buffered path's gate has to be
        // applied here too: without it a `stream: true` request carried the
        // image and audio parts a `reject` provider refuses — and a
        // `text_only_with_warning` provider promises to strip — straight to that
        // provider (GHSA-h5r4-qw2q-f277). Analyzed once and reused for every
        // candidate, including weighted-selection eligibility; the reduction
        // itself belongs to the body transform, which owns the
        // provider-visible bytes.
        let multimodal_usage = analyze_multimodal_usage(openai_body);
        // Client-representation validation reuses the buffered path's rules, so
        // a streaming request is admitted under the same contract.
        let request_admission = self.admit_request(openai_body, model);
        let accepts_request = |provider: &ResolvedProvider| {
            stream_target_for(provider, &Self::resolve_model(provider, model)).is_ok()
                && request_admission.for_provider(provider).is_ok()
                && validate_multimodal_policy(provider, openai_body, &multimodal_usage).is_ok()
        };
        let matching_providers = self.ordered_provider_indices(model, accepts_request);
        if matching_providers.is_empty() {
            if self.fail_on_no_matching_provider {
                let echoed_model = truncate_model_for_error(model);
                return self.openai_error_response(
                    404,
                    &format!("No ai_federation provider is configured for model '{echoed_model}'"),
                    "invalid_request_error",
                    Some("model"),
                    Some("model_not_found"),
                );
            }
            return PluginResult::Continue;
        }

        let refusal = request_admission.refusal(
            matching_providers
                .iter()
                .filter_map(|index| self.providers.get(*index)),
        );
        if let Some(message) = refusal {
            return self.openai_error_response(
                400,
                message,
                "invalid_request_error",
                None,
                Some("invalid_request"),
            );
        }

        // `max_concurrent_requests` is documented as the maximum number of
        // simultaneous federation provider chains, so a stream must hold a slot
        // exactly like a buffered call does. Acquired BEFORE any provider is
        // admitted and non-queuing (`try_acquire_owned`, never `acquire`): a
        // stream that waits here would hold a request open behind an unrelated
        // long generation. The permit is owned rather than borrowed because a
        // stream's provider chain outlives every hook that could hold a guard.
        let permit = match Arc::clone(&self.request_slots).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                return self.openai_error_response(
                    503,
                    "ai_federation provider concurrency limit reached",
                    "server_error",
                    None,
                    Some("provider_concurrency_exhausted"),
                );
            }
        };

        let mut attempts: u32 = 0;
        let mut last_ineligibility: Option<StreamIneligibility> = None;
        // A provider-specific refusal of the request's shapes or content, kept
        // separately from streaming ineligibility: it is a client-fixable 400
        // about the request, not a 501 about the provider's streaming shape.
        let mut last_client_rejection: Option<String> = None;
        let mut skipped_open_circuit = false;
        // A half-open probe RESERVED for a candidate that then turned out to be
        // ineligible. Released before moving on so one ineligible provider
        // cannot hold the circuit's single probe slot for a cooldown window;
        // whatever is still armed when this function returns is released by the
        // guard's own `Drop`.
        let mut half_open_probe_guard: Option<HalfOpenProbeGuard<'_>> = None;
        let mut selected: Option<(usize, CommittedStreamTarget, CircuitAdmission)> = None;

        for &provider_index in &matching_providers {
            if let Some(guard) = half_open_probe_guard.as_mut() {
                guard.release();
            }
            half_open_probe_guard = None;
            let Some(provider) = self.providers.get(provider_index) else {
                continue;
            };
            // RESERVE the admission (`admit`, not `may_admit`): a half-open
            // circuit grants exactly ONE probe, and only a compare-and-swap
            // reservation can keep concurrent streams from all probing at once.
            // The reservation is held until the committed stream resolves.
            let admission = provider
                .circuit
                .as_ref()
                .map(|circuit| circuit.admit())
                .unwrap_or(CircuitAdmission::Closed);
            if let (Some(circuit), CircuitAdmission::HalfOpenProbe) =
                (provider.circuit.as_ref(), admission)
            {
                half_open_probe_guard = Some(HalfOpenProbeGuard::new(circuit));
            }
            // A provider whose circuit is open is skipped exactly like the
            // buffered path; with fallback disabled the first such provider is
            // terminal.
            if admission == CircuitAdmission::Open {
                skipped_open_circuit = true;
                super::prometheus_metrics::global_registry().record_ai_federation_open_skip();
                record_circuit_open_skip(ctx, &provider.name);
                if !self.fallback_enabled {
                    return self.openai_error_response(
                        503,
                        "The selected AI provider circuit is open and fallback is disabled",
                        "server_error",
                        None,
                        Some("provider_circuit_open"),
                    );
                }
                continue;
            }

            let resolved_model = Self::resolve_model(provider, model);
            if provider_embeds_model_in_url(provider.provider_type)
                && !is_valid_url_model_component(&resolved_model)
            {
                // Same rule as the buffered path: never fall through to another
                // provider with an attacker-shaped URL path component.
                return self.openai_error_response(
                    400,
                    "Invalid 'model' field: must contain only alphanumeric characters, dot, hyphen, underscore, or colon",
                    "invalid_request_error",
                    Some("model"),
                    Some("invalid_model"),
                );
            }

            let target = match stream_target_for(provider, &resolved_model) {
                Ok(target) => target,
                Err(reason) => {
                    last_ineligibility = Some(reason);
                    attempts = attempts.saturating_add(1);
                    if self.fallback_enabled {
                        continue;
                    }
                    break;
                }
            };
            attempts = attempts.saturating_add(1);

            if let Err(message) = request_admission.for_provider(provider) {
                last_client_rejection = Some(message.to_string());
                if self.fallback_enabled {
                    continue;
                }
                break;
            }

            // Applied to a provider that could otherwise stream, so a provider
            // that cannot stream at all still reports its own 501. Same rule
            // and same fallback semantics as the buffered path: a provider that
            // cannot serve this content declines and the next matching provider
            // is considered, so a mixed list can still serve an image from a
            // later `translate` provider.
            if let Err(message) =
                validate_multimodal_policy(provider, openai_body, &multimodal_usage)
            {
                warn_sampled!(
                    provider = %provider.name,
                    provider_type = %provider.provider_type.as_str(),
                    multimodal_mode = %provider.multimodal_mode.as_str(),
                    non_text_parts = multimodal_usage.non_text_parts,
                    "ai_federation: provider cannot stream this multimodal request, trying fallback"
                );
                last_client_rejection = Some(message);
                if self.fallback_enabled {
                    continue;
                }
                break;
            }

            selected = Some((provider_index, target, admission));
            break;
        }

        let Some((provider_index, target, admission)) = selected else {
            // No provider was committed. The permit and any reserved half-open
            // probe are released by their own drops on the way out.
            ctx.metadata
                .insert(META_STREAM_ATTEMPTS.to_string(), attempts.to_string());
            // Another provider's refusal is not the answer while a provider
            // that could take the stream is only unavailable. Every provider
            // was skipped or refused here, and one that refused does so again.
            if skipped_open_circuit
                && (last_client_rejection.is_some() || last_ineligibility.is_some())
                && matching_providers
                    .iter()
                    .filter_map(|index| self.providers.get(*index))
                    .any(accepts_request)
            {
                last_client_rejection = None;
                last_ineligibility = None;
            }
            // A content policy the caller can act on outranks a provider-shape
            // 501, exactly as the buffered path prefers its client rejection.
            if let Some(message) = last_client_rejection {
                return self.openai_error_response(
                    400,
                    &message,
                    "invalid_request_error",
                    None,
                    Some("provider_translation_failed"),
                );
            }
            if let Some(reason) = last_ineligibility {
                return self.openai_error_response(
                    501,
                    reason.message(),
                    "invalid_request_error",
                    Some("stream"),
                    Some(reason.code()),
                );
            }
            if skipped_open_circuit {
                return self.openai_error_response(
                    503,
                    "All matching AI providers that accept this request have an open circuit",
                    "server_error",
                    None,
                    Some("provider_circuit_open"),
                );
            }
            return self.openai_error_response(
                502,
                "No matching AI provider could be committed for streaming",
                "server_error",
                None,
                Some("provider_error"),
            );
        };
        let Some(provider) = self.providers.get(provider_index) else {
            return self.openai_error_response(
                500,
                "The selected AI provider could not be committed for streaming",
                "api_error",
                None,
                Some("provider_policy_violation"),
            );
        };
        record_circuit_admission(ctx, provider, admission);

        {
            // --- COMMIT. Nothing below may fail over to another provider. ---
            let committed_query = if target.endpoint_owns_query {
                // The endpoint carries its own query and it is already folded
                // into the absolute override path; commit an EMPTY appendable
                // query so no later rule can add a second `?` or a
                // normal-backend secret.
                String::new()
            } else {
                crate::proxy::effective_backend_query_string(ctx).into_owned()
            };

            ctx.route_override_backend_scheme = Some(target.scheme);
            ctx.route_override_backend_host = Some(target.host.clone());
            ctx.route_override_backend_port = Some(target.port);
            ctx.route_override_path = Some(target.path.clone());
            ctx.route_override_path_is_absolute = true;
            ctx.route_override_authority = Some(target.authority.clone());
            // A direct provider endpoint, never an upstream/load-balancer
            // identity: a load balancer must not pick the dial target while this
            // provider's credential is installed (`GHSA-xhp5-hqj8-3mwg`).
            ctx.route_override_upstream_id = None;
            // Host TEXT equality is not destination equality: revoke any
            // inherited `Proxy.dns_override` explicitly.
            ctx.route_override_dns_policy = super::RouteOverrideDnsPolicy::ClearInherited;
            ctx.route_override_resolved_tls = if target.scheme == BackendScheme::Https {
                Some(Arc::new(BackendTlsConfig::default_verify()))
            } else {
                // Plaintext provider: no committed TLS configuration at all,
                // pinned so the witness cannot be satisfied by a later plugin
                // ADDING one.
                None
            };
            // The DISPATCH BUDGETS come from the selected provider, never from
            // the placeholder proxy the router happened to match. Without this
            // the stream inherits `Proxy.backend_read_timeout_ms` (30s by
            // default), which silently caps every long generation, and the
            // operator's own `connect_timeout_seconds` / `read_timeout_seconds`
            // are never applied to the destination they were configured for.
            ctx.route_override_backend_connect_timeout_ms =
                Some(duration_as_millis_u64(provider.connect_timeout));
            ctx.route_override_backend_read_timeout_ms =
                Some(self.streaming_read_timeout_ms(provider));

            apply_stream_boundary_headers(provider, &target.authority, headers);

            let committed_tls = ctx.route_override_resolved_tls.clone();
            let lifecycle: Arc<dyn std::any::Any + Send + Sync> = Arc::new(
                FederationStreamLifecycle::new(FederationStreamReservation {
                    _permit: permit,
                    circuit: provider.circuit.clone(),
                    admission,
                    provider_name: Arc::from(provider.name.as_str()),
                }),
            );
            // The circuit reservation now belongs to the lifecycle, which
            // releases or scores it exactly once. Disarm the pre-commit
            // cancellation guard so it cannot double-release the probe slot.
            if let Some(guard) = half_open_probe_guard.as_mut() {
                guard.resolve();
            }
            ctx.ai_stream_router_claim = Some(Box::new(mint_external_provider_claim(
                ExternalProviderClaimParts {
                    owner: self.stream_owner_id,
                    provider_index,
                    model: model.to_string(),
                    scheme: target.scheme,
                    host: target.host,
                    port: target.port,
                    path: target.path,
                    authority: target.authority,
                    resolved_tls: committed_tls,
                    committed_query,
                    committed_connect_timeout_ms: ctx.route_override_backend_connect_timeout_ms,
                    committed_read_timeout_ms: ctx.route_override_backend_read_timeout_ms,
                    lifecycle: Some(lifecycle),
                },
            )));

            // Metadata is observability / cross-plugin coordination ONLY. No
            // enforcement point below reads any of it back.
            ctx.metadata
                .insert(META_STREAM_CLAIMED.to_string(), "true".to_string());
            ctx.metadata
                .insert(META_STREAMING_SHARED.to_string(), "true".to_string());
            ctx.metadata
                .insert("ai_federation_provider".to_string(), provider.name.clone());
            ctx.metadata.insert(
                META_STREAM_PROVIDER_TYPE.to_string(),
                provider.provider_type.as_str().to_string(),
            );
            ctx.metadata
                .insert(META_STREAM_ATTEMPTS.to_string(), attempts.to_string());
            // The provider is a third party: proxy core must not append the
            // gateway-asserted `x-consumer-*` identity headers after the strip
            // above. The final header policy removes any a later rule adds back.
            ctx.metadata.insert(
                SUPPRESS_CONSUMER_IDENTITY_HEADERS_KEY.to_string(),
                "true".to_string(),
            );
            // The provider is committed here, so unlike the buffered path
            // (which waits for a successful call because it may still fail
            // over) this IS the point at which the drop can be attributed to
            // the serving provider.
            if provider.multimodal_mode == MultimodalMode::TextOnlyWithWarning
                && !multimodal_usage.is_empty()
            {
                warn_sampled!(
                    provider = %provider.name,
                    provider_type = %provider.provider_type.as_str(),
                    non_text_parts = multimodal_usage.non_text_parts,
                    "ai_federation: dropping non-text multimodal content from a claimed stream by explicit text_only_with_warning policy"
                );
                self.write_multimodal_text_only_metadata(ctx, provider, &multimodal_usage);
            }

            debug!(
                provider = %provider.name,
                provider_type = %provider.provider_type.as_str(),
                "ai_federation: committed streaming provider and rewrote route"
            );
            PluginResult::Continue
        }
    }

    /// Whole-exchange budget applied to a claimed stream's effective route.
    ///
    /// Defaults to the SELECTED PROVIDER's `read_timeout_seconds`, so the knob an
    /// operator already configured for that provider governs its streams too.
    /// `streaming.read_timeout_seconds` overrides it for streams only, and `0`
    /// there means "no gateway-imposed whole-exchange bound" for generations
    /// that legitimately run longer than any per-call budget.
    fn streaming_read_timeout_ms(&self, provider: &ResolvedProvider) -> u64 {
        match self.streaming.read_timeout_seconds {
            Some(seconds) => seconds.saturating_mul(1000),
            None => duration_as_millis_u64(provider.read_timeout),
        }
    }
}

/// Saturating `Duration` → milliseconds for a route-override budget.
///
/// Provider timeouts are already validated into a bounded range at config load,
/// so this only exists so the conversion can never panic on the request path.
fn duration_as_millis_u64(value: Duration) -> u64 {
    u64::try_from(value.as_millis()).unwrap_or(u64::MAX)
}

/// Representation fields the streaming relay must be able to DECIDE on, so they
/// survive the origin reduction and are re-authored by `after_proxy` instead.
fn is_stream_representation_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("content-encoding")
}

/// Media type the gateway authors for every relayed 2xx stream.
const STREAM_RESPONSE_CONTENT_TYPE: &str = "text/event-stream";
/// Cache directive the gateway authors for every relayed 2xx stream.
///
/// Deliberately just `no-cache`: adding `no-transform` here would contradict a
/// `Content-Encoding` that `compression` (4050) may already have committed for
/// this response, and honestly declaring that through
/// `may_add_response_cache_control_no_transform` would also require simulating
/// this hook's output for the pre-flight gate. The relayed representation is an
/// unbounded event stream, which the gateway never buffers or re-encodes.
const STREAM_RESPONSE_CACHE_CONTROL: &str = "no-cache";

/// Reduce a third-party provider's response header map to the bounded set the
/// buffered federation path already publishes, plus the representation fields
/// the relay itself decides on.
///
/// Closed by construction: anything not explicitly allowed is dropped, so a
/// provider cannot introduce `Set-Cookie` on the gateway's origin, a `Location`
/// redirect, an auth challenge, a validator/digest describing bytes the SSE
/// guard is about to replace, `Alt-Svc`/`Link` steering, or unbounded custom
/// metadata. Values are length-capped, control characters are refused, and names
/// are normalized to lower case so two case variants cannot both survive as an
/// ambiguous duplicate.
///
/// Never logs a header name or value.
fn reduce_provider_stream_response_headers(headers: &mut HashMap<String, String>) {
    // Deterministic order so a count cap can never depend on `HashMap`
    // iteration order.
    let mut candidates: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .filter(|(name, value)| is_relayable_provider_response_header(name, value))
        .collect();
    candidates.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));

    headers.clear();
    for (name, value) in candidates {
        let representation = is_stream_representation_header(&name);
        if !representation && headers.len() >= MAX_FORWARDED_PROVIDER_HEADERS {
            continue;
        }
        // Singular protocol/correlation metadata: keep the first value in the
        // deterministic order above rather than folding case variants into an
        // ambiguous list.
        headers.entry(name).or_insert(value);
    }
}

/// Whether one lower-cased provider response field may survive the reduction.
fn is_relayable_provider_response_header(name: &str, value: &str) -> bool {
    if !is_safe_provider_response_header(name) && !is_stream_representation_header(name) {
        return false;
    }
    if value.len() > MAX_FORWARDED_PROVIDER_HEADER_VALUE_BYTES {
        return false;
    }
    // A control character in a relayed field is never legitimate here and is the
    // shape header-splitting attempts take.
    !value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

/// Author the representation of a relayed 2xx event stream.
///
/// The provider's own framing metadata cannot describe the bytes the SSE guard
/// releases, so the media type is canonical, `Content-Length` is removed (the
/// relayed body is unbounded), and the SSE `no-cache` contract is stated by the
/// gateway so an intermediary cannot serve a stale generation.
fn stamp_stream_response_representation(headers: &mut HashMap<String, String>) {
    remove_header_ci(headers, "content-length");
    remove_header_ci(headers, "content-encoding");
    remove_header_ci(headers, "content-type");
    headers.insert(
        "content-type".to_string(),
        STREAM_RESPONSE_CONTENT_TYPE.to_string(),
    );
    remove_header_ci(headers, "cache-control");
    headers.insert(
        "cache-control".to_string(),
        STREAM_RESPONSE_CACHE_CONTROL.to_string(),
    );
}

// ---------------------------------------------------------------------------
// Plugin trait implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl Plugin for AiFederation {
    fn name(&self) -> &str {
        "ai_federation"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    // The short-circuit is the federated provider's response (or a
    // provider-failure envelope standing in for it), not a gateway policy
    // rejection.
    fn rejects_with_origin_response(&self) -> bool {
        true
    }

    fn priority(&self) -> u16 {
        super::priority::AI_FEDERATION
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::BEFORE_PROXY
            | crate::plugins::PluginHooks::AFTER_PROXY
            | crate::plugins::PluginHooks::ON_RESPONSE_STREAM_TERMINATED
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        super::HTTP_ONLY_PROTOCOLS
    }

    fn requires_request_body_buffering(&self) -> bool {
        true
    }

    /// Keep the body-finalization boundary ahead of backend dispatch. Provider
    /// I/O itself runs in `dispatch_finalized_request_egress`, after the entire
    /// final request-body hook pass, so an operator priority override cannot
    /// move it ahead of WAF/OpenAPI/body/size policy (GHSA-4vr5-4wm3-x5xv).
    fn requires_final_request_body_before_backend_dispatch(&self) -> bool {
        true
    }

    fn dispatches_finalized_request_egress(&self) -> bool {
        true
    }

    /// A claimed stream decides on the exact backend-visible representation in
    /// `on_final_request_body_with_context` and can REFUSE it (destination drift,
    /// ambiguous duplicate JSON members, a model that no longer satisfies the
    /// routed policy, a request that no longer asks for a stream). That promise
    /// is only real if nothing egressed the body earlier, so composition
    /// admission must refuse a chain in which a plugin still declares
    /// `egresses_request_body_before_finalization()`.
    ///
    /// Deliberately conditional rather than the unconditional `true` the source
    /// scan in `plugin_cache_tests` inventories: with `streaming` absent this
    /// plugin has no rejecting final request-body hook at all. The value is
    /// authoritative at candidate admission too, because `ai_federation` is fully
    /// constructed there (`SECURITY_COMPOSITION_PLUGIN_NAMES`) rather than
    /// admitted through a static capability view.
    fn enforces_finalized_request_policy(&self) -> bool {
        self.streaming.enabled
    }

    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        if ctx.method != "POST" {
            return false;
        }
        // Once THIS instance owns a streaming claim, its final model and
        // destination policy must run with a RequestContext even if a later
        // header transform temporarily relabels the body as non-JSON. The final
        // backend-header policy restores the provider's JSON contract, so a
        // mutable `Content-Type` must not be able to suppress the claim owner's
        // revalidation.
        if self.owned_stream_claim(ctx).is_some() {
            return true;
        }
        let Some(content_type) = ctx.headers.get("content-type") else {
            return false;
        };
        is_json_content_type(content_type)
    }

    /// The streaming claim is decided from the CLIENT representation, which the
    /// proxy only publishes into `ctx.metadata["request_body"]` when a plugin
    /// asks for the pre-`before_proxy` buffer.
    fn requires_request_body_before_before_proxy(&self) -> bool {
        self.streaming.enabled
    }

    fn modifies_request_headers(&self) -> bool {
        // A claimed stream strips client credentials and installs the provider
        // credential, `Host`, `Accept`, and `Accept-Encoding`.
        self.streaming.enabled
    }

    fn modifies_request_destination(&self) -> bool {
        // A claimed stream replaces the backend scheme/host/port, authority,
        // path, and dispatch budgets with the committed provider destination.
        self.streaming.enabled
    }

    fn modifies_request_body(&self) -> bool {
        // A claimed stream rewrites the provider-visible top-level `model` to
        // the resolved generation the claim froze (`model_mapping` /
        // `default_model`).
        self.streaming.enabled
    }

    fn needs_final_request_body_context(&self) -> bool {
        // The final revalidation consumes the private claim, so the H1/H2
        // dispatch path must supply the request context to that hook.
        self.streaming.enabled
    }

    fn requires_response_stream_hooks(&self) -> bool {
        self.streaming.enabled
    }

    fn forces_reqwest_dispatch(&self, ctx: &RequestContext) -> bool {
        // Only for requests THIS instance claimed, so the SSE contract guard is
        // guaranteed to be wired. Everything else stays on the fast path.
        self.streaming.enabled && self.owned_stream_claim(ctx).is_some()
    }

    /// Provider selection can reserve concurrency/circuit admission and writes
    /// the committed third-party destination. When backend-path policy is
    /// active, that work must not happen until the effective path is authorized
    /// (GHSA-4vr5-4wm3-x5xv). The ordinary ordering is unchanged on proxies
    /// without such a policy.
    fn defer_before_proxy_until_backend_path_resolved(&self) -> bool {
        self.streaming.enabled
    }

    /// Claim a streaming Chat Completions request and commit exactly one
    /// provider before any downstream-visible byte exists (issue #3298).
    ///
    /// This is the ONLY federation phase that may choose between providers for a
    /// stream. It runs before dispatch, so a pre-commit failure is invisible to
    /// the client and safe to fail over; after it returns, the provider is fixed
    /// for the life of the response.
    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        if !self.streaming.enabled || ctx.method != "POST" {
            return PluginResult::Continue;
        }
        // First claim wins, across BOTH plugin types. `ai_stream_router` claims
        // at priority 2984 and this hook runs at 4060, so a router-claimed
        // request is already bound to a provider and must not be re-routed
        // (`GHSA-xhp5-hqj8-3mwg`). A second `ai_federation` instance yields for
        // the same reason.
        if ctx.ai_stream_router_claim.is_some() {
            return PluginResult::Continue;
        }
        // Intentional router pass-through: the operator disabled fail-closed
        // missing/unmatched-model behavior there, so the request is genuinely
        // unclaimed and this plugin may still decide it.
        let content_type = headers
            .get("content-type")
            .map(String::as_str)
            .unwrap_or("");
        if !is_json_content_type(content_type) {
            return PluginResult::Continue;
        }
        // Only a UTF-8 JSON client body can carry an OpenAI streaming request.
        // A missing/non-UTF-8 body is not claimable here; the buffered egress
        // hook still applies its own fail-closed policy to it.
        let Some(body_str) = ctx.metadata.get("request_body") else {
            return PluginResult::Continue;
        };
        let Ok(openai_body) = serde_json::from_str::<Value>(body_str) else {
            return PluginResult::Continue;
        };
        // Non-streaming requests keep the existing buffered behavior verbatim.
        if !request_wants_streaming(&openai_body) {
            return PluginResult::Continue;
        }

        let model = match openai_body.get("model") {
            Some(Value::String(model)) if !model.is_empty() => model.clone(),
            _ => {
                if self.fail_on_missing_model {
                    return self.openai_error_response(
                        400,
                        "Missing or invalid 'model' field: expected a non-empty string",
                        "invalid_request_error",
                        Some("model"),
                        Some("missing_model"),
                    );
                }
                return PluginResult::Continue;
            }
        };
        if !is_valid_model_identifier(&model) {
            return self.openai_error_response(
                400,
                "Invalid 'model' field: use a bounded provider model identifier without URL query, fragment, userinfo, traversal, whitespace, or control characters",
                "invalid_request_error",
                Some("model"),
                Some("invalid_model"),
            );
        }

        self.claim_streaming_request(ctx, headers, &openai_body, &model)
    }

    /// Rewrite the provider-visible generation to the model the claim resolved
    /// (issue #3298).
    ///
    /// `model_mapping` / `default_model` mean the model the CLIENT named is
    /// frequently not the model the PROVIDER must be asked for, and the buffered
    /// path applies that resolution when it builds its own provider request. The
    /// streaming path forwards the client's body, so without this hook a
    /// configured mapping produces a body whose `model` can never satisfy the
    /// final revalidation — every such request would fail closed.
    ///
    /// Owner-scoped: a losing `ai_federation` instance, an `ai_stream_router`
    /// claim, and an unclaimed request all return `None` so no plugin rewrites
    /// another owner's provider body.
    async fn transform_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        _content_type: Option<&str>,
        _request_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        // Read every decision out of the PRIVATE claim, never metadata: which
        // instance owns the request, and the exact model that selected the
        // provider.
        let (provider_index, committed_model) = {
            let (claim, _) = self.owned_stream_claim(ctx)?;
            (claim.provider_index(), claim.model().to_string())
        };
        // A duplicate top-level member makes the provider-visible generation
        // parser-dependent. Re-serializing here would silently COLLAPSE the
        // duplicate and hand the provider an unambiguous body the gateway never
        // proved, so leave the bytes exactly as they are: the final-body hook
        // screens the same bytes with the shared scanner and fails closed.
        if ctx.json_scan_memo.ambiguity(body).is_some() {
            return None;
        }
        let provider = self.providers.get(provider_index)?;
        let resolved_model = Self::resolve_model(provider, &committed_model);

        let mut value: Value = serde_json::from_slice(body).ok()?;
        // `text_only_with_warning` promises the provider never sees the
        // non-text parts. The buffered path keeps that promise while building
        // its own provider request; this path forwards the CLIENT's body, so
        // the reduction has to happen here (GHSA-h5r4-qw2q-f277). The
        // final-body hook re-checks the result, so a transform running after
        // this one cannot put the content back.
        let strip_non_text = provider.multimodal_mode == MultimodalMode::TextOnlyWithWarning
            && !analyze_multimodal_usage(&value).is_empty();
        let generation_matches =
            value.get("model").and_then(Value::as_str) == Some(resolved_model.as_str());
        // Only rewrite when the provider-visible body actually differs, so the
        // ordinary case costs no serialization at all.
        if generation_matches && !strip_non_text {
            return None;
        }
        if strip_non_text {
            value = text_only_openai_body(&value);
        }
        let object = value.as_object_mut()?;
        object.insert("model".to_string(), Value::String(resolved_model));
        // `stream: true` is the reason this request was claimed; the response
        // pipeline is already shaped for an event stream, so it is re-asserted
        // rather than merely preserved.
        object.insert("stream".to_string(), Value::Bool(true));
        // Bounded serialization: an oversized rewrite is refused during
        // construction rather than allocated and then rejected.
        serialize_json_bounded(&value, MAX_TRANSLATED_REQUEST_BYTES).ok()
    }

    fn enforces_final_backend_header_policy(&self) -> bool {
        self.streaming.enabled
    }

    /// Re-assert the provider credential boundary over the FINAL backend-visible
    /// header map (`GHSA-xhp5-hqj8-3mwg`).
    ///
    /// `before_proxy` already applied it, but a later generic header rule, a
    /// deferred routing pass, or a `pre_proxy` backend overlay can add,
    /// overwrite, or rename the credential afterwards. The gateway calls this
    /// wherever the outbound map is complete, so the last word is this policy.
    fn enforce_final_backend_header_policy(
        &self,
        ctx: &RequestContext,
        headers: &mut HashMap<String, String>,
    ) {
        let Some((claim, provider)) = self.owned_stream_claim(ctx) else {
            return;
        };
        apply_stream_boundary_headers(provider, claim.authority(), headers);
    }

    /// Revalidate the FINAL provider-visible body and route against the policy
    /// that selected the provider (`GHSA-xhp5-hqj8-3mwg`).
    ///
    /// Fail-closed with fixed-cardinality diagnostics: the offending model,
    /// header, or body bytes are never echoed or logged.
    async fn on_final_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        _headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        let (provider_index, destination_intact, committed_model) = {
            let Some((claim, _)) = self.owned_stream_claim(ctx) else {
                return PluginResult::Continue;
            };
            (
                claim.provider_index(),
                claim.destination_intact(ctx),
                claim.model().to_string(),
            )
        };

        // The credential installed at the boundary is only safe if it still goes
        // to the destination that claimed it: same visible endpoint, no upstream
        // identity, byte-identical backend TLS, provider-DNS decision intact,
        // and the committed connect / whole-exchange budgets unchanged.
        // The backend-visible QUERY needs no check here — it is re-asserted from
        // the claim at `crate::proxy::effective_backend_query_string*`, the
        // single capture funnel every dispatcher and retry goes through.
        if !destination_intact {
            return self.reject_claimed_stream(
                ctx,
                500,
                "The routed AI provider destination changed after provider selection",
                "api_error",
                None,
                "provider_policy_violation",
            );
        }

        // A duplicate `model` member makes the provider-visible generation
        // parser-dependent (`serde_json` keeps the last occurrence, a first-wins
        // provider parser reads the other), so an equality check against either
        // proves nothing. Screen with the shared bounded scanner before parsing.
        if ctx.json_scan_memo.ambiguity(body).is_some() {
            return self.reject_claimed_stream(
                ctx,
                400,
                "The final AI provider request body has ambiguous duplicate JSON members",
                "invalid_request_error",
                Some("model"),
                "model_policy_violation",
            );
        }

        let Some(provider) = self.providers.get(provider_index) else {
            return self.reject_claimed_stream(
                ctx,
                500,
                "The routed AI provider could not be revalidated before dispatch",
                "api_error",
                None,
                "provider_policy_violation",
            );
        };
        let Ok(final_body) = serde_json::from_slice::<Value>(body) else {
            return self.reject_claimed_stream(
                ctx,
                400,
                "The final AI provider request body is not valid JSON after request transforms",
                "invalid_request_error",
                Some("model"),
                "model_policy_violation",
            );
        };
        if request_case_conflict(&final_body).is_some() {
            return self.reject_claimed_stream(
                ctx,
                400,
                "The final AI provider request body spells a member name in another letter case",
                "invalid_request_error",
                None,
                "model_policy_violation",
            );
        }
        let final_model = match final_body.get("model") {
            Some(Value::String(model)) if !model.is_empty() => model.clone(),
            _ => {
                return self.reject_claimed_stream(
                    ctx,
                    400,
                    "The final AI provider request body has no usable 'model' field",
                    "invalid_request_error",
                    Some("model"),
                    "model_policy_violation",
                );
            }
        };
        // The provider sees the RESOLVED model, which `model_mapping` /
        // `default_model` may rename and which this plugin's own request
        // transform installs; compare against the resolution of the committed
        // client model rather than the client model itself, then re-check the
        // committed model against this provider's configured pattern policy.
        let expected_model = Self::resolve_model(provider, &committed_model);
        if final_model != expected_model || !provider_matches_model(provider, &committed_model) {
            return self.reject_claimed_stream(
                ctx,
                400,
                "The final AI provider request model does not match the routed model policy",
                "invalid_request_error",
                Some("model"),
                "model_policy_violation",
            );
        }
        // A streaming claim is only committed for a request that asked for one;
        // a later transform must not be able to turn it into a buffered call the
        // response pipeline is no longer shaped for.
        if !request_wants_streaming(&final_body) {
            return self.reject_claimed_stream(
                ctx,
                400,
                "The final AI provider request no longer requests a streamed response",
                "invalid_request_error",
                Some("stream"),
                "model_policy_violation",
            );
        }
        // The multimodal policy that admitted this provider must still hold
        // over the FINAL provider-visible body: a later transform could put
        // non-text content back, and for `text_only_with_warning` this is also
        // the proof that the reduction actually happened
        // (GHSA-h5r4-qw2q-f277).
        let final_usage = analyze_multimodal_usage(&final_body);
        if !final_usage.is_empty() {
            let allowed = stream_multimodal_content_allowed(provider, &final_body);
            if !allowed {
                return self.reject_claimed_stream(
                    ctx,
                    400,
                    "The final AI provider request body carries non-text content the routed provider's multimodal policy forbids",
                    "invalid_request_error",
                    None,
                    "multimodal_policy_violation",
                );
            }
        }

        PluginResult::Continue
    }

    fn enforces_origin_response_header_policy(&self, ctx: &RequestContext) -> bool {
        // Only for a stream THIS instance routed to a third-party provider.
        self.streaming.enabled && self.owned_stream_claim(ctx).is_some()
    }

    /// Bound what the third-party provider contributed to the client-visible
    /// header map.
    ///
    /// The buffered path never exposes provider headers wholesale: it rebuilds
    /// its response from [`safe_provider_response_headers`]. The streaming path
    /// relays the provider's own response, so the same reduction has to happen
    /// here or a provider could set `Set-Cookie` on the gateway's origin, send a
    /// `Location` redirect, mount an auth challenge, or attach content-bound
    /// validators/digests describing bytes the guard is about to rewrite.
    ///
    /// Runs BEFORE the `after_proxy` chain, so gateway decorations added later
    /// (CORS, tracing, correlation, rate-limit headers, `security_headers`) are
    /// untouched by design. Representation fields (`content-type`,
    /// `content-length`, `content-encoding`) deliberately survive this pass:
    /// this plugin's own `after_proxy` still has to decide on them, and it is
    /// what finally strips and re-authors them.
    fn enforce_origin_response_header_policy(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) {
        reduce_provider_stream_response_headers(response_headers);
    }

    /// Response-header handling for a claimed stream.
    ///
    /// Runs before any body byte is released, so this is the LAST point a
    /// claimed stream can still fail with a real status. Stages the circuit
    /// outcome for a non-2xx without releasing capacity (the error body may
    /// still be streaming), refuses a content-coded or non-event-stream 2xx,
    /// and re-authors the representation fields an SSE relay owns.
    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        if self.owned_stream_claim(ctx).is_none() {
            return PluginResult::Continue;
        }

        ctx.metadata.insert(
            "ai_federation_status".to_string(),
            response_status.to_string(),
        );

        // A response proxy core authored for a provider TRANSPORT failure (the
        // dispatch timed out, was reset, or was refused before any provider
        // header arrived) is a provider fault whatever status it maps to — the
        // default 504 for a read/connect timeout is not in the default
        // fallback status set, so scoring it by status alone recorded a dead
        // provider as healthy and a timed-out half-open probe could even close
        // the circuit. The class comes from trusted dispatch provenance, never
        // metadata. Gateway-local refusals and client disconnects
        // (`client_side_no_backend_signal`) stay neutral.
        if let Some(class) = ctx.last_backend_dispatch_error_class() {
            // No provider header arrived, so this is not a committed provider
            // outcome. Same marker discipline as the buffered path's
            // `ProviderCallFailureKind`: a request that never reached the wire
            // stays retry-safe, while one the provider may have executed is
            // marked completed so `request_deduplication` cannot re-run it under
            // the same idempotency key (issue #7125).
            if ctx.backend_dispatch_state() == super::BackendDispatchState::AmbiguousFailure {
                mark_external_operation_completed(ctx);
            }
            // Mirrors proxy core's own pre-header decision exactly. A route
            // deadline that expired while the provider held the attempt is
            // charged to the backend (`RouteDeadlineExpiry::charged_to_backend`)
            // and recorded as `read_write_timeout`, so it scores here too; one
            // that expired before any backend held the request is recorded as
            // the health-neutral `dispatch_policy_rejected`, which
            // `client_side_no_backend_signal` already leaves unscored.
            if !crate::proxy::backend_dispatch::client_side_no_backend_signal(Some(class)) {
                self.stage_owned_stream(ctx, StreamOutcome::Failed);
            }
            // A gateway-local refusal (policy, connection limit, trust, buffer
            // capacity) or a client disconnect produced this response without
            // any provider verdict: stage nothing, so the claim resolves as a
            // neutral release instead of being scored by its synthetic status.
            return PluginResult::Continue;
        }

        // The provider produced response headers, so the billable operation has
        // a committed outcome. Same marker discipline as the buffered path.
        mark_external_operation_completed(ctx);

        if !(200..300).contains(&response_status) {
            // Same circuit rule as the buffered path: a configured fallback
            // status and a redirect are provider faults, and every OTHER
            // non-2xx (an ordinary 400/401/404 the provider chose to return) is
            // a provider that answered correctly. Penalising those would open a
            // healthy circuit on client errors.
            //
            // Stage only — do not resolve yet. `max_concurrent_requests` bounds
            // the whole provider response, so the owned permit stays held while
            // a slow non-2xx error body streams. Body termination /
            // `on_response_stream_terminated` / Drop apply the staged verdict
            // exactly once (including a client disconnect after these headers).
            let outcome = if self.status_is_provider_failure(response_status) {
                StreamOutcome::Failed
            } else {
                StreamOutcome::Succeeded
            };
            self.stage_owned_stream(ctx, outcome);
            // A provider error envelope reaches the client with its real status.
            // This is still PRE-commit for the body, so no stream was spliced
            // and none is owed.
            return PluginResult::Continue;
        }

        let content_encoding_present = response_headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-encoding")
                && !value.trim().is_empty()
                && !value.trim().eq_ignore_ascii_case("identity")
        });
        if content_encoding_present {
            // The boundary asked for `identity`. A content-coded stream cannot
            // be contract-checked incrementally here, and silently relaying it
            // would hand the client bytes the guard never validated.
            return self.reject_claimed_stream(
                ctx,
                502,
                STREAM_REASON_UNSUPPORTED_ENCODING,
                "upstream_error",
                None,
                "unsupported_content_encoding",
            );
        }
        let content_type_is_event_stream = response_headers
            .get("content-type")
            .is_some_and(|value| is_event_stream_content_type(value));
        if !content_type_is_event_stream {
            return self.reject_claimed_stream(
                ctx,
                502,
                STREAM_REASON_UNSUPPORTED_MEDIA,
                "upstream_error",
                None,
                "unsupported_content_type",
            );
        }
        // The relayed representation is gateway-owned from here: an event stream
        // is unbounded (a provider framing length is never correct for it), and
        // the canonical media type plus the SSE no-cache contract are authored
        // rather than inherited.
        stamp_stream_response_representation(response_headers);
        PluginResult::Continue
    }

    /// Install the bounded SSE contract guard over a claimed provider stream.
    fn response_stream_inspector(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        content_type: Option<&str>,
    ) -> Option<Box<dyn ResponseStreamInspector>> {
        if !self.streaming.enabled {
            return None;
        }
        // Ownership from the private claim, never from metadata: a second
        // instance must not install a guard over another instance's stream.
        self.owned_stream_claim(ctx)?;
        if !(200..300).contains(&response_status) {
            return None;
        }
        // The inspector carries the SAME reservation the claim holds, so the
        // body outcome — not the response headers — is what finally scores a 2xx.
        let lifecycle = self.owned_stream_lifecycle(ctx);
        match content_type {
            Some(value) if is_event_stream_content_type(value) => Some(Box::new(
                FederationSseGuard::new(self.streaming.max_event_bytes, lifecycle),
            )),
            // `after_proxy` already refuses this shape with a real status; this
            // arm is the fail-closed backstop for a dispatch path that reaches
            // the body without it, where truncation is the only answer left.
            _ => Some(Box::new(FederationImmediateStreamError::new(
                STREAM_REASON_UNSUPPORTED_MEDIA,
                lifecycle,
            ))),
        }
    }

    /// Fold the streamed provider outcome into the transaction record.
    ///
    /// A 2xx SSE body is ordinarily already resolved by the inspector; a
    /// non-2xx envelope was only staged at headers and resolves here (or on
    /// Drop) so capacity covers the whole error body. This hook also covers a
    /// body that ended without any inspector verdict.
    async fn on_response_stream_terminated(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        outcome: &crate::proxy::deferred_log::BodyOutcome,
    ) {
        let Some(lifecycle) = self.owned_stream_lifecycle(ctx) else {
            return;
        };
        if body_outcome_is_provider_fault(outcome) {
            // The provider's body died on a transport fault (read timeout,
            // reset, protocol error) that the inspector never saw: its driver
            // exits on the error without calling `on_end`, so the truncation
            // check cannot score it. A streaming provider that stalls or resets
            // mid-generation must trip its circuit like the buffered path's
            // body-read failure does. Exact-once: a prior inspector verdict
            // (e.g. a proven `[DONE]` completion) makes this a no-op.
            lifecycle.resolve_provider_fault();
        } else {
            // Prefer a staged non-2xx provider verdict; otherwise release
            // without scoring (client gone, unresolved 2xx cut by a gateway
            // policy, shutdown). Exact-once: a prior inspector resolve makes
            // this a no-op.
            lifecycle.resolve(StreamOutcome::Released);
        }
        if let Some(outcome) = lifecycle.outcome() {
            ctx.metadata.insert(
                META_STREAM_OUTCOME.to_string(),
                outcome.as_str().to_string(),
            );
        }
    }

    fn warmup_hostnames(&self) -> Vec<String> {
        let mut hostnames = Vec::new();
        for provider in &self.providers {
            // Use a representative model name for URL building
            let model = provider.default_model.as_deref().unwrap_or("placeholder");
            let url = build_provider_url(provider, model);
            if let Ok(parsed) = Url::parse(&url)
                && let Some(host) = normalized_url_hostname(&parsed)
            {
                hostnames.push(host);
            }
        }
        hostnames
    }

    async fn dispatch_finalized_request_egress(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
        _backend_header_overlay: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Coordinate with `ai_stream_router` (priority 2984, runs first). When it
        // claims a streaming request, or explicitly passes one through because
        // the operator disabled fail-closed missing/unmatched-model behavior,
        // `ai_federation` must not re-inspect or reject that same `stream:true`
        // request.
        //
        // A successful claim is read from the PRIVATE typed claim, never from
        // the public `ai_stream_router_claimed` metadata key: that key is
        // observability/backward coordination only and a later plugin can
        // delete or rewrite it, which would make this federation path
        // re-inspect and re-dispatch a request already bound to a third-party
        // provider (`GHSA-xhp5-hqj8-3mwg`). Intentional pass-through is a
        // genuinely UNCLAIMED request, so it still coordinates via metadata.
        if ctx.has_ai_stream_router_claim()
            || ctx
                .metadata
                .get("ai_stream_router_pass_through")
                .map(String::as_str)
                == Some("true")
        {
            return PluginResult::Continue;
        }

        // Only handle POST requests with JSON content-type
        if ctx.method != "POST" {
            return PluginResult::Continue;
        }
        let content_type = headers
            .get("content-type")
            .map(|s| s.as_str())
            .unwrap_or("");
        if !is_json_content_type(content_type) {
            return PluginResult::Continue;
        }

        // `request_deduplication` may already own an in-flight key because its
        // before-proxy hook runs earlier. Until provider I/O commits, every
        // federation rejection is safe to retry and must release that ownership
        // from the final committed-response hook. A committed or ambiguous
        // provider call replaces this marker with the non-replayable external
        // operation marker below.
        ctx.metadata.insert(
            RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY.to_string(),
            "true".to_string(),
        );

        // Provider dispatch happens only after the complete final-body hook pass
        // so decompression, request transforms, and every final request policy
        // inspect and accept the same representation that leaves the gateway.
        // Keeping this out of `on_final_request_body_with_context` is
        // load-bearing: `priority_override` may reorder that hook pass, while
        // the finalized-egress phase is an unconditional later boundary.
        let body_str = match std::str::from_utf8(body) {
            Ok(value) if !value.is_empty() => value,
            _ => {
                if self.fail_on_missing_model {
                    debug!("ai_federation: rejecting JSON POST without a final UTF-8 request body");
                    return self.openai_error_response(
                        400,
                        "Request body is required and must be UTF-8 JSON for ai_federation model routing",
                        "invalid_request_error",
                        None,
                        Some("missing_request_body"),
                    );
                }
                debug!(
                    "ai_federation: final body is empty or non-UTF-8, passing through by explicit opt-in"
                );
                ctx.metadata.remove(RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY);
                return PluginResult::Continue;
            }
        };

        let openai_body: Value = match serde_json::from_str(body_str) {
            Ok(v) => v,
            Err(e) => {
                if self.fail_on_missing_model {
                    debug!("ai_federation: rejecting request body that is not valid JSON: {e}");
                    return self.openai_error_response(
                        400,
                        "Request body is not valid JSON",
                        "invalid_request_error",
                        None,
                        Some("invalid_json"),
                    );
                }
                debug!(
                    "ai_federation: request body is not valid JSON, passing through by explicit opt-in: {e}"
                );
                ctx.metadata.remove(RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY);
                return PluginResult::Continue;
            }
        };

        // Extract model from the standard "model" field
        let model = match openai_body.get("model") {
            Some(Value::String(m)) => m.to_string(),
            Some(_) => {
                if self.fail_on_missing_model {
                    debug!("ai_federation: rejecting request with non-string 'model' field");
                    return self.openai_error_response(
                        400,
                        "Invalid 'model' field: expected a string",
                        "invalid_request_error",
                        Some("model"),
                        Some("invalid_model"),
                    );
                }
                debug!(
                    "ai_federation: request has non-string 'model' field, passing through by explicit opt-in"
                );
                ctx.metadata.remove(RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY);
                return PluginResult::Continue;
            }
            None => {
                if self.fail_on_missing_model {
                    debug!("ai_federation: rejecting request missing 'model' field");
                    return self.openai_error_response(
                        400,
                        "Missing required 'model' field",
                        "invalid_request_error",
                        Some("model"),
                        Some("missing_model"),
                    );
                }
                debug!(
                    "ai_federation: request missing 'model' field, passing through by explicit opt-in"
                );
                ctx.metadata.remove(RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY);
                return PluginResult::Continue;
            }
        };
        if !is_valid_model_identifier(&model) {
            return self.openai_error_response(
                400,
                "Invalid 'model' field: use a bounded provider model identifier without URL query, fragment, userinfo, traversal, whitespace, or control characters",
                "invalid_request_error",
                Some("model"),
                Some("invalid_model"),
            );
        }

        // Find matching providers. The shape check and the multimodal analysis
        // are pure and reused below; a provider that refuses the request's
        // shapes, or whose `multimodal_mode` refuses these content parts, draws
        // no weighted first-attempt share. The shape check also parses the
        // `tools` list, which every provider translation in the failover loop
        // reuses (issue #7125).
        let multimodal_usage = analyze_multimodal_usage(&openai_body);
        let request_admission = self.admit_request(&openai_body, &model);
        let matching_providers = self.find_providers_for_model(&model, |provider| {
            request_admission.for_provider(provider).is_ok()
                && validate_multimodal_policy(provider, &openai_body, &multimodal_usage).is_ok()
        });
        if matching_providers.is_empty() {
            if self.fail_on_no_matching_provider {
                debug!(
                    model = %model,
                    "ai_federation: rejecting request because no provider matches model"
                );
                let echoed_model = truncate_model_for_error(&model);
                return self.openai_error_response(
                    404,
                    &format!("No ai_federation provider is configured for model '{echoed_model}'"),
                    "invalid_request_error",
                    Some("model"),
                    Some("model_not_found"),
                );
            }
            debug!(
                model = %model,
                "ai_federation: no provider matches model, passing through by explicit opt-in"
            );
            ctx.metadata.remove(RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY);
            return PluginResult::Continue;
        }

        // A streaming request that reaches the BUFFERED egress phase was not
        // claimed by the streaming path: either `streaming.enabled` is false, or
        // the claim declined this request (no model, no matching provider, or a
        // non-JSON/non-UTF-8 client body under an explicit pass-through opt-in).
        // The terminate-and-respond path cannot serve it — forwarding
        // `stream: true` would either yield an SSE body that fails JSON
        // normalization (opaque 502) or silently degrade to one buffered object
        // for the translating providers — so fail closed with a diagnostic that
        // names the supported configuration (issue #3298).
        if request_wants_streaming(&openai_body) {
            debug!(
                model = %model,
                streaming_enabled = self.streaming.enabled,
                "ai_federation: rejecting streaming request on the buffered execution path"
            );
            let message = if self.streaming.enabled {
                "Streaming responses (\"stream\": true) were not committed to a provider by ai_federation for this request"
            } else {
                "Streaming responses (\"stream\": true) are disabled for ai_federation; enable the 'streaming' block to relay provider streams incrementally"
            };
            return self.openai_error_response(
                501,
                message,
                "invalid_request_error",
                Some("stream"),
                Some("streaming_not_supported"),
            );
        }

        if let Some(message) = request_admission.refusal(matching_providers.iter().copied()) {
            return self.openai_error_response(
                400,
                message,
                "invalid_request_error",
                None,
                Some("invalid_request"),
            );
        }

        let _request_permit = match self.request_slots.try_acquire() {
            Ok(permit) => permit,
            Err(_) => {
                return self.openai_error_response(
                    503,
                    "ai_federation provider concurrency limit reached",
                    "server_error",
                    None,
                    Some("provider_concurrency_exhausted"),
                );
            }
        };

        let mut last_client_rejection: Option<String> = None;
        let mut last_failure_result: Option<PluginResult> = None;
        let mut attempted_provider = false;
        let mut skipped_open_circuit = false;
        // Only a successful return below re-establishes retention eligibility.
        ctx.metadata
            .remove(PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY);

        for (idx, provider) in matching_providers.iter().enumerate() {
            let has_later_provider = matching_providers[idx + 1..].iter().any(|candidate| {
                candidate
                    .circuit
                    .as_ref()
                    .is_none_or(|circuit| circuit.may_admit())
            });
            let admission = provider
                .circuit
                .as_ref()
                .map(|circuit| circuit.admit())
                .unwrap_or(CircuitAdmission::Closed);
            let mut half_open_probe_guard = match (provider.circuit.as_ref(), admission) {
                (Some(circuit), CircuitAdmission::HalfOpenProbe) => {
                    Some(HalfOpenProbeGuard::new(circuit))
                }
                _ => None,
            };
            if admission == CircuitAdmission::Open {
                skipped_open_circuit = true;
                super::prometheus_metrics::global_registry().record_ai_federation_open_skip();
                record_circuit_open_skip(ctx, &provider.name);
                debug!(
                    provider = %provider.name,
                    "ai_federation: skipping provider with open circuit"
                );
                if !self.fallback_enabled {
                    return self.openai_error_response(
                        503,
                        "The selected AI provider circuit is open and fallback is disabled",
                        "server_error",
                        None,
                        Some("provider_circuit_open"),
                    );
                }
                continue;
            }
            let openai_tools = match request_admission.for_provider(provider) {
                Ok(tools) => tools,
                Err(message) => {
                    if let Some(guard) = half_open_probe_guard.as_mut() {
                        guard.release();
                    }
                    last_client_rejection = Some(message.to_string());
                    if self.fallback_enabled {
                        continue;
                    }
                    break;
                }
            };
            record_circuit_admission(ctx, provider, admission);
            let resolved_model = Self::resolve_model(provider, &model);

            // Defense against URL injection via the user-controlled `model`
            // field for providers that embed the resolved model directly in
            // the URL path (Gemini, Vertex AI, Bedrock). Without this, a
            // request with `"model": "gemini-../foo:streamGenerateContent"`
            // and a permissive `model_patterns: ["gemini-*"]` (or no
            // patterns at all — empty == catch-all) reaches
            // `build_provider_url` with an attacker-controlled path
            // component on the operator's API key. Reject early — do not
            // fall through to the next provider, since the dangerous
            // payload would just hit a different provider's URL.
            if provider_embeds_model_in_url(provider.provider_type)
                && !is_valid_url_model_component(&resolved_model)
            {
                if let Some(guard) = half_open_probe_guard.as_mut() {
                    guard.release();
                }
                warn_sampled!(
                    provider = %provider.name,
                    provider_type = %provider.provider_type.as_str(),
                    "ai_federation: rejected request — resolved model contains characters not permitted in URL path"
                );
                return self.openai_error_response(
                    400,
                    "Invalid 'model' field: must contain only alphanumeric characters, dot, hyphen, underscore, or colon",
                    "invalid_request_error",
                    Some("model"),
                    Some("invalid_model"),
                );
            }

            if let Err(message) =
                validate_multimodal_policy(provider, &openai_body, &multimodal_usage)
            {
                warn_sampled!(
                    provider = %provider.name,
                    provider_type = %provider.provider_type.as_str(),
                    multimodal_mode = %provider.multimodal_mode.as_str(),
                    non_text_parts = multimodal_usage.non_text_parts,
                    "ai_federation: provider cannot serve multimodal request, trying fallback"
                );
                if let Some(guard) = half_open_probe_guard.as_mut() {
                    guard.release();
                }
                last_client_rejection = Some(message);
                if self.fallback_enabled {
                    continue;
                }
                break;
            }

            if provider.multimodal_mode == MultimodalMode::TextOnlyWithWarning
                && !multimodal_usage.is_empty()
            {
                // Per-attempt warning only. The `ai_federation_multimodal_*`
                // audit/chargeback metadata is written at COMMIT time (next to
                // `write_token_metadata`, once this provider actually serves the
                // request) — not here. If this provider later fails over to a
                // `translate`-mode provider that preserves the image, writing the
                // "dropped" metadata now would misreport the serving provider.
                warn_sampled!(
                    provider = %provider.name,
                    provider_type = %provider.provider_type.as_str(),
                    non_text_parts = multimodal_usage.non_text_parts,
                    "ai_federation: dropping non-text multimodal content by explicit text_only_with_warning policy"
                );
            }

            let translated =
                match translate_request(provider, &openai_body, openai_tools, &resolved_model) {
                    Ok(t) => t,
                    Err(e) => {
                        warn_sampled!(
                            provider = %provider.name,
                            "ai_federation: request translation failed"
                        );
                        if let Some(guard) = half_open_probe_guard.as_mut() {
                            guard.release();
                        }
                        last_client_rejection = Some(e);
                        if self.fallback_enabled {
                            continue;
                        }
                        break;
                    }
                };

            let (url, extra_headers, body_bytes) = translated;

            debug!(
                provider = %provider.name,
                provider_type = %provider.provider_type.as_str(),
                model = %resolved_model,
                endpoint = redacted_endpoint_for_log(&url),
                "ai_federation: calling provider"
            );

            attempted_provider = true;
            let response = match self
                .call_provider(
                    provider,
                    &url,
                    extra_headers,
                    &body_bytes,
                    ctx.plugin_http_call_ns.as_ref(),
                    crate::proxy::hop_limit::plugin_call_proxy_hops(ctx),
                )
                .await
            {
                Ok(response) => {
                    // A provider returned response headers, so the billable
                    // operation has a committed outcome even if its body or
                    // schema later fails. Request deduplication consumes this
                    // internal marker only after the final client-visible
                    // response is committed and publishes a non-replayable
                    // tombstone for an idempotency-key retry.
                    mark_external_operation_completed(ctx);
                    response
                }
                Err(failure) => {
                    if failure.kind != ProviderCallFailureKind::PreWire {
                        // Ambiguous writes may have completed remotely, and an
                        // oversized body proves that response headers arrived.
                        // Both must suppress an independent client retry under
                        // the same idempotency key even when provider fallback
                        // itself is disabled.
                        mark_external_operation_completed(ctx);
                    }
                    if let Some(circuit) = &provider.circuit {
                        if failure.circuit_failure {
                            circuit.record_failure(&provider.name, admission);
                            if let Some(guard) = half_open_probe_guard.as_mut() {
                                guard.resolve();
                            }
                        } else if let Some(guard) = half_open_probe_guard.as_mut() {
                            guard.release();
                        }
                    }
                    warn_sampled!(
                        provider = %provider.name,
                        error_class = failure.error_class.as_str(),
                        failure_kind = ?failure.kind,
                        "ai_federation: provider request failed"
                    );
                    if failure.kind == ProviderCallFailureKind::ResponseTooLarge {
                        return self.openai_error_response_with_headers(
                            502,
                            "Provider response exceeded the configured size limit",
                            "server_error",
                            None,
                            Some("provider_response_too_large"),
                            failure.headers,
                        );
                    }
                    let fallback_allowed = self.fallback_enabled
                        && has_later_provider
                        && match failure.kind {
                            ProviderCallFailureKind::PreWire => self.fallback_on_network_errors,
                            ProviderCallFailureKind::Ambiguous => self.fallback_on_ambiguous_errors,
                            ProviderCallFailureKind::ResponseTooLarge => false,
                        };
                    if fallback_allowed {
                        let (message, code) = if failure.kind == ProviderCallFailureKind::Ambiguous
                        {
                            (
                                "Provider request failed after the outcome became ambiguous; automatic replay was explicitly enabled",
                                "ambiguous_provider_outcome",
                            )
                        } else {
                            (
                                "Provider request failed before a response was received",
                                "provider_request_failed",
                            )
                        };
                        last_failure_result = Some(self.openai_error_response_with_headers(
                            502,
                            message,
                            "server_error",
                            None,
                            Some(code),
                            failure.headers.clone(),
                        ));
                        continue;
                    }
                    let (message, code) = if failure.kind == ProviderCallFailureKind::Ambiguous {
                        (
                            "Provider request failed after the outcome became ambiguous; automatic replay was suppressed",
                            "ambiguous_provider_outcome",
                        )
                    } else {
                        (
                            "Provider request failed before a response was received",
                            "provider_request_failed",
                        )
                    };
                    return self.openai_error_response_with_headers(
                        502,
                        message,
                        "server_error",
                        None,
                        Some(code),
                        failure.headers,
                    );
                }
            };

            let status = response.status;
            // Record provider provenance and its ORIGINAL status before
            // normalization or bounded serialization can fail. In particular,
            // `ai_rate_limiter` must treat a usage-less provider 2xx followed by
            // a synthetic 502 as an unmetered provider success, not as a free
            // gateway rejection that releases the pre-reservation.
            ctx.metadata
                .insert("ai_federation_provider".to_string(), provider.name.clone());
            ctx.metadata
                .insert("ai_federation_status".to_string(), status.to_string());
            if self.fallback_status_codes.contains(&status) {
                if let Some(circuit) = &provider.circuit {
                    circuit.record_failure(&provider.name, admission);
                    if let Some(guard) = half_open_probe_guard.as_mut() {
                        guard.resolve();
                    }
                }
                if self.fallback_enabled && has_later_provider {
                    warn_sampled!(
                        provider = %provider.name,
                        status,
                        "ai_federation: provider returned fallback-eligible status"
                    );
                    last_failure_result = Some(self.openai_error_response_with_headers(
                        status,
                        &format!("Upstream provider returned status {status}"),
                        "upstream_error",
                        None,
                        Some("upstream_error"),
                        response.headers.clone(),
                    ));
                    continue;
                }
            } else if (300..400).contains(&status) {
                if let Some(circuit) = &provider.circuit {
                    circuit.record_failure(&provider.name, admission);
                    if let Some(guard) = half_open_probe_guard.as_mut() {
                        guard.resolve();
                    }
                }
                if self.fallback_enabled && self.fallback_on_protocol_errors && has_later_provider {
                    last_failure_result = Some(self.openai_error_response_with_headers(
                        status,
                        &format!("Upstream provider returned status {status}"),
                        "upstream_error",
                        None,
                        Some("upstream_error"),
                        response.headers.clone(),
                    ));
                    continue;
                }
            }

            match normalize_response(
                provider.provider_type,
                status,
                &response.body,
                &resolved_model,
            ) {
                Ok((normalized, token_counts)) => {
                    if let Some(circuit) = &provider.circuit
                        && !self.fallback_status_codes.contains(&status)
                        && !(300..400).contains(&status)
                    {
                        circuit.record_success(&provider.name, admission);
                        if let Some(guard) = half_open_probe_guard.as_mut() {
                            guard.resolve();
                        }
                    }
                    if (200..300).contains(&status) {
                        self.write_token_metadata(
                            ctx,
                            &token_counts,
                            provider.provider_type,
                            &provider.name,
                            &resolved_model,
                        );
                    }

                    // Record the multimodal-drop audit/chargeback metadata only
                    // now that THIS provider has committed to serving the
                    // request. Writing it pre-dispatch would leave stale "parts
                    // dropped" keys (naming the wrong provider) in the
                    // transaction log if a `text_only_with_warning` provider
                    // failed over to a later `translate` provider that preserved
                    // the image.
                    if (200..300).contains(&status)
                        && provider.multimodal_mode == MultimodalMode::TextOnlyWithWarning
                        && !multimodal_usage.is_empty()
                    {
                        self.write_multimodal_text_only_metadata(ctx, provider, &multimodal_usage);
                    }

                    info!(
                        provider = %provider.name,
                        model = %resolved_model,
                        status = %status,
                        total_tokens = ?token_counts.total_tokens,
                        "ai_federation: request completed"
                    );

                    let bytes_received = match serialize_json_bounded(
                        &normalized,
                        provider.max_response_body_bytes,
                    ) {
                        Ok(b) => b,
                        Err(BoundedJsonSerializationError::LimitExceeded) => {
                            warn_sampled!(
                                provider = %provider.name,
                                "ai_federation: normalized provider response exceeded configured size limit"
                            );
                            return self.openai_error_response_with_headers(
                                502,
                                "Normalized provider response exceeded the configured size limit",
                                "server_error",
                                None,
                                Some("provider_response_too_large"),
                                response.headers,
                            );
                        }
                        Err(BoundedJsonSerializationError::Serialization) => {
                            warn_sampled!(
                                provider = %provider.name,
                                error_class = "serialization_error",
                                "ai_federation: failed to serialize normalized response"
                            );
                            return self.openai_error_response_with_headers(
                                502,
                                "Provider response serialization failed",
                                "server_error",
                                None,
                                Some("response_serialization_failed"),
                                response.headers,
                            );
                        }
                    };
                    if response.retainable {
                        ctx.metadata.insert(
                            PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY.to_string(),
                            "true".to_string(),
                        );
                    }
                    let mut resp_headers = response.headers;
                    resp_headers.insert("content-type".to_string(), "application/json".to_string());

                    return PluginResult::RejectBinary {
                        status_code: status,
                        body: Bytes::from(bytes_received),
                        headers: resp_headers,
                    };
                }
                Err(failure) => {
                    if let Some(circuit) = &provider.circuit {
                        if failure.circuit_failure {
                            circuit.record_failure(&provider.name, admission);
                            if let Some(guard) = half_open_probe_guard.as_mut() {
                                guard.resolve();
                            }
                        } else if let Some(guard) = half_open_probe_guard.as_mut() {
                            guard.release();
                        }
                    }
                    warn_sampled!(
                        provider = %provider.name,
                        error = %failure.message,
                        "ai_federation: response normalization failed"
                    );
                    // Only a completed 2xx can fail success normalization.
                    // The provider already performed the billable operation:
                    // keep its provenance and dedup tombstone, and never send
                    // another generation, even with ambiguous replay enabled.
                    return self.openai_error_response_with_headers(
                        502,
                        "Provider returned a malformed success response",
                        "server_error",
                        None,
                        Some("response_normalization_failed"),
                        response.headers,
                    );
                }
            }
        }

        // Another provider's refusal is not the answer while a provider that
        // could take the request is only unavailable. Without an attempt every
        // provider was skipped or refused, and one that refused does so again.
        if !attempted_provider
            && skipped_open_circuit
            && last_client_rejection.is_some()
            && matching_providers.iter().any(|provider| {
                Self::would_call_provider(
                    provider,
                    &openai_body,
                    &model,
                    &request_admission,
                    &multimodal_usage,
                )
            })
        {
            last_client_rejection = None;
        }
        if let Some(result) = last_failure_result {
            result
        } else if !attempted_provider && let Some(message) = last_client_rejection {
            self.openai_error_response(
                400,
                &message,
                "invalid_request_error",
                None,
                Some("provider_translation_failed"),
            )
        } else if !attempted_provider && skipped_open_circuit {
            self.openai_error_response(
                503,
                "All matching AI providers that accept this request have an open circuit",
                "server_error",
                None,
                Some("provider_circuit_open"),
            )
        } else {
            self.openai_error_response(
                502,
                "All matching AI providers failed",
                "server_error",
                None,
                Some("provider_error"),
            )
        }
    }
}

impl AiFederation {
    /// Write token metadata to ctx.metadata using the same keys as ai_token_metrics.
    fn write_token_metadata(
        &self,
        ctx: &mut RequestContext,
        tokens: &TokenCounts,
        provider_type: ProviderType,
        provider_name: &str,
        model: &str,
    ) {
        if let Some(total) = tokens.total_tokens {
            ctx.metadata
                .insert("ai_total_tokens".to_string(), total.to_string());
        }
        if let Some(prompt) = tokens.prompt_tokens {
            ctx.metadata
                .insert("ai_prompt_tokens".to_string(), prompt.to_string());
        }
        if let Some(completion) = tokens.completion_tokens {
            ctx.metadata
                .insert("ai_completion_tokens".to_string(), completion.to_string());
        }
        ctx.metadata.insert(
            "ai_model".to_string(),
            tokens.model.clone().unwrap_or_else(|| model.to_string()),
        );
        ctx.metadata.insert(
            "ai_provider".to_string(),
            provider_type.as_str().to_string(),
        );
        ctx.metadata.insert(
            "ai_federation_provider".to_string(),
            provider_name.to_string(),
        );
        ctx.stage_ai_usage_export(AiUsageExport {
            prefix: Arc::from("ai"),
            provider: provider_type.as_str(),
            prompt_tokens: tokens.prompt_tokens,
            completion_tokens: tokens.completion_tokens,
            total_tokens: tokens.total_tokens,
            cost: None,
        });
    }

    fn write_multimodal_text_only_metadata(
        &self,
        ctx: &mut RequestContext,
        provider: &ResolvedProvider,
        usage: &MultimodalUsage,
    ) {
        ctx.metadata.insert(
            "ai_federation_multimodal_mode".to_string(),
            provider.multimodal_mode.as_str().to_string(),
        );
        ctx.metadata.insert(
            "ai_federation_multimodal_dropped_parts".to_string(),
            usage.non_text_parts.to_string(),
        );
        ctx.metadata.insert(
            "ai_federation_multimodal_dropped_types".to_string(),
            usage.types_csv(),
        );
        ctx.metadata.insert(
            "ai_federation_multimodal_dropped_roles".to_string(),
            usage.roles_csv(),
        );
        ctx.metadata.insert(
            "ai_federation_multimodal_provider".to_string(),
            provider.name.clone(),
        );
    }

    fn openai_error_response(
        &self,
        status: u16,
        message: &str,
        error_type: &str,
        param: Option<&str>,
        code: Option<&str>,
    ) -> PluginResult {
        self.json_reject_response(status, openai_error_body(message, error_type, param, code))
    }

    fn openai_error_response_with_headers(
        &self,
        status: u16,
        message: &str,
        error_type: &str,
        param: Option<&str>,
        code: Option<&str>,
        headers: HashMap<String, String>,
    ) -> PluginResult {
        self.json_reject_response_with_headers(
            status,
            openai_error_body(message, error_type, param, code),
            headers,
        )
    }

    fn json_reject_response(&self, status: u16, body: Value) -> PluginResult {
        self.json_reject_response_with_headers(status, body, HashMap::new())
    }

    fn json_reject_response_with_headers(
        &self,
        status: u16,
        body: Value,
        mut headers: HashMap<String, String>,
    ) -> PluginResult {
        // Serializing a `Value` built entirely from primitives cannot actually
        // fail, so this fallback is unreachable defensive code. If it ever does
        // fire we override the caller's status to 500 so the HTTP status line
        // stays consistent with the `server_error` / `internal_error` body.
        let (status_code, response_body) = match serde_json::to_vec(&body) {
            Ok(body) => (status, Bytes::from(body)),
            Err(e) => {
                warn!(
                    error = %e,
                    "ai_federation: failed to serialize JSON error response"
                );
                (
                    500,
                    Bytes::from_static(
                        br#"{"error":{"message":"Failed to serialize error response","type":"server_error","param":null,"code":"internal_error"}}"#,
                    ),
                )
            }
        };
        headers.insert("content-type".to_string(), "application/json".to_string());
        PluginResult::RejectBinary {
            status_code,
            body: response_body,
            headers,
        }
    }
}

// ---------------------------------------------------------------------------
// Public test helpers
// ---------------------------------------------------------------------------

/// Test helpers — exposed for unit tests.
#[doc(hidden)]
#[allow(dead_code)]
pub mod test_helpers {
    use super::*;

    /// Close the request semaphore so external regression tests can exercise
    /// the deterministic pre-I/O concurrency rejection path.
    pub fn close_request_slots_for_test(plugin: &AiFederation) {
        plugin.request_slots.close();
    }

    /// Streaming bound constants used by external schema/parity tests.
    pub fn streaming_bounds_for_test() -> (usize, usize, usize, u64) {
        (
            DEFAULT_MAX_STREAM_EVENT_BYTES,
            MIN_STREAM_EVENT_BYTES,
            MAX_STREAM_EVENT_BYTES,
            MAX_STREAM_READ_TIMEOUT_SECONDS,
        )
    }

    /// Whether this instance admits streaming requests, and its event ceiling.
    pub fn streaming_policy_for_test(plugin: &AiFederation) -> (bool, usize) {
        (plugin.streaming.enabled, plugin.streaming.max_event_bytes)
    }

    /// Streaming-only whole-exchange override, if configured.
    pub fn streaming_read_timeout_seconds_for_test(plugin: &AiFederation) -> Option<u64> {
        plugin.streaming.read_timeout_seconds
    }

    /// The closed runtime key set for the root `streaming` block, for schema
    /// parity tests.
    pub fn streaming_config_keys_for_test() -> &'static [&'static str] {
        AI_FEDERATION_STREAMING_KEYS
    }

    /// Effective streaming dispatch budgets (connect ms, whole-exchange ms) for
    /// a configured provider index.
    pub fn streaming_dispatch_budgets_for_test(
        plugin: &AiFederation,
        index: usize,
    ) -> Option<(u64, u64)> {
        let provider = plugin.providers.get(index)?;
        Some((
            duration_as_millis_u64(provider.connect_timeout),
            plugin.streaming_read_timeout_ms(provider),
        ))
    }

    /// Terminal outcome the claim's reservation resolved to, as a stable string.
    /// `None` when the request carries no reservation or it is still unresolved.
    pub fn stream_outcome_for_test(
        plugin: &AiFederation,
        ctx: &RequestContext,
    ) -> Option<&'static str> {
        plugin
            .owned_stream_lifecycle(ctx)
            .and_then(|lifecycle| lifecycle.outcome())
            .map(StreamOutcome::as_str)
    }

    /// Whether a non-2xx provider outcome has been staged but not yet resolved.
    pub fn stream_outcome_staged_for_test(
        plugin: &AiFederation,
        ctx: &RequestContext,
    ) -> Option<&'static str> {
        let lifecycle = plugin.owned_stream_lifecycle(ctx)?;
        lifecycle
            .staged_outcome
            .lock()
            .ok()
            .and_then(|slot| *slot)
            .map(StreamOutcome::as_str)
    }

    /// Provider names matching `model` in attempt order, with the weighted
    /// first choice decided by the supplied `roll` instead of the system RNG.
    pub fn ordered_provider_names_for_test(
        plugin: &AiFederation,
        model: &str,
        roll: u64,
    ) -> Vec<String> {
        let mut order: Vec<usize> = plugin
            .providers
            .iter()
            .enumerate()
            .filter(|(_, provider)| provider_matches_model(provider, model))
            .map(|(index, _)| index)
            .collect();
        apply_weighted_first_choice(&plugin.providers, &mut order, |_| true, || roll);
        order
            .into_iter()
            .filter_map(|index| plugin.providers.get(index))
            .map(|provider| provider.name.clone())
            .collect()
    }

    /// Whether ordering the providers matching `model` would draw a random
    /// value, and the resulting names when the draw returns `roll`. With
    /// `streaming` the streaming claim's eligibility rule applies.
    pub fn weighted_roll_drawn_for_test(
        plugin: &AiFederation,
        model: &str,
        streaming: bool,
        roll: u64,
    ) -> (bool, Vec<String>) {
        let mut order: Vec<usize> = plugin
            .providers
            .iter()
            .enumerate()
            .filter(|(_, provider)| provider_matches_model(provider, model))
            .map(|(index, _)| index)
            .collect();
        let drawn = std::cell::Cell::new(false);
        apply_weighted_first_choice(
            &plugin.providers,
            &mut order,
            |provider| {
                !streaming
                    || stream_target_for(provider, &AiFederation::resolve_model(provider, model))
                        .is_ok()
            },
            || {
                drawn.set(true);
                roll
            },
        );
        let names = order
            .into_iter()
            .filter_map(|index| plugin.providers.get(index))
            .map(|provider| provider.name.clone())
            .collect();
        (drawn.get(), names)
    }

    /// Buffered-path attempt order for `body` with the weighted first choice
    /// decided by `roll`: a provider that cannot take the body's shapes, or
    /// whose `multimodal_mode` refuses its content parts, gets no share.
    pub fn buffered_weighted_order_for_test(
        plugin: &AiFederation,
        model: &str,
        body: &Value,
        roll: u64,
    ) -> Vec<String> {
        let usage = analyze_multimodal_usage(body);
        let request_admission = plugin.admit_request(body, model);
        let mut order: Vec<usize> = plugin
            .providers
            .iter()
            .enumerate()
            .filter(|(_, provider)| provider_matches_model(provider, model))
            .map(|(index, _)| index)
            .collect();
        apply_weighted_first_choice(
            &plugin.providers,
            &mut order,
            |provider| {
                request_admission.for_provider(provider).is_ok()
                    && validate_multimodal_policy(provider, body, &usage).is_ok()
            },
            || roll,
        );
        order
            .into_iter()
            .filter_map(|index| plugin.providers.get(index))
            .map(|provider| provider.name.clone())
            .collect()
    }

    /// Provider names matching `model` in the order the dispatch paths use
    /// (system RNG for a weighted group).
    pub fn provider_attempt_order_for_test(plugin: &AiFederation, model: &str) -> Vec<String> {
        plugin
            .find_providers_for_model(model, |_| true)
            .into_iter()
            .map(|provider| provider.name.clone())
            .collect()
    }

    /// Effective (connect, read) timeouts of a configured provider, in seconds.
    pub fn provider_timeouts_seconds_for_test(
        plugin: &AiFederation,
        index: usize,
    ) -> Option<(u64, u64)> {
        let provider = plugin.providers.get(index)?;
        Some((
            provider.connect_timeout.as_secs(),
            provider.read_timeout.as_secs(),
        ))
    }

    /// Free permits left in this instance's `max_concurrent_requests` semaphore.
    pub fn available_request_slots_for_test(plugin: &AiFederation) -> usize {
        plugin.request_slots.available_permits()
    }

    /// Whether the provider circuit at `index` is currently closed.
    pub fn circuit_is_closed_for_test(plugin: &AiFederation, index: usize) -> Option<bool> {
        let circuit = plugin.providers.get(index)?.circuit.as_ref()?;
        Some(CircuitState::unpack(circuit.state.load(Ordering::Acquire)).open_until == 0)
    }

    /// Whether the provider at `index` currently has a half-open probe reserved.
    pub fn half_open_probe_in_flight_for_test(plugin: &AiFederation, index: usize) -> Option<bool> {
        let circuit = plugin.providers.get(index)?.circuit.as_ref()?;
        Some(circuit.half_open_in_flight.load(Ordering::Acquire))
    }

    /// Replay the close/reopen publication race deterministically: a
    /// half-open success commits its CLOSING state transition and is
    /// "preempted" before publishing; a late failure from an earlier `Closed`
    /// admission then reopens the circuit; the close finally publishes.
    /// Returns whether the close committed and the `/metrics` exposition
    /// rendered while the reopened circuit is alive, then drops the circuit.
    pub fn close_reopen_publication_race_for_test(provider: &str) -> (bool, String) {
        let circuit = ProviderCircuit::new(ProviderCircuitConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(60),
            success_threshold: 1,
        })
        .with_metrics_provider(provider);
        circuit.open(provider, "forced_open_for_test");
        backdate_circuit_cooldown(&circuit, 1);
        if circuit.admit() != CircuitAdmission::HalfOpenProbe {
            return (false, String::new());
        }
        let transition = circuit.half_open_success_transition();
        let committed = circuit.commit_half_open_transition(transition)
            && CircuitState::unpack(transition.next).open_until == 0;
        if committed {
            circuit.close_commits.fetch_add(1, Ordering::AcqRel);
        }
        // Interposed reopen, publishing before the preempted close does.
        circuit.record_failure(provider, CircuitAdmission::Closed);
        // The preempted close resumes its publication.
        circuit.reconcile_metrics();
        circuit.half_open_in_flight.store(false, Ordering::Release);
        let output = crate::plugins::prometheus_metrics::global_registry().render_uncached();
        drop(circuit);
        (committed, output)
    }

    /// Open the provider circuit at `index` with its full cooldown still
    /// pending, so it cannot admit any request.
    pub fn open_circuit_for_test(plugin: &AiFederation, index: usize) -> bool {
        let Some(circuit) = plugin.providers.get(index).and_then(|p| p.circuit.as_ref()) else {
            return false;
        };
        circuit.open("test", "forced_open_for_test");
        true
    }

    /// Force the provider at `index` into the cooled-down (half-open eligible)
    /// state without a wall-clock sleep.
    pub fn open_and_cool_down_circuit_for_test(plugin: &AiFederation, index: usize) -> bool {
        let Some(circuit) = plugin.providers.get(index).and_then(|p| p.circuit.as_ref()) else {
            return false;
        };
        circuit.open("test", "forced_open_for_test");
        // Backdate the cooldown so `admit()` sees an expired open window. The
        // shared circuit clock reserves 0 for "closed" and is always >= 1.
        backdate_circuit_cooldown(circuit, 1);
        true
    }

    /// Reduce a provider response header map exactly as the origin boundary
    /// does, for hostile-header regression tests.
    pub fn reduce_provider_stream_response_headers_for_test(headers: &mut HashMap<String, String>) {
        reduce_provider_stream_response_headers(headers);
    }

    /// Observable projection of the private streaming claim THIS instance owns.
    ///
    /// Returns `(provider_name, committed_absolute_path, committed_query)`.
    /// Deliberately never exposes the ownership token, credential, or TLS
    /// material — tests assert routing, not claim internals.
    pub fn owned_stream_claim_for_test(
        plugin: &AiFederation,
        ctx: &RequestContext,
    ) -> Option<(String, String, String)> {
        let (claim, provider) = plugin.owned_stream_claim(ctx)?;
        Some((
            provider.name.clone(),
            ctx.route_override_path.clone().unwrap_or_default(),
            claim.committed_query().to_string(),
        ))
    }

    /// Whether any provider claim (this plugin's or `ai_stream_router`'s) is
    /// recorded on the context.
    pub fn has_provider_claim_for_test(ctx: &RequestContext) -> bool {
        ctx.ai_stream_router_claim.is_some()
    }

    /// Construct the bounded SSE contract guard for direct behavioral tests.
    pub fn sse_guard_for_test(max_event_bytes: usize) -> Box<dyn ResponseStreamInspector> {
        Box::new(FederationSseGuard::new(max_event_bytes, None))
    }

    /// Retained carry size of a guard, so bounded-state regressions can assert
    /// that persistent state never exceeds the configured ceiling.
    pub struct SseGuardProbe {
        guard: FederationSseGuard,
    }

    impl SseGuardProbe {
        pub fn new(max_event_bytes: usize) -> Self {
            Self {
                guard: FederationSseGuard::new(max_event_bytes, None),
            }
        }

        pub async fn on_chunk(&mut self, chunk: &[u8]) -> (Vec<u8>, bool) {
            match self.guard.on_chunk(&Bytes::copy_from_slice(chunk)).await {
                ResponseStreamAction::Forward(bytes) => (bytes.to_vec(), false),
                ResponseStreamAction::Terminate(bytes) => {
                    (bytes.map(|b| b.to_vec()).unwrap_or_default(), true)
                }
            }
        }

        pub async fn on_end(&mut self) -> (Vec<u8>, bool) {
            match self.guard.on_end().await {
                ResponseStreamAction::Forward(bytes) => (bytes.to_vec(), false),
                ResponseStreamAction::Terminate(bytes) => {
                    (bytes.map(|b| b.to_vec()).unwrap_or_default(), true)
                }
            }
        }

        /// Bytes of the partial event currently retained across transport calls.
        pub fn retained_bytes(&self) -> usize {
            self.guard.carry.len()
        }

        /// Capacity currently reserved for retained bytes.
        pub fn retained_capacity(&self) -> usize {
            self.guard.carry.capacity()
        }

        /// Bytes of the terminal event currently held back from the client
        /// (`0` when none is held), so retention bounds can be asserted over the
        /// COMPLETE retained state rather than the carry buffer alone.
        pub fn retained_terminal_bytes(&self) -> usize {
            self.guard
                .retained_terminal
                .as_ref()
                .map_or(0, |terminal| terminal.len())
        }
    }

    /// Streaming eligibility decision for a configured provider index, as a
    /// stable diagnostic code (`None` when the provider is eligible).
    pub fn stream_ineligibility_code_for_test(
        plugin: &AiFederation,
        index: usize,
        model: &str,
    ) -> Option<&'static str> {
        let provider = plugin.providers.get(index)?;
        let resolved = AiFederation::resolve_model(provider, model);
        match stream_target_for(provider, &resolved) {
            Ok(_) => None,
            Err(reason) => Some(reason.code()),
        }
    }

    /// Resource-bound constants used by external runtime/schema parity tests.
    pub fn resource_bounds_for_test() -> (usize, usize, usize, usize) {
        (
            DEFAULT_MAX_PROVIDER_RESPONSE_BYTES,
            MAX_PROVIDER_RESPONSE_BYTES,
            MAX_TRANSLATED_REQUEST_BYTES,
            MAX_OAUTH_RESPONSE_BYTES,
        )
    }

    /// Resolved response bound for a configured provider.
    pub fn provider_response_limit_for_test(plugin: &AiFederation, index: usize) -> Option<usize> {
        plugin
            .providers
            .get(index)
            .map(|provider| provider.max_response_body_bytes)
    }

    /// Exercise the real Vertex token refresh path against a test-controlled
    /// endpoint. Production construction still pins token_uri to Google; this
    /// helper only substitutes the first-hop endpoint after validating the
    /// supplied service-account key.
    pub async fn vertex_oauth_exchange_for_test(
        service_account_json: String,
        token_uri: String,
        http_client: PluginHttpClient,
    ) -> Result<String, (String, bool)> {
        let mut cache =
            OAuth2Cache::new(service_account_json).map_err(|message| (message, false))?;
        cache.token_uri = token_uri;
        let latency = AtomicU64::new(0);
        cache
            .get_token(&http_client, &latency)
            .await
            .map_err(|failure| {
                (
                    failure.message,
                    failure.impact == AuthFailureImpact::ProviderUnavailable,
                )
            })
    }

    /// Force a post-construction local JWT key failure to verify that local
    /// auth-build errors stay provider-circuit neutral.
    pub async fn vertex_oauth_local_signing_failure_for_test(
        service_account_json: String,
        http_client: PluginHttpClient,
    ) -> Result<String, (String, bool)> {
        let mut cache =
            OAuth2Cache::new(service_account_json).map_err(|message| (message, false))?;
        cache.private_key_pem = "invalid-test-key".to_string();
        let latency = AtomicU64::new(0);
        cache
            .get_token(&http_client, &latency)
            .await
            .map_err(|failure| {
                (
                    failure.message,
                    failure.impact == AuthFailureImpact::ProviderUnavailable,
                )
            })
    }

    /// Lock the SigV4 classification: signer/build errors are local and must
    /// never count as evidence that the remote provider is unavailable.
    pub fn sigv4_local_failure_is_circuit_neutral_for_test() -> bool {
        let config = aws_sigv4::AwsSigV4Config {
            region: "us-east-1".to_string(),
            access_key_id: "test-access-key".to_string(),
            secret_access_key: "test-secret-key".to_string(),
            session_token: None,
        };
        let result = aws_sigv4::sign_request(
            &config,
            "bedrock",
            "POST",
            "not a valid URL",
            "application/json",
            b"{}",
            &UtcTimestamp::now(),
        )
        .map_err(AuthFailure::local);
        matches!(
            result,
            Err(AuthFailure {
                impact: AuthFailureImpact::CircuitNeutral,
                ..
            })
        )
    }

    /// Expose glob matching for tests.
    pub fn glob_match(pattern: &str, input: &str) -> bool {
        matches_model_glob(pattern, input)
    }

    /// Expose the URL-path-component validator for tests.
    pub fn is_valid_url_model_component(model: &str) -> bool {
        super::is_valid_url_model_component(model)
    }

    /// Expose the URL-embedding provider classifier for tests.
    pub fn provider_embeds_model_in_url(provider_type: &str) -> Result<bool, String> {
        let pt = ProviderType::from_str(provider_type)?;
        Ok(super::provider_embeds_model_in_url(pt))
    }

    /// Expose the multimodal content-flattening helper for tests.
    pub fn flatten_openai_message_text(content: &Value) -> String {
        super::flatten_openai_message_text(content)
    }

    /// Expose the streaming-request detector for tests.
    pub fn request_wants_streaming(openai_body: &Value) -> bool {
        super::request_wants_streaming(openai_body)
    }

    /// Expose bounded multimodal usage rendering for security regression tests.
    pub fn multimodal_usage_csv_for_test(openai_body: &Value) -> (String, String) {
        let usage = super::analyze_multimodal_usage(openai_body);
        (usage.types_csv(), usage.roles_csv())
    }

    /// Maximum characters of the echoed `model` reflected in no-match errors.
    pub const MAX_ECHOED_MODEL_CHARS: usize = super::MAX_ECHOED_MODEL_CHARS;

    /// Expose the no-match `model` echo bounding helper for tests.
    pub fn truncate_model_for_error(model: &str) -> String {
        super::truncate_model_for_error(model)
    }

    /// The provider-independent OpenAI request admission (message history,
    /// tool calls/results, tools, stop) that every provider accepts.
    pub fn validate_openai_request_test(openai_body: &Value) -> Result<(), String> {
        validate_openai_request(openai_body, RequestShapeRules::default()).map(|_| ())
    }

    /// Expose request translation for tests.
    pub fn translate_request_test(
        provider_type: &str,
        openai_body: &Value,
        model: &str,
        provider_config: &Value,
    ) -> Result<TranslatedRequest, String> {
        let pt = ProviderType::from_str(provider_type)?;
        let base_url = provider_config["base_url"].as_str().map(String::from);
        let azure_resource = provider_config["azure_resource"].as_str().map(String::from);
        let azure_deployment = provider_config["azure_deployment"]
            .as_str()
            .map(String::from);
        let azure_api_version = provider_config["azure_api_version"]
            .as_str()
            .unwrap_or("2024-06-01")
            .to_string();
        let google_project_id = provider_config["google_project_id"]
            .as_str()
            .map(String::from);
        let google_region = provider_config["google_region"].as_str().map(String::from);
        let aws_region = provider_config["aws_region"].as_str().map(String::from);
        let multimodal_mode = match provider_config["multimodal_mode"].as_str() {
            Some(mode) => MultimodalMode::from_str(mode, "test")?,
            None => MultimodalMode::default_for_provider(pt),
        };

        let url_template = build_url_template(
            pt,
            base_url.as_deref(),
            azure_resource.as_deref(),
            azure_deployment.as_deref(),
            &azure_api_version,
            google_region.as_deref(),
            google_project_id.as_deref(),
            aws_region.as_deref(),
        )?;

        let provider = ResolvedProvider {
            name: "test".to_string(),
            provider_type: pt,
            auth: AuthMethod::BearerToken {
                api_key: "test-key".to_string(),
            },
            priority: 1,
            weight: None,
            model_patterns: Vec::new(),
            model_mapping: HashMap::new(),
            default_model: None,
            multimodal_mode,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(60),
            max_response_body_bytes: DEFAULT_MAX_PROVIDER_RESPONSE_BYTES,
            circuit: None,
            url_template,
            ambient_endpoint_scope: None,
        };
        // Translators take the tool list admission parsed; parse it here so a
        // direct translation still refuses a malformed `tools` array.
        let tools = parse_openai_tools(openai_body, RequestShapeRules::for_provider(&provider))?;
        translate_request(&provider, openai_body, tools.as_deref(), model)
    }

    /// Expose the multimodal `translate`-mode policy gate for tests.
    ///
    /// This is the single source of the HTTP `400` returned for unsupported
    /// multimodal parts (e.g. Bedrock with a non-image / unsupported image
    /// format, or Gemini/Vertex with a remote HTTP(S) image URL). It runs
    /// before any provider is dialed.
    pub fn validate_multimodal_translate_support_test(
        provider_type: &str,
        openai_body: &Value,
    ) -> Result<(), String> {
        let pt = ProviderType::from_str(provider_type)?;
        let provider = ResolvedProvider {
            name: "test".to_string(),
            provider_type: pt,
            auth: AuthMethod::BearerToken {
                api_key: "test-key".to_string(),
            },
            priority: 1,
            weight: None,
            model_patterns: Vec::new(),
            model_mapping: HashMap::new(),
            default_model: None,
            multimodal_mode: MultimodalMode::Translate,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(60),
            max_response_body_bytes: DEFAULT_MAX_PROVIDER_RESPONSE_BYTES,
            circuit: None,
            url_template: UrlTemplate::Static(Arc::from("https://example.test/")),
            ambient_endpoint_scope: None,
        };
        validate_multimodal_translate_support(&provider, openai_body)
    }

    /// Expose URL building for tests so we can assert the template logic.
    pub fn build_provider_url_for_test(
        provider_type: &str,
        provider_config: &Value,
        model: &str,
    ) -> Result<String, String> {
        let pt = ProviderType::from_str(provider_type)?;
        let base_url = provider_config["base_url"].as_str();
        let azure_resource = provider_config["azure_resource"].as_str();
        let azure_deployment = provider_config["azure_deployment"].as_str();
        let azure_api_version = provider_config["azure_api_version"]
            .as_str()
            .unwrap_or("2024-06-01");
        let google_project_id = provider_config["google_project_id"].as_str();
        let google_region = provider_config["google_region"].as_str();
        let aws_region = provider_config["aws_region"].as_str();
        let template = build_url_template(
            pt,
            base_url,
            azure_resource,
            azure_deployment,
            azure_api_version,
            google_region,
            google_project_id,
            aws_region,
        )?;
        Ok(template.render(model))
    }

    /// Expose response normalization for tests.
    pub fn normalize_response_test(
        provider_type: &str,
        status: u16,
        body: &[u8],
        model: &str,
    ) -> Result<(Value, u64, u64, u64), String> {
        let pt = ProviderType::from_str(provider_type)?;
        let (normalized, tokens) =
            normalize_response(pt, status, body, model).map_err(|failure| failure.message)?;
        Ok((
            normalized,
            tokens.prompt_tokens.unwrap_or(0),
            tokens.completion_tokens.unwrap_or(0),
            tokens.total_tokens.unwrap_or(0),
        ))
    }

    /// Expose `base_url` validation for tests with an explicit IP policy.
    ///
    /// Mirrors what `AiFederation::new` does per provider once the policy has
    /// been resolved by gateway startup.
    pub fn validate_base_url_test(
        provider_name: &str,
        base_url: &str,
        allow_plaintext: bool,
        policy: &str,
    ) -> Result<(), String> {
        use crate::config::{BackendAllowIps, BackendEgressPolicy};
        let policy = match policy {
            "private" => BackendEgressPolicy::from_allow_ips(BackendAllowIps::Private),
            "public" => BackendEgressPolicy::from_allow_ips(BackendAllowIps::Public),
            "both" => BackendEgressPolicy::from_allow_ips(BackendAllowIps::Both),
            other => return Err(format!("invalid policy '{other}'")),
        };
        validate_base_url(provider_name, base_url, allow_plaintext, &policy)
    }

    /// Drive threshold/open/cooldown/half-open/close transitions without a
    /// wall-clock sleep so external tests can verify the lock-free state
    /// machine deterministically.
    pub fn circuit_transition_sequence_for_test() -> Vec<&'static str> {
        let circuit = ProviderCircuit::new(ProviderCircuitConfig {
            failure_threshold: 2,
            cooldown: Duration::from_secs(60),
            success_threshold: 1,
        });
        let mut states = Vec::new();
        let first = circuit.admit();
        states.push(circuit_admission_label(first));
        circuit.record_failure("test", first);
        let second = circuit.admit();
        states.push(circuit_admission_label(second));
        circuit.record_failure("test", second);
        states.push(circuit_admission_label(circuit.admit()));
        backdate_circuit_cooldown(&circuit, circuit_monotonic_millis());
        let probe = circuit.admit();
        states.push(circuit_admission_label(probe));
        circuit.record_success("test", probe);
        states.push(circuit_admission_label(circuit.admit()));
        states
    }

    /// Simulate cancellation after half-open admission and verify the RAII
    /// lease makes the probe slot immediately available again.
    pub fn cancelled_half_open_probe_is_released_for_test() -> bool {
        let circuit = ProviderCircuit::new(ProviderCircuitConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(60),
            success_threshold: 1,
        });
        backdate_circuit_cooldown(&circuit, circuit_monotonic_millis());
        {
            let admission = circuit.admit();
            if admission != CircuitAdmission::HalfOpenProbe {
                return false;
            }
            let _cancelled_dispatch = HalfOpenProbeGuard::new(&circuit);
        }
        circuit.admit() == CircuitAdmission::HalfOpenProbe
    }

    /// Reproduce the completion/re-arm interleaving for a success threshold
    /// greater than one. Once the second probe owns the slot, resolving the
    /// first probe's guard must not allow a third concurrent probe.
    pub fn completed_half_open_probe_does_not_release_successor_for_test() -> bool {
        let circuit = ProviderCircuit::new(ProviderCircuitConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(60),
            success_threshold: 2,
        });
        backdate_circuit_cooldown(&circuit, circuit_monotonic_millis());

        let first_admission = circuit.admit();
        if first_admission != CircuitAdmission::HalfOpenProbe {
            return false;
        }
        let mut first_guard = HalfOpenProbeGuard::new(&circuit);
        circuit.record_success("test", first_admission);

        let second_admission = circuit.admit();
        if second_admission != CircuitAdmission::HalfOpenProbe {
            return false;
        }
        let _second_guard = HalfOpenProbeGuard::new(&circuit);

        first_guard.resolve();
        drop(first_guard);
        circuit.admit() == CircuitAdmission::Open
    }

    /// Reproduce issue #6311: a delayed failure from an older `Closed`
    /// admission reopens the circuit while a half-open probe is still live.
    ///
    /// `probe_outcome` resolves the live (now stale) probe with `"success"`,
    /// `"failure"`, or `"release"` (cancellation / neutral). Returns the admit
    /// labels observed: right after the reopen, after the second cooldown
    /// expires with the probe still live, after the stale probe resolves, and
    /// after a fresh probe succeeds. `None` if the setup admissions differ
    /// from the issue's schedule or `probe_outcome` is unknown.
    pub fn delayed_closed_failure_preserves_live_probe_for_test(
        probe_outcome: &str,
    ) -> Option<Vec<&'static str>> {
        let circuit = ProviderCircuit::new(ProviderCircuitConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(60),
            success_threshold: 1,
        });

        // A and B are admitted while Closed; A's failure opens the circuit.
        let a = circuit.admit();
        let b = circuit.admit();
        if a != CircuitAdmission::Closed || b != CircuitAdmission::Closed {
            return None;
        }
        circuit.record_failure("test", a);

        // C probes after the first cooldown and stays unresolved.
        backdate_circuit_cooldown(&circuit, circuit_monotonic_millis());
        let c = circuit.admit();
        if c != CircuitAdmission::HalfOpenProbe {
            return None;
        }
        let mut c_guard = HalfOpenProbeGuard::new(&circuit);

        // B's delayed failure reopens the circuit under its Closed admission.
        circuit.record_failure("test", b);
        let mut states = vec![circuit_admission_label(circuit.admit())];

        // After B's cooldown, D must not obtain a second probe while C lives.
        backdate_circuit_cooldown(&circuit, circuit_monotonic_millis());
        states.push(circuit_admission_label(circuit.admit()));

        match probe_outcome {
            "success" => {
                circuit.record_success("test", c);
                c_guard.resolve();
            }
            "failure" => {
                circuit.record_failure("test", c);
                c_guard.resolve();
            }
            "release" => c_guard.release(),
            _ => return None,
        }
        drop(c_guard);

        // The stale probe neither healed nor re-armed the newer cycle, so the
        // still-expired cooldown now grants exactly one fresh probe.
        let d = circuit.admit();
        states.push(circuit_admission_label(d));
        if d == CircuitAdmission::HalfOpenProbe {
            circuit.record_success("test", d);
        }
        states.push(circuit_admission_label(circuit.admit()));
        Some(states)
    }

    /// Control for issue #6311: a delayed SUCCESS from an older `Closed`
    /// admission must leave a live half-open probe's slot held.
    pub fn delayed_closed_success_keeps_live_probe_for_test() -> bool {
        let circuit = ProviderCircuit::new(ProviderCircuitConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(60),
            success_threshold: 1,
        });
        let b = circuit.admit();
        if b != CircuitAdmission::Closed {
            return false;
        }
        circuit.open("test", "forced_open_for_test");
        backdate_circuit_cooldown(&circuit, circuit_monotonic_millis());
        let c = circuit.admit();
        if c != CircuitAdmission::HalfOpenProbe {
            return false;
        }
        let _c_guard = HalfOpenProbeGuard::new(&circuit);
        circuit.record_success("test", b);
        circuit.release_probe(b);
        circuit.admit() == CircuitAdmission::Open
            && circuit.half_open_in_flight.load(Ordering::Acquire)
    }

    /// Interleave a concurrent reopen between a half-open probe validating its
    /// cycle and committing its outcome (issue #6311 follow-up).
    ///
    /// `probe_outcome` is `"success"` or `"failure"`. With `reopen_between`, a
    /// delayed failure from an older `Closed` admission reopens the circuit
    /// after the probe computed its transition and before it commits. Returns
    /// whether the probe's commit applied, whether the state word it raced
    /// against survived unchanged, and the next admission. `None` if the setup
    /// admissions differ from the schedule or `probe_outcome` is unknown.
    pub fn half_open_outcome_commit_race_for_test(
        probe_outcome: &str,
        success_threshold: u32,
        reopen_between: bool,
    ) -> Option<(bool, bool, &'static str)> {
        let success = match probe_outcome {
            "success" => true,
            "failure" => false,
            _ => return None,
        };
        let circuit = ProviderCircuit::new(ProviderCircuitConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(60),
            success_threshold,
        });

        // A and B are admitted while Closed; A's failure opens the circuit.
        let a = circuit.admit();
        let b = circuit.admit();
        if a != CircuitAdmission::Closed || b != CircuitAdmission::Closed {
            return None;
        }
        circuit.record_failure("test", a);

        // C probes after the first cooldown.
        backdate_circuit_cooldown(&circuit, circuit_monotonic_millis());
        if circuit.admit() != CircuitAdmission::HalfOpenProbe {
            return None;
        }
        let mut c_guard = HalfOpenProbeGuard::new(&circuit);

        // C validates its cycle and computes its outcome...
        let transition = if success {
            circuit.half_open_success_transition()
        } else {
            circuit.half_open_failure_transition()
        };
        // ...then another runtime thread processes B's delayed failure.
        if reopen_between {
            circuit.record_failure("test", b);
        }
        let before_commit = circuit.state.load(Ordering::Acquire);
        let committed = if success {
            circuit.commit_half_open_success("test", transition)
        } else {
            circuit.commit_half_open_failure("test", transition)
        };
        c_guard.resolve();
        drop(c_guard);

        let intact = circuit.state.load(Ordering::Acquire) == before_commit;
        Some((committed, intact, circuit_admission_label(circuit.admit())))
    }

    /// With `success_threshold = 2`, a stale probe success that loses its
    /// commit to a concurrent reopen must not count toward the superseding
    /// cycle. Returns the admissions of the two fresh probes that follow and
    /// the admission after both succeed. `None` if the setup diverges.
    pub fn stale_probe_success_skips_new_cycle_for_test() -> Option<Vec<&'static str>> {
        let circuit = ProviderCircuit::new(ProviderCircuitConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(60),
            success_threshold: 2,
        });
        let a = circuit.admit();
        let b = circuit.admit();
        if a != CircuitAdmission::Closed || b != CircuitAdmission::Closed {
            return None;
        }
        circuit.record_failure("test", a);
        backdate_circuit_cooldown(&circuit, circuit_monotonic_millis());
        if circuit.admit() != CircuitAdmission::HalfOpenProbe {
            return None;
        }
        let transition = circuit.half_open_success_transition();
        circuit.record_failure("test", b);
        if circuit.commit_half_open_success("test", transition) {
            return None;
        }

        // B's cooldown expires; its cycle starts with zero successes.
        backdate_circuit_cooldown(&circuit, circuit_monotonic_millis());
        let first = circuit.admit();
        circuit.record_success("test", first);
        let second = circuit.admit();
        circuit.record_success("test", second);
        Some(vec![
            circuit_admission_label(first),
            circuit_admission_label(second),
            circuit_admission_label(circuit.admit()),
        ])
    }

    /// Backdate the cooldown deadline without a wall-clock sleep, keeping the
    /// cycle's epoch and half-open successes.
    fn backdate_circuit_cooldown(circuit: &ProviderCircuit, open_until: u64) {
        let backdate = |word| {
            let state = CircuitState {
                open_until,
                ..CircuitState::unpack(word)
            };
            Some(state.pack())
        };
        let _ = circuit
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, backdate);
    }

    fn circuit_admission_label(admission: CircuitAdmission) -> &'static str {
        match admission {
            CircuitAdmission::Closed => "closed",
            CircuitAdmission::HalfOpenProbe => "half_open_probe",
            CircuitAdmission::Open => "open",
        }
    }
}
