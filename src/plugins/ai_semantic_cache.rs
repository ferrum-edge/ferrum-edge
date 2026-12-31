//! AI Semantic Cache Plugin
//!
//! Caches LLM responses keyed by normalized prompts to avoid redundant API calls.
//! When the same (or equivalently formatted) prompt arrives again within the TTL,
//! the cached response is returned immediately without contacting the backend.
//!
//! # Request families
//!
//! Exact and semantic paths classify each JSON body into one exclusive provider
//! family (OpenAI Chat / Anthropic Messages, OpenAI Responses, Gemini/Vertex,
//! Cohere v1, legacy completions, TGI, or Titan). Unknown or ambiguous shapes
//! bypass caching rather than guessing.
//!
//! # v1 — Exact Match
//!
//! Exact cache keys preserve LLM-significant prompt case and whitespace. Safe
//! structural canonicalization still applies before hashing:
//! - Message order is preserved; roles and content string bytes are kept as sent
//! - JSON object key order is deterministic; sampling params use canonical numeric forms
//! - Model name is included in the key (different models = different cache entries)
//! - Temperature, top_p, and other sampling parameters are optionally included
//!
//! Semantic embedding input (optional v2 path) still lowercases and collapses
//! whitespace so approximate matching is not unintentionally tightened.
//!
//! # v2 — Optional Semantic Similarity
//!
//! When `semantic_similarity_enabled` is set, exact local/Redis lookups still run
//! first. On an exact miss, the plugin computes an embedding through a
//! configurable embedding provider, searches a local HNSW vector index
//! (`instant-distance`), and returns cached responses whose cosine similarity is
//! above the configured threshold. Semantic matches are scoped by the same
//! safety-critical request dimensions as exact keys (proxy, consumer, model,
//! params, tools, response format, stream flag, system prompt, and
//! system/developer message instructions).
//!
//! # Lifecycle
//!
//! Lookup runs at priority **4057**, in `on_final_request_body_with_context` —
//! not in `before_proxy`. That is the first point at which the request the
//! provider would actually receive exists: `request_transformer` (3000) has
//! rewritten headers and the query, every `transform_request_body` hook has run
//! (`compression` request decode at 4050, `ai_prompt_compressor` at 4055), and
//! `ai_prompt_compressor`'s staged marker-sanitization rejection has already
//! been enforced by its own final hook at 4055. Lookup still precedes
//! `ai_federation` (4060), which performs provider I/O from the same stage, and
//! every `before_proxy` admission guardrail (rate limiting, WAF, prompt shield,
//! body/OpenAPI validation, semantic firewall, request guard, tool governor)
//! still runs ahead of any hit. Store remains in `on_final_response_body`.
//!
//! # Storage
//!
//! - **local** (default): In-memory `DashMap` with TTL-based eviction
//! - **redis**: Centralized cache via Redis/Valkey for multi-instance deployments,
//!   using the shared `RedisRateLimitClient` infrastructure

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use instant_distance::{Builder as HnswBuilder, HnswMap, Point as HnswPoint, Search as HnswSearch};
use serde_json::{Value, json};
use std::any::Any;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::mem;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::{Host, Url};

use super::utils::auth_flow::constant_time_eq;
use super::utils::body_transform::{is_event_stream_content_type, is_json_content_type};
use super::utils::byte_budget::{ByteBudget, ByteLease};
use super::utils::cache_headers::sanitize_cached_headers;
use super::utils::content_encoding::{DecodeLimits, decode_content_encoding};
use super::utils::json_sniff;
use super::utils::redis_rate_limiter::{
    BoundedRedisValue, REDIS_PLUGIN_CONFIG_KEYS, RedisConfig, RedisRateLimitClient,
};
use super::utils::replay_partition::{self, AnonymousCallerScope, PartitionHasher};
use super::utils::response_body::read_response_body_bounded;
use super::utils::socket_host::is_loopback_ip_literal_endpoint;
use super::{Plugin, PluginHttpClient, PluginResult, RequestContext};
use crate::fips::approved::{HmacSha256, Sha256};
use crate::startup::sanitize_startup_scalar;
use crate::util::unknown_keys::reject_unknown_keys;

/// The single response field this plugin writes, in the bounded form
/// `Plugin::response_trailer_policy` hands to the plugin cache. Built once per
/// process; never allocated per request.
static AI_CACHE_STATUS_POLICY_NAMES: std::sync::LazyLock<Vec<String>> =
    std::sync::LazyLock::new(|| vec!["x-ai-cache-status".to_string()]);

/// Request-metadata namespace prefix. Each plugin instance appends its
/// process-unique [`AiSemanticCache::instance_id`] so multiple
/// `ai_semantic_cache` configs on one proxy cannot overwrite one another's
/// staged cache key, status, match, or similarity markers.
const METADATA_NAMESPACE_PREFIX: &str = "ai_semantic_cache.";
const CACHE_KEY_SUFFIX: &str = "cache_key";
const CACHE_STATUS_SUFFIX: &str = "cache_status";
const CACHE_MATCH_SUFFIX: &str = "cache_match";
const CACHE_SIMILARITY_SUFFIX: &str = "cache_similarity";

static NEXT_AI_SEMANTIC_CACHE_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

fn staging_metadata_key(instance_id: u64, suffix: &str) -> String {
    let mut key = String::with_capacity(METADATA_NAMESPACE_PREFIX.len() + 20 + 1 + suffix.len());
    key.push_str(METADATA_NAMESPACE_PREFIX);
    {
        let _ = write!(key, "{instance_id}");
    }
    key.push('.');
    key.push_str(suffix);
    key
}

/// Domain-separation tags for the canonical, length-framed cache-key digests.
///
/// Distinct tags keep the exact key, the semantic scope key, and the caller
/// partition in disjoint digest spaces, so no preimage of one can ever be a
/// preimage of another. The `v2` suffixes mark the move from raw `:`/`|`/`\n`
/// delimiter concatenation to canonical length framing: keys minted under the
/// old encoding are unreachable, which is the intended fail-closed outcome.
/// v3 also binds provider context outside the modeled prompt/control fields.
/// v4 binds the complete response-side policy provenance (RTDS gate content +
/// static presentation-policy digest) and exact instruction bytes in semantic
/// scopes, so entries retained under an earlier policy are unreachable.
const AI_SEMANTIC_CACHE_EXACT_KEY_DOMAIN: &str = "ferrum-ai-semantic-cache-exact-v4";
const AI_SEMANTIC_CACHE_SCOPE_KEY_DOMAIN: &str = "ferrum-ai-semantic-cache-scope-v4";
const AI_SEMANTIC_CACHE_CALLER_DOMAIN: &str = "ferrum-ai-semantic-cache-caller-v1";
/// Effective destination under the shared canonical contract
/// (`replay_partition::append_destination_partition`), which binds the proxy
/// *namespace* the plugin's former hand-rolled encoding omitted.
const AI_SEMANTIC_CACHE_DESTINATION_DOMAIN: &str = "ferrum-ai-semantic-cache-destination-v1";
/// Backend-visible request context: original authority, method, path, the
/// effective outbound query, and the finalized non-credential header view
/// (credential values digested).
const AI_SEMANTIC_CACHE_REQUEST_DOMAIN: &str = "ferrum-ai-semantic-cache-request-v1";

/// Fixed-shape retention, isolation, size, and keying fields at the plugin root.
pub const AI_SEMANTIC_CACHE_ROOT_POLICY_KEYS: &[&str] = &[
    "ttl_seconds",
    "max_entries",
    "max_entry_size_bytes",
    "max_total_size_bytes",
    "redis_local_copy_max_bytes",
    "include_model_in_key",
    "include_params_in_key",
    "scope_by_consumer",
    "anonymous_caller_scope",
    "cache_multimodal",
];

/// Fixed-shape semantic similarity / embedding policy fields at the plugin root.
pub const AI_SEMANTIC_CACHE_SEMANTIC_POLICY_KEYS: &[&str] = &[
    "semantic_similarity_enabled",
    "semantic_embedding_provider",
    "semantic_embedding_endpoint",
    "semantic_embedding_model",
    "semantic_embedding_input_type",
    "semantic_embedding_output_dimension",
    "semantic_embedding_api_key",
    "semantic_embedding_auth_header",
    "semantic_embedding_auth_scheme",
    "semantic_embedding_allow_plaintext",
    "semantic_similarity_threshold",
    "semantic_vector_max_candidates",
    "semantic_embedding_timeout_ms",
];

/// Suffix appended to `FERRUM_NAMESPACE` when `redis_key_prefix` is omitted.
///
/// The full runtime default is `{FERRUM_NAMESPACE}:ai_cache` (for example
/// `ferrum:ai_cache` when the namespace is `ferrum`).
pub const AI_SEMANTIC_CACHE_DEFAULT_REDIS_KEY_SUFFIX: &str = "ai_cache";

/// Every accepted top-level `ai_semantic_cache` configuration property.
///
/// Union of root retention/isolation/size keys, semantic-policy keys, and the
/// shared Redis sync keys. There are no intentionally open maps on this plugin.
pub const AI_SEMANTIC_CACHE_CONFIG_KEYS: &[&str] = &[
    // Root retention / isolation / size / keying
    "ttl_seconds",
    "max_entries",
    "max_entry_size_bytes",
    "max_total_size_bytes",
    "redis_local_copy_max_bytes",
    "include_model_in_key",
    "include_params_in_key",
    "scope_by_consumer",
    "anonymous_caller_scope",
    "cache_multimodal",
    // Semantic policy
    "semantic_similarity_enabled",
    "semantic_embedding_provider",
    "semantic_embedding_endpoint",
    "semantic_embedding_model",
    "semantic_embedding_input_type",
    "semantic_embedding_output_dimension",
    "semantic_embedding_api_key",
    "semantic_embedding_auth_header",
    "semantic_embedding_auth_scheme",
    "semantic_embedding_allow_plaintext",
    "semantic_similarity_threshold",
    "semantic_vector_max_candidates",
    "semantic_embedding_timeout_ms",
    // Shared Redis sync (see REDIS_PLUGIN_CONFIG_KEYS)
    "sync_mode",
    "redis_url",
    "redis_tls",
    "redis_key_prefix",
    "redis_pool_size",
    "redis_connect_timeout_seconds",
    "redis_health_check_interval_seconds",
    "redis_username",
    "redis_password",
    // Redis envelope authenticity (required in redis sync mode)
    "redis_integrity_key",
];

/// Minimum interval between HNSW vector-index rebuilds, measured, like the
/// cleanup throttle, against the monotonic `created_at` clock so a wall-clock
/// step cannot stall rebuilds (issue #7131).
const VECTOR_REBUILD_INTERVAL_SECONDS: u64 = 30;

/// Embedding-provider responses are small JSON documents in normal operation.
/// Bound the wire body before generic JSON deserialization so a compromised or
/// faulty provider cannot force an unbounded allocation.
const MAX_EMBEDDING_RESPONSE_BYTES: usize = 1024 * 1024;
/// OpenAI-compatible and custom embedding models are normally at most a few
/// thousand dimensions. This deliberately generous ceiling bounds scalar
/// allocation and HNSW indexing work.
const MAX_EMBEDDING_DIMENSIONS: usize = 16_384;
/// Conservative per-point HNSW graph/metadata overhead charged against the
/// shared cache byte budget (ZeroNode neighbors, layer bookkeeping, ids).
const HNSW_GRAPH_OVERHEAD_PER_POINT: usize = 256;
/// Conservative peak-copy multiplier charged per point while `instant-distance`
/// builds an HNSW map. Embedding floats are `Arc<[f32]>`-shared, so the scan
/// clone and any `instant-distance` internal clones do not deep-copy the float
/// slice; this multiplier still reserves headroom for construction working
/// memory (reordered point/value vectors, layer scratch) so the whole live peak
/// stays inside the cap. `ByteLease::shrink_to` releases the surplus once the
/// published snapshot is the only retained copy.
const HNSW_BUILD_EMBEDDING_COPIES: usize = 2;

/// Minimum interval between expired-entry cleanup passes, measured against a
/// monotonic clock so the throttle is immune to wall-clock jumps.
const CLEANUP_INTERVAL_SECONDS: u64 = 30;

/// How long a per-key local Redis quarantine marker suppresses repeated
/// download/parse/delete of the same inadmissible remote value after a
/// quarantine `DEL` fails or the remote value exceeds the read cap. Bounded so
/// a repaired/replaced value is reconsidered within this interval without a knob.
const REDIS_QUARANTINE_TTL_SECONDS: u64 = 30;
/// Hard ceiling on per-instance local Redis quarantine markers. Keeps memory
/// and key-cardinality strictly bounded even when `max_entries` is large.
const MAX_REDIS_QUARANTINE_ENTRIES: usize = 4_096;
/// Minimum spacing between rate-limited quarantine-delete failure warnings.
const REDIS_QUARANTINE_WARN_INTERVAL_SECS: u64 = 60;
/// Emit an operational warning on the first failure and every N thereafter
/// (also gated by [`REDIS_QUARANTINE_WARN_INTERVAL_SECS`]).
const REDIS_QUARANTINE_WARN_EVERY: u64 = 100;
/// Per-instance ceiling on concurrent dedicated quarantine connections. Each
/// compare-and-delete dials, screens, and drives its own non-reconnecting
/// connection, so distinct poisoned keys must not turn a request burst into a
/// Redis connection storm. Requests that find every permit taken never wait.
const MAX_CONCURRENT_REDIS_QUARANTINE_DIALS: usize = 4;

/// Deployment-safe hard maximum for a single cached response body. Configured
/// `max_entry_size_bytes` values above this are rejected at admission so Redis
/// byte caps and local retention cannot be configured into `usize::MAX`.
const MAX_ENTRY_SIZE_BYTES_HARD_CAP: usize = 16 * 1024 * 1024; // 16 MiB
/// Deployment-safe hard maximum for retained local cache memory (entries +
/// HNSW generations). Rejects configs that would make Redis/index accounting
/// saturate platform integers.
const MAX_TOTAL_SIZE_BYTES_HARD_CAP: usize = 1024 * 1024 * 1024; // 1 GiB
/// Hard maximum for `redis_local_copy_max_bytes`.
const MAX_REDIS_LOCAL_COPY_BYTES_HARD_CAP: u64 = 1024 * 1024 * 1024; // 1 GiB
/// Charged per in-memory copy, and per header of one, for the containers that
/// hold them (map entry, eviction records, header table).
const PEER_COPY_OVERHEAD_BYTES: usize = 1024;
const PEER_COPY_HEADER_OVERHEAD_BYTES: usize = 128;
/// Attempts to free evicted copies before an admission is skipped. One is enough
/// unless another thread is in the middle of a moka operation.
const PEER_COPY_RECLAIM_RUNS: usize = 4;
/// Hard ceiling on a Redis envelope transfer. JSON expansion of the body plus
/// headers/MAC framing stays under this regardless of saturating arithmetic on
/// the configured entry size.
const MAX_REDIS_VALUE_BYTES_HARD_CAP: usize = 96 * 1024 * 1024; // 96 MiB
/// Deployment-safe hard maximum for `semantic_vector_max_candidates`. The value
/// flows into HNSW `ef_search` / `ef_construction`; unbounded configs can turn
/// semantic lookup/rebuild into unbounded graph walks. Rejected at admission.
const MAX_SEMANTIC_VECTOR_CANDIDATES_HARD_CAP: usize = 1_024;
/// Minimum length for `redis_integrity_key` (UTF-8 bytes). Shorter secrets are
/// rejected so Redis envelopes cannot be authenticated with a trivial key.
const MIN_REDIS_INTEGRITY_KEY_BYTES: usize = 32;

/// Schema version stamped into every Redis-stored [`SerializableCacheEntry`].
/// Redis is untrusted storage shared across gateway versions and other writers;
/// a hit whose envelope version does not match is treated as invalid (a
/// cross-version or foreign write) and quarantined rather than replayed. Bump
/// this whenever the stored envelope shape or authenticity contract changes.
/// v2 requires an HMAC authenticity tag; v3 length-frames every authenticated
/// header name/value so embedded NUL bytes cannot repartition header fields;
/// v4 authenticates the seal timestamp so Redis retention cannot extend replay
/// beyond the configured cache TTL; v5 drops the never-written semantic scope
/// and embedding fields (Redis holds exact entries only). There is no
/// unauthenticated read path for older entry versions.
const SEMANTIC_CACHE_ENTRY_VERSION: u8 = 5;

/// Wall-clock skew tolerated between the replica that sealed an authenticated
/// Redis envelope and the replica reading it. An envelope sealed up to this far
/// in the reader's future is treated as age zero (so replay can extend past the
/// configured TTL by at most this bound); one sealed further ahead is a plain
/// miss, never a quarantine, because its MAC proves a trusted writer.
const REDIS_SEAL_CLOCK_SKEW_ALLOWANCE_SECONDS: u64 = 60;
/// Deployment-safe ceiling on concurrent outbound embedding requests per plugin
/// instance. A burst of distinct concurrent misses (or an embedding outage that
/// stalls in-flight calls) cannot fan out more than this many simultaneous
/// outbound requests, bounding outbound sockets / provider quota / runtime
/// tasks. Identical concurrent misses additionally coalesce (see the embedding
/// singleflight in [`AiSemanticCache::compute_embedding`]) so they share one
/// outbound request rather than each consuming a permit.
const MAX_CONCURRENT_EMBEDDINGS: usize = 8;
/// Hard ceiling on how long one caller may wait for outbound-embedding
/// admission or for a singleflight leader before bypassing the semantic lookup.
///
/// The *effective* wait is derived from the operator-configured
/// `semantic_embedding_timeout_ms` (see
/// [`AiSemanticCache::embedding_singleflight_wait`]) and only clamped by this
/// ceiling, so a saturated or stalled embedding lane cannot hold a proxied
/// request far past the per-call embedding budget the operator opted into —
/// the documented failure mode is a plain cache miss, not a long stall.
/// A timeout must not evict a still-running leader and duplicate the same
/// outbound embedding call. Cancellation closes the channel and frees the slot
/// immediately, allowing one replacement leader to be elected.
const EMBEDDING_SINGLEFLIGHT_WAIT: Duration = Duration::from_secs(30);
/// Upper bound on singleflight re-election attempts for one caller so a
/// pathological leader-cancellation storm cannot loop forever on the request
/// task.
const EMBEDDING_SINGLEFLIGHT_MAX_RETRIES: usize = 16;
const RESPONSE_SHAPE_FIELDS: &[&str] = &[
    "tools",
    "tool_choice",
    "toolConfig",
    "response_format",
    "seed",
    "logit_bias",
    "n",
    "stop",
    "presence_penalty",
    "frequency_penalty",
    "logprobs",
    "top_logprobs",
    "parallel_tool_calls",
    "reasoning_effort",
    "modalities",
    "prediction",
    "service_tier",
    "reasoning",
    "text",
    "max_tool_calls",
    "truncation",
    "verbosity",
    "audio",
    "web_search_options",
    "thinking",
    "stop_sequences",
    "additionalModelRequestFields",
];

/// Provider-native tool / response-shape fields for Gemini / Vertex requests.
const GEMINI_SHAPE_FIELDS: &[&str] = &[
    "tools",
    "toolConfig",
    "tool_config",
    "functionDeclarations",
    "safetySettings",
    "safety_settings",
];

/// Provider-native state, tool, and response-shape fields for Cohere v1 chat requests.
///
/// Cohere v1 `conversation_id` is deliberately absent: it names mutable
/// provider-persisted history, so such requests bypass the cache entirely (see
/// [`PROVIDER_MANAGED_CONTEXT_FIELDS`]).
const COHERE_SHAPE_FIELDS: &[&str] = &[
    "tools",
    "tool_choice",
    "tool_results",
    "documents",
    "response_format",
    "seed",
];

/// Root fields naming provider-managed state that can evolve independently of
/// the request bytes (Responses `conversation`, Gemini `cachedContent`, Cohere
/// v1 `conversation_id` persisted history). Binding the identifier cannot
/// witness a mutation under the same identifier, and a hit would also skip the
/// provider-side append, so any body carrying one of these fields — in any
/// encoding — bypasses lookup and storage.
const PROVIDER_MANAGED_CONTEXT_FIELDS: &[&str] = &[
    "conversation",
    "conversation_id",
    "cachedContent",
    "cached_content",
];

/// Schema family used for exact-key / semantic-scope / semantic-input extraction.
///
/// Classification is exclusive: competing prompt containers make the body
/// ambiguous and deliberately bypass caching rather than guessing a family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CacheRequestFamily {
    /// OpenAI Chat Completions and Anthropic Messages (`messages` + optional
    /// top-level `system` / `preamble`).
    Messages,
    /// OpenAI Responses API (`input` / `instructions` / `previous_response_id`).
    Responses,
    /// Google Gemini / Vertex (`contents` + optional `systemInstruction`).
    Gemini,
    /// Cohere v1 chat (`chat_history` / `message` + optional `preamble`).
    Cohere,
    /// Legacy text completions (`prompt`).
    LegacyPrompt,
    /// Hugging Face TGI / text-generation (`inputs`).
    Tgi,
    /// Amazon Titan text-generation (`inputText`).
    Titan,
}

impl CacheRequestFamily {
    fn as_str(self) -> &'static str {
        match self {
            Self::Messages => "messages",
            Self::Responses => "responses",
            Self::Gemini => "gemini",
            Self::Cohere => "cohere",
            Self::LegacyPrompt => "legacy_prompt",
            Self::Tgi => "tgi",
            Self::Titan => "titan",
        }
    }
}

/// A cached LLM response.
#[derive(Clone)]
struct CacheEntry {
    status_code: u16,
    headers: HashMap<String, String>,
    body: Bytes,
    inserted_at: Instant,
    generation: u64,
    approx_size: usize,
    semantic_scope_key: Option<String>,
    embedding: Option<EmbeddingPoint>,
    /// Retained-byte lease against [`AiSemanticCache::cache_budget`]. Cloning
    /// shares the `Arc`; the budget releases when the last handle drops
    /// (DashMap eviction, replacement, or plugin drop).
    _budget_lease: Arc<ByteLease>,
}

#[derive(Clone)]
struct CachedResponse {
    status_code: u16,
    headers: HashMap<String, String>,
    body: Bytes,
}

/// Exact-only copies of Redis entries other gateways stored, in a byte budget
/// of their own (`redis_local_copy_max_bytes`).
struct PeerCopies {
    /// Not told when a copy expires: it would reclaim all that expired together
    /// on one request.
    entries: moka::sync::Cache<String, Arc<PeerCopy>>,
    /// `redis_local_copy_max_bytes`.
    limit: usize,
    /// Charged for each copy until it is freed, which is some time after `entries`
    /// evicted it and stopped counting it. A body still being sent to a client by
    /// then is not counted, so a slow client cannot keep new copies out.
    allocated: ByteBudget,
    /// Held to insert and to sweep. One admission at a time, which starts only
    /// with `allocated` within the limit, bounds the excess to one entry.
    /// Requests only try it, and no holder awaits.
    admission: Mutex<()>,
}

struct PeerCopy {
    response: CachedResponse,
    /// The writer's authenticated seal time, judged on every hit as a Redis
    /// read judges it.
    sealed_at_epoch_seconds: u64,
    /// End of what was left of `ttl_seconds` at that first judgement, on the
    /// clock that cannot step back. `None` is past the end of that clock.
    expires_at: Option<Instant>,
    /// Set by a lookup that found it expired, so that it stays so.
    retired: AtomicBool,
    /// Its share of [`PeerCopies::allocated`], `None` for a hit not kept. Last,
    /// so that it is released after the memory it stands for.
    _lease: Option<Arc<ByteLease>>,
}

impl PeerCopy {
    fn is_fresh(&self, ttl: Duration) -> bool {
        !self.retired.load(Ordering::Relaxed)
            && redis_seal_remaining(self.sealed_at_epoch_seconds, ttl).is_some()
            && self.expires_at.is_none_or(|at| Instant::now() < at)
    }

    fn weight(&self, key: &str) -> u32 {
        let mut bytes = PEER_COPY_OVERHEAD_BYTES + key.len() + self.response.body.len();
        for (name, value) in &self.response.headers {
            bytes += name.len() + value.len() + PEER_COPY_HEADER_OVERHEAD_BYTES;
        }
        u32::try_from(bytes).unwrap_or(u32::MAX)
    }
}

impl PeerCopies {
    /// Charge a new copy. Refused while the ones not freed yet exceed the limit.
    fn reserve(&self, bytes: usize) -> Option<Arc<ByteLease>> {
        let mut runs = 0;
        while self.allocated.used() > self.limit {
            if runs == PEER_COPY_RECLAIM_RUNS {
                return None;
            }
            // Frees what earlier runs evicted, once no thread can still read it.
            self.entries.run_pending_tasks();
            runs += 1;
        }
        self.allocated.try_acquire(bytes)
    }

    /// Reclaim expired copies. Admissions are skipped meanwhile, so none can
    /// replace a copy between the check and its removal.
    fn sweep(&self, ttl: Duration, after_expiry_check: impl Fn()) {
        let _admission = self.admission.lock();
        for (key, copy) in &self.entries {
            if !copy.is_fresh(ttl) {
                after_expiry_check();
                self.entries.invalidate(key.as_str());
                // A full queue of removals would make a local store wait.
                self.entries.run_pending_tasks();
            }
        }
        // A copy that a local store removed is in no iteration, but its memory
        // and its charge are held until these runs free it.
        for _ in 0..PEER_COPY_RECLAIM_RUNS {
            self.entries.run_pending_tasks();
        }
    }
}

/// An admitted response waiting to be retained: the decoded body, sanitized
/// headers, and this instance's staged key/semantic state. Ordinary backend
/// responses are published immediately; a provider-backed synthetic
/// (`ai_federation`) response is held in request state until the committed
/// response shows its final client-visible status and headers.
#[derive(Clone)]
pub(crate) struct PendingSemanticCacheStore {
    cache_key: String,
    status_code: u16,
    headers: HashMap<String, String>,
    body: Bytes,
    semantic_scope_key: Option<String>,
    embedding: Option<EmbeddingPoint>,
    /// Bytes charged against [`AiSemanticCache::cache_budget`] for this entry.
    approx_size: usize,
    /// Reservation taken BEFORE the body was copied, so a staged synthetic
    /// entry counts against `max_total_size_bytes` while it waits for its
    /// committed hook. Transferred into the published [`CacheEntry`]; a
    /// refusal, cancellation, or request drop releases it with this value.
    budget_lease: Arc<ByteLease>,
}

impl std::fmt::Debug for PendingSemanticCacheStore {
    // Never render the cache key (an offline-checkable prompt fingerprint),
    // headers, or body.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingSemanticCacheStore(<redacted>)")
    }
}

/// Complete response-side policy provenance for one lookup (see
/// `ResponsePolicyProvenance`): the pinned RTDS gate-content fingerprint and
/// the static presentation-policy digest. Only a *complete* provenance can be
/// bound; a request whose presentation policy is unprovable bypasses the cache.
#[derive(Clone, Copy)]
struct ReplayPolicyWitness {
    gate: [u8; 32],
    presentation: [u8; 32],
}

/// Hit-side verdict for one authenticated-or-not Redis envelope.
enum RedisHitVerdict {
    /// Authentic, fresh, and admissible: replay it.
    Admit(PeerCopy),
    /// Authentic (valid MAC for this key) but outside its validity window —
    /// expired, or sealed further in the future than the clock-skew allowance.
    /// A plain miss: a trusted writer produced it, so it is never quarantined
    /// and Redis `EXPIRE` / a later store retires it.
    NotFresh,
    /// Inauthentic, cross-version, or failing store-side admission: quarantine.
    Invalid,
}

#[derive(Clone)]
struct SemanticConfig {
    provider: EmbeddingProvider,
    endpoint: String,
    /// Canonical diagnostic URL with path/query/fragment stripped for logs and
    /// sanitized transport/build errors. The outbound request still uses
    /// [`Self::endpoint`], including signed query parameters or credential-
    /// bearing path tokens required by the provider.
    redacted_endpoint: String,
    /// Lowercased domain hostname used for DNS pre-warming, or `None` when
    /// the endpoint uses a literal IP and requires no DNS lookup.
    warmup_hostname: Option<String>,
    model: Option<String>,
    auth_header: reqwest::header::HeaderName,
    auth_value: Option<reqwest::header::HeaderValue>,
    input_type: Option<String>,
    output_dimension: Option<usize>,
    similarity_threshold: f32,
    max_candidates: usize,
    request_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MultimodalCacheMode {
    /// Bypass caching for requests that include non-text content parts.
    Reject,
    /// Cache exact multimodal matches with fingerprints, but do not use
    /// text-only semantic embeddings for multimodal cache hits.
    ExactOnly,
    /// Include multimodal fingerprints in semantic scope keys so semantic hits
    /// can only reuse entries with the same non-text content.
    IncludeFingerprints,
}

impl MultimodalCacheMode {
    fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "reject" => Ok(Self::Reject),
            "exact_only" | "exact-only" => Ok(Self::ExactOnly),
            "include_fingerprints" | "include-fingerprints" => Ok(Self::IncludeFingerprints),
            other => Err(format!(
                "ai_semantic_cache: unknown `cache_multimodal` value {other:?} \
                 (expected `reject`, `exact_only`, or `include_fingerprints`)"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::ExactOnly => "exact_only",
            Self::IncludeFingerprints => "include_fingerprints",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmbeddingProvider {
    OpenAi,
    AzureOpenAi,
    Mistral,
    Voyage,
    Cohere,
    GoogleGemini,
    GoogleVertex,
    BedrockTitan,
    BedrockCohere,
}

impl EmbeddingProvider {
    fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "openai" | "openai_compatible" | "openai-compatible" => Ok(Self::OpenAi),
            "azure" | "azure_openai" | "azure-openai" => Ok(Self::AzureOpenAi),
            "mistral" => Ok(Self::Mistral),
            "voyage" | "voyageai" | "voyage_ai" | "anthropic" | "claude" => Ok(Self::Voyage),
            "cohere" => Ok(Self::Cohere),
            "google" | "google_gemini" | "google-gemini" | "gemini" => Ok(Self::GoogleGemini),
            "google_vertex" | "google-vertex" | "vertex" | "vertex_ai" | "vertex-ai" => {
                Ok(Self::GoogleVertex)
            }
            "bedrock_titan" | "bedrock-titan" | "amazon_titan" | "amazon-titan" => {
                Ok(Self::BedrockTitan)
            }
            "bedrock_cohere" | "bedrock-cohere" | "cohere_bedrock" | "cohere-bedrock" => {
                Ok(Self::BedrockCohere)
            }
            other => Err(format!(
                "ai_semantic_cache: unknown `semantic_embedding_provider` value {other:?} \
                 (expected `openai`, `azure_openai`, `mistral`, `voyage`, `cohere`, `google_gemini`, \
                 `google_vertex`, `bedrock_titan`, or `bedrock_cohere`)"
            )),
        }
    }

    fn default_auth_header(self) -> &'static str {
        match self {
            Self::AzureOpenAi => "api-key",
            Self::GoogleGemini => "x-goog-api-key",
            _ => "Authorization",
        }
    }

    fn default_auth_scheme(self) -> &'static str {
        match self {
            Self::AzureOpenAi | Self::GoogleGemini => "",
            _ => "Bearer",
        }
    }
}

#[derive(Debug, Clone)]
struct EmbeddingPoint {
    /// Normalized embedding values behind an `Arc<[f32]>` so that cloning a
    /// point (rebuild scan clone + `instant-distance` internal construction
    /// clones) shares one float allocation instead of deep-copying every
    /// dimension. A cache entry and every HNSW point derived from it reference
    /// the same underlying slice.
    values: Arc<[f32]>,
}

impl EmbeddingPoint {
    fn from_raw(values: Vec<f32>) -> Result<Self, String> {
        if values.is_empty() {
            return Err("embedding vector must not be empty".to_string());
        }
        if values.len() > MAX_EMBEDDING_DIMENSIONS {
            return Err(format!(
                "embedding vector exceeds the maximum dimension {MAX_EMBEDDING_DIMENSIONS}"
            ));
        }

        // f32::MAX is finite but squaring it in f32 overflows to infinity, which
        // then normalizes every component to zero and admits an invalid vector.
        // Accumulate in f64 and fail closed for any non-finite / zero-length /
        // non-unit normalized result.
        let mut norm_squared = 0.0_f64;
        for value in &values {
            if !value.is_finite() {
                return Err("embedding vector contains a non-finite value".to_string());
            }
            let value = f64::from(*value);
            norm_squared += value * value;
            if !norm_squared.is_finite() {
                return Err("embedding vector norm is non-finite".to_string());
            }
        }
        if norm_squared == 0.0 {
            return Err("embedding vector must not have zero length".to_string());
        }

        let norm = norm_squared.sqrt();
        if !norm.is_finite() || norm == 0.0 {
            return Err("embedding vector norm is invalid".to_string());
        }

        let mut normalized = Vec::with_capacity(values.len());
        for value in values {
            let component = f64::from(value) / norm;
            if !component.is_finite() {
                return Err("normalized embedding contains a non-finite value".to_string());
            }
            let component = component as f32;
            if !component.is_finite() {
                return Err("normalized embedding is outside f32 range".to_string());
            }
            normalized.push(component);
        }

        let unit_norm_squared = normalized.iter().fold(0.0_f64, |acc, value| {
            let value = f64::from(*value);
            acc + value * value
        });
        if !unit_norm_squared.is_finite() || (unit_norm_squared.sqrt() - 1.0).abs() > 1.0e-4 {
            return Err("normalized embedding does not have unit length".to_string());
        }

        Ok(Self {
            values: normalized.into(),
        })
    }

    fn to_vec(&self) -> Vec<f32> {
        self.values.to_vec()
    }

    /// Bytes uniquely retained by this point's own struct plus its float slice.
    /// The float slice is `Arc`-shared, so charging it for both the owning cache
    /// entry and a derived HNSW generation conservatively over-counts shared
    /// memory rather than under-counting — the safe direction for a hard cap.
    fn approx_size(&self) -> usize {
        mem::size_of::<Self>() + self.values.len() * mem::size_of::<f32>()
    }
}

impl HnswPoint for EmbeddingPoint {
    fn distance(&self, other: &Self) -> f32 {
        if self.values.len() != other.values.len() {
            return 2.0;
        }

        let dot = self
            .values
            .iter()
            .zip(other.values.iter())
            .fold(0.0_f32, |acc, (left, right)| acc + left * right);
        (1.0 - dot).clamp(0.0, 2.0)
    }
}

#[derive(Debug, Clone)]
struct VectorEntry {
    cache_key: String,
    scope_key: String,
}

struct VectorSnapshot {
    index: HnswMap<EmbeddingPoint, VectorEntry>,
    /// Bytes reserved for this published generation (embeddings + values +
    /// graph overhead). Dropping the snapshot releases the lease promptly.
    accounted_bytes: usize,
    _budget_lease: Arc<ByteLease>,
}

enum VectorRebuildOutcome {
    Empty,
    BudgetExhausted,
    Built {
        index: HnswMap<EmbeddingPoint, VectorEntry>,
        lease: Arc<ByteLease>,
        accounted_bytes: usize,
    },
}

/// Cancellation-safe reset for the in-flight rebuild flags. Clears the
/// running guard and the reserved-bytes mirror on drop, so a rebuild task that
/// is dropped mid-flight (runtime shutdown, aborted join) cannot leave the
/// index permanently marked "rebuild running" or over-report reserved bytes.
/// The candidate `ByteLease` itself releases independently when its owning
/// `VectorRebuildOutcome` drops; this only resets the observable mirrors.
struct RebuildStateGuard {
    running: Arc<AtomicBool>,
    reserved: Arc<AtomicUsize>,
}

impl Drop for RebuildStateGuard {
    fn drop(&mut self) {
        self.reserved.store(0, Ordering::Release);
        self.running.store(false, Ordering::Release);
    }
}

/// Result of one embedding computation, shared across coalesced waiters.
type EmbeddingResult = Result<EmbeddingPoint, String>;

/// One in-flight embedding computation. Followers clone `rx` to await the
/// leader's published result without holding a `DashMap` shard lock across an
/// `.await`.
struct EmbeddingFlightSlot {
    rx: watch::Receiver<Option<Arc<EmbeddingResult>>>,
}

/// Leader/follower role for the embedding singleflight.
enum EmbeddingFlightRole {
    /// First caller for this input hash: owns the sender and the slot identity.
    Leader {
        tx: watch::Sender<Option<Arc<EmbeddingResult>>>,
        slot: Arc<EmbeddingFlightSlot>,
    },
    /// A later caller for the same in-flight input hash: awaits the leader.
    Follower(watch::Receiver<Option<Arc<EmbeddingResult>>>),
}

/// Cancellation-safe removal of a leader's in-flight slot. Drops when the leader
/// finishes OR is cancelled, freeing the map entry so followers re-enter leader
/// election for one replacement computation instead of each falling back to an
/// independent outbound call. `ptr_eq` ensures we only remove our own slot, not
/// a newer leader that replaced it after ours was gone.
struct EmbeddingFlightCleanup {
    map: Arc<DashMap<String, Arc<EmbeddingFlightSlot>>>,
    key: String,
    slot: Arc<EmbeddingFlightSlot>,
}

impl Drop for EmbeddingFlightCleanup {
    fn drop(&mut self) {
        self.map
            .remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.slot));
    }
}

/// Local negative marker for an oversized Redis value or a failed quarantine `DEL`.
///
/// `fingerprint` identifies the observed inadmissible remote value so a
/// repaired/replaced payload can be distinguished when the marker is
/// reconsidered after TTL without logging key material or payloads.
struct RedisQuarantineMarker {
    fingerprint: [u8; 32],
    expires_at: Instant,
}

/// Bounded per-plugin suppressor for oversized values and failed quarantine deletes.
///
/// Prevents the same poisoned remote value from being re-downloaded, reparsed,
/// and re-deleted on every request when Redis write/ACL failures leave the key
/// in place. Memory and cardinality are hard-capped; hot-path checks are
/// DashMap lookups with no avoidable allocations.
struct RedisQuarantineSuppressor {
    entries: DashMap<String, RedisQuarantineMarker>,
    entry_count: AtomicUsize,
    max_entries: usize,
    ttl: Duration,
    delete_failures_total: AtomicU64,
    suppressions_total: AtomicU64,
    /// Elapsed seconds (against the owning plugin's `created_at`) of the last
    /// rate-limited operational warning.
    last_warn_elapsed_secs: AtomicU64,
}

impl RedisQuarantineSuppressor {
    fn new(max_entries: usize, ttl: Duration, shard_amount: usize) -> Self {
        Self {
            entries: DashMap::with_shard_amount(shard_amount),
            entry_count: AtomicUsize::new(0),
            max_entries: max_entries.max(1),
            ttl,
            delete_failures_total: AtomicU64::new(0),
            suppressions_total: AtomicU64::new(0),
            // Sentinel: never warned, so the first failure can emit immediately.
            last_warn_elapsed_secs: AtomicU64::new(u64::MAX),
        }
    }

    fn is_suppressed(&self, cache_key: &str, now: Instant) -> bool {
        let expired = match self.entries.get(cache_key) {
            Some(entry) if entry.expires_at > now => {
                self.suppressions_total.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            Some(_) => true,
            None => false,
        };
        if expired {
            self.clear(cache_key);
        }
        false
    }

    /// Whether an active marker still matches `fingerprint`.
    ///
    /// Used when a remote value is observed again (for example after TTL): the
    /// same poison refreshes suppression without treating a replaced fingerprint
    /// as still quarantined.
    fn matches_active(&self, cache_key: &str, fingerprint: &[u8; 32], now: Instant) -> bool {
        match self.entries.get(cache_key) {
            Some(entry) if entry.expires_at > now && entry.fingerprint == *fingerprint => true,
            Some(entry) if entry.expires_at <= now => {
                drop(entry);
                self.clear(cache_key);
                false
            }
            Some(entry) => {
                // Active marker for a different remote value: clear so the
                // repaired/replaced payload can be reconsidered immediately.
                drop(entry);
                self.clear(cache_key);
                false
            }
            None => false,
        }
    }

    fn record_delete_failure(&self, cache_key: &str, fingerprint: [u8; 32], now: Instant) {
        self.delete_failures_total.fetch_add(1, Ordering::Relaxed);
        self.record_suppression(cache_key, fingerprint, now);
    }

    fn record_suppression(&self, cache_key: &str, fingerprint: [u8; 32], now: Instant) {
        let marker = RedisQuarantineMarker {
            fingerprint,
            expires_at: now + self.ttl,
        };
        self.insert(cache_key, marker);
    }

    fn clear(&self, cache_key: &str) {
        if self.entries.remove(cache_key).is_some() {
            self.release_slot();
        }
    }

    /// Insert or refresh a marker under the hard cap.
    fn insert(&self, cache_key: &str, marker: RedisQuarantineMarker) {
        self.upsert(cache_key, marker, |_| true);
    }

    /// Atomically claim the per-key in-flight quarantine marker for one
    /// observed inadmissible value.
    ///
    /// Installed *before* the compare-and-delete dial so concurrent requests
    /// that fetched the same poisoned bytes skip their own dial, and later
    /// requests skip the Redis read entirely while it is in flight. Returns
    /// `false` when an unexpired marker for the same fingerprint already
    /// exists. An expired marker, or one for a different (replaced) value, is
    /// taken over. The claim carries the ordinary TTL, so a cancelled or
    /// deferred quarantine can suppress the key for at most that long. The
    /// outcome handler clears it on success or a proven mismatch and keeps it
    /// (refreshed) on failure.
    fn try_claim(&self, cache_key: &str, fingerprint: [u8; 32], now: Instant) -> bool {
        // Fast path: an unexpired marker for the same poison is contention, not
        // a claim. Return before allocating the key `String` that `upsert`
        // needs for its map entry. The later `upsert` re-checks atomically, so
        // a racing insert cannot turn this into a double claim.
        let contended = self.entries.get(cache_key).is_some_and(|existing| {
            existing.expires_at > now && existing.fingerprint == fingerprint
        });
        if contended {
            return false;
        }
        let marker = RedisQuarantineMarker {
            fingerprint,
            expires_at: now + self.ttl,
        };
        self.upsert(cache_key, marker, |existing| {
            existing.expires_at <= now || existing.fingerprint != fingerprint
        })
    }

    /// Insert `marker`, or replace an existing marker when `replace` accepts
    /// it. Returns whether `marker` was installed.
    ///
    /// Capacity pressure uses constant-work victim selection (one arbitrary
    /// DashMap sample), never a request-driven full-map expired sweep.
    /// Expired markers are cleared lazily on lookup (`is_suppressed` /
    /// `matches_active`). Slot accounting stays exact under concurrency via
    /// `entry_count` reserve/release without a process-wide lock.
    fn upsert(
        &self,
        cache_key: &str,
        marker: RedisQuarantineMarker,
        replace: impl Fn(&RedisQuarantineMarker) -> bool,
    ) -> bool {
        use dashmap::mapref::entry::Entry as DashEntry;

        let mut marker = Some(marker);
        loop {
            match self.entries.entry(cache_key.to_string()) {
                DashEntry::Occupied(mut occupied) => {
                    if !replace(occupied.get()) {
                        return false;
                    }
                    return match marker.take() {
                        Some(marker) => {
                            occupied.insert(marker);
                            true
                        }
                        None => false,
                    };
                }
                DashEntry::Vacant(vacant) => {
                    let reserved = self
                        .entry_count
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                            (count < self.max_entries).then_some(count + 1)
                        })
                        .is_ok();
                    if reserved {
                        return match marker.take() {
                            Some(marker) => {
                                vacant.insert(marker);
                                true
                            }
                            None => {
                                self.release_slot();
                                false
                            }
                        };
                    }
                    drop(vacant);
                }
            }

            // Hard cap reached: free one arbitrary victim (O(1) sample), then
            // retry. Do not scan the map for expired keys on this path.
            if self.entry_count.load(Ordering::Acquire) >= self.max_entries {
                let victim = self.entries.iter().next().map(|entry| entry.key().clone());
                if let Some(victim) = victim {
                    self.clear(&victim);
                } else {
                    return false;
                }
            }
        }
    }

    fn release_slot(&self) {
        let _ = self
            .entry_count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.checked_sub(1)
            });
    }

    fn len(&self) -> usize {
        self.entry_count.load(Ordering::Acquire)
    }

    fn delete_failures_total(&self) -> u64 {
        self.delete_failures_total.load(Ordering::Relaxed)
    }

    fn suppressions_total(&self) -> u64 {
        self.suppressions_total.load(Ordering::Relaxed)
    }

    fn note_suppression(&self) {
        self.suppressions_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Rate-limited operational signal for quarantine-delete failure.
    ///
    /// Never logs keys, payloads, credentials, endpoints, or attacker-controlled
    /// values — only bounded counters and the plugin instance id.
    fn maybe_warn_delete_failure(&self, instance_id: u64, created_at: Instant) {
        let failures = self.delete_failures_total();
        let elapsed = created_at.elapsed().as_secs();
        let last = self.last_warn_elapsed_secs.load(Ordering::Relaxed);
        let interval_elapsed =
            last == u64::MAX || elapsed.saturating_sub(last) >= REDIS_QUARANTINE_WARN_INTERVAL_SECS;
        let should_warn = (failures == 1 || failures.is_multiple_of(REDIS_QUARANTINE_WARN_EVERY))
            && interval_elapsed
            && self
                .last_warn_elapsed_secs
                .compare_exchange(last, elapsed, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok();
        if should_warn {
            warn!(
                plugin = "ai_semantic_cache",
                instance_id,
                delete_failures_total = failures,
                suppressions_total = self.suppressions_total(),
                active_markers = self.len(),
                "ai_semantic_cache: Redis quarantine delete failed; suppressing repeated remote-entry processing (rate-limited)"
            );
        }
    }
}

/// Content fingerprint for an inadmissible Redis value observed on the hit path.
fn redis_quarantine_fingerprint_content(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ai_semantic_cache.redis_quarantine.content.v1\0");
    hasher.update((data.len() as u64).to_le_bytes());
    hasher.update(data);
    hasher.finalize()
}

fn redis_quarantine_fingerprint_oversized(length: usize) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ai_semantic_cache.redis_quarantine.oversized.v1\0");
    hasher.update((length as u64).to_le_bytes());
    hasher.finalize()
}

fn redis_quarantine_fingerprint_empty() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ai_semantic_cache.redis_quarantine.empty.v1\0");
    hasher.finalize()
}

pub struct AiSemanticCache {
    /// Process-unique ownership key for request-private staging. Fresh on every
    /// constructor call so reload generations and sibling instances never share
    /// `RequestContext` embedding/scope maps or namespaced metadata slots.
    instance_id: u64,
    /// Precomputed `ai_semantic_cache.<id>.cache_key` (hot-path insert/get).
    meta_cache_key: String,
    /// Precomputed `ai_semantic_cache.<id>.cache_status`.
    meta_status: String,
    /// Precomputed `ai_semantic_cache.<id>.cache_match`.
    meta_match: String,
    /// Precomputed `ai_semantic_cache.<id>.cache_similarity`.
    meta_similarity: String,
    /// Cache TTL.
    ttl: Duration,
    /// Maximum number of cached entries.
    max_entries: usize,
    /// Maximum size of a single cached response body in bytes.
    max_entry_size_bytes: usize,
    /// Hard ceiling on retained local cache memory: response entries (bodies,
    /// headers, scope keys, embeddings) plus published and in-flight HNSW
    /// generations. Admission uses lock-free `ByteBudget` leases so concurrent
    /// distinct-key stores cannot permanently overshoot; a store that cannot
    /// reserve is skipped. Same-key replacement drops the displaced entry's
    /// lease so overwritten bytes are released promptly.
    max_total_size_bytes: usize,
    /// Shared retained-byte budget backing `max_total_size_bytes`.
    cache_budget: Arc<ByteBudget>,
    /// Bytes currently reserved for an in-flight HNSW rebuild candidate.
    /// Published snapshot leases live on [`VectorSnapshot`]; this atomic makes
    /// peak (old + candidate) accounting observable to tests while the rebuild
    /// task still holds the candidate lease.
    rebuild_reserved_bytes: Arc<AtomicUsize>,
    /// Whether to include the model name in the cache key.
    include_model_in_key: bool,
    /// Whether to include sampling parameters (temperature, top_p) in the cache key.
    include_params_in_key: bool,
    /// Whether to additionally scope cache entries by the authenticated
    /// consumer's display identity.
    ///
    /// Independent of the mandatory caller-authorization partition, which is
    /// bound unconditionally in [`append_identity_key_parts`], so disabling
    /// this can no longer let two distinct callers share one retained
    /// completion.
    scope_by_consumer: bool,
    /// How anonymous callers are partitioned (see [`AnonymousCallerScope`]).
    anonymous_caller_scope: AnonymousCallerScope,
    /// Multimodal cache behavior for requests with non-text content parts.
    cache_multimodal: MultimodalCacheMode,
    /// Optional semantic-similarity configuration.
    semantic: Option<SemanticConfig>,
    /// Bounds concurrent outbound embedding requests for this instance so a
    /// burst of distinct misses cannot fan out unboundedly. See
    /// [`MAX_CONCURRENT_EMBEDDINGS`].
    embedding_semaphore: Arc<Semaphore>,
    /// Test-only per-instance follower/admission wait override in milliseconds.
    /// Zero uses [`EMBEDDING_SINGLEFLIGHT_WAIT`].
    embedding_singleflight_wait_override_ms: AtomicU64,
    /// Singleflight map keyed by embedding input hash. Identical concurrent
    /// misses coalesce onto one outbound computation; followers await the
    /// leader's shared result. Empty in normal operation (entries live only for
    /// the duration of an in-flight computation).
    embedding_flights: Arc<DashMap<String, Arc<EmbeddingFlightSlot>>>,
    /// Shared outbound HTTP client for embedding calls.
    http_client: PluginHttpClient,
    /// Local in-memory cache.
    cache: Arc<DashMap<String, CacheEntry>>,
    /// In-memory copies of Redis hits. `None` unless enabled in Redis mode.
    peer_copies: Option<Arc<PeerCopies>>,
    /// Assigns each retained value a distinct version for conditional eviction.
    next_entry_generation: AtomicU64,
    /// Immutable HNSW snapshot for semantic lookup.
    vector_index: Arc<ArcSwapOption<VectorSnapshot>>,
    /// First successfully admitted embedding dimension for this instance.
    /// Later vectors must match so HNSW distance stays well-defined.
    embedding_dimension: Arc<OnceLock<usize>>,
    /// Optional Redis client for centralized caching.
    redis_client: Option<Arc<RedisRateLimitClient>>,
    /// Bounded local suppressor for oversized values or failed quarantine deletes.
    /// Prevents immediate re-download/parse/delete amplification of the same
    /// inadmissible remote value. Per-instance so reload generations isolate.
    redis_quarantine: RedisQuarantineSuppressor,
    /// Bounds concurrent dedicated quarantine compare-and-delete connections
    /// for this instance ([`MAX_CONCURRENT_REDIS_QUARANTINE_DIALS`]). Acquired
    /// with `try_acquire` only, so a request never waits on maintenance.
    redis_quarantine_dials: Semaphore,
    /// HMAC key authenticating Redis envelopes. Required whenever
    /// `redis_client` is `Some`; also accepted without Redis so hit-side
    /// authenticity helpers remain unit-testable. Never logged.
    redis_integrity_key: Option<Arc<[u8]>>,
    /// Monotonic reference instant captured at construction. Cleanup
    /// scheduling measures elapsed time against this rather than the wall
    /// clock so a backward/forward `SystemTime` jump cannot stall or
    /// spuriously trigger cleanup.
    created_at: Instant,
    /// Seconds elapsed (against `created_at`) at the last cleanup pass, used to
    /// throttle cleanup to once per `CLEANUP_INTERVAL_SECONDS`.
    last_cleanup: AtomicU64,
    /// Guards the lifecycle-owned cleanup worker so the full-map `retain` +
    /// oldest-entry eviction never overlaps itself.
    cleanup_running: Arc<AtomicBool>,
    /// Seconds elapsed (against `created_at`) at the last semantic vector
    /// snapshot rebuild; `u64::MAX` until the first one. Monotonic for the same
    /// reason as `last_cleanup`.
    last_vector_rebuild: Arc<AtomicU64>,
    /// Whether local semantic entries changed since the latest vector rebuild.
    vector_index_dirty: Arc<AtomicBool>,
    /// Guards lifecycle-owned HNSW rebuild work.
    vector_index_rebuild_running: Arc<AtomicBool>,
    /// Cheap hot-path signal that expired-entry cleanup is due. The request
    /// path only notifies; the lifecycle-owned worker performs the O(N) scan.
    cleanup_signal: Arc<Notify>,
    /// Cheap hot-path signal that the semantic vector index is dirty. The
    /// request path only notifies; the lifecycle-owned worker rebuilds.
    rebuild_signal: Arc<Notify>,
    /// Set by [`Plugin::commit_background_tasks`] after PluginCache
    /// publication. Workers staged in `start_background_tasks` stay dormant
    /// until this is true so a rolled-back generation has no maintenance side
    /// effects.
    maintenance_committed: Arc<AtomicBool>,
    /// Lifecycle-owned maintenance handles cancelled on drop/reload. Blocking
    /// work already scheduled may complete before releasing its bounded lease.
    maintenance: Mutex<Option<MaintenanceHandles>>,
    /// Optional test-only callback before an insert: on the store path once the
    /// byte budget has admitted the entry, and on a Redis hit before its copy is
    /// made, if copies are enabled. Production keeps this empty; the `ArcSwap`
    /// load of `None` is lock-free on both.
    store_post_admit_hook: Arc<ArcSwapOption<StorePostAdmitHook>>,
}

/// JoinHandles + cancellation for lifecycle-owned cleanup/rebuild workers.
struct MaintenanceHandles {
    cancel: CancellationToken,
    handles: Vec<JoinHandle<()>>,
}

/// Test-only rendezvous wrapper for deterministic concurrent store races.
struct StorePostAdmitHook {
    callback: Arc<dyn Fn() + Send + Sync + 'static>,
}

/// Serializable form of CacheEntry for Redis storage.
///
/// `version` is always written and defaults to `0` on read, so an envelope from
/// a prior gateway version (which never wrote the field) fails the version check
/// on hit and is quarantined instead of replayed. `integrity` carries an
/// HMAC-SHA256 authenticity tag bound to the envelope bytes and the Redis
/// namespace/key context; missing or invalid tags fail closed.
#[allow(dead_code)]
#[derive(serde::Serialize, serde::Deserialize)]
struct SerializableCacheEntry {
    #[serde(default)]
    version: u8,
    /// Wall-clock seal time authenticated with the rest of the envelope.
    /// Missing timestamps deserialize as zero and fail the freshness check.
    #[serde(default)]
    sealed_at_epoch_seconds: u64,
    status_code: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    /// Hex-encoded HMAC-SHA256 over the authenticated envelope fields and the
    /// Redis key context. Absent on foreign/legacy writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    integrity: Option<String>,
}

impl AiSemanticCache {
    pub fn new(config: &Value, http_client: PluginHttpClient) -> Result<Self, String> {
        let object = config
            .as_object()
            .ok_or_else(|| "ai_semantic_cache: config must be an object".to_string())?;
        // Debug assertion keeps the documented key groups aligned with the
        // closed root allowlist used for admission and OpenAPI parity.
        debug_assert!(
            AI_SEMANTIC_CACHE_ROOT_POLICY_KEYS
                .iter()
                .chain(AI_SEMANTIC_CACHE_SEMANTIC_POLICY_KEYS.iter())
                .chain(REDIS_PLUGIN_CONFIG_KEYS.iter())
                .chain(std::iter::once(&"redis_integrity_key"))
                .all(|key| AI_SEMANTIC_CACHE_CONFIG_KEYS.contains(key))
                && AI_SEMANTIC_CACHE_CONFIG_KEYS.len()
                    == AI_SEMANTIC_CACHE_ROOT_POLICY_KEYS.len()
                        + AI_SEMANTIC_CACHE_SEMANTIC_POLICY_KEYS.len()
                        + REDIS_PLUGIN_CONFIG_KEYS.len()
                        + 1 // redis_integrity_key
        );
        reject_unknown_keys(
            object,
            "config",
            AI_SEMANTIC_CACHE_CONFIG_KEYS,
            "ai_semantic_cache: `config`: ",
        )?;

        let ttl_seconds = optional_positive_u64(config, "ttl_seconds")?.unwrap_or(300);
        let ttl = Duration::from_secs(ttl_seconds);

        let max_entries = optional_positive_usize(config, "max_entries")?.unwrap_or(10_000);
        let max_entry_size_bytes =
            optional_positive_usize(config, "max_entry_size_bytes")?.unwrap_or(1_048_576); // 1 MiB default
        let max_total_size_bytes =
            optional_positive_usize(config, "max_total_size_bytes")?.unwrap_or(104_857_600); // 100 MiB default
        if max_entry_size_bytes > MAX_ENTRY_SIZE_BYTES_HARD_CAP {
            return Err(format!(
                "ai_semantic_cache: `max_entry_size_bytes` must be <= {MAX_ENTRY_SIZE_BYTES_HARD_CAP} (deployment hard cap)"
            ));
        }
        if max_total_size_bytes > MAX_TOTAL_SIZE_BYTES_HARD_CAP {
            return Err(format!(
                "ai_semantic_cache: `max_total_size_bytes` must be <= {MAX_TOTAL_SIZE_BYTES_HARD_CAP} (deployment hard cap)"
            ));
        }
        if max_entry_size_bytes > max_total_size_bytes {
            return Err(
                "ai_semantic_cache: `max_entry_size_bytes` must be <= `max_total_size_bytes`"
                    .to_string(),
            );
        }

        let redis_local_copy_max_bytes = config
            .get("redis_local_copy_max_bytes")
            .map_or(Some(0), integral_u64)
            .filter(|bytes| *bytes <= MAX_REDIS_LOCAL_COPY_BYTES_HARD_CAP)
            .ok_or_else(|| {
                format!(
                    "ai_semantic_cache: `redis_local_copy_max_bytes` must be an integer from 0 to {MAX_REDIS_LOCAL_COPY_BYTES_HARD_CAP}"
                )
            })?;

        let include_model_in_key = optional_bool(config, "include_model_in_key")?.unwrap_or(true);
        // SECURITY: Default `true` so two requests that differ only in
        // sampling parameters (temperature, top_p, max_tokens) cannot collapse
        // to the same cache entry and serve a wrong-shape response. Operators
        // who explicitly want cross-parameter cache reuse must set this to
        // `false`.
        let include_params_in_key = optional_bool(config, "include_params_in_key")?.unwrap_or(true);
        // SECURITY: Default `true` so cached responses are not replayed across
        // different authenticated consumers. Operators who explicitly want a
        // shared cache (e.g., a public LLM proxy with no per-tenant data)
        // must set this to `false`.
        let scope_by_consumer = optional_bool(config, "scope_by_consumer")?.unwrap_or(true);
        let anonymous_caller_scope = match optional_string(config, "anonymous_caller_scope")? {
            None => AnonymousCallerScope::default(),
            Some(value) => AnonymousCallerScope::parse("ai_semantic_cache", &value)?,
        };
        let cache_multimodal = parse_multimodal_cache_mode(config)?;
        let semantic = parse_semantic_config(config, http_client.backend_allow_ips())?;

        // Build optional Redis client. Unknown Redis key typos are rejected by
        // the root allowlist above; the shared parser does not close the object
        // so other Redis-backed plugins keep their own root keys.
        let default_redis_prefix = default_redis_key_prefix(http_client.namespace());
        let redis_client = match RedisConfig::from_plugin_config_for(
            "ai_semantic_cache",
            config,
            &default_redis_prefix,
        )? {
            Some(redis_config) => {
                let dns_cache = http_client.dns_cache();
                let tls_no_verify = http_client.tls_no_verify();
                let tls_ca_bundle_path = http_client.tls_ca_bundle_path();
                Some(Arc::new(RedisRateLimitClient::new(
                    redis_config,
                    dns_cache.cloned(),
                    tls_no_verify,
                    tls_ca_bundle_path,
                )?))
            }
            None => None,
        };

        // Redis envelopes must be authenticated. Fail closed when Redis mode is
        // enabled without a narrowly scoped integrity secret; there is no
        // unauthenticated legacy read path.
        let redis_integrity_key = match optional_string(config, "redis_integrity_key")? {
            Some(raw) => {
                let key = raw.into_bytes();
                if key.len() < MIN_REDIS_INTEGRITY_KEY_BYTES {
                    return Err(format!(
                        "ai_semantic_cache: `redis_integrity_key` must be at least {MIN_REDIS_INTEGRITY_KEY_BYTES} bytes"
                    ));
                }
                Some(Arc::<[u8]>::from(key))
            }
            None => None,
        };
        if redis_client.is_some() && redis_integrity_key.is_none() {
            return Err(
                "ai_semantic_cache: `redis_integrity_key` is required when `sync_mode` is `redis`"
                    .to_string(),
            );
        }

        let peer_copies = (redis_client.is_some() && redis_local_copy_max_bytes > 0).then(|| {
            let limit = redis_local_copy_max_bytes as usize;
            Arc::new(PeerCopies {
                entries: moka::sync::Cache::builder()
                    .max_capacity(redis_local_copy_max_bytes)
                    .weigher(|key: &String, copy: &Arc<PeerCopy>| copy.weight(key))
                    .build(),
                limit,
                // An admission starts within the limit and adds at most as much.
                allocated: ByteBudget::new("ai_semantic_cache", 2 * limit),
                admission: Mutex::new(()),
            })
        });

        let sync_mode = if redis_client.is_some() {
            "redis"
        } else {
            "local"
        };
        let semantic_similarity_enabled = semantic.is_some();
        // Successful construction bypasses the startup error renderer; normalized
        // selections are still configuration values and must be withheld here.
        debug!(
            ttl_seconds = %sanitize_startup_scalar(ttl_seconds),
            max_entries = %sanitize_startup_scalar(max_entries),
            max_entry_size_bytes = %sanitize_startup_scalar(max_entry_size_bytes),
            max_total_size_bytes = %sanitize_startup_scalar(max_total_size_bytes),
            redis_local_copy_max_bytes = %sanitize_startup_scalar(redis_local_copy_max_bytes),
            include_model_in_key = %sanitize_startup_scalar(include_model_in_key),
            include_params_in_key = %sanitize_startup_scalar(include_params_in_key),
            scope_by_consumer = %sanitize_startup_scalar(scope_by_consumer),
            cache_multimodal = %sanitize_startup_scalar(cache_multimodal.as_str()),
            anonymous_caller_scope = %sanitize_startup_scalar(anonymous_caller_scope.as_str()),
            semantic_similarity_enabled = %sanitize_startup_scalar(semantic_similarity_enabled),
            sync_mode = %sanitize_startup_scalar(sync_mode),
            "ai_semantic_cache: admitted with effective retention and storage posture"
        );

        let instance_id = NEXT_AI_SEMANTIC_CACHE_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        let shard_amount = http_client.pool_shard_amount();
        let redis_quarantine_cap = max_entries.min(MAX_REDIS_QUARANTINE_ENTRIES);
        Ok(Self {
            instance_id,
            meta_cache_key: staging_metadata_key(instance_id, CACHE_KEY_SUFFIX),
            meta_status: staging_metadata_key(instance_id, CACHE_STATUS_SUFFIX),
            meta_match: staging_metadata_key(instance_id, CACHE_MATCH_SUFFIX),
            meta_similarity: staging_metadata_key(instance_id, CACHE_SIMILARITY_SUFFIX),
            ttl,
            max_entries,
            max_entry_size_bytes,
            max_total_size_bytes,
            cache_budget: Arc::new(ByteBudget::new("ai_semantic_cache", max_total_size_bytes)),
            rebuild_reserved_bytes: Arc::new(AtomicUsize::new(0)),
            include_model_in_key,
            include_params_in_key,
            scope_by_consumer,
            anonymous_caller_scope,
            cache_multimodal,
            semantic,
            embedding_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_EMBEDDINGS)),
            embedding_singleflight_wait_override_ms: AtomicU64::new(0),
            embedding_flights: Arc::new(DashMap::with_shard_amount(shard_amount)),
            http_client,
            cache: Arc::new(DashMap::with_shard_amount(shard_amount)),
            peer_copies,
            next_entry_generation: AtomicU64::new(1),
            vector_index: Arc::new(ArcSwapOption::empty()),
            embedding_dimension: Arc::new(OnceLock::new()),
            redis_client,
            redis_quarantine: RedisQuarantineSuppressor::new(
                redis_quarantine_cap,
                Duration::from_secs(REDIS_QUARANTINE_TTL_SECONDS),
                shard_amount,
            ),
            redis_quarantine_dials: Semaphore::new(MAX_CONCURRENT_REDIS_QUARANTINE_DIALS),
            redis_integrity_key,
            created_at: Instant::now(),
            // Sentinel: never cleaned, so the first cleanup pass always runs.
            last_cleanup: AtomicU64::new(u64::MAX),
            cleanup_running: Arc::new(AtomicBool::new(false)),
            // Sentinel: never rebuilt, so the first rebuild is never throttled.
            last_vector_rebuild: Arc::new(AtomicU64::new(u64::MAX)),
            vector_index_dirty: Arc::new(AtomicBool::new(false)),
            vector_index_rebuild_running: Arc::new(AtomicBool::new(false)),
            cleanup_signal: Arc::new(Notify::new()),
            rebuild_signal: Arc::new(Notify::new()),
            maintenance_committed: Arc::new(AtomicBool::new(false)),
            maintenance: Mutex::new(None),
            store_post_admit_hook: Arc::new(ArcSwapOption::empty()),
        })
    }

    /// Process-local staging id for external multi-instance tests.
    #[allow(dead_code)]
    pub(crate) fn instance_id_for_tests(&self) -> u64 {
        self.instance_id
    }

    /// Precomputed namespaced metadata key for external tests.
    #[allow(dead_code)]
    pub(crate) fn staging_metadata_key_for_tests(&self, suffix: &str) -> String {
        staging_metadata_key(self.instance_id, suffix)
    }

    /// Seal `headers` verbatim (no store-side sanitization) into a Redis
    /// envelope and run it through L2 hit admission, modelling an entry
    /// persisted under an older header policy. Returns the status and headers
    /// a hit would serve, or `None` when admission refuses the entry.
    pub(crate) fn admit_sealed_redis_hit_for_tests(
        &self,
        redis_key: &str,
        status_code: u16,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Option<(u16, HashMap<String, String>)> {
        let entry = self.seal_redis_entry(redis_key, status_code, headers, body)?;
        match self.classify_redis_hit(entry, redis_key) {
            RedisHitVerdict::Admit(hit) => Some((hit.response.status_code, hit.response.headers)),
            RedisHitVerdict::NotFresh | RedisHitVerdict::Invalid => None,
        }
    }

    /// Seal an authenticated JSON envelope as a writer whose clock is
    /// `seal_offset_seconds` ahead of (positive) or behind (negative) this
    /// replica, then classify it the way a Redis lookup does. Returns
    /// `"admit"`, `"miss"` (authentic but not fresh: never quarantined), or
    /// `"quarantine"`.
    pub(crate) fn redis_hit_verdict_for_tests(
        &self,
        redis_key: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
        seal_offset_seconds: i64,
    ) -> &'static str {
        let now = current_epoch_seconds();
        let sealed_at = if seal_offset_seconds >= 0 {
            now.saturating_add(seal_offset_seconds.unsigned_abs())
        } else {
            now.saturating_sub(seal_offset_seconds.unsigned_abs())
        };
        let Some(entry) = self.seal_redis_entry_at(redis_key, 200, headers, body, sealed_at) else {
            return "quarantine";
        };
        match self.classify_redis_hit(entry, redis_key) {
            RedisHitVerdict::Admit(_) => "admit",
            RedisHitVerdict::NotFresh => "miss",
            RedisHitVerdict::Invalid => "quarantine",
        }
    }

    fn set_cache_status(&self, ctx: &mut RequestContext, status: &str) {
        if status == "HIT" {
            ctx.semantic_cache_response_replay = true;
        }
        ctx.metadata
            .insert(self.meta_status.clone(), status.to_string());
    }

    fn cache_status<'a>(&self, ctx: &'a RequestContext) -> Option<&'a str> {
        ctx.metadata.get(&self.meta_status).map(String::as_str)
    }

    /// Drop this instance's lookup/store staging without touching sibling
    /// instances' namespaced keys or embedding/scope map entries.
    fn clear_instance_staging(&self, ctx: &mut RequestContext) {
        ctx.metadata.remove(&self.meta_cache_key);
        ctx.metadata.remove(&self.meta_match);
        ctx.metadata.remove(&self.meta_similarity);
        if let Some(state) = ctx.plugin_state_opt_mut() {
            state.ai_semantic_cache_embeddings.remove(&self.instance_id);
            state.ai_semantic_cache_scope_keys.remove(&self.instance_id);
        }
    }

    fn stage_semantic_miss(
        &self,
        ctx: &mut RequestContext,
        scope_key: String,
        embedding: Vec<f32>,
    ) {
        let state = ctx.plugin_state_mut();
        state
            .ai_semantic_cache_embeddings
            .insert(self.instance_id, embedding);
        state
            .ai_semantic_cache_scope_keys
            .insert(self.instance_id, scope_key);
    }

    fn take_staged_semantic(
        &self,
        ctx: &mut RequestContext,
    ) -> (Option<String>, Option<EmbeddingPoint>) {
        let Some(state) = ctx.plugin_state_opt_mut() else {
            return (None, None);
        };
        let scope_key = state.ai_semantic_cache_scope_keys.remove(&self.instance_id);
        let embedding = state
            .ai_semantic_cache_embeddings
            .remove(&self.instance_id)
            .and_then(|values| EmbeddingPoint::from_raw(values).ok());
        (scope_key, embedding)
    }

    /// Build a normalized cache key from the request body.
    ///
    /// Normalization steps:
    /// 1. Classify the JSON body into an exclusive provider request family
    /// 2. Optionally scope by proxy and authenticated consumer
    /// 3. Optionally include model name and family-correct generation controls
    /// 4. Preserve family-correct prompt text and structural JSON bytes exactly
    /// 5. Include hashed fingerprints for non-text multimodal / native tool blocks
    /// 6. Include family instruction state (`system`, `instructions`,
    ///    `systemInstruction`, `preamble`, `previous_response_id`, ...)
    /// 7. Include family tool / response-shape fields and `stream` when present
    /// 8. SHA-256 hash the normalized representation
    ///
    /// Unknown or ambiguous shapes return `None` so the request bypasses caching.
    fn build_cache_key(
        &self,
        ctx: &RequestContext,
        request_headers: &HashMap<String, String>,
        body: &Value,
        multimodal_fingerprint: Option<&str>,
        response_policy: &ReplayPolicyWitness,
    ) -> Option<String> {
        let family = classify_cache_request_family(body)?;
        let mut key_input = String::with_capacity(512);
        let mut has_part = KeyParts::new();

        append_identity_key_parts(
            self,
            ctx,
            request_headers,
            body,
            family,
            response_policy,
            &mut key_input,
            &mut has_part,
        )?;
        append_family_prompt_exact_key(family, body, &mut key_input, &mut has_part)?;
        append_family_conversation_state(family, body, &mut key_input, &mut has_part)?;
        append_family_instruction_exact_key(family, body, &mut key_input, &mut has_part);

        if let Some(fingerprint) = multimodal_fingerprint {
            start_key_part(&key_input, &mut has_part);
            key_input.push_str("mm:");
            key_input.push_str(fingerprint);
        }

        append_family_shape_fields(family, body, &mut key_input, &mut has_part);

        Some(has_part.finish(AI_SEMANTIC_CACHE_EXACT_KEY_DOMAIN, &key_input))
    }

    fn build_semantic_scope_key(
        &self,
        ctx: &RequestContext,
        request_headers: &HashMap<String, String>,
        body: &Value,
        multimodal_fingerprint: Option<&str>,
        response_policy: &ReplayPolicyWitness,
    ) -> Option<String> {
        let family = classify_cache_request_family(body)?;
        let mut key_input = String::with_capacity(512);
        let mut has_part = KeyParts::new();

        append_identity_key_parts(
            self,
            ctx,
            request_headers,
            body,
            family,
            response_policy,
            &mut key_input,
            &mut has_part,
        )?;
        append_family_semantic_role_scope(family, body, &mut key_input, &mut has_part)?;
        append_family_conversation_state(family, body, &mut key_input, &mut has_part)?;
        append_family_instruction_scope(family, body, &mut key_input, &mut has_part);

        if let Some(fingerprint) = multimodal_fingerprint {
            start_key_part(&key_input, &mut has_part);
            key_input.push_str("mm:");
            key_input.push_str(fingerprint);
        }

        append_family_shape_fields(family, body, &mut key_input, &mut has_part);

        Some(has_part.finish(AI_SEMANTIC_CACHE_SCOPE_KEY_DOMAIN, &key_input))
    }

    /// Build the embedding input from family-correct user/prompt text only.
    ///
    /// Instruction, tool, model, and generation-control state stay in the
    /// semantic scope key so similar prompts cannot cross incompatible
    /// policy/output contexts.
    fn build_semantic_input(&self, body: &Value) -> Option<String> {
        let family = classify_cache_request_family(body)?;
        let input = build_family_semantic_input(family, body)?;
        let normalized = input.trim();
        if normalized.is_empty() {
            None
        } else {
            Some(normalized.to_string())
        }
    }

    /// Compute an embedding with bounded outbound concurrency and singleflight
    /// coalescing.
    ///
    /// Identical concurrent misses (same normalized input) share one outbound
    /// embedding request: the first caller is the leader, later callers are
    /// followers that await the leader's published result. Distinct concurrent
    /// inputs are additionally capped by [`Self::embedding_semaphore`] so a burst
    /// cannot fan out more than [`MAX_CONCURRENT_EMBEDDINGS`] simultaneous
    /// outbound requests. Cancellation is election-safe: a leader that is
    /// dropped before publishing frees its slot (via [`EmbeddingFlightCleanup`])
    /// and closes its channel, so waiters re-enter the map and elect exactly one
    /// replacement leader rather than each issuing a duplicate outbound call.
    /// Admission and follower waits share one bound derived from the configured
    /// embedding timeout ([`Self::embedding_singleflight_wait`], clamped by
    /// [`EMBEDDING_SINGLEFLIGHT_WAIT`]). A timeout bypasses
    /// semantic lookup for that follower without evicting the live leader, so it
    /// cannot create duplicate outbound work. One shared success or failure is
    /// published to all waiters on each completed leadership.
    async fn compute_embedding(
        &self,
        input: &str,
        proxy_hops: Option<u8>,
    ) -> Result<EmbeddingPoint, String> {
        if self.semantic.is_none() {
            return Err("semantic similarity is disabled".to_string());
        }

        // Coalesce by input hash: the embedding depends only on the input text,
        // so identical inputs (regardless of scope) share one computation.
        let flight_key = hex::encode(Sha256::digest(input.as_bytes()));

        for _attempt in 0..EMBEDDING_SINGLEFLIGHT_MAX_RETRIES {
            // Resolve leader/follower without holding the DashMap shard guard
            // across any `.await`.
            let role = match self.embedding_flights.entry(flight_key.clone()) {
                dashmap::mapref::entry::Entry::Occupied(occupied) => {
                    EmbeddingFlightRole::Follower(occupied.get().rx.clone())
                }
                dashmap::mapref::entry::Entry::Vacant(vacant) => {
                    let (tx, rx) = watch::channel::<Option<Arc<EmbeddingResult>>>(None);
                    let slot = Arc::new(EmbeddingFlightSlot { rx });
                    vacant.insert(Arc::clone(&slot));
                    EmbeddingFlightRole::Leader { tx, slot }
                }
            };

            match role {
                EmbeddingFlightRole::Leader { tx, slot } => {
                    // Free the slot on completion OR cancellation so waiters can
                    // elect a replacement rather than stampeding.
                    let _cleanup = EmbeddingFlightCleanup {
                        map: Arc::clone(&self.embedding_flights),
                        key: flight_key,
                        slot,
                    };
                    // Publish admission failures as well as provider outcomes so
                    // followers never wait on a leader stuck behind saturation.
                    let shared = match self.acquire_embedding_permit().await {
                        Ok(_permit) => {
                            Arc::new(self.compute_embedding_inner(input, proxy_hops).await)
                        }
                        Err(error) => Arc::new(Err(error)),
                    };
                    // Publish one shared success/failure to every waiter.
                    let _ = tx.send(Some(Arc::clone(&shared)));
                    return (*shared).clone();
                }
                EmbeddingFlightRole::Follower(mut rx) => {
                    let wait_deadline = Instant::now() + self.embedding_singleflight_wait();
                    loop {
                        // Bind the cloned value so the borrow guard drops before
                        // the wait below re-borrows `rx`.
                        let latest = (*rx.borrow_and_update()).clone();
                        if let Some(shared) = latest {
                            return (*shared).clone();
                        }
                        let remaining = wait_deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(
                                "embedding singleflight leader exceeded follower wait bound"
                                    .to_string(),
                            );
                        }
                        match tokio::time::timeout(remaining, rx.changed()).await {
                            Ok(Ok(())) => continue,
                            Ok(Err(_)) => {
                                // Leader vanished before publishing; re-elect.
                                break;
                            }
                            Err(_) => {
                                // The leader still owns the slot. Bypass this
                                // follower rather than stealing a live flight
                                // and issuing a duplicate outbound request.
                                return Err(
                                    "embedding singleflight leader exceeded follower wait bound"
                                        .to_string(),
                                );
                            }
                        }
                    }
                }
            }
        }

        // Exhausted re-election budget under a leader-cancellation storm: still
        // honor the per-instance semaphore for one final bounded attempt.
        let _permit = self.acquire_embedding_permit().await?;
        self.compute_embedding_inner(input, proxy_hops).await
    }

    /// Bound time spent waiting for embedding admission as well as provider I/O.
    async fn acquire_embedding_permit(&self) -> Result<tokio::sync::SemaphorePermit<'_>, String> {
        match tokio::time::timeout(
            self.embedding_singleflight_wait(),
            self.embedding_semaphore.acquire(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err("embedding concurrency admission is closed".to_string()),
            Err(_) => Err("embedding concurrency admission wait exceeded bound".to_string()),
        }
    }

    /// Effective bound for embedding admission and singleflight follower waits.
    ///
    /// Derived from the configured `semantic_embedding_timeout_ms` rather than
    /// the fixed [`EMBEDDING_SINGLEFLIGHT_WAIT`] ceiling: a leader's own worst
    /// case is one admission wait plus one provider call. A follower budget of
    /// twice the per-call timeout leaves one provider-timeout's admission
    /// cushion while still coalescing useful work. Using the bare ceiling would
    /// let a saturated embedding lane stall
    /// a proxied request for six times the timeout the operator configured
    /// (30s vs the 5s default) before the request falls through to its normal
    /// backend dispatch. The test override, when set, still wins.
    fn embedding_singleflight_wait(&self) -> Duration {
        let override_ms = self
            .embedding_singleflight_wait_override_ms
            .load(Ordering::Relaxed);
        if override_ms > 0 {
            return Duration::from_millis(override_ms);
        }
        let Some(semantic) = self.semantic.as_ref() else {
            return EMBEDDING_SINGLEFLIGHT_WAIT;
        };
        let leader_budget = semantic.request_timeout.saturating_mul(2);
        leader_budget.min(EMBEDDING_SINGLEFLIGHT_WAIT)
    }

    async fn compute_embedding_inner(
        &self,
        input: &str,
        proxy_hops: Option<u8>,
    ) -> Result<EmbeddingPoint, String> {
        let semantic = self
            .semantic
            .as_ref()
            .ok_or_else(|| "semantic similarity is disabled".to_string())?;

        let payload = build_embedding_request_payload(semantic, input);

        let mut request = self
            .http_client
            .get()
            .map_err(|err| format!("embedding request failed: {err}"))?
            .post(&semantic.endpoint)
            .timeout(semantic.request_timeout)
            .json(&payload);

        if let Some(auth_value) = &semantic.auth_value {
            request = request.header(semantic.auth_header.clone(), auth_value.clone());
        }
        // An embedding endpoint that resolves back to the gateway is refused at
        // the proxy hop limit like a looping route (issue #6128). A coalesced
        // flight carries the hop count of the request that leads it.
        request = crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(request, proxy_hops);

        let response = self
            .http_client
            .execute_redacted(
                request,
                "ai_semantic_cache_embedding",
                &semantic.redacted_endpoint,
            )
            .await
            .map_err(|err| format!("embedding request failed: {err}"))?;

        if !response.status().is_success() {
            return Err(format!(
                "embedding endpoint returned HTTP {}",
                response.status()
            ));
        }

        if response
            .content_length()
            .is_some_and(|length| length > MAX_EMBEDDING_RESPONSE_BYTES as u64)
        {
            return Err(format!(
                "embedding response invalid: declared body exceeds {MAX_EMBEDDING_RESPONSE_BYTES} bytes"
            ));
        }
        let body = read_response_body_bounded(response, MAX_EMBEDDING_RESPONSE_BYTES)
            .await
            .map_err(|err| format!("embedding response invalid: bounded read failed: {err}"))?;
        let body: Value = serde_json::from_slice(&body)
            .map_err(|err| format!("embedding response parse failed: {err}"))?;
        let values = parse_embedding_response(&body, semantic.output_dimension)
            .map_err(|err| format!("embedding response invalid: {err}"))?;
        // Validate/normalize before learning the instance dimension so an
        // invalid first provider response cannot permanently pin a dimension
        // and reject later valid vectors.
        let point = EmbeddingPoint::from_raw(values)
            .map_err(|err| format!("embedding response invalid: {err}"))?;
        let dimension = point.values.len();
        let learned = self.embedding_dimension.get_or_init(|| dimension);
        if *learned != dimension {
            return Err(format!(
                "embedding response invalid: dimension changed from {} to {dimension}",
                *learned
            ));
        }
        Ok(point)
    }

    fn lookup_semantic(
        &self,
        scope_key: &str,
        embedding: &EmbeddingPoint,
    ) -> Option<(CachedResponse, f32)> {
        let semantic = self.semantic.as_ref()?;
        let snapshot = self.vector_index.load_full()?;
        let mut search = HnswSearch::default();
        let now = Instant::now();

        for item in snapshot.index.search(embedding, &mut search) {
            let similarity = 1.0 - item.distance;
            if similarity < semantic.similarity_threshold {
                break;
            }
            // The HNSW snapshot is shared by all scopes, so nearest-neighbor
            // search can surface other tenants/models first. Keep the exact
            // scope check; the tradeoff is a safe false miss when same-scope
            // candidates fall outside the configured search window.
            if item.value.scope_key != scope_key {
                continue;
            }
            let Some(entry) = self.cache.get(&item.value.cache_key) else {
                continue;
            };
            if now.duration_since(entry.inserted_at) >= self.ttl {
                continue;
            }
            return Some((
                CachedResponse {
                    status_code: entry.status_code,
                    headers: entry.headers.clone(),
                    body: entry.body.clone(),
                },
                similarity,
            ));
        }

        None
    }

    /// Fresh exact entry from this process's map. An expired one is removed.
    fn lookup_local_exact(&self, cache_key: &str) -> Option<CachedResponse> {
        let entry = self.cache.get(cache_key)?;
        if Instant::now().duration_since(entry.inserted_at) < self.ttl {
            return Some(CachedResponse {
                status_code: entry.status_code,
                headers: entry.headers.clone(),
                body: entry.body.clone(),
            });
        }
        // Expired — remove. Lease releases when `removed` drops (including
        // when the embedding guard fails after remove succeeds).
        let observed_generation = entry.generation;
        drop(entry);
        if let Some(removed) =
            Self::remove_expired_entry_with_hook(&self.cache, cache_key, observed_generation, || {})
            && removed.embedding.is_some()
        {
            self.mark_vector_index_dirty();
            self.signal_vector_index_refresh_if_due();
        }
        None
    }

    /// Fresh exact entry this process holds: its own first, then a copy.
    fn lookup_in_memory_exact(
        &self,
        cache_key: &str,
        after_expiry_check: impl FnOnce(),
    ) -> Option<CachedResponse> {
        if let Some(cached) = self.lookup_local_exact(cache_key) {
            return Some(cached);
        }
        let copy = self.peer_copies.as_ref()?.entries.get(cache_key)?;
        if copy.is_fresh(self.ttl) {
            return Some(copy.response.clone());
        }
        after_expiry_check();
        // Not removed: by now the key could hold a fresh copy.
        copy.retired.store(true, Ordering::Relaxed);
        None
    }

    /// Keep a copy of an admitted Redis hit, if copies are enabled. Skipped
    /// while another admission or a sweep is under way, or evicted copies still
    /// take up the room; the next hit tries again.
    fn keep_peer_copy(&self, cache_key: &str, hit: &PeerCopy, after_insert: impl FnOnce()) {
        let Some(copies) = self.peer_copies.as_ref() else {
            return;
        };
        let bytes = hit.weight(cache_key) as usize;
        if bytes > copies.limit {
            return;
        }
        self.run_store_post_admit_hook();
        let Ok(_admission) = copies.admission.try_lock() else {
            return;
        };
        if let Some(current) = copies.entries.get(cache_key) {
            // The first fresh copy stays: this one may come from an older read.
            if current.is_fresh(self.ttl) {
                return;
            }
            // Never replace a copy in place. If a local store removed the new one
            // before moka counted it, moka would subtract its weight in place of
            // the old one's, and its total would stay wrong.
            copies.entries.invalidate(cache_key);
        }
        let Some(lease) = copies.reserve(bytes) else {
            return;
        };
        let copy = PeerCopy {
            response: CachedResponse {
                // The decoded body can own up to twice its length.
                body: Bytes::copy_from_slice(&hit.response.body),
                ..hit.response.clone()
            },
            retired: AtomicBool::new(false),
            _lease: Some(lease),
            ..*hit
        };
        copies.entries.insert(cache_key.to_string(), Arc::new(copy));
        after_insert();
        // A local store fills the local map and then removes the copy, so either
        // it removes this one or its entry is visible here.
        if self.cache.contains_key(cache_key) {
            copies.entries.invalidate(cache_key);
        }
        // Evict now. Left alone, up to 64 inserts wait before the limit applies.
        copies.entries.run_pending_tasks();
    }

    /// Answer an exact hit, local or Redis.
    fn replay_exact_hit(&self, ctx: &mut RequestContext, cached: CachedResponse) -> PluginResult {
        let mut headers = cached.headers;
        headers.insert("x-ai-cache-status".to_string(), "HIT".to_string());
        self.clear_instance_staging(ctx);
        self.set_cache_status(ctx, "HIT");
        PluginResult::RejectBinary {
            status_code: cached.status_code,
            body: cached.body,
            headers,
        }
    }

    fn mark_vector_index_dirty(&self) {
        if self.semantic.is_some() {
            self.vector_index_dirty.store(true, Ordering::Relaxed);
            // Cheap hot-path signal only; the lifecycle-owned worker rebuilds.
            self.rebuild_signal.notify_one();
        }
    }

    /// Byte cap for a Redis-stored envelope before allocation.
    ///
    /// The stored value is a `SerializableCacheEntry` JSON document whose
    /// response body is serialized as a JSON byte array (up to ~4x its raw
    /// length) plus sanitized headers, status, integrity tag, and version
    /// framing. Bound the transfer generously above that expansion, then clamp
    /// to [`MAX_REDIS_VALUE_BYTES_HARD_CAP`] so checked Redis index conversion
    /// never sees a saturating `usize::MAX` cap. The exact per-entry limit is
    /// re-checked against `max_entry_size_bytes` on the decoded body in
    /// [`Self::classify_redis_hit`].
    fn redis_value_byte_cap(&self) -> usize {
        let expanded = self
            .max_entry_size_bytes
            .checked_mul(6)
            .and_then(|v| v.checked_add(64 * 1024))
            .unwrap_or(MAX_REDIS_VALUE_BYTES_HARD_CAP);
        expanded.min(MAX_REDIS_VALUE_BYTES_HARD_CAP)
    }

    /// Inline-test view of [`Self::classify_redis_hit`]: the sanitized
    /// response to serve, or `None` for any refusal.
    #[cfg(test)]
    fn admit_redis_hit(
        &self,
        entry: SerializableCacheEntry,
        redis_key: &str,
    ) -> Option<CachedResponse> {
        match self.classify_redis_hit(entry, redis_key) {
            RedisHitVerdict::Admit(cached) => Some(cached.response),
            RedisHitVerdict::NotFresh | RedisHitVerdict::Invalid => None,
        }
    }

    /// Re-apply the full store-side admission contract to a Redis hit before
    /// replaying it, and classify the envelope.
    ///
    /// Redis is untrusted storage shared across gateway versions and other
    /// writers. Successful deserialization is not proof of a value this gateway
    /// wrote: a tampered, stale, foreign, or cross-version entry must not let
    /// the gateway emit an oversized, non-JSON, wrong-status, or unsanitized
    /// (cookie/auth-bearing) response. Authenticity is verified with an HMAC
    /// bound to the full cached status/header/body envelope and the Redis
    /// namespace/key context before any other admission check.
    ///
    /// Authenticity is decided first. Only an inauthentic, cross-version, or
    /// store-inadmissible envelope is [`RedisHitVerdict::Invalid`] (and
    /// quarantined by the caller). An authentic envelope that is merely outside
    /// its validity window — expired, or sealed further ahead of this
    /// replica's clock than [`REDIS_SEAL_CLOCK_SKEW_ALLOWANCE_SECONDS`] — is
    /// [`RedisHitVerdict::NotFresh`]: a plain miss that never deletes another
    /// replica's valid entry because of ordinary NTP slew.
    fn classify_redis_hit(
        &self,
        entry: SerializableCacheEntry,
        redis_key: &str,
    ) -> RedisHitVerdict {
        // Fail closed when Redis mode cannot authenticate.
        let Some(integrity_key) = self.redis_integrity_key.as_ref() else {
            return RedisHitVerdict::Invalid;
        };
        // Schema/version gate: reject envelopes not written by this version.
        if entry.version != SEMANTIC_CACHE_ENTRY_VERSION {
            return RedisHitVerdict::Invalid;
        }
        let Some(provided_mac_hex) = entry.integrity.as_deref() else {
            return RedisHitVerdict::Invalid;
        };
        let Ok(provided_mac) = hex::decode(provided_mac_hex) else {
            return RedisHitVerdict::Invalid;
        };
        let Some(expected_mac) = compute_redis_envelope_mac(
            integrity_key,
            &RedisEnvelopeMacInput {
                redis_key,
                version: entry.version,
                sealed_at_epoch_seconds: entry.sealed_at_epoch_seconds,
                status_code: entry.status_code,
                headers: &entry.headers,
                body: &entry.body,
            },
        ) else {
            return RedisHitVerdict::Invalid;
        };
        if !constant_time_eq(&provided_mac, &expected_mac) {
            return RedisHitVerdict::Invalid;
        }
        // Freshness. The MAC proves a writer holding the integrity key, so a
        // small future seal is clock skew, not forgery: admit it as age zero.
        let now = Instant::now();
        let Some(remaining) = redis_seal_remaining(entry.sealed_at_epoch_seconds, self.ttl) else {
            return RedisHitVerdict::NotFresh;
        };
        // Status: same 2xx contract as the store path (exclude 204/205, which
        // carry no body).
        if !(200..300).contains(&entry.status_code) || matches!(entry.status_code, 204 | 205) {
            return RedisHitVerdict::Invalid;
        }
        // Hard per-entry body-size cap.
        if entry.body.len() > self.max_entry_size_bytes {
            return RedisHitVerdict::Invalid;
        }
        // Content-type must be JSON-compatible and not an event stream, mirroring
        // the store path. An absent content-type is rejected: the store path only
        // admits JSON responses, so a hit lacking one is not a value we wrote.
        let content_type = entry.headers.iter().find_map(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                .then_some(value.as_str())
        });
        match content_type {
            Some(ct) if is_json_content_type(ct) && !is_event_stream_content_type(ct) => {}
            _ => return RedisHitVerdict::Invalid,
        }
        // Retention directives: the store path never retains a response whose
        // origin forbade it, so a hit carrying one is not a value we wrote.
        // (`Set-Cookie` is stripped by the re-sanitization below instead.)
        if cache_control_has_directive(&entry.headers, &["no-store", "private"]) {
            return RedisHitVerdict::Invalid;
        }
        // Body must be syntactically valid JSON.
        if serde_json::from_slice::<Value>(&entry.body).is_err() {
            return RedisHitVerdict::Invalid;
        }
        // Re-sanitize headers: a foreign writer could have injected Set-Cookie /
        // authorization headers even though this gateway's store path strips
        // them before writing.
        let headers = sanitize_cached_headers(&entry.headers);
        RedisHitVerdict::Admit(PeerCopy {
            response: CachedResponse {
                status_code: entry.status_code,
                headers,
                body: Bytes::from(entry.body),
            },
            sealed_at_epoch_seconds: entry.sealed_at_epoch_seconds,
            expires_at: now.checked_add(remaining),
            retired: AtomicBool::new(false),
            _lease: None,
        })
    }

    /// Apply a Redis quarantine compare-and-delete outcome (production and test
    /// seam).
    ///
    /// Success (including a proven mismatch) clears the key's local marker,
    /// releasing the in-flight claim. Failure keeps a fingerprint+TTL marker
    /// and emits a rate-limited redacted warning. Never converts a miss into a
    /// hit; never logs key/payload material.
    fn apply_redis_quarantine_delete_outcome(
        &self,
        cache_key: &str,
        fingerprint: [u8; 32],
        delete_ok: bool,
    ) {
        if delete_ok {
            self.redis_quarantine.clear(cache_key);
            return;
        }
        let now = Instant::now();
        self.redis_quarantine
            .record_delete_failure(cache_key, fingerprint, now);
        self.redis_quarantine
            .maybe_warn_delete_failure(self.instance_id, self.created_at);
    }

    /// Quarantine an inadmissible Redis entry only if its raw bytes have not
    /// changed since lookup, then map the outcome through
    /// [`Self::apply_redis_quarantine_delete_outcome`]. Withheld maintenance
    /// permissions or a server connection limit install the same local marker
    /// without making Redis unavailable; the bounded helper distinguishes them
    /// from I/O failures.
    ///
    /// The caller must already hold the key's in-flight claim
    /// ([`RedisQuarantineSuppressor::try_claim`]), which collapses concurrent
    /// requests on one poisoned key to a single dial. The dial semaphore then
    /// bounds distinct poisoned keys. When every permit is taken this request
    /// does not wait: it leaves the claim in place, so the key is suppressed
    /// until the marker expires and is reconsidered afterwards.
    async fn quarantine_invalid_redis_entry(
        &self,
        redis: &RedisRateLimitClient,
        redis_key: &str,
        cache_key: &str,
        fingerprint: [u8; 32],
        observed_value: &[u8],
    ) {
        let Ok(_dial_permit) = self.redis_quarantine_dials.try_acquire() else {
            self.redis_quarantine.note_suppression();
            return;
        };
        // A false result means a concurrent writer changed or removed the
        // value. That is a successful race outcome: leave the replacement
        // untouched and allow a later lookup to reconsider it.
        let delete_ok = redis
            .delete_if_value_matches_bounded(redis_key, observed_value)
            .await
            .is_ok();
        self.apply_redis_quarantine_delete_outcome(cache_key, fingerprint, delete_ok);
    }

    async fn build_vector_snapshot(
        cache: Arc<DashMap<String, CacheEntry>>,
        ttl: Duration,
        max_candidates: usize,
        cache_budget: Arc<ByteBudget>,
        rebuild_reserved_bytes: Arc<AtomicUsize>,
    ) -> Result<VectorRebuildOutcome, tokio::task::JoinError> {
        tokio::task::spawn_blocking(move || {
            // HnswMap is immutable, so local semantic inserts/removals are
            // made visible in batches. The dirty flag is cleared before this
            // snapshot; any concurrent insert that races this scan re-dirties
            // the index and schedules a later rebuild.
            //
            // First measure the current live semantic set without allocating
            // candidate vectors, then reserve its full estimated peak before
            // any rebuild-owned key/value clones are created. The map can
            // change between passes, so the collection pass independently
            // measures each current entry and admits it only when the running
            // peak remains within the amount already reserved. A concurrent
            // insert can therefore be skipped, but can never make the rebuild
            // allocate or index more points than were charged.
            let now = Instant::now();
            let mut peak_estimate = 0usize;
            for entry in cache.iter() {
                if now.duration_since(entry.inserted_at) >= ttl {
                    continue;
                }
                let (Some(scope_key), Some(embedding)) =
                    (entry.semantic_scope_key.as_ref(), entry.embedding.as_ref())
                else {
                    continue;
                };
                let cache_key = entry.key();
                peak_estimate = peak_estimate.saturating_add(estimate_hnsw_point_peak_bytes(
                    embedding, cache_key, scope_key,
                ));
            }

            if peak_estimate == 0 {
                return VectorRebuildOutcome::Empty;
            }

            // Reserve the measured live peak BEFORE allocating candidate
            // vectors. Because the old published generation still holds its
            // own lease against this same budget, `try_acquire` only succeeds
            // when entries + old snapshot + this candidate's peak all fit
            // under `max_total_size_bytes`.
            let Some(lease) = cache_budget.try_acquire(peak_estimate) else {
                return VectorRebuildOutcome::BudgetExhausted;
            };
            rebuild_reserved_bytes.store(peak_estimate, Ordering::Release);

            let mut points: Vec<EmbeddingPoint> = Vec::new();
            let mut values: Vec<VectorEntry> = Vec::new();
            let mut collected_peak = 0usize;
            let mut retained_estimate = 0usize;
            for entry in cache.iter() {
                if now.duration_since(entry.inserted_at) >= ttl {
                    continue;
                }
                let (Some(scope_key), Some(embedding)) =
                    (entry.semantic_scope_key.as_ref(), entry.embedding.as_ref())
                else {
                    continue;
                };
                let cache_key = entry.key();
                let point_peak = estimate_hnsw_point_peak_bytes(embedding, cache_key, scope_key);
                let next_peak = collected_peak.saturating_add(point_peak);
                if next_peak > peak_estimate {
                    continue;
                }
                collected_peak = next_peak;
                retained_estimate = retained_estimate.saturating_add(
                    estimate_hnsw_point_retained_bytes(embedding, cache_key, scope_key),
                );
                // `embedding.clone()` only bumps the `Arc<[f32]>` refcount, so
                // the scan does not duplicate the cache's float allocation.
                points.push(embedding.clone());
                values.push(VectorEntry {
                    cache_key: cache_key.clone(),
                    scope_key: scope_key.clone(),
                });
            }

            if points.is_empty() {
                return VectorRebuildOutcome::Empty;
            }

            // Hold the full peak lease ACROSS `build`, which allocates internal
            // construction copies; keeping the reservation live means those
            // copies stay inside the cap instead of escaping it.
            let index = HnswBuilder::default()
                .ef_search(max_candidates)
                .ef_construction(max_candidates.max(100))
                .seed(0)
                .build(points, values);

            // Construction temporaries are freed once `build` returns; shrink
            // the lease down to the published generation footprint.
            let retained = retained_estimate.min(peak_estimate);
            lease.shrink_to(retained);
            rebuild_reserved_bytes.store(retained, Ordering::Release);
            VectorRebuildOutcome::Built {
                index,
                lease,
                accounted_bytes: retained,
            }
        })
        .await
    }

    fn store_vector_snapshot_result(
        build_result: Result<VectorRebuildOutcome, tokio::task::JoinError>,
        vector_index: &ArcSwapOption<VectorSnapshot>,
        dirty: &AtomicBool,
        rebuild_reserved_bytes: &AtomicUsize,
    ) {
        rebuild_reserved_bytes.store(0, Ordering::Release);
        match build_result {
            Ok(VectorRebuildOutcome::Built {
                index,
                lease,
                accounted_bytes,
            }) => {
                vector_index.store(Some(Arc::new(VectorSnapshot {
                    index,
                    accounted_bytes,
                    _budget_lease: lease,
                })));
            }
            Ok(VectorRebuildOutcome::Empty) => {
                vector_index.store(None);
            }
            Ok(VectorRebuildOutcome::BudgetExhausted) => {
                // Keep the previous published generation; retry when space
                // frees (TTL eviction / entry release).
                dirty.store(true, Ordering::Release);
                debug!(
                    "ai_semantic_cache: semantic vector rebuild skipped; cache byte budget exhausted"
                );
            }
            Err(err) => {
                // Join/cancellation drops any candidate lease held inside the
                // aborted blocking task; re-dirty so a later pass retries.
                dirty.store(true, Ordering::Release);
                debug!(
                    error = %err,
                    "ai_semantic_cache: semantic vector index rebuild task failed"
                );
            }
        }
    }

    /// Synchronously rebuild the semantic vector snapshot. Used only by the
    /// external test crate via `_test_support::rebuild_ai_semantic_cache_vector_index`.
    /// The `--lib --tests` build cannot see that caller (it lives in a separate
    /// integration-test crate), so it would otherwise flag this as dead code
    /// and fail `clippy -D warnings`; `allow(dead_code)` documents the real
    /// (external) use site.
    ///
    /// Returns the peak `cache_budget.used()` observed while the previous
    /// published generation and the candidate rebuild lease overlapped (when
    /// both were non-zero).
    pub(crate) async fn rebuild_vector_index_for_tests(&self) -> usize {
        let Some(semantic) = self.semantic.as_ref() else {
            return self.cache_budget.used();
        };

        while self
            .vector_index_rebuild_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            tokio::task::yield_now().await;
        }

        self.vector_index_dirty.store(false, Ordering::Release);
        // Keep the previous generation alive so peak (old + candidate) is
        // observable while the rebuild lease is outstanding.
        let previous = self.vector_index.load_full();
        let build_result = Self::build_vector_snapshot(
            Arc::clone(&self.cache),
            self.ttl,
            semantic.max_candidates,
            Arc::clone(&self.cache_budget),
            Arc::clone(&self.rebuild_reserved_bytes),
        )
        .await;
        let peak_used = self.cache_budget.used();
        Self::store_vector_snapshot_result(
            build_result,
            self.vector_index.as_ref(),
            self.vector_index_dirty.as_ref(),
            self.rebuild_reserved_bytes.as_ref(),
        );
        drop(previous);
        self.last_vector_rebuild
            .store(monotonic_elapsed_secs(self.created_at), Ordering::Release);
        self.vector_index_rebuild_running
            .store(false, Ordering::Release);
        peak_used
    }

    /// Tracked budget usage and the sum of retained entry + published vector
    /// generation + in-flight rebuild reservation bytes. External tests assert
    /// these stay equal after concurrent stores and rebuilds.
    #[allow(dead_code)]
    pub(crate) fn size_accounting_snapshot_for_tests(&self) -> (usize, usize) {
        let tracked = self.cache_budget.used();
        let entries = self
            .cache
            .iter()
            .map(|entry| entry.approx_size)
            .fold(0usize, usize::saturating_add);
        let published = self
            .vector_index
            .load_full()
            .map(|snapshot| snapshot.accounted_bytes)
            .unwrap_or(0);
        let rebuild = self.rebuild_reserved_bytes.load(Ordering::Acquire);
        (
            tracked,
            entries.saturating_add(published).saturating_add(rebuild),
        )
    }

    /// Published HNSW generation bytes currently charged to `cache_budget`.
    pub(crate) fn vector_snapshot_accounted_bytes_for_tests(&self) -> usize {
        self.vector_index
            .load_full()
            .map(|snapshot| snapshot.accounted_bytes)
            .unwrap_or(0)
    }

    /// Aggregate retained-byte budget usage (entries + vector generations).
    pub(crate) fn cache_budget_used_for_tests(&self) -> usize {
        self.cache_budget.used()
    }

    /// Force a rebuild reservation attempt that cannot fit, then confirm the
    /// candidate lease is not retained. Returns whether the budget rejected
    /// the reservation (and dirty was re-armed).
    pub(crate) async fn force_vector_rebuild_budget_failure_for_tests(&self) -> bool {
        let Some(semantic) = self.semantic.as_ref() else {
            return false;
        };
        while self
            .vector_index_rebuild_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            tokio::task::yield_now().await;
        }
        self.vector_index_dirty.store(false, Ordering::Release);
        let before = self.cache_budget.used();
        // Saturate remaining budget so the rebuild estimate cannot acquire.
        let filler = self
            .cache_budget
            .try_acquire(self.max_total_size_bytes.saturating_sub(before).max(1));
        let build_result = Self::build_vector_snapshot(
            Arc::clone(&self.cache),
            self.ttl,
            semantic.max_candidates,
            Arc::clone(&self.cache_budget),
            Arc::clone(&self.rebuild_reserved_bytes),
        )
        .await;
        let rejected = matches!(build_result, Ok(VectorRebuildOutcome::BudgetExhausted))
            && self.rebuild_reserved_bytes.load(Ordering::Acquire) == 0;
        Self::store_vector_snapshot_result(
            build_result,
            self.vector_index.as_ref(),
            self.vector_index_dirty.as_ref(),
            self.rebuild_reserved_bytes.as_ref(),
        );
        drop(filler);
        self.vector_index_rebuild_running
            .store(false, Ordering::Release);
        rejected && self.cache_budget.used() == before
    }

    /// Whether the semantic vector snapshot is marked dirty. Used to prove
    /// same-key replacement still dirties when embeddings are gained or lost.
    pub(crate) fn vector_index_dirty_for_tests(&self) -> bool {
        self.vector_index_dirty.load(Ordering::Relaxed)
    }

    /// Clear the dirty flag without rebuilding so tests can assert a subsequent
    /// store re-dirties the index.
    pub(crate) fn clear_vector_index_dirty_for_tests(&self) {
        self.vector_index_dirty.store(false, Ordering::Release);
    }

    /// Hold or release the detached rebuild guard so tests can observe the
    /// dirtying side effect without racing the asynchronous rebuild that
    /// normally consumes the flag immediately.
    pub(crate) fn set_vector_index_rebuild_blocked_for_tests(&self, blocked: bool) {
        self.vector_index_rebuild_running
            .store(blocked, Ordering::Release);
    }

    /// Backdate every retained entry past TTL so a forced cleanup pass expires
    /// them without sleeping on the wall clock.
    pub(crate) fn expire_all_entries_for_tests(&self) {
        let age = self.ttl.saturating_add(Duration::from_secs(1));
        let past = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
        for mut entry in self.cache.iter_mut() {
            entry.inserted_at = past;
        }
    }

    /// Servable in-memory copies, the charged bytes of all, and the entry count
    /// including expired ones not yet reclaimed. `None` when disabled.
    pub(crate) fn peer_copies_for_tests(&self) -> Option<(u64, u64, u64)> {
        let copies = self.peer_copies.as_ref()?;
        let (mut servable, mut bytes) = (0, 0);
        for (key, copy) in &copies.entries {
            servable += u64::from(copy.is_fresh(self.ttl));
            bytes += u64::from(copy.weight(&key));
        }
        Some((servable, bytes, copies.entries.entry_count()))
    }

    /// The copy under `cache_key`, alive until its memory is freed.
    pub(crate) fn peer_copy_for_tests(
        &self,
        cache_key: &str,
    ) -> Option<Weak<dyn Any + Send + Sync>> {
        let mut copies = self.peer_copies.as_ref()?.entries.iter();
        let (_, copy) = copies.find(|(key, _)| key.as_str() == cache_key)?;
        let copy: Arc<dyn Any + Send + Sync> = copy;
        Some(Arc::downgrade(&copy))
    }

    /// Move the seal time of every copy, as a wall-clock step of the opposite
    /// sign would, and let `elapsed` pass on the monotonic clock.
    pub(crate) fn shift_peer_copies_for_tests(&self, seconds: i64, elapsed: Duration) {
        let Some(copies) = self.peer_copies.as_ref() else {
            return;
        };
        for (key, copy) in &copies.entries {
            let copy = PeerCopy {
                response: copy.response.clone(),
                sealed_at_epoch_seconds: copy
                    .sealed_at_epoch_seconds
                    .saturating_add_signed(seconds),
                expires_at: copy
                    .expires_at
                    .map(|at| at.checked_sub(elapsed).unwrap_or_else(Instant::now)),
                retired: AtomicBool::new(copy.retired.load(Ordering::Relaxed)),
                _lease: copy._lease.clone(),
            };
            copies.entries.insert((*key).clone(), Arc::new(copy));
        }
    }

    /// Admit a hit that by the wall clock was sealed just now, but had only
    /// `remaining` left when Redis was read: the clock stepped back since.
    pub(crate) fn keep_peer_copy_for_tests(
        &self,
        cache_key: &str,
        body: &'static [u8],
        remaining: Duration,
        after_insert: impl FnOnce(),
    ) {
        let hit = PeerCopy {
            response: CachedResponse {
                status_code: 200,
                headers: HashMap::new(),
                body: Bytes::from_static(body),
            },
            sealed_at_epoch_seconds: current_epoch_seconds(),
            expires_at: Instant::now().checked_add(remaining),
            retired: AtomicBool::new(false),
            _lease: None,
        };
        self.keep_peer_copy(cache_key, &hit, after_insert);
    }

    pub(crate) fn lookup_in_memory_for_tests(
        &self,
        cache_key: &str,
        after_expiry_check: impl FnOnce(),
    ) -> Option<Bytes> {
        let cached = self.lookup_in_memory_exact(cache_key, after_expiry_check)?;
        Some(cached.body)
    }

    pub(crate) fn sweep_peer_copies_for_tests(&self, after_expiry_check: impl Fn()) {
        if let Some(copies) = &self.peer_copies {
            copies.sweep(self.ttl, after_expiry_check);
        }
    }

    /// The Redis value a writer holding this instance's integrity key would
    /// have stored `sealed_seconds_ago`.
    pub(crate) fn redis_value_sealed_ago_for_tests(
        &self,
        redis_key: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
        sealed_seconds_ago: u64,
    ) -> Option<Vec<u8>> {
        let sealed_at = current_epoch_seconds().checked_sub(sealed_seconds_ago)?;
        let entry = self.seal_redis_entry_at(redis_key, 200, headers, body, sealed_at)?;
        serde_json::to_vec(&entry).ok()
    }

    /// Bypass the cleanup throttle and run one cleanup sweep synchronously,
    /// so the sweep has completed by the time this returns (the production
    /// hot path schedules it through [`Self::signal_cleanup_if_due`]).
    pub(crate) fn force_cleanup_for_tests(&self) {
        self.last_cleanup.store(u64::MAX, Ordering::Relaxed);
        if self.try_claim_cleanup_interval()
            && Self::run_cleanup(&self.cache, self.ttl, self.max_entries)
        {
            self.mark_vector_index_dirty();
        }
    }

    /// Install (or clear) the `store_post_admit_hook` callback. Used by external
    /// tests to park concurrent stores that have already reserved leases, and
    /// Redis hits about to be copied.
    pub(crate) fn set_store_post_admit_hook_for_tests(
        &self,
        hook: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
    ) {
        self.store_post_admit_hook
            .store(hook.map(|callback| Arc::new(StorePostAdmitHook { callback })));
    }

    fn run_store_post_admit_hook(&self) {
        if let Some(hook) = self.store_post_admit_hook.load_full() {
            (hook.callback)();
        }
    }

    /// Hot-path admission signal for a dirty vector index. Does not spawn work
    /// or scan the map; the lifecycle-owned rebuild worker observes the dirty
    /// flag and interval.
    fn signal_vector_index_refresh_if_due(&self) {
        if self.semantic.is_none() {
            return;
        }
        if !self.vector_index_dirty.load(Ordering::Acquire) {
            return;
        }
        let now_secs = monotonic_elapsed_secs(self.created_at);
        let has_snapshot = self.vector_index.load().is_some();
        let last = self.last_vector_rebuild.load(Ordering::Relaxed);
        if has_snapshot && vector_rebuild_throttled(last, now_secs) {
            return;
        }
        self.rebuild_signal.notify_one();
    }

    /// Claim the current cleanup interval, if one is due.
    ///
    /// Throttled to once per `CLEANUP_INTERVAL_SECONDS` using a monotonic
    /// elapsed-seconds clock (`created_at`) rather than the wall clock, so a
    /// `SystemTime` jump cannot stall or spuriously trigger cleanup. The CAS
    /// guarantees exactly one caller wins per interval; concurrent callers that
    /// lose the race return `false` without scanning. This is the cheap,
    /// hot-path portion; the O(N) scan/eviction runs in [`Self::run_cleanup`].
    fn try_claim_cleanup_interval(&self) -> bool {
        let now = Instant::now();
        let now_secs = now.saturating_duration_since(self.created_at).as_secs();

        // `last_cleanup` starts at `u64::MAX` (never cleaned) so the first
        // call always runs; afterwards it holds the monotonic second at which
        // the most recent pass ran.
        let last = self.last_cleanup.load(Ordering::Relaxed);
        if last != u64::MAX && now_secs.saturating_sub(last) < CLEANUP_INTERVAL_SECONDS {
            return false;
        }
        self.last_cleanup
            .compare_exchange(last, now_secs, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    /// Hot-path admission signal for expired-entry cleanup.
    ///
    /// The winning request pays only the cheap interval CAS here and notifies
    /// the lifecycle-owned maintenance worker. The full-map `DashMap::retain`
    /// and oldest-entry selection never run on the request task. Hard
    /// total-byte admission (`max_total_size_bytes`) stays independent on the
    /// store path via byte leases.
    fn signal_cleanup_if_due(&self) {
        if !self.try_claim_cleanup_interval() {
            return;
        }
        self.cleanup_signal.notify_one();
    }

    /// Full-map expired-entry sweep and max-entries eviction. Returns whether a
    /// semantic (embedded) entry was removed so callers can re-dirty the vector
    /// index. Entry byte leases release when the removed `CacheEntry` drops.
    fn run_cleanup(cache: &DashMap<String, CacheEntry>, ttl: Duration, max_entries: usize) -> bool {
        Self::run_cleanup_with_hook(cache, ttl, max_entries, || {})
    }

    fn run_cleanup_with_hook<F>(
        cache: &DashMap<String, CacheEntry>,
        ttl: Duration,
        max_entries: usize,
        before_eviction: F,
    ) -> bool
    where
        F: FnOnce(),
    {
        let now = Instant::now();
        let mut removed_semantic_entry = false;
        cache.retain(|_, entry| {
            if now.duration_since(entry.inserted_at) >= ttl {
                removed_semantic_entry |= entry.embedding.is_some();
                false
            } else {
                true
            }
        });

        // Enforce max entries by removing oldest. Use partial-select
        // (`select_nth_unstable_by_key`, average O(n)) instead of a full
        // sort (O(n log n)) — we only need to identify the k oldest, not
        // sort the entire cache.
        if cache.len() > max_entries {
            let mut entries_with_version: Vec<(String, Instant, u64)> = cache
                .iter()
                .map(|entry| {
                    (
                        entry.key().clone(),
                        entry.value().inserted_at,
                        entry.value().generation,
                    )
                })
                .collect();

            let to_remove = cache.len().saturating_sub(max_entries);
            if to_remove > 0 && to_remove < entries_with_version.len() {
                // After this call, indices [0..to_remove) hold the
                // `to_remove` oldest entries (in unspecified order among
                // themselves), which is all we need for eviction.
                entries_with_version.select_nth_unstable_by_key(to_remove - 1, |(_, t, _)| *t);
            }

            before_eviction();

            for (key, _, generation) in entries_with_version.into_iter().take(to_remove) {
                if let Some((_, removed)) =
                    cache.remove_if(&key, |_, entry| entry.generation == generation)
                {
                    removed_semantic_entry |= removed.embedding.is_some();
                    // Lease releases when `removed` drops.
                }
            }
        }
        removed_semantic_entry
    }

    fn remove_expired_entry_with_hook<F>(
        cache: &DashMap<String, CacheEntry>,
        key: &str,
        observed_generation: u64,
        after_expiry_check: F,
    ) -> Option<CacheEntry>
    where
        F: FnOnce(),
    {
        after_expiry_check();
        cache
            .remove_if(key, |_, entry| entry.generation == observed_generation)
            .map(|(_, removed)| removed)
    }

    /// Retain an admitted response locally and, when configured, in Redis,
    /// under the byte budget.
    async fn publish_retained_response(&self, pending: PendingSemanticCacheStore) {
        // The byte-budget reservation was taken before the body was copied
        // (see `on_final_response_body`) and is moved into the entry here, so
        // publication never reserves twice.
        let PendingSemanticCacheStore {
            cache_key,
            status_code,
            headers: safe_headers,
            body,
            semantic_scope_key,
            embedding,
            approx_size,
            budget_lease,
        } = pending;

        // Optional test rendezvous: park here after admission so concurrent
        // stores can observe lease ownership before insert. Production keeps
        // the hook empty (lock-free no-op).
        self.run_store_post_admit_hook();

        let entry = CacheEntry {
            status_code,
            headers: safe_headers.clone(),
            body: body.clone(),
            inserted_at: Instant::now(),
            generation: self.next_entry_generation.fetch_add(1, Ordering::Relaxed),
            approx_size,
            semantic_scope_key: semantic_scope_key.clone(),
            embedding: embedding.clone(),
            _budget_lease: budget_lease,
        };

        // Insert. `DashMap::insert` is atomic per key and returns any
        // displaced value; dropping that value releases its byte lease so
        // same-key races never leave phantom retained bytes.
        let mut replaced_semantic_entry = false;
        if let Some(old) = self.cache.insert(cache_key.clone(), entry) {
            replaced_semantic_entry = old.embedding.is_some();
        }
        if let Some(copies) = &self.peer_copies {
            copies.entries.invalidate(&cache_key);
        }
        if replaced_semantic_entry || embedding.is_some() {
            self.mark_vector_index_dirty();
            self.signal_vector_index_refresh_if_due();
        }

        // Also store in Redis if configured
        if let Some(ref redis) = self.redis_client
            && redis.is_available()
        {
            let redis_key = redis.make_key(&[&cache_key]);
            if let Some(serializable) =
                self.seal_redis_entry(&redis_key, status_code, &safe_headers, &body)
                && let Ok(data) = serde_json::to_vec(&serializable)
            {
                let ttl_seconds = self.ttl.as_secs().max(1);
                if let Ok(()) = redis
                    .set_bytes_with_expire(&redis_key, &data, ttl_seconds)
                    .await
                {
                    // A successful repair/replacement must be visible on the
                    // next Redis lookup without waiting out a prior
                    // quarantine-delete suppressor.
                    self.redis_quarantine.clear(&cache_key);
                }
            }
        }
    }

    /// Authenticate and seal a Redis envelope. Returns `None` when Redis mode
    /// cannot authenticate (fail closed — never write an unauthenticated value).
    fn seal_redis_entry(
        &self,
        redis_key: &str,
        status_code: u16,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Option<SerializableCacheEntry> {
        self.seal_redis_entry_at(
            redis_key,
            status_code,
            headers,
            body,
            current_epoch_seconds(),
        )
    }

    /// [`Self::seal_redis_entry`] with an explicit seal time (production passes
    /// the current wall clock; tests model a skewed writer).
    fn seal_redis_entry_at(
        &self,
        redis_key: &str,
        status_code: u16,
        headers: &HashMap<String, String>,
        body: &[u8],
        sealed_at_epoch_seconds: u64,
    ) -> Option<SerializableCacheEntry> {
        let integrity_key = self.redis_integrity_key.as_ref()?;
        let mac = compute_redis_envelope_mac(
            integrity_key,
            &RedisEnvelopeMacInput {
                redis_key,
                version: SEMANTIC_CACHE_ENTRY_VERSION,
                sealed_at_epoch_seconds,
                status_code,
                headers,
                body,
            },
        )?;
        Some(SerializableCacheEntry {
            version: SEMANTIC_CACHE_ENTRY_VERSION,
            sealed_at_epoch_seconds,
            status_code,
            headers: headers.clone(),
            body: body.to_vec(),
            integrity: Some(hex::encode(mac)),
        })
    }

    /// Whether lifecycle maintenance workers have been staged. External tests
    /// observe activation rollback / reload drop behavior.
    pub(crate) fn maintenance_staged_for_tests(&self) -> bool {
        self.maintenance
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    /// Whether [`Plugin::commit_background_tasks`] has released maintenance.
    pub(crate) fn maintenance_committed_for_tests(&self) -> bool {
        self.maintenance_committed.load(Ordering::Acquire)
    }

    /// Count of lifecycle JoinHandles currently retained (0 after drop/abort).
    pub(crate) fn maintenance_handle_count_for_tests(&self) -> usize {
        self.maintenance
            .lock()
            .map(|guard| guard.as_ref().map(|h| h.handles.len()).unwrap_or(0))
            .unwrap_or(0)
    }

    /// Notify the cleanup worker without claiming the interval (test scheduling).
    pub(crate) fn notify_cleanup_for_tests(&self) {
        self.cleanup_signal.notify_one();
    }

    /// Override the singleflight follower/admission wait used by external
    /// timeout tests. Pass `None` to restore the production default.
    pub(crate) fn set_singleflight_wait_override_for_tests(&self, wait: Option<Duration>) {
        let ms = wait
            .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0);
        self.embedding_singleflight_wait_override_ms
            .store(ms, Ordering::Relaxed);
    }

    /// Exercise the production quarantine-delete outcome handler with a
    /// synthetic Redis `DEL` result (no network).
    pub(crate) fn apply_redis_quarantine_delete_outcome_for_tests(
        &self,
        cache_key: &str,
        fingerprint: [u8; 32],
        delete_ok: bool,
    ) {
        self.apply_redis_quarantine_delete_outcome(cache_key, fingerprint, delete_ok);
    }

    /// Whether the local Redis quarantine suppressor is active for `cache_key`.
    pub(crate) fn redis_quarantine_suppressed_for_tests(&self, cache_key: &str) -> bool {
        // Read-only probe: do not bump the suppression counter.
        matches!(
            self.redis_quarantine.entries.get(cache_key),
            Some(entry) if entry.expires_at > Instant::now()
        )
    }

    /// Force-expire a quarantine marker so TTL recovery can be tested without sleep.
    pub(crate) fn expire_redis_quarantine_for_tests(&self, cache_key: &str) {
        if let Some(mut entry) = self.redis_quarantine.entries.get_mut(cache_key) {
            entry.expires_at = Instant::now() - Duration::from_secs(1);
        }
    }

    pub(crate) fn redis_quarantine_len_for_tests(&self) -> usize {
        self.redis_quarantine.len()
    }

    pub(crate) fn redis_quarantine_delete_failures_for_tests(&self) -> u64 {
        self.redis_quarantine.delete_failures_total()
    }

    pub(crate) fn redis_quarantine_suppressions_for_tests(&self) -> u64 {
        self.redis_quarantine.suppressions_total()
    }

    pub(crate) fn redis_quarantine_cap_for_tests(&self) -> usize {
        self.redis_quarantine.max_entries
    }

    pub(crate) fn redis_quarantine_ttl_for_tests(&self) -> Duration {
        self.redis_quarantine.ttl
    }

    /// Hot-path suppressor probe that increments the suppression counter when
    /// active (mirrors production lookup behavior).
    pub(crate) fn redis_quarantine_is_suppressed_for_tests(&self, cache_key: &str) -> bool {
        self.redis_quarantine
            .is_suppressed(cache_key, Instant::now())
    }

    /// Fingerprint reconsideration helper: same poison stays suppressed; a
    /// replaced fingerprint clears the marker so the new value can be admitted.
    pub(crate) fn redis_quarantine_matches_active_for_tests(
        &self,
        cache_key: &str,
        fingerprint: &[u8; 32],
    ) -> bool {
        self.redis_quarantine
            .matches_active(cache_key, fingerprint, Instant::now())
    }

    pub(crate) fn redis_quarantine_fingerprint_content_for_tests(data: &[u8]) -> [u8; 32] {
        redis_quarantine_fingerprint_content(data)
    }

    pub(crate) fn redis_quarantine_fingerprint_oversized_for_tests(length: usize) -> [u8; 32] {
        redis_quarantine_fingerprint_oversized(length)
    }

    pub(crate) fn redis_quarantine_fingerprint_empty_for_tests() -> [u8; 32] {
        redis_quarantine_fingerprint_empty()
    }

    pub(crate) fn clear_redis_quarantine_for_tests(&self, cache_key: &str) {
        self.redis_quarantine.clear(cache_key);
    }

    /// Exercise the production per-key in-flight quarantine claim.
    pub(crate) fn redis_quarantine_try_claim_for_tests(
        &self,
        cache_key: &str,
        fingerprint: [u8; 32],
    ) -> bool {
        self.redis_quarantine
            .try_claim(cache_key, fingerprint, Instant::now())
    }

    /// Currently available dedicated quarantine dial permits.
    pub(crate) fn redis_quarantine_dial_permits_for_tests(&self) -> usize {
        self.redis_quarantine_dials.available_permits()
    }

    /// Hold every dedicated quarantine dial permit for the caller's scope so a
    /// test can drive the exhaustion path. Permits release when the returned
    /// vector drops.
    pub(crate) fn redis_quarantine_hold_all_dials_for_tests(
        &self,
    ) -> Vec<tokio::sync::SemaphorePermit<'_>> {
        let mut held = Vec::with_capacity(MAX_CONCURRENT_REDIS_QUARANTINE_DIALS);
        while let Ok(permit) = self.redis_quarantine_dials.try_acquire() {
            held.push(permit);
        }
        held
    }

    /// Exercise the production quarantine path (permit gate included) without a
    /// real Redis read.
    pub(crate) async fn quarantine_invalid_redis_entry_for_tests(
        &self,
        redis: &RedisRateLimitClient,
        redis_key: &str,
        cache_key: &str,
        fingerprint: [u8; 32],
        observed_value: &[u8],
    ) {
        self.quarantine_invalid_redis_entry(
            redis,
            redis_key,
            cache_key,
            fingerprint,
            observed_value,
        )
        .await;
    }
}

impl Drop for AiSemanticCache {
    fn drop(&mut self) {
        // Cooperatively cancel lifecycle-owned maintenance on generation
        // drop/reload. Aborting the async owner prevents new work; a
        // spawn_blocking sweep/build already scheduled can run to completion,
        // then releases its bounded workspace lease.
        self.maintenance_committed.store(false, Ordering::Release);
        let handles = match self.maintenance.get_mut() {
            Ok(slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(handles) = handles {
            handles.cancel.cancel();
            for handle in handles.handles {
                handle.abort();
            }
        }
    }
}

/// Resets the `cleanup_running` guard on drop so a cancelled or panicking
/// cleanup task cannot permanently block future cleanup scheduling.
struct CleanupRunningGuard {
    running: Arc<AtomicBool>,
}

impl Drop for CleanupRunningGuard {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
    }
}

/// Part boundaries recorded while a cache-key preimage is assembled.
///
/// Key material is attacker-controlled (prompt text, model names, tool
/// arguments, role labels), so no byte can serve as a structural separator: a
/// literal `\n`, `:`, or `|` inside one field can otherwise reproduce the exact
/// preimage of a differently-shaped request. Instead of separating parts with a
/// byte, this records where each part starts and the digest is taken over a
/// canonical, length-framed encoding of the part sequence
/// ([`KeyParts::finish`]). Two different structures can then never share a
/// preimage without breaking SHA-256.
#[derive(Debug, Default)]
struct KeyParts {
    offsets: Vec<usize>,
}

impl KeyParts {
    fn new() -> Self {
        Self {
            offsets: Vec::with_capacity(8),
        }
    }

    fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    /// Digest the assembled buffer as a canonical, length-framed part sequence
    /// under an explicit domain-separation tag.
    fn finish(&self, domain: &str, buffer: &str) -> String {
        let bytes = buffer.as_bytes();
        let mut hasher = PartitionHasher::new(domain);
        // Any bytes written before the first `start_key_part` belong to no
        // part; frame them explicitly rather than dropping or merging them.
        let prefix_end = self.offsets.first().copied().unwrap_or(bytes.len());
        hasher.field("prefix", &bytes[..prefix_end]);
        hasher.count("parts", self.offsets.len());
        for (index, start) in self.offsets.iter().enumerate() {
            let end = self
                .offsets
                .get(index + 1)
                .copied()
                .unwrap_or(bytes.len())
                .max(*start);
            hasher.field("part", &bytes[*start..end]);
        }
        hasher.hex()
    }
}

/// Open a new key part. Boundaries are recorded as offsets, never written into
/// the buffer, so no attacker-controlled byte can forge one.
fn start_key_part(buffer: &str, has_part: &mut KeyParts) {
    has_part.offsets.push(buffer.len());
}

/// Classify a request body into exactly one supported cache family.
///
/// Returns `None` for unknown shapes and for bodies that simultaneously claim
/// multiple exclusive prompt containers (for example both `messages` and
/// `contents`). Callers must bypass caching rather than guess.
fn classify_cache_request_family(body: &Value) -> Option<CacheRequestFamily> {
    let object = body.as_object()?;

    // Provider-managed contexts can evolve independently of this request and
    // may require provider-side effects. They remain outside replay admission.
    if PROVIDER_MANAGED_CONTEXT_FIELDS
        .iter()
        .any(|field| object.contains_key(*field))
    {
        return None;
    }

    let has_messages = object.get("messages").is_some_and(|value| value.is_array());
    let has_gemini_markers = object.contains_key("contents")
        || object.contains_key("systemInstruction")
        || object.contains_key("system_instruction")
        || object.contains_key("generationConfig");
    let has_chat_history = object.get("chat_history").is_some_and(Value::is_array);
    // Cohere v1 current-turn field. Do not treat it as Cohere when a `messages`
    // array is present — that body belongs to the Messages family (OpenAI /
    // Anthropic / Cohere v2).
    let has_cohere_message = object.get("message").is_some_and(Value::is_string) && !has_messages;
    let has_prompt = object.contains_key("prompt");
    let has_inputs = object.contains_key("inputs");
    let has_titan_markers =
        object.contains_key("inputText") || object.contains_key("textGenerationConfig");
    let has_responses_markers = object.contains_key("input")
        || object.contains_key("instructions")
        || object.contains_key("previous_response_id");
    // Responses markers only claim the Responses family when no chat `messages`
    // array is present (such a body is a chat request).
    // A body that mixes `messages` with Responses markers is ambiguous and
    // bypasses rather than guessing Chat vs Responses.
    if has_messages && has_responses_markers {
        return None;
    }
    let has_responses = !has_messages && has_responses_markers;

    let mut family = None;
    let mut set_family = |candidate: CacheRequestFamily| -> bool {
        if family.is_some_and(|existing| existing != candidate) {
            return false;
        }
        family = Some(candidate);
        true
    };

    if has_messages && !set_family(CacheRequestFamily::Messages) {
        return None;
    }
    if has_responses && !set_family(CacheRequestFamily::Responses) {
        return None;
    }
    if has_gemini_markers && !set_family(CacheRequestFamily::Gemini) {
        return None;
    }
    if (has_chat_history || has_cohere_message) && !set_family(CacheRequestFamily::Cohere) {
        return None;
    }
    if has_prompt && !set_family(CacheRequestFamily::LegacyPrompt) {
        return None;
    }
    if has_inputs && !set_family(CacheRequestFamily::Tgi) {
        return None;
    }
    if has_titan_markers && !set_family(CacheRequestFamily::Titan) {
        return None;
    }

    family
}

#[allow(clippy::too_many_arguments)]
fn append_identity_key_parts(
    plugin: &AiSemanticCache,
    ctx: &RequestContext,
    request_headers: &HashMap<String, String>,
    body: &Value,
    family: CacheRequestFamily,
    response_policy: &ReplayPolicyWitness,
    key_input: &mut String,
    has_part: &mut KeyParts,
) -> Option<()> {
    start_key_part(key_input, has_part);
    key_input.push_str("fam:");
    key_input.push_str(family.as_str());

    // Response-side policy provenance. A hit is replayed as a finalized
    // representation, so ordinary response-body transforms are skipped for it
    // (`RequestContext::finalized_response_replay`). That is only sound while
    // the retained bytes were produced under the live policy: the RTDS gate
    // content and the static presentation-policy digest of every enrolled
    // response transform. Binding both into every exact key and semantic scope
    // makes an entry retained under any other policy — in this process, in a
    // shared Redis written by another replica, or before a reload —
    // unreachable rather than replayed past a newly configured rule.
    start_key_part(key_input, has_part);
    key_input.push_str("policy:");
    key_input.push_str(&hex::encode(response_policy.gate));
    key_input.push(':');
    key_input.push_str(&hex::encode(response_policy.presentation));

    // Mandatory caller-authorization partition. A retained AI completion is
    // returned before the provider ever sees the request, so it may only be
    // reused by a caller whose *authorization context* matches — the mechanism
    // that authenticated it, the resolved identity/consumer, the peer SPIFFE
    // identity, and a digest of every credential header actually presented.
    // Two tokens sharing a `sub` but carrying different scopes, audiences, or
    // tenancy claims therefore land in different partitions even though
    // `effective_identity()` renders them identically. Credential digests cover
    // both the pristine inbound wire view and the live backend-visible one, so
    // the `ai_stream_router` rewrite that runs before this plugin cannot erase
    // the original caller distinction. Every caller also binds its canonical
    // peer address; only an anonymous caller's binding is relaxable by operator
    // attestation. The partition is an opaque digest; no credential, claim, or
    // address byte reaches the key.
    let mut caller = PartitionHasher::new(AI_SEMANTIC_CACHE_CALLER_DOMAIN);
    replay_partition::append_caller_partition(
        &mut caller,
        ctx,
        request_headers,
        plugin.anonymous_caller_scope,
    )
    .ok()?;
    start_key_part(key_input, has_part);
    key_input.push_str("caller:");
    key_input.push_str(&caller.hex());

    // Effective destination under the *shared* canonical contract rather than a
    // plugin-local encoding. This plugin runs after the route-dispatch plugins
    // (`ai_stream_router`, `mcp_gateway`, `a2a_gateway`, `mesh_route_dispatch`),
    // so `route_override_*` already reflects the destination that will serve a
    // miss. The shared contract binds the proxy *namespace*, listen path,
    // upstream/host/port/scheme, rewritten path, and authority, and frames the
    // unmatched-proxy case explicitly — the previous hand-rolled encoding
    // omitted the namespace entirely, so one proxy ID in two namespaces shared a
    // partition. The route's path assembly, `Host` policy and narrowed
    // destination are bound as well: a proxy-only reload can point the same
    // proxy at another provider path while a global or proxy-group instance and
    // its entries live on.
    let mut destination = PartitionHasher::new(AI_SEMANTIC_CACHE_DESTINATION_DOMAIN);
    replay_partition::append_destination_partition(&mut destination, ctx);
    replay_partition::append_route_construction_partition(&mut destination, ctx);
    start_key_part(key_input, has_part);
    key_input.push_str("dst:");
    key_input.push_str(&destination.hex());

    // Backend-visible request context. The rest of this key is derived from the
    // request *body*, so without this the origin's other inputs — the original
    // client authority, the effective outbound query, and every non-credential
    // request header — are unbound and two tenants separated only by a header or
    // a query parameter share one retained completion. Because lookup runs in
    // the final-request-body hook, `request_headers` is the post-transform
    // outbound map and the query is `request_transformer`'s published outbound
    // query, so this is genuinely what the provider will see rather than the
    // pre-transform request. Credential values are digested inside the
    // partition; no secret enters the assembled `String`. Body length and
    // content coding are excluded because the normalized JSON is keyed below.
    let mut request = PartitionHasher::new(AI_SEMANTIC_CACHE_REQUEST_DOMAIN);
    replay_partition::append_semantic_request_context_partition(&mut request, ctx, request_headers);
    start_key_part(key_input, has_part);
    key_input.push_str("req:");
    key_input.push_str(&request.hex());

    if plugin.scope_by_consumer
        && let Some(identity) = ctx.effective_identity()
    {
        start_key_part(key_input, has_part);
        key_input.push_str("consumer:");
        append_len_prefixed(key_input, identity);
    }

    if plugin.include_model_in_key
        && let Some(model) = body.get("model").and_then(|m| m.as_str())
    {
        start_key_part(key_input, has_part);
        key_input.push_str("m:");
        append_len_prefixed(key_input, model);
    }

    if plugin.include_params_in_key {
        append_family_generation_controls(family, body, key_input, has_part);
    }
    Some(())
}

fn append_json_field(body: &Value, field: &str, key_input: &mut String, has_part: &mut KeyParts) {
    if let Some(value) = body.get(field) {
        start_key_part(key_input, has_part);
        key_input.push_str(field);
        key_input.push(':');
        key_input.push_str(&canonical_json_for_key(value));
    }
}

fn append_family_generation_controls(
    family: CacheRequestFamily,
    body: &Value,
    key_input: &mut String,
    has_part: &mut KeyParts,
) {
    match family {
        CacheRequestFamily::Messages
        | CacheRequestFamily::Responses
        | CacheRequestFamily::Cohere
        | CacheRequestFamily::LegacyPrompt => {
            if let Some(temp) = body.get("temperature") {
                start_key_part(key_input, has_part);
                key_input.push_str("t:");
                key_input.push_str(&canonical_param_value(temp));
            }
            let top_p = if matches!(family, CacheRequestFamily::Cohere) {
                body.get("top_p").or_else(|| body.get("p"))
            } else {
                body.get("top_p")
            };
            if let Some(top_p) = top_p {
                start_key_part(key_input, has_part);
                key_input.push_str("p:");
                key_input.push_str(&canonical_param_value(top_p));
            }
            for (field, prefix) in [
                ("max_tokens", "mt"),
                ("max_completion_tokens", "mct"),
                ("max_output_tokens", "mot"),
                ("max_new_tokens", "mnt"),
            ] {
                if let Some(max_tokens) = body.get(field) {
                    start_key_part(key_input, has_part);
                    let _ = write!(key_input, "{prefix}:{}", canonical_param_value(max_tokens));
                }
            }
            if matches!(family, CacheRequestFamily::Messages) {
                append_json_field(body, "top_k", key_input, has_part);
                append_json_field(body, "inferenceConfig", key_input, has_part);
            }
            if matches!(family, CacheRequestFamily::Cohere) {
                for field in [
                    "k",
                    "stop_sequences",
                    "frequency_penalty",
                    "presence_penalty",
                    "raw_prompting",
                    "return_likelihoods",
                    "safety_mode",
                    "prompt_truncation",
                    "max_input_tokens",
                ] {
                    append_json_field(body, field, key_input, has_part);
                }
            }
        }
        CacheRequestFamily::Gemini => {
            append_json_field(body, "generationConfig", key_input, has_part);
        }
        CacheRequestFamily::Tgi => {
            append_json_field(body, "parameters", key_input, has_part);
        }
        CacheRequestFamily::Titan => {
            append_json_field(body, "textGenerationConfig", key_input, has_part);
        }
    }
}

fn append_family_shape_fields(
    family: CacheRequestFamily,
    body: &Value,
    key_input: &mut String,
    has_part: &mut KeyParts,
) {
    append_family_extra_context(family, body, key_input, has_part);
    match family {
        CacheRequestFamily::Messages
        | CacheRequestFamily::Responses
        | CacheRequestFamily::LegacyPrompt => {
            for field in RESPONSE_SHAPE_FIELDS {
                append_json_field(body, field, key_input, has_part);
            }
        }
        CacheRequestFamily::Gemini => {
            for field in GEMINI_SHAPE_FIELDS {
                append_json_field(body, field, key_input, has_part);
            }
        }
        CacheRequestFamily::Cohere => {
            for field in COHERE_SHAPE_FIELDS {
                append_json_field(body, field, key_input, has_part);
            }
        }
        CacheRequestFamily::Tgi | CacheRequestFamily::Titan => {}
    }

    // `stream`: stream:true and stream:false produce different wire formats
    // (SSE vs single JSON), so cached non-stream responses must not be
    // replayed to a stream:true caller (or vice versa). Accept any JSON
    // encoding (`true`, `1`, `"true"`) so non-bool forms cannot collapse with
    // an absent `stream` field.
    if let Some(stream) = body.get("stream") {
        start_key_part(key_input, has_part);
        let _ = write!(key_input, "stream:{}", canonical_json_for_key(stream));
    }
}

/// Conservatively bind unmodeled root context. Only fields already owned by
/// prompt, instruction, model, or generation-control extraction are excluded;
/// unknown extensions stay byte-preserving in both exact and semantic scopes.
fn append_family_extra_context(
    family: CacheRequestFamily,
    body: &Value,
    key_input: &mut String,
    has_part: &mut KeyParts,
) {
    let Some(object) = body.as_object() else {
        return;
    };
    let excluded: &[&str] = match family {
        CacheRequestFamily::Messages => &[
            "messages",
            "system",
            "preamble",
            "temperature",
            "top_p",
            "max_tokens",
            "max_completion_tokens",
            "max_output_tokens",
            "max_new_tokens",
            "top_k",
            "inferenceConfig",
        ],
        CacheRequestFamily::Responses => &[
            "input",
            "instructions",
            "previous_response_id",
            "temperature",
            "top_p",
            "max_tokens",
            "max_completion_tokens",
            "max_output_tokens",
            "max_new_tokens",
        ],
        CacheRequestFamily::Gemini => &[
            "contents",
            "systemInstruction",
            "system_instruction",
            "generationConfig",
        ],
        CacheRequestFamily::Cohere => &[
            "chat_history",
            "message",
            "preamble",
            "temperature",
            "top_p",
            "p",
            "max_tokens",
            "max_completion_tokens",
            "max_output_tokens",
            "max_new_tokens",
            "k",
            "stop_sequences",
            "frequency_penalty",
            "presence_penalty",
            "raw_prompting",
            "return_likelihoods",
            "safety_mode",
            "prompt_truncation",
            "max_input_tokens",
        ],
        CacheRequestFamily::LegacyPrompt => &[
            "prompt",
            "temperature",
            "top_p",
            "max_tokens",
            "max_completion_tokens",
            "max_output_tokens",
            "max_new_tokens",
        ],
        CacheRequestFamily::Tgi => &["inputs", "parameters"],
        CacheRequestFamily::Titan => &["inputText", "textGenerationConfig"],
    };
    let shape_fields = match family {
        CacheRequestFamily::Messages
        | CacheRequestFamily::Responses
        | CacheRequestFamily::LegacyPrompt => RESPONSE_SHAPE_FIELDS,
        CacheRequestFamily::Gemini => GEMINI_SHAPE_FIELDS,
        CacheRequestFamily::Cohere => COHERE_SHAPE_FIELDS,
        CacheRequestFamily::Tgi | CacheRequestFamily::Titan => &[],
    };
    let mut fields: Vec<_> = object
        .iter()
        .filter(|(field, _)| {
            !matches!(field.as_str(), "model" | "stream")
                && !excluded.contains(&field.as_str())
                && !shape_fields.contains(&field.as_str())
        })
        .collect();
    fields.sort_unstable_by_key(|(field, _)| *field);
    for (field, value) in fields {
        start_key_part(key_input, has_part);
        key_input.push_str("context:");
        append_len_prefixed(key_input, field);
        append_len_prefixed(key_input, &canonical_json_for_key(value));
    }
}

/// Append provider-native conversation structure that is not prompt text.
///
/// This keeps assistant tool calls, tool-result identifiers, message names,
/// Responses item types/roles, and other sibling state in both the exact key
/// and semantic scope. Text-bearing fields stay out of this fragment because
/// exact prompt extraction and the embedding input own them; non-text content
/// parts are isolated by the multimodal fingerprint.
fn append_family_conversation_state(
    family: CacheRequestFamily,
    body: &Value,
    key_input: &mut String,
    has_part: &mut KeyParts,
) -> Option<()> {
    start_key_part(key_input, has_part);
    key_input.push_str("state:");

    match family {
        CacheRequestFamily::Messages => {
            key_input.push_str("messages:");
            append_object_array_state(body.get("messages")?, &["content"], key_input)?;
        }
        CacheRequestFamily::Responses => {
            key_input.push_str("responses:");
            match body.get("input") {
                None => key_input.push_str("none"),
                Some(Value::String(_)) => key_input.push_str("string"),
                Some(Value::Object(object)) => {
                    key_input.push_str("object:");
                    append_object_state(object, &["content", "text"], key_input);
                }
                Some(Value::Array(items)) => {
                    key_input.push_str("array:");
                    for item in items {
                        match item {
                            Value::String(_) => key_input.push_str("string;"),
                            Value::Object(object) => {
                                key_input.push_str("object:");
                                append_object_state(object, &["content", "text"], key_input);
                            }
                            _ => return None,
                        }
                    }
                }
                Some(_) => return None,
            }
        }
        CacheRequestFamily::Gemini => {
            key_input.push_str("contents:");
            append_object_array_state(body.get("contents")?, &["parts"], key_input)?;
        }
        CacheRequestFamily::Cohere => {
            key_input.push_str("cohere:");
            if let Some(history) = body.get("chat_history") {
                append_object_array_state(history, &["message"], key_input)?;
            } else {
                key_input.push_str("no_history;");
            }
            key_input.push_str(if body.get("message").is_some() {
                "current_message"
            } else {
                "no_current_message"
            });
        }
        CacheRequestFamily::LegacyPrompt => {
            append_value_shape(body.get("prompt")?, key_input);
        }
        CacheRequestFamily::Tgi => {
            append_value_shape(body.get("inputs")?, key_input);
        }
        CacheRequestFamily::Titan => key_input.push_str("string"),
    }
    Some(())
}

fn append_object_array_state(
    value: &Value,
    excluded_fields: &[&str],
    key_input: &mut String,
) -> Option<()> {
    let items = value.as_array()?;
    let _ = write!(key_input, "{}:", items.len());
    for item in items {
        let object = item.as_object()?;
        append_object_state(object, excluded_fields, key_input);
    }
    Some(())
}

fn append_object_state(
    object: &serde_json::Map<String, Value>,
    excluded_fields: &[&str],
    key_input: &mut String,
) {
    key_input.push('{');
    let mut fields: Vec<_> = object
        .iter()
        .filter(|(field, _)| !excluded_fields.contains(&field.as_str()))
        .collect();
    fields.sort_unstable_by_key(|(field, _)| *field);
    for (field, value) in fields {
        append_len_prefixed(key_input, field);
        key_input.push('=');
        key_input.push_str(&canonical_json_for_key(value));
        key_input.push(';');
    }
    key_input.push('}');
}

fn append_value_shape(value: &Value, key_input: &mut String) {
    match value {
        Value::String(_) => key_input.push_str("string"),
        Value::Array(items) => {
            let _ = write!(key_input, "array:{}:", items.len());
            for item in items {
                append_value_shape(item, key_input);
                key_input.push(';');
            }
        }
        Value::Object(_) => key_input.push_str("object"),
        Value::Number(_) => key_input.push_str("number"),
        Value::Bool(_) => key_input.push_str("bool"),
        Value::Null => key_input.push_str("null"),
    }
}

fn extract_message_content(msg: &Value, mode: PromptTextCanon) -> String {
    let raw = if let Some(content) = msg.get("content").and_then(|c| c.as_str()) {
        content.to_string()
    } else if let Some(parts) = msg.get("content").and_then(|c| c.as_array()) {
        let mut texts = Vec::new();
        for part in parts {
            if is_openai_text_content_part(part)
                && let Some(text) = part.get("text").and_then(|t| t.as_str())
            {
                texts.push(text);
            }
        }
        texts.join(" ")
    } else {
        String::new()
    };
    canonicalize_prompt_text(&raw, mode)
}

fn extract_gemini_parts_text(parts: &[Value], mode: PromptTextCanon) -> String {
    let mut texts = Vec::new();
    for part in parts {
        if is_gemini_text_part(part)
            && let Some(text) = part.get("text").and_then(|t| t.as_str())
        {
            texts.push(text);
        }
    }
    canonicalize_prompt_text(&texts.join(" "), mode)
}

/// Embedding text of a Responses `input`. Items with an instruction role
/// (`system` / `developer`) are excluded: they are bound exactly in the
/// semantic scope instead, mirroring the Messages family.
fn extract_responses_input_text(input: &Value, mode: PromptTextCanon) -> String {
    match input {
        Value::String(text) => canonicalize_prompt_text(text, mode),
        Value::Array(items) => {
            let mut texts = Vec::new();
            for item in items {
                if is_instruction_role_item(item) {
                    continue;
                }
                push_responses_item_text(item, &mut texts);
            }
            canonicalize_prompt_text(&texts.join(" "), mode)
        }
        Value::Object(_) => {
            if is_instruction_role_item(input) {
                return String::new();
            }
            let mut texts = Vec::new();
            push_responses_item_text(input, &mut texts);
            canonicalize_prompt_text(&texts.join(" "), mode)
        }
        _ => String::new(),
    }
}

fn append_responses_prompt_exact_key(input: &Value, key_input: &mut String) -> Option<()> {
    match input {
        Value::String(_) | Value::Array(_) | Value::Object(_) => {}
        _ => return None,
    }
    append_len_prefixed(key_input, &canonical_json_for_key(input));
    Some(())
}

fn push_responses_item_text<'a>(item: &'a Value, texts: &mut Vec<&'a str>) {
    if let Some(text) = item.as_str() {
        texts.push(text);
        return;
    }
    let Some(object) = item.as_object() else {
        return;
    };

    if let Some(text) = object.get("content").and_then(|c| c.as_str()) {
        texts.push(text);
    } else if let Some(parts) = object.get("content").and_then(|c| c.as_array()) {
        for part in parts {
            if is_openai_text_content_part(part)
                && let Some(text) = part.get("text").and_then(|t| t.as_str())
            {
                texts.push(text);
            }
        }
    }

    if let Some(text) = object.get("text").and_then(|t| t.as_str()) {
        let item_type = object.get("type").and_then(|t| t.as_str());
        if item_type.is_none() || matches!(item_type, Some("input_text" | "text" | "output_text")) {
            texts.push(text);
        }
    }
}

fn append_family_prompt_exact_key(
    family: CacheRequestFamily,
    body: &Value,
    key_input: &mut String,
    has_part: &mut KeyParts,
) -> Option<()> {
    match family {
        CacheRequestFamily::Messages => {
            let messages = body.get("messages").and_then(|m| m.as_array())?;
            start_key_part(key_input, has_part);
            key_input.push_str("messages:");
            for msg in messages {
                msg.as_object()?;
                let role = msg
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("unknown");
                append_len_prefixed(key_input, role);
                append_len_prefixed(
                    key_input,
                    &canonical_json_for_key(msg.get("content").unwrap_or(&Value::Null)),
                );
            }
            Some(())
        }
        CacheRequestFamily::Responses => {
            start_key_part(key_input, has_part);
            key_input.push_str("input:");
            if let Some(input) = body.get("input") {
                append_responses_prompt_exact_key(input, key_input)?;
            }
            Some(())
        }
        CacheRequestFamily::Gemini => {
            let contents = body.get("contents").and_then(|c| c.as_array())?;
            start_key_part(key_input, has_part);
            key_input.push_str("contents:");
            for content in contents {
                content.as_object()?;
                let role = content
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("user");
                append_len_prefixed(key_input, role);
                append_len_prefixed(
                    key_input,
                    &canonical_json_for_key(content.get("parts").unwrap_or(&Value::Null)),
                );
            }
            Some(())
        }
        CacheRequestFamily::Cohere => {
            start_key_part(key_input, has_part);
            if let Some(history) = body.get("chat_history").and_then(|h| h.as_array()) {
                for msg in history {
                    msg.as_object()?;
                    let role = msg
                        .get("role")
                        .and_then(|r| r.as_str())
                        .unwrap_or("unknown");
                    append_len_prefixed(key_input, role);
                    append_len_prefixed(
                        key_input,
                        &canonical_json_for_key(msg.get("message").unwrap_or(&Value::Null)),
                    );
                    append_len_prefixed(
                        key_input,
                        &canonical_json_for_key(msg.get("content").unwrap_or(&Value::Null)),
                    );
                }
            }
            if let Some(message) = body.get("message").and_then(|m| m.as_str()) {
                append_len_prefixed(key_input, "user");
                append_len_prefixed(key_input, message);
            }
            Some(())
        }
        CacheRequestFamily::LegacyPrompt => {
            let prompt = body.get("prompt")?;
            start_key_part(key_input, has_part);
            key_input.push_str("prompt:");
            append_len_prefixed(
                key_input,
                &prompt_value_for_key(prompt, PromptTextCanon::Exact),
            );
            Some(())
        }
        CacheRequestFamily::Tgi => {
            let inputs = body.get("inputs")?;
            start_key_part(key_input, has_part);
            key_input.push_str("inputs:");
            append_len_prefixed(
                key_input,
                &prompt_value_for_key(inputs, PromptTextCanon::Exact),
            );
            Some(())
        }
        CacheRequestFamily::Titan => {
            let input_text = body.get("inputText").and_then(|v| v.as_str())?;
            start_key_part(key_input, has_part);
            key_input.push_str("inputText:");
            append_len_prefixed(key_input, input_text);
            Some(())
        }
    }
}

fn append_family_instruction_exact_key(
    family: CacheRequestFamily,
    body: &Value,
    key_input: &mut String,
    has_part: &mut KeyParts,
) {
    match family {
        CacheRequestFamily::Messages => {
            if let Some(system) = body.get("system") {
                start_key_part(key_input, has_part);
                key_input.push_str("sys:");
                append_len_prefixed(key_input, &canonical_json_for_key(system));
            }
            if let Some(preamble) = body.get("preamble").and_then(|v| v.as_str()) {
                start_key_part(key_input, has_part);
                key_input.push_str("preamble:");
                append_len_prefixed(key_input, preamble);
            }
        }
        CacheRequestFamily::Responses => {
            if let Some(instructions) = body.get("instructions") {
                start_key_part(key_input, has_part);
                key_input.push_str("instructions:");
                append_len_prefixed(
                    key_input,
                    &prompt_value_for_key(instructions, PromptTextCanon::Exact),
                );
            }
            if let Some(previous) = body.get("previous_response_id").and_then(|v| v.as_str()) {
                start_key_part(key_input, has_part);
                key_input.push_str("previous_response_id:");
                append_len_prefixed(key_input, previous);
            }
        }
        CacheRequestFamily::Gemini => {
            for field in ["systemInstruction", "system_instruction"] {
                if let Some(system) = body.get(field) {
                    start_key_part(key_input, has_part);
                    key_input.push_str(field);
                    key_input.push(':');
                    append_len_prefixed(key_input, &canonical_json_for_key(system));
                }
            }
        }
        CacheRequestFamily::Cohere => {
            if let Some(preamble) = body.get("preamble").and_then(|v| v.as_str()) {
                start_key_part(key_input, has_part);
                key_input.push_str("preamble:");
                append_len_prefixed(key_input, preamble);
            }
        }
        CacheRequestFamily::LegacyPrompt | CacheRequestFamily::Tgi | CacheRequestFamily::Titan => {}
    }
}

fn append_family_semantic_role_scope(
    family: CacheRequestFamily,
    body: &Value,
    key_input: &mut String,
    has_part: &mut KeyParts,
) -> Option<()> {
    match family {
        CacheRequestFamily::Messages => {
            let messages = body.get("messages").and_then(|m| m.as_array())?;
            start_key_part(key_input, has_part);
            key_input.push_str("roles:");
            for (index, msg) in messages.iter().enumerate() {
                if index > 0 {
                    key_input.push('|');
                }
                let role = msg
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("unknown");
                push_ascii_lowercase(key_input, role);
            }
            Some(())
        }
        CacheRequestFamily::Gemini => {
            let contents = body.get("contents").and_then(|c| c.as_array())?;
            start_key_part(key_input, has_part);
            key_input.push_str("roles:");
            for (index, content) in contents.iter().enumerate() {
                if index > 0 {
                    key_input.push('|');
                }
                let role = content
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("user");
                push_ascii_lowercase(key_input, role);
            }
            Some(())
        }
        CacheRequestFamily::Cohere => {
            start_key_part(key_input, has_part);
            key_input.push_str("roles:");
            let mut wrote = false;
            if let Some(history) = body.get("chat_history").and_then(|h| h.as_array()) {
                for msg in history {
                    if wrote {
                        key_input.push('|');
                    }
                    let role = msg
                        .get("role")
                        .and_then(|r| r.as_str())
                        .unwrap_or("unknown");
                    push_ascii_lowercase(key_input, role);
                    wrote = true;
                }
            }
            if body.get("message").and_then(|m| m.as_str()).is_some() {
                if wrote {
                    key_input.push('|');
                }
                key_input.push_str("user");
            }
            Some(())
        }
        CacheRequestFamily::Responses => {
            start_key_part(key_input, has_part);
            key_input.push_str("roles:input");
            Some(())
        }
        CacheRequestFamily::LegacyPrompt => {
            start_key_part(key_input, has_part);
            key_input.push_str("roles:prompt");
            Some(())
        }
        CacheRequestFamily::Tgi => {
            start_key_part(key_input, has_part);
            key_input.push_str("roles:inputs");
            Some(())
        }
        CacheRequestFamily::Titan => {
            start_key_part(key_input, has_part);
            key_input.push_str("roles:inputText");
            Some(())
        }
    }
}

/// Bind governing instructions into the semantic scope **exactly**.
///
/// Instructions are an exact partition, not approximate input: two requests
/// whose system/developer text differs only in case, whitespace, or
/// indentation can demand different outputs (`Return exactly "ACME".` vs
/// `"acme"`), and the embedding never sees instruction text, so the scope is
/// the only thing separating them. Every container is therefore hashed over its
/// canonical JSON (object key order normalized, string bytes preserved), the
/// same representation the exact key binds. Only the user/prompt text that
/// feeds the embedding keeps the lossy semantic normalization.
///
/// Chat tool results are bound the same way: they are data that the answer
/// reports, so a similar conversation with another result needs another answer.
/// In the other families a tool result is not prompt text to begin with.
fn append_family_instruction_scope(
    family: CacheRequestFamily,
    body: &Value,
    key_input: &mut String,
    has_part: &mut KeyParts,
) {
    match family {
        CacheRequestFamily::Messages => {
            if let Some(messages) = body.get("messages").and_then(|m| m.as_array()) {
                append_role_items_scope(
                    messages,
                    is_instruction_role_item,
                    "instructions:",
                    "content",
                    key_input,
                    has_part,
                );
                append_role_items_scope(
                    messages,
                    is_tool_result_message,
                    "tool_results:",
                    "content",
                    key_input,
                    has_part,
                );
            }
            if let Some(system) = body.get("system") {
                append_hashed_instruction_part("sys:", system, key_input, has_part);
            }
            if let Some(preamble) = body.get("preamble") {
                append_hashed_instruction_part("preamble:", preamble, key_input, has_part);
            }
        }
        CacheRequestFamily::Responses => {
            if let Some(instructions) = body.get("instructions") {
                append_hashed_instruction_part("instructions:", instructions, key_input, has_part);
            }
            // Responses `input` items may carry `system` / `developer` roles,
            // which govern the output exactly like top-level `instructions`.
            // Their text is excluded from the embedding input, so bind it here.
            match body.get("input") {
                Some(Value::Array(items)) => {
                    append_role_items_scope(
                        items,
                        is_instruction_role_item,
                        "input_instructions:",
                        "item",
                        key_input,
                        has_part,
                    );
                }
                Some(item) if item.is_object() => {
                    append_role_items_scope(
                        std::slice::from_ref(item),
                        is_instruction_role_item,
                        "input_instructions:",
                        "item",
                        key_input,
                        has_part,
                    );
                }
                _ => {}
            }
            if let Some(previous) = body.get("previous_response_id").and_then(|v| v.as_str()) {
                start_key_part(key_input, has_part);
                key_input.push_str("previous_response_id:");
                append_len_prefixed(key_input, previous);
            }
        }
        CacheRequestFamily::Gemini => {
            for field in ["systemInstruction", "system_instruction"] {
                if let Some(system) = body.get(field) {
                    start_key_part(key_input, has_part);
                    key_input.push_str(field);
                    key_input.push(':');
                    let hash = Sha256::digest(canonical_json_for_key(system).as_bytes());
                    key_input.push_str(&hex::encode(hash));
                }
            }
        }
        CacheRequestFamily::Cohere => {
            if let Some(history) = body.get("chat_history").and_then(Value::as_array) {
                for message in history {
                    if message
                        .get("role")
                        .and_then(Value::as_str)
                        .is_some_and(|role| role.eq_ignore_ascii_case("system"))
                    {
                        start_key_part(key_input, has_part);
                        key_input.push_str("history_instruction:");
                        append_len_prefixed(key_input, &canonical_json_for_key(message));
                    }
                }
            }
            if let Some(preamble) = body.get("preamble") {
                append_hashed_instruction_part("preamble:", preamble, key_input, has_part);
            }
        }
        CacheRequestFamily::LegacyPrompt | CacheRequestFamily::Tgi | CacheRequestFamily::Titan => {}
    }
}

/// Append one instruction container as `label` + SHA-256 of its canonical JSON.
fn append_hashed_instruction_part(
    label: &str,
    value: &Value,
    key_input: &mut String,
    has_part: &mut KeyParts,
) {
    start_key_part(key_input, has_part);
    key_input.push_str(label);
    let hash = Sha256::digest(canonical_json_for_key(value).as_bytes());
    key_input.push_str(&hex::encode(hash));
}

/// Whether a message / input item carries an instruction role
/// (`system` / `developer`, ASCII case-insensitive).
fn is_instruction_role_item(item: &Value) -> bool {
    item.get("role")
        .and_then(Value::as_str)
        .is_some_and(|role| {
            role.eq_ignore_ascii_case("system") || role.eq_ignore_ascii_case("developer")
        })
}

/// Whether a chat message is a tool result: the `tool` role, or the legacy
/// `function` role (ASCII case-insensitive).
fn is_tool_result_message(message: &Value) -> bool {
    message
        .get("role")
        .and_then(Value::as_str)
        .is_some_and(|role| {
            role.eq_ignore_ascii_case("tool") || role.eq_ignore_ascii_case("function")
        })
}

/// Bind every item of `items` that `selected` accepts, in order, under one
/// `label` part, by its exact role string and the SHA-256 of `field`'s
/// canonical JSON (`"item"` hashes the whole item). Positions are bound so
/// moving an item is a new scope.
fn append_role_items_scope(
    items: &[Value],
    selected: fn(&Value) -> bool,
    label: &str,
    field: &str,
    key_input: &mut String,
    has_part: &mut KeyParts,
) {
    let mut wrote = false;
    for (index, item) in items.iter().enumerate() {
        if !selected(item) {
            continue;
        }
        if !wrote {
            start_key_part(key_input, has_part);
            key_input.push_str(label);
            wrote = true;
        }
        let role = item.get("role").and_then(Value::as_str).unwrap_or("");
        let _ = write!(key_input, "{index}:");
        append_len_prefixed(key_input, role);
        let value = if field == "item" {
            item
        } else {
            item.get(field).unwrap_or(&Value::Null)
        };
        let hash = Sha256::digest(canonical_json_for_key(value).as_bytes());
        key_input.push_str(&hex::encode(hash));
        key_input.push(';');
    }
}

fn build_family_semantic_input(family: CacheRequestFamily, body: &Value) -> Option<String> {
    let mut input = String::with_capacity(512);
    match family {
        CacheRequestFamily::Messages => {
            let messages = body.get("messages").and_then(|m| m.as_array())?;
            for msg in messages {
                let role = msg
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("unknown");
                // Instructions and tool results are exact scope, never similarity.
                if is_instruction_role_item(msg) || is_tool_result_message(msg) {
                    continue;
                }
                let content = extract_message_content(msg, PromptTextCanon::Semantic);
                if content.is_empty() {
                    continue;
                }
                push_ascii_lowercase(&mut input, role);
                input.push_str(": ");
                input.push_str(&content);
                input.push('\n');
            }
        }
        CacheRequestFamily::Responses => {
            if let Some(raw) = body.get("input") {
                let text = extract_responses_input_text(raw, PromptTextCanon::Semantic);
                if !text.is_empty() {
                    input.push_str("input: ");
                    input.push_str(&text);
                    input.push('\n');
                }
            }
        }
        CacheRequestFamily::Gemini => {
            let contents = body.get("contents").and_then(|c| c.as_array())?;
            for content in contents {
                let role = content
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("user");
                let text = content
                    .get("parts")
                    .and_then(|p| p.as_array())
                    .map(|parts| extract_gemini_parts_text(parts, PromptTextCanon::Semantic))
                    .unwrap_or_default();
                if text.is_empty() {
                    continue;
                }
                push_ascii_lowercase(&mut input, role);
                input.push_str(": ");
                input.push_str(&text);
                input.push('\n');
            }
        }
        CacheRequestFamily::Cohere => {
            if let Some(history) = body.get("chat_history").and_then(|h| h.as_array()) {
                for msg in history {
                    let role = msg
                        .get("role")
                        .and_then(|r| r.as_str())
                        .unwrap_or("unknown");
                    if role.eq_ignore_ascii_case("system") {
                        continue;
                    }
                    let message_text = msg
                        .get("message")
                        .and_then(|c| c.as_str())
                        .map(normalize_text)
                        .unwrap_or_default();
                    let content_text = msg
                        .get("content")
                        .and_then(|c| c.as_str())
                        .map(normalize_text)
                        .unwrap_or_default();
                    if message_text.is_empty() && content_text.is_empty() {
                        continue;
                    }
                    push_ascii_lowercase(&mut input, role);
                    input.push_str(": ");
                    if !message_text.is_empty() {
                        input.push_str(&message_text);
                    }
                    if !content_text.is_empty() {
                        if !message_text.is_empty() {
                            input.push('\x1e');
                        }
                        input.push_str(&content_text);
                    }
                    input.push('\n');
                }
            }
            if let Some(message) = body.get("message").and_then(|m| m.as_str()) {
                let normalized = normalize_text(message);
                if !normalized.is_empty() {
                    input.push_str("user: ");
                    input.push_str(&normalized);
                    input.push('\n');
                }
            }
        }
        CacheRequestFamily::LegacyPrompt => {
            let prompt = prompt_value_for_key(body.get("prompt")?, PromptTextCanon::Semantic);
            if !prompt.is_empty() {
                input.push_str("prompt: ");
                input.push_str(&prompt);
                input.push('\n');
            }
        }
        CacheRequestFamily::Tgi => {
            let inputs = prompt_value_for_key(body.get("inputs")?, PromptTextCanon::Semantic);
            if !inputs.is_empty() {
                input.push_str("inputs: ");
                input.push_str(&inputs);
                input.push('\n');
            }
        }
        CacheRequestFamily::Titan => {
            let input_text = body.get("inputText").and_then(|v| v.as_str())?;
            let normalized = normalize_text(input_text);
            if !normalized.is_empty() {
                input.push_str("inputText: ");
                input.push_str(&normalized);
                input.push('\n');
            }
        }
    }

    if input.trim().is_empty() {
        None
    } else {
        Some(input)
    }
}

fn prompt_value_for_key(value: &Value, mode: PromptTextCanon) -> String {
    match value {
        Value::String(text) => canonicalize_prompt_text(text, mode),
        Value::Array(items) => {
            let mut normalized = String::new();
            let _ = write!(normalized, "array:{}:", items.len());
            for item in items {
                let text = match item {
                    Value::String(text) => canonicalize_prompt_text(text, mode),
                    other => canonicalize_prompt_text(&canonical_json_for_key(other), mode),
                };
                append_len_prefixed(&mut normalized, &text);
            }
            normalized
        }
        other => canonicalize_prompt_text(&canonical_json_for_key(other), mode),
    }
}

/// Whether any `Cache-Control` field in `headers` carries one of `directives`
/// as a member name (ASCII case-insensitive, any argument).
///
/// Deliberately conservative: members are split on every comma, so a comma
/// inside a quoted argument can only produce an extra candidate name, never
/// hide a real top-level directive. A false positive is a safe cache bypass.
fn cache_control_has_directive(headers: &HashMap<String, String>, directives: &[&str]) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
        .any(|(_, value)| {
            value.split(',').any(|member| {
                let name = member.split('=').next().unwrap_or("").trim();
                directives
                    .iter()
                    .any(|directive| name.eq_ignore_ascii_case(directive))
            })
        })
}

/// A response whose origin forbade retention (`no-store`, bare or qualified
/// `private`) or that establishes per-client session state (`Set-Cookie`) is
/// never stored locally or in Redis. The body of a `Set-Cookie` response may be
/// personalized to that session even though the cookie header itself would be
/// stripped from the retained copy.
fn response_forbids_retention(headers: &HashMap<String, String>) -> bool {
    cache_control_has_directive(headers, &["no-store", "private"])
        || headers.keys().any(|name| {
            name.eq_ignore_ascii_case("set-cookie") || name.eq_ignore_ascii_case("set-cookie2")
        })
}

/// A request carrying `Cache-Control: no-store` or `no-cache` asks for a fresh
/// generation that is not retained, so it bypasses both lookup and storage.
fn request_forbids_cache(headers: &HashMap<String, String>) -> bool {
    cache_control_has_directive(headers, &["no-store", "no-cache"])
}

/// An unsigned integer, also in a decimal spelling such as `1024.0` or `1e3`,
/// which the published schema accepts as an integer. A value that `f64` cannot
/// hold exactly is far above every limit.
fn integral_u64(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|number| number.fract() == 0.0 && *number >= 0.0)
            .map(|number| number as u64)
    })
}

/// Whole seconds elapsed on the monotonic clock since `origin`.
fn monotonic_elapsed_secs(origin: Instant) -> u64 {
    Instant::now().saturating_duration_since(origin).as_secs()
}

/// Whether a vector-index rebuild at monotonic second `now_secs` falls inside
/// the interval after the last one (`u64::MAX`: never rebuilt).
fn vector_rebuild_throttled(last: u64, now_secs: u64) -> bool {
    last != u64::MAX && now_secs.saturating_sub(last) < VECTOR_REBUILD_INTERVAL_SECONDS
}

/// What is left of `ttl` since an authenticated seal time, if anything. `None`
/// also for a seal further ahead than the clock-skew allowance.
///
/// The time already used counts to the fraction of a second. The remainder also
/// bounds a copy by the monotonic clock, and rounding it up would extend the
/// copy when the wall clock steps back.
fn redis_seal_remaining(sealed_at_epoch_seconds: u64, ttl: Duration) -> Option<Duration> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let sealed_at = Duration::from_secs(sealed_at_epoch_seconds);
    let skew = Duration::from_secs(REDIS_SEAL_CLOCK_SKEW_ALLOWANCE_SECONDS);
    let age = now.saturating_sub(sealed_at);
    (sealed_at <= now.saturating_add(skew) && age < ttl).then(|| ttl.saturating_sub(age))
}

fn current_epoch_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn push_ascii_lowercase(buffer: &mut String, value: &str) {
    for ch in value.chars() {
        buffer.push(ch.to_ascii_lowercase());
    }
}

/// Produce a canonical key fragment for a sampling parameter value.
///
/// Numeric values are normalized through their `f64` form so that
/// semantically identical encodings collapse to a single representation:
/// `1`, `1.0`, and `1e0` all render to `"1"`, and `0.70`/`0.7` both render to
/// `"0.7"`. Without this, two requests with the same effective temperature or
/// top_p would produce different cache keys and miss each other.
///
/// `f64::to_string` emits the shortest round-trippable decimal, so distinct
/// values (e.g. `0.7` vs `0.71`) are preserved. Integers that cannot be
/// represented exactly as `f64` (magnitude beyond 2^53) fall back to the raw
/// `Value` serialization to avoid collapsing distinct large integers; sampling
/// parameters are always small floats, so this fallback is only a safety net.
fn canonical_param_value(value: &Value) -> String {
    if let Some(n) = value.as_f64()
        && n.is_finite()
    {
        // Only trust the f64 normalization when it round-trips the original
        // integer exactly; otherwise keep the raw representation.
        if let Some(i) = value.as_i64() {
            if i as f64 as i64 == i {
                return n.to_string();
            }
        } else if let Some(u) = value.as_u64() {
            if u as f64 as u64 == u {
                return n.to_string();
            }
        } else {
            // Floating-point input: f64 already captures it exactly.
            return n.to_string();
        }
    }
    canonical_json_for_key(value)
}

fn cache_entry_approx_size(
    body_len: usize,
    headers: &HashMap<String, String>,
    semantic_scope_key: Option<&String>,
    embedding: Option<&EmbeddingPoint>,
) -> usize {
    let header_size = headers
        .iter()
        .map(|(name, value)| name.len().saturating_add(value.len()))
        .sum::<usize>();
    let scope_size = semantic_scope_key.map(|scope| scope.len()).unwrap_or(0);
    let embedding_size = embedding.map(EmbeddingPoint::approx_size).unwrap_or(0);

    // This bounds retained response entries, including their semantic vector
    // copy. Published HNSW generations and in-flight rebuild workspace are
    // charged separately against the same `max_total_size_bytes` budget.
    mem::size_of::<CacheEntry>()
        .saturating_add(body_len)
        .saturating_add(header_size)
        .saturating_add(scope_size)
        .saturating_add(embedding_size)
}

fn estimate_hnsw_point_retained_bytes(
    embedding: &EmbeddingPoint,
    cache_key: &str,
    scope_key: &str,
) -> usize {
    embedding
        .approx_size()
        .saturating_add(mem::size_of::<VectorEntry>())
        .saturating_add(cache_key.len())
        .saturating_add(scope_key.len())
        .saturating_add(HNSW_GRAPH_OVERHEAD_PER_POINT)
}

fn estimate_hnsw_point_peak_bytes(
    embedding: &EmbeddingPoint,
    cache_key: &str,
    scope_key: &str,
) -> usize {
    // Peak during construction: rebuild scan clone + Hnsw internal clone, plus
    // VectorEntry string clones while sorting values into the published map.
    embedding
        .approx_size()
        .saturating_mul(HNSW_BUILD_EMBEDDING_COPIES)
        .saturating_add(
            mem::size_of::<VectorEntry>()
                .saturating_add(cache_key.len())
                .saturating_add(scope_key.len())
                .saturating_mul(2),
        )
        .saturating_add(HNSW_GRAPH_OVERHEAD_PER_POINT)
}

/// Cheap structural check for whether `body` contains any non-text content
/// part, mirroring the traversal in [`build_multimodal_fingerprint`] but
/// short-circuiting on the first match and performing no hashing or
/// canonicalization. Used by `cache_multimodal: reject` to bypass without
/// paying the fingerprinting cost for a body that will be discarded.
fn body_has_multimodal_parts(body: &Value) -> bool {
    match classify_cache_request_family(body) {
        Some(CacheRequestFamily::Messages) => {
            if let Some(messages) = body.get("messages").and_then(|m| m.as_array())
                && messages
                    .iter()
                    .filter_map(|message| message.get("content"))
                    .any(|content| content_has_multimodal_parts(content, PartDialect::OpenAi))
            {
                return true;
            }
            body.get("system")
                .is_some_and(|system| content_has_multimodal_parts(system, PartDialect::OpenAi))
        }
        Some(CacheRequestFamily::Responses) => body
            .get("input")
            .is_some_and(responses_input_has_multimodal_parts),
        Some(CacheRequestFamily::Gemini) => {
            if let Some(contents) = body.get("contents").and_then(|c| c.as_array()) {
                for content in contents {
                    if let Some(parts) = content.get("parts")
                        && content_has_multimodal_parts(parts, PartDialect::Gemini)
                    {
                        return true;
                    }
                }
            }
            for field in ["systemInstruction", "system_instruction"] {
                if let Some(system) = body.get(field)
                    && gemini_instruction_has_multimodal_parts(system)
                {
                    return true;
                }
            }
            false
        }
        // Cohere / legacy / TGI / Titan prompt containers are scalar strings (or
        // string arrays for legacy/TGI) and have no typed multimodal parts in
        // the shapes Ferrum caches. Native tool blocks for Cohere are exact-keyed
        // via shape fields rather than multimodal fingerprints.
        Some(
            CacheRequestFamily::Cohere
            | CacheRequestFamily::LegacyPrompt
            | CacheRequestFamily::Tgi
            | CacheRequestFamily::Titan,
        )
        | None => false,
    }
}

#[derive(Clone, Copy)]
enum PartDialect {
    OpenAi,
    Gemini,
}

/// Returns `true` if a message/system `content` value carries at least one
/// non-text part. A plain string is always text-only; an array contains a
/// multimodal part when any element is not a text block for the dialect; any
/// other scalar/object form is multimodal unless it is itself a text part.
fn content_has_multimodal_parts(content: &Value, dialect: PartDialect) -> bool {
    match content {
        Value::String(_) => false,
        Value::Array(parts) => parts
            .iter()
            .any(|part| !is_text_part_for_dialect(part, dialect)),
        Value::Null => false,
        other => !is_text_part_for_dialect(other, dialect),
    }
}

fn gemini_instruction_has_multimodal_parts(system: &Value) -> bool {
    if system.as_str().is_some() {
        return false;
    }
    if let Some(parts) = system.get("parts").and_then(|p| p.as_array()) {
        return parts.iter().any(|part| !is_gemini_text_part(part));
    }
    if let Some(parts) = system.as_array() {
        return parts.iter().any(|part| !is_gemini_text_part(part));
    }
    !is_gemini_text_part(system)
}

fn responses_input_has_multimodal_parts(input: &Value) -> bool {
    match input {
        Value::String(_) => false,
        Value::Array(items) => items.iter().any(responses_item_has_multimodal_parts),
        other => responses_item_has_multimodal_parts(other),
    }
}

fn responses_item_has_multimodal_parts(item: &Value) -> bool {
    if item.as_str().is_some() {
        return false;
    }
    let Some(object) = item.as_object() else {
        return true;
    };
    if let Some(content) = object.get("content") {
        return content_has_multimodal_parts(content, PartDialect::OpenAi);
    }
    match object.get("type").and_then(|t| t.as_str()) {
        Some("input_text" | "text" | "output_text") => {
            object.get("text").and_then(|t| t.as_str()).is_none()
        }
        Some(_) => true,
        None => object.get("text").and_then(|t| t.as_str()).is_none(),
    }
}

fn build_multimodal_fingerprint(body: &Value) -> Option<String> {
    let mut descriptor = String::new();
    let mut has_part = KeyParts::new();

    match classify_cache_request_family(body) {
        Some(CacheRequestFamily::Messages) => {
            if let Some(messages) = body.get("messages").and_then(|m| m.as_array()) {
                for (message_index, message) in messages.iter().enumerate() {
                    let role = message
                        .get("role")
                        .and_then(|r| r.as_str())
                        .unwrap_or("unknown");
                    if let Some(content) = message.get("content") {
                        append_multimodal_content_fingerprint(
                            &mut descriptor,
                            &mut has_part,
                            "message",
                            Some(message_index),
                            Some(role),
                            content,
                            PartDialect::OpenAi,
                        );
                    }
                }
            }

            if let Some(system) = body.get("system") {
                append_multimodal_content_fingerprint(
                    &mut descriptor,
                    &mut has_part,
                    "system",
                    None,
                    None,
                    system,
                    PartDialect::OpenAi,
                );
            }
        }
        Some(CacheRequestFamily::Responses) => {
            if let Some(input) = body.get("input") {
                append_responses_multimodal_fingerprint(&mut descriptor, &mut has_part, input);
            }
        }
        Some(CacheRequestFamily::Gemini) => {
            if let Some(contents) = body.get("contents").and_then(|c| c.as_array()) {
                for (content_index, content) in contents.iter().enumerate() {
                    let role = content
                        .get("role")
                        .and_then(|r| r.as_str())
                        .unwrap_or("user");
                    if let Some(parts) = content.get("parts") {
                        append_multimodal_content_fingerprint(
                            &mut descriptor,
                            &mut has_part,
                            "contents",
                            Some(content_index),
                            Some(role),
                            parts,
                            PartDialect::Gemini,
                        );
                    }
                }
            }
            for field in ["systemInstruction", "system_instruction"] {
                if let Some(system) = body.get(field) {
                    if let Some(parts) = system.get("parts") {
                        append_multimodal_content_fingerprint(
                            &mut descriptor,
                            &mut has_part,
                            field,
                            None,
                            None,
                            parts,
                            PartDialect::Gemini,
                        );
                    } else if system.as_str().is_none() {
                        append_multimodal_content_fingerprint(
                            &mut descriptor,
                            &mut has_part,
                            field,
                            None,
                            None,
                            system,
                            PartDialect::Gemini,
                        );
                    }
                }
            }
        }
        Some(
            CacheRequestFamily::Cohere
            | CacheRequestFamily::LegacyPrompt
            | CacheRequestFamily::Tgi
            | CacheRequestFamily::Titan,
        )
        | None => {}
    }

    if has_part.is_empty() {
        None
    } else {
        Some(has_part.finish("ferrum-ai-semantic-cache-multimodal-v2", &descriptor))
    }
}

fn append_responses_multimodal_fingerprint(
    buffer: &mut String,
    has_part: &mut KeyParts,
    input: &Value,
) {
    match input {
        Value::String(_) => {}
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                append_responses_item_multimodal_fingerprint(buffer, has_part, Some(index), item);
            }
        }
        other => {
            append_responses_item_multimodal_fingerprint(buffer, has_part, None, other);
        }
    }
}

fn append_responses_item_multimodal_fingerprint(
    buffer: &mut String,
    has_part: &mut KeyParts,
    index: Option<usize>,
    item: &Value,
) {
    if item.as_str().is_some() {
        return;
    }
    if let Some(content) = item.get("content") {
        append_multimodal_content_fingerprint(
            buffer,
            has_part,
            "input",
            index,
            item.get("role").and_then(|r| r.as_str()),
            content,
            PartDialect::OpenAi,
        );
        return;
    }
    if responses_item_has_multimodal_parts(item) {
        append_multimodal_part_descriptor(
            buffer,
            has_part,
            "input",
            index,
            item.get("role").and_then(|r| r.as_str()),
            None,
            item,
        );
    }
}

fn append_multimodal_content_fingerprint(
    buffer: &mut String,
    has_part: &mut KeyParts,
    owner: &str,
    owner_index: Option<usize>,
    role: Option<&str>,
    content: &Value,
    dialect: PartDialect,
) {
    match content {
        Value::String(_) => {}
        Value::Array(parts) => {
            // Each part repeats the role.
            let role = role.map(role_descriptor);
            for (part_index, part) in parts.iter().enumerate() {
                if is_text_part_for_dialect(part, dialect) {
                    continue;
                }
                append_multimodal_part_descriptor(
                    buffer,
                    has_part,
                    owner,
                    owner_index,
                    role.as_deref(),
                    Some(part_index),
                    part,
                );
            }
        }
        Value::Null => {}
        other => {
            if !is_text_part_for_dialect(other, dialect) {
                append_multimodal_part_descriptor(
                    buffer,
                    has_part,
                    owner,
                    owner_index,
                    role,
                    None,
                    other,
                );
            }
        }
    }
}

/// `role`, or a digest in place of a role that is longer than any API defines.
fn role_descriptor(role: &str) -> Cow<'_, str> {
    const MAX_ROLE_BYTES: usize = 64;
    if role.len() <= MAX_ROLE_BYTES {
        return Cow::Borrowed(role);
    }
    let digest = Sha256::digest(role.to_ascii_lowercase().as_bytes());
    Cow::Owned(format!("role_sha256:{}", hex::encode(digest)))
}

fn append_multimodal_part_descriptor(
    buffer: &mut String,
    has_part: &mut KeyParts,
    owner: &str,
    owner_index: Option<usize>,
    role: Option<&str>,
    part_index: Option<usize>,
    part: &Value,
) {
    start_key_part(buffer, has_part);
    buffer.push_str(owner);
    if let Some(index) = owner_index {
        let _ = write!(buffer, "[{index}]");
    }
    if let Some(role) = role {
        buffer.push_str(":role:");
        append_ascii_lowercase_len_prefixed(buffer, role);
    }
    if let Some(index) = part_index {
        let _ = write!(buffer, ":part[{index}]");
    }
    buffer.push(':');
    append_canonical_multimodal_value(buffer, part);
}

fn is_text_part_for_dialect(part: &Value, dialect: PartDialect) -> bool {
    match dialect {
        PartDialect::OpenAi => is_openai_text_content_part(part),
        PartDialect::Gemini => is_gemini_text_part(part),
    }
}

fn is_openai_text_content_part(part: &Value) -> bool {
    // A part counts as "text" only when it has a text-bearing `type` AND a
    // string `text` field — exactly the shape prompt extraction folds into the
    // message/input text. OpenAI Chat uses `type: "text"`; Responses also uses
    // `input_text` / `output_text`. Without the string-`text` requirement a
    // malformed part like `{"type": "text"}` would be skipped by both the
    // fingerprint and text extractors, so two requests differing only in such a
    // part would collide. Requiring a string `text` makes the partition
    // exhaustive: malformed parts fall through to fingerprinting instead.
    matches!(
        part.get("type").and_then(|t| t.as_str()),
        Some("text" | "input_text" | "output_text")
    ) && part.get("text").and_then(|t| t.as_str()).is_some()
}

fn is_gemini_text_part(part: &Value) -> bool {
    // Gemini text parts are typically `{"text": "..."}` without an OpenAI-style
    // `type` field. Any media / function-call keys make the part non-text so it
    // is fingerprinted instead of folded into prompt text.
    part.get("text").and_then(|t| t.as_str()).is_some()
        && part.get("inlineData").is_none()
        && part.get("inline_data").is_none()
        && part.get("fileData").is_none()
        && part.get("file_data").is_none()
        && part.get("functionCall").is_none()
        && part.get("function_call").is_none()
        && part.get("functionResponse").is_none()
        && part.get("function_response").is_none()
        && part.get("toolCall").is_none()
        && part.get("tool_call").is_none()
        && part.get("toolResponse").is_none()
        && part.get("tool_response").is_none()
}

fn append_canonical_multimodal_value(buffer: &mut String, value: &Value) {
    match value {
        Value::Null => buffer.push_str("null"),
        Value::Bool(value) => {
            let _ = write!(buffer, "bool:{value}");
        }
        Value::Number(value) => {
            buffer.push_str("number:");
            buffer.push_str(&value.to_string());
        }
        Value::String(value) => {
            buffer.push_str("string_sha256:");
            buffer.push_str(&hex::encode(Sha256::digest(value.as_bytes())));
        }
        Value::Array(values) => {
            buffer.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    buffer.push(',');
                }
                append_canonical_multimodal_value(buffer, value);
            }
            buffer.push(']');
        }
        Value::Object(map) => {
            buffer.push('{');
            let mut keys = map.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    buffer.push(',');
                }
                buffer.push_str("key:");
                append_len_prefixed(buffer, key);
                buffer.push('=');
                if key == "type"
                    && let Some(part_type) = map.get(key).and_then(|value| value.as_str())
                {
                    // Preserve the original case of the content-part `type`.
                    // Non-text parts are folded into the exact cache key ONLY
                    // through this fingerprint, so lowercasing here would let a
                    // request with `"type": "Image"` collapse onto a cached
                    // response stored for `"type": "image"` (and vice versa).
                    // Upstream model APIs may treat differently-cased enum
                    // values as distinct (or reject one), so they must not share
                    // a cache entry. `is_openai_text_content_part` is likewise
                    // case-sensitive, keeping the two paths consistent.
                    buffer.push_str("type:");
                    append_len_prefixed(buffer, part_type);
                } else if let Some(value) = map.get(key) {
                    append_canonical_multimodal_value(buffer, value);
                }
            }
            buffer.push('}');
        }
    }
}

fn append_len_prefixed(buffer: &mut String, value: &str) {
    let _ = write!(buffer, "{}:", value.len());
    buffer.push_str(value);
}

/// Recursion bound for key-only canonical JSON serialization.
///
/// Ordinary request parsing already has serde_json's recursion guard. This
/// second bound keeps cache-key work independently bounded; unusually deep
/// values fall back to their structurally safe insertion-order serialization,
/// which can only cause a conservative cache miss.
const MAX_CACHE_KEY_JSON_DEPTH: usize = 64;

/// Serialize JSON with recursively sorted object keys while preserving array
/// order and scalar bytes. `serde_json`'s `preserve_order` feature is enabled
/// transitively in this build, so `Value::to_string()` alone is not canonical.
fn canonical_json_for_key(value: &Value) -> String {
    let mut canonical = String::new();
    if append_canonical_json_for_key(&mut canonical, value, MAX_CACHE_KEY_JSON_DEPTH) {
        canonical
    } else {
        value.to_string()
    }
}

fn append_canonical_json_for_key(
    buffer: &mut String,
    value: &Value,
    depth_remaining: usize,
) -> bool {
    match value {
        Value::Array(values) => {
            if depth_remaining == 0 {
                return false;
            }
            buffer.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    buffer.push(',');
                }
                if !append_canonical_json_for_key(buffer, value, depth_remaining - 1) {
                    return false;
                }
            }
            buffer.push(']');
            true
        }
        Value::Object(map) => {
            if depth_remaining == 0 {
                return false;
            }
            buffer.push('{');
            let mut keys = map.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    buffer.push(',');
                }
                let Ok(encoded_key) = serde_json::to_string(key) else {
                    return false;
                };
                buffer.push_str(&encoded_key);
                buffer.push(':');
                let Some(child) = map.get(key) else {
                    return false;
                };
                if !append_canonical_json_for_key(buffer, child, depth_remaining - 1) {
                    return false;
                }
            }
            buffer.push('}');
            true
        }
        _ => {
            let _ = write!(buffer, "{value}");
            true
        }
    }
}

fn append_ascii_lowercase_len_prefixed(buffer: &mut String, value: &str) {
    let _ = write!(buffer, "{}:", value.len());
    push_ascii_lowercase(buffer, value);
}

fn insert_optional_model(payload: &mut Value, model: &Option<String>) {
    if let (Value::Object(map), Some(model)) = (payload, model) {
        map.insert("model".to_string(), Value::String(model.clone()));
    }
}

fn insert_optional_string(payload: &mut Value, field: &str, value: &Option<String>) {
    if let (Value::Object(map), Some(value)) = (payload, value) {
        map.insert(field.to_string(), Value::String(value.clone()));
    }
}

fn insert_optional_dimension(payload: &mut Value, field: &str, value: Option<usize>) {
    if let (Value::Object(map), Some(value)) = (payload, value) {
        map.insert(field.to_string(), json!(value));
    }
}

fn build_openai_embedding_payload(semantic: &SemanticConfig, input: &str) -> Value {
    let mut payload = json!({ "input": input });
    insert_optional_model(&mut payload, &semantic.model);
    insert_optional_dimension(&mut payload, "dimensions", semantic.output_dimension);
    payload
}

fn build_embedding_request_payload(semantic: &SemanticConfig, input: &str) -> Value {
    match semantic.provider {
        EmbeddingProvider::OpenAi | EmbeddingProvider::AzureOpenAi => {
            build_openai_embedding_payload(semantic, input)
        }
        EmbeddingProvider::Mistral => {
            let mut payload = json!({ "input": input });
            insert_optional_model(&mut payload, &semantic.model);
            insert_optional_dimension(&mut payload, "output_dimension", semantic.output_dimension);
            payload
        }
        EmbeddingProvider::Voyage => {
            let mut payload = json!({ "input": input });
            insert_optional_model(&mut payload, &semantic.model);
            insert_optional_string(&mut payload, "input_type", &semantic.input_type);
            insert_optional_dimension(&mut payload, "output_dimension", semantic.output_dimension);
            payload
        }
        EmbeddingProvider::Cohere => {
            let input_type = semantic
                .input_type
                .as_deref()
                .unwrap_or("search_query")
                .to_string();
            let mut payload = json!({
                "texts": [input],
                "input_type": input_type,
                "embedding_types": ["float"],
            });
            insert_optional_model(&mut payload, &semantic.model);
            insert_optional_dimension(&mut payload, "output_dimension", semantic.output_dimension);
            payload
        }
        EmbeddingProvider::GoogleGemini => {
            let mut payload = json!({
                "content": {
                    "parts": [
                        { "text": input }
                    ]
                }
            });
            insert_optional_model(&mut payload, &semantic.model);
            insert_optional_string(&mut payload, "taskType", &semantic.input_type);
            insert_optional_dimension(
                &mut payload,
                "outputDimensionality",
                semantic.output_dimension,
            );
            payload
        }
        EmbeddingProvider::GoogleVertex => {
            let mut instance = json!({ "content": input });
            insert_optional_string(&mut instance, "task_type", &semantic.input_type);

            let mut payload = json!({ "instances": [instance] });
            if let Some(output_dimension) = semantic.output_dimension
                && let Value::Object(map) = &mut payload
            {
                map.insert(
                    "parameters".to_string(),
                    json!({ "outputDimensionality": output_dimension }),
                );
            }
            payload
        }
        EmbeddingProvider::BedrockTitan => {
            let mut payload = json!({ "inputText": input });
            insert_optional_dimension(&mut payload, "dimensions", semantic.output_dimension);
            payload
        }
        EmbeddingProvider::BedrockCohere => {
            let input_type = semantic
                .input_type
                .as_deref()
                .unwrap_or("search_query")
                .to_string();
            let mut payload = json!({
                "texts": [input],
                "input_type": input_type,
                "embedding_types": ["float"],
            });
            insert_optional_dimension(&mut payload, "output_dimension", semantic.output_dimension);
            payload
        }
    }
}

fn embedding_array_candidate(value: &Value) -> Option<&Value> {
    let array = value.as_array()?;
    if let Some(first) = array.first()
        && first.as_array().is_some()
    {
        return Some(first);
    }
    Some(value)
}

fn first_embedding_array(body: &Value) -> Option<(&Value, &'static str)> {
    for (path, label) in [
        ("/data/0/embedding", "data[0].embedding"),
        ("/embedding/values", "embedding.values"),
        ("/embedding", "embedding"),
        ("/embeddings/0/values", "embeddings[0].values"),
        ("/embeddings/0", "embeddings[0]"),
        ("/embeddings/float", "embeddings.float[0]"),
        (
            "/predictions/0/embeddings/values",
            "predictions[0].embeddings.values",
        ),
        (
            "/predictions/0/embeddings/float",
            "predictions[0].embeddings.float[0]",
        ),
        ("/embeddingsByType/float", "embeddingsByType.float"),
        ("/embeddingByTypes/float", "embeddingByTypes.float"),
        ("/embeddings_by_type/float", "embeddings_by_type.float"),
        ("/results/0/embedding", "results[0].embedding"),
    ] {
        if let Some(value) = body.pointer(path).and_then(embedding_array_candidate) {
            return Some((value, label));
        }
    }
    None
}

fn parse_embedding_response(
    body: &Value,
    expected_dimension: Option<usize>,
) -> Result<Vec<f32>, String> {
    let (embedding, label) = first_embedding_array(body).ok_or_else(|| {
        "missing embedding array at data[0].embedding, embedding, embedding.values, \
         embeddings[0], embeddings.float[0], predictions[0].embeddings.values, \
         embeddingsByType.float, or results[0].embedding"
            .to_string()
    })?;

    let values = embedding
        .as_array()
        .ok_or_else(|| format!("embedding field at {label} must be an array"))?;
    if values.is_empty() {
        return Err(format!("embedding array at {label} must not be empty"));
    }
    if values.len() > MAX_EMBEDDING_DIMENSIONS {
        return Err(format!(
            "embedding array at {label} exceeds the maximum dimension {MAX_EMBEDDING_DIMENSIONS}"
        ));
    }
    if let Some(expected) = expected_dimension
        && values.len() != expected
    {
        return Err(format!(
            "embedding array at {label} has dimension {}, expected {expected}",
            values.len()
        ));
    }
    let mut result = Vec::with_capacity(values.len());
    for value in values {
        let Some(number) = value.as_f64() else {
            return Err(format!("embedding array values at {label} must be numbers"));
        };
        if !number.is_finite() || number < f32::MIN as f64 || number > f32::MAX as f64 {
            return Err(format!(
                "embedding array at {label} contains an out-of-range value"
            ));
        }
        result.push(number as f32);
    }
    Ok(result)
}

/// How prompt / instruction string bytes are folded into cache material.
///
/// Exact keys preserve LLM-significant case and whitespace. Semantic embedding
/// input and semantic scope text keep the historical lowercase + whitespace
/// collapse so approximate matching is not unintentionally changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PromptTextCanon {
    Exact,
    Semantic,
}

fn canonicalize_prompt_text(text: &str, mode: PromptTextCanon) -> String {
    match mode {
        PromptTextCanon::Exact => text.to_string(),
        PromptTextCanon::Semantic => normalize_text(text),
    }
}

/// Normalize text for semantic embedding/scope material: lowercase, collapse
/// whitespace to single spaces, trim.
///
/// Single-pass: previously called `to_ascii_lowercase()` first (one extra
/// allocation) then iterated chars to collapse whitespace. The lowercase
/// step is now folded into the iteration so the function does one pass and
/// one allocation instead of two.
fn normalize_text(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut prev_was_space = true; // trim leading
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_was_space {
                result.push(' ');
                prev_was_space = true;
            }
        } else {
            result.push(ch.to_ascii_lowercase());
            prev_was_space = false;
        }
    }
    // Trim trailing space
    if result.ends_with(' ') {
        result.pop();
    }
    result
}

#[async_trait]
impl Plugin for AiSemanticCache {
    fn name(&self) -> &str {
        "ai_semantic_cache"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    // Every short-circuit is a cached provider response (a cache HIT), never
    // a rejection of this plugin's own.
    fn rejects_with_origin_response(&self) -> bool {
        true
    }

    fn priority(&self) -> u16 {
        super::priority::AI_SEMANTIC_CACHE
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::AFTER_PROXY
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        super::HTTP_ONLY_PROTOCOLS
    }

    fn start_background_tasks(&self) -> Result<(), String> {
        let mut slot = self.maintenance.lock().map_err(|_| {
            "ai_semantic_cache: maintenance lock poisoned; refusing to start workers".to_string()
        })?;
        if slot.is_some() {
            return Ok(());
        }
        let _runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            "ai_semantic_cache: start_background_tasks requires a Tokio runtime".to_string()
        })?;

        let cancel = CancellationToken::new();
        let mut handles = Vec::with_capacity(2);

        // Cleanup worker: waits for commit, then reacts to cheap dirty signals
        // and a bounded interval tick. Never spawned from the request path.
        {
            let cancel = cancel.clone();
            let committed = Arc::clone(&self.maintenance_committed);
            let signal = Arc::clone(&self.cleanup_signal);
            let plugin_cache = Arc::clone(&self.cache);
            let peer_copies = self.peer_copies.clone();
            let cleanup_running = Arc::clone(&self.cleanup_running);
            let dirty = Arc::clone(&self.vector_index_dirty);
            let rebuild_signal = Arc::clone(&self.rebuild_signal);
            let ttl = self.ttl;
            let max_entries = self.max_entries;
            let semantic_enabled = self.semantic.is_some();
            handles.push(tokio::spawn(async move {
                // Stay dormant until PluginCache commit so activation rollback
                // aborts without maintenance side effects.
                while !committed.load(Ordering::Acquire) {
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        _ = signal.notified() => {},
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                    }
                }
                let mut interval =
                    tokio::time::interval(Duration::from_secs(CLEANUP_INTERVAL_SECONDS));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        _ = signal.notified() => {},
                        _ = interval.tick() => {},
                    }
                    if cancel.is_cancelled() {
                        return;
                    }
                    if cleanup_running
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        continue;
                    }
                    let _running_guard = CleanupRunningGuard {
                        running: Arc::clone(&cleanup_running),
                    };
                    let cleanup_cache = Arc::clone(&plugin_cache);
                    let cleanup_copies = peer_copies.clone();
                    let removed_semantic = match tokio::task::spawn_blocking(move || {
                        if let Some(copies) = cleanup_copies {
                            copies.sweep(ttl, || {});
                        }
                        AiSemanticCache::run_cleanup(&cleanup_cache, ttl, max_entries)
                    })
                    .await
                    {
                        Ok(removed) => removed,
                        Err(error) => {
                            debug!(
                                error = %error,
                                "ai_semantic_cache: cleanup worker join failed"
                            );
                            false
                        }
                    };
                    if removed_semantic && semantic_enabled {
                        dirty.store(true, Ordering::Release);
                        rebuild_signal.notify_one();
                    }
                }
            }));
        }

        // Rebuild worker: only meaningful when semantic mode is enabled.
        if self.semantic.is_some() {
            let cancel = cancel.clone();
            let committed = Arc::clone(&self.maintenance_committed);
            let signal = Arc::clone(&self.rebuild_signal);
            // Reconstruct a thin rebuild closure via cloned Arcs + config.
            let cache = Arc::clone(&self.cache);
            let vector_index = Arc::clone(&self.vector_index);
            let dirty = Arc::clone(&self.vector_index_dirty);
            let rebuild_running = Arc::clone(&self.vector_index_rebuild_running);
            let cache_budget = Arc::clone(&self.cache_budget);
            let rebuild_reserved_bytes = Arc::clone(&self.rebuild_reserved_bytes);
            let last_vector_rebuild = Arc::clone(&self.last_vector_rebuild);
            let created_at = self.created_at;
            let ttl = self.ttl;
            let max_candidates = self
                .semantic
                .as_ref()
                .map(|s| s.max_candidates)
                .unwrap_or(16);
            handles.push(tokio::spawn(async move {
                while !committed.load(Ordering::Acquire) {
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        _ = signal.notified() => {},
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                    }
                }
                let mut interval =
                    tokio::time::interval(Duration::from_secs(VECTOR_REBUILD_INTERVAL_SECONDS));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        _ = signal.notified() => {},
                        _ = interval.tick() => {},
                    }
                    if cancel.is_cancelled() {
                        return;
                    }
                    if !dirty.load(Ordering::Acquire) {
                        continue;
                    }
                    let now_secs = monotonic_elapsed_secs(created_at);
                    let has_snapshot = vector_index.load().is_some();
                    let last = last_vector_rebuild.load(Ordering::Relaxed);
                    if has_snapshot && vector_rebuild_throttled(last, now_secs) {
                        continue;
                    }
                    if rebuild_running
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        continue;
                    }
                    if !dirty.swap(false, Ordering::AcqRel) {
                        rebuild_running.store(false, Ordering::Release);
                        continue;
                    }
                    last_vector_rebuild.store(now_secs, Ordering::Release);
                    let _state_guard = RebuildStateGuard {
                        running: Arc::clone(&rebuild_running),
                        reserved: Arc::clone(&rebuild_reserved_bytes),
                    };
                    let build_result = AiSemanticCache::build_vector_snapshot(
                        Arc::clone(&cache),
                        ttl,
                        max_candidates,
                        Arc::clone(&cache_budget),
                        Arc::clone(&rebuild_reserved_bytes),
                    )
                    .await;
                    AiSemanticCache::store_vector_snapshot_result(
                        build_result,
                        vector_index.as_ref(),
                        dirty.as_ref(),
                        rebuild_reserved_bytes.as_ref(),
                    );
                }
            }));
        }

        *slot = Some(MaintenanceHandles { cancel, handles });
        Ok(())
    }

    fn commit_background_tasks(&self) {
        self.maintenance_committed.store(true, Ordering::Release);
        // Wake staged workers that may be polling for commit.
        self.cleanup_signal.notify_waiters();
        self.rebuild_signal.notify_waiters();
    }

    /// The request body must be buffered, but this plugin no longer needs it
    /// *before* `before_proxy`: lookup runs in the final-request-body hook over
    /// the fully transformed backend-visible bytes.
    fn requires_request_body_buffering(&self) -> bool {
        true
    }

    fn needs_final_request_body_context(&self) -> bool {
        true
    }

    /// Lookup is a terminal request-phase boundary: a hit returns the retained
    /// provider response instead of dispatching. Declaring it here keeps it
    /// ahead of backend-only circuit-breaker / pool / TLS preflight, in the same
    /// stage as `ai_federation` (4060) — and, because this plugin's priority is
    /// 4057, ordered before it.
    fn requires_final_request_body_before_backend_dispatch(&self) -> bool {
        true
    }

    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        ctx.method == "POST"
            && ctx
                .headers
                .get("content-type")
                .is_some_and(|ct| is_json_content_type(ct))
    }

    fn requires_response_body_buffering(&self) -> bool {
        true
    }

    fn should_buffer_response_body(&self, ctx: &RequestContext) -> bool {
        ctx.metadata.contains_key(&self.meta_cache_key)
    }

    fn should_buffer_response_body_for_content_type(
        &self,
        ctx: &RequestContext,
        content_type: Option<&str>,
        _response_status: u16,
        _response_headers: &HashMap<String, String>,
    ) -> bool {
        self.should_buffer_response_body(ctx)
            && !content_type.is_some_and(is_event_stream_content_type)
    }

    /// Exact + semantic cache lookup over the **finalized backend-visible
    /// request**.
    ///
    /// This deliberately runs in `on_final_request_body_with_context` rather
    /// than `before_proxy`. A retained completion may only be replayed to a
    /// request that provably shares every dimension the provider could decide
    /// on, and in `before_proxy` none of those dimensions are final yet:
    ///
    /// * `request_transformer` (3000) has not rewritten headers or the query,
    ///   so a "backend-visible" header/query partition taken there describes a
    ///   request that will never be sent;
    /// * no `transform_request_body` hook has run, so the prompt bytes keyed
    ///   there are not the prompt bytes the provider would receive
    ///   (`compression` request decode at 4050, `ai_prompt_compressor` at
    ///   4055, `mcp_gateway`/`ai_stream_router` body rewrites);
    /// * fail-closed final-request-body validators have not run, so a hit could
    ///   answer a request the gateway had already decided to refuse — in
    ///   particular `ai_prompt_compressor` stages a marker-sanitization
    ///   rejection in its transform and enforces it in its final hook at 4055.
    ///
    /// Running here — after every request-body transform, after 4055, and
    /// before `ai_federation`'s provider I/O at 4060 — makes the partition
    /// describe the request that would actually be dispatched. Every admission
    /// guardrail that must precede a hit (rate limiting, WAF, prompt shield,
    /// body/OpenAPI validation, semantic firewall, request guard, tool
    /// governor) still runs earlier, in `before_proxy`.
    ///
    /// Only `ctx.metadata` and the semantic staging maps survive this hook on
    /// H1/H2, which is all this plugin writes.
    async fn on_final_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        // Only cache POST requests with JSON body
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

        if body.is_empty() {
            return PluginResult::Continue;
        }

        let json: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return PluginResult::Continue,
        };

        // The key is derived from the body read as UTF-8. Under any other
        // declared charset the provider may decode another prompt from the same
        // bytes, so its completion must not be stored or served under this one.
        if json_sniff::declares_unreadable_charset(Some(content_type)) {
            debug!(
                "ai_semantic_cache: skipping request body declared in a charset other than UTF-8"
            );
            self.clear_instance_staging(ctx);
            self.set_cache_status(ctx, "BYPASS");
            return PluginResult::Continue;
        }

        // `serde_json` collapses duplicate object members to the LAST value,
        // while the original bytes are what a miss forwards to the provider —
        // whose parser may keep the FIRST. Keying or storing on the collapsed
        // view would let one prompt/model's completion be retained under
        // another's key. Screen the exact final bytes with the shared bounded
        // scanner (budget exhaustion also reports ambiguity) and treat an
        // ambiguous document like an unknown shape: no lookup, no store.
        if ctx.json_scan_memo.ambiguity(body).is_some() {
            debug!(
                "ai_semantic_cache: skipping request body with ambiguous duplicate JSON members"
            );
            self.clear_instance_staging(ctx);
            self.set_cache_status(ctx, "BYPASS");
            return PluginResult::Continue;
        }

        // Unknown or ambiguous provider shapes deliberately bypass caching
        // rather than guessing a family or mixing structural metadata into
        // prompt text. Clear only this instance's staged key so a later
        // final-body store cannot retain a body that this instance refused to
        // key, without touching sibling instances' staging.
        if classify_cache_request_family(&json).is_none() {
            debug!("ai_semantic_cache: skipping unknown or ambiguous request shape");
            self.clear_instance_staging(ctx);
            self.set_cache_status(ctx, "BYPASS");
            return PluginResult::Continue;
        }

        // In reject mode, detect multimodal content with a cheap structural
        // scan that short-circuits on the first non-text part. Computing the
        // full SHA-256 fingerprint here would canonicalize and hash every
        // inline base64 image/audio blob only to discard the result, so the
        // hashing work is reserved for modes that actually consume it below.
        if self.cache_multimodal == MultimodalCacheMode::Reject && body_has_multimodal_parts(&json)
        {
            debug!(
                "ai_semantic_cache: skipping multimodal request because cache_multimodal=reject"
            );
            // Clear only this instance's staging. Sibling instances keep their
            // own namespaced keys/embeddings; this instance's
            // `on_final_response_body` only observes `meta_cache_key`, so it
            // cannot store under another instance's miss key.
            self.clear_instance_staging(ctx);
            self.set_cache_status(ctx, "BYPASS");
            return PluginResult::Continue;
        }

        // A client `Cache-Control: no-store` / `no-cache` asks for a fresh,
        // unretained generation. Honor it on both the request context's
        // header view and the finalized outbound view, so an outbound header
        // transform that drops it cannot erase the client's intent.
        if request_forbids_cache(&ctx.headers) || request_forbids_cache(headers) {
            debug!("ai_semantic_cache: request Cache-Control forbids cache reuse; bypassing");
            self.clear_instance_staging(ctx);
            self.set_cache_status(ctx, "BYPASS");
            return PluginResult::Continue;
        }

        // A hit replays a finalized representation and skips ordinary response
        // transforms, so it is admissible only under a provable response-side
        // policy. Pin the RTDS gate stamp now (before any response-side gate is
        // read) and require the static presentation-policy digest; an
        // unprovable policy (no plugin-cache view, or a `Dynamic` presentation
        // plugin on this proxy) bypasses lookup and storage rather than
        // matching "unknown" against "unknown".
        let Some((gate, presentation)) = ctx.response_policy_provenance().complete() else {
            debug!("ai_semantic_cache: response presentation policy is unprovable; bypassing");
            self.clear_instance_staging(ctx);
            self.set_cache_status(ctx, "BYPASS");
            return PluginResult::Continue;
        };
        let response_policy = ReplayPolicyWitness { gate, presentation };

        let multimodal_fingerprint = build_multimodal_fingerprint(&json);

        // Build cache key
        let cache_key = match self.build_cache_key(
            ctx,
            headers,
            &json,
            multimodal_fingerprint.as_deref(),
            &response_policy,
        ) {
            Some(k) => k,
            None => {
                self.clear_instance_staging(ctx);
                self.set_cache_status(ctx, "BYPASS");
                return PluginResult::Continue;
            }
        };

        // Periodic cleanup — scheduled off the request hot path so no single
        // request pays the full-map scan / oldest-entry eviction.
        self.signal_cleanup_if_due();

        // The local map comes first: its entries passed store admission in this
        // process, under a key that binds everything the Redis key binds, so a
        // fresh one needs no Redis round trip. Neither does a fresh copy of an
        // entry this process already admitted from Redis.
        if let Some(cached) = self.lookup_in_memory_exact(&cache_key, || {}) {
            debug!("ai_semantic_cache: cache HIT, returning cached response");
            return self.replay_exact_hit(ctx, cached);
        }

        // Then Redis (centralized cache across instances). Redis is an
        // untrusted trust boundary: every hit is byte-bounded before allocation
        // and re-validated against the same status/content-type/size/JSON/header
        // admission contract as a local store, and any entry that fails is
        // quarantined so it cannot inject an oversized, non-JSON, wrong-status,
        // or unsanitized response. Quarantine compare-delete failures are
        // observed and locally suppressed (TTL + content fingerprint) so the
        // same poisoned remote value cannot amplify download/parse/delete on
        // every request.
        if let Some(ref redis) = self.redis_client {
            // Always consult the local suppressor first so a failed quarantine
            // delete remains observable even while Redis is marked unavailable
            // (health checks can restore availability and would otherwise
            // re-amplify the same poisoned key).
            let quarantine_suppressed = self
                .redis_quarantine
                .is_suppressed(&cache_key, Instant::now());
            if redis.is_available() && !quarantine_suppressed {
                let redis_key = redis.make_key(&[&cache_key]);
                match redis
                    .get_bytes_bounded(&redis_key, self.redis_value_byte_cap())
                    .await
                {
                    Ok(BoundedRedisValue::Found(data)) => {
                        // Admit first: a valid hit must not pay a full-buffer
                        // quarantine fingerprint. Fingerprints exist only for
                        // poison quarantine/races after the value is known
                        // inadmissible. A concurrent valid replacement clears
                        // any stale marker without hashing.
                        let verdict = match serde_json::from_slice::<SerializableCacheEntry>(&data)
                        {
                            Ok(entry) => self.classify_redis_hit(entry, &redis_key),
                            Err(_) => RedisHitVerdict::Invalid,
                        };
                        match verdict {
                            RedisHitVerdict::Admit(hit) => {
                                debug!(
                                    "ai_semantic_cache: Redis cache HIT, returning cached response"
                                );
                                self.redis_quarantine.clear(&cache_key);
                                self.keep_peer_copy(&cache_key, &hit, || {});
                                return self.replay_exact_hit(ctx, hit.response);
                            }
                            RedisHitVerdict::NotFresh => {
                                // Authentic but expired or sealed beyond the
                                // clock-skew allowance: a plain miss. Never
                                // delete a trusted writer's entry; Redis
                                // `EXPIRE` or a later store retires it.
                                debug!(
                                    "ai_semantic_cache: authentic Redis entry outside its validity window; treating as a miss"
                                );
                            }
                            RedisHitVerdict::Invalid => {
                                let fingerprint = redis_quarantine_fingerprint_content(&data);
                                // Claim the per-key in-flight marker before the
                                // dial. A concurrent same-poison claim (installed
                                // while this request was fetching) skips another
                                // DEL.
                                if !self.redis_quarantine.try_claim(
                                    &cache_key,
                                    fingerprint,
                                    Instant::now(),
                                ) {
                                    self.redis_quarantine.note_suppression();
                                } else {
                                    debug!(
                                        "ai_semantic_cache: quarantining Redis entry that failed hit-side admission"
                                    );
                                    self.quarantine_invalid_redis_entry(
                                        redis,
                                        &redis_key,
                                        &cache_key,
                                        fingerprint,
                                        &data,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    Ok(BoundedRedisValue::Oversized { length }) => {
                        let fingerprint = redis_quarantine_fingerprint_oversized(length);
                        if self.redis_quarantine.matches_active(
                            &cache_key,
                            &fingerprint,
                            Instant::now(),
                        ) {
                            self.redis_quarantine.note_suppression();
                        } else {
                            debug!(
                                length,
                                cap = self.redis_value_byte_cap(),
                                "ai_semantic_cache: suppressing oversized Redis entry without a delete attempt"
                            );
                            // The bounded read intentionally does not retain
                            // the full oversized value, so it cannot be used
                            // as a compare token. Suppress repeat probes rather
                            // than risk deleting a concurrent replacement.
                            self.redis_quarantine.record_suppression(
                                &cache_key,
                                fingerprint,
                                Instant::now(),
                            );
                        }
                    }
                    Ok(BoundedRedisValue::Empty) => {
                        let fingerprint = redis_quarantine_fingerprint_empty();
                        if !self
                            .redis_quarantine
                            .try_claim(&cache_key, fingerprint, Instant::now())
                        {
                            self.redis_quarantine.note_suppression();
                        } else {
                            debug!("ai_semantic_cache: quarantining empty Redis entry");
                            self.quarantine_invalid_redis_entry(
                                redis,
                                &redis_key,
                                &cache_key,
                                fingerprint,
                                b"",
                            )
                            .await;
                        }
                    }
                    Ok(BoundedRedisValue::Missing) => {
                        // Key absent: drop any stale local suppressor so a later
                        // write can hit without waiting out the TTL.
                        self.redis_quarantine.clear(&cache_key);
                    }
                    Err(()) => {}
                }
                // A concurrent request may have stored or copied this key while
                // this one waited for Redis.
                if let Some(cached) = self.lookup_in_memory_exact(&cache_key, || {}) {
                    debug!("ai_semantic_cache: cache HIT, returning cached response");
                    return self.replay_exact_hit(ctx, cached);
                }
            }
        }

        self.signal_vector_index_refresh_if_due();

        let semantic_allowed = multimodal_fingerprint.is_none()
            || self.cache_multimodal == MultimodalCacheMode::IncludeFingerprints;

        // A canonical boolean `stream: true` request expects an SSE reply,
        // which is never retained, so no entry in its `stream:true` scope can
        // exist from a real stream: skip the embedding round-trip (latency,
        // provider cost, and permit pressure) rather than pay it for nothing.
        // The exact lookup above still runs. Non-boolean spellings keep the
        // previous behavior (a possibly wasted call, never a wrong hit).
        let deterministic_stream = matches!(json.get("stream"), Some(Value::Bool(true)));

        if self.semantic.is_some()
            && semantic_allowed
            && !deterministic_stream
            && let (Some(scope_key), Some(input)) = (
                self.build_semantic_scope_key(
                    ctx,
                    headers,
                    &json,
                    multimodal_fingerprint.as_deref(),
                    &response_policy,
                ),
                self.build_semantic_input(&json),
            )
        {
            let proxy_hops = crate::proxy::hop_limit::plugin_call_proxy_hops(ctx);
            match self.compute_embedding(&input, proxy_hops).await {
                Ok(embedding) => {
                    if let Some((entry, similarity)) = self.lookup_semantic(&scope_key, &embedding)
                    {
                        debug!(
                            similarity = similarity,
                            "ai_semantic_cache: semantic cache HIT, returning cached response"
                        );
                        let mut response_headers = entry.headers.clone();
                        response_headers.insert("x-ai-cache-status".to_string(), "HIT".to_string());
                        response_headers
                            .insert("x-ai-cache-match".to_string(), "semantic".to_string());
                        self.clear_instance_staging(ctx);
                        self.set_cache_status(ctx, "HIT");
                        ctx.metadata
                            .insert(self.meta_match.clone(), "semantic".to_string());
                        ctx.metadata
                            .insert(self.meta_similarity.clone(), format!("{similarity:.6}"));
                        return PluginResult::RejectBinary {
                            status_code: entry.status_code,
                            body: entry.body.clone(),
                            headers: response_headers,
                        };
                    }

                    self.stage_semantic_miss(ctx, scope_key, embedding.to_vec());
                }
                Err(err) => {
                    debug!(
                        error = %err,
                        "ai_semantic_cache: semantic embedding unavailable; continuing exact-cache miss"
                    );
                }
            }
        }

        // Cache miss — store the key for on_final_response_body
        debug!("ai_semantic_cache: cache MISS");
        ctx.metadata.insert(self.meta_cache_key.clone(), cache_key);
        self.set_cache_status(ctx, "MISS");

        PluginResult::Continue
    }

    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Inject cache status header from this instance's namespaced status.
        if let Some(status) = self.cache_status(ctx) {
            response_headers.insert("x-ai-cache-status".to_string(), status.to_string());
        }
        PluginResult::Continue
    }

    /// `x-ai-cache-status` is an unconditional gateway `insert`, so a backend
    /// echoing the identical value hides the write from net-diff mutation
    /// tracking and a later gRPC-deadline rebuild would drop the gateway's cache
    /// telemetry. Declared owned only when this request actually produced a
    /// status to write.
    fn owns_deadline_response_header(&self, ctx: &RequestContext, name: &str) -> bool {
        name.eq_ignore_ascii_case("x-ai-cache-status") && self.cache_status(ctx).is_some()
    }

    /// Same ownership contract as `owns_deadline_response_header`, expressed at
    /// config time: an identical backend echo hides the gateway write from
    /// observed-mutation reconciliation, so a backend `x-ai-cache-status`
    /// TRAILER would otherwise overwrite the gateway's cache telemetry after
    /// `after_proxy` already set it.
    fn response_trailer_policy(&self) -> super::ResponseTrailerPolicy<'_> {
        super::ResponseTrailerPolicy::Names(&AI_CACHE_STATUS_POLICY_NAMES)
    }

    async fn on_final_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        // Only cache successful JSON responses
        if !(200..300).contains(&response_status) || matches!(response_status, 204 | 205) {
            return PluginResult::Continue;
        }

        // Synthetic short-circuit guard. On a semantic-cache MISS this plugin's
        // final-request-body hook sets `meta_cache_key` so this hook stores the
        // (real) backend response. But this plugin (priority 4057) runs before
        // later synthetic-2xx producers — most directly `ai_federation` (4060),
        // whose provider dispatch answers from the same final-body stage — so
        // when one of those short-circuits
        // with a 2xx body, the generic synthetic body-hook path
        // (`apply_synthetic_response_body_hooks`) re-runs this
        // `on_final_response_body` with `meta_cache_key` still set from
        // the earlier miss. Without this guard that locally-generated synthetic
        // body — which NEVER reached the upstream model — would be written to the
        // in-memory + Redis semantic cache under the miss key and replayed to
        // every future semantically-similar request (cache poisoning). The proxy
        // sets `ferrum:synthetic_short_circuit` only for the duration of the
        // synthetic body-hook phase, so its presence is a precise, unspoofable
        // signal; a genuine backend response never carries it and falls
        // through to store normally. Mirrors `response_caching`'s and
        // `request_deduplication`'s synthetic guards.
        //
        // The one synthetic body that IS a genuine model response is a
        // provider-backed `ai_federation` dispatch: federation records
        // `EXTERNAL_OPERATION_COMPLETED_METADATA_KEY` only once a provider
        // actually returned response headers, and every 2xx it then returns is
        // that provider's normalized answer. Without this exemption the
        // documented cache-before-federation chain could never populate and
        // would pay the provider (and the embedding call) on every repeat. The
        // marker is internal request metadata no client input can write, and
        // fabricated short-circuits (mocks, fault injection, terminations,
        // cache replays) never set it. Store admission below still applies in
        // full (2xx, JSON, size, decoding, retention directives).
        //
        // Federation sanitizes the provider's headers before normalization, so
        // the origin's `Cache-Control` / `Set-Cookie` are not visible here; it
        // therefore also records `PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY`
        // only when those ORIGINAL headers allowed retention, and nothing is
        // stored without it. And because the synthetic path runs its reject
        // `after_proxy` header hooks only AFTER this body hook, the admitted
        // body is staged here and published by `on_response_committed`, which
        // re-checks the final client-visible status and headers.
        let synthetic_response = ctx
            .metadata
            .contains_key(crate::proxy::SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY);
        if synthetic_response
            && !(ctx
                .metadata
                .contains_key(super::EXTERNAL_OPERATION_COMPLETED_METADATA_KEY)
                && ctx
                    .metadata
                    .get(super::ai_federation::PROVIDER_RESPONSE_RETAINABLE_METADATA_KEY)
                    .is_some_and(|value| value == "true"))
        {
            debug!(
                "ai_semantic_cache: skipping store of synthetic short-circuit response (no model tokens / upstream body)"
            );
            return PluginResult::Continue;
        }

        // Read only this instance's staged key so sibling instances keep their
        // own miss markers for later final hooks in plugin order.
        let cache_key = match ctx.metadata.get(&self.meta_cache_key) {
            Some(k) => k.clone(),
            None => return PluginResult::Continue,
        };

        // The key binds the response-side policy pinned at lookup. If an RTDS
        // gate publication landed while this response was being shaped, the
        // bytes belong to neither policy, so they are not retained at all.
        if !ctx.response_policy_stamp_stable() {
            debug!("ai_semantic_cache: response-side policy changed mid-request; skipping store");
            return PluginResult::Continue;
        }

        // Origin and session retention directives. `no-store` / `private`
        // forbid a shared cache from retaining the response, and a
        // `Set-Cookie` response may carry a session-personalized body even
        // though the cookie header itself would be stripped.
        if response_forbids_retention(response_headers) {
            debug!(
                "ai_semantic_cache: response Cache-Control or Set-Cookie forbids retention; skipping store"
            );
            return PluginResult::Continue;
        }

        // Cache admission is shared by the local and Redis paths below. A
        // successful status alone is not proof of an LLM response: upstreams
        // sometimes return 200 maintenance pages or malformed provider bodies.
        // Those responses still pass through to the original client, but must
        // not be retained and amplified for the cache TTL.
        let content_type = response_headers
            .iter()
            .find_map(|(name, value)| {
                name.eq_ignore_ascii_case("content-type")
                    .then_some(value.as_str())
            })
            .unwrap_or("");
        if is_event_stream_content_type(content_type) {
            debug!("ai_semantic_cache: skipping SSE streaming response");
            return PluginResult::Continue;
        }
        if !is_json_content_type(content_type) {
            debug!("ai_semantic_cache: skipping response without a JSON-compatible content type");
            return PluginResult::Continue;
        }
        // Size checks
        if body.len() > self.max_entry_size_bytes {
            debug!(
                body_size = body.len(),
                max_size = self.max_entry_size_bytes,
                "ai_semantic_cache: response exceeds max_entry_size_bytes, skipping"
            );
            return PluginResult::Continue;
        }
        // Final observers see the transport-encoded representation on both
        // buffered HTTP and native H3. Retain plaintext so synthetic replay can
        // pass through the live compression policy exactly once.
        let mut encodings = response_headers.iter().filter_map(|(name, value)| {
            name.eq_ignore_ascii_case("content-encoding")
                .then_some(value.as_str())
        });
        let encoding = encodings.next();
        if encodings.next().is_some() {
            debug!("ai_semantic_cache: skipping ambiguous response content encoding");
            return PluginResult::Continue;
        }
        let decoded = match decode_content_encoding(
            encoding,
            body,
            DecodeLimits {
                max_decoded_bytes: self.max_entry_size_bytes,
                max_cumulative_bytes: self.max_entry_size_bytes.saturating_mul(2),
                max_codings: 2,
                max_amplification_ratio: 100,
            },
        ) {
            Ok(decoded) => decoded,
            Err(_) => {
                debug!("ai_semantic_cache: response content decoding failed or exceeded limits");
                return PluginResult::Continue;
            }
        };
        let body = decoded.as_ref();
        if serde_json::from_slice::<Value>(body).is_err() {
            debug!("ai_semantic_cache: skipping syntactically invalid JSON response");
            return PluginResult::Continue;
        }

        // Strip security-sensitive headers before caching. Cookies, auth
        // tokens, per-request trace IDs, and rate-limit counters from the
        // original response would otherwise be replayed verbatim to every
        // cache-hit consumer — leaking session state and misleading
        // downstream clients about their own rate-limit/trace context.
        let mut safe_headers = sanitize_cached_headers(response_headers);
        if encoding.is_some() {
            // Validators and lengths describe the encoded representation, not
            // the decoded body we retain. Never replay them with different bytes.
            safe_headers.retain(|name, _| {
                ![
                    "content-encoding",
                    "content-length",
                    "etag",
                    "content-md5",
                    "digest",
                    "content-digest",
                    "repr-digest",
                    "content-range",
                    "accept-ranges",
                ]
                .iter()
                .any(|header| name.eq_ignore_ascii_case(header))
            });
        }
        // Consume this instance's staging only after admission succeeds so
        // early skips leave siblings untouched and leave this instance's
        // markers intact if a later retry path re-enters the hook.
        ctx.metadata.remove(&self.meta_cache_key);
        let (semantic_scope_key, embedding) = self.take_staged_semantic(ctx);
        let approx_size = cache_entry_approx_size(
            body.len(),
            &safe_headers,
            semantic_scope_key.as_ref(),
            embedding.as_ref(),
        );

        // Hard total-size enforcement via lock-free byte leases, reserved
        // BEFORE the body is copied or staged. Concurrent distinct-key admits
        // race on `ByteBudget::try_acquire`; losers skip retention, so
        // published entries, staged synthetic entries awaiting their committed
        // hook, and published + in-flight HNSW generations cannot exceed
        // `max_total_size_bytes`.
        let Some(budget_lease) = self.cache_budget.try_acquire(approx_size) else {
            debug!(
                entry_size = approx_size,
                max_total = self.max_total_size_bytes,
                "ai_semantic_cache: total cache size would exceed limit, skipping"
            );
            return PluginResult::Continue;
        };
        let pending = PendingSemanticCacheStore {
            cache_key,
            status_code: response_status,
            headers: safe_headers,
            body: Bytes::copy_from_slice(body),
            semantic_scope_key,
            embedding,
            approx_size,
            budget_lease,
        };
        if synthetic_response {
            ctx.plugin_state_mut()
                .ai_semantic_cache_pending_stores
                .insert(self.instance_id, pending);
            return PluginResult::Continue;
        }
        self.publish_retained_response(pending).await;

        PluginResult::Continue
    }

    /// Needed only to publish a staged provider-backed synthetic response; a
    /// request with nothing staged pays one per-instance map lookup.
    fn requires_response_committed_hook(&self) -> bool {
        true
    }

    /// Publish (or drop) a provider-backed synthetic response staged by
    /// [`Plugin::on_final_response_body`].
    ///
    /// On the synthetic path the reject `after_proxy` header hooks — late
    /// `response_transformer` header rules, a rotated session cookie — run only
    /// after the body hooks, so retention is decided here, over the final
    /// client-visible status and headers: a non-2xx or replaced status, a
    /// late `Cache-Control: no-store` / `private`, a `Set-Cookie`, a
    /// non-JSON or event-stream content type, or an RTDS publication during
    /// the request drops the staged entry instead of retaining it.
    async fn on_response_committed(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        _body: &[u8],
    ) {
        let Some(pending) = ctx.plugin_state_opt_mut().and_then(|state| {
            state
                .ai_semantic_cache_pending_stores
                .remove(&self.instance_id)
        }) else {
            return;
        };
        if pending.status_code != response_status || response_forbids_retention(response_headers) {
            debug!(
                "ai_semantic_cache: final synthetic response forbids retention; dropping staged store"
            );
            return;
        }
        let content_type = response_headers.iter().find_map(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                .then_some(value.as_str())
        });
        if !content_type
            .is_some_and(|ct| is_json_content_type(ct) && !is_event_stream_content_type(ct))
        {
            debug!(
                "ai_semantic_cache: final synthetic response is not JSON; dropping staged store"
            );
            return;
        }
        if !ctx.response_policy_stamp_stable() {
            debug!(
                "ai_semantic_cache: response-side policy changed mid-request; dropping staged store"
            );
            return;
        }
        self.publish_retained_response(pending).await;
    }

    fn warmup_hostnames(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        if let Some(hostname) = self
            .semantic
            .as_ref()
            .and_then(|semantic| semantic.warmup_hostname.as_ref())
        {
            hosts.push(hostname.clone());
        }
        if let Some(ref redis) = self.redis_client
            && let Some(hostname) = redis
                .warmup_hostname()
                .map(|hostname| hostname.to_ascii_lowercase())
            && !hosts.contains(&hostname)
        {
            hosts.push(hostname);
        }
        hosts
    }

    fn tracked_keys_count(&self) -> Option<usize> {
        let copies = self.peer_copies.as_ref();
        let copies = copies.map_or(0, |copies| copies.entries.entry_count());
        Some(self.cache.len() + copies as usize)
    }
}

/// Length-framed Redis envelope fields covered by the authenticity MAC.
///
/// Kept as one cohesive input so the MAC surface stays auditable without an
/// 8-argument helper (key material remains a separate first parameter).
struct RedisEnvelopeMacInput<'a> {
    redis_key: &'a str,
    version: u8,
    sealed_at_epoch_seconds: u64,
    status_code: u16,
    headers: &'a HashMap<String, String>,
    body: &'a [u8],
}

/// HMAC-SHA256 authenticity tag over the Redis envelope and key context.
///
/// Binds status/headers/body and the seal time to the Redis
/// namespace/key so a valid-looking foreign JSON document under another key
/// cannot be replayed. Returns `None` only when the HMAC implementation fails
/// to initialize (fail closed).
fn compute_redis_envelope_mac(key: &[u8], envelope: &RedisEnvelopeMacInput<'_>) -> Option<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(b"ai_semantic_cache.v5\0");
    mac.update((envelope.redis_key.len() as u64).to_le_bytes());
    mac.update(envelope.redis_key.as_bytes());
    mac.update([envelope.version]);
    mac.update(envelope.sealed_at_epoch_seconds.to_le_bytes());
    mac.update(envelope.status_code.to_le_bytes());
    let mut header_pairs: Vec<(&str, &str)> = envelope
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    header_pairs.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(b.1)));
    mac.update((header_pairs.len() as u64).to_le_bytes());
    for (name, value) in header_pairs {
        mac.update((name.len() as u64).to_le_bytes());
        mac.update(name.as_bytes());
        mac.update((value.len() as u64).to_le_bytes());
        mac.update(value.as_bytes());
    }
    mac.update((envelope.body.len() as u64).to_le_bytes());
    mac.update(envelope.body);
    Some(mac.finalize().into_bytes().to_vec())
}

fn optional_positive_u64(config: &Value, field: &'static str) -> Result<Option<u64>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let Some(value) = value.as_u64() else {
        return Err(format!(
            "ai_semantic_cache: `{field}` must be an integer greater than zero"
        ));
    };
    if value == 0 {
        return Err(format!(
            "ai_semantic_cache: `{field}` must be greater than zero"
        ));
    }
    Ok(Some(value))
}

fn optional_positive_usize(config: &Value, field: &'static str) -> Result<Option<usize>, String> {
    let Some(value) = optional_positive_u64(config, field)? else {
        return Ok(None);
    };
    usize::try_from(value)
        .map(Some)
        .map_err(|_| format!("ai_semantic_cache: `{field}` is too large for this platform"))
}

fn optional_bool(config: &Value, field: &'static str) -> Result<Option<bool>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| format!("ai_semantic_cache: `{field}` must be a boolean"))
}

fn optional_string(config: &Value, field: &'static str) -> Result<Option<String>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(|value| Some(value.to_string()))
        .ok_or_else(|| format!("ai_semantic_cache: `{field}` must be a string"))
}

fn optional_non_empty_string(
    config: &Value,
    field: &'static str,
) -> Result<Option<String>, String> {
    let Some(value) = optional_string(config, field)? else {
        return Ok(None);
    };
    if value.trim().is_empty() {
        return Err(format!("ai_semantic_cache: `{field}` must not be empty"));
    }
    Ok(Some(value))
}

fn parse_multimodal_cache_mode(config: &Value) -> Result<MultimodalCacheMode, String> {
    optional_non_empty_string(config, "cache_multimodal")?
        .as_deref()
        .map(MultimodalCacheMode::parse)
        .transpose()
        .map(|mode| mode.unwrap_or(MultimodalCacheMode::ExactOnly))
}

fn optional_threshold(config: &Value, field: &'static str) -> Result<Option<f32>, String> {
    let Some(value) = config.get(field) else {
        return Ok(None);
    };
    let Some(number) = value.as_f64() else {
        return Err(format!(
            "ai_semantic_cache: `{field}` must be a number greater than 0 and at most 1"
        ));
    };
    if !number.is_finite() || number <= 0.0 || number > 1.0 {
        return Err(format!(
            "ai_semantic_cache: `{field}` must be greater than 0 and at most 1"
        ));
    }
    Ok(Some(number as f32))
}

fn parse_semantic_config(
    config: &Value,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<Option<SemanticConfig>, String> {
    let enabled = optional_bool(config, "semantic_similarity_enabled")?.unwrap_or(false);
    let provider = optional_non_empty_string(config, "semantic_embedding_provider")?
        .as_deref()
        .map(EmbeddingProvider::parse)
        .transpose()?
        .unwrap_or(EmbeddingProvider::OpenAi);
    let endpoint = optional_non_empty_string(config, "semantic_embedding_endpoint")?;
    let model = optional_non_empty_string(config, "semantic_embedding_model")?;
    let api_key = optional_non_empty_string(config, "semantic_embedding_api_key")?;
    let auth_header = optional_non_empty_string(config, "semantic_embedding_auth_header")?
        .unwrap_or_else(|| provider.default_auth_header().to_string());
    let auth_scheme = optional_string(config, "semantic_embedding_auth_scheme")?
        .unwrap_or_else(|| provider.default_auth_scheme().to_string());
    let input_type = optional_non_empty_string(config, "semantic_embedding_input_type")?;
    let output_dimension = optional_positive_usize(config, "semantic_embedding_output_dimension")?;
    if let Some(dimension) = output_dimension
        && dimension > MAX_EMBEDDING_DIMENSIONS
    {
        return Err(format!(
            "ai_semantic_cache: `semantic_embedding_output_dimension` must be <= {MAX_EMBEDDING_DIMENSIONS}"
        ));
    }
    let similarity_threshold =
        optional_threshold(config, "semantic_similarity_threshold")?.unwrap_or(0.95);
    let max_candidates =
        optional_positive_usize(config, "semantic_vector_max_candidates")?.unwrap_or(16);
    if max_candidates > MAX_SEMANTIC_VECTOR_CANDIDATES_HARD_CAP {
        return Err(format!(
            "ai_semantic_cache: `semantic_vector_max_candidates` must be <= {MAX_SEMANTIC_VECTOR_CANDIDATES_HARD_CAP} (deployment hard cap)"
        ));
    }
    let timeout_ms =
        optional_positive_u64(config, "semantic_embedding_timeout_ms")?.unwrap_or(5_000);
    let allow_plaintext =
        optional_bool(config, "semantic_embedding_allow_plaintext")?.unwrap_or(false);

    let auth_header =
        reqwest::header::HeaderName::from_bytes(auth_header.as_bytes()).map_err(|_| {
            "ai_semantic_cache: `semantic_embedding_auth_header` must be a valid HTTP header name"
                .to_string()
        })?;
    // The embedding call carries the gateway's hop count as exactly one field
    // line (issue #6128); a credential under that name (any case, `_` or `-`)
    // would sit beside it.
    if crate::proxy::hop_limit::is_proxy_hops_header(auth_header.as_str()) {
        return Err(
            "ai_semantic_cache: `semantic_embedding_auth_header` must not be `X-Ferrum-Hops`; the gateway owns the proxy hop count"
                .to_string(),
        );
    }
    crate::util::http_headers::header_value_from_text(&auth_scheme).map_err(|_| {
        "ai_semantic_cache: `semantic_embedding_auth_scheme` must be a valid HTTP header value"
            .to_string()
    })?;
    let auth_value = api_key
        .map(|api_key| {
            let value = if auth_scheme.is_empty() {
                api_key
            } else {
                format!("{auth_scheme} {api_key}")
            };
            let mut value = crate::util::http_headers::header_value_from_text(&value).map_err(|_| {
                "ai_semantic_cache: `semantic_embedding_api_key` must form a valid HTTP header value"
                    .to_string()
            })?;
            value.set_sensitive(true);
            Ok::<_, String>(value)
        })
        .transpose()?;

    if !enabled {
        return Ok(None);
    }

    let endpoint = endpoint.ok_or_else(|| {
        "ai_semantic_cache: `semantic_embedding_endpoint` is required when `semantic_similarity_enabled=true`"
            .to_string()
    })?;
    let validated_endpoint =
        validate_semantic_embedding_endpoint(&endpoint, allow_plaintext, backend_allow_ips)?;

    Ok(Some(SemanticConfig {
        provider,
        endpoint,
        redacted_endpoint: validated_endpoint.redacted,
        warmup_hostname: validated_endpoint.warmup_hostname,
        model,
        auth_header,
        auth_value,
        input_type,
        output_dimension,
        similarity_threshold,
        max_candidates,
        request_timeout: Duration::from_millis(timeout_ms),
    }))
}

struct ValidatedSemanticEmbeddingEndpoint {
    redacted: String,
    warmup_hostname: Option<String>,
}

fn validate_semantic_embedding_endpoint(
    endpoint: &str,
    allow_plaintext: bool,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Result<ValidatedSemanticEmbeddingEndpoint, String> {
    let parsed_endpoint = Url::parse(endpoint)
        .map_err(|_| "ai_semantic_cache: `semantic_embedding_endpoint` must be a valid URL")?;
    if !matches!(parsed_endpoint.scheme(), "http" | "https") {
        return Err(
            "ai_semantic_cache: `semantic_embedding_endpoint` must use `http` or `https`"
                .to_string(),
        );
    }
    let authority_start = parsed_endpoint.scheme().len() + "://".len();
    let authority_has_userinfo = endpoint
        .get(authority_start..)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| authority.contains('@'));
    if authority_has_userinfo
        || !parsed_endpoint.username().is_empty()
        || parsed_endpoint.password().is_some()
    {
        return Err(
            "ai_semantic_cache: `semantic_embedding_endpoint` must not include username or password; use `semantic_embedding_api_key` for credentials"
                .to_string(),
        );
    }

    let host = parsed_endpoint.host().ok_or_else(|| {
        "ai_semantic_cache: `semantic_embedding_endpoint` must include a host".to_string()
    })?;

    let (literal_ip, warmup_hostname) = match host {
        Host::Ipv4(ip) => (Some(std::net::IpAddr::V4(ip)), None),
        Host::Ipv6(ip) => (Some(std::net::IpAddr::V6(ip)), None),
        Host::Domain(hostname) => (None, Some(hostname.to_ascii_lowercase())),
    };

    if let Some(ip) = literal_ip
        && !backend_allow_ips.is_allowed(&ip)
    {
        return Err(format!(
            "ai_semantic_cache: `semantic_embedding_endpoint` IP \"{ip}\" denied by backend egress policy"
        ));
    }

    // The embedding call carries the configured API key. Cleartext is admitted
    // without an opt-in only to a loopback IP literal (a local sidecar); any other
    // `http://` destination needs `semantic_embedding_allow_plaintext: true`.
    if parsed_endpoint.scheme() == "http"
        && !allow_plaintext
        && !is_loopback_ip_literal_endpoint(endpoint, parsed_endpoint.host())
    {
        return Err(
            "ai_semantic_cache: `semantic_embedding_endpoint` uses `http://` to a host that is not a loopback IP literal, which is rejected by default; use `https://` or set `semantic_embedding_allow_plaintext: true`"
                .to_string(),
        );
    }

    Ok(ValidatedSemanticEmbeddingEndpoint {
        redacted: redacted_semantic_embedding_endpoint(&parsed_endpoint),
        warmup_hostname,
    })
}

fn redacted_semantic_embedding_endpoint(parsed: &Url) -> String {
    let mut redacted = parsed.origin().ascii_serialization();
    redacted.push_str("/...");
    redacted
}

fn default_redis_key_prefix(namespace: &str) -> String {
    let mut prefix = String::with_capacity(
        namespace.len() + 1 + AI_SEMANTIC_CACHE_DEFAULT_REDIS_KEY_SUFFIX.len(),
    );
    prefix.push_str(namespace);
    prefix.push(':');
    prefix.push_str(AI_SEMANTIC_CACHE_DEFAULT_REDIS_KEY_SUFFIX);
    prefix
}

#[cfg(test)]
mod tests {
    //! Inline tests that need access to private fields (the cache map and
    //! the gated `cleanup_expired` helper).
    use super::*;
    use crate::plugins::PluginHttpClient;
    use serde_json::json;

    /// Insert a synthetic cache entry directly so tests can populate the
    /// cache without driving the full request/response lifecycle.
    fn insert_synthetic(plugin: &AiSemanticCache, key: &str, inserted_at: Instant) {
        let approx_size = 8usize;
        let lease = plugin
            .cache_budget
            .try_acquire(approx_size)
            .expect("synthetic entry must fit test budget");
        let entry = CacheEntry {
            status_code: 200,
            body: Bytes::from_static(b"\x00\x00\x00\x00\x00\x00\x00\x00"),
            headers: HashMap::new(),
            inserted_at,
            generation: plugin.next_entry_generation.fetch_add(1, Ordering::Relaxed),
            approx_size,
            semantic_scope_key: None,
            embedding: None,
            _budget_lease: lease,
        };
        plugin.cache.insert(key.to_string(), entry);
    }

    /// Force cleanup to run regardless of the cooldown gate by resetting the
    /// gate to the "never cleaned" sentinel before the call.
    fn force_cleanup(plugin: &AiSemanticCache) {
        plugin.force_cleanup_for_tests();
    }

    #[test]
    fn redacted_semantic_embedding_endpoint_strips_credential_path_and_query() {
        let parsed = Url::parse(
            "https://embeddings.example:8443/private/signed-secret?code=query-secret#frag",
        )
        .expect("test URL must parse");
        let redacted = redacted_semantic_embedding_endpoint(&parsed);
        assert_eq!(redacted, "https://embeddings.example:8443/...");
        assert!(!redacted.contains("signed-secret"));
        assert!(!redacted.contains("query-secret"));
        assert!(!redacted.contains('#'));
    }

    #[test]
    fn eviction_keeps_newest_when_max_entries_exceeded() {
        // Verifies the partial-select eviction (`select_nth_unstable_by_key`)
        // preserves oldest-first semantics: when the cache exceeds
        // `max_entries`, the oldest are evicted and the newest are kept.
        let plugin = AiSemanticCache::new(
            &json!({"ttl_seconds": 600, "max_entries": 3}),
            PluginHttpClient::default(),
        )
        .unwrap_or_else(|err| panic!("test config should be valid: {err}"));

        let now = Instant::now();
        // Insert oldest → newest. Use 100ms spacing so ordering is well-defined
        // without needing real wall-clock waits.
        for (i, name) in ["a", "b", "c", "d", "e"].iter().enumerate() {
            let ts = now - Duration::from_millis(500 - (i as u64) * 100);
            insert_synthetic(&plugin, name, ts);
        }
        assert_eq!(plugin.cache.len(), 5);

        force_cleanup(&plugin);

        assert!(
            plugin.cache.len() <= 3,
            "max_entries=3 must be honored after eviction (got {})",
            plugin.cache.len()
        );
        // The two oldest entries ('a' and 'b') must be evicted.
        assert!(
            !plugin.cache.contains_key("a"),
            "oldest 'a' must be evicted"
        );
        assert!(
            !plugin.cache.contains_key("b"),
            "second-oldest 'b' must be evicted"
        );
        // The newest entries must survive.
        assert!(
            plugin.cache.contains_key("e"),
            "newest 'e' must be retained"
        );
    }

    #[test]
    fn eviction_skips_entry_replaced_after_candidate_capture() {
        let plugin = AiSemanticCache::new(
            &json!({"ttl_seconds": 600, "max_entries": 1}),
            PluginHttpClient::default(),
        )
        .unwrap_or_else(|err| panic!("test config should be valid: {err}"));

        let now = Instant::now();
        insert_synthetic(&plugin, "selected", now - Duration::from_secs(2));
        insert_synthetic(&plugin, "other", now - Duration::from_secs(1));
        let selected_generation = plugin
            .cache
            .get("selected")
            .expect("selected entry must exist")
            .generation;

        let removed_semantic_entry = AiSemanticCache::run_cleanup_with_hook(
            &plugin.cache,
            plugin.ttl,
            plugin.max_entries,
            || insert_synthetic(&plugin, "selected", Instant::now()),
        );

        assert!(!removed_semantic_entry);
        let selected = plugin
            .cache
            .get("selected")
            .expect("fresh same-key replacement must survive");
        assert_ne!(selected.generation, selected_generation);
        assert!(plugin.cache.contains_key("other"));
        assert_eq!(plugin.cache.len(), 2);
        assert_eq!(plugin.cache_budget_used_for_tests(), 16);
        // Release the shard read guard before cleanup takes write locks.
        drop(selected);

        AiSemanticCache::run_cleanup(&plugin.cache, plugin.ttl, plugin.max_entries);

        assert!(plugin.cache.contains_key("selected"));
        assert!(!plugin.cache.contains_key("other"));
        assert_eq!(plugin.cache.len(), 1);
    }

    #[test]
    fn expired_lookup_skips_same_key_replacement_after_expiry_check() {
        let plugin = AiSemanticCache::new(
            &json!({"ttl_seconds": 600, "max_entries": 10}),
            PluginHttpClient::default(),
        )
        .unwrap_or_else(|err| panic!("test config should be valid: {err}"));

        insert_synthetic(
            &plugin,
            "expired",
            Instant::now() - Duration::from_secs(601),
        );
        let entry = plugin
            .cache
            .get("expired")
            .expect("expired entry must exist");
        let observed_generation = entry.generation;
        drop(entry);

        let removed = AiSemanticCache::remove_expired_entry_with_hook(
            &plugin.cache,
            "expired",
            observed_generation,
            || insert_synthetic(&plugin, "expired", Instant::now()),
        );

        assert!(removed.is_none());
        let replacement = plugin
            .cache
            .get("expired")
            .expect("fresh same-key replacement must survive");
        assert_ne!(replacement.generation, observed_generation);
        assert!(Instant::now().duration_since(replacement.inserted_at) < plugin.ttl);
        assert_eq!(plugin.cache.len(), 1);
    }

    #[test]
    fn normalize_text_collapses_whitespace_and_lowercases() {
        // Sanity-check the optimized single-pass normalize_text.
        assert_eq!(normalize_text("  Hello   World  "), "hello world");
        assert_eq!(
            normalize_text("MULTIPLE\nLINES\tof\rtext"),
            "multiple lines of text"
        );
        assert_eq!(normalize_text(""), "");
        assert_eq!(normalize_text("   "), "");
    }

    #[test]
    fn multimodal_fingerprint_is_unambiguous_for_delimiter_like_keys_and_type() {
        let body_a = json!({
            "messages": [{
                "role": "user:part[0]",
                "content": [
                    {"type": "text", "text": "What is in this image?"},
                    {
                        "type": "image:url",
                        "image_url": {"url": "https://example.com/a.png"},
                        "a,b": "c"
                    }
                ]
            }]
        });
        let body_b = json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "What is in this image?"},
                    {
                        "type": "image",
                        "url": {"image_url": "https://example.com/a.png"},
                        "a": {"b": "c"}
                    }
                ]
            }]
        });

        assert_ne!(
            build_multimodal_fingerprint(&body_a),
            build_multimodal_fingerprint(&body_b),
            "delimiter-bearing roles, keys, and types must not collapse to one fingerprint"
        );
    }

    #[test]
    fn multimodal_fingerprint_preserves_content_part_type_case() {
        // Two requests identical except for the case of a non-text part's
        // `type` must NOT collapse to the same fingerprint. Non-text parts are
        // folded into the exact cache key only through this fingerprint, so a
        // shared fingerprint would let a cached response for `"image"` be
        // replayed for `"Image"` (which upstream APIs may treat differently).
        let lower = json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "describe"},
                    {"type": "image", "image_url": {"url": "https://example.com/a.png"}}
                ]
            }]
        });
        let upper = json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "describe"},
                    {"type": "Image", "image_url": {"url": "https://example.com/a.png"}}
                ]
            }]
        });
        let lower_again = lower.clone();

        assert_ne!(
            build_multimodal_fingerprint(&lower),
            build_multimodal_fingerprint(&upper),
            "differently-cased part types must produce different fingerprints"
        );
        assert_eq!(
            build_multimodal_fingerprint(&lower),
            build_multimodal_fingerprint(&lower_again),
            "identical bodies must produce identical fingerprints"
        );
    }

    #[test]
    fn multimodal_detector_agrees_with_fingerprint_presence() {
        // The cheap reject-mode detector must classify "is multimodal"
        // identically to the full fingerprint helper, otherwise reject mode
        // would diverge from the exact/include modes.
        let text_only = json!({
            "messages": [{"role": "user", "content": "just text"}]
        });
        let text_array = json!({
            "messages": [{
                "role": "user",
                "content": [{"type": "text", "text": "still text"}]
            }]
        });
        let multimodal = json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "look"},
                    {"type": "image", "image_url": {"url": "https://example.com/a.png"}}
                ]
            }]
        });
        let multimodal_system = json!({
            "system": [{"type": "image", "image_url": {"url": "https://example.com/a.png"}}],
            "messages": [{"role": "user", "content": "hi"}]
        });
        let gemini_malformed_non_text_parts = json!({
            "contents": [{
                "role": "user",
                "parts": {"inlineData": {"mimeType": "image/png", "data": "aGVsbG8="}}
            }]
        });

        for body in [
            &text_only,
            &text_array,
            &multimodal,
            &multimodal_system,
            &gemini_malformed_non_text_parts,
        ] {
            assert_eq!(
                body_has_multimodal_parts(body),
                build_multimodal_fingerprint(body).is_some(),
                "detector must agree with fingerprint presence for {body}"
            );
        }
        assert!(!body_has_multimodal_parts(&text_only));
        assert!(!body_has_multimodal_parts(&text_array));
        assert!(body_has_multimodal_parts(&multimodal));
        assert!(body_has_multimodal_parts(&multimodal_system));
        assert!(body_has_multimodal_parts(&gemini_malformed_non_text_parts));
    }

    #[tokio::test]
    async fn reject_mode_bypass_clears_only_this_instance_staging() {
        // A prior `ai_semantic_cache` instance in the same final-request-body chain
        // may have staged a cache key/embedding/scope under its own instance id.
        // When a later reject-mode instance bypasses a multimodal request, it
        // must clear only its own staging so its `on_final_response_body` does
        // not store, without consuming the sibling's miss markers.
        let plugin = AiSemanticCache::new(
            &json!({"ttl_seconds": 600, "cache_multimodal": "reject"}),
            PluginHttpClient::default(),
        )
        .unwrap_or_else(|err| panic!("test config should be valid: {err}"));
        assert_eq!(plugin.cache_multimodal, MultimodalCacheMode::Reject);

        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/v1/chat/completions".to_string(),
        );
        let body = json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "what is this?"},
                    {"type": "image", "image_url": {"url": "https://example.com/a.png"}}
                ]
            }]
        });
        let wire_body = body.to_string();
        // Simulate staging owned by a sibling instance (different id).
        let sibling_id = plugin.instance_id.wrapping_add(1);
        ctx.metadata.insert(
            staging_metadata_key(sibling_id, CACHE_KEY_SUFFIX),
            "sibling-key".to_string(),
        );
        ctx.plugin_state_mut()
            .ai_semantic_cache_embeddings
            .insert(sibling_id, vec![0.1, 0.2, 0.3]);
        ctx.plugin_state_mut()
            .ai_semantic_cache_scope_keys
            .insert(sibling_id, "sibling-scope".to_string());
        // And a stale entry under this instance that bypass must clear.
        ctx.metadata
            .insert(plugin.meta_cache_key.clone(), "stale-key".to_string());
        ctx.plugin_state_mut()
            .ai_semantic_cache_embeddings
            .insert(plugin.instance_id, vec![9.0, 9.0, 9.0]);
        ctx.plugin_state_mut()
            .ai_semantic_cache_scope_keys
            .insert(plugin.instance_id, "stale-scope".to_string());

        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());

        let result = plugin
            .on_final_request_body_with_context(&mut ctx, &headers, wire_body.as_bytes())
            .await;
        assert!(matches!(result, PluginResult::Continue));

        assert!(
            !ctx.metadata.contains_key(&plugin.meta_cache_key),
            "reject bypass must remove this instance's staged cache key"
        );
        assert!(
            !ctx.plugin_state().is_some_and(|state| {
                state
                    .ai_semantic_cache_embeddings
                    .contains_key(&plugin.instance_id)
            }),
            "reject bypass must clear this instance's staged embedding"
        );
        assert!(
            !ctx.plugin_state().is_some_and(|state| {
                state
                    .ai_semantic_cache_scope_keys
                    .contains_key(&plugin.instance_id)
            }),
            "reject bypass must clear this instance's staged scope key"
        );
        assert_eq!(plugin.cache_status(&ctx), Some("BYPASS"));

        // Sibling staging must survive so the earlier instance can still store.
        assert_eq!(
            ctx.metadata
                .get(&staging_metadata_key(sibling_id, CACHE_KEY_SUFFIX))
                .map(String::as_str),
            Some("sibling-key")
        );
        assert_eq!(
            ctx.plugin_state()
                .and_then(|state| state.ai_semantic_cache_embeddings.get(&sibling_id)),
            Some(&vec![0.1, 0.2, 0.3])
        );
        assert_eq!(
            ctx.plugin_state()
                .and_then(|state| state.ai_semantic_cache_scope_keys.get(&sibling_id))
                .map(String::as_str),
            Some("sibling-scope")
        );

        // And this instance's consume path must therefore store nothing.
        let response_headers = HashMap::new();
        plugin
            .on_final_response_body(&mut ctx, 200, &response_headers, b"{\"ok\":true}")
            .await;
        assert!(
            plugin.cache.is_empty(),
            "no entry may be stored after a reject-mode bypass"
        );
    }

    #[test]
    fn embedding_provider_aliases_cover_major_plugin_families() {
        assert_eq!(
            EmbeddingProvider::parse("openai-compatible").unwrap(),
            EmbeddingProvider::OpenAi
        );
        assert_eq!(
            EmbeddingProvider::parse("azure_openai").unwrap(),
            EmbeddingProvider::AzureOpenAi
        );
        assert_eq!(
            EmbeddingProvider::parse("mistral").unwrap(),
            EmbeddingProvider::Mistral
        );
        assert_eq!(
            EmbeddingProvider::parse("claude").unwrap(),
            EmbeddingProvider::Voyage
        );
        assert_eq!(
            EmbeddingProvider::parse("anthropic").unwrap(),
            EmbeddingProvider::Voyage
        );
        assert_eq!(
            EmbeddingProvider::parse("google_vertex").unwrap(),
            EmbeddingProvider::GoogleVertex
        );
        assert_eq!(
            EmbeddingProvider::parse("bedrock_cohere").unwrap(),
            EmbeddingProvider::BedrockCohere
        );
        assert!(EmbeddingProvider::parse("unknown").is_err());
    }

    fn semantic_config_for(provider: EmbeddingProvider) -> SemanticConfig {
        SemanticConfig {
            provider,
            endpoint: "http://127.0.0.1:1/embeddings".to_string(),
            redacted_endpoint: "http://127.0.0.1:1/embeddings".to_string(),
            warmup_hostname: None,
            model: Some("test-embedding-model".to_string()),
            auth_header: reqwest::header::HeaderName::from_bytes(
                provider.default_auth_header().as_bytes(),
            )
            .unwrap(),
            auth_value: None,
            input_type: Some("SEMANTIC_SIMILARITY".to_string()),
            output_dimension: Some(256),
            similarity_threshold: 0.95,
            max_candidates: 16,
            request_timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn embedding_request_payloads_match_provider_shapes() {
        let input = "user: where is paris?";

        let openai =
            build_embedding_request_payload(&semantic_config_for(EmbeddingProvider::OpenAi), input);
        assert_eq!(openai["input"], input);
        assert_eq!(openai["model"], "test-embedding-model");
        assert_eq!(openai["dimensions"], 256);

        let cohere =
            build_embedding_request_payload(&semantic_config_for(EmbeddingProvider::Cohere), input);
        assert_eq!(cohere["texts"][0], input);
        assert_eq!(cohere["input_type"], "SEMANTIC_SIMILARITY");
        assert_eq!(cohere["embedding_types"][0], "float");
        assert_eq!(cohere["output_dimension"], 256);

        let gemini = build_embedding_request_payload(
            &semantic_config_for(EmbeddingProvider::GoogleGemini),
            input,
        );
        assert_eq!(gemini["content"]["parts"][0]["text"], input);
        assert_eq!(gemini["taskType"], "SEMANTIC_SIMILARITY");
        assert_eq!(gemini["outputDimensionality"], 256);

        let vertex = build_embedding_request_payload(
            &semantic_config_for(EmbeddingProvider::GoogleVertex),
            input,
        );
        assert_eq!(vertex["instances"][0]["content"], input);
        assert_eq!(vertex["instances"][0]["task_type"], "SEMANTIC_SIMILARITY");
        assert_eq!(vertex["parameters"]["outputDimensionality"], 256);

        let titan = build_embedding_request_payload(
            &semantic_config_for(EmbeddingProvider::BedrockTitan),
            input,
        );
        assert_eq!(titan["inputText"], input);
        assert_eq!(titan["dimensions"], 256);
    }

    #[test]
    fn embedding_response_parser_accepts_major_provider_shapes() {
        for body in [
            json!({"data": [{"embedding": [1.0, 2.0, 3.0]}]}),
            json!({"embedding": [1.0, 2.0, 3.0]}),
            json!({"embedding": {"values": [1.0, 2.0, 3.0]}}),
            json!({"embeddings": [[1.0, 2.0, 3.0]]}),
            json!({"embeddings": [{"values": [1.0, 2.0, 3.0]}]}),
            json!({"embeddings": {"float": [[1.0, 2.0, 3.0]]}}),
            json!({"predictions": [{"embeddings": {"values": [1.0, 2.0, 3.0]}}]}),
            json!({"embeddingsByType": {"float": [1.0, 2.0, 3.0]}}),
            json!({"results": [{"embedding": [1.0, 2.0, 3.0]}]}),
        ] {
            assert_eq!(
                parse_embedding_response(&body, None).unwrap(),
                vec![1.0, 2.0, 3.0]
            );
        }
    }

    #[test]
    fn embedding_response_parser_rejects_oversize_dimension() {
        let values: Vec<f64> = (0..=MAX_EMBEDDING_DIMENSIONS)
            .map(|i| if i == 0 { 1.0 } else { 0.0 })
            .collect();
        let body = json!({ "embedding": values });
        let err = parse_embedding_response(&body, None).expect_err("oversize");
        assert!(err.contains("maximum dimension"), "unexpected error: {err}");
    }

    #[test]
    fn embedding_response_parser_enforces_expected_dimension() {
        let body = json!({ "embedding": [1.0, 0.0, 0.0] });
        let err = parse_embedding_response(&body, Some(2)).expect_err("mismatch");
        assert!(err.contains("expected 2"), "unexpected error: {err}");
        assert_eq!(
            parse_embedding_response(&body, Some(3)).unwrap(),
            vec![1.0, 0.0, 0.0]
        );
    }

    #[test]
    fn exact_prompt_canon_preserves_case_and_whitespace() {
        assert_eq!(
            canonicalize_prompt_text("  Hello   World  ", PromptTextCanon::Exact),
            "  Hello   World  "
        );
        assert_eq!(
            canonicalize_prompt_text("print(\"A\")", PromptTextCanon::Exact),
            "print(\"A\")"
        );
        assert_eq!(
            canonicalize_prompt_text("  Hello   World  ", PromptTextCanon::Semantic),
            "hello world"
        );
    }

    #[test]
    fn redis_serialized_cache_entry_carries_no_semantic_vector_fields() {
        let entry = SerializableCacheEntry {
            version: SEMANTIC_CACHE_ENTRY_VERSION,
            sealed_at_epoch_seconds: current_epoch_seconds(),
            status_code: 200,
            headers: HashMap::new(),
            body: b"cached".to_vec(),
            integrity: None,
        };

        let value = serde_json::to_value(&entry).unwrap();
        assert_eq!(
            value.get("version").and_then(Value::as_u64),
            Some(u64::from(SEMANTIC_CACHE_ENTRY_VERSION))
        );
        assert!(value.get("semantic_scope_key").is_none());
        assert!(value.get("embedding").is_none());
        assert!(value.get("integrity").is_none());
    }

    const TEST_INTEGRITY_KEY: &str = "0123456789abcdef0123456789abcdef";
    const TEST_REDIS_KEY: &str = "ferrum:ai_cache:test-key";

    fn redis_entry(
        version: u8,
        status_code: u16,
        content_type: Option<&str>,
        body: &[u8],
        seal: bool,
    ) -> SerializableCacheEntry {
        let mut headers = HashMap::new();
        let sealed_at_epoch_seconds = current_epoch_seconds();
        if let Some(ct) = content_type {
            headers.insert("content-type".to_string(), ct.to_string());
        }
        let integrity = if seal {
            let mac = compute_redis_envelope_mac(
                TEST_INTEGRITY_KEY.as_bytes(),
                &RedisEnvelopeMacInput {
                    redis_key: TEST_REDIS_KEY,
                    version,
                    sealed_at_epoch_seconds,
                    status_code,
                    headers: &headers,
                    body,
                },
            )
            .expect("test HMAC");
            Some(hex::encode(mac))
        } else {
            None
        };
        SerializableCacheEntry {
            version,
            sealed_at_epoch_seconds,
            status_code,
            headers,
            body: body.to_vec(),
            integrity,
        }
    }

    #[tokio::test]
    async fn admit_redis_hit_reapplies_store_admission_and_sanitizes() {
        use std::io::Write;

        // Exercise the store -> sealed wire envelope -> L2 admission path using
        // an encoded origin response, independently of a live Redis service.
        let cache = AiSemanticCache::new(
            &json!({"redis_integrity_key": TEST_INTEGRITY_KEY}),
            PluginHttpClient::default(),
        )
        .unwrap();
        let mut ctx = RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/v1/chat/completions".to_string(),
        );
        ctx.metadata
            .insert(cache.meta_cache_key.clone(), "encoded-response".to_string());
        let plaintext = br#"{"answer":"Paris"}"#;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(plaintext).unwrap();
        let encoded = encoder.finish().unwrap();
        let headers = HashMap::from([
            ("content-type".to_string(), "application/json".to_string()),
            ("content-encoding".to_string(), "gzip".to_string()),
        ]);
        cache
            .on_final_response_body(&mut ctx, 200, &headers, &encoded)
            .await;
        let local = cache.cache.get("encoded-response").unwrap();
        let sealed = cache
            .seal_redis_entry(TEST_REDIS_KEY, 200, &local.headers, &local.body)
            .unwrap();
        let wire = serde_json::to_vec(&sealed).unwrap();
        let hit = cache
            .admit_redis_hit(serde_json::from_slice(&wire).unwrap(), TEST_REDIS_KEY)
            .unwrap();
        assert_eq!(hit.body.as_ref(), plaintext);
        assert!(!hit.headers.contains_key("content-encoding"));
        assert!(
            cache
                .admit_redis_hit(serde_json::from_slice(&wire).unwrap(), "different-key")
                .is_none()
        );

        let split_headers = HashMap::from([
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
        ]);
        // Intentional embedded NULs: `1` NUL `b` NUL `2` (not an octal `\02`).
        let fused_headers = HashMap::from([("a".to_string(), "1\0b\0\x32".to_string())]);
        let framing_test_sealed_at = current_epoch_seconds();
        let split_mac = compute_redis_envelope_mac(
            TEST_INTEGRITY_KEY.as_bytes(),
            &RedisEnvelopeMacInput {
                redis_key: TEST_REDIS_KEY,
                version: SEMANTIC_CACHE_ENTRY_VERSION,
                sealed_at_epoch_seconds: framing_test_sealed_at,
                status_code: 200,
                headers: &split_headers,
                body: b"body",
            },
        )
        .expect("test HMAC");
        let fused_mac = compute_redis_envelope_mac(
            TEST_INTEGRITY_KEY.as_bytes(),
            &RedisEnvelopeMacInput {
                redis_key: TEST_REDIS_KEY,
                version: SEMANTIC_CACHE_ENTRY_VERSION,
                sealed_at_epoch_seconds: framing_test_sealed_at,
                status_code: 200,
                headers: &fused_headers,
                body: b"body",
            },
        )
        .expect("test HMAC");
        assert_ne!(
            split_mac, fused_mac,
            "length-framed header MAC input must resist NUL boundary repartitioning"
        );

        let plugin = AiSemanticCache::new(
            &json!({
                "ttl_seconds": 600,
                "max_entry_size_bytes": 64,
                "redis_integrity_key": TEST_INTEGRITY_KEY,
            }),
            PluginHttpClient::default(),
        )
        .expect("valid config");

        // Valid, in-version, authenticated JSON entry with an injected sensitive header.
        let mut valid = redis_entry(
            SEMANTIC_CACHE_ENTRY_VERSION,
            200,
            Some("application/json"),
            br#"{"ok":true}"#,
            true,
        );
        // Re-seal after header injection so authenticity covers the stored headers;
        // admission still strips Set-Cookie before replay.
        valid
            .headers
            .insert("set-cookie".to_string(), "sid=secret".to_string());
        let mac = compute_redis_envelope_mac(
            TEST_INTEGRITY_KEY.as_bytes(),
            &RedisEnvelopeMacInput {
                redis_key: TEST_REDIS_KEY,
                version: valid.version,
                sealed_at_epoch_seconds: valid.sealed_at_epoch_seconds,
                status_code: valid.status_code,
                headers: &valid.headers,
                body: &valid.body,
            },
        )
        .expect("test HMAC");
        valid.integrity = Some(hex::encode(mac));
        let admitted = plugin
            .admit_redis_hit(valid, TEST_REDIS_KEY)
            .expect("a valid authenticated JSON 2xx entry must be admitted");
        assert_eq!(admitted.status_code, 200);
        assert_eq!(admitted.body, Bytes::from_static(br#"{"ok":true}"#));
        assert!(
            !admitted
                .headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("set-cookie")),
            "foreign-injected Set-Cookie must be stripped on the hit path"
        );

        // A valid MAC cannot extend an entry beyond the configured TTL.
        let mut stale = redis_entry(
            SEMANTIC_CACHE_ENTRY_VERSION,
            200,
            Some("application/json"),
            br#"{"ok":true}"#,
            false,
        );
        stale.sealed_at_epoch_seconds = current_epoch_seconds().saturating_sub(600);
        let stale_mac = compute_redis_envelope_mac(
            TEST_INTEGRITY_KEY.as_bytes(),
            &RedisEnvelopeMacInput {
                redis_key: TEST_REDIS_KEY,
                version: stale.version,
                sealed_at_epoch_seconds: stale.sealed_at_epoch_seconds,
                status_code: stale.status_code,
                headers: &stale.headers,
                body: &stale.body,
            },
        )
        .expect("test HMAC");
        stale.integrity = Some(hex::encode(stale_mac));
        assert!(
            plugin.admit_redis_hit(stale, TEST_REDIS_KEY).is_none(),
            "an authenticated entry past the TTL is a plain miss, never served"
        );

        // Missing MAC / cross-key MAC / cross-version envelopes are quarantined.
        assert!(
            plugin
                .admit_redis_hit(
                    redis_entry(
                        SEMANTIC_CACHE_ENTRY_VERSION,
                        200,
                        Some("application/json"),
                        br#"{"ok":true}"#,
                        false,
                    ),
                    TEST_REDIS_KEY,
                )
                .is_none(),
            "missing integrity tag must be quarantined"
        );
        assert!(
            plugin
                .admit_redis_hit(
                    redis_entry(
                        SEMANTIC_CACHE_ENTRY_VERSION,
                        200,
                        Some("application/json"),
                        br#"{"ok":true}"#,
                        true,
                    ),
                    "ferrum:ai_cache:other-key",
                )
                .is_none(),
            "cross-key MAC must be quarantined"
        );
        assert!(
            plugin
                .admit_redis_hit(
                    redis_entry(0, 200, Some("application/json"), br#"{"ok":true}"#, true),
                    TEST_REDIS_KEY,
                )
                .is_none(),
            "cross-version envelope must be quarantined"
        );

        // Non-2xx and no-body 2xx statuses are rejected.
        for status in [500u16, 302, 204, 205] {
            assert!(
                plugin
                    .admit_redis_hit(
                        redis_entry(
                            SEMANTIC_CACHE_ENTRY_VERSION,
                            status,
                            Some("application/json"),
                            br#"{"ok":true}"#,
                            true,
                        ),
                        TEST_REDIS_KEY,
                    )
                    .is_none(),
                "status {status} must not be served from Redis"
            );
        }

        // Oversized body (> max_entry_size_bytes) is rejected even if JSON.
        let big = format!("\"{}\"", "x".repeat(200));
        assert!(
            plugin
                .admit_redis_hit(
                    redis_entry(
                        SEMANTIC_CACHE_ENTRY_VERSION,
                        200,
                        Some("application/json"),
                        big.as_bytes(),
                        true,
                    ),
                    TEST_REDIS_KEY,
                )
                .is_none(),
            "an over-cap body must not be served"
        );

        // Non-JSON content type, missing content type, and invalid JSON body are rejected.
        assert!(
            plugin
                .admit_redis_hit(
                    redis_entry(
                        SEMANTIC_CACHE_ENTRY_VERSION,
                        200,
                        Some("text/html"),
                        b"<html></html>",
                        true,
                    ),
                    TEST_REDIS_KEY,
                )
                .is_none(),
            "non-JSON content type must not be served"
        );
        assert!(
            plugin
                .admit_redis_hit(
                    redis_entry(
                        SEMANTIC_CACHE_ENTRY_VERSION,
                        200,
                        None,
                        br#"{"ok":true}"#,
                        true,
                    ),
                    TEST_REDIS_KEY,
                )
                .is_none(),
            "an entry without a content type must not be served"
        );
        assert!(
            plugin
                .admit_redis_hit(
                    redis_entry(
                        SEMANTIC_CACHE_ENTRY_VERSION,
                        200,
                        Some("application/json"),
                        b"not json",
                        true,
                    ),
                    TEST_REDIS_KEY,
                )
                .is_none(),
            "a syntactically invalid JSON body must not be served"
        );
    }

    #[test]
    fn redis_value_byte_cap_is_hard_capped_and_checked() {
        let plugin = AiSemanticCache::new(
            &json!({
                "ttl_seconds": 600,
                "max_entry_size_bytes": MAX_ENTRY_SIZE_BYTES_HARD_CAP,
                "max_total_size_bytes": MAX_TOTAL_SIZE_BYTES_HARD_CAP,
            }),
            PluginHttpClient::default(),
        )
        .expect("hard-cap config must admit");
        let cap = plugin.redis_value_byte_cap();
        assert!(cap <= MAX_REDIS_VALUE_BYTES_HARD_CAP);
        assert!(
            crate::plugins::utils::redis_rate_limiter::redis_getrange_end_index(cap).is_ok(),
            "deployment caps must convert to a non-negative GETRANGE end index"
        );
        assert!(
            AiSemanticCache::new(
                &json!({"max_entry_size_bytes": MAX_ENTRY_SIZE_BYTES_HARD_CAP + 1}),
                PluginHttpClient::default(),
            )
            .is_err(),
            "over hard-cap max_entry_size_bytes must be rejected"
        );
    }
}
