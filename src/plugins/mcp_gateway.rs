//! MCP Gateway plugin.
//!
//! Makes HTTP-based Model Context Protocol JSON-RPC traffic visible to Ferrum:
//! it extracts `mcp.*` metadata, preserves MCP session headers, aggregates
//! discovery catalogs in aggregate-router mode, and routes namespaced MCP tool,
//! resource, and prompt calls to configured upstream MCP servers.

use crate::config::config_pattern;
use crate::plugins::utils::log_sampling::warn_sampled;

use crate::fips::approved::Sha256;
use crate::time_compat::UtcTimestamp;
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use futures_util::StreamExt;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use regex::Regex;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};
use tracing::warn;
use url::Url;

use crate::config::types::{BackendScheme, BackendTlsConfig, Consumer};
use crate::plugins::utils::auth_flow::ExternalIdentityRealm;
use crate::plugins::utils::resource_uri::{
    ResourceUriForms, ResourceUriPattern, ResourceUriReadings, canonical_resource_uri,
};
use crate::plugins::utils::{mcp_jsonrpc, redacted_endpoint_url_str};
use crate::util::unknown_keys::reject_unknown_keys;

use super::mcp_aggregate_sse::{
    AggregateSseBounds, AggregateSseBroker, AggregateSseError, StreamIdentity,
};
use super::mcp_openapi_bridge::{
    BridgeObservedResponse, BridgeRebuildContext, BridgeTransformOutcome, McpBridgeClaim,
    McpBridgeState, McpOpenApiBridge, body_result, bridge_header_names_match,
    bridge_response_provenance, head_only_result, json_rpc_result_bytes, unconverted_result,
};
use super::{
    HTTP_ONLY_PROTOCOLS, Plugin, PluginHttpClient, PluginResult, RequestContext,
    meaningful_identity,
};

const DEFAULT_PROTOCOL_VERSION: &str = "2025-11-25";
const DEFAULT_SESSION_TTL_SECONDS: u64 = 3600;
const DEFAULT_MAX_SESSIONS: usize = 16_384;
const DEFAULT_MAX_SESSIONS_PER_PRINCIPAL: usize = 128;
const METADATA_REWRITE_KEY: &str = "mcp.needs_request_rewrite";
const METADATA_REWRITE_METHOD_KEY: &str = "mcp.rewrite.method";
const METADATA_REWRITE_PARAM_KEY: &str = "mcp.rewrite.param";
const METADATA_REWRITE_PUBLIC_VALUE_KEY: &str = "mcp.rewrite.public_value";
const METADATA_REWRITE_UPSTREAM_VALUE_KEY: &str = "mcp.rewrite.upstream_value";
const METADATA_RESPONSE_REWRITE_KEY: &str = "mcp.needs_response_rewrite";
const METADATA_RESPONSE_REWRITE_METHOD_KEY: &str = "mcp.response_rewrite.method";
const METADATA_RESPONSE_REWRITE_SERVER_KEY: &str = "mcp.response_rewrite.server_id";
const METADATA_RESPONSE_REWRITE_SESSION_KEY: &str = "mcp.response_rewrite.session";
const METADATA_RESPONSE_REWRITE_CATALOG_VERSION_KEY: &str = "mcp.response_rewrite.catalog_version";
const MAX_MCP_PAGINATION_PAGES: usize = 100;
const DEFAULT_MAX_MCP_CATALOG_ITEMS_PER_LIST: usize = 10_000;
const DEFAULT_MAX_MCP_CATALOG_BYTES_PER_LIST: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_UPSTREAM_JSON_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
// The batch defaults are shared with the AI governance plugins'
// `tools/call` recognizer, so a default gateway and those plugins bound one
// batch identically.
const DEFAULT_MAX_JSONRPC_BATCH_ITEMS: usize = mcp_jsonrpc::MAX_BATCH_ITEMS;
const DEFAULT_MAX_JSONRPC_BATCH_BYTES: usize = mcp_jsonrpc::MAX_BATCH_BYTES;
const DEFAULT_MAX_JSONRPC_BATCH_ITEM_BYTES: usize = mcp_jsonrpc::MAX_BATCH_ITEM_BYTES;
/// Default aggregate serialized JSON-RPC batch *response* budget (array framing
/// included). Kept aligned with the request-body default so operators size one
/// knob pair coherently.
const DEFAULT_MAX_JSONRPC_BATCH_RESPONSE_BYTES: usize = 1024 * 1024;
/// JSON-RPC application error: aggregate batch member would require upstream
/// routing that cannot preserve later plugin phases inside one HTTP exchange.
const MCP_BATCH_UPSTREAM_ROUTING_UNSUPPORTED: i64 = -32009;
/// JSON-RPC application error: an MCP session-lifecycle operation was attempted
/// inside a JSON-RPC batch. Session minting/eviction is not transactional across
/// batch members and one HTTP response header cannot advertise more than one new
/// session, so lifecycle members are rejected before any session-store mutation.
const MCP_BATCH_SESSION_LIFECYCLE_AMBIGUOUS: i64 = -32010;
/// JSON-RPC application error: a batch notification member could not be
/// processed. Notifications carry no per-item response element, so the failure
/// is surfaced once at batch level instead of silently claiming success.
const MCP_BATCH_NOTIFICATION_FAILED: i64 = -32011;
/// JSON-RPC application error: a `tools/call` result failed declared
/// `outputSchema` validation (or could not be decoded for validation).
const MCP_INVALID_TOOL_RESULT: i64 = -32012;
/// JSON-RPC application error: `initialize` could not admit a new MCP
/// session — the session store is at `sessions.max_sessions`, or (with
/// `sse_multiplexing`) the paired aggregate SSE broker session could not be
/// admitted, so the minted session would have been usable for POST JSON but
/// never able to attach its event stream. Admission fails closed instead of
/// returning a half-working session.
const MCP_SSE_SESSION_UNAVAILABLE: i64 = -32013;
/// JSON-RPC application error: the final backend-visible request no longer
/// matches what the aggregate router admitted (method, selected upstream,
/// target tool/prompt/resource, or validated arguments changed after
/// admission), so it is refused before egress.
const MCP_ADMISSION_DRIFT: i64 = -32014;
/// Maximum nesting depth admitted for a discovered tool `outputSchema`.
const MAX_OUTPUT_SCHEMA_DEPTH: usize = 32;
/// Maximum JSON nodes admitted while auditing a discovered tool `outputSchema`.
const MAX_OUTPUT_SCHEMA_NODES: usize = 20_000;

/// Process-wide `mcp_gateway` instance sequence.
///
/// Several instances may serve one proxy on disjoint `endpoint.path` scopes,
/// and all of them are invoked on every response phase of every request, so the
/// response phases need a positive identity for the instance that admitted a
/// request rather than re-deriving one from a path a route rewrite can rebase.
/// Monotonic and never reused, so a reloaded generation is never mistaken for
/// the predecessor it replaced.
static MCP_GATEWAY_INSTANCE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Authoritative closed sets of `mcp_gateway` configuration keys.
const MCP_CONFIG_KEYS: &[&str] = &[
    "capabilities",
    "discovery",
    "enabled",
    "endpoint",
    "mode",
    "observability",
    "policy",
    "servers",
    "sessions",
    "validation",
];
const MCP_ENDPOINT_KEYS: &[&str] = &["path", "protocol_versions"];
const MCP_DISCOVERY_KEYS: &[&str] = &[
    "aggregate_prompts",
    "aggregate_resources",
    "aggregate_tools",
    "cache_ttl_seconds",
    "namespace_separator",
    "on_new_tool",
    "on_schema_change",
];
const MCP_SESSIONS_KEYS: &[&str] = &[
    "downstream_session_header",
    "initialize_upstreams",
    "max_sessions",
    "max_sessions_per_principal",
    "session_ttl_seconds",
    "sse_keepalive_seconds",
    "sse_listener_max_lifetime_seconds",
    "sse_max_event_bytes",
    "sse_max_last_event_id_bytes",
    "sse_max_replay_events",
    "sse_max_retained_bytes",
    "sse_max_retained_events",
    "sse_max_stream_id_bytes",
    "sse_max_streams_per_session",
    "sse_multiplexing",
    "upstream_session_header",
];
const MCP_CAPABILITIES_KEYS: &[&str] = &[
    "advertise_completions",
    "advertise_logging",
    "advertise_prompts",
    "advertise_resources",
    "advertise_tasks",
    "advertise_tools",
    "passthrough_unknown_methods",
];
const MCP_POLICY_KEYS: &[&str] = &[
    "default_action",
    "default_prompt_action",
    "default_resource_action",
    "hide_denied_tools",
    "prompts",
    "resources",
    "tools",
];
const MCP_POLICY_TOOL_KEYS: &[&str] = &["action", "allowed_groups", "denied_groups"];
/// Closed key set of one `policy.prompts.*` / `policy.resources.*` entry.
const MCP_POLICY_ITEM_KEYS: &[&str] = &["action"];
const MCP_VALIDATION_KEYS: &[&str] = &[
    "max_batch_bytes",
    "max_batch_item_bytes",
    "max_batch_items",
    "max_batch_response_bytes",
    "max_catalog_bytes_per_list",
    "max_catalog_items_per_list",
    "max_upstream_response_bytes",
    "validate_tool_arguments",
    "validate_tool_results",
];
/// Largest `mcp.arguments` value `observability.log_raw_arguments` copies into
/// request metadata. Longer serialized arguments are cut at a UTF-8 boundary
/// and flagged with `mcp.arguments_truncated`, so one call cannot put an
/// arbitrarily large value into every transaction log line.
const MAX_LOGGED_RAW_ARGUMENTS_BYTES: usize = 4096;
/// Largest client-supplied identifier copied verbatim into log-allowlisted
/// request metadata: `mcp.method`, `mcp.protocol_version`,
/// `mcp.public_tool_name` / `mcp.item_name` (written before the catalog
/// lookup), and `mcp.resource_uri` / `mcp.upstream_resource_uri`. A longer value
/// is recorded by [`bounded_metadata_identifier`] as its prefix plus the
/// SHA-256 of the whole value, so one request cannot write a multiple of its
/// body size into every log sink (`GHSA-f5px-j9pq-7cxm`).
const MAX_LOGGED_IDENTIFIER_BYTES: usize = 1024;
const MCP_OBSERVABILITY_KEYS: &[&str] =
    &["emit_metadata", "log_argument_hash", "log_raw_arguments"];
const MCP_SERVER_KEYS: &[&str] = &[
    "enabled",
    "expose_prompts",
    "expose_resources",
    "expose_tools",
    "forward_client_credentials",
    "headers",
    "initialize_strategy",
    "namespace",
    "openapi",
    "upstream_url",
];
/// Most `servers.*.headers` entries one server may configure.
const MAX_MCP_SERVER_HEADERS: usize = 32;
/// Request headers the gateway owns on every upstream MCP request, so a
/// `servers.*.headers` entry may not set them: framing, content negotiation,
/// the MCP protocol version, stream resumption, and the gateway hop count.
/// Hop-by-hop, proxy-regenerated forwarding, gateway-assertion, and the
/// configured session header names are refused alongside these.
const MCP_SERVER_HEADER_RESERVED: &[&str] = &[
    "accept",
    "content-type",
    "forwarded",
    "host",
    "last-event-id",
    "mcp-protocol-version",
    crate::proxy::hop_limit::PROXY_HOPS_HEADER,
];
/// Client credential headers an aggregate-routed request does NOT carry to the
/// tool-selected upstream unless `servers.*.forward_client_credentials` is set.
/// The route's configured credential-header registry is stripped alongside.
const MCP_CLIENT_CREDENTIAL_HEADERS: &[&str] = &["authorization", "cookie", "proxy-authorization"];
const MCP_STDIO_TRANSPORT_KEYS: &[&str] = &["args", "command", "stdio"];
/// Maximum recursion depth admitted for the *schema* walk that resolves local
/// `$ref` / `$dynamicRef` targets.
///
/// [`MAX_OUTPUT_SCHEMA_DEPTH`] bounds only the raw JSON nesting of the schema
/// document. A chain of sibling `$defs` that each reference the next is flat in
/// the document — it costs two nodes and three levels per link — so the nesting
/// budget alone admits a chain thousands of links long, and following it would
/// recurse one worker-stack frame per link during catalog construction on the
/// request path. This budget is what actually bounds that walk.
const MAX_OUTPUT_SCHEMA_REF_DEPTH: usize = 64;
const MAX_UPSTREAM_SSE_EVENT_BYTES: usize = 1024 * 1024;
const MCP_STREAMABLE_HTTP_ACCEPT: &str = "application/json, text/event-stream";
const MCP_TEMPLATE_RESOURCE_URI_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
const MCP_RESERVED_TEMPLATE_RESOURCE_URI_ENCODE_SET: &AsciiSet =
    &MCP_TEMPLATE_RESOURCE_URI_ENCODE_SET
        .remove(b':')
        .remove(b'/')
        .remove(b'?')
        .remove(b'#')
        .remove(b'[')
        .remove(b']')
        .remove(b'@')
        .remove(b'!')
        .remove(b'$')
        .remove(b'&')
        .remove(b'\'')
        .remove(b'(')
        .remove(b')')
        .remove(b'*')
        .remove(b'+')
        .remove(b',')
        .remove(b';')
        .remove(b'=');
const MCP_REWRITTEN_RESPONSE_VALIDATORS: &[&str] = &[
    "etag",
    "last-modified",
    "content-digest",
    "digest",
    "content-md5",
];
/// Backend representation metadata that cannot describe the JSON-RPC tool
/// result an OpenAPI bridge call is answered with.
const BRIDGE_DISCARDED_RESPONSE_HEADERS: &[&str] = &[
    "content-disposition",
    "content-language",
    "content-location",
    "content-range",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum McpGatewayMode {
    TransparentProxy,
    AggregateRouter,
}

impl McpGatewayMode {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "transparent_proxy" => Ok(Self::TransparentProxy),
            "aggregate_router" => Ok(Self::AggregateRouter),
            other => Err(format!(
                "mcp_gateway: `mode` must be `transparent_proxy` or `aggregate_router`, got {other:?}"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::TransparentProxy => "transparent_proxy",
            Self::AggregateRouter => "aggregate_router",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitializeStrategy {
    Lazy,
    Passthrough,
}

impl InitializeStrategy {
    fn parse(value: &str, field: &str) -> Result<Self, String> {
        match value {
            "lazy" => Ok(Self::Lazy),
            "passthrough" => Ok(Self::Passthrough),
            other => Err(format!(
                "mcp_gateway: `{field}` must be `lazy` or `passthrough`, got {other:?}"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyAction {
    Allow,
    Deny,
    HideFromDiscovery,
}

impl PolicyAction {
    fn parse(value: &str, field: &str) -> Result<Self, String> {
        match value {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "hide_from_discovery" => Ok(Self::HideFromDiscovery),
            other => Err(format!(
                "mcp_gateway: `{field}` must be `allow`, `deny`, or `hide_from_discovery`, got {other:?}"
            )),
        }
    }

    fn as_policy_decision(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::HideFromDiscovery => "hide",
        }
    }

    /// The configuration spelling, as `policy.tools.*.action` accepts it.
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::HideFromDiscovery => "hide_from_discovery",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscoveryBehavior {
    Allow,
    HideUntilConfigured,
}

impl DiscoveryBehavior {
    fn parse(value: &str, field: &str) -> Result<Self, String> {
        match value {
            "allow" => Ok(Self::Allow),
            "hide_until_configured" => Ok(Self::HideUntilConfigured),
            other => Err(format!(
                "mcp_gateway: `{field}` must be `allow` or `hide_until_configured`, got {other:?}"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::HideUntilConfigured => "hide_until_configured",
        }
    }
}

#[derive(Debug, Clone)]
struct McpDiscoveryConfig {
    aggregate_tools: bool,
    aggregate_resources: bool,
    aggregate_prompts: bool,
    namespace_separator: String,
    cache_ttl: Duration,
    on_new_tool: DiscoveryBehavior,
    on_schema_change: DiscoveryBehavior,
}

#[derive(Debug, Clone)]
struct McpSessionConfig {
    downstream_session_header: String,
    upstream_session_header: String,
    initialize_upstreams: InitializeStrategy,
    session_ttl: Duration,
    max_sessions: usize,
    max_sessions_per_principal: usize,
    /// When true, the aggregate router serves the event-stream half of MCP
    /// Streamable HTTP: a GET with `Accept: text/event-stream` attaches the one
    /// multiplexed server-message listener for the downstream session, and a
    /// POST whose JSON-RPC result had to be fetched is answered with its OWN
    /// `text/event-stream` response on that same POST.
    ///
    /// Response placement follows the advertised transport exactly. A POST
    /// carrying a request is answered on that POST — `application/json` when
    /// the gateway already holds the result, its own event stream when it does
    /// not — `202` stays reserved for a POST carrying only notifications and
    /// responses, and the session GET stream never carries a response to a
    /// request that arrived on a POST.
    ///
    /// Defaults to **false** because the listener surface is optional: with it
    /// off, aggregate GET keeps its 405 and every request is answered with
    /// `application/json` on its own POST, which is equally conforming.
    /// Transparent mode never uses this flag.
    sse_multiplexing: bool,
    sse_bounds: AggregateSseBounds,
}

#[derive(Debug, Clone)]
struct McpCapabilitiesConfig {
    advertise_tools: bool,
    advertise_resources: bool,
    advertise_prompts: bool,
    advertise_logging: bool,
    advertise_completions: bool,
    advertise_tasks: bool,
    passthrough_unknown_methods: bool,
}

#[derive(Debug, Clone)]
struct McpPolicy {
    default_action: PolicyAction,
    hide_denied_tools: bool,
    tools: HashMap<String, McpToolPolicy>,
    /// Fallback action for a prompt with no `policy.prompts` entry
    /// (`policy.default_prompt_action`, else `policy.default_action`).
    default_prompt_action: PolicyAction,
    /// Fallback action for a resource or resource template with no
    /// `policy.resources` entry (`policy.default_resource_action`, else
    /// `policy.default_action`).
    default_resource_action: PolicyAction,
    /// Public namespaced prompt name to its action (`allow` / `deny`).
    prompts: HashMap<String, PolicyAction>,
    /// Public `mcp://` resource URI, or public resource-template URI, to its
    /// action (`allow` / `deny`).
    resources: HashMap<String, PolicyAction>,
    /// Every configured exact-resource deny (`policy.resources` key without a
    /// `{...}` expression, in `mcp://{server_id}/...` form) decoded to its
    /// `(server_id, canonical upstream URI)` identity at load. Reads and lists
    /// compare it with every form of the resolved upstream URI
    /// ([`ResourceUriForms`]), so a deny never depends on that resource having
    /// been discovered in this session, nor on how the client spelled it.
    exact_resource_denies: HashSet<(String, String)>,
    /// Every configured resource-template deny (`policy.resources` key with a
    /// `{...}` expression) compiled at load to `(server_id, upstream URI
    /// template pattern)`. Like exact denies, it decides without the session's
    /// template catalog and for every form of the upstream URI.
    template_resource_denies: Vec<(String, ResourceUriPattern)>,
    /// Every ACL group name referenced by a `policy.tools.*.allowed_groups` or
    /// `denied_groups` list, interned at config load to its bit position in an
    /// [`McpGroupSet`]. Empty when no tool entry carries a group condition, in
    /// which case no request does any grant work at all.
    grant_groups: HashMap<String, usize>,
}

impl McpPolicy {
    fn action_for_tool(&self, public_name: &str) -> PolicyAction {
        self.tools
            .get(public_name)
            .map(|tool| tool.action)
            .unwrap_or(self.default_action)
    }

    /// The action for one public namespaced prompt name.
    fn action_for_prompt(&self, public_name: &str) -> PolicyAction {
        self.prompts
            .get(public_name)
            .copied()
            .unwrap_or(self.default_prompt_action)
    }

    /// The action for one public resource URI or public resource-template URI.
    fn action_for_resource(&self, public_key: &str) -> PolicyAction {
        self.resources
            .get(public_key)
            .copied()
            .unwrap_or(self.default_resource_action)
    }

    /// Whether any resource deny is configured by key.
    fn has_configured_resource_denies(&self) -> bool {
        !self.exact_resource_denies.is_empty() || !self.template_resource_denies.is_empty()
    }

    /// Whether some resource read can be refused at all.
    fn may_deny_resources(&self) -> bool {
        self.default_resource_action != PolicyAction::Allow || self.has_configured_resource_denies()
    }

    /// Whether a configured exact or template deny covers this upstream
    /// resource of `server_id`, decided from configuration alone.
    fn configured_resource_deny(&self, server_id: &str, upstream_uri: &ResourceUriForms) -> bool {
        (!self.exact_resource_denies.is_empty()
            && upstream_uri.iter().any(|form| {
                self.exact_resource_denies
                    .contains(&(server_id.to_string(), form.to_string()))
            }))
            || self
                .template_resource_denies
                .iter()
                .any(|(deny_server, pattern)| {
                    deny_server == server_id && pattern.matches(upstream_uri)
                })
    }

    /// Whether any tool entry carries a per-consumer group condition.
    fn has_grants(&self) -> bool {
        !self.grant_groups.is_empty()
    }

    /// The precomputed group condition of one public tool, `None` for a tool
    /// every consumer may use subject to its action.
    ///
    /// Keyed on the public namespaced tool name only, so any catalog source —
    /// an upstream MCP server's `tools/list` or a generated tool — plugs into
    /// the same grant decision.
    fn grant_for_tool(&self, public_name: &str) -> Option<McpToolGrant> {
        self.tools.get(public_name).and_then(|tool| tool.grant)
    }

    /// Resolve the request consumer's CURRENT `acl_groups` against the
    /// interned policy groups.
    ///
    /// `consumer` is the `Consumer` the authentication phase resolved for THIS
    /// request from the live config snapshot, never a copy captured when the
    /// MCP session was minted, so an Admin API group grant or revoke applies
    /// on the consumer's next request without restarting the session. Groups
    /// the policy never names are ignored; no allocation happens here.
    fn grant_view(&self, consumer: Option<&Consumer>) -> McpGrantView {
        let mut held = McpGroupSet::default();
        if let Some(consumer) = consumer {
            // A consumer with no groups costs no lookups at all.
            for group in &consumer.acl_groups {
                if let Some(index) = self.grant_groups.get(group.as_str()) {
                    held.insert(*index);
                }
            }
        }
        McpGrantView {
            has_consumer: consumer.is_some(),
            held,
        }
    }
}

/// Upper bound on distinct ACL group names one `policy.tools` map may
/// reference across all of its `allowed_groups` / `denied_groups` lists.
///
/// Interned names become bit positions in a fixed-size, stack-resident
/// [`McpGroupSet`], so a per-request grant decision is a few word-wide ANDs
/// with no allocation.
const MAX_MCP_POLICY_GRANT_GROUPS: usize = 512;
const MCP_GROUP_SET_WORDS: usize = MAX_MCP_POLICY_GRANT_GROUPS / 64;
const _: () = assert!(MAX_MCP_POLICY_GRANT_GROUPS.is_multiple_of(64));

/// A set of interned policy group names.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct McpGroupSet([u64; MCP_GROUP_SET_WORDS]);

impl McpGroupSet {
    fn insert(&mut self, index: usize) {
        debug_assert!(index < MAX_MCP_POLICY_GRANT_GROUPS);
        if let Some(word) = self.0.get_mut(index / 64) {
            *word |= 1u64 << (index % 64);
        }
    }

    fn intersects(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .any(|(left, right)| left & right != 0)
    }

    /// Interned positions held by this set, in ascending order.
    fn indices(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(word_index, word)| {
            (0..64usize)
                .filter(move |bit| word & (1u64 << bit) != 0)
                .map(move |bit| word_index * 64 + bit)
        })
    }
}

/// One `policy.tools` entry, precomputed at config load.
#[derive(Debug, Clone, Copy)]
struct McpToolPolicy {
    action: PolicyAction,
    /// Per-consumer group condition. Only an `allow` entry may carry one.
    grant: Option<McpToolGrant>,
}

/// Per-consumer grant condition of an `allow` tool entry.
///
/// A tool is granted to a request iff the request carries a gateway-mapped
/// `Consumer`, that consumer holds none of `denied`, and `allowed` is absent
/// or the consumer holds at least one of its groups. It fails closed: no
/// consumer (an anonymous proxy, or an external identity with no `Consumer`
/// mapping) is never granted a group-conditioned tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct McpToolGrant {
    allowed: Option<McpGroupSet>,
    denied: McpGroupSet,
}

impl McpToolGrant {
    fn decide(&self, view: &McpGrantView) -> Result<(), McpGrantDenial> {
        if !view.has_consumer {
            return Err(McpGrantDenial::NoConsumer);
        }
        // `denied_groups` takes precedence over every allow.
        if self.denied.intersects(&view.held) {
            return Err(McpGrantDenial::Group);
        }
        match self.allowed {
            Some(allowed) if !allowed.intersects(&view.held) => Err(McpGrantDenial::Group),
            _ => Ok(()),
        }
    }
}

/// Why a group-conditioned tool is not granted to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum McpGrantDenial {
    /// The request carries no gateway-mapped `Consumer`.
    NoConsumer,
    /// The consumer holds a denied group, or none of the allowed groups.
    Group,
}

impl McpGrantDenial {
    fn as_policy_decision(self) -> &'static str {
        match self {
            Self::NoConsumer => "deny_no_consumer",
            Self::Group => "deny_group",
        }
    }
}

/// The request consumer's groups resolved against one policy, computed once
/// per `tools/list` or `tools/call` and reused for every tool it decides.
#[derive(Debug, Clone, Copy)]
struct McpGrantView {
    has_consumer: bool,
    held: McpGroupSet,
}

#[derive(Debug, Clone)]
struct McpValidationConfig {
    validate_tool_arguments: bool,
    /// When true, compile discovered tool `outputSchema` values into validators
    /// and fail closed before releasing a `tools/call` result that does not
    /// conform (or cannot be decoded for validation).
    validate_tool_results: bool,
    /// Max bytes read from a single non-SSE upstream `application/json`
    /// response before the read is aborted (DoS backstop).
    max_upstream_response_bytes: usize,
    /// Max items accumulated across paginated catalog list pages.
    max_catalog_items_per_list: usize,
    /// Max total serialized bytes accumulated across paginated catalog pages.
    max_catalog_bytes_per_list: usize,
    /// Max JSON-RPC batch array members admitted before expensive dispatch.
    max_batch_items: usize,
    /// Max aggregate request-body bytes admitted for a JSON-RPC batch.
    max_batch_bytes: usize,
    /// Max serialized bytes admitted for one JSON-RPC batch member.
    max_batch_item_bytes: usize,
    /// Max serialized bytes admitted for the assembled JSON-RPC batch response
    /// array (including array framing). Oversized aggregates fail closed.
    max_batch_response_bytes: usize,
}

/// Result-side observation knobs are deliberately absent: `log_raw_results`
/// and `log_result_hash` had no producer anywhere in the plugin, so they are
/// rejected as unknown keys rather than accepted and ignored.
#[derive(Debug, Clone)]
struct McpObservabilityConfig {
    emit_metadata: bool,
    log_raw_arguments: bool,
    log_argument_hash: bool,
}

#[derive(Debug, Clone)]
struct McpUpstreamTarget {
    scheme: BackendScheme,
    host: String,
    port: u16,
    path: String,
    authority: String,
}

#[derive(Debug, Clone)]
struct McpServerConfig {
    server_id: String,
    namespace: String,
    transport: McpServerTransport,
    enabled: bool,
    expose_tools: bool,
    expose_resources: bool,
    expose_prompts: bool,
    initialize_strategy: InitializeStrategy,
    /// Operator-configured upstream request headers (`servers.*.headers`),
    /// sent on every gateway-originated request to this server and on every
    /// routed call to it.
    headers: McpUpstreamHeaders,
    /// `servers.*.forward_client_credentials`: whether an aggregate-routed
    /// call keeps the client's `Authorization` / `Cookie` /
    /// `Proxy-Authorization` and route credential headers. Off by default.
    forward_client_credentials: bool,
}

/// Resolved `servers.*.headers`: lowercase name and final value pairs.
///
/// Values may come from `${FERRUM_PLUGIN_SECRET_<NAME>}` references, so the
/// `Debug` form lists names only and never a value.
#[derive(Clone)]
struct McpUpstreamHeaders(Arc<[(String, String)]>);

impl std::fmt::Debug for McpUpstreamHeaders {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_list()
            .entries(self.0.iter().map(|(name, _)| name))
            .finish()
    }
}

impl McpUpstreamHeaders {
    fn empty() -> Self {
        Self(Arc::from(Vec::new()))
    }

    fn names(&self) -> impl Iterator<Item = &str> + '_ {
        self.0.iter().map(|(name, _)| name.as_str())
    }

    /// Add every configured header to a gateway-originated upstream request.
    fn apply_to_request(&self, mut request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        for (name, value) in self.0.iter() {
            request = request.header(name.as_str(), value.as_bytes());
        }
        request
    }

    /// Replace every spelling of each configured header on a routed call's
    /// backend header map with the configured value.
    ///
    /// Idempotent and allocation-free when the map already carries exactly
    /// the configured value under the canonical name, because the final
    /// backend-header policy re-applies it on every pass.
    fn apply_to_map(&self, headers: &mut HashMap<String, String>) {
        for (name, value) in self.0.iter() {
            let intact = {
                let mut spellings = headers.keys().filter(|key| {
                    crate::proxy::headers::field_names_equivalent_for_backends(key, name)
                });
                matches!(
                    (spellings.next(), spellings.next()),
                    (Some(key), None) if key == name
                ) && headers.get(name) == Some(value)
            };
            if intact {
                continue;
            }
            remove_header(headers, name);
            headers.insert(name.clone(), value.clone());
        }
    }
}

/// Where a configured server's catalog comes from and where its calls go.
#[derive(Debug, Clone)]
enum McpServerTransport {
    /// An HTTP MCP server: its catalog is its own `tools/list` (and prompts /
    /// resources), and routed calls are forwarded to `upstream_url`.
    Upstream {
        upstream_url: String,
        target: McpUpstreamTarget,
    },
    /// Tools generated from OpenAPI operations. Each `tools/call` becomes an
    /// HTTP request to the proxy's own configured backend; there is no MCP
    /// upstream, no upstream session, and no network discovery.
    OpenApi(Arc<McpOpenApiBridge>),
}

impl McpServerConfig {
    /// The MCP upstream URL and target, `None` for an OpenAPI bridge server.
    fn upstream(&self) -> Option<(&str, &McpUpstreamTarget)> {
        match &self.transport {
            McpServerTransport::Upstream {
                upstream_url,
                target,
            } => Some((upstream_url.as_str(), target)),
            McpServerTransport::OpenApi(_) => None,
        }
    }

    fn bridge(&self) -> Option<&Arc<McpOpenApiBridge>> {
        match &self.transport {
            McpServerTransport::OpenApi(bridge) => Some(bridge),
            McpServerTransport::Upstream { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum McpMessageKind {
    Request,
    Notification,
    Response,
    ErrorResponse,
}

impl McpMessageKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Notification => "notification",
            Self::Response => "response",
            Self::ErrorResponse => "error_response",
        }
    }
}

#[derive(Debug, Clone)]
struct McpEnvelope {
    jsonrpc: String,
    id: Option<Value>,
    raw_id: Option<Box<RawValue>>,
    raw_cancel_id: Option<Box<RawValue>>,
    method: Option<String>,
    params: Option<Value>,
    message_kind: McpMessageKind,
}

/// One JSON-RPC batch array member after raw-wire admission.
///
/// `validation.max_batch_item_bytes` is a *wire*-byte cap: it is enforced on
/// the member's exact raw JSON slice (internal whitespace and escape sequences
/// included) before that member is deserialized into a `Value`. A member that
/// fails admission is never materialized and its id is never read, so an
/// oversized attacker-controlled id can be neither cloned nor reflected.
enum BatchMember {
    /// The raw slice was within the per-member cap and materialized cleanly.
    Admitted(Value, Option<Box<RawValue>>, Option<Box<RawValue>>),
    /// The raw slice exceeded the per-member cap (or could not be
    /// materialized). Yields a bounded `id: null` Invalid Request at this
    /// member's input position.
    Rejected,
}

impl BatchMember {
    fn raw_id(&self) -> Option<&RawValue> {
        match self {
            Self::Admitted(_, id, _) => id.as_deref(),
            Self::Rejected => None,
        }
    }
}

/// Read an envelope field without ever converting a numeric token to f64.
fn raw_json_rpc_field<'a>(body: &'a [u8], field: &str) -> Option<&'a RawValue> {
    let object: BTreeMap<String, &RawValue> = serde_json::from_slice(body).ok()?;
    object.get(field).copied()
}

/// Both raw tokens the correlation paths need, from ONE top-level pass.
///
/// `id` correlates the response, `params.requestId` names the stream a
/// `notifications/cancelled` cancels. Reading them separately would re-walk a
/// body that may be megabytes of `tools/call` arguments for each field.
fn raw_json_rpc_correlation_ids(body: &[u8]) -> (Option<Box<RawValue>>, Option<Box<RawValue>>) {
    let Ok(object) = serde_json::from_slice::<BTreeMap<String, &RawValue>>(body) else {
        return (None, None);
    };
    let id = object.get("id").copied().map(ToOwned::to_owned);
    let cancel_id = object
        .get("params")
        .and_then(|params| raw_json_rpc_field(params.get().as_bytes(), "requestId"))
        .map(ToOwned::to_owned);
    (id, cancel_id)
}

/// Byte ceiling on a client-controlled JSON-RPC id token reflected verbatim
/// into a gateway-authored singleton response.
///
/// The batch path is already bounded by `validation.max_batch_response_bytes`
/// and the SSE identity by `sessions.sse_max_stream_id_bytes`, but a singleton
/// refusal has no such budget: without this bound a multi-megabyte id would be
/// mirrored back at request size. An id past the bound is refused with a fixed
/// `-32600` that does not echo it.
const MCP_MAX_REFLECTED_ID_BYTES: usize = mcp_jsonrpc::MAX_REFLECTED_ID_BYTES;

/// Keep the original id token while serializing a mediated envelope. This is
/// deliberately local to MCP; all other JSON values retain their existing
/// serde_json semantics. Neither ids nor raw payloads are logged.
struct JsonRpcWithRawId<'a> {
    value: &'a Value,
    id: Option<&'a RawValue>,
    /// Whether a `null` id in `value` is also replaced by the raw token.
    ///
    /// Ordinary mediation must NOT: a notification and a deliberately id-less
    /// refusal both carry `id: null`, and inventing an id for them would
    /// misattribute the response. Only a terminal that has no other way to
    /// name the request it answers — see [`correlate_response_id`] — opts in.
    replace_null_id: bool,
}

impl<'a> JsonRpcWithRawId<'a> {
    fn preserving(value: &'a Value, id: Option<&'a RawValue>) -> Self {
        Self {
            value,
            id,
            replace_null_id: false,
        }
    }
}

impl serde::Serialize for JsonRpcWithRawId<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let Some(object) = self.value.as_object() else {
            return serde::Serialize::serialize(self.value, serializer);
        };
        let mut map = serializer.serialize_map(Some(object.len()))?;
        for (key, value) in object {
            if key == "id"
                && (self.replace_null_id || !value.is_null())
                && let Some(id) = self.id
            {
                map.serialize_entry(key, id)?;
                continue;
            }
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

/// Re-emit `result`'s JSON-RPC id as the exact token `id` carried on the wire,
/// leaving a legitimately `null` id alone.
fn restore_response_id(result: PluginResult, id: Option<&RawValue>) -> PluginResult {
    rewrite_response_id(result, id, false)
}

/// As [`restore_response_id`], but also names `id` on a response that would
/// otherwise carry `id: null`. Reserved for a gateway-authored terminal that
/// replaces an answer the client is still waiting on: an uncorrelated refusal
/// leaves that call pending forever.
fn correlate_response_id(result: PluginResult, id: &RawValue) -> PluginResult {
    rewrite_response_id(result, Some(id), true)
}

fn rewrite_response_id(
    result: PluginResult,
    id: Option<&RawValue>,
    replace_null_id: bool,
) -> PluginResult {
    let Some(id) = id else {
        return result;
    };
    let PluginResult::Reject {
        status_code,
        body,
        headers,
    } = result
    else {
        return result;
    };
    if id.get().len() > MCP_MAX_REFLECTED_ID_BYTES {
        return json_rpc_error(
            None,
            -32600,
            "Invalid MCP JSON-RPC request",
            Some("JSON-RPC id exceeded the reflected-id byte bound".to_string()),
        );
    }
    // serde already emitted the same token: a `tools/list` catalog response can
    // be megabytes, and re-parsing plus re-serializing it to reach an identical
    // result is pure cost. The shallow field scan borrows, so nothing but the
    // token itself is materialized.
    let already_emitted =
        raw_json_rpc_field(body.as_bytes(), "id").is_some_and(|current| current.get() == id.get());
    if already_emitted {
        return PluginResult::Reject {
            status_code,
            body,
            headers,
        };
    }
    let Ok(value) = serde_json::from_str::<Value>(&body) else {
        return PluginResult::Reject {
            status_code,
            body,
            headers,
        };
    };
    match serde_json::to_string(&JsonRpcWithRawId {
        value: &value,
        id: Some(id),
        replace_null_id,
    }) {
        Ok(body) => PluginResult::Reject {
            status_code,
            body,
            headers,
        },
        Err(_) => json_rpc_error(None, -32603, "MCP response serialization failed", None),
    }
}

#[derive(Clone)]
struct ToolCatalogEntry {
    public_name: String,
    upstream_name: String,
    server_id: String,
    namespace: String,
    input_schema: Arc<Value>,
    output_schema: Option<Arc<Value>>,
    title: Option<String>,
    description: Option<String>,
    annotations: Option<Value>,
    enabled: bool,
    hidden_by_discovery: bool,
    hidden_from_discovery: bool,
    // Sticky: once a tool is hidden because its inputSchema drifted under
    // on_schema_change=hide_until_configured, it stays hidden across refreshes
    // (the new hash becomes the baseline, so schema_changed is only true once)
    // until an operator reconfigures/reloads — including explicitly-configured
    // tools, which the per-refresh schema check would otherwise re-enable.
    hidden_by_schema_change: bool,
    /// The instance-wide quarantine flag of this tool's schema baseline, read
    /// live on every list, call, and final admission. `None` until the entry
    /// survives collision handling and is baselined, or when
    /// `on_schema_change` is `allow`.
    schema_quarantine: Option<Arc<AtomicBool>>,
    input_validator: Arc<jsonschema::Validator>,
    /// Compiled `outputSchema` when the tool declared one that passed admission.
    output_validator: Option<Arc<jsonschema::Validator>>,
    /// When the refresh that produced this entry ran; the Admin API tool
    /// catalog read reports it.
    discovered_at: UtcTimestamp,
    schema_hash: String,
}

impl ToolCatalogEntry {
    /// Whether this tool is quarantined by a schema change: sticky in this
    /// session's catalog, or set on the instance-wide baseline by any session.
    fn schema_quarantined(&self) -> bool {
        self.hidden_by_schema_change
            || self
                .schema_quarantine
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// Hide and disable this entry exactly like a schema-changed tool.
    fn mark_schema_quarantined(&mut self) {
        self.hidden_by_schema_change = true;
        self.hidden_by_discovery = true;
        self.hidden_from_discovery = true;
        self.enabled = false;
    }
}

#[derive(Debug, Clone)]
struct PromptCatalogEntry {
    public_name: String,
    upstream_name: String,
    server_id: String,
    namespace: String,
    title: Option<String>,
    description: Option<String>,
    /// The MCP `Prompt.arguments` array exactly as the upstream declared it
    /// (`name`, optional `title` / `description`, optional `required`).
    ///
    /// This is what a client reads to know which values to collect before
    /// calling `prompts/get`, so it is retained and republished verbatim.
    /// Argument names are prompt-local, not catalog-global, and are therefore
    /// never namespaced. A non-array value is not a conforming argument list
    /// and is dropped rather than republished under the standard field name.
    arguments: Option<Value>,
    /// Nonstandard upstream-declared `argumentsSchema`, carried through
    /// unchanged for upstreams that publish one alongside `arguments`.
    arguments_schema: Option<Value>,
}

#[derive(Debug, Clone)]
struct ResourceCatalogEntry {
    public_uri: String,
    upstream_uri: String,
    /// [`canonical_resource_uri`] of `upstream_uri`; `None` when it has none.
    canonical_upstream_uri: Option<String>,
    server_id: String,
    namespace: String,
    name: Option<String>,
    description: Option<String>,
    mime_type: Option<String>,
}

#[derive(Clone)]
struct ResourceTemplateCatalogEntry {
    public_uri_template: String,
    server_id: String,
    namespace: String,
    name: Option<String>,
    title: Option<String>,
    description: Option<String>,
    mime_type: Option<String>,
    annotations: Option<Value>,
    icons: Option<Value>,
    uri_template_regex: Arc<Regex>,
    /// The template as resource policy compares it; `uri_template_regex` routes.
    policy_pattern: Option<Arc<ResourceUriPattern>>,
}

struct RequestRewrite<'a> {
    method: &'a str,
    param: &'a str,
    public_value: &'a str,
    upstream_value: &'a str,
    server_id: &'a str,
    downstream_session_id: &'a str,
    catalog_version: u64,
    response_resource_rewrite_possible: bool,
    /// Buffer and inspect the JSON-RPC response for `outputSchema` validation.
    validate_tool_results: bool,
}

#[derive(Clone, Default)]
struct CatalogCollisionTombstones {
    tools: HashSet<String>,
    prompts: HashSet<String>,
    resources: HashSet<String>,
}

#[derive(Clone, Default)]
struct McpCatalog {
    tools: HashMap<String, ToolCatalogEntry>,
    prompts: HashMap<String, PromptCatalogEntry>,
    resources: HashMap<String, ResourceCatalogEntry>,
    resource_templates: HashMap<String, ResourceTemplateCatalogEntry>,
    version: u64,
    last_refreshed_at: Option<Instant>,
    resource_templates_refreshed_at: Option<Instant>,
    resource_templates_last_attempted_at: HashMap<String, Instant>,
    tools_refreshed_wall: Option<UtcTimestamp>,
    // `(server_id, catalog family)` pairs whose most recent list refresh
    // failed and whose entries (if any) are being served stale from the last
    // good refresh. Bounded by configured servers x catalog families; exposed
    // through `mcp.catalog_degraded` metadata.
    degraded: BTreeSet<(String, &'static str)>,
    // `(server_id, catalog family)` pairs with at least one successful list in
    // this catalog's lifetime (a successful *empty* list counts). Carried
    // forward across failed refreshes so "last-good empty" stays
    // distinguishable from "never successfully listed"; availability is never
    // inferred from entry counts. Bounded like `degraded`.
    last_good: BTreeSet<(String, &'static str)>,
    // Catalog families whose most recent refresh failed on every attempted
    // upstream with no last-good state anywhere in the family. Requests for
    // these families surface -32006 instead of a cached empty catalog until a
    // refresh succeeds; other families stay usable.
    unavailable: BTreeSet<&'static str>,
    // Public keys suppressed by collision handling are absent from the maps
    // above, so retain explicit tombstones across degraded refreshes. Otherwise
    // a healthy upstream could become the temporary winner of a prior
    // collision merely because another participant failed its list request.
    collision_tombstones: CatalogCollisionTombstones,
    // Families whose collision history exceeded the aggregate number of items
    // one refresh can return. A single bit replaces unbounded historical keys;
    // the affected family stays unavailable until a fully authoritative
    // refresh can rebuild its collision state from current upstream results.
    collision_tombstone_overflow: BTreeSet<&'static str>,
}

impl McpCatalog {
    fn is_stale(&self, ttl: Duration) -> bool {
        match self.last_refreshed_at {
            Some(refreshed) => refreshed.elapsed() >= ttl,
            None => true,
        }
    }

    fn resource_templates_are_stale(&self, ttl: Duration) -> bool {
        match self.resource_templates_refreshed_at {
            Some(refreshed) => refreshed.elapsed() >= ttl,
            None => true,
        }
    }
}

/// Most servers whose catalog lists one refresh fetches concurrently.
const MAX_CONCURRENT_SERVER_DISCOVERY: usize = 8;

/// One server's fetched resource-template list for a template refresh pass.
type ServerTemplateListing<'a> = (&'a McpServerConfig, Result<Vec<Value>, String>);

/// One server's fetched catalog families for a refresh pass; `None` for a
/// family that was not attempted.
struct ServerFamilyListings {
    tools: Option<Result<Vec<ToolCatalogEntry>, String>>,
    prompts: Option<Result<Vec<Value>, String>>,
    resources: Option<Result<Vec<Value>, String>>,
}

/// Per-family success/failure accounting for one catalog refresh pass. A
/// family is fully unavailable when every attempted upstream list failed and
/// no attempted upstream has last-good state (a previous successful list,
/// possibly empty) to serve stale — availability is deliberately not inferred
/// from entry counts.
#[derive(Default)]
struct FamilyRefreshStats {
    attempted: usize,
    failed: usize,
    has_last_good: bool,
}

impl FamilyRefreshStats {
    fn record_success(&mut self) {
        self.attempted += 1;
        self.has_last_good = true;
    }

    fn record_failure(&mut self, had_last_good: bool) {
        self.attempted += 1;
        self.failed += 1;
        self.has_last_good |= had_last_good;
    }

    fn fully_unavailable(&self) -> bool {
        self.attempted > 0 && self.failed == self.attempted && !self.has_last_good
    }

    fn fully_authoritative(&self) -> bool {
        self.attempted > 0 && self.failed == 0
    }
}

#[derive(Debug)]
enum McpCatalogError {
    SessionNotFound,
    Refresh(String),
}

/// Instance-owned record of what the aggregate router admitted for one request
/// it routes upstream, re-checked over the FINAL backend-visible request.
///
/// Policy (catalog membership, per-tool allow/deny, `inputSchema` validation)
/// is decided in `before_proxy` over the client's envelope, but later body
/// transforms — `request_transformer` body rules, a serverless function, a
/// custom plugin — run afterwards and could otherwise change the method, the
/// target tool/prompt/resource, or the validated arguments the upstream
/// receives. The final request-body hook refuses any such drift; the only
/// permitted difference is this plugin's own recorded public→upstream rewrite.
///
/// Private and typed: forgeable `mcp.*` metadata cannot create, alter, or clear
/// it. `Debug` never renders arguments, ids, session values, or target values,
/// which can carry secrets.
pub(crate) struct McpAdmissionRecord {
    /// The `mcp_gateway` instance that admitted the request.
    owner: u64,
    /// JSON-RPC message kind the body was admitted as. A client may also send
    /// a JSON-RPC *response* (to an upstream sampling / elicitation / roots
    /// request) through passthrough; it carries no `method`.
    message_kind: McpMessageKind,
    /// JSON-RPC `method` exactly as admitted, `None` for a response.
    method: Option<String>,
    /// For a response, the `id` of the upstream request it answers. Rebinding
    /// it would deliver the answer to a different pending upstream request.
    response_id: Option<Value>,
    /// Selected upstream server id.
    server_id: String,
    /// Backend destination the gateway selected for that server.
    destination: McpAdmittedDestination,
    /// The mediated upstream session id the gateway placed on the backend
    /// request, `None` when the upstream session is stateless.
    upstream_session: Option<String>,
    /// Latched by the final backend-header policy pass when it found the
    /// upstream session header replaced, duplicated, or injected before it
    /// re-asserted the recorded value. That pass runs after the `before_proxy`
    /// chain, ahead of the final request-body hook, so the hook still refuses
    /// the request a later header transform tampered with instead of silently
    /// forwarding the corrected call. Shared by the H1/H2 hook-context clone
    /// through the `Arc`, and private: no metadata key can set or clear it.
    upstream_session_drift: AtomicBool,
    /// Admitted item identity, absent for passthrough methods and responses.
    target: Option<McpAdmittedTarget>,
    /// The backend request an OpenAPI bridge tool call was committed to. When
    /// present the final request is a REST call, not a JSON-RPC envelope, and
    /// it is re-checked against this claim instead.
    bridge: Option<Arc<McpBridgeClaim>>,
    /// Whether the selected MCP upstream must NOT receive the client's
    /// credentials (`servers.*.forward_client_credentials` off). When set the
    /// canonical backend query funnel commits an empty query for this
    /// request, so neither a client query credential nor a later query
    /// transform reaches the tool-selected upstream.
    isolate_client_credentials: bool,
}

impl McpAdmissionRecord {
    /// The backend-visible query this admission commits, `None` to leave the
    /// ordinary query funnel in charge (transparent forwarding, an OpenAPI
    /// bridge call, or a server opted in to client credential forwarding).
    ///
    /// The configured `upstream_url` carries no query (admission refuses
    /// one), so the committed empty query appends nothing to it.
    pub(crate) fn committed_query(&self) -> Option<&str> {
        self.isolate_client_credentials.then_some("")
    }
}

impl std::fmt::Debug for McpAdmissionRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpAdmissionRecord")
            .field("owner", &self.owner)
            .field("message_kind", &self.message_kind.as_str())
            .field("method", &self.method)
            .field("server_id", &self.server_id)
            .field("target", &self.target.as_ref().map(|target| target.param))
            .field("bridge", &self.bridge.is_some())
            .finish_non_exhaustive()
    }
}

/// The routed backend destination exactly as `set_route_to_server` left it.
#[derive(Clone)]
struct McpAdmittedDestination {
    upstream_id: Option<String>,
    scheme: Option<BackendScheme>,
    host: Option<String>,
    port: Option<u16>,
    path: Option<String>,
    path_is_absolute: bool,
    authority: Option<String>,
    resolved_tls: Option<Arc<BackendTlsConfig>>,
}

impl McpAdmittedDestination {
    fn capture(ctx: &RequestContext) -> Self {
        Self {
            upstream_id: ctx.route_override_upstream_id.clone(),
            scheme: ctx.route_override_backend_scheme,
            host: ctx.route_override_backend_host.clone(),
            port: ctx.route_override_backend_port,
            path: ctx.route_override_path.clone(),
            path_is_absolute: ctx.route_override_path_is_absolute,
            authority: ctx.route_override_authority.clone(),
            resolved_tls: ctx.route_override_resolved_tls.clone(),
        }
    }

    fn still_targets(&self, ctx: &RequestContext) -> bool {
        self.upstream_id == ctx.route_override_upstream_id
            && self.scheme == ctx.route_override_backend_scheme
            && self.host == ctx.route_override_backend_host
            && self.port == ctx.route_override_backend_port
            && self.path == ctx.route_override_path
            && self.path_is_absolute == ctx.route_override_path_is_absolute
            && self.authority == ctx.route_override_authority
            && self.resolved_tls == ctx.route_override_resolved_tls
    }
}

/// The admitted `tools/call`, `prompts/get`, or `resources/read` item.
#[derive(Clone)]
struct McpAdmittedTarget {
    /// `name` for tools and prompts, `uri` for resources.
    param: &'static str,
    /// The exact upstream value the backend must receive: the result of this
    /// plugin's own public→upstream rewrite.
    upstream_value: String,
    /// Whether `params.arguments` is part of the admitted operation.
    binds_arguments: bool,
    /// `params.arguments` exactly as admitted (and, for `tools/call` with
    /// `validation.validate_tool_arguments`, as validated). `None` when absent.
    arguments: Option<Value>,
    /// The per-consumer group condition the admitted tool was granted under,
    /// re-decided in the final request-body hook against the consumer on the
    /// context at that point. `None` for an ungated tool, a prompt, or a
    /// resource.
    grant: Option<McpToolGrant>,
    /// The admitted tool's instance-wide schema quarantine flag, re-read in
    /// the final request-body hook so a quarantine set by another session
    /// after `before_proxy` still stops the call before egress.
    schema_quarantine: Option<Arc<AtomicBool>>,
}

impl McpAdmittedTarget {
    fn with_arguments(param: &'static str, upstream_value: &str, envelope: &McpEnvelope) -> Self {
        Self {
            param,
            upstream_value: upstream_value.to_string(),
            binds_arguments: true,
            arguments: envelope
                .params
                .as_ref()
                .and_then(|params| params.get("arguments"))
                .cloned(),
            grant: None,
            schema_quarantine: None,
        }
    }

    fn without_arguments(param: &'static str, upstream_value: &str) -> Self {
        Self {
            param,
            upstream_value: upstream_value.to_string(),
            binds_arguments: false,
            arguments: None,
            grant: None,
            schema_quarantine: None,
        }
    }

    fn with_grant(mut self, grant: Option<McpToolGrant>) -> Self {
        self.grant = grant;
        self
    }

    fn with_schema_quarantine(mut self, flag: Option<Arc<AtomicBool>>) -> Self {
        self.schema_quarantine = flag;
        self
    }
}

/// Authenticated principal that minted a downstream MCP session.
///
/// A downstream session is the gateway's per-user isolation boundary: it owns a
/// private discovery catalog and the mediated upstream sessions reached through
/// it. Binding the session to the principal that created it keeps the session id
/// from being a pure bearer capability that any caller who learns it can reuse.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum McpSessionPrincipal {
    /// Gateway-mapped `Consumer`, keyed by namespace plus the stable record id
    /// (falling back to the username when the record carries no id).
    Consumer { namespace: String, key: String },
    /// Externally authenticated identity with no `Consumer` mapping, as set by
    /// plugins such as `jwks_auth`, bound to the verified realm (mechanism and
    /// issuer / key source / directory) that vouched for it.
    ///
    /// A subject string only names a user inside the authority that verified
    /// it: two accepted issuers can both assert `sub: alice` for different
    /// people. Comparing the subject alone would let either reuse the other's
    /// session, so the realm is part of the principal.
    /// `realm` is `None` only for an identity that never crossed the
    /// authentication commit boundary, and such an identity matches only
    /// another realm-less identity.
    Identity {
        realm: Option<ExternalIdentityRealm>,
        subject: String,
    },
}

impl McpSessionPrincipal {
    /// Consumer comparison key: the stable id when present, else the username.
    fn consumer_key(consumer: &Consumer) -> &str {
        if consumer.id.trim().is_empty() {
            consumer.username.as_str()
        } else {
            consumer.id.as_str()
        }
    }

    /// Whether this request carries any authenticated principal at all. A proxy
    /// with no authentication plugin has none, and session binding is a no-op
    /// there rather than a refusal.
    fn context_has_principal(ctx: &RequestContext) -> bool {
        ctx.identified_consumer.is_some()
            || meaningful_identity(ctx.authenticated_identity.as_deref()).is_some()
    }

    /// Resolve the principal to bind, preferring a gateway-mapped Consumer over
    /// an external identity, matching `RequestContext::effective_identity`.
    /// Allocates once per session mint, never on the reuse path.
    fn from_context(ctx: &RequestContext) -> Option<Self> {
        if let Some(consumer) = ctx.identified_consumer.as_ref() {
            return Some(Self::Consumer {
                namespace: consumer.namespace.clone(),
                key: Self::consumer_key(consumer).to_string(),
            });
        }
        let subject = meaningful_identity(ctx.authenticated_identity.as_deref())?;
        Some(Self::Identity {
            realm: ctx.authenticated_identity_realm,
            subject: subject.to_string(),
        })
    }

    /// Compare the bound principal against the current request without
    /// allocating: this runs on every session reuse.
    fn matches_context(&self, ctx: &RequestContext) -> bool {
        let consumer = ctx.identified_consumer.as_deref();
        let identity = meaningful_identity(ctx.authenticated_identity.as_deref());
        match self {
            Self::Consumer { namespace, key } => consumer.is_some_and(|current| {
                current.namespace == *namespace && Self::consumer_key(current) == key.as_str()
            }),
            // A Consumer-mapped caller is a different principal even when the
            // mapped username equals the external identity string, and an equal
            // subject verified by a different realm is a different user.
            Self::Identity { realm, subject } => {
                consumer.is_none()
                    && identity == Some(subject.as_str())
                    && ctx.authenticated_identity_realm == *realm
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum McpSessionQuotaKey {
    Principal(McpSessionPrincipal),
    /// Anonymous sessions are isolated for quota accounting by their /64
    /// source prefix. This key never participates in session reuse checks.
    Anonymous(String),
}

/// Which sessions each quota key owns, and when each session may next expire,
/// so an `initialize` does not walk the whole session store under the
/// admission lock.
///
/// Every session in the store is also here: a session is added here BEFORE it
/// is inserted into the store and removed here AFTER it left the store. The
/// index can therefore name a session that is already gone, never miss one
/// that is live. It only narrows the search: every decision reads the session
/// itself from the store.
///
/// The lock around it is a plain leaf lock, held for map updates only and never
/// together with a store shard. Requests that only touch a session do not take
/// it: `last_seen` never moves back, so the time recorded here is a lower
/// bound, corrected when it comes due.
#[derive(Default)]
struct McpSessionIndex {
    sessions: HashMap<Arc<str>, McpIndexedSession>,
    /// Ordered sets, not hash sets, so a key that filled its quota and shrank
    /// again does not keep the memory of its largest size.
    by_quota_key: HashMap<McpSessionQuotaKey, BTreeSet<Arc<str>>>,
    /// Ordered by `McpIndexedSession::seen`; one entry per session.
    by_seen: BTreeSet<(Instant, Arc<str>)>,
}

struct McpIndexedSession {
    quota_key: McpSessionQuotaKey,
    /// The session's `last_seen` when it was last read from the store.
    seen: Instant,
}

impl McpSessionIndex {
    fn insert(&mut self, id: &str, quota_key: McpSessionQuotaKey, seen: Instant) {
        self.remove(id);
        let id: Arc<str> = Arc::from(id);
        self.by_quota_key
            .entry(quota_key.clone())
            .or_default()
            .insert(Arc::clone(&id));
        self.by_seen.insert((seen, Arc::clone(&id)));
        self.sessions
            .insert(id, McpIndexedSession { quota_key, seen });
    }

    fn remove(&mut self, id: &str) {
        let Some((id, session)) = self.sessions.remove_entry(id) else {
            return;
        };
        if let Some(owned) = self.by_quota_key.get_mut(&session.quota_key) {
            owned.remove(&id);
            if owned.is_empty() {
                self.by_quota_key.remove(&session.quota_key);
            }
        }
        self.by_seen.remove(&(session.seen, id));
    }

    /// Record a later `last_seen` for a session that is still indexed.
    fn reschedule(&mut self, id: &Arc<str>, seen: Instant) {
        let Some(session) = self.sessions.get_mut(id) else {
            return;
        };
        self.by_seen.remove(&(session.seen, Arc::clone(id)));
        session.seen = seen;
        self.by_seen.insert((seen, Arc::clone(id)));
    }

    /// The session recorded as idle longest, if it may have expired by `now`.
    fn first_due(&self, now: Instant, session_ttl: Duration) -> Option<Arc<str>> {
        self.by_seen
            .first()
            .filter(|(seen, _)| now.saturating_duration_since(*seen) >= session_ttl)
            .map(|(_, id)| Arc::clone(id))
    }

    /// At least the number of sessions `quota_key` has in the store.
    fn owned_count(&self, quota_key: &McpSessionQuotaKey) -> usize {
        self.by_quota_key.get(quota_key).map_or(0, BTreeSet::len)
    }

    fn owned(&self, quota_key: &McpSessionQuotaKey) -> Vec<Arc<str>> {
        self.by_quota_key
            .get(quota_key)
            .map(|owned| owned.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// Every index update completes without panicking midway, so a poisoned lock
/// still guards a consistent index.
fn lock_session_index(
    index: &std::sync::Mutex<McpSessionIndex>,
) -> std::sync::MutexGuard<'_, McpSessionIndex> {
    index
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A session's catalog and its refresh lock, projected together so callers can
/// await without holding the session store's shard guard.
type SessionCatalogLocks = (Arc<RwLock<McpCatalog>>, Arc<Mutex<()>>);

#[derive(Clone)]
struct DownstreamMcpSession {
    protocol_version: String,
    client_info: Option<Value>,
    client_capabilities: Option<Value>,
    /// Principal that created this session, or `None` when the request carried
    /// no authenticated principal (deployments with no authentication plugin).
    principal: Option<McpSessionPrincipal>,
    upstream_sessions: HashMap<String, UpstreamMcpSession>,
    catalog: Arc<RwLock<McpCatalog>>,
    // Per-session catalog refresh lock: serializes discovery for *this* session's
    // catalog only, so a slow upstream refreshing one session does not block
    // discovery for unrelated sessions (the catalog is per-session by design).
    catalog_refresh_lock: Arc<Mutex<()>>,
    last_seen: Instant,
}

/// Instance-wide schema baseline of one `(server_id, public tool name)`.
///
/// Per-session catalogs keep catalog CONTENTS isolated, but a schema-change
/// quarantine is an operator gate, not session state: it must survive a new
/// session for any principal, so it lives here, on the plugin instance, and
/// clears only when the configuration changes (a new instance).
#[derive(Debug, Clone)]
struct ToolSchemaBaseline {
    /// The first schema hash this instance published for the tool, updated to
    /// the latest observed hash after a change.
    schema_hash: String,
    /// Sticky: set when the schema changed under
    /// `discovery.on_schema_change: hide_until_configured`. Shared with every
    /// session's catalog entry for the tool (and every call admitted from
    /// one), so a quarantine detected in one session stops the tool in every
    /// already-cached session too, including last-good entries carried
    /// through a degraded refresh.
    quarantined: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
struct UpstreamMcpSession {
    upstream_session_id: Option<String>,
    protocol_version: Option<String>,
    initialized: bool,
    // Per-(session, server) initialize lock: serializes the upstream initialize +
    // notifications/initialized round trip for this one upstream session, so a slow
    // upstream does not stall initialization for other sessions or other servers.
    init_lock: Arc<Mutex<()>>,
}

/// MCP-aware gateway/router plugin.
pub struct McpGateway {
    /// Identity this instance stamps onto the requests it admits, so its own
    /// response-phase policies apply to those requests and to no others.
    instance_id: u64,
    enabled: bool,
    mode: McpGatewayMode,
    endpoint_path: String,
    supported_protocol_versions: Vec<String>,
    discovery: McpDiscoveryConfig,
    sessions: McpSessionConfig,
    /// Lowercased, deduplicated downstream and upstream session header names.
    /// Session IDs are bearer-like, so these names join the route's
    /// credential-header registry (redaction, secondary egress such as
    /// `request_mirror`), whatever the operator calls them.
    session_header_names: Vec<String>,
    capabilities: McpCapabilitiesConfig,
    servers: HashMap<String, McpServerConfig>,
    primary_server_id: String,
    // Catalog-refresh and upstream-initialize locks are scoped per-session and
    // per-(session, server) respectively (see DownstreamMcpSession /
    // UpstreamMcpSession), not globally, so one slow upstream cannot serialize
    // discovery or initialization across unrelated client sessions.
    session_admission_lock: Arc<Mutex<()>>,
    session_store: Arc<DashMap<String, DownstreamMcpSession>>,
    session_index: Arc<std::sync::Mutex<McpSessionIndex>>,
    /// Stored sessions read to admit new ones.
    #[cfg(feature = "test-support")]
    session_admission_visits: AtomicU64,
    // Response transforms only retain the already-observable hash of the
    // downstream session in request metadata. This secondary index gives them
    // O(1) access to the same per-session catalog used for request routing
    // without retaining or logging the raw downstream session id.
    session_catalogs_by_hash: Arc<DashMap<String, Arc<RwLock<McpCatalog>>>>,
    /// Multiplexed aggregate SSE broker. Generation-scoped with the plugin
    /// instance: reload / update / delete drops this `Arc`, and the broker's
    /// `Drop` retires the generation — closing every session and ending every
    /// attached body — so no event can cross generations.
    sse_broker: Arc<AggregateSseBroker>,
    policy: McpPolicy,
    validation: McpValidationConfig,
    observability: McpObservabilityConfig,
    http_client: PluginHttpClient,
    /// Schema baseline and quarantine state per `(server_id, public tool
    /// name)`, shared by every session of this instance (see
    /// [`ToolSchemaBaseline`]).
    tool_schema_baselines: DashMap<(String, String), ToolSchemaBaseline>,
    /// Bound on `tool_schema_baselines`: the number of tools one fully
    /// authoritative refresh of every configured server can return.
    max_tool_schema_baselines: usize,
    /// Background expiry sweep for this instance's sessions, aborted when the
    /// instance is dropped (reload / update / delete). Started by
    /// `commit_background_tasks`, never by the constructor: config validation
    /// constructs and drops instances, so construction must not spawn (issue
    /// #6616). Stays empty outside a Tokio runtime and for transparent or
    /// disabled instances.
    session_reaper: OnceLock<McpSessionReaperGuard>,
    /// Catalog parts of each OpenAPI bridge server's tools, by server id,
    /// built once at load and shared by every session's catalog.
    bridge_tools: HashMap<String, Arc<[ToolDefinitionParts]>>,
    /// The configured `FERRUM_REAL_IP_HEADER`, lower-cased, reserved for
    /// bridged calls.
    real_ip_header: Option<String>,
}

impl McpGateway {
    pub fn new(config: &Value, http_client: PluginHttpClient) -> Result<Self, String> {
        let object = config
            .as_object()
            .ok_or_else(|| "mcp_gateway: `config` must be an object".to_string())?;
        reject_unknown_mcp_keys(object, "config", MCP_CONFIG_KEYS)?;

        let enabled = optional_bool(object, "enabled")?.unwrap_or(true);
        let mode = McpGatewayMode::parse(
            optional_string(object, "mode")?
                .ok_or_else(|| "mcp_gateway: `mode` is required".to_string())?,
        )?;

        let endpoint = optional_object(object, "endpoint")?;
        if let Some(endpoint) = endpoint {
            reject_unknown_mcp_keys(endpoint, "config.endpoint", MCP_ENDPOINT_KEYS)?;
        }
        let endpoint_path = optional_string_from_object(endpoint, "path")?
            .ok_or_else(|| "mcp_gateway: `endpoint.path` is required".to_string())?;
        validate_path(&endpoint_path, "endpoint.path")?;
        // The endpoint reserves its whole slash-delimited subtree, so a root
        // endpoint would reserve the entire origin and 404 every other handler
        // on the proxy. Refuse it at admission rather than discovering it as a
        // total outage on the first request after a reload.
        if endpoint_path == "/" {
            return Err(
                "mcp_gateway: `endpoint.path` must not be `/`: an MCP endpoint reserves its whole path subtree, so a root endpoint would refuse every other request on this proxy; use a sub-path such as `/mcp`"
                    .to_string(),
            );
        }

        let supported_protocol_versions =
            optional_string_vec_from_object(endpoint, "protocol_versions")?
                .unwrap_or_else(|| vec![DEFAULT_PROTOCOL_VERSION.to_string()]);
        if supported_protocol_versions.is_empty() {
            return Err("mcp_gateway: `endpoint.protocol_versions` must not be empty".to_string());
        }
        if supported_protocol_versions
            .iter()
            .any(|version| version.trim().is_empty())
        {
            return Err(
                "mcp_gateway: `endpoint.protocol_versions` entries must not be empty".to_string(),
            );
        }
        // `2025-03-26` is admitted: JSON-RPC batches are handled by the gateway
        // with explicit item/byte/nesting limits (see validation.max_batch_*).

        let discovery = parse_discovery(object)?;
        let sessions = parse_sessions(object)?;
        let capabilities = parse_capabilities(object)?;
        let policy = parse_policy(object)?;
        let validation = parse_validation(object)?;
        let observability = parse_observability(object)?;
        if mode == McpGatewayMode::TransparentProxy && validation.validate_tool_results {
            return Err(
                "mcp_gateway: `validation.validate_tool_results` requires mode `aggregate_router` because `transparent_proxy` has no mediated tool catalog"
                    .to_string(),
            );
        }
        if mode == McpGatewayMode::TransparentProxy {
            // Presence matters: even an explicit default must not promise a
            // catalog policy that this mode cannot enforce.
            for (section, fields) in [
                (
                    "policy",
                    &[
                        "default_action",
                        "default_prompt_action",
                        "default_resource_action",
                        "tools",
                        "prompts",
                        "resources",
                        "hide_denied_tools",
                    ][..],
                ),
                (
                    "discovery",
                    &[
                        "aggregate_prompts",
                        "aggregate_resources",
                        "aggregate_tools",
                        "cache_ttl_seconds",
                        "namespace_separator",
                        "on_new_tool",
                        "on_schema_change",
                    ][..],
                ),
            ] {
                if let Some(config) = optional_object(object, section)? {
                    for field in fields {
                        if config.contains_key(*field) {
                            return Err(format!(
                                "mcp_gateway: `{section}.{field}` requires mode `aggregate_router` because `transparent_proxy` has no mediated tool catalog"
                            ));
                        }
                    }
                }
            }
        }
        let servers = parse_servers(object, sessions.initialize_upstreams, mode)?;
        if servers.is_empty() {
            return Err("mcp_gateway: `servers` must not be empty".to_string());
        }
        // The session headers are gateway-mediated on every upstream request,
        // so a configured header may not set either of them.
        for server in servers.values() {
            if server.headers.names().any(|name| {
                bridge_header_names_match(name, &sessions.downstream_session_header)
                    || bridge_header_names_match(name, &sessions.upstream_session_header)
            }) {
                return Err(format!(
                    "mcp_gateway: server {:?} `headers` may not set an MCP session header (`sessions.downstream_session_header` / `sessions.upstream_session_header`)",
                    server.server_id
                ));
            }
        }
        // Screen each upstream's literal-IP URL against the egress policy at
        // config-load: these are dialed through the shared client, but reqwest
        // skips the DnsCacheResolver for IP literals, so an operator/file/CP
        // write naming e.g. `http://169.254.169.254/...` must be rejected here.
        for server in servers.values() {
            if let Some((upstream_url, _)) = server.upstream()
                && let Ok(parsed) = url::Url::parse(upstream_url)
            {
                crate::plugins::utils::log_helpers::screen_url_host_egress(
                    "mcp_gateway",
                    "servers.*.upstream_url",
                    &parsed,
                    http_client.backend_allow_ips(),
                )?;
            }
        }
        // The configured client-attribution header is reserved for bridged
        // calls like the static reserved set: a tool argument may never set
        // it, and a bridged call never forwards the client's copy.
        let real_ip_header = http_client.real_ip_header().map(str::to_ascii_lowercase);
        validate_bridge_servers(
            mode,
            &endpoint_path,
            &servers,
            &sessions,
            &validation,
            real_ip_header.as_deref(),
        )?;
        let bridge_tools = build_bridge_tool_parts(
            &servers,
            &discovery.namespace_separator,
            validation.validate_tool_results,
        );
        let mut enabled_server_ids: Vec<String> = servers
            .values()
            .filter(|server| server.enabled)
            .map(|server| server.server_id.clone())
            .collect();
        enabled_server_ids.sort();
        if enabled_server_ids.is_empty() {
            return Err("mcp_gateway: at least one server must be enabled".to_string());
        }
        if mode == McpGatewayMode::AggregateRouter {
            validate_grant_keys(&policy, &servers, &discovery.namespace_separator)?;
        }
        if mode == McpGatewayMode::TransparentProxy && enabled_server_ids.len() != 1 {
            return Err(
                "mcp_gateway: `transparent_proxy` mode requires exactly one enabled server"
                    .to_string(),
            );
        }
        if mode == McpGatewayMode::AggregateRouter
            && !servers.values().any(|server| {
                server.enabled
                    && (server.expose_tools || server.expose_resources || server.expose_prompts)
            })
        {
            return Err(
                "mcp_gateway: `aggregate_router` mode requires at least one enabled exposed item"
                    .to_string(),
            );
        }
        if mode == McpGatewayMode::AggregateRouter && !capabilities.passthrough_unknown_methods {
            // These capabilities have no dedicated dispatch in V1. Advertising them
            // in the synthetic initialize response would make compliant clients call
            // methods (completion/complete, logging/setLevel, tasks/*) that the
            // dispatcher answers with -32601. Require passthrough so they are at
            // least routed to the primary upstream until they are implemented.
            for (advertised, capability) in [
                (capabilities.advertise_completions, "advertise_completions"),
                (capabilities.advertise_logging, "advertise_logging"),
                (capabilities.advertise_tasks, "advertise_tasks"),
            ] {
                if advertised {
                    return Err(format!(
                        "mcp_gateway: `capabilities.{capability}` requires `capabilities.passthrough_unknown_methods=true` in `aggregate_router` mode until that method is routed or implemented"
                    ));
                }
            }
        }

        // The primary server receives passthrough methods and transparent
        // traffic, both of which are MCP JSON-RPC that only an upstream MCP
        // server can answer; an OpenAPI bridge server is never primary.
        let primary_server_id = enabled_server_ids
            .iter()
            .find(|server_id| {
                servers
                    .get(server_id.as_str())
                    .is_some_and(|server| server.upstream().is_some())
            })
            .cloned()
            .unwrap_or_default();
        if capabilities.passthrough_unknown_methods && primary_server_id.is_empty() {
            return Err(
                "mcp_gateway: `capabilities.passthrough_unknown_methods` requires an enabled `servers.*.upstream_url` MCP server; OpenAPI bridge servers cannot answer passthrough MCP methods"
                    .to_string(),
            );
        }

        // session_store is read/touched on every aggregate request and written on
        // initialize/eviction, so size its shards per the hot-path DashMap invariant
        // (honors FERRUM_POOL_SHARD_AMOUNT via the shared http client).
        let session_shard_amount = http_client.pool_shard_amount();

        // Build the broker before the struct literal moves `sessions`: it is
        // sized from the same session cap so broker cardinality can never
        // exceed the MCP session store it mirrors.
        let sse_broker = Arc::new(AggregateSseBroker::new(
            sessions.sse_bounds.clone(),
            sessions.max_sessions,
            session_shard_amount,
        ));

        // No static replay-provenance digest is computed here on purpose. The
        // public-URI mapping this plugin writes into response bodies comes from
        // the live per-session `McpCatalog`, not from `config`; see
        // `response_presentation_policy`.
        let mut session_header_names =
            vec![sessions.downstream_session_header.to_ascii_lowercase()];
        let upstream_session_header = sessions.upstream_session_header.to_ascii_lowercase();
        if !session_header_names.contains(&upstream_session_header) {
            session_header_names.push(upstream_session_header);
        }
        session_header_names.retain(|name| !name.is_empty());
        // Configured upstream headers usually carry a service credential, so
        // they join the same credential-header registry (redaction, secondary
        // egress withholding). A routed call also strips a client-supplied copy
        // of any of them before the configured value is installed.
        for server in servers.values() {
            for name in server.headers.names() {
                if !session_header_names.iter().any(|known| known == name) {
                    session_header_names.push(name.to_string());
                }
            }
        }
        let max_tool_schema_baselines = servers
            .len()
            .saturating_mul(validation.max_catalog_items_per_list)
            .max(1);

        let session_store: Arc<DashMap<String, DownstreamMcpSession>> =
            Arc::new(DashMap::with_shard_amount(session_shard_amount));
        let session_catalogs_by_hash: Arc<DashMap<String, Arc<RwLock<McpCatalog>>>> =
            Arc::new(DashMap::with_shard_amount(session_shard_amount));
        Ok(Self {
            instance_id: MCP_GATEWAY_INSTANCE_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            enabled,
            mode,
            endpoint_path,
            supported_protocol_versions,
            discovery,
            sessions,
            session_header_names,
            capabilities,
            servers,
            primary_server_id,
            session_admission_lock: Arc::new(Mutex::new(())),
            session_store,
            session_index: Arc::default(),
            #[cfg(feature = "test-support")]
            session_admission_visits: AtomicU64::new(0),
            session_catalogs_by_hash,
            sse_broker,
            policy,
            validation,
            observability,
            http_client,
            tool_schema_baselines: DashMap::with_shard_amount(session_shard_amount),
            max_tool_schema_baselines,
            session_reaper: OnceLock::new(),
            bridge_tools,
            real_ip_header,
        })
    }

    fn matches_endpoint(&self, ctx: &RequestContext) -> bool {
        // Authorization plugins evaluate `ctx.path` before MCP dispatch. Keep
        // admission exact so routing can never reinterpret an authorized path
        // as a different MCP endpoint.
        ctx.path == self.endpoint_path
    }

    fn within_endpoint_scope(&self, ctx: &RequestContext) -> bool {
        let scope = self.endpoint_path.trim_end_matches('/');
        // Case variants and encoded suffixes are reserved only for rejection,
        // never for endpoint matching. The HTTP frontend already refuses
        // encoded separators; keep direct plugin dispatch fail-closed too.
        endpoint_scope_reserves(scope, &ctx.path)
    }

    /// Claim this request for this instance. Called once, from the same
    /// `before_proxy` guard that decides this instance serves the request.
    fn claim_request(&self, ctx: &mut RequestContext) {
        ctx.mcp_owner_instance = Some(self.instance_id);
    }

    /// Whether this instance admitted this request and may therefore act on it
    /// in the response phases.
    ///
    /// Every configured `mcp_gateway` instance is invoked on every response
    /// phase, so without this an instance scoped to `/a` would consume the
    /// private claims staged by the instance scoped to `/b` and enforce its own
    /// `validation.max_upstream_response_bytes` against them — and a sibling
    /// whose inner `config.enabled` is `false` would do so while configured off.
    fn owns_request(&self, ctx: &RequestContext) -> bool {
        self.enabled && ctx.mcp_owner_instance == Some(self.instance_id)
    }

    /// Whether a request body may be read as JSON.
    ///
    /// Media types and subtypes are case-insensitive (RFC 9110 8.3.1), so this
    /// shares the one classifier the response side already uses rather than
    /// keeping a second, stricter copy: `application/vnd.audit+JSON` names the
    /// same media type as `application/vnd.audit+json` and must be admitted
    /// identically. A request with no `Content-Type` at all is still admitted.
    /// A `charset` other than UTF-8 is refused (see
    /// [`mcp_request_content_type_is_json`]).
    fn content_type_is_json(headers: &HashMap<String, String>) -> bool {
        header_value(headers, "content-type").is_none_or(mcp_request_content_type_is_json)
    }

    /// Whether the raw request body is shaped like a JSON-RPC batch, decided
    /// from the first non-whitespace byte only. Used to apply
    /// `validation.max_batch_bytes` before any JSON parsing, so an oversized
    /// batch never funds a full `serde_json::Value` allocation. JSON permits
    /// only these four whitespace bytes before a value.
    fn body_is_jsonrpc_batch_shaped(body: &[u8]) -> bool {
        body.iter()
            .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
            .is_some_and(|byte| *byte == b'[')
    }

    fn request_body<'a>(&self, ctx: &'a RequestContext) -> Option<&'a [u8]> {
        ctx.request_body_bytes
            .as_ref()
            .map(|body| body.as_ref())
            .or_else(|| ctx.metadata.get("request_body").map(|body| body.as_bytes()))
    }

    fn emit_base_metadata(&self, ctx: &mut RequestContext) {
        if !self.observability.emit_metadata {
            return;
        }
        ctx.metadata
            .insert("mcp.enabled".to_string(), "true".to_string());
        ctx.metadata
            .insert("mcp.mode".to_string(), self.mode.as_str().to_string());
        ctx.metadata
            .entry("mcp.route_decision".to_string())
            .or_insert_with(|| "not_applicable".to_string());
        ctx.metadata
            .entry("mcp.policy_decision".to_string())
            .or_insert_with(|| "not_applicable".to_string());
        ctx.metadata
            .entry("mcp.schema_validation".to_string())
            .or_insert_with(|| "skipped".to_string());
    }

    /// Emit the degraded (server, family) pairs a catalog is serving stale as
    /// bounded `mcp.catalog_degraded` metadata (sorted `server:family` pairs).
    /// Server ids are operator config, never upstream URLs or credentials.
    fn emit_catalog_degraded_metadata(&self, ctx: &mut RequestContext, catalog: &McpCatalog) {
        if !self.observability.emit_metadata || catalog.degraded.is_empty() {
            return;
        }
        let mut degraded = String::new();
        for (server_id, family) in &catalog.degraded {
            if !degraded.is_empty() {
                degraded.push(',');
            }
            degraded.push_str(server_id);
            degraded.push(':');
            degraded.push_str(family);
        }
        ctx.metadata
            .insert("mcp.catalog_degraded".to_string(), degraded);
    }

    fn emit_envelope_metadata(&self, ctx: &mut RequestContext, envelope: &McpEnvelope) {
        if !self.observability.emit_metadata {
            return;
        }
        ctx.metadata.insert(
            "mcp.message.kind".to_string(),
            envelope.message_kind.as_str().to_string(),
        );
        ctx.metadata
            .insert("mcp.jsonrpc".to_string(), envelope.jsonrpc.clone());
        if let Some(method) = envelope.method.as_deref() {
            ctx.metadata.insert(
                "mcp.method".to_string(),
                bounded_metadata_identifier(method),
            );
        }
    }

    fn mark_protocol_version(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        envelope: Option<&McpEnvelope>,
    ) -> Option<String> {
        let version = header_value(headers, "mcp-protocol-version")
            .map(ToOwned::to_owned)
            .or_else(|| {
                envelope.and_then(|env| {
                    env.params
                        .as_ref()
                        .and_then(|params| params.get("protocolVersion"))
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
            });
        if self.observability.emit_metadata
            && let Some(version) = version.as_deref()
        {
            ctx.metadata.insert(
                "mcp.protocol_version".to_string(),
                bounded_metadata_identifier(version),
            );
        }
        version
    }

    /// Post-initialize `MCP-Protocol-Version` gate.
    ///
    /// Shared by singleton dispatch and both batch paths so a JSON-RPC batch
    /// can never forward (or execute) a protocol version that the equivalent
    /// singleton request rejects. `initialize` is exempt because it negotiates
    /// the version rather than asserting one.
    fn unsupported_protocol_version_response(
        &self,
        ctx: &mut RequestContext,
        envelope: &McpEnvelope,
        protocol_version: Option<&str>,
    ) -> Option<PluginResult> {
        if envelope.method.as_deref() == Some("initialize") {
            return None;
        }
        let version = protocol_version?;
        if self
            .supported_protocol_versions
            .iter()
            .any(|supported| supported.as_str() == version)
        {
            return None;
        }
        self.note_route_decision(ctx, "deny");
        Some(json_response(
            400,
            json!({
                "jsonrpc": "2.0",
                "id": envelope.id.clone().unwrap_or(Value::Null),
                "error": {
                    "code": -32600,
                    "message": "Unsupported MCP protocol version"
                }
            }),
            None,
        ))
    }

    fn downstream_session_id_from_headers(
        &self,
        headers: &HashMap<String, String>,
    ) -> Option<String> {
        header_value(headers, &self.sessions.downstream_session_header).map(ToOwned::to_owned)
    }

    fn upstream_session_id(&self, downstream_id: &str, server_id: &str) -> Option<String> {
        self.session_store.get(downstream_id).and_then(|session| {
            session
                .upstream_sessions
                .get(server_id)
                .and_then(|upstream| upstream.upstream_session_id.clone())
        })
    }

    fn set_route_to_server(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        server: &McpServerConfig,
        downstream_session_id: Option<&str>,
    ) {
        // Only an MCP upstream is ever routed to directly. Config admission
        // keeps OpenAPI bridge servers out of every caller (they expose tools
        // only, are never the primary server, and are refused in transparent
        // mode); a bridge `tools/call` takes `route_bridge_tool_call` instead.
        let Some((_, target)) = server.upstream() else {
            return;
        };
        ctx.route_override_backend_scheme = Some(target.scheme);
        ctx.route_override_backend_host = Some(target.host.clone());
        ctx.route_override_backend_port = Some(target.port);
        ctx.route_override_resolved_tls = Some(Arc::clone(&DEFAULT_UPSTREAM_TLS));
        ctx.route_override_path = Some(target.path.clone());
        ctx.route_override_path_is_absolute = true;
        ctx.route_override_authority = Some(target.authority.clone());
        headers.insert("host".to_string(), target.authority.clone());
        if self.mode == McpGatewayMode::AggregateRouter && !server.forward_client_credentials {
            // The CLIENT chose this upstream by naming a tool, prompt, or
            // resource, so its credentials for Ferrum (or for another upstream)
            // must not follow it there (MCP "token passthrough"). Strip the
            // standard client credential headers and every name in the route's
            // credential-header registry; a deployment that deliberately
            // propagates end-user tokens to a same-trust upstream opts in per
            // server. Configured `servers.*.headers` are installed below either
            // way.
            strip_client_credential_headers(ctx, headers);
        }
        server.headers.apply_to_map(headers);
        if self.mode == McpGatewayMode::AggregateRouter {
            // Session headers and the protocol version are gateway-owned in aggregate
            // mode. Strip any client-supplied session value — the synthetic downstream
            // id and any forged upstream id (including a differently-cased header
            // key) — before re-adding only the gateway's mediated upstream session id.
            // This stops passthrough / stateless upstreams (no mediated upstream
            // session id) from binding to or rejecting a client-injected session.
            // Transparent mode passes the client's session header straight through to
            // its single upstream.
            remove_header(headers, &self.sessions.downstream_session_header);
            remove_header(headers, &self.sessions.upstream_session_header);
            if let Some(downstream_id) = downstream_session_id {
                // Forward the version the upstream session negotiated, which can
                // differ from the downstream-negotiated version when both are
                // supported. Sending the client's version could be rejected by an
                // upstream that initialized to a different one.
                remove_header(headers, "mcp-protocol-version");
                headers.insert(
                    "mcp-protocol-version".to_string(),
                    self.protocol_version_for_upstream(downstream_id, &server.server_id),
                );
                if let Some(upstream_id) =
                    self.upstream_session_id(downstream_id, &server.server_id)
                {
                    headers.insert(
                        self.sessions.upstream_session_header.to_ascii_lowercase(),
                        upstream_id,
                    );
                }
            }
        }
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.server_id".to_string(), server.server_id.clone());
            ctx.metadata
                .insert("mcp.route_decision".to_string(), "forward".to_string());
        }
    }

    /// Pin what this instance admitted for a request it is about to route
    /// upstream, for the final request-body re-check. Must run after
    /// `set_route_to_server`, so the recorded destination and upstream session
    /// are the ones the gateway selected.
    fn record_admission(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        envelope: &McpEnvelope,
        server_id: &str,
        target: Option<McpAdmittedTarget>,
    ) {
        let destination = McpAdmittedDestination::capture(ctx);
        let response_id = match envelope.message_kind {
            McpMessageKind::Response | McpMessageKind::ErrorResponse => envelope.id.clone(),
            McpMessageKind::Request | McpMessageKind::Notification => None,
        };
        let upstream_session = header_value(headers, &self.sessions.upstream_session_header);
        ctx.mcp_admission = Some(Arc::new(McpAdmissionRecord {
            owner: self.instance_id,
            message_kind: envelope.message_kind,
            method: envelope.method.clone(),
            response_id,
            server_id: server_id.to_string(),
            destination,
            upstream_session: upstream_session.map(ToOwned::to_owned),
            upstream_session_drift: AtomicBool::new(false),
            target,
            bridge: None,
            isolate_client_credentials: self
                .servers
                .get(server_id)
                .is_none_or(|server| !server.forward_client_credentials),
        }));
    }

    /// Route an admitted OpenAPI bridge `tools/call` to this proxy's own
    /// backend.
    ///
    /// Runs after the shared catalog lookup, policy, per-consumer grant, and
    /// `inputSchema` validation in [`Self::route_tool_call`], so a generated
    /// tool is admitted by exactly the decisions an upstream MCP tool is. The
    /// call then becomes the operation's HTTP request through ordinary backend
    /// dispatch: only the backend method, path, query, headers, and body are
    /// replaced. The destination host, scheme, port, TLS, and upstream stay
    /// the proxy's own, so retries, the circuit breaker, and observability
    /// apply unchanged, and no tool argument can select where the call goes.
    fn route_bridge_tool_call(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        envelope: &McpEnvelope,
        entry: &ToolCatalogEntry,
        bridge: &Arc<McpOpenApiBridge>,
        grant: Option<McpToolGrant>,
    ) -> PluginResult {
        let Some(operation) = bridge.operation(&entry.upstream_name) else {
            return json_rpc_error(
                envelope.id.clone(),
                -32002,
                "Unknown OpenAPI bridge operation",
                None,
            );
        };
        if self.observability.emit_metadata {
            ctx.metadata.insert(
                "mcp.bridge.operation".to_string(),
                operation.label().to_string(),
            );
        }
        // The route's `allowed_methods` was already applied to the bridged
        // method in `route_tool_call`, ahead of argument validation.
        let arguments = envelope
            .params
            .as_ref()
            .and_then(|params| params.get("arguments"));
        let request =
            match operation.build_request(arguments, bridge.max_request_body_bytes(), |name| {
                self.bridge_header_reserved_for_deployment(ctx, name)
            }) {
                Ok(request) => request,
                Err(error) => {
                    if self.observability.emit_metadata {
                        ctx.metadata
                            .insert("mcp.route_decision".to_string(), "deny".to_string());
                    }
                    return json_rpc_error(envelope.id.clone(), -32602, error.message(), None);
                }
            };
        // Admission already refuses an operation template that can spell a
        // path inside the endpoint scope; re-check the substituted path so a
        // bridged call can never reach a backend path that a direct client of
        // this route is refused (defense in depth, #7406).
        if endpoint_scope_reserves(
            self.endpoint_path.trim_end_matches('/'),
            &request.public_path,
        ) {
            if self.observability.emit_metadata {
                ctx.metadata
                    .insert("mcp.route_decision".to_string(), "deny".to_string());
            }
            return json_rpc_error(
                envelope.id.clone(),
                -32602,
                "OpenAPI bridge path arguments resolve inside the MCP endpoint scope",
                None,
            );
        }
        let Some(backend_path) = bridge_backend_path(ctx, &request.public_path) else {
            if self.observability.emit_metadata {
                ctx.metadata
                    .insert("mcp.route_decision".to_string(), "deny".to_string());
            }
            return json_rpc_error(
                envelope.id.clone(),
                -32603,
                "OpenAPI bridge operation path is outside this proxy's route",
                None,
            );
        };
        let envelope_digest = self.request_body(ctx).map_or([0u8; 32], Sha256::digest);

        // Destination: the proxy's own backend. Only the request path is
        // replaced, relative to the backend base path exactly as a direct
        // request to the operation's public path would be dispatched.
        ctx.route_override_path = Some(backend_path.clone());
        ctx.route_override_path_is_absolute = false;
        ctx.backend_method_override = Some(request.method.as_str());
        ctx.publish_transformed_query(request.query.clone(), request.query_params);

        // Client headers: an allowlist. The MCP request is a JSON-RPC
        // exchange with the gateway, so its credentials, cookies, MCP
        // transport fields, conditional and range fields, method and URL
        // override families, and application headers describe nothing about
        // the REST call and never reach the backend. `host` stays for the
        // proxy's own host handling; the gateway re-adds its forwarding,
        // identity, and correlation headers at dispatch, and a later
        // `request_transformer` can still add backend headers.
        headers.retain(|name, _| {
            name.eq_ignore_ascii_case("host")
                || (bridge.forwards_client_header(name)
                    && !self.bridge_header_reserved_for_deployment(ctx, name))
                || ctx.is_correlation_header(name)
        });
        for (name, value) in &request.headers {
            remove_header(headers, name);
            headers.insert(name.clone(), value.clone());
        }
        // JSON preferred, anything accepted, identity-encoded so the response
        // can be converted into a tool result without decoding.
        headers.insert(
            "accept".to_string(),
            "application/json, */*;q=0.8".to_string(),
        );
        headers.insert("accept-encoding".to_string(), "identity".to_string());
        if request.body.is_some() {
            headers.insert("content-type".to_string(), "application/json".to_string());
        }
        // Declare the bridged body's exact length (zero for a bodyless call),
        // so every dispatch ladder carries the request through the final
        // request-body phase, where the bridged call is re-checked. The wire
        // framing is still recomputed from the final body at dispatch.
        let body_len = request.body.as_ref().map_or(0, Vec::len);
        headers.insert("content-length".to_string(), body_len.to_string());
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.server_id".to_string(), entry.server_id.clone());
            ctx.metadata
                .insert("mcp.route_decision".to_string(), "forward".to_string());
        }
        let input_validator = self
            .validation
            .validate_tool_arguments
            .then(|| Arc::clone(&entry.input_validator));
        let claim = Arc::new(McpBridgeClaim {
            owner: self.instance_id,
            method: request.method,
            public_path: request.public_path,
            backend_path,
            query: request.query,
            headers: request.headers,
            body: request.body.unwrap_or_default(),
            limits: bridge.limits(),
            envelope_digest,
            transformed: OnceLock::new(),
            rebuild: BridgeRebuildContext {
                bridge: Arc::clone(bridge),
                operation: entry.upstream_name.clone(),
                public_tool_name: entry.public_name.clone(),
                request_id: envelope.id.clone(),
                input_validator,
            },
        });
        ctx.mcp_bridge = Some(McpBridgeState::new(Arc::clone(&claim)));
        self.record_bridge_admission(
            ctx,
            envelope,
            &entry.server_id,
            &entry.upstream_name,
            grant,
            claim,
        );
        PluginResult::Continue
    }

    /// Whether this deployment reserves request header `name` for bridged
    /// calls on top of the static reserved set: the MCP session headers, the
    /// configured `FERRUM_REAL_IP_HEADER`, and the request's
    /// `correlation_id` headers. A tool argument may never set one, and a
    /// client's copy is never forwarded under an operator opt-in.
    fn bridge_header_reserved_for_deployment(&self, ctx: &RequestContext, name: &str) -> bool {
        bridge_header_names_match(name, &self.sessions.downstream_session_header)
            || bridge_header_names_match(name, &self.sessions.upstream_session_header)
            || self
                .real_ip_header
                .as_deref()
                .is_some_and(|header| bridge_header_names_match(name, header))
            || ctx.is_correlation_header(name)
    }

    /// The backend method an OpenAPI bridge tool dispatches, or `None` for a
    /// tool an upstream MCP server serves.
    fn bridge_operation_method(&self, entry: &ToolCatalogEntry) -> Option<&'static str> {
        self.servers
            .get(&entry.server_id)?
            .bridge()?
            .operation(&entry.upstream_name)
            .map(|operation| operation.method().as_str())
    }

    /// Whether the matched route's `allowed_methods` admits the method `entry`
    /// dispatches. Always true for an upstream MCP tool: its call is the
    /// client's own `POST`, which the proxy's method filter already admitted.
    fn bridge_tool_allowed_on_route(&self, ctx: &RequestContext, entry: &ToolCatalogEntry) -> bool {
        self.bridge_operation_method(entry)
            .is_none_or(|method| bridge_method_allowed_on_route(ctx, method))
    }

    /// Pin what this instance admitted for a bridged `tools/call`, for the
    /// final request-body re-check. Must run after the bridge set its
    /// backend path, method, and query.
    fn record_bridge_admission(
        &self,
        ctx: &mut RequestContext,
        envelope: &McpEnvelope,
        server_id: &str,
        upstream_name: &str,
        grant: Option<McpToolGrant>,
        claim: Arc<McpBridgeClaim>,
    ) {
        let destination = McpAdmittedDestination::capture(ctx);
        ctx.mcp_admission = Some(Arc::new(McpAdmissionRecord {
            owner: self.instance_id,
            message_kind: envelope.message_kind,
            method: envelope.method.clone(),
            response_id: None,
            server_id: server_id.to_string(),
            destination,
            upstream_session: None,
            upstream_session_drift: AtomicBool::new(false),
            target: Some(
                McpAdmittedTarget::without_arguments("name", upstream_name).with_grant(grant),
            ),
            bridge: Some(claim),
            isolate_client_credentials: false,
        }));
    }

    /// Why the final backend-visible REST request of a bridged call no longer
    /// matches what the bridge built, or `None` when it still does. The body
    /// is compared byte for byte against the body built from the admitted
    /// arguments (or rebuilt from a transformed envelope),
    /// so any later change is a change to the admitted operation.
    fn final_bridge_violation(
        ctx: &RequestContext,
        claim: &McpBridgeClaim,
        body: &[u8],
    ) -> Option<&'static str> {
        if ctx.backend_method_override != Some(claim.method.as_str()) {
            return Some("method_changed");
        }
        if ctx.route_override_path.as_deref() != Some(claim.backend_path.as_str()) {
            return Some("destination_changed");
        }
        if ctx.outbound_query_string() != Some(claim.query.as_str()) {
            return Some("query_changed");
        }
        match claim.expected_body() {
            Ok(expected) if body == expected => None,
            Ok(_) => Some("body_changed"),
            Err(reason) => Some(reason),
        }
    }

    /// The REST body of a bridged call once earlier request-body transforms
    /// ran over its JSON-RPC envelope.
    ///
    /// An unchanged envelope keeps the admitted body. A changed one (a custom
    /// plugin's transform, say) is parsed again, must still be the
    /// admitted `tools/call` of the admitted tool and id, has its arguments
    /// validated again if an `inputSchema` validator is pinned
    /// (`validate_tool_arguments`), and is rebuilt into a REST call that may
    /// differ from the admitted one only in its JSON body. Anything else
    /// latches a refusal the final request-body hook answers with `-32014`, so
    /// a change to the called tool or its arguments is never silently discarded
    /// and never changes the request line or headers after routing.
    fn bridge_transformed_body(
        &self,
        ctx: &RequestContext,
        claim: &McpBridgeClaim,
        envelope: &[u8],
    ) -> Vec<u8> {
        if claim.transformed.get().is_none() && Sha256::digest(envelope) != claim.envelope_digest {
            let outcome = match self.rebuild_bridge_body(ctx, claim, envelope) {
                Ok(body) => BridgeTransformOutcome::Rebuilt(body),
                Err(reason) => BridgeTransformOutcome::Refused(reason),
            };
            let _ = claim.transformed.set(outcome);
        }
        match claim.expected_body() {
            Ok(body) => body.to_vec(),
            // The request is refused in the final request-body hook; until
            // then the backend-bound body stays the admitted one.
            Err(_) => claim.body.clone(),
        }
    }

    /// Rebuild a bridged call's REST body from a transformed envelope, or the
    /// fixed reason the envelope no longer describes the admitted call.
    fn rebuild_bridge_body(
        &self,
        ctx: &RequestContext,
        claim: &McpBridgeClaim,
        envelope: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if crate::util::json_dup_keys::slice_ambiguity(envelope).is_some() {
            return Err("ambiguous_body");
        }
        let value: Value = serde_json::from_slice(envelope).map_err(|_| "invalid_body")?;
        let parsed = parse_mcp_envelope_value(&value, None).map_err(|_| "invalid_body")?;
        let rebuild = &claim.rebuild;
        if parsed.message_kind != McpMessageKind::Request
            || parsed.method.as_deref() != Some("tools/call")
        {
            return Err("method_changed");
        }
        if parsed.id != rebuild.request_id {
            return Err("request_id_changed");
        }
        let params = parsed.params.as_ref();
        let name = params.and_then(|params| params.get("name"));
        if name.and_then(Value::as_str) != Some(rebuild.public_tool_name.as_str()) {
            return Err("target_changed");
        }
        let arguments = params.and_then(|params| params.get("arguments"));
        if let Some(validator) = rebuild.input_validator.as_deref() {
            let empty = json!({});
            if validate_json_schema(validator, arguments.unwrap_or(&empty)).is_err() {
                return Err("arguments_invalid");
            }
        }
        let operation = rebuild
            .bridge
            .operation(&rebuild.operation)
            .ok_or("target_changed")?;
        let request = operation
            .build_request(arguments, rebuild.bridge.max_request_body_bytes(), |name| {
                self.bridge_header_reserved_for_deployment(ctx, name)
            })
            .map_err(|_| "arguments_invalid")?;
        let same_request_line = request.method == claim.method
            && request.public_path == claim.public_path
            && request.query == claim.query;
        if !same_request_line || request.headers != claim.headers {
            return Err("request_changed");
        }
        // A body appearing or disappearing changes the admitted framing.
        match request.body {
            Some(body) if !claim.body.is_empty() => Ok(body),
            None if claim.body.is_empty() => Ok(Vec::new()),
            _ => Err("request_changed"),
        }
    }

    /// Record the backend response of a bridged call and relabel the
    /// client-visible representation as the JSON-RPC result the normalize
    /// phase will build. A response decidable from its head alone (no body
    /// allowed, partial, coded, streamed, or declared past the response
    /// bound) is answered here as a gateway-authored tool result.
    fn bridge_after_proxy(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        let Some(limits) = ctx.mcp_bridge.as_ref().map(|state| state.claim.limits) else {
            return PluginResult::Continue;
        };
        let (gateway_error, origin) =
            bridge_response_provenance(ctx, response_status, response_headers);
        // Recorded whatever `observability.emit_metadata` says: the client
        // sees HTTP 200 for every bridged call, so this is the only place the
        // backend status and failure class survive for logs and sinks.
        ctx.metadata.insert(
            "mcp.bridge.upstream_status".to_string(),
            response_status.to_string(),
        );
        if let Some(class) = gateway_error {
            ctx.metadata
                .insert("mcp.bridge.gateway_error".to_string(), class.to_string());
        }
        let head_only = head_only_result(
            response_status,
            response_headers,
            limits,
            gateway_error,
            origin,
        );
        if let Some(result) = head_only {
            return self.bridge_terminal(ctx, &result);
        }
        let content_type = header_value(response_headers, "content-type").map(ToOwned::to_owned);
        if let Some(state) = ctx.mcp_bridge.as_mut() {
            state.response = Some(BridgeObservedResponse {
                status: response_status,
                content_type,
                gateway_error,
            });
        }
        // Every later header-time decision (buffering, response policy scope)
        // must see the representation the client will receive, not the
        // backend's.
        remove_header(response_headers, "content-type");
        response_headers.insert("content-type".to_string(), "application/json".to_string());
        for header in MCP_REWRITTEN_RESPONSE_VALIDATORS
            .iter()
            .chain(BRIDGE_DISCARDED_RESPONSE_HEADERS.iter())
        {
            remove_header(response_headers, header);
        }
        PluginResult::Continue
    }

    /// A gateway-authored tool result for a bridged call, correlated to the
    /// admitted JSON-RPC id and answered with HTTP 200.
    fn bridge_terminal(&self, ctx: &mut RequestContext, result: &Value) -> PluginResult {
        if let Some(state) = ctx.mcp_bridge.as_mut() {
            state.converted = true;
        }
        let reply = json_response(
            200,
            json!({"jsonrpc": "2.0", "id": Value::Null, "result": result}),
            None,
        );
        Self::correlate_gateway_terminal(ctx, reply, &[])
    }

    /// Whether this instance committed the request to an OpenAPI bridge call.
    fn owns_bridge_call(&self, ctx: &RequestContext) -> bool {
        self.owns_request(ctx)
            && ctx
                .mcp_bridge
                .as_ref()
                .is_some_and(|state| state.claim.owner == self.instance_id)
    }

    /// Whether this instance's bridged call received a backend response that
    /// was never converted into a tool result.
    fn bridge_response_unconverted(&self, ctx: &RequestContext) -> bool {
        self.owns_bridge_call(ctx)
            && ctx
                .mcp_bridge
                .as_ref()
                .is_some_and(|state| state.response.is_some() && !state.converted)
    }

    /// Whether the final backend-visible headers still carry exactly the
    /// mediated upstream session the gateway selected. Dropping the header
    /// cannot bind the call to another session, so absence is tolerated; a
    /// different value, a second spelling, or a value injected where the
    /// gateway selected none is refused.
    fn upstream_session_intact(
        &self,
        recorded: Option<&str>,
        headers: &HashMap<String, String>,
    ) -> bool {
        let name = self.sessions.upstream_session_header.as_str();
        let mut values = headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str());
        match (values.next(), values.next()) {
            (None, _) => true,
            (Some(value), None) => recorded == Some(value),
            (Some(_), Some(_)) => false,
        }
    }

    fn mark_request_rewrite(
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        rewrite: RequestRewrite<'_>,
    ) {
        ctx.metadata
            .insert(METADATA_REWRITE_KEY.to_string(), "true".to_string());
        ctx.metadata.insert(
            METADATA_REWRITE_METHOD_KEY.to_string(),
            rewrite.method.to_string(),
        );
        ctx.metadata.insert(
            METADATA_REWRITE_PARAM_KEY.to_string(),
            rewrite.param.to_string(),
        );
        ctx.metadata.insert(
            METADATA_REWRITE_PUBLIC_VALUE_KEY.to_string(),
            rewrite.public_value.to_string(),
        );
        ctx.metadata.insert(
            METADATA_REWRITE_UPSTREAM_VALUE_KEY.to_string(),
            rewrite.upstream_value.to_string(),
        );
        // Stage a non-serialized, gateway-authenticated public→upstream tool
        // identity for `ai_tool_governor`'s final-body recheck. Public metadata
        // alone is forgeable by sibling plugins; only this private field may
        // remap policy identity after aggregate routing rewrites `params.name`.
        if rewrite.method == "tools/call" && rewrite.param == "name" {
            ctx.mcp_trusted_tool_name_rewrite = Some((
                rewrite.public_value.to_string(),
                rewrite.upstream_value.to_string(),
            ));
        }
        let inspect_response =
            rewrite.response_resource_rewrite_possible || rewrite.validate_tool_results;
        if !inspect_response {
            return;
        }

        // Routed JSON results must remain identity-encoded so the response
        // transform / result validator can inspect them. A non-compliant
        // upstream that still sends Content-Encoding is handled defensively on
        // the response path.
        remove_header(headers, "accept-encoding");
        ctx.metadata.insert(
            METADATA_RESPONSE_REWRITE_KEY.to_string(),
            "true".to_string(),
        );
        ctx.metadata.insert(
            METADATA_RESPONSE_REWRITE_METHOD_KEY.to_string(),
            rewrite.method.to_string(),
        );
        ctx.metadata.insert(
            METADATA_RESPONSE_REWRITE_SERVER_KEY.to_string(),
            rewrite.server_id.to_string(),
        );
        ctx.metadata.insert(
            METADATA_RESPONSE_REWRITE_SESSION_KEY.to_string(),
            hash_str(rewrite.downstream_session_id),
        );
        ctx.metadata.insert(
            METADATA_RESPONSE_REWRITE_CATALOG_VERSION_KEY.to_string(),
            rewrite.catalog_version.to_string(),
        );
        if rewrite.method == "resources/read" {
            ctx.mcp_response_resource_binding = Some((
                rewrite.upstream_value.to_string(),
                rewrite.public_value.to_string(),
            ));
        }
    }

    fn resource_response_rewrite_possible(&self, server_id: &str) -> bool {
        self.discovery.aggregate_resources
            && self
                .servers
                .get(server_id)
                .is_some_and(|server| server.enabled && server.expose_resources)
    }

    fn response_length_allows_rewrite(&self, response_headers: &HashMap<String, String>) -> bool {
        header_value(response_headers, "content-length")
            .and_then(|value| value.trim().parse::<usize>().ok())
            .is_some_and(|length| length <= self.validation.max_upstream_response_bytes)
    }

    fn response_encoding_allows_rewrite(response_headers: &HashMap<String, String>) -> bool {
        header_value(response_headers, "content-encoding")
            .is_none_or(|encoding| encoding.eq_ignore_ascii_case("identity"))
    }

    fn primary_server(&self) -> Option<&McpServerConfig> {
        self.servers.get(&self.primary_server_id)
    }

    fn session_is_expired(&self, session: &DownstreamMcpSession) -> bool {
        session.last_seen.elapsed() >= self.sessions.session_ttl
    }

    /// Whether the caller may reuse this downstream session.
    ///
    /// A session minted under an authenticated principal is usable only by that
    /// same principal; possession of the session id alone is not sufficient. A
    /// session minted with no principal (a proxy with no authentication plugin)
    /// stays usable only while the request likewise carries no principal, so the
    /// check is a no-op for unauthenticated deployments and fail-closed
    /// otherwise. An unknown session id is left to the liveness check, which
    /// produces the existing error.
    fn downstream_session_principal_matches(
        &self,
        downstream_session_id: &str,
        ctx: &RequestContext,
    ) -> bool {
        match self.session_store.get(downstream_session_id) {
            Some(session) => match session.principal.as_ref() {
                Some(principal) => principal.matches_context(ctx),
                None => !McpSessionPrincipal::context_has_principal(ctx),
            },
            None => true,
        }
    }

    async fn touch_downstream_session(
        &self,
        downstream_session_id: &str,
        ctx: &RequestContext,
    ) -> bool {
        // Session ownership is checked before liveness so a caller presenting
        // someone else's session id can neither extend its idle lifetime nor
        // observe whether it exists: a mismatch is refused with exactly the
        // same "session not found" shape as an unknown id.
        if !self.downstream_session_principal_matches(downstream_session_id, ctx) {
            return false;
        }
        let expired = self
            .session_store
            .get(downstream_session_id)
            .is_some_and(|session| self.session_is_expired(&session));
        if expired {
            self.remove_downstream_session(downstream_session_id, ctx)
                .await;
            return false;
        }
        if let Some(mut session) = self.session_store.get_mut(downstream_session_id) {
            session.last_seen = Instant::now();
            true
        } else {
            false
        }
    }

    fn downstream_session_clone(
        &self,
        downstream_session_id: &str,
    ) -> Option<DownstreamMcpSession> {
        self.session_store
            .get(downstream_session_id)
            .map(|session| session.clone())
    }

    /// The session's catalog and its refresh lock, cloned as two `Arc`s under
    /// the shard guard so callers can await without deep-cloning the session.
    fn session_catalog_locks(&self, downstream_session_id: &str) -> Option<SessionCatalogLocks> {
        self.session_store
            .get(downstream_session_id)
            .map(|session| {
                (
                    Arc::clone(&session.catalog),
                    Arc::clone(&session.catalog_refresh_lock),
                )
            })
    }

    fn catalog_for_session(&self, downstream_session_id: &str) -> Option<Arc<RwLock<McpCatalog>>> {
        // Project the one field under the shard guard instead of deep-cloning
        // the whole session (upstream-session map, client info) per call.
        self.session_store
            .get(downstream_session_id)
            .map(|session| Arc::clone(&session.catalog))
    }

    async fn require_live_downstream_session(
        &self,
        headers: &HashMap<String, String>,
        id: Option<Value>,
        ctx: &RequestContext,
    ) -> Result<String, PluginResult> {
        let Some(session_id) = self.downstream_session_id_from_headers(headers) else {
            // No session header at all: the client never initialized (or dropped
            // the header). Per MCP Streamable HTTP this is HTTP 400, distinct from
            // the 404 that signals a terminated/unknown session and prompts re-init.
            return Err(missing_session_response(id));
        };
        if !self.touch_downstream_session(&session_id, ctx).await {
            return Err(session_not_found_response());
        }
        Ok(session_id)
    }

    async fn create_downstream_session(
        &self,
        ctx: &RequestContext,
        protocol_version: String,
        client_info: Option<Value>,
        client_capabilities: Option<Value>,
    ) -> Result<String, AggregateSseError> {
        let downstream_session_id = uuid::Uuid::new_v4().to_string();
        // Bind the session to the principal that minted it. Resolved before the
        // admission critical section so the only work under the lock stays the
        // in-memory scan/insert.
        let principal = McpSessionPrincipal::from_context(ctx);
        let quota_key = match principal.as_ref() {
            Some(principal) => McpSessionQuotaKey::Principal(principal.clone()),
            None => McpSessionQuotaKey::Anonymous(
                crate::util::client_identity::rate_limit_client_ip_string(&ctx.client_ip, 64)
                    .unwrap_or_else(|| ctx.client_ip.clone()),
            ),
        };

        // Enforce the cap and reclaim sessions atomically, but keep upstream
        // DELETE I/O *out* of the critical section. Under the admission lock we do
        // only the in-memory work — reclaiming every expired session, evicting the
        // caller's oldest one at a cap, and the insert — so concurrent `initialize`
        // calls can't exceed `max_sessions` yet don't serialize behind each other's
        // network cleanup. The evicted sessions' upstream DELETEs are issued concurrently
        // after the lock is released.
        let mut sse_admission_error: Option<AggregateSseError> = None;
        let evicted = {
            let _admission_guard = self.session_admission_lock.lock().await;

            let evicted = self.make_room_for_session(&quota_key);

            if self.session_store.len() >= self.sessions.max_sessions {
                sse_admission_error = Some(AggregateSseError::SessionCapacityRefused);
            }

            if sse_admission_error.is_none() {
                let upstream_sessions = self
                    .servers
                    .values()
                    .filter(|server| server.enabled)
                    .map(|server| {
                        (
                            server.server_id.clone(),
                            UpstreamMcpSession {
                                upstream_session_id: None,
                                protocol_version: None,
                                initialized: false,
                                init_lock: Arc::new(Mutex::new(())),
                            },
                        )
                    })
                    .collect();
                let catalog = Arc::new(RwLock::new(McpCatalog::default()));
                let last_seen = Instant::now();
                // Indexed first: a stored session is never missing from the
                // index. Nothing here awaits, so no cancellation separates the
                // two.
                lock_session_index(&self.session_index).insert(
                    &downstream_session_id,
                    quota_key,
                    last_seen,
                );
                self.session_store.insert(
                    downstream_session_id.clone(),
                    DownstreamMcpSession {
                        protocol_version,
                        client_info,
                        client_capabilities,
                        principal,
                        upstream_sessions,
                        catalog: Arc::clone(&catalog),
                        catalog_refresh_lock: Arc::new(Mutex::new(())),
                        last_seen,
                    },
                );
                self.session_catalogs_by_hash
                    .insert(hash_str(&downstream_session_id), catalog);
                // Pair the MCP session with its broker slot inside the SAME
                // admission critical section that just made room.
                if self.sessions.sse_multiplexing
                    && let Err(error) = self.sse_broker.ensure_session(&downstream_session_id)
                {
                    self.take_downstream_session(&downstream_session_id);
                    sse_admission_error = Some(error);
                }
            }
            evicted
        };

        // Tear down evicted sessions' upstreams concurrently, outside the lock, so
        // eviction never serializes new sessions behind upstream DELETE round trips.
        // This still runs when broker admission refused the new session: those
        // sessions are already out of the store either way.
        if !evicted.is_empty() {
            futures_util::future::join_all(
                evicted
                    .into_iter()
                    .map(|session| self.delete_upstream_sessions(session, ctx)),
            )
            .await;
        }

        match sse_admission_error {
            Some(error) => Err(error),
            None => Ok(downstream_session_id),
        }
    }

    /// Reclaim every expired session, then this quota key's oldest session when
    /// the key is at its own quota or the store is full. Runs under the
    /// admission lock and returns the removed sessions for upstream teardown.
    fn make_room_for_session(&self, quota_key: &McpSessionQuotaKey) -> Vec<DownstreamMcpSession> {
        let mut evicted = Vec::new();
        let now = Instant::now();
        loop {
            let due =
                lock_session_index(&self.session_index).first_due(now, self.sessions.session_ttl);
            let Some(id) = due else { break };
            self.note_admission_visit();
            // Each pass drops this entry or moves it past `now`, so the loop
            // ends.
            let last_seen = self.session_store.get(&*id).map(|entry| entry.last_seen);
            match last_seen {
                // Touched since it was indexed.
                Some(seen) if now.saturating_duration_since(seen) < self.sessions.session_ttl => {
                    lock_session_index(&self.session_index).reschedule(&id, seen);
                }
                Some(_) => evicted.extend(self.take_downstream_session(&id)),
                // Another path took it from the store and is about to drop, or
                // just dropped, its index entry.
                None => lock_session_index(&self.session_index).remove(&id),
            }
        }

        // Reclaim only this quota key's oldest session at its own quota.
        // A full aggregate store never sacrifices another principal's
        // live session; when this caller has no session to replace, refuse.
        let quota = self.sessions.max_sessions_per_principal;
        let global_cap_reached = self.session_store.len() >= self.sessions.max_sessions;
        let owned = {
            let index = lock_session_index(&self.session_index);
            // The indexed count is never below the stored one, so a key under
            // its quota here is under it in the store.
            if index.owned_count(quota_key) < quota && !global_cap_reached {
                return evicted;
            }
            index.owned(quota_key)
        };
        let mut live = 0usize;
        let mut oldest: Option<(Instant, Arc<str>)> = None;
        for id in owned {
            self.note_admission_visit();
            let Some(last_seen) = self
                .session_store
                .get(&*id)
                .filter(|entry| !self.session_is_expired(entry.value()))
                .map(|entry| entry.last_seen)
            else {
                continue;
            };
            live += 1;
            if oldest.as_ref().is_none_or(|(seen, _)| last_seen < *seen) {
                oldest = Some((last_seen, id));
            }
        }
        if (live >= quota || self.session_store.len() >= self.sessions.max_sessions)
            && let Some((_, id)) = oldest
        {
            evicted.extend(self.take_downstream_session(&id));
        }
        evicted
    }

    #[cfg(feature = "test-support")]
    fn note_admission_visit(&self) {
        self.session_admission_visits
            .fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(not(feature = "test-support"))]
    fn note_admission_visit(&self) {}

    async fn ensure_upstream_initialized(
        &self,
        downstream_session_id: &str,
        server_id: &str,
        ctx: &RequestContext,
    ) -> Result<Option<String>, String> {
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| format!("unknown MCP upstream server {server_id:?}"))?;
        let Some((upstream_url, _)) = server.upstream() else {
            return Err("an OpenAPI bridge server has no MCP upstream session".to_string());
        };
        if server.initialize_strategy == InitializeStrategy::Passthrough {
            return Ok(None);
        }
        // Per-(session, server) lock: only the same upstream session serializes
        // here, so concurrent first-touch of different sessions/servers proceeds
        // in parallel and a slow upstream does not block unrelated initializes.
        let init_lock = self
            .session_store
            .get(downstream_session_id)
            .and_then(|session| {
                session
                    .upstream_sessions
                    .get(server_id)
                    .map(|upstream| Arc::clone(&upstream.init_lock))
            })
            .ok_or_else(|| "downstream MCP session is not initialized".to_string())?;
        let _guard = init_lock.lock().await;
        if let Some(upstream_session_id) =
            self.session_store
                .get(downstream_session_id)
                .and_then(|session| {
                    session
                        .upstream_sessions
                        .get(server_id)
                        .filter(|upstream| upstream.initialized)
                        .map(|upstream| upstream.upstream_session_id.clone())
                })
        {
            return Ok(upstream_session_id);
        }

        let session = self
            .downstream_session_clone(downstream_session_id)
            .ok_or_else(|| "downstream MCP session is not initialized".to_string())?;
        let body = json!({
            "jsonrpc": "2.0",
            "id": uuid::Uuid::new_v4().to_string(),
            "method": "initialize",
            "params": {
                "protocolVersion": session.protocol_version,
                "capabilities": session.client_capabilities.unwrap_or_else(|| json!({})),
                "clientInfo": session.client_info.unwrap_or_else(|| json!({
                    "name": "ferrum-mcp-gateway",
                    "version": env!("CARGO_PKG_VERSION")
                })),
            }
        });
        let request = self
            .http_client
            .get()
            .map_err(|error| format!("failed to initialize upstream MCP server: {error}"))?
            .post(upstream_url)
            .header("content-type", "application/json")
            .header("accept", MCP_STREAMABLE_HTTP_ACCEPT)
            .header(
                "mcp-protocol-version",
                self.protocol_version_for_session(downstream_session_id)
                    .as_bytes(),
            )
            .json(&body);
        let request = server.headers.apply_to_request(request);
        // Every upstream MCP call carries the request's gateway hop count, so
        // an upstream that resolves back to the gateway is refused at the proxy
        // hop limit like a looping route (issue #6128).
        let request = stamp_upstream_proxy_hops(request, ctx);
        let response = self
            .http_client
            .execute_redacted_tracked(
                request,
                "mcp_gateway.initialize",
                &redacted_endpoint_url_str(upstream_url),
                &ctx.plugin_http_call_ns,
            )
            .await
            .map_err(|error| {
                warn!(
                    server_id = %server.server_id,
                    method = "initialize",
                    error = %error,
                    "MCP upstream initialize request failed"
                );
                format!("failed to initialize upstream MCP server: {error}")
            })?;
        if !response.status().is_success() {
            warn!(
                server_id = %server.server_id,
                method = "initialize",
                status = %response.status(),
                "MCP upstream initialize returned non-success status"
            );
            return Err(format!(
                "upstream MCP initialize returned HTTP {}",
                response.status()
            ));
        }
        let upstream_session_id = response
            .headers()
            .get(&self.sessions.upstream_session_header)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned);
        // From the moment the upstream has minted a session id, this call owns
        // it until it is committed to the downstream session. Every early
        // error return below (body, JSON-RPC error, protocol version, a failed
        // `notifications/initialized`) and a cancellation of this future drop
        // the guard, which hands the id to independent best-effort cleanup;
        // only a successful commit disarms it.
        let mut pending_upstream =
            PendingUpstreamSession::new(upstream_session_id.as_deref().map(|upstream_id| {
                PendingUpstreamCleanup {
                    http_client: self.http_client.clone(),
                    server: server.clone(),
                    upstream_session_header: self.sessions.upstream_session_header.clone(),
                    teardown: UpstreamSessionTeardown {
                        server_id: server.server_id.clone(),
                        upstream_session_id: upstream_id.to_string(),
                        protocol_version: session.protocol_version.clone(),
                    },
                    hops: crate::proxy::hop_limit::plugin_call_proxy_hops(ctx),
                }
            }));
        let response_body = upstream_response_json(
            response,
            &server.server_id,
            "initialize",
            self.validation.max_upstream_response_bytes,
        )
        .await?;
        if let Some(error) = response_body.get("error") {
            let error_code = error.get("code").and_then(Value::as_i64);
            let error_message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown MCP JSON-RPC error");
            warn!(
                server_id = %server.server_id,
                method = "initialize",
                error_code,
                error_message = %error_message,
                "MCP upstream initialize returned JSON-RPC error"
            );
            return Err("upstream MCP initialize returned JSON-RPC error".to_string());
        }
        if response_body.get("result").is_none() {
            warn!(
                server_id = %server.server_id,
                method = "initialize",
                "MCP upstream initialize response missing result"
            );
            return Err("upstream MCP initialize response missing result".to_string());
        }
        let negotiated_protocol_version = response_body
            .get("result")
            .and_then(|result| result.get("protocolVersion"))
            .and_then(Value::as_str)
            .unwrap_or(session.protocol_version.as_str())
            .to_string();
        if !self
            .supported_protocol_versions
            .iter()
            .any(|supported| supported == &negotiated_protocol_version)
        {
            warn!(
                server_id = %server.server_id,
                method = "initialize",
                protocol_version = %negotiated_protocol_version,
                "MCP upstream initialize negotiated unsupported protocol version"
            );
            return Err(format!(
                "upstream MCP initialize negotiated unsupported protocol version {negotiated_protocol_version}"
            ));
        }

        pending_upstream.set_protocol_version(&negotiated_protocol_version);
        self.send_upstream_initialized_notification(
            ctx,
            server,
            &negotiated_protocol_version,
            upstream_session_id.as_deref(),
        )
        .await?;

        // Commit under the session's shard lock. Expiry (request path or the
        // background reaper), `DELETE`, and cap eviction remove the session
        // under the same lock, so exactly one side owns the new upstream
        // session: either the commit lands first and the removal tears it down,
        // or the removal won and this initialize — whose result arrived after
        // its downstream owner was gone — deletes it here instead of orphaning
        // it upstream.
        let committed = match self.session_store.get_mut(downstream_session_id) {
            Some(mut session) => {
                session.last_seen = Instant::now();
                match session.upstream_sessions.get_mut(server_id) {
                    Some(upstream) => {
                        upstream.initialized = true;
                        upstream.upstream_session_id = upstream_session_id.clone();
                        upstream.protocol_version = Some(negotiated_protocol_version);
                        true
                    }
                    None => false,
                }
            }
            None => false,
        };
        if !committed {
            pending_upstream
                .clean_up_now(&ctx.plugin_http_call_ns)
                .await;
            return Err("downstream MCP session ended during upstream initialization".to_string());
        }
        pending_upstream.disarm();
        Ok(upstream_session_id)
    }

    async fn send_upstream_initialized_notification(
        &self,
        ctx: &RequestContext,
        server: &McpServerConfig,
        protocol_version: &str,
        upstream_session_id: Option<&str>,
    ) -> Result<(), String> {
        let Some((upstream_url, _)) = server.upstream() else {
            return Err("an OpenAPI bridge server has no MCP upstream session".to_string());
        };
        let body = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        });
        let mut request = self
            .http_client
            .get()
            .map_err(|error| {
                format!("failed to send upstream MCP initialized notification: {error}")
            })?
            .post(upstream_url)
            .header("content-type", "application/json")
            .header("accept", MCP_STREAMABLE_HTTP_ACCEPT)
            .header("mcp-protocol-version", protocol_version.as_bytes());
        if let Some(session_id) = upstream_session_id {
            request = request.header(
                &self.sessions.upstream_session_header,
                session_id.as_bytes(),
            );
        }
        request = server.headers.apply_to_request(request);
        request = stamp_upstream_proxy_hops(request, ctx);
        let response = self
            .http_client
            .execute_redacted_tracked(
                request.json(&body),
                "mcp_gateway.initialized_notification",
                &redacted_endpoint_url_str(upstream_url),
                &ctx.plugin_http_call_ns,
            )
            .await
            .map_err(|error| {
                warn!(
                    server_id = %server.server_id,
                    method = "notifications/initialized",
                    error = %error,
                    "MCP upstream initialized notification failed"
                );
                format!("failed to send upstream MCP initialized notification: {error}")
            })?;
        if !response.status().is_success() {
            warn!(
                server_id = %server.server_id,
                method = "notifications/initialized",
                status = %response.status(),
                "MCP upstream initialized notification returned non-success status"
            );
            return Err(format!(
                "upstream MCP initialized notification returned HTTP {}",
                response.status()
            ));
        }
        Ok(())
    }

    /// The gateway's preferred protocol version: the first configured entry in
    /// `endpoint.protocol_versions`. This is the version negotiated on
    /// `initialize` when the client requests an unsupported version and the
    /// default whenever no session version is known. Indexing is safe: config
    /// validation rejects an empty `protocol_versions` list.
    fn preferred_protocol_version(&self) -> &str {
        &self.supported_protocol_versions[0]
    }

    fn protocol_version_for_session(&self, downstream_session_id: &str) -> String {
        self.session_store
            .get(downstream_session_id)
            .map(|session| session.protocol_version.clone())
            .unwrap_or_else(|| self.preferred_protocol_version().to_string())
    }

    fn protocol_version_for_upstream(
        &self,
        downstream_session_id: &str,
        server_id: &str,
    ) -> String {
        self.session_store
            .get(downstream_session_id)
            .and_then(|session| {
                session
                    .upstream_sessions
                    .get(server_id)
                    .and_then(|upstream| upstream.protocol_version.clone())
                    .or_else(|| Some(session.protocol_version.clone()))
            })
            .unwrap_or_else(|| self.preferred_protocol_version().to_string())
    }

    /// Remove a session from the store without any upstream I/O. Splitting the
    /// store removal from the upstream `DELETE` lets eviction take sessions under
    /// the admission lock and issue the network cleanup after releasing it.
    fn take_downstream_session(&self, downstream_session_id: &str) -> Option<DownstreamMcpSession> {
        let session = self
            .session_store
            .remove(downstream_session_id)
            .map(|(_, session)| session);
        if session.is_some() {
            lock_session_index(&self.session_index).remove(downstream_session_id);
            self.session_catalogs_by_hash
                .remove(&hash_str(downstream_session_id));
            // Single funnel for DELETE, TTL expiry and cap eviction, so broker
            // session cardinality always mirrors the MCP session store. The
            // removal blocks on a plain bookkeeping lock rather than a
            // best-effort `try_lock`, so an attached listener always ends.
            self.sse_broker.remove_session(downstream_session_id);
        }
        session
    }

    /// Issue the upstream `DELETE` for each initialized upstream session of an
    /// already-removed downstream session. Failures are logged, not fatal.
    async fn delete_upstream_sessions(&self, session: DownstreamMcpSession, ctx: &RequestContext) {
        delete_upstream_session_set(
            &self.http_client,
            &self.servers,
            &self.sessions.upstream_session_header,
            session,
            crate::proxy::hop_limit::plugin_call_proxy_hops(ctx),
            &ctx.plugin_http_call_ns,
        )
        .await;
    }

    async fn remove_downstream_session(
        &self,
        downstream_session_id: &str,
        ctx: &RequestContext,
    ) -> bool {
        let Some(session) = self.take_downstream_session(downstream_session_id) else {
            return false;
        };
        // One session's request-path teardown (client `DELETE`, expiry on
        // touch): its upstreams are torn down concurrently and bounded. The
        // multi-session `initialize` eviction path keeps the sequential
        // per-session teardown above.
        delete_one_session_upstreams_concurrently(
            &self.http_client,
            &self.servers,
            &self.sessions.upstream_session_header,
            session,
            crate::proxy::hop_limit::plugin_call_proxy_hops(ctx),
            &ctx.plugin_http_call_ns,
        )
        .await;
        true
    }

    /// Write one descriptive `mcp.*` metadata entry when
    /// `observability.emit_metadata` is on.
    ///
    /// Every descriptive key goes through here or an explicit
    /// `emit_metadata` check. The exceptions are documented: the
    /// `mcp.bridge.*` outcome keys (the client sees a `200` either way), the
    /// argument keys governed by their own `observability.log_*` knobs, and the
    /// internal rewrite-coordination keys other phases read.
    fn note_metadata(&self, ctx: &mut RequestContext, key: &str, value: &str) {
        if self.observability.emit_metadata {
            ctx.metadata.insert(key.to_string(), value.to_string());
        }
    }

    /// Record the hashed downstream session id (`mcp.session.downstream`),
    /// hashing only when metadata is emitted.
    fn note_downstream_session(&self, ctx: &mut RequestContext, session_id: &str) {
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.session.downstream".to_string(), hash_str(session_id));
        }
    }

    /// Record a fixed SSE reason token.
    ///
    /// The token comes from the error VARIANT, so no session id, JSON-RPC id,
    /// header value, or event payload can reach transaction metadata or a log.
    fn note_sse_error(&self, ctx: &mut RequestContext, error: AggregateSseError) {
        self.note_metadata(ctx, "mcp.sse.error", error.reason_token());
    }

    fn note_sse_cancel(&self, ctx: &mut RequestContext, reason: &str) {
        self.note_metadata(ctx, "mcp.sse.cancel", reason);
    }

    fn note_route_decision(&self, ctx: &mut RequestContext, decision: &str) {
        self.note_metadata(ctx, "mcp.route_decision", decision);
    }

    /// Fail-closed SSE rejection: fixed status, fixed reason, fixed metadata
    /// token. No client-controlled value reaches any of the three.
    fn sse_error_response(
        &self,
        ctx: &mut RequestContext,
        error: AggregateSseError,
    ) -> PluginResult {
        self.note_route_decision(ctx, "deny");
        self.note_sse_error(ctx, error);
        let body = json!({"error": error.as_static_reason()});
        json_response(error.http_status(), body, None)
    }

    /// Aggregate-router GET: attach the one multiplexed SSE listener for a live
    /// downstream session. Transparent mode never reaches this path.
    ///
    /// A freshly attached listener is the MCP server-to-client channel: it never
    /// carries the response to a request that arrived on a POST, because that
    /// answer belongs to the POST connection and
    /// [`Self::deliver_deferred_response_on_post`] is the only place a JSON-RPC
    /// response is written. A `GET` bearing `Last-Event-ID` is the one exception
    /// the transport allows — that is resumption of a stream an earlier POST
    /// began, so the retained replay window is served from the same ring.
    async fn handle_aggregate_sse_get(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
    ) -> PluginResult {
        if !self.sessions.sse_multiplexing {
            self.note_route_decision(ctx, "deny");
            let body = json!({"error": "aggregate MCP SSE multiplexing is disabled"});
            return json_response(405, body, None);
        }
        if !super::mcp_aggregate_sse::headers_request_aggregate_sse(headers) {
            return self.sse_error_response(ctx, AggregateSseError::InvalidAccept);
        }
        let Some(session_id) = self.downstream_session_id_from_headers(headers) else {
            return self.sse_error_response(ctx, AggregateSseError::MissingSession);
        };
        if !self.touch_downstream_session(&session_id, ctx).await {
            self.note_route_decision(ctx, "deny");
            self.note_sse_error(ctx, AggregateSseError::UnknownSession);
            return session_not_found_response();
        }
        // Record only THAT a resume cursor was present. The value is
        // client-controlled, so neither it nor its length reaches metadata.
        let last_event_id = header_value(headers, "last-event-id");
        if last_event_id.is_some() {
            self.note_metadata(ctx, "mcp.sse.resume_requested", "true");
        }
        match self.sse_broker.attach_listener(&session_id, last_event_id) {
            Ok(listener) => {
                // Single-consumer handoff: exactly one transport claims the
                // body. A context clone shares this lease and can never
                // duplicate delivery, and if no transport claims it, dropping
                // the lease frees the session's single-listener slot.
                ctx.mcp_aggregate_sse = Some(listener);
                self.note_route_decision(ctx, "sse_listener");
                self.note_downstream_session(ctx, &session_id);
                PluginResult::Reject {
                    status_code: 200,
                    body: String::new(),
                    headers: sse_listener_headers(),
                }
            }
            Err(error) => {
                let session_gone = matches!(
                    error,
                    AggregateSseError::UnknownSession
                        | AggregateSseError::StaleSession
                        | AggregateSseError::BrokerRetired
                );
                if session_gone {
                    // Same shape the rest of the gateway uses to tell a client
                    // to re-initialize rather than retry on this session.
                    self.note_route_decision(ctx, "deny");
                    self.note_sse_error(ctx, error);
                    return session_not_found_response();
                }
                self.sse_error_response(ctx, error)
            }
        }
    }

    /// Record the delivery mode selected for this request's JSON-RPC response:
    /// `post_stream` on the POST's own event stream, `inline` as
    /// `application/json` on the POST, or `suppressed` because the client
    /// cancelled it. Fixed tokens only.
    fn note_sse_delivery(&self, ctx: &mut RequestContext, outcome: &str) {
        self.note_metadata(ctx, "mcp.sse.delivery", outcome);
    }

    /// Whether this dispatch may answer with a POST-attached event stream.
    ///
    /// Notification-form messages produce no JSON-RPC response at all, batch
    /// members are assembled into one HTTP response array by the batch
    /// restriction, and `initialize` answers with the session header this
    /// gateway stamps on the ordinary JSON reply. None of those may open a
    /// stream identity.
    ///
    /// The client's `Accept` is load bearing rather than advisory. MCP requires
    /// a client to accept both `application/json` and `text/event-stream`, and
    /// the server picks; a client that offered only JSON is answered with JSON
    /// (RFC 9110 12.5.1) instead of a representation it said it cannot read.
    fn sse_post_stream_eligible(
        &self,
        ctx: &RequestContext,
        headers: &HashMap<String, String>,
        envelope: &McpEnvelope,
        method: &str,
    ) -> bool {
        self.sessions.sse_multiplexing
            && self.mode == McpGatewayMode::AggregateRouter
            && envelope.message_kind == McpMessageKind::Request
            && envelope.id.is_some()
            && !self.batch_forbids_upstream(ctx)
            && method != "initialize"
            && super::mcp_aggregate_sse::headers_request_aggregate_sse(headers)
    }

    /// Open the request stream identity for this dispatch, BEFORE the method
    /// handler runs any catalog refresh, upstream initialize, or backend
    /// dispatch.
    ///
    /// Opening here is what makes cancellation meaningful: a concurrent
    /// `notifications/cancelled` on another connection finds a genuinely open
    /// stream while this one is still doing its slow work, and the eventual
    /// response is then suppressed instead of being written late.
    ///
    /// A session `GET` listener is deliberately NOT a precondition. The stream
    /// this identity governs is the POST's own response stream, so a client that
    /// never opens the listener still gets Streamable HTTP delivery, per-session
    /// concurrency bounds, duplicate-id refusal, and cancellation.
    ///
    /// Every refusal falls back to the ordinary inline JSON response. An id
    /// that is not a representable identity is never coerced into one, so a
    /// fallback can neither collide with a live stream nor retain state.
    fn open_sse_stream_for_request(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        envelope: &McpEnvelope,
        method: &str,
    ) {
        if !self.sse_post_stream_eligible(ctx, headers, envelope, method) {
            return;
        }
        let Some(session_id) = self.downstream_session_id_from_headers(headers) else {
            return;
        };
        let Some(id) = envelope.raw_id.as_deref() else {
            return;
        };
        let max_id_bytes = self.sessions.sse_bounds.max_stream_id_bytes;
        let identity = match StreamIdentity::from_raw_json_rpc_id(id, max_id_bytes) {
            Ok(identity) => identity,
            Err(error) => {
                self.note_sse_error(ctx, error);
                return;
            }
        };
        match self.sse_broker.open_stream(&session_id, &identity) {
            Ok(stream) => {
                ctx.mcp_sse_stream = Some(stream);
                self.note_metadata(ctx, "mcp.sse.stream", "open");
            }
            Err(error) => self.note_sse_error(ctx, error),
        }
    }

    /// Whether a gateway-authored dispatch result is the terminal JSON-RPC
    /// response for the identity this request opened.
    ///
    /// Bare status responses (the `404` that asks a client to re-initialize,
    /// the `202` notification acknowledgement) and any response carrying a
    /// downstream session header are NOT that: they are transport-level
    /// answers a cancellation must never replace with an empty event stream, so
    /// they are returned exactly as dispatch authored them.
    fn is_terminal_json_rpc_dispatch_response(
        &self,
        status_code: u16,
        body: &str,
        headers: &HashMap<String, String>,
    ) -> bool {
        if status_code != 200 || body.is_empty() {
            return false;
        }
        if header_value(headers, &self.sessions.downstream_session_header).is_some() {
            return false;
        }
        header_value(headers, "content-type").is_some_and(mcp_content_type_is_json)
    }

    /// Deliver a dispatch result whose JSON-RPC answer the gateway ALREADY
    /// holds: it stays a plain `application/json` reply on the POST.
    ///
    /// This is the "ready" half of the Streamable HTTP rule. `tools/list`,
    /// `prompts/list`, `resources/list`, `ping`, and every gateway-authored
    /// JSON-RPC error are complete the moment `before_proxy` returns them, so
    /// there is nothing to wait for and no reason to open an event stream: the
    /// response is written to the POST as JSON, and the request's stream
    /// identity is settled here rather than carried through the response
    /// lifecycle.
    ///
    /// `PluginResult::Continue` is the "deferred" half: the request is being
    /// routed upstream and its result does not exist yet, so the lease stays on
    /// the context and [`Self::deliver_deferred_response_on_post`] owns the
    /// terminal decision once the governed bytes exist.
    ///
    /// A cancellation that landed while the gateway was producing a ready
    /// result is still honoured — the answer becomes an event stream that
    /// closes carrying no message — but only for a real JSON-RPC response.
    /// Transport-level answers (the `404` that asks a client to re-initialize,
    /// a `202` acknowledgement, an `initialize` reply carrying the session
    /// header) are returned exactly as dispatch authored them.
    fn deliver_ready_dispatch_result(
        &self,
        ctx: &mut RequestContext,
        result: PluginResult,
    ) -> PluginResult {
        let Some(stream) = ctx.mcp_sse_stream.take() else {
            return result;
        };
        let (status_code, body, headers) = match result {
            PluginResult::Reject {
                status_code,
                body,
                headers,
            } => (status_code, body, headers),
            // Routed upstream: the response does not exist yet, so keep the
            // lease and let the response-side hook own the terminal decision.
            PluginResult::Continue => {
                ctx.mcp_sse_stream = Some(stream);
                return PluginResult::Continue;
            }
            // No aggregate dispatch arm authors a binary short-circuit, but a
            // future one must still release the identity exactly once rather
            // than silently retaining a lease no phase will settle.
            other => {
                stream.settle_inline();
                self.note_sse_delivery(ctx, "inline");
                return other;
            }
        };
        if !self.is_terminal_json_rpc_dispatch_response(status_code, &body, &headers) {
            stream.settle_inline();
            self.note_sse_delivery(ctx, "inline");
            return PluginResult::Reject {
                status_code,
                body,
                headers,
            };
        }
        match stream.settle_for_inline_response() {
            Err(AggregateSseError::StreamCancelled) => {
                self.note_sse_error(ctx, AggregateSseError::StreamCancelled);
                self.note_route_decision(ctx, "sse_cancelled");
                self.note_sse_delivery(ctx, "suppressed");
                Self::post_attached_stream_response(
                    super::mcp_aggregate_sse::post_attached_stream_without_response(),
                )
            }
            _ => {
                self.note_sse_delivery(ctx, "inline");
                PluginResult::Reject {
                    status_code,
                    body,
                    headers,
                }
            }
        }
    }

    /// The POST-attached `text/event-stream` response for one JSON-RPC request.
    ///
    /// Ordinary buffered representation: the whole stream is known when it is
    /// framed, so it is written and closed like any other short-circuit body on
    /// HTTP/1.1, HTTP/2, and native HTTP/3 alike. The session's long-lived `GET`
    /// listener is the only streaming body this plugin produces, and it is
    /// reached through a different (empty-bodied) rejection.
    fn post_attached_stream_response(body: Bytes) -> PluginResult {
        PluginResult::RejectBinary {
            status_code: 200,
            body,
            headers: sse_listener_headers(),
        }
    }

    /// Answer a DEFERRED request on its own POST-attached event stream.
    ///
    /// This is the terminal decision for every request whose result had to be
    /// fetched — `tools/call`, `prompts/get`, `resources/read`, and every
    /// passthrough method routed to the primary upstream. It runs after
    /// normalization, response-body inspection/guardrails, semantic response
    /// transforms, and the authoritative final client-visible body policy have
    /// produced the exact representation the client is allowed to receive, so
    /// the event carries precisely the bytes an inline JSON answer would have
    /// carried.
    ///
    /// The stream is the POST's own response, so the framed bytes are handed
    /// back from this hook immediately. RETENTION is not: the event is STAGED as
    /// a private reservation on the request context, and only the proxy /
    /// native-H3 pipeline commits it, after the authoritative final
    /// response-header/body policy and the pre-commit authorization gate have
    /// accepted exactly these bytes. A later phase that replaces or refuses the
    /// representation aborts the reservation instead, so `Last-Event-ID` replay
    /// can never expose a response the client was never allowed to receive. Once
    /// committed the event is already-delivered replay history, so a broken POST
    /// stream can be resumed with `Last-Event-ID` while a freshly attached `GET`
    /// listener starts past it and never sees it.
    ///
    /// That boundary only exists on the PROXIED response pipeline. The synthetic
    /// short-circuit lifecycle runs this same legacy hook, and every one of its
    /// writers — the H1/H2 `before_proxy` rejection writer and each native-H3
    /// reject writer — returns the finished response before the late policy
    /// re-close, the committed hooks, and the pre-commit authorization gate that
    /// the staged reservation is settled at. So that lifecycle answers INLINE
    /// instead of staging (see [`Self::on_synthetic_response_lifecycle`]): a
    /// staged event nobody can commit would be handed to the client and then
    /// silently dropped, and a reservation nobody can settle is exactly the
    /// shape this split exists to remove.
    fn deliver_deferred_response_on_post(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Option<PluginResult> {
        let stream = ctx.mcp_sse_stream.take()?;
        // A synthetic short-circuit answer (`response_mock`, a cache or
        // federation hit, any plugin-authored 2xx) is written by a path that
        // never reaches the retention boundary, so it is answered with the
        // ordinary inline `application/json` representation — which is a
        // representation MCP Streamable HTTP explicitly allows for a POST that
        // carried a request. Fail-closed by construction: nothing is framed, so
        // there is nothing to retain and no lease left for a phase that will not
        // run. The identity is settled here, exactly as every other inline
        // answer settles it.
        if Self::on_synthetic_response_lifecycle(ctx) {
            stream.settle_inline();
            self.note_sse_delivery(ctx, "inline");
            return None;
        }
        // A JSON-RPC response is carried as an event only when the FINAL
        // response is the protocol's ordinary 200 representation. Reframing a
        // 4xx/5xx (or any other status) as a 200 event stream would erase the
        // failure semantics of a policy replacement or an upstream error and
        // present that body as though it were a successful JSON-RPC response.
        // The session-header exclusion is re-checked here, not only at dispatch:
        // an event stream cannot convey it whichever phase added it.
        let inspectable = response_status == 200
            && !body.is_empty()
            && header_value(response_headers, "content-type").is_none_or(mcp_content_type_is_json)
            && header_value(response_headers, &self.sessions.downstream_session_header).is_none()
            && Self::response_encoding_allows_rewrite(response_headers)
            && !super::utils::sse::original_response_is_event_stream(ctx, response_headers);
        if !inspectable {
            stream.settle_inline();
            self.note_sse_delivery(ctx, "inline");
            return None;
        }
        match stream.reserve_post_attached_response(body) {
            Ok((framed, publication)) => {
                ctx.mcp_sse_publication = Some(publication);
                self.note_route_decision(ctx, "sse_post_stream");
                self.note_sse_delivery(ctx, "post_stream");
                Some(Self::post_attached_stream_response(framed))
            }
            Err(AggregateSseError::StreamCancelled) => {
                self.note_sse_error(ctx, AggregateSseError::StreamCancelled);
                self.note_route_decision(ctx, "sse_cancelled");
                self.note_sse_delivery(ctx, "suppressed");
                Some(Self::post_attached_stream_response(
                    super::mcp_aggregate_sse::post_attached_stream_without_response(),
                ))
            }
            Err(AggregateSseError::ResponseEnvelopeInvalid) => {
                self.note_sse_error(ctx, AggregateSseError::ResponseEnvelopeInvalid);
                // Distinct from "inline" (the answer was delivered on the POST
                // as the upstream produced it) and "suppressed" (the client
                // cancelled): the upstream answer was DISCARDED and replaced.
                self.note_sse_delivery(ctx, "refused");
                let refusal = json_rpc_error(
                    None,
                    -32603,
                    "Invalid upstream MCP response: id or envelope did not match the request",
                    None,
                );
                // The client is still waiting on this request id. A refusal
                // carrying `id: null` would never resolve that pending call, so
                // the identity this request opened names it. Numeric identities
                // are their exact admitted wire token.
                let token = serde_json::value::RawValue::from_string(stream.json_rpc_id_token());
                Some(match token {
                    Ok(id) => correlate_response_id(refusal, &id),
                    Err(_) => refusal,
                })
            }
            Err(error) => {
                self.note_sse_error(ctx, error);
                self.note_sse_delivery(ctx, "inline");
                None
            }
        }
    }

    /// Whether this response-body hook is running on the SYNTHETIC short-circuit
    /// lifecycle rather than the proxied response pipeline.
    ///
    /// The proxy sets this marker for exactly the duration of that lifecycle's
    /// body-hook phase and restores it afterwards, so its presence here is a
    /// precise signal and the normal buffered backend path never sets it.
    fn on_synthetic_response_lifecycle(ctx: &RequestContext) -> bool {
        ctx.metadata
            .contains_key(crate::proxy::SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY)
    }

    /// Release the request's stream identity because this POST is answering
    /// inline. Idempotent, and a no-op when no stream was opened.
    fn settle_sse_stream_inline(&self, ctx: &mut RequestContext) {
        if let Some(publication) = ctx.mcp_sse_publication.take() {
            publication.abort();
        }
        if let Some(stream) = ctx.mcp_sse_stream.take() {
            stream.settle_inline();
            self.note_sse_delivery(ctx, "inline");
        }
    }

    /// Cancel the request stream a `notifications/cancelled` names.
    ///
    /// This is a SIDE EFFECT only: the notification keeps its ordinary routing
    /// (including passthrough to the primary upstream when configured), and a
    /// JSON-RPC notification never receives an error response, so an unknown or
    /// unrepresentable request id records a fixed metadata token rather than
    /// changing the HTTP outcome.
    fn cancel_sse_stream_for_notification(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        envelope: &McpEnvelope,
    ) {
        let Some(session_id) = self.downstream_session_id_from_headers(headers) else {
            return;
        };
        let request_id = envelope.raw_cancel_id.as_deref();
        let Some(request_id) = request_id else {
            let missing = AggregateSseError::StreamIdMissing;
            self.note_sse_cancel(ctx, missing.reason_token());
            return;
        };
        let max_id_bytes = self.sessions.sse_bounds.max_stream_id_bytes;
        let identity = match StreamIdentity::from_raw_json_rpc_id(request_id, max_id_bytes) {
            Ok(identity) => identity,
            Err(error) => {
                self.note_sse_cancel(ctx, error.reason_token());
                return;
            }
        };
        match self.sse_broker.cancel_stream(&session_id, &identity) {
            Ok(()) => self.note_sse_cancel(ctx, "cancelled"),
            Err(error) => self.note_sse_cancel(ctx, error.reason_token()),
        }
    }

    async fn request_upstream_json(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
        server: &McpServerConfig,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let Some((upstream_url, _)) = server.upstream() else {
            return Err("an OpenAPI bridge server has no MCP upstream".to_string());
        };
        let upstream_session_id = self
            .ensure_upstream_initialized(downstream_session_id, &server.server_id, ctx)
            .await?;
        let body = json!({
            "jsonrpc": "2.0",
            "id": uuid::Uuid::new_v4().to_string(),
            "method": method,
            "params": params,
        });
        let mut request = self
            .http_client
            .get()
            .map_err(|error| format!("upstream MCP request failed: {error}"))?
            .post(upstream_url)
            .header("content-type", "application/json")
            .header("accept", MCP_STREAMABLE_HTTP_ACCEPT)
            .header(
                "mcp-protocol-version",
                self.protocol_version_for_upstream(downstream_session_id, &server.server_id)
                    .as_bytes(),
            );
        if let Some(session_id) = upstream_session_id {
            request = request.header(
                &self.sessions.upstream_session_header,
                session_id.as_bytes(),
            );
        }
        request = server.headers.apply_to_request(request);
        request = stamp_upstream_proxy_hops(request, ctx);
        let response = self
            .http_client
            .execute_redacted_tracked(
                request.json(&body),
                "mcp_gateway.discovery",
                &redacted_endpoint_url_str(upstream_url),
                &ctx.plugin_http_call_ns,
            )
            .await
            .map_err(|error| {
                warn!(
                    server_id = %server.server_id,
                    method,
                    error = %error,
                    "MCP upstream request failed"
                );
                format!("upstream MCP request failed: {error}")
            })?;
        if !response.status().is_success() {
            warn!(
                server_id = %server.server_id,
                method,
                status = %response.status(),
                "MCP upstream request returned non-success status"
            );
            return Err(format!(
                "upstream MCP request returned HTTP {}",
                response.status()
            ));
        }
        let response_body = upstream_response_json(
            response,
            &server.server_id,
            method,
            self.validation.max_upstream_response_bytes,
        )
        .await?;
        if let Some(error) = response_body.get("error") {
            let error_code = error.get("code").and_then(Value::as_i64);
            let error_message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown MCP JSON-RPC error");
            warn!(
                server_id = %server.server_id,
                method,
                error_code,
                error_message = %error_message,
                "MCP upstream returned JSON-RPC error"
            );
            return Err(format!("upstream MCP {method} returned JSON-RPC error"));
        }
        Ok(response_body)
    }

    async fn request_upstream_list_pages(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
        server: &McpServerConfig,
        method: &str,
        result_key: &str,
    ) -> Result<Vec<Value>, String> {
        let mut items = Vec::new();
        let mut total_item_bytes = 0usize;
        let max_items = self.validation.max_catalog_items_per_list;
        let max_bytes = self.validation.max_catalog_bytes_per_list;
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_MCP_PAGINATION_PAGES {
            let params = match cursor.as_deref() {
                Some(cursor) => json!({ "cursor": cursor }),
                None => json!({}),
            };
            let mut response = self
                .request_upstream_json(ctx, downstream_session_id, server, method, params)
                .await?;
            let result = response
                .get_mut("result")
                .and_then(Value::as_object_mut)
                .ok_or_else(|| format!("upstream MCP {method} response missing result"))?;
            let next_cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            // The page is owned, so its items move into the catalog list
            // instead of being cloned.
            let page_items = match result.get_mut(result_key) {
                Some(Value::Array(page_items)) => std::mem::take(page_items),
                _ => {
                    return Err(format!(
                        "upstream MCP {method} response missing result.{result_key}"
                    ));
                }
            };
            for item in page_items {
                if items.len() >= max_items {
                    warn!(
                        server_id = %server.server_id,
                        method,
                        max_items,
                        "MCP upstream catalog item count exceeded limit"
                    );
                    return Err(format!(
                        "upstream MCP {method} catalog exceeded {max_items} items"
                    ));
                }
                let item_bytes = serialized_json_len(&item).map_err(|error| {
                    warn!(
                        server_id = %server.server_id,
                        method,
                        error = %error,
                        "MCP upstream catalog item could not be measured"
                    );
                    format!("upstream MCP {method} catalog item could not be measured: {error}")
                })?;
                if total_item_bytes.saturating_add(item_bytes) > max_bytes {
                    warn!(
                        server_id = %server.server_id,
                        method,
                        max_bytes,
                        "MCP upstream catalog item bytes exceeded limit"
                    );
                    return Err(format!(
                        "upstream MCP {method} catalog exceeded {max_bytes} bytes"
                    ));
                }
                total_item_bytes += item_bytes;
                items.push(item);
            }
            cursor = next_cursor;
            if cursor.is_none() {
                return Ok(items);
            }
        }
        warn!(
            server_id = %server.server_id,
            method,
            max_pages = MAX_MCP_PAGINATION_PAGES,
            "MCP upstream pagination exceeded maximum page count"
        );
        Err(format!(
            "upstream MCP {method} pagination exceeded {MAX_MCP_PAGINATION_PAGES} pages"
        ))
    }

    async fn ensure_catalog(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
    ) -> Result<(), McpCatalogError> {
        let (catalog_lock, refresh_lock) = self
            .session_catalog_locks(downstream_session_id)
            .ok_or(McpCatalogError::SessionNotFound)?;
        let catalog_lock = &catalog_lock;
        {
            let catalog = catalog_lock.read().await;
            if !catalog.is_stale(self.discovery.cache_ttl) {
                return Ok(());
            }
        }
        let _guard = refresh_lock.lock().await;
        {
            let catalog = catalog_lock.read().await;
            if !catalog.is_stale(self.discovery.cache_ttl) {
                return Ok(());
            }
        }
        self.refresh_catalog(ctx, downstream_session_id, catalog_lock)
            .await
            .map_err(McpCatalogError::Refresh)
    }

    async fn ensure_resource_templates(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
    ) -> Result<(), McpCatalogError> {
        let (catalog_lock, refresh_lock) = self
            .session_catalog_locks(downstream_session_id)
            .ok_or(McpCatalogError::SessionNotFound)?;
        let catalog_lock = &catalog_lock;
        {
            let catalog = catalog_lock.read().await;
            if !catalog.resource_templates_are_stale(self.discovery.cache_ttl) {
                return Ok(());
            }
        }
        let _guard = refresh_lock.lock().await;
        {
            let catalog = catalog_lock.read().await;
            if !catalog.resource_templates_are_stale(self.discovery.cache_ttl) {
                return Ok(());
            }
        }
        self.refresh_resource_templates(ctx, downstream_session_id, catalog_lock)
            .await
            .map_err(McpCatalogError::Refresh)
    }

    async fn prepare_response_resource_bindings(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
        server_id: &str,
    ) {
        if !self.resource_response_rewrite_possible(server_id) {
            return;
        }
        let Some((catalog_lock, refresh_lock)) = self.session_catalog_locks(downstream_session_id)
        else {
            return;
        };
        {
            let catalog = catalog_lock.read().await;
            if catalog
                .resource_templates_last_attempted_at
                .get(server_id)
                .is_some_and(|attempted| attempted.elapsed() < self.discovery.cache_ttl)
            {
                return;
            }
        }
        let _guard = refresh_lock.lock().await;
        {
            let mut catalog = catalog_lock.write().await;
            if catalog
                .resource_templates_last_attempted_at
                .get(server_id)
                .is_some_and(|attempted| attempted.elapsed() < self.discovery.cache_ttl)
            {
                return;
            }
            // Record the attempt before network I/O so concurrent tool/prompt
            // calls do not stampede an upstream that does not implement
            // resources/templates/list. Explicit template-list requests still
            // use ensure_resource_templates and surface refresh failures.
            catalog
                .resource_templates_last_attempted_at
                .insert(server_id.to_string(), Instant::now());
        }
        if let Err(error) = self
            .refresh_resource_templates_for_server(
                ctx,
                downstream_session_id,
                server_id,
                &catalog_lock,
            )
            .await
        {
            warn!(
                error = %error,
                "MCP resource templates unavailable for response reverse mapping"
            );
        }
    }

    /// One server's tool entries for a catalog refresh.
    ///
    /// An OpenAPI bridge server's tool list is its operation set, whose
    /// session-independent parts were built once at plugin load; an upstream
    /// server's is its `tools/list` pages. Both enter the catalog through the
    /// same entry construction, collision handling, discovery gates, and
    /// policy.
    async fn listed_tool_entries(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
        server: &McpServerConfig,
        discovered_at: UtcTimestamp,
        old_catalog: &McpCatalog,
    ) -> Result<Vec<ToolCatalogEntry>, String> {
        if let Some(parts) = self.bridge_tools.get(&server.server_id) {
            let mut entries = Vec::with_capacity(parts.len());
            for part in parts.iter() {
                let part = part.clone();
                entries.push(self.tool_entry_from_parts(server, part, discovered_at, old_catalog));
            }
            return Ok(entries);
        }
        let items = self
            .request_upstream_list_pages(ctx, downstream_session_id, server, "tools/list", "tools")
            .await?;
        let mut entries = Vec::with_capacity(items.len());
        for item in items {
            let entry = self.tool_entry_from_value(server, item, discovered_at, old_catalog);
            entries.extend(entry);
        }
        Ok(entries)
    }

    /// Fetch one server's exposed catalog families for a refresh: `None` for a
    /// family this server or the gateway does not aggregate.
    async fn list_server_families(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
        server: &McpServerConfig,
        discovered_at: UtcTimestamp,
        old_catalog: &McpCatalog,
    ) -> ServerFamilyListings {
        let tools = if self.discovery.aggregate_tools && server.expose_tools {
            Some(
                self.listed_tool_entries(
                    ctx,
                    downstream_session_id,
                    server,
                    discovered_at,
                    old_catalog,
                )
                .await,
            )
        } else {
            None
        };
        let prompts = if self.discovery.aggregate_prompts && server.expose_prompts {
            Some(
                self.request_upstream_list_pages(
                    ctx,
                    downstream_session_id,
                    server,
                    "prompts/list",
                    "prompts",
                )
                .await,
            )
        } else {
            None
        };
        let resources = if self.discovery.aggregate_resources && server.expose_resources {
            Some(
                self.request_upstream_list_pages(
                    ctx,
                    downstream_session_id,
                    server,
                    "resources/list",
                    "resources",
                )
                .await,
            )
        } else {
            None
        };
        ServerFamilyListings {
            tools,
            prompts,
            resources,
        }
    }

    async fn refresh_catalog(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
        catalog_lock: &Arc<RwLock<McpCatalog>>,
    ) -> Result<(), String> {
        let old_catalog = catalog_lock.read().await.clone();
        let mut tools = HashMap::new();
        let mut prompts = HashMap::new();
        let mut resources = HashMap::new();
        let mut collision_tombstones = CatalogCollisionTombstones::default();
        // A single unavailable upstream must not abort the whole refresh: each
        // failed `*/list` keeps that (server, family)'s last-good entries stale
        // and is recorded as degraded, while other upstreams and families
        // refresh normally. Only iterated (enabled + exposed) servers can carry
        // entries forward, so disabled/removed/unexposed servers still drop out.
        // Availability is accounted per catalog family so a healthy family can
        // never mask another family's total outage.
        let mut degraded: Vec<(String, &'static str)> = Vec::new();
        let mut last_good: BTreeSet<(String, &'static str)> = BTreeSet::new();
        let mut families: BTreeMap<&'static str, FamilyRefreshStats> = BTreeMap::new();
        let discovered_at = UtcTimestamp::now();

        // Upstream I/O fans out across servers (bounded), so one slow upstream
        // no longer serializes ahead of every other server's lists. Each
        // server's own families stay sequential: they share its upstream
        // session. Results are merged below exactly as before; collision
        // handling is symmetric, so merge order does not decide a winner.
        let enabled_servers: Vec<&McpServerConfig> = self
            .servers
            .values()
            .filter(|server| server.enabled)
            .collect();
        let mut listings: Vec<(&McpServerConfig, ServerFamilyListings)> =
            Vec::with_capacity(enabled_servers.len());
        for chunk in enabled_servers.chunks(MAX_CONCURRENT_SERVER_DISCOVERY) {
            let results = futures_util::future::join_all(chunk.iter().map(|server| {
                self.list_server_families(
                    ctx,
                    downstream_session_id,
                    server,
                    discovered_at,
                    &old_catalog,
                )
            }))
            .await;
            listings.extend(chunk.iter().copied().zip(results));
        }

        for (server, listing) in listings {
            if let Some(listed) = listing.tools {
                match listed {
                    Ok(entries) => {
                        families.entry("tools").or_default().record_success();
                        last_good.insert((server.server_id.clone(), "tools"));
                        for entry in entries {
                            let public_name = entry.public_name.clone();
                            insert_catalog_entry(
                                &mut tools,
                                &mut collision_tombstones.tools,
                                public_name,
                                entry,
                                &server.server_id,
                                "tool",
                            );
                        }
                    }
                    Err(_) => {
                        let had_last_good = old_catalog
                            .last_good
                            .contains(&(server.server_id.clone(), "tools"));
                        if had_last_good {
                            last_good.insert((server.server_id.clone(), "tools"));
                        }
                        families
                            .entry("tools")
                            .or_default()
                            .record_failure(had_last_good);
                        carry_stale_entries(
                            &old_catalog.tools,
                            &mut tools,
                            &mut collision_tombstones.tools,
                            |entry| entry.server_id == server.server_id,
                            &server.server_id,
                            "tool",
                        );
                        degraded.push((server.server_id.clone(), "tools"));
                    }
                }
            }
            if let Some(listed) = listing.prompts {
                match listed {
                    Ok(items) => {
                        families.entry("prompts").or_default().record_success();
                        last_good.insert((server.server_id.clone(), "prompts"));
                        for item in items {
                            if let Some(entry) = self.prompt_entry_from_value(server, item) {
                                let public_name = entry.public_name.clone();
                                insert_catalog_entry(
                                    &mut prompts,
                                    &mut collision_tombstones.prompts,
                                    public_name,
                                    entry,
                                    &server.server_id,
                                    "prompt",
                                );
                            }
                        }
                    }
                    Err(_) => {
                        let had_last_good = old_catalog
                            .last_good
                            .contains(&(server.server_id.clone(), "prompts"));
                        if had_last_good {
                            last_good.insert((server.server_id.clone(), "prompts"));
                        }
                        families
                            .entry("prompts")
                            .or_default()
                            .record_failure(had_last_good);
                        carry_stale_entries(
                            &old_catalog.prompts,
                            &mut prompts,
                            &mut collision_tombstones.prompts,
                            |entry| entry.server_id == server.server_id,
                            &server.server_id,
                            "prompt",
                        );
                        degraded.push((server.server_id.clone(), "prompts"));
                    }
                }
            }
            if let Some(listed) = listing.resources {
                match listed {
                    Ok(items) => {
                        families.entry("resources").or_default().record_success();
                        last_good.insert((server.server_id.clone(), "resources"));
                        for item in items {
                            if let Some(entry) = self.resource_entry_from_value(server, item) {
                                let public_uri = entry.public_uri.clone();
                                insert_catalog_entry(
                                    &mut resources,
                                    &mut collision_tombstones.resources,
                                    public_uri,
                                    entry,
                                    &server.server_id,
                                    "resource",
                                );
                            }
                        }
                    }
                    Err(_) => {
                        let had_last_good = old_catalog
                            .last_good
                            .contains(&(server.server_id.clone(), "resources"));
                        if had_last_good {
                            last_good.insert((server.server_id.clone(), "resources"));
                        }
                        families
                            .entry("resources")
                            .or_default()
                            .record_failure(had_last_good);
                        carry_stale_entries(
                            &old_catalog.resources,
                            &mut resources,
                            &mut collision_tombstones.resources,
                            |entry| entry.server_id == server.server_id,
                            &server.server_id,
                            "resource",
                        );
                        degraded.push((server.server_id.clone(), "resources"));
                    }
                }
            }
        }

        // A degraded family is not authoritative evidence that a prior
        // collision disappeared: the failed upstream may still expose the
        // colliding key. Reapply old tombstones after merging fresh and stale
        // entries, and clear them only when every attempted upstream for that
        // family listed successfully. Resource keys use a server-id-qualified
        // URI and cannot collide across servers, but retaining their defensive
        // duplicate-key tombstones here keeps all collision-checked maps on the
        // same fail-closed lifecycle.
        let mut collision_tombstone_overflow = BTreeSet::new();
        let tools_tombstone_limit = family_collision_tombstone_limit(
            families.get("tools"),
            self.validation.max_catalog_items_per_list,
        );
        if reconcile_collision_tombstones(
            &old_catalog.collision_tombstones.tools,
            &mut collision_tombstones.tools,
            &mut tools,
            families.get("tools"),
            tools_tombstone_limit,
            old_catalog.collision_tombstone_overflow.contains("tools"),
        ) {
            warn!(
                family = "tools",
                max_tombstones = tools_tombstone_limit,
                "MCP catalog collision history exceeded bounded retention; failing family closed until an authoritative refresh"
            );
            collision_tombstone_overflow.insert("tools");
        }
        let prompts_tombstone_limit = family_collision_tombstone_limit(
            families.get("prompts"),
            self.validation.max_catalog_items_per_list,
        );
        if reconcile_collision_tombstones(
            &old_catalog.collision_tombstones.prompts,
            &mut collision_tombstones.prompts,
            &mut prompts,
            families.get("prompts"),
            prompts_tombstone_limit,
            old_catalog.collision_tombstone_overflow.contains("prompts"),
        ) {
            warn!(
                family = "prompts",
                max_tombstones = prompts_tombstone_limit,
                "MCP catalog collision history exceeded bounded retention; failing family closed until an authoritative refresh"
            );
            collision_tombstone_overflow.insert("prompts");
        }
        let resources_tombstone_limit = family_collision_tombstone_limit(
            families.get("resources"),
            self.validation.max_catalog_items_per_list,
        );
        if reconcile_collision_tombstones(
            &old_catalog.collision_tombstones.resources,
            &mut collision_tombstones.resources,
            &mut resources,
            families.get("resources"),
            resources_tombstone_limit,
            old_catalog
                .collision_tombstone_overflow
                .contains("resources"),
        ) {
            warn!(
                family = "resources",
                max_tombstones = resources_tombstone_limit,
                "MCP catalog collision history exceeded bounded retention; failing family closed until an authoritative refresh"
            );
            collision_tombstone_overflow.insert("resources");
        }

        // A fully unavailable family (every attempted list failed, no last-good
        // state anywhere in the family) must not be published as an empty
        // catalog: that would misreport a total family outage as
        // healthy-and-empty for the whole cache TTL. It is marked on the
        // catalog instead, and requests for that family surface -32006 while
        // healthy families keep serving.
        let unavailable: BTreeSet<&'static str> = families
            .iter()
            .filter(|(_, stats)| stats.fully_unavailable())
            .map(|(family, _)| *family)
            .collect();
        for (server_id, family) in &degraded {
            warn!(
                server_id = %server_id,
                family,
                "MCP upstream catalog list failed; retaining last-good family state when available"
            );
        }

        // Baseline only the tools this refresh actually publishes, after
        // collision handling and tombstone reconciliation.
        for entry in tools.values_mut() {
            self.admit_tool_schema_baseline(entry);
        }

        let mut catalog = catalog_lock.write().await;
        let changed = catalog.tools.keys().collect::<HashSet<_>>() != tools.keys().collect()
            || catalog.prompts.keys().collect::<HashSet<_>>() != prompts.keys().collect()
            || catalog.resources.keys().collect::<HashSet<_>>() != resources.keys().collect()
            || catalog.tools.iter().any(|(name, old)| {
                tools
                    .get(name)
                    .is_some_and(|new| new.schema_hash != old.schema_hash)
            });
        catalog.tools = tools;
        catalog.prompts = prompts;
        catalog.resources = resources;
        catalog
            .degraded
            .retain(|(_, family)| *family == "resource_templates");
        catalog.degraded.extend(degraded);
        catalog
            .last_good
            .retain(|(_, family)| *family == "resource_templates");
        catalog.last_good.extend(last_good);
        catalog
            .unavailable
            .retain(|family| *family == "resource_templates");
        catalog.unavailable.extend(unavailable);
        catalog.collision_tombstones = collision_tombstones;
        catalog.collision_tombstone_overflow = collision_tombstone_overflow;
        if changed || catalog.version == 0 {
            catalog.version = catalog.version.saturating_add(1);
        }
        catalog.last_refreshed_at = Some(Instant::now());
        catalog.tools_refreshed_wall = Some(discovered_at);
        Ok(())
    }

    async fn refresh_resource_templates(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
        catalog_lock: &Arc<RwLock<McpCatalog>>,
    ) -> Result<(), String> {
        let old_catalog = catalog_lock.read().await.clone();
        let mut resource_templates = HashMap::new();
        // Same per-upstream degradation policy as refresh_catalog: a failing
        // upstream keeps its last-good templates stale instead of aborting the
        // refresh for every other upstream. Public template URIs are prefixed
        // with the server id, so carried entries cannot collide across servers.
        let mut degraded: Vec<String> = Vec::new();
        let mut last_good: BTreeSet<(String, &'static str)> = BTreeSet::new();
        let mut stats = FamilyRefreshStats::default();

        if self.discovery.aggregate_resources {
            // Same bounded per-server fan-out as `refresh_catalog`; results are
            // merged afterwards, and public template URIs are server-prefixed,
            // so merge order cannot change the catalog.
            let template_servers: Vec<&McpServerConfig> = self
                .servers
                .values()
                .filter(|server| server.enabled && server.expose_resources)
                .collect();
            let mut listings: Vec<ServerTemplateListing<'_>> =
                Vec::with_capacity(template_servers.len());
            for chunk in template_servers.chunks(MAX_CONCURRENT_SERVER_DISCOVERY) {
                let results = futures_util::future::join_all(chunk.iter().map(|server| {
                    self.request_upstream_list_pages(
                        ctx,
                        downstream_session_id,
                        server,
                        "resources/templates/list",
                        "resourceTemplates",
                    )
                }))
                .await;
                listings.extend(chunk.iter().copied().zip(results));
            }
            for (server, listed) in listings {
                match listed {
                    Ok(items) => {
                        stats.record_success();
                        last_good.insert((server.server_id.clone(), "resource_templates"));
                        for item in items {
                            if let Some(entry) =
                                self.resource_template_entry_from_value(server, item)
                            {
                                resource_templates.insert(entry.public_uri_template.clone(), entry);
                            }
                        }
                    }
                    Err(_) => {
                        let had_last_good = old_catalog
                            .last_good
                            .contains(&(server.server_id.clone(), "resource_templates"));
                        if had_last_good {
                            last_good.insert((server.server_id.clone(), "resource_templates"));
                        }
                        stats.record_failure(had_last_good);
                        for (public_uri_template, entry) in &old_catalog.resource_templates {
                            if entry.server_id != server.server_id {
                                continue;
                            }
                            resource_templates.insert(public_uri_template.clone(), entry.clone());
                        }
                        warn!(
                            server_id = %server.server_id,
                            family = "resource_templates",
                            "MCP upstream catalog list failed; retaining last-good family state when available"
                        );
                        degraded.push(server.server_id.clone());
                    }
                }
            }
        }

        // Total template outage with no last-good state (a prior successful —
        // possibly empty — list): keep the template catalog stale so the next
        // request retries, and surface -32006 instead of publishing an empty
        // template catalog.
        if stats.fully_unavailable() {
            return Err(format!(
                "all {attempted} MCP upstream resource template list requests failed",
                attempted = stats.attempted
            ));
        }

        let mut catalog = catalog_lock.write().await;
        let changed = catalog.resource_templates.keys().collect::<HashSet<_>>()
            != resource_templates.keys().collect();
        catalog.resource_templates = resource_templates;
        catalog
            .degraded
            .retain(|(_, family)| *family != "resource_templates");
        catalog.degraded.extend(
            degraded
                .into_iter()
                .map(|server_id| (server_id, "resource_templates")),
        );
        catalog
            .last_good
            .retain(|(_, family)| *family != "resource_templates");
        catalog.last_good.extend(last_good);
        if changed || catalog.version == 0 {
            catalog.version = catalog.version.saturating_add(1);
        }
        catalog.resource_templates_refreshed_at = Some(Instant::now());
        let attempted_at = catalog.resource_templates_refreshed_at;
        for server in self
            .servers
            .values()
            .filter(|server| server.enabled && server.expose_resources)
        {
            if let Some(attempted_at) = attempted_at {
                catalog
                    .resource_templates_last_attempted_at
                    .insert(server.server_id.clone(), attempted_at);
            }
        }
        Ok(())
    }

    async fn refresh_resource_templates_for_server(
        &self,
        ctx: &RequestContext,
        downstream_session_id: &str,
        server_id: &str,
        catalog_lock: &Arc<RwLock<McpCatalog>>,
    ) -> Result<(), String> {
        let server = self
            .servers
            .get(server_id)
            .filter(|server| server.enabled && server.expose_resources)
            .ok_or_else(|| format!("unknown or disabled MCP resource server {server_id:?}"))?;
        let items = match self
            .request_upstream_list_pages(
                ctx,
                downstream_session_id,
                server,
                "resources/templates/list",
                "resourceTemplates",
            )
            .await
        {
            Ok(items) => items,
            Err(error) => {
                let mut catalog = catalog_lock.write().await;
                catalog
                    .degraded
                    .insert((server_id.to_string(), "resource_templates"));
                return Err(error);
            }
        };
        let mut resource_templates = HashMap::new();
        for item in items {
            if let Some(entry) = self.resource_template_entry_from_value(server, item) {
                resource_templates.insert(entry.public_uri_template.clone(), entry);
            }
        }

        let mut catalog = catalog_lock.write().await;
        let old_keys = catalog
            .resource_templates
            .iter()
            .filter(|(_, entry)| entry.server_id == server_id)
            .map(|(public_uri, _)| public_uri)
            .collect::<HashSet<_>>();
        let changed = old_keys != resource_templates.keys().collect::<HashSet<_>>();
        catalog
            .resource_templates
            .retain(|_, entry| entry.server_id != server_id);
        catalog.resource_templates.extend(resource_templates);
        catalog
            .degraded
            .remove(&(server_id.to_string(), "resource_templates"));
        catalog
            .last_good
            .insert((server_id.to_string(), "resource_templates"));
        if changed || catalog.version == 0 {
            catalog.version = catalog.version.saturating_add(1);
        }
        Ok(())
    }

    fn tool_entry_from_value(
        &self,
        server: &McpServerConfig,
        item: Value,
        discovered_at: UtcTimestamp,
        old_catalog: &McpCatalog,
    ) -> Option<ToolCatalogEntry> {
        let parts = tool_definition_parts(
            server,
            &self.discovery.namespace_separator,
            self.validation.validate_tool_results,
            item,
        )?;
        Some(self.tool_entry_from_parts(server, parts, discovered_at, old_catalog))
    }

    /// A per-session catalog entry from session-independent tool parts: the
    /// discovery, schema-drift, and policy state is decided against this
    /// session's previous catalog.
    fn tool_entry_from_parts(
        &self,
        server: &McpServerConfig,
        parts: ToolDefinitionParts,
        discovered_at: UtcTimestamp,
        old_catalog: &McpCatalog,
    ) -> ToolCatalogEntry {
        let ToolDefinitionParts {
            public_name,
            upstream_name,
            input_schema,
            output_schema,
            title,
            description,
            annotations,
            input_validator,
            output_validator,
            schema_hash,
        } = parts;
        let policy_action = self.policy.action_for_tool(&public_name);
        let explicitly_configured = self.policy.tools.contains_key(&public_name);
        let schema_changed = old_catalog
            .tools
            .get(&public_name)
            .is_some_and(|old| old.schema_hash != schema_hash);
        let previously_hidden_by_discovery = old_catalog
            .tools
            .get(&public_name)
            .is_some_and(|old| old.hidden_by_discovery);
        let new_tool = !old_catalog.tools.contains_key(&public_name);
        // Schema-change hiding must persist across refreshes (the changed schema
        // becomes the new baseline, so `schema_changed` is only true on the first
        // refresh after the drift). Carry it forward stickily so the gate is not
        // lifted on the next refresh. This is what keeps explicitly-configured
        // tools hidden too: they can only become hidden via schema change (the
        // new-tool gate below exempts configured tools), so retaining their hidden
        // state here never traps a freshly-configured tool.
        let previously_hidden_by_schema_change = old_catalog
            .tools
            .get(&public_name)
            .is_some_and(|old| old.hidden_by_schema_change);
        // The instance-wide baseline is what makes the quarantine hold across
        // sessions: a fresh session has no old catalog, so without it the same
        // (or any other) principal could re-`initialize` and see a changed
        // tool as new.
        let schema_quarantine =
            self.existing_tool_schema_quarantine(&server.server_id, &public_name, &schema_hash);
        let quarantined_for_instance = schema_quarantine
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire));
        let hidden_by_schema_change = previously_hidden_by_schema_change
            || quarantined_for_instance
            || (schema_changed
                && self.discovery.on_schema_change == DiscoveryBehavior::HideUntilConfigured);
        let hidden_by_discovery = (previously_hidden_by_discovery && !explicitly_configured)
            || (new_tool
                && self.discovery.on_new_tool == DiscoveryBehavior::HideUntilConfigured
                && !explicitly_configured)
            || hidden_by_schema_change;
        let hidden_from_discovery =
            hidden_by_discovery || policy_action == PolicyAction::HideFromDiscovery;
        let enabled = policy_action == PolicyAction::Allow && !hidden_by_discovery;
        ToolCatalogEntry {
            public_name,
            upstream_name,
            server_id: server.server_id.clone(),
            namespace: server.namespace.clone(),
            input_schema,
            output_schema,
            title,
            description,
            annotations,
            enabled,
            hidden_by_discovery,
            hidden_from_discovery,
            hidden_by_schema_change,
            schema_quarantine,
            input_validator,
            output_validator,
            discovered_at,
            schema_hash,
        }
    }

    /// The established instance-wide quarantine flag for a tool, recording a
    /// schema change against it, or `None` when no baseline exists yet.
    ///
    /// Never allocates a baseline: a candidate entry may still be discarded by
    /// collision handling, and a name that is never published must not
    /// consume the bounded baseline table (see
    /// [`Self::admit_tool_schema_baseline`]). A different hash than the
    /// published baseline, from any session, sets the sticky quarantine under
    /// `discovery.on_schema_change: hide_until_configured`; only a
    /// configuration change (a new plugin instance) clears it.
    fn existing_tool_schema_quarantine(
        &self,
        server_id: &str,
        public_name: &str,
        schema_hash: &str,
    ) -> Option<Arc<AtomicBool>> {
        if self.discovery.on_schema_change != DiscoveryBehavior::HideUntilConfigured {
            return None;
        }
        let key = (server_id.to_string(), public_name.to_string());
        let mut baseline = self.tool_schema_baselines.get_mut(&key)?;
        if baseline.schema_hash != schema_hash {
            baseline.quarantined.store(true, Ordering::Release);
            baseline.schema_hash = schema_hash.to_string();
        }
        Some(Arc::clone(&baseline.quarantined))
    }

    /// Baseline a tool entry that survived collision handling into a refreshed
    /// catalog, attaching the shared quarantine flag.
    ///
    /// Only published entries reach this point, so discarded collision
    /// candidates never occupy the bounded table. When the table is full, a
    /// tool it does not already track cannot be baselined and fails closed:
    /// it is hidden like a schema-changed tool. A concurrent session that
    /// baselined the same tool first with a different schema quarantines it.
    fn admit_tool_schema_baseline(&self, entry: &mut ToolCatalogEntry) {
        if entry.schema_quarantine.is_some()
            || self.discovery.on_schema_change != DiscoveryBehavior::HideUntilConfigured
        {
            return;
        }
        let key = (entry.server_id.clone(), entry.public_name.clone());
        if !self.tool_schema_baselines.contains_key(&key)
            && self.tool_schema_baselines.len() >= self.max_tool_schema_baselines
        {
            warn_sampled!(
                server_id = %entry.server_id,
                "MCP tool schema baseline table is full; hiding a tool it cannot baseline"
            );
            entry.mark_schema_quarantined();
            return;
        }
        let flag = {
            let mut baseline =
                self.tool_schema_baselines
                    .entry(key)
                    .or_insert_with(|| ToolSchemaBaseline {
                        schema_hash: entry.schema_hash.clone(),
                        quarantined: Arc::new(AtomicBool::new(false)),
                    });
            if baseline.schema_hash != entry.schema_hash {
                baseline.quarantined.store(true, Ordering::Release);
                baseline.schema_hash = entry.schema_hash.clone();
            }
            Arc::clone(&baseline.quarantined)
        };
        if flag.load(Ordering::Acquire) {
            entry.mark_schema_quarantined();
        }
        entry.schema_quarantine = Some(flag);
    }

    fn prompt_entry_from_value(
        &self,
        server: &McpServerConfig,
        item: Value,
    ) -> Option<PromptCatalogEntry> {
        let name = item.get("name")?.as_str()?.to_string();
        let public_name = namespaced(
            &server.namespace,
            &self.discovery.namespace_separator,
            &name,
        );
        let arguments = match item.get("arguments") {
            Some(value) if value.is_array() => Some(value.clone()),
            _ => None,
        };
        let arguments_schema = item.get("argumentsSchema").cloned();
        Some(PromptCatalogEntry {
            public_name,
            upstream_name: name,
            server_id: server.server_id.clone(),
            namespace: server.namespace.clone(),
            title: item
                .get("title")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            description: item
                .get("description")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            arguments,
            arguments_schema,
        })
    }

    fn resource_entry_from_value(
        &self,
        server: &McpServerConfig,
        item: Value,
    ) -> Option<ResourceCatalogEntry> {
        let upstream_uri = item.get("uri")?.as_str()?.to_string();
        let public_uri = public_resource_uri(&server.server_id, &upstream_uri);
        Some(ResourceCatalogEntry {
            public_uri,
            canonical_upstream_uri: canonical_resource_uri(&upstream_uri),
            upstream_uri,
            server_id: server.server_id.clone(),
            namespace: server.namespace.clone(),
            name: item
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            description: item
                .get("description")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            mime_type: item
                .get("mimeType")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        })
    }

    fn resource_template_entry_from_value(
        &self,
        server: &McpServerConfig,
        item: Value,
    ) -> Option<ResourceTemplateCatalogEntry> {
        let upstream_uri_template = item.get("uriTemplate")?.as_str()?.to_string();
        let uri_template_regex = match uri_template_regex(&upstream_uri_template) {
            Ok(regex) => Arc::new(regex),
            Err(error) => {
                warn!(
                    server_id = %server.server_id,
                    uri_template_hash = %hash_str(&upstream_uri_template),
                    error = %error,
                    "Skipping MCP resource template with invalid URI template"
                );
                return None;
            }
        };
        let policy_pattern = ResourceUriPattern::new(&upstream_uri_template).map(Arc::new);
        Some(ResourceTemplateCatalogEntry {
            public_uri_template: public_resource_template_uri(
                &server.server_id,
                &upstream_uri_template,
            ),
            server_id: server.server_id.clone(),
            namespace: server.namespace.clone(),
            name: item
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            title: item
                .get("title")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            description: item
                .get("description")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            mime_type: item
                .get("mimeType")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            annotations: item.get("annotations").cloned(),
            icons: item.get("icons").cloned(),
            uri_template_regex,
            policy_pattern,
        })
    }

    fn synthetic_initialize_response(
        &self,
        envelope: &McpEnvelope,
        protocol_version: &str,
        downstream_session_id: &str,
    ) -> PluginResult {
        let mut capabilities = Map::new();
        // `listChanged` stays false until the gateway emits
        // `notifications/*/list_changed`: nothing sends one today (not on a
        // catalog refresh, not when a consumer's tool grants change), and a
        // client that trusted `true` would never re-list.
        if self.capabilities.advertise_tools {
            capabilities.insert("tools".to_string(), json!({"listChanged": false}));
        }
        if self.capabilities.advertise_resources {
            capabilities.insert("resources".to_string(), json!({"listChanged": false}));
        }
        if self.capabilities.advertise_prompts {
            capabilities.insert("prompts".to_string(), json!({"listChanged": false}));
        }
        if self.capabilities.advertise_logging {
            capabilities.insert("logging".to_string(), json!({}));
        }
        if self.capabilities.advertise_completions {
            capabilities.insert("completions".to_string(), json!({}));
        }
        if self.capabilities.advertise_tasks {
            capabilities.insert("tasks".to_string(), json!({}));
        }

        json_response(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": envelope.id.clone().unwrap_or(Value::Null),
                "result": {
                    "protocolVersion": protocol_version,
                    "capabilities": Value::Object(capabilities),
                    "serverInfo": {
                        "name": "ferrum-mcp-gateway",
                        "title": "Ferrum MCP Gateway",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            Some((
                &self.sessions.downstream_session_header,
                downstream_session_id,
            )),
        )
    }

    async fn aggregate_tools_list(
        &self,
        ctx: &mut RequestContext,
        envelope: &McpEnvelope,
        downstream_session_id: &str,
    ) -> PluginResult {
        if let Err(error) = self.ensure_catalog(ctx, downstream_session_id).await {
            return catalog_error_response(envelope.id.clone(), "MCP catalog unavailable", error);
        }
        let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
            return session_not_found_response();
        };
        let catalog = catalog_lock.read().await;
        if self.observability.emit_metadata {
            ctx.metadata.insert(
                "mcp.route_decision".to_string(),
                "synthetic_response".to_string(),
            );
            ctx.metadata.insert(
                "mcp.catalog_version".to_string(),
                catalog.version.to_string(),
            );
        }
        self.emit_catalog_degraded_metadata(ctx, &catalog);
        if let Some(response) = family_unavailable_error(&catalog, "tools", envelope.id.clone()) {
            return response;
        }
        // Per-consumer grants: a group-conditioned tool this request's
        // consumer is not granted is omitted entirely, whatever
        // `hide_denied_tools` says, so an agent never discovers a tool it may
        // not call. Resolved once per list from the current request's consumer.
        let grant_view = self
            .policy
            .has_grants()
            .then(|| self.policy.grant_view(ctx.identified_consumer.as_deref()));
        // An OpenAPI bridge tool whose operation method this route's
        // `allowed_methods` refuses can never be called, so it is not listed
        // either.
        let route_ctx: &RequestContext = ctx;
        let tools: Vec<PublicToolItem<'_>> = catalog
            .tools
            .values()
            .filter(|entry| {
                !entry.hidden_from_discovery
                    && !entry.schema_quarantined()
                    && (entry.enabled || !self.policy.hide_denied_tools)
                    && grant_view.as_ref().is_none_or(|view| {
                        self.policy
                            .grant_for_tool(&entry.public_name)
                            .is_none_or(|grant| grant.decide(view).is_ok())
                    })
                    && self.bridge_tool_allowed_on_route(route_ctx, entry)
            })
            .map(PublicToolItem::from_entry)
            .collect();
        // Serialized straight from the catalog's shared schemas: building a
        // `Value` per tool would deep-clone every input and output schema on
        // every `tools/list`.
        let response = ToolsListResponse {
            jsonrpc: "2.0",
            id: envelope.id.as_ref().unwrap_or(&Value::Null),
            result: ToolsListResult { tools },
        };
        match serde_json::to_string(&response) {
            Ok(body) => json_body_response(200, body, None),
            Err(_) => json_rpc_error(None, -32603, "MCP response serialization failed", None),
        }
    }

    async fn aggregate_prompts_list(
        &self,
        ctx: &mut RequestContext,
        envelope: &McpEnvelope,
        downstream_session_id: &str,
    ) -> PluginResult {
        if let Err(error) = self.ensure_catalog(ctx, downstream_session_id).await {
            return catalog_error_response(envelope.id.clone(), "MCP catalog unavailable", error);
        }
        let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
            return session_not_found_response();
        };
        let catalog = catalog_lock.read().await;
        if self.observability.emit_metadata {
            ctx.metadata.insert(
                "mcp.route_decision".to_string(),
                "synthetic_response".to_string(),
            );
            ctx.metadata.insert(
                "mcp.catalog_version".to_string(),
                catalog.version.to_string(),
            );
        }
        self.emit_catalog_degraded_metadata(ctx, &catalog);
        if let Some(response) = family_unavailable_error(&catalog, "prompts", envelope.id.clone()) {
            return response;
        }
        // A prompt the policy does not allow is never listed (and never routed:
        // see `route_prompt_get`).
        let prompts: Vec<Value> = catalog
            .prompts
            .values()
            .filter(|entry| {
                self.policy.action_for_prompt(&entry.public_name) == PolicyAction::Allow
            })
            .map(prompt_entry_to_public_value)
            .collect();
        json_response(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": envelope.id.clone().unwrap_or(Value::Null),
                "result": { "prompts": prompts }
            }),
            None,
        )
    }

    async fn aggregate_resources_list(
        &self,
        ctx: &mut RequestContext,
        envelope: &McpEnvelope,
        downstream_session_id: &str,
    ) -> PluginResult {
        if let Err(error) = self.ensure_catalog(ctx, downstream_session_id).await {
            return catalog_error_response(envelope.id.clone(), "MCP catalog unavailable", error);
        }
        let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
            return session_not_found_response();
        };
        let catalog = catalog_lock.read().await;
        if self.observability.emit_metadata {
            ctx.metadata.insert(
                "mcp.route_decision".to_string(),
                "synthetic_response".to_string(),
            );
            ctx.metadata.insert(
                "mcp.catalog_version".to_string(),
                catalog.version.to_string(),
            );
        }
        self.emit_catalog_degraded_metadata(ctx, &catalog);
        if let Some(response) = family_unavailable_error(&catalog, "resources", envelope.id.clone())
        {
            return response;
        }
        let resources: Vec<Value> = catalog
            .resources
            .values()
            .filter(|entry| self.resource_listing_allowed(entry))
            .map(resource_entry_to_public_value)
            .collect();
        json_response(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": envelope.id.clone().unwrap_or(Value::Null),
                "result": { "resources": resources }
            }),
            None,
        )
    }

    async fn aggregate_resource_templates_list(
        &self,
        ctx: &mut RequestContext,
        envelope: &McpEnvelope,
        downstream_session_id: &str,
    ) -> PluginResult {
        if let Err(error) = self
            .ensure_resource_templates(ctx, downstream_session_id)
            .await
        {
            return catalog_error_response(
                envelope.id.clone(),
                "MCP resource template catalog unavailable",
                error,
            );
        }
        let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
            return session_not_found_response();
        };
        let catalog = catalog_lock.read().await;
        let resource_templates: Vec<Value> = catalog
            .resource_templates
            .values()
            .filter(|entry| {
                self.policy.action_for_resource(&entry.public_uri_template) == PolicyAction::Allow
            })
            .map(resource_template_entry_to_public_value)
            .collect();
        if self.observability.emit_metadata {
            ctx.metadata.insert(
                "mcp.route_decision".to_string(),
                "synthetic_response".to_string(),
            );
            ctx.metadata.insert(
                "mcp.catalog_version".to_string(),
                catalog.version.to_string(),
            );
        }
        self.emit_catalog_degraded_metadata(ctx, &catalog);
        json_response(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": envelope.id.clone().unwrap_or(Value::Null),
                "result": { "resourceTemplates": resource_templates }
            }),
            None,
        )
    }

    async fn route_tool_call(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        envelope: &McpEnvelope,
        downstream_session_id: &str,
    ) -> PluginResult {
        // Defense-in-depth: aggregate batches classify `tools/call` before
        // dispatch, but keep this private guard ahead of catalog I/O so a
        // late path can never dial or refresh upstream discovery.
        if self.batch_forbids_upstream(ctx) {
            return PluginResult::Continue;
        }
        if let Err(error) = self.ensure_catalog(ctx, downstream_session_id).await {
            return catalog_error_response(envelope.id.clone(), "MCP catalog unavailable", error);
        }
        let public_name = match envelope
            .params
            .as_ref()
            .and_then(|params| params.get("name"))
            .and_then(Value::as_str)
        {
            Some(name) => name.to_string(),
            None => {
                return json_rpc_error(
                    envelope.id.clone(),
                    -32602,
                    "Invalid MCP tool call params",
                    None,
                );
            }
        };
        if self.observability.emit_metadata {
            let logged_name = bounded_metadata_identifier(&public_name);
            ctx.metadata
                .insert("mcp.public_tool_name".to_string(), logged_name.clone());
            ctx.metadata
                .insert("mcp.item_type".to_string(), "tool".to_string());
            ctx.metadata
                .insert("mcp.item_name".to_string(), logged_name);
        }
        let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
            return session_not_found_response();
        };
        let catalog = catalog_lock.read().await;
        self.emit_catalog_degraded_metadata(ctx, &catalog);
        if let Some(response) = family_unavailable_error(&catalog, "tools", envelope.id.clone()) {
            return response;
        }
        let Some(entry) = catalog.tools.get(&public_name).cloned() else {
            if self.observability.emit_metadata {
                ctx.metadata
                    .insert("mcp.catalog_hit".to_string(), "false".to_string());
                ctx.metadata
                    .insert("mcp.policy_decision".to_string(), "deny".to_string());
            }
            // With per-consumer grants configured, an unknown name answers
            // exactly like a tool the caller is not granted, so probing
            // `tools/call` cannot reveal which hidden tool names exist.
            if self.policy.has_grants() {
                return tool_call_denied(envelope.id.clone());
            }
            return json_rpc_error(envelope.id.clone(), -32003, "Unknown MCP tool", None);
        };
        drop(catalog);
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.catalog_hit".to_string(), "true".to_string());
            ctx.metadata
                .insert("mcp.server_id".to_string(), entry.server_id.clone());
            ctx.metadata.insert(
                "mcp.upstream_tool_name".to_string(),
                entry.upstream_name.clone(),
            );
            ctx.metadata.insert(
                "mcp.input_schema_hash".to_string(),
                entry.schema_hash.clone(),
            );
        }
        let policy_action = self.policy.action_for_tool(&public_name);
        if policy_action != PolicyAction::Allow || !entry.enabled || entry.schema_quarantined() {
            if self.observability.emit_metadata {
                ctx.metadata.insert(
                    "mcp.policy_decision".to_string(),
                    policy_action.as_policy_decision().to_string(),
                );
                self.note_route_decision(ctx, "deny");
            }
            return tool_call_denied(envelope.id.clone());
        }
        // Per-consumer grant, decided on the call path itself and not only by
        // `tools/list` filtering: a client that learned a tool name elsewhere
        // still cannot call a tool its consumer is not granted. Checked before
        // argument validation so an ungranted caller learns nothing about the
        // tool's input schema either.
        let grant = self.policy.grant_for_tool(&public_name);
        if let Some(grant) = grant {
            let view = self.policy.grant_view(ctx.identified_consumer.as_deref());
            if let Err(denial) = grant.decide(&view) {
                if self.observability.emit_metadata {
                    ctx.metadata.insert(
                        "mcp.policy_decision".to_string(),
                        denial.as_policy_decision().to_string(),
                    );
                    self.note_route_decision(ctx, "deny");
                }
                return tool_call_denied(envelope.id.clone());
            }
        }
        // The proxy's `allowed_methods` filter ran over the client's MCP
        // `POST`, never over the method an OpenAPI bridge tool dispatches, so
        // it is applied to the bridged method here: an operation the route
        // would refuse to a direct client is refused to a tool call too. It is
        // decided before argument validation, so a granted caller learns the
        // method refusal first and nothing about the operation's arguments.
        if !self.bridge_tool_allowed_on_route(ctx, &entry) {
            if self.observability.emit_metadata {
                ctx.metadata.insert(
                    "mcp.policy_decision".to_string(),
                    "method_not_allowed".to_string(),
                );
                self.note_route_decision(ctx, "deny");
            }
            return if self.policy.has_grants() {
                tool_call_denied(envelope.id.clone())
            } else {
                json_rpc_error(envelope.id.clone(), -32003, "Unknown MCP tool", None)
            };
        }
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.policy_decision".to_string(), "allow".to_string());
        }

        // Argument observation and argument validation are independent
        // settings, so the arguments are derived once for whichever of them is
        // configured. Observation must NOT inherit `validate_tool_arguments`:
        // an operator who turns schema validation off still gets the
        // `observability.log_argument_hash` / `log_raw_arguments` metadata the
        // configuration surface promises. Raw emission stays opt-in.
        let empty_arguments;
        let arguments = if self.validation.validate_tool_arguments
            || self.observability.log_argument_hash
            || self.observability.log_raw_arguments
        {
            match envelope
                .params
                .as_ref()
                .and_then(|params| params.get("arguments"))
            {
                Some(arguments) => Some(arguments),
                None => {
                    empty_arguments = json!({});
                    Some(&empty_arguments)
                }
            }
        } else {
            None
        };
        if let Some(arguments) = arguments {
            if self.observability.log_argument_hash {
                ctx.metadata
                    .insert("mcp.arguments_hash".to_string(), hash_value(arguments));
            }
            if self.observability.log_raw_arguments {
                let mut raw = arguments.to_string();
                if raw.len() > MAX_LOGGED_RAW_ARGUMENTS_BYTES {
                    let mut end = MAX_LOGGED_RAW_ARGUMENTS_BYTES;
                    while !raw.is_char_boundary(end) {
                        end -= 1;
                    }
                    // A fresh bounded copy: `truncate` would keep the full
                    // serialized allocation alive in request metadata.
                    raw = raw[..end].to_owned();
                    ctx.metadata
                        .insert("mcp.arguments_truncated".to_string(), "true".to_string());
                }
                ctx.metadata.insert("mcp.arguments".to_string(), raw);
            }
            if self.validation.validate_tool_arguments {
                match validate_json_schema(&entry.input_validator, arguments) {
                    Ok(()) => {
                        if self.observability.emit_metadata {
                            ctx.metadata
                                .insert("mcp.schema_validation".to_string(), "pass".to_string());
                        }
                    }
                    Err(_) => {
                        if self.observability.emit_metadata {
                            ctx.metadata
                                .insert("mcp.schema_validation".to_string(), "fail".to_string());
                            self.note_route_decision(ctx, "deny");
                        }
                        return json_rpc_error(
                            envelope.id.clone(),
                            -32602,
                            "Invalid MCP tool arguments",
                            None,
                        );
                    }
                }
            }
        }

        let Some(server) = self.servers.get(&entry.server_id) else {
            return json_rpc_error(
                envelope.id.clone(),
                -32002,
                "Unknown upstream MCP server",
                None,
            );
        };
        let response_resource_rewrite_possible =
            self.resource_response_rewrite_possible(&server.server_id);
        if response_resource_rewrite_possible {
            self.prepare_response_resource_bindings(ctx, downstream_session_id, &server.server_id)
                .await;
        }
        let pinned_output_validator = if self.validation.validate_tool_results {
            entry.output_validator.clone()
        } else {
            None
        };
        let validate_tool_results = pinned_output_validator.is_some();
        // Pin the exact compiled validator for this routed call. Final-body
        // enforcement must not re-resolve identity through public
        // `mcp.response_rewrite.*` metadata or a later catalog refresh.
        ctx.mcp_validate_tool_result = pinned_output_validator;
        if let Some(bridge) = server.bridge() {
            return self.route_bridge_tool_call(ctx, headers, envelope, &entry, bridge, grant);
        }
        let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
            return session_not_found_response();
        };
        let catalog_version = catalog_lock.read().await.version;
        if let Err(error) = self
            .ensure_upstream_initialized(downstream_session_id, &server.server_id, ctx)
            .await
        {
            return json_rpc_error(
                envelope.id.clone(),
                -32005,
                "Upstream MCP session unavailable",
                Some(error),
            );
        }
        self.set_route_to_server(ctx, headers, server, Some(downstream_session_id));
        Self::mark_request_rewrite(
            ctx,
            headers,
            RequestRewrite {
                method: "tools/call",
                param: "name",
                public_value: &public_name,
                upstream_value: &entry.upstream_name,
                server_id: &entry.server_id,
                downstream_session_id,
                catalog_version,
                response_resource_rewrite_possible,
                validate_tool_results,
            },
        );
        self.record_admission(
            ctx,
            headers,
            envelope,
            &server.server_id,
            Some(
                McpAdmittedTarget::with_arguments("name", &entry.upstream_name, envelope)
                    .with_grant(grant)
                    .with_schema_quarantine(entry.schema_quarantine.clone()),
            ),
        );
        PluginResult::Continue
    }

    async fn route_prompt_get(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        envelope: &McpEnvelope,
        downstream_session_id: &str,
    ) -> PluginResult {
        // Defense-in-depth: see `route_tool_call`. Keep ahead of catalog I/O.
        if self.batch_forbids_upstream(ctx) {
            return PluginResult::Continue;
        }
        if let Err(error) = self.ensure_catalog(ctx, downstream_session_id).await {
            return catalog_error_response(envelope.id.clone(), "MCP catalog unavailable", error);
        }
        let public_name = match envelope
            .params
            .as_ref()
            .and_then(|params| params.get("name"))
            .and_then(Value::as_str)
        {
            Some(name) => name.to_string(),
            None => {
                return json_rpc_error(
                    envelope.id.clone(),
                    -32602,
                    "Invalid MCP prompt params",
                    None,
                );
            }
        };
        let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
            return session_not_found_response();
        };
        let catalog = catalog_lock.read().await;
        self.emit_catalog_degraded_metadata(ctx, &catalog);
        if let Some(response) = family_unavailable_error(&catalog, "prompts", envelope.id.clone()) {
            return response;
        }
        let Some(entry) = catalog.prompts.get(&public_name).cloned() else {
            return json_rpc_error(envelope.id.clone(), -32008, "Unknown MCP prompt", None);
        };
        drop(catalog);
        // Prompt policy is decided before any upstream initialize or dispatch,
        // exactly like a tool's action.
        if self.policy.action_for_prompt(&public_name) != PolicyAction::Allow {
            self.note_item_policy_denial(ctx, "prompt");
            return json_rpc_error(
                envelope.id.clone(),
                -32001,
                "MCP prompt request denied by gateway policy",
                None,
            );
        }
        let Some(server) = self.servers.get(&entry.server_id) else {
            return json_rpc_error(
                envelope.id.clone(),
                -32002,
                "Unknown upstream MCP server",
                None,
            );
        };
        let response_resource_rewrite_possible =
            self.resource_response_rewrite_possible(&server.server_id);
        if response_resource_rewrite_possible {
            self.prepare_response_resource_bindings(ctx, downstream_session_id, &server.server_id)
                .await;
        }
        let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
            return session_not_found_response();
        };
        let catalog_version = catalog_lock.read().await.version;
        if let Err(error) = self
            .ensure_upstream_initialized(downstream_session_id, &server.server_id, ctx)
            .await
        {
            return json_rpc_error(
                envelope.id.clone(),
                -32005,
                "Upstream MCP session unavailable",
                Some(error),
            );
        }
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.item_type".to_string(), "prompt".to_string());
            ctx.metadata
                .insert("mcp.prompt_name".to_string(), public_name.clone());
            ctx.metadata
                .insert("mcp.server_id".to_string(), entry.server_id.clone());
            ctx.metadata.insert(
                "mcp.upstream_prompt_name".to_string(),
                entry.upstream_name.clone(),
            );
        }
        self.set_route_to_server(ctx, headers, server, Some(downstream_session_id));
        Self::mark_request_rewrite(
            ctx,
            headers,
            RequestRewrite {
                method: "prompts/get",
                param: "name",
                public_value: &public_name,
                upstream_value: &entry.upstream_name,
                server_id: &entry.server_id,
                downstream_session_id,
                catalog_version,
                response_resource_rewrite_possible,
                validate_tool_results: false,
            },
        );
        self.record_admission(
            ctx,
            headers,
            envelope,
            &server.server_id,
            Some(McpAdmittedTarget::with_arguments(
                "name",
                &entry.upstream_name,
                envelope,
            )),
        );
        PluginResult::Continue
    }

    async fn route_resource_read(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        envelope: &McpEnvelope,
        downstream_session_id: &str,
    ) -> PluginResult {
        // Defense-in-depth: see `route_tool_call`. Keep ahead of catalog I/O.
        if self.batch_forbids_upstream(ctx) {
            return PluginResult::Continue;
        }
        let catalog_error = match self.ensure_catalog(ctx, downstream_session_id).await {
            Ok(()) => None,
            Err(McpCatalogError::SessionNotFound) => return session_not_found_response(),
            Err(error) => Some(error),
        };
        let public_uri = match envelope
            .params
            .as_ref()
            .and_then(|params| params.get("uri"))
            .and_then(Value::as_str)
        {
            Some(uri) => uri.to_string(),
            None => {
                return json_rpc_error(
                    envelope.id.clone(),
                    -32602,
                    "Invalid MCP resource params",
                    None,
                );
            }
        };
        let route = if catalog_error.is_none() {
            let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
                return session_not_found_response();
            };
            let catalog = catalog_lock.read().await;
            self.emit_catalog_degraded_metadata(ctx, &catalog);
            catalog.resources.get(&public_uri).map(|entry| {
                (
                    entry.server_id.clone(),
                    entry.upstream_uri.clone(),
                    catalog.version,
                )
            })
        } else {
            None
        };
        // Tool/prompt response preparation may have populated templates for
        // just the selected server. Honor a fresh URI returned from that cache
        // before attempting an all-server refresh: an unrelated resource server
        // that does not implement template discovery must not make the freshly
        // returned URI unreadable. When the template catalog TTL has expired,
        // refresh the selected server before accepting the cached template so
        // removed templates do not remain routable.
        let cached_template_route = if route.is_none() {
            let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
                return session_not_found_response();
            };
            let cached_route = {
                let catalog = catalog_lock.read().await;
                resource_template_route(&catalog, &public_uri).map(|(server_id, upstream_uri)| {
                    (
                        server_id,
                        upstream_uri,
                        catalog.version,
                        catalog.resource_templates_are_stale(self.discovery.cache_ttl),
                    )
                })
            };
            match cached_route {
                Some((server_id, upstream_uri, catalog_version, false)) => {
                    Some((server_id, upstream_uri, catalog_version))
                }
                Some((server_id, _, _, true)) => {
                    // The response-binding refresh path records a per-server
                    // attempt before I/O, preventing repeated requests to an
                    // unsupported or temporarily unavailable upstream. It is
                    // deliberately fail-open here: this route was previously
                    // discovered and remains safer than making a transient
                    // discovery outage break a long-lived session. A successful
                    // refresh still removes routes the upstream withdrew.
                    self.prepare_response_resource_bindings(ctx, downstream_session_id, &server_id)
                        .await;
                    let catalog = catalog_lock.read().await;
                    match resource_template_route(&catalog, &public_uri) {
                        Some((server_id, upstream_uri)) => {
                            Some((server_id, upstream_uri, catalog.version))
                        }
                        None => {
                            return json_rpc_error(
                                envelope.id.clone(),
                                -32007,
                                "Unknown MCP resource",
                                None,
                            );
                        }
                    }
                }
                None => None,
            }
        } else {
            None
        };
        let (server_id, upstream_uri, catalog_version) = match route.or(cached_template_route) {
            Some(route) => route,
            None => {
                if let Err(error) = self
                    .ensure_resource_templates(ctx, downstream_session_id)
                    .await
                {
                    return catalog_error_response(
                        envelope.id.clone(),
                        "MCP resource template catalog unavailable",
                        error,
                    );
                }
                let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
                    return session_not_found_response();
                };
                let catalog = catalog_lock.read().await;
                let Some((server_id, upstream_uri)) =
                    resource_template_route(&catalog, &public_uri)
                else {
                    if let Some(response) =
                        family_unavailable_error(&catalog, "resources", envelope.id.clone())
                    {
                        return response;
                    }
                    if let Some(error) = catalog_error {
                        return catalog_error_response(
                            envelope.id.clone(),
                            "MCP catalog unavailable",
                            error,
                        );
                    }
                    return json_rpc_error(
                        envelope.id.clone(),
                        -32007,
                        "Unknown MCP resource",
                        None,
                    );
                };
                (server_id, upstream_uri, catalog.version)
            }
        };
        // Resource policy is decided once the read resolved to an upstream
        // binding, before any upstream initialize or dispatch. Configured
        // denies are decided from configuration; when a default-derived deny
        // depends on an exact-resource catalog this server never listed, the
        // read fails closed rather than treating the missing binding as absent.
        let resource_action = {
            let Some(catalog_lock) = self.catalog_for_session(downstream_session_id) else {
                return session_not_found_response();
            };
            let catalog = catalog_lock.read().await;
            self.resource_read_action(&catalog, &public_uri, &server_id, &upstream_uri)
        };
        let Some(resource_action) = resource_action else {
            self.note_item_policy_denial(ctx, "resource");
            return json_rpc_error(
                envelope.id.clone(),
                -32006,
                "MCP catalog unavailable",
                Some(
                    "the resource policy cannot be decided because this server's resources list has never succeeded"
                        .to_string(),
                ),
            );
        };
        if resource_action != PolicyAction::Allow {
            self.note_item_policy_denial(ctx, "resource");
            return json_rpc_error(
                envelope.id.clone(),
                -32001,
                "MCP resource read denied by gateway policy",
                None,
            );
        }
        let Some(server) = self.servers.get(&server_id) else {
            return json_rpc_error(
                envelope.id.clone(),
                -32002,
                "Unknown upstream MCP server",
                None,
            );
        };
        if let Err(error) = self
            .ensure_upstream_initialized(downstream_session_id, &server.server_id, ctx)
            .await
        {
            return json_rpc_error(
                envelope.id.clone(),
                -32005,
                "Upstream MCP session unavailable",
                Some(error),
            );
        }
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.item_type".to_string(), "resource".to_string());
            ctx.metadata.insert(
                "mcp.resource_uri".to_string(),
                bounded_metadata_identifier(&public_uri),
            );
            ctx.metadata
                .insert("mcp.server_id".to_string(), server_id.clone());
            ctx.metadata.insert(
                "mcp.upstream_resource_uri".to_string(),
                bounded_metadata_identifier(&upstream_uri),
            );
        }
        self.set_route_to_server(ctx, headers, server, Some(downstream_session_id));
        Self::mark_request_rewrite(
            ctx,
            headers,
            RequestRewrite {
                method: "resources/read",
                param: "uri",
                public_value: &public_uri,
                upstream_value: &upstream_uri,
                server_id: &server_id,
                downstream_session_id,
                catalog_version,
                response_resource_rewrite_possible: self
                    .resource_response_rewrite_possible(&server_id),
                validate_tool_results: false,
            },
        );
        self.record_admission(
            ctx,
            headers,
            envelope,
            &server_id,
            Some(McpAdmittedTarget::without_arguments("uri", &upstream_uri)),
        );
        PluginResult::Continue
    }

    /// The policy action for a `resources/read` that resolved to
    /// `(server_id, upstream_uri)`, or `None` when it cannot be decided.
    ///
    /// An explicit `policy.resources` entry for the requested public URI wins.
    /// Otherwise any configured exact or template deny covering the resolved
    /// upstream URI denies — decided from configuration, so a deny never
    /// fails open because this session's catalog lacks the binding. Then every
    /// discovered binding of the same upstream URI decides and any deny wins:
    /// each exact resource of that server with that upstream URI AND each
    /// matching enabled template. A read with no binding falls back to
    /// `policy.default_resource_action`.
    ///
    /// "The same upstream URI" means the same resource: denies are compared
    /// with every form of the URI ([`ResourceUriForms`]), because the upstream
    /// may decode or normalize it before its lookup. A URI with no such form is
    /// refused while this policy can refuse anything.
    ///
    /// With a non-allow default, a read bound only by templates must also stay
    /// inside them once its URI is decoded and resolved
    /// ([`Self::allow_covers_resolved_resource`]); otherwise it names a resource
    /// no entry allows and the default decides.
    ///
    /// With a non-allow default, an exact resource that was never discovered
    /// would deny a read routed through an allowed template; when this
    /// server's exact-resource list has never succeeded that cannot be ruled
    /// out, so the decision is `None` and the read fails closed.
    fn resource_read_action(
        &self,
        catalog: &McpCatalog,
        public_uri: &str,
        server_id: &str,
        upstream_uri: &str,
    ) -> Option<PolicyAction> {
        if let Some(action) = self.policy.resources.get(public_uri) {
            return Some(*action);
        }
        if !self.policy.may_deny_resources() {
            return Some(PolicyAction::Allow);
        }
        let Some(forms) = ResourceUriForms::of(upstream_uri) else {
            return Some(PolicyAction::Deny);
        };
        if self.policy.configured_resource_deny(server_id, &forms) {
            return Some(PolicyAction::Deny);
        }
        let mut exact_bound = false;
        for entry in catalog.resources.values().filter(|entry| {
            entry.server_id == server_id
                && (entry.upstream_uri == upstream_uri
                    || entry
                        .canonical_upstream_uri
                        .as_deref()
                        .is_some_and(|canonical| forms.contains(canonical)))
        }) {
            exact_bound |= entry.upstream_uri == upstream_uri;
            let action = self.policy.action_for_resource(&entry.public_uri);
            if action != PolicyAction::Allow {
                return Some(action);
            }
        }
        let mut template_bound = false;
        for entry in catalog.resource_templates.values() {
            if entry.server_id != server_id {
                continue;
            }
            let routes = entry.uri_template_regex.is_match(upstream_uri);
            if !routes
                && !entry
                    .policy_pattern
                    .as_deref()
                    .is_some_and(|pattern| pattern.matches(&forms))
            {
                continue;
            }
            template_bound |= routes;
            let action = self.policy.action_for_resource(&entry.public_uri_template);
            if action != PolicyAction::Allow {
                return Some(action);
            }
        }
        if !exact_bound && !template_bound {
            return Some(self.policy.default_resource_action);
        }
        if !exact_bound && self.policy.default_resource_action != PolicyAction::Allow {
            if !self.allow_covers_resolved_resource(catalog, server_id, upstream_uri) {
                return Some(self.policy.default_resource_action);
            }
            if !catalog
                .last_good
                .contains(&(server_id.to_string(), "resources"))
            {
                return None;
            }
        }
        Some(PolicyAction::Allow)
    }

    /// Whether an allowed template or an allowed exact resource of `server_id`
    /// covers every resource `upstream_uri` names once it is decoded and
    /// resolved ([`ResourceUriReadings`]).
    fn allow_covers_resolved_resource(
        &self,
        catalog: &McpCatalog,
        server_id: &str,
        upstream_uri: &str,
    ) -> bool {
        let allowed =
            |public_key: &str| self.policy.action_for_resource(public_key) == PolicyAction::Allow;
        ResourceUriReadings::of(upstream_uri).is_some_and(|readings| {
            readings.iter().all(|(reading, form)| {
                catalog.resource_templates.values().any(|entry| {
                    entry.server_id == server_id
                        && entry
                            .policy_pattern
                            .as_deref()
                            .is_some_and(|pattern| pattern.covers((reading, form)))
                        && allowed(&entry.public_uri_template)
                }) || catalog.resources.values().any(|entry| {
                    entry.server_id == server_id
                        && entry.canonical_upstream_uri.as_deref() == Some(form)
                        && allowed(&entry.public_uri)
                })
            })
        })
    }

    /// Whether `resources/list` publishes an exact resource: the decision a
    /// `resources/read` of its own public URI gets, from configuration alone
    /// (its explicit entry, then any configured exact or template deny, then
    /// the default), so the listing never depends on the template catalog.
    fn resource_listing_allowed(&self, entry: &ResourceCatalogEntry) -> bool {
        if let Some(action) = self.policy.resources.get(&entry.public_uri) {
            return *action == PolicyAction::Allow;
        }
        self.policy.default_resource_action == PolicyAction::Allow
            && (!self.policy.has_configured_resource_denies()
                || ResourceUriForms::of(&entry.upstream_uri).is_some_and(|forms| {
                    !self
                        .policy
                        .configured_resource_deny(&entry.server_id, &forms)
                }))
    }

    /// Metadata for a prompt / resource request refused by policy.
    fn note_item_policy_denial(&self, ctx: &mut RequestContext, item_type: &str) {
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.item_type".to_string(), item_type.to_string());
            ctx.metadata
                .insert("mcp.policy_decision".to_string(), "deny".to_string());
            self.note_route_decision(ctx, "deny");
        }
    }

    fn handle_transparent_post(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        envelope: &McpEnvelope,
    ) -> PluginResult {
        let Some(server) = self.primary_server() else {
            // Reached from both the singleton and the whole-batch transparent
            // route, neither of which passes this terminal through the
            // aggregate dispatch restore, so it echoes its own id token here.
            return restore_response_id(
                json_rpc_error(
                    envelope.id.clone(),
                    -32002,
                    "Unknown upstream MCP server",
                    None,
                ),
                envelope.raw_id.as_deref(),
            );
        };
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.server_id".to_string(), server.server_id.clone());
        }
        let downstream_session_id = self.downstream_session_id_from_headers(headers);
        self.set_route_to_server(ctx, headers, server, downstream_session_id.as_deref());
        PluginResult::Continue
    }

    async fn handle_jsonrpc_batch(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        batch: &[BatchMember],
    ) -> PluginResult {
        // Whole-body byte, empty-array, and member-count admission already ran
        // on the raw wire bytes in `admit_raw_jsonrpc_batch`; per-member
        // shape/size defects are per-item errors from here on.
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.batch".to_string(), "true".to_string());
            ctx.metadata
                .insert("mcp.batch_size".to_string(), batch.len().to_string());
        }

        if self.mode == McpGatewayMode::TransparentProxy {
            return self.handle_transparent_jsonrpc_batch(ctx, headers, batch);
        }

        self.handle_aggregate_jsonrpc_batch(ctx, headers, batch)
            .await
    }

    /// Transparent batches keep one upstream and therefore Continue through the
    /// normal proxy/plugin chain after every member passes the same envelope
    /// rules as a singleton. Partial rewrite/forward is impossible for an HTTP
    /// batch body, so any invalid member fails closed into a synthetic per-item
    /// error array (valid siblings are not forwarded either) rather than
    /// dialing upstream under weaker policy.
    fn handle_transparent_jsonrpc_batch(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        batch: &[BatchMember],
    ) -> PluginResult {
        let mut envelopes = Vec::with_capacity(batch.len());
        let mut invalid = false;
        let mut responses = Vec::with_capacity(batch.len());

        for item in batch {
            match self.validate_batch_member(item) {
                Ok(envelope) => {
                    if matches!(
                        envelope.message_kind,
                        McpMessageKind::Response | McpMessageKind::ErrorResponse
                    ) {
                        invalid = true;
                        responses.push(json_rpc_error_value(
                            envelope.id.clone(),
                            -32600,
                            "Invalid MCP JSON-RPC request",
                        ));
                        envelopes.push(None);
                    } else {
                        self.emit_envelope_metadata(ctx, &envelope);
                        let protocol_version =
                            self.mark_protocol_version(ctx, headers, Some(&envelope));
                        // Exact singleton parity: a post-initialize member on an
                        // unsupported MCP-Protocol-Version is rejected here too,
                        // so a batch cannot smuggle an unsupported version past
                        // the gate the equivalent singleton enforces. Rejecting
                        // the whole HTTP request is the only fail-closed option
                        // — an HTTP batch body cannot be partially forwarded.
                        if let Some(response) = self.unsupported_protocol_version_response(
                            ctx,
                            &envelope,
                            protocol_version.as_deref(),
                        ) {
                            // Drop any staged per-item state, then restate the
                            // deny decision so the rejection stays observable.
                            self.clear_batch_item_routing_state(ctx);
                            self.restore_batch_request_metadata(ctx, headers, &BTreeSet::new());
                            self.note_route_decision(ctx, "deny");
                            return restore_response_id(response, envelope.raw_id.as_deref());
                        }
                        responses.push(Value::Null);
                        envelopes.push(Some(envelope));
                    }
                }
                Err(error) => {
                    invalid = true;
                    responses.push(error);
                    envelopes.push(None);
                }
            }
        }

        if invalid {
            let response_values = responses
                .into_iter()
                .zip(envelopes.iter())
                .zip(batch.iter())
                .filter_map(|((slot, envelope), item)| match envelope {
                    // A valid notification never receives a JSON-RPC response,
                    // even when an invalid sibling prevents the whole HTTP
                    // batch from being forwarded.
                    Some(envelope)
                        if matches!(envelope.message_kind, McpMessageKind::Notification) =>
                    {
                        None
                    }
                    Some(envelope) => Some((
                        item.raw_id(),
                        json_rpc_error_value(
                            envelope.id.clone(),
                            -32600,
                            "JSON-RPC batch was not forwarded because a sibling member was invalid",
                        ),
                    )),
                    None => Some((item.raw_id(), slot)),
                });
            // Apply the response budget while the synthetic array is assembled,
            // not after serializing the entire result. Admitted member ids are
            // bounded by the request/item caps, but their combined reflected
            // size may still be much larger than max_batch_response_bytes.
            // Serializing the whole array before checking that cap would let an
            // invalid transparent batch allocate beyond the configured response
            // budget even though the client ultimately receives only a bounded
            // error.
            let mut bounded_responses = Vec::new();
            let mut response_bytes = 2usize;
            for (raw_id, value) in response_values {
                if let Err(response) = self.push_bounded_batch_response(
                    &mut bounded_responses,
                    &mut response_bytes,
                    raw_id,
                    value,
                ) {
                    self.clear_batch_item_routing_state(ctx);
                    self.restore_batch_request_metadata(ctx, headers, &BTreeSet::new());
                    self.note_route_decision(ctx, "synthetic_response");
                    return response;
                }
            }
            self.clear_batch_item_routing_state(ctx);
            self.restore_batch_request_metadata(ctx, headers, &BTreeSet::new());
            self.note_route_decision(ctx, "synthetic_response");
            return self.bounded_batch_json_response(bounded_responses);
        }

        // Every member is independently valid. Route once to the single
        // upstream so later before_proxy / request-body / after_proxy plugins
        // still observe the same Continue path as a singleton MCP POST.
        let route_envelope = envelopes
            .into_iter()
            .flatten()
            .next()
            .unwrap_or(McpEnvelope {
                jsonrpc: "2.0".to_string(),
                id: None,
                raw_id: None,
                raw_cancel_id: None,
                method: None,
                params: None,
                message_kind: McpMessageKind::Notification,
            });
        // The forwarded body is the whole batch, not `route_envelope`, so no
        // single member may describe the request: drop every member-scoped key
        // the loop stamped (otherwise `mcp.method` and friends would report the
        // *last* member while the route was chosen from the *first*) and keep
        // only the request-level summary before Continuing.
        self.clear_batch_item_routing_state(ctx);
        self.restore_batch_request_metadata(ctx, headers, &BTreeSet::new());
        self.handle_transparent_post(ctx, headers, &route_envelope)
    }

    /// Aggregate batches assemble gateway-handled (synthetic) member results.
    /// Known upstream-routed methods (`tools/call`, `prompts/get`,
    /// `resources/read`) are rejected *before* dispatch — ahead of session
    /// touch, catalog refresh, policy/schema work, and any network I/O — so a
    /// cold versus warm catalog cannot change the fail-closed `-32009`
    /// outcome. Unknown/passthrough members that still resolve to upstream
    /// routing remain covered by the private `mcp_batch_forbids_upstream`
    /// guard: executing a `Continue` inside `before_proxy` would bypass later
    /// plugin phases (`a2a_gateway`, `mesh_route_dispatch`, `ai_semantic_cache`,
    /// request transformers, final request-body hooks, and normal proxy
    /// response phases). Multi-upstream or mixed synthetic+upstream shapes
    /// cannot be represented by one HTTP exchange under full policy, so those
    /// members must be issued as singleton requests.
    ///
    /// Session-lifecycle members (`initialize`) are rejected *before* dispatch.
    /// Session minting and the eviction it can trigger are not transactional
    /// across batch members: a later ambiguity or a `max_batch_response_bytes`
    /// failure would leave a hidden session behind, and removing a
    /// newly minted session cannot restore one that its admission evicted. The
    /// supported contract is therefore that `initialize` is a singleton HTTP
    /// request, and no batch may mint or evict a downstream session or stamp a
    /// session response header. Ordinary gateway-handled batch members may
    /// still refresh an existing session's idle lifetime, just like equivalent
    /// singletons.
    async fn handle_aggregate_jsonrpc_batch(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        batch: &[BatchMember],
    ) -> PluginResult {
        let mut responses = Vec::new();
        // Exact serialized size of the response array accumulated so far:
        // opening + closing brackets plus each serialized item and comma.
        // Tracking this incrementally avoids cloning and reserializing every
        // prior response for each new batch member.
        let mut response_bytes = 2usize;
        let mut saw_response_bearing = false;
        let mut blocked_upstream_notification = false;
        let mut blocked_lifecycle_notification = false;
        let mut failed_notification = false;
        // Bounded union of every member's catalog-degradation state. The key is
        // request-level observability, but it is *produced* per member and the
        // per-item reset clears it, so it is accumulated here instead of being
        // left at whichever member happened to run last. Cardinality is fixed:
        // at most (configured servers x catalog families) `server:family` pairs.
        let mut catalog_degraded: BTreeSet<String> = BTreeSet::new();
        let inbound_headers = headers.clone();

        for item in batch {
            // Each member starts from the inbound request headers and a cleared
            // per-item routing/rewrite state so no sibling's route override,
            // trusted tool rewrite, response binding, or injected header can
            // influence this member's dispatch decision.
            *headers = inbound_headers.clone();
            self.clear_batch_item_routing_state(ctx);
            ctx.mcp_batch_forbids_upstream = true;

            let envelope = match self.validate_batch_member(item) {
                Ok(envelope) => envelope,
                Err(error) => {
                    saw_response_bearing = true;
                    if let Err(response) = self.push_bounded_batch_response(
                        &mut responses,
                        &mut response_bytes,
                        item.raw_id(),
                        error,
                    ) {
                        return self.fail_batch_closed(ctx, headers, &inbound_headers, response);
                    }
                    continue;
                }
            };
            if matches!(
                envelope.message_kind,
                McpMessageKind::Response | McpMessageKind::ErrorResponse
            ) {
                saw_response_bearing = true;
                if let Err(response) = self.push_bounded_batch_response(
                    &mut responses,
                    &mut response_bytes,
                    item.raw_id(),
                    json_rpc_error_value(
                        envelope.id.clone(),
                        -32600,
                        "Invalid MCP JSON-RPC request",
                    ),
                ) {
                    return self.fail_batch_closed(ctx, headers, &inbound_headers, response);
                }
                continue;
            }

            let is_notification = matches!(envelope.message_kind, McpMessageKind::Notification);
            let method = envelope.method.as_deref().unwrap_or_default();

            // Reject session lifecycle before any dispatch so a batch initialize
            // can never mint a session (or evict an existing live one) before a
            // later member or response-admission failure.
            if method == "initialize" {
                if is_notification {
                    blocked_lifecycle_notification = true;
                    continue;
                }
                saw_response_bearing = true;
                if let Err(response) = self.push_bounded_batch_response(
                    &mut responses,
                    &mut response_bytes,
                    item.raw_id(),
                    json_rpc_error_value(
                        envelope.id.clone(),
                        MCP_BATCH_SESSION_LIFECYCLE_AMBIGUOUS,
                        "MCP initialize must be a singleton request, not a JSON-RPC batch member",
                    ),
                ) {
                    return self.fail_batch_closed(ctx, headers, &inbound_headers, response);
                }
                continue;
            }

            // Reject known upstream-routed methods before any dispatch so a
            // cold/stale catalog cannot dial discovery, touch the session, run
            // policy/schema work, or return a cache-dependent error ahead of the
            // deterministic -32009 singleton-routing boundary. Notification forms
            // omit a response element; request forms append -32009 per item.
            if aggregate_method_requires_upstream_routing(method) {
                if is_notification {
                    blocked_upstream_notification = true;
                    continue;
                }
                saw_response_bearing = true;
                if let Err(response) = self.push_bounded_batch_response(
                    &mut responses,
                    &mut response_bytes,
                    item.raw_id(),
                    json_rpc_error_value(
                        envelope.id.clone(),
                        MCP_BATCH_UPSTREAM_ROUTING_UNSUPPORTED,
                        "Aggregate JSON-RPC batch member requires singleton upstream routing",
                    ),
                ) {
                    return self.fail_batch_closed(ctx, headers, &inbound_headers, response);
                }
                continue;
            }

            // `dispatch_post_envelope` stamps this member's envelope metadata.
            let result = self.dispatch_post_envelope(ctx, headers, &envelope).await;
            // Take this member's degraded set before the next iteration's reset
            // drops it, so the request-level summary is the union across members
            // rather than the last member's view.
            if let Some(item_degraded) = ctx.metadata.remove("mcp.catalog_degraded") {
                for pair in item_degraded.split(',').filter(|pair| !pair.is_empty()) {
                    catalog_degraded.insert(pair.to_string());
                }
            }
            match classify_batch_item_result(
                result,
                envelope.id.clone(),
                is_notification,
                &self.sessions.downstream_session_header,
            ) {
                BatchItemOutcome::Notification => {}
                BatchItemOutcome::FailedNotification => {
                    failed_notification = true;
                }
                BatchItemOutcome::Response {
                    value,
                    session_header: item_session,
                } => {
                    saw_response_bearing = true;
                    if item_session.is_some() {
                        // Lifecycle members are rejected above, so no member can
                        // legitimately advertise a downstream session. Fail this
                        // member closed rather than stamping a session header the
                        // batch does not own — the response must never name a
                        // session the store may not hold.
                        if let Err(response) = self.push_bounded_batch_response(
                            &mut responses,
                            &mut response_bytes,
                            item.raw_id(),
                            json_rpc_error_value(
                                envelope.id.clone(),
                                MCP_BATCH_SESSION_LIFECYCLE_AMBIGUOUS,
                                "MCP session lifecycle is not supported inside a JSON-RPC batch",
                            ),
                        ) {
                            return self.fail_batch_closed(
                                ctx,
                                headers,
                                &inbound_headers,
                                response,
                            );
                        }
                        continue;
                    }
                    if let Err(response) = self.push_bounded_batch_response(
                        &mut responses,
                        &mut response_bytes,
                        item.raw_id(),
                        value,
                    ) {
                        return self.fail_batch_closed(ctx, headers, &inbound_headers, response);
                    }
                }
                BatchItemOutcome::UpstreamBound {
                    id,
                    is_notification,
                } => {
                    // Never dial upstream from before_proxy: that would skip
                    // every later configured plugin phase for this member.
                    self.clear_batch_item_routing_state(ctx);
                    if is_notification {
                        blocked_upstream_notification = true;
                    } else {
                        saw_response_bearing = true;
                        if let Err(response) = self.push_bounded_batch_response(
                            &mut responses,
                            &mut response_bytes,
                            item.raw_id(),
                            json_rpc_error_value(
                                id,
                                MCP_BATCH_UPSTREAM_ROUTING_UNSUPPORTED,
                                "Aggregate JSON-RPC batch member requires singleton upstream routing",
                            ),
                        ) {
                            return self.fail_batch_closed(ctx, headers, &inbound_headers, response);
                        }
                    }
                }
            }
        }

        self.clear_batch_item_routing_state(ctx);
        *headers = inbound_headers;
        self.restore_batch_request_metadata(ctx, headers, &catalog_degraded);
        self.note_route_decision(ctx, "synthetic_response");

        if !saw_response_bearing {
            // Notification-only batches carry no per-item response element, so
            // any blocked or failed notification is reported once at batch
            // level. Ordering is most-specific-first: a lifecycle restriction
            // explains an upstream one, which explains a dispatch failure.
            if blocked_lifecycle_notification {
                return json_rpc_error(
                    None,
                    MCP_BATCH_SESSION_LIFECYCLE_AMBIGUOUS,
                    "MCP initialize must be a singleton request, not a JSON-RPC batch member",
                    Some(
                        "session lifecycle members are not dispatched inside JSON-RPC batches"
                            .to_string(),
                    ),
                );
            }
            if blocked_upstream_notification {
                // Do not return empty 202: upstream-bound notifications were
                // not executed, so claiming success would hide a fail-closed
                // policy restriction.
                return json_rpc_error(
                    None,
                    MCP_BATCH_UPSTREAM_ROUTING_UNSUPPORTED,
                    "Aggregate JSON-RPC batch requires singleton upstream routing",
                    Some(
                        "upstream-bound notification members are not dispatched inside aggregate batches"
                            .to_string(),
                    ),
                );
            }
            if failed_notification {
                return json_rpc_error(
                    None,
                    MCP_BATCH_NOTIFICATION_FAILED,
                    "JSON-RPC batch notification member could not be processed",
                    None,
                );
            }
            return empty_response(202);
        }

        // No batch may stamp a downstream session header: session lifecycle is
        // singleton-only, so there is never a batch-owned live session to name.
        self.bounded_batch_json_response(responses)
    }

    /// Restore request state before returning a batch-level fail-closed
    /// response. Every early return from the aggregate loop must leave the
    /// context with no per-item routing, rewrite, or dispatch-guard state, and
    /// the headers back at their inbound values.
    fn fail_batch_closed(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        inbound_headers: &HashMap<String, String>,
        response: PluginResult,
    ) -> PluginResult {
        self.clear_batch_item_routing_state(ctx);
        // A fail-closed batch publishes no catalog-degradation summary: the
        // members that would have contributed one never completed.
        self.restore_batch_request_metadata(ctx, inbound_headers, &BTreeSet::new());
        self.note_route_decision(ctx, "synthetic_response");
        *headers = inbound_headers.clone();
        response
    }

    /// Re-establish the request-level MCP metadata the per-item reset clears.
    ///
    /// `mcp.protocol_version` is a property of the *request* — the inbound
    /// `MCP-Protocol-Version` header — not of any member. `mark_protocol_version`
    /// also falls back to a member's `params.protocolVersion` when the header is
    /// absent, which is right for the per-member version gate but would
    /// otherwise leave the last member that declared one describing the whole
    /// request. Passing `None` here re-derives it from the inbound headers only,
    /// so a member's params can gate that member without ever labelling the
    /// batch. `mcp.catalog_degraded` is likewise republished as the bounded
    /// union accumulated across members, never one member's view.
    fn restore_batch_request_metadata(
        &self,
        ctx: &mut RequestContext,
        inbound_headers: &HashMap<String, String>,
        catalog_degraded: &BTreeSet<String>,
    ) {
        // Stamps `mcp.protocol_version` from the header when present; the
        // returned value is only needed by the per-member gate, not here.
        let _ = self.mark_protocol_version(ctx, inbound_headers, None);
        if !self.observability.emit_metadata || catalog_degraded.is_empty() {
            return;
        }
        let pairs: Vec<&str> = catalog_degraded.iter().map(String::as_str).collect();
        ctx.metadata
            .insert("mcp.catalog_degraded".to_string(), pairs.join(","));
    }

    /// Raw admission for an array-shaped request body.
    ///
    /// The whole-body cap runs on the raw bytes first, then only the array
    /// framing is parsed: every member is retained as a borrowed
    /// `&RawValue` — its exact JSON wire slice — so the member-count gate and
    /// `validation.max_batch_item_bytes` both run before any member funds a
    /// `Value` tree. `RawValue::get()` excludes the array separators and the
    /// inter-member whitespace surrounding the member, and includes the
    /// member's internal whitespace and escape sequences verbatim, so a member
    /// that is large on the wire cannot shrink under the cap by normalizing.
    ///
    /// Malformed array-shaped bodies and malformed members both fail closed.
    fn admit_raw_jsonrpc_batch(&self, body: &[u8]) -> Result<Vec<BatchMember>, PluginResult> {
        if body.len() > self.validation.max_batch_bytes {
            return Err(json_rpc_error(
                None,
                -32600,
                "Invalid Request",
                Some("JSON-RPC batch exceeded max_batch_bytes".to_string()),
            ));
        }
        let raw_members: Vec<&RawValue> = match serde_json::from_slice(body) {
            Ok(members) => members,
            Err(_) => {
                return Err(json_rpc_error(
                    None,
                    -32600,
                    "Invalid MCP JSON-RPC request",
                    None,
                ));
            }
        };
        self.admit_jsonrpc_batch(raw_members.len())?;
        Ok(raw_members
            .into_iter()
            .map(|member| {
                let raw = member.get();
                if raw.len() > self.validation.max_batch_item_bytes {
                    // Deliberately do not parse or read this member's id.
                    return BatchMember::Rejected;
                }
                if crate::util::json_dup_keys::slice_ambiguity(raw.as_bytes()).is_some() {
                    return BatchMember::Rejected;
                }
                match serde_json::from_str::<Value>(raw) {
                    Ok(value) => {
                        let (raw_id, raw_cancel_id) = raw_json_rpc_correlation_ids(raw.as_bytes());
                        BatchMember::Admitted(value, raw_id, raw_cancel_id)
                    }
                    Err(_) => BatchMember::Rejected,
                }
            })
            .collect())
    }

    fn admit_jsonrpc_batch(&self, batch_len: usize) -> Result<(), PluginResult> {
        if batch_len == 0 {
            return Err(json_rpc_error(None, -32600, "Invalid Request", None));
        }
        if batch_len > self.validation.max_batch_items {
            return Err(json_rpc_error(
                None,
                -32600,
                "Invalid Request",
                Some("JSON-RPC batch exceeded max_batch_items".to_string()),
            ));
        }
        Ok(())
    }

    /// Per-member validation used by both transparent and aggregate batch
    /// paths, after raw-wire admission. Members refused by the raw per-member
    /// wire cap, and non-object / nested-array members, become bounded
    /// `id: null` Invalid Request values; other malformed members reflect only
    /// their already-materialized id.
    fn validate_batch_member(&self, member: &BatchMember) -> Result<McpEnvelope, Value> {
        let BatchMember::Admitted(item, raw_id, raw_cancel_id) = member else {
            // The raw slice was never materialized, so there is no id to echo.
            return Err(json_rpc_error_value(
                None,
                -32600,
                "Invalid MCP JSON-RPC request",
            ));
        };
        if !item.is_object() {
            return Err(json_rpc_error_value(
                None,
                -32600,
                "Invalid MCP JSON-RPC request",
            ));
        }
        let member_id = item.get("id").cloned();
        parse_mcp_envelope_value(item, raw_id.clone())
            .map(|mut envelope| {
                envelope.raw_cancel_id = raw_cancel_id.clone();
                envelope
            })
            .map_err(|_| json_rpc_error_value(member_id, -32600, "Invalid MCP JSON-RPC request"))
    }

    fn push_bounded_batch_response(
        &self,
        responses: &mut Vec<Box<RawValue>>,
        response_bytes: &mut usize,
        id: Option<&RawValue>,
        value: Value,
    ) -> Result<(), PluginResult> {
        let encoded_item =
            match serde_json::value::to_raw_value(&JsonRpcWithRawId::preserving(&value, id)) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return Err(json_rpc_error(
                        None,
                        -32600,
                        "Invalid Request",
                        Some("JSON-RPC batch response could not be measured".to_string()),
                    ));
                }
            };
        let separator_bytes = usize::from(!responses.is_empty());
        let Some(next_response_bytes) = response_bytes
            .checked_add(separator_bytes)
            .and_then(|bytes| bytes.checked_add(encoded_item.get().len()))
        else {
            return Err(json_rpc_error(
                None,
                -32600,
                "Invalid Request",
                Some("JSON-RPC batch exceeded max_batch_response_bytes".to_string()),
            ));
        };
        if next_response_bytes > self.validation.max_batch_response_bytes {
            return Err(json_rpc_error(
                None,
                -32600,
                "Invalid Request",
                Some("JSON-RPC batch exceeded max_batch_response_bytes".to_string()),
            ));
        }
        responses.push(encoded_item);
        *response_bytes = next_response_bytes;
        Ok(())
    }

    /// Serialize a bounded batch response array. Batches never carry a session
    /// response header: session lifecycle is singleton-only, so there is no
    /// batch-owned session to advertise (and therefore no way to name a session
    /// the store does not hold).
    fn bounded_batch_json_response(&self, responses: Vec<Box<RawValue>>) -> PluginResult {
        match serde_json::to_string(&responses) {
            Ok(bytes) if bytes.len() > self.validation.max_batch_response_bytes => json_rpc_error(
                None,
                -32600,
                "Invalid Request",
                Some("JSON-RPC batch exceeded max_batch_response_bytes".to_string()),
            ),
            Ok(body) => PluginResult::Reject {
                status_code: 200,
                body,
                headers: HashMap::from([(
                    "content-type".to_string(),
                    "application/json".to_string(),
                )]),
            },
            Err(_) => json_rpc_error(
                None,
                -32600,
                "Invalid Request",
                Some("JSON-RPC batch response could not be measured".to_string()),
            ),
        }
    }

    /// Drop every piece of per-item state a batch member can stage, so a
    /// sibling's routing decision, private rewrite trust, response binding, or
    /// item-scoped observability can never authorize or reroute another member.
    /// Only request-level metadata survives a batch: `mcp.enabled`, `mcp.mode`,
    /// `mcp.batch`, `mcp.batch_size`, and the terminal `mcp.route_decision`. The
    /// request-start baselines for `mcp.policy_decision` /
    /// `mcp.schema_validation` are re-established afterwards so log schemas keep
    /// seeing those fields with their neutral values rather than a sibling
    /// member's verdict.
    ///
    /// `mcp.protocol_version` and `mcp.catalog_degraded` are cleared here too
    /// even though their final values are request-level: both can be *written*
    /// by a single member (`params.protocolVersion`, one member's catalog
    /// refresh), so every batch terminal point republishes them from
    /// request-level inputs via [`Self::restore_batch_request_metadata`] rather
    /// than letting whichever member ran last describe the request.
    fn clear_batch_item_routing_state(&self, ctx: &mut RequestContext) {
        ctx.route_override_backend_scheme = None;
        ctx.route_override_backend_host = None;
        ctx.route_override_backend_port = None;
        ctx.route_override_resolved_tls = None;
        ctx.route_override_path = None;
        ctx.route_override_path_is_absolute = false;
        ctx.route_override_authority = None;
        ctx.mcp_trusted_tool_name_rewrite = None;
        ctx.mcp_response_resource_binding = None;
        ctx.mcp_validate_tool_result = None;
        ctx.mcp_admission = None;
        ctx.mcp_batch_forbids_upstream = false;
        ctx.metadata.remove("mcp.server_id");
        ctx.metadata.remove("mcp.item_type");
        ctx.metadata.remove("mcp.item_name");
        ctx.metadata.remove("mcp.tool_name");
        ctx.metadata.remove("mcp.public_tool_name");
        ctx.metadata.remove("mcp.upstream_tool_name");
        ctx.metadata.remove("mcp.prompt_name");
        ctx.metadata.remove("mcp.upstream_prompt_name");
        ctx.metadata.remove("mcp.resource_uri");
        ctx.metadata.remove("mcp.upstream_resource_uri");
        ctx.metadata.remove("mcp.arguments");
        ctx.metadata.remove("mcp.arguments_truncated");
        ctx.metadata.remove("mcp.arguments_hash");
        ctx.metadata.remove("mcp.input_schema_hash");
        ctx.metadata.remove("mcp.schema_validation");
        ctx.metadata.remove("mcp.result_schema_validation");
        ctx.metadata.remove("mcp.policy_decision");
        ctx.metadata.remove("mcp.catalog_hit");
        ctx.metadata.remove("mcp.catalog_version");
        ctx.metadata.remove("mcp.catalog_degraded");
        ctx.metadata.remove("mcp.protocol_version");
        ctx.metadata.remove("mcp.session.downstream");
        ctx.metadata.remove("mcp.protocol_version_negotiated");
        ctx.metadata.remove("mcp.message.kind");
        ctx.metadata.remove("mcp.jsonrpc");
        ctx.metadata.remove("mcp.method");
        ctx.metadata.remove(METADATA_REWRITE_KEY);
        ctx.metadata.remove(METADATA_REWRITE_METHOD_KEY);
        ctx.metadata.remove(METADATA_REWRITE_PARAM_KEY);
        ctx.metadata.remove(METADATA_REWRITE_PUBLIC_VALUE_KEY);
        ctx.metadata.remove(METADATA_REWRITE_UPSTREAM_VALUE_KEY);
        ctx.metadata.remove(METADATA_RESPONSE_REWRITE_KEY);
        ctx.metadata.remove(METADATA_RESPONSE_REWRITE_METHOD_KEY);
        ctx.metadata.remove(METADATA_RESPONSE_REWRITE_SERVER_KEY);
        ctx.metadata.remove(METADATA_RESPONSE_REWRITE_SESSION_KEY);
        ctx.metadata
            .remove(METADATA_RESPONSE_REWRITE_CATALOG_VERSION_KEY);
        // Restore the neutral request-start baselines the cleared keys had
        // before any member ran. `entry().or_insert` leaves the terminal
        // `mcp.route_decision` alone.
        self.emit_base_metadata(ctx);
    }

    /// Whether this dispatch is an aggregate JSON-RPC batch member and must not
    /// reach the network. Reads the private `RequestContext` flag only: public
    /// `metadata` is plugin scratch space that inbound request data and sibling
    /// plugins can write, and a network-dispatch boundary must not be forgeable.
    fn batch_forbids_upstream(&self, ctx: &RequestContext) -> bool {
        ctx.mcp_batch_forbids_upstream
    }

    async fn dispatch_post_envelope(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        envelope: &McpEnvelope,
    ) -> PluginResult {
        self.emit_envelope_metadata(ctx, envelope);
        let protocol_version = self.mark_protocol_version(ctx, headers, Some(envelope));
        let method = envelope.method.as_deref().unwrap_or_default();
        // Methods the aggregate router handles itself are all JSON-RPC requests.
        // A notification-form one (no id) is accepted with 202/no body and must run
        // none of the request-side side effects, so this guard precedes protocol
        // validation and the session touch/validation below: a stale session header
        // must not turn it into a 404, a live one must not bump last_seen, and no
        // catalog refresh or routing may occur. Genuine notifications/*,
        // notification-form ping, and passthrough/unknown methods keep their handling
        // in the match below. Transparent mode forwards notifications to its single
        // upstream, so this only applies in aggregate mode.
        if self.mode == McpGatewayMode::AggregateRouter
            && envelope.message_kind == McpMessageKind::Notification
            && matches!(
                method,
                "initialize"
                    | "tools/list"
                    | "tools/call"
                    | "prompts/list"
                    | "prompts/get"
                    | "resources/list"
                    | "resources/templates/list"
                    | "resources/read"
            )
        {
            self.note_route_decision(ctx, "synthetic_response");
            return empty_response(202);
        }
        if let Some(response) =
            self.unsupported_protocol_version_response(ctx, envelope, protocol_version.as_deref())
        {
            return restore_response_id(response, envelope.raw_id.as_deref());
        }
        if let Some(session_id) = self.downstream_session_id_from_headers(headers) {
            if self.mode == McpGatewayMode::AggregateRouter
                && method != "initialize"
                && !self.touch_downstream_session(&session_id, ctx).await
            {
                return session_not_found_response();
            }
            self.note_downstream_session(ctx, &session_id);
        }

        if self.mode == McpGatewayMode::TransparentProxy {
            return self.handle_transparent_post(ctx, headers, envelope);
        }

        // `notifications/cancelled` additionally cancels the request stream
        // it names, as a side effect that does not intercept dispatch: the
        // notification keeps its ordinary routing (including passthrough to the
        // primary upstream when `passthrough_unknown_methods` is configured).
        if self.sessions.sse_multiplexing && method == "notifications/cancelled" {
            self.cancel_sse_stream_for_notification(ctx, headers, envelope);
        }

        // Open the request stream identity BEFORE the handler runs, so the
        // whole slow part of the request — catalog refresh, upstream
        // initialize, backend dispatch — is cancellable, and so every terminal
        // aggregate response below funnels through one delivery decision
        // instead of each arm inventing its own.
        self.open_sse_stream_for_request(ctx, headers, envelope, method);
        let result = self
            .dispatch_aggregate_method(ctx, headers, envelope, method, protocol_version)
            .await;
        let result = restore_response_id(result, envelope.raw_id.as_deref());
        self.deliver_ready_dispatch_result(ctx, result)
    }

    /// Aggregate-router method dispatch. Every arm returns the response as it
    /// would be answered inline; whether that response is written to the POST as
    /// JSON or, for a request routed upstream, as the POST's own event stream is
    /// decided once, by [`Self::deliver_ready_dispatch_result`] and
    /// [`Self::deliver_deferred_response_on_post`].
    async fn dispatch_aggregate_method(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
        envelope: &McpEnvelope,
        method: &str,
        protocol_version: Option<String>,
    ) -> PluginResult {
        match method {
            "initialize" => {
                // MCP initialize is a negotiation, not a gate: echo a supported
                // requested version; otherwise answer with the gateway's
                // preferred supported version and let the client decide whether
                // to continue on it. Post-initialize requests still fail closed
                // above when the MCP-Protocol-Version header is unsupported.
                let version = match protocol_version {
                    Some(requested)
                        if self
                            .supported_protocol_versions
                            .iter()
                            .any(|supported| supported == &requested) =>
                    {
                        requested
                    }
                    Some(_) => {
                        let negotiated = self.preferred_protocol_version().to_string();
                        self.note_metadata(ctx, "mcp.protocol_version_negotiated", &negotiated);
                        negotiated
                    }
                    None => self.preferred_protocol_version().to_string(),
                };
                let client_info = envelope
                    .params
                    .as_ref()
                    .and_then(|params| params.get("clientInfo"))
                    .cloned();
                let client_capabilities = envelope
                    .params
                    .as_ref()
                    .and_then(|params| params.get("capabilities"))
                    .cloned();
                let created = self
                    .create_downstream_session(
                        ctx,
                        version.clone(),
                        client_info,
                        client_capabilities,
                    )
                    .await;
                let downstream_session_id = match created {
                    Ok(session_id) => session_id,
                    Err(error) => {
                        // The MCP session and its SSE broker slot are admitted
                        // together. Refusing here keeps the two cardinalities
                        // consistent instead of handing back a session that can
                        // never attach its event stream.
                        self.note_sse_error(ctx, error);
                        return json_rpc_error(
                            envelope.id.clone(),
                            MCP_SSE_SESSION_UNAVAILABLE,
                            "MCP session capacity unavailable",
                            None,
                        );
                    }
                };
                self.note_downstream_session(ctx, &downstream_session_id);
                self.note_route_decision(ctx, "synthetic_response");
                self.synthetic_initialize_response(envelope, &version, &downstream_session_id)
            }
            "notifications/initialized" | "ping" => {
                self.note_route_decision(ctx, "synthetic_response");
                if envelope.message_kind == McpMessageKind::Notification {
                    return empty_response(202);
                }
                json_response(
                    200,
                    json!({
                        "jsonrpc": "2.0",
                        "id": envelope.id.clone().unwrap_or(Value::Null),
                        "result": {}
                    }),
                    None,
                )
            }
            "tools/list" => {
                let session_id = match self
                    .require_live_downstream_session(headers, envelope.id.clone(), ctx)
                    .await
                {
                    Ok(session_id) => session_id,
                    Err(result) => return result,
                };
                self.aggregate_tools_list(ctx, envelope, &session_id).await
            }
            "tools/call" => {
                let session_id = match self
                    .require_live_downstream_session(headers, envelope.id.clone(), ctx)
                    .await
                {
                    Ok(session_id) => session_id,
                    Err(result) => return result,
                };
                self.route_tool_call(ctx, headers, envelope, &session_id)
                    .await
            }
            "prompts/list" => {
                let session_id = match self
                    .require_live_downstream_session(headers, envelope.id.clone(), ctx)
                    .await
                {
                    Ok(session_id) => session_id,
                    Err(result) => return result,
                };
                self.aggregate_prompts_list(ctx, envelope, &session_id)
                    .await
            }
            "prompts/get" => {
                let session_id = match self
                    .require_live_downstream_session(headers, envelope.id.clone(), ctx)
                    .await
                {
                    Ok(session_id) => session_id,
                    Err(result) => return result,
                };
                self.route_prompt_get(ctx, headers, envelope, &session_id)
                    .await
            }
            "resources/list" => {
                let session_id = match self
                    .require_live_downstream_session(headers, envelope.id.clone(), ctx)
                    .await
                {
                    Ok(session_id) => session_id,
                    Err(result) => return result,
                };
                self.aggregate_resources_list(ctx, envelope, &session_id)
                    .await
            }
            "resources/templates/list" => {
                let session_id = match self
                    .require_live_downstream_session(headers, envelope.id.clone(), ctx)
                    .await
                {
                    Ok(session_id) => session_id,
                    Err(result) => return result,
                };
                self.aggregate_resource_templates_list(ctx, envelope, &session_id)
                    .await
            }
            "resources/read" => {
                let session_id = match self
                    .require_live_downstream_session(headers, envelope.id.clone(), ctx)
                    .await
                {
                    Ok(session_id) => session_id,
                    Err(result) => return result,
                };
                self.route_resource_read(ctx, headers, envelope, &session_id)
                    .await
            }
            _ if self.capabilities.passthrough_unknown_methods => {
                if let Some(server) = self.primary_server() {
                    let session_id = match self
                        .require_live_downstream_session(headers, envelope.id.clone(), ctx)
                        .await
                    {
                        Ok(session_id) => session_id,
                        Err(result) => return result,
                    };
                    if self.batch_forbids_upstream(ctx) {
                        return PluginResult::Continue;
                    }
                    if let Err(error) = self
                        .ensure_upstream_initialized(&session_id, &server.server_id, ctx)
                        .await
                    {
                        return json_rpc_error(
                            envelope.id.clone(),
                            -32005,
                            "Upstream MCP session unavailable",
                            Some(error),
                        );
                    }
                    self.set_route_to_server(ctx, headers, server, Some(&session_id));
                    self.record_admission(ctx, headers, envelope, &server.server_id, None);
                    PluginResult::Continue
                } else {
                    json_rpc_error(
                        envelope.id.clone(),
                        -32002,
                        "Unknown upstream MCP server",
                        None,
                    )
                }
            }
            _ if envelope.message_kind == McpMessageKind::Notification => {
                self.note_route_decision(ctx, "synthetic_response");
                empty_response(202)
            }
            _ => json_rpc_error(envelope.id.clone(), -32601, "MCP method not found", None),
        }
    }

    /// Why the final backend-visible request no longer matches this
    /// instance's admission record, or `None` when it still does.
    ///
    /// An owned aggregate request only reaches the final request-body phase
    /// after this instance routed it upstream, and every such route records
    /// its admission; a missing or foreign record is therefore itself a
    /// violation. Reasons are fixed tokens.
    fn final_admission_violation(
        &self,
        ctx: &RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Option<&'static str> {
        let Some(record) = ctx.mcp_admission.as_deref() else {
            return Some("missing_admission");
        };
        if record.owner != self.instance_id {
            return Some("foreign_admission");
        }
        if !record.destination.still_targets(ctx) {
            return Some("destination_changed");
        }
        if record.upstream_session_drift.load(Ordering::Relaxed)
            || !self.upstream_session_intact(record.upstream_session.as_deref(), headers)
        {
            return Some("upstream_session_changed");
        }
        if let Some(claim) = record.bridge.as_deref() {
            return Self::final_bridge_violation(ctx, claim, body);
        }
        // A duplicate member makes the upstream-visible operation
        // parser-dependent, so an equality check against either copy proves
        // nothing.
        if crate::util::json_dup_keys::slice_ambiguity(body).is_some() {
            return Some("ambiguous_body");
        }
        let Ok(value) = serde_json::from_slice::<Value>(body) else {
            return Some("invalid_body");
        };
        // Classified exactly as admission classified the client body, so a
        // response stays a response and a notification stays a notification.
        let Ok(envelope) = parse_mcp_envelope_value(&value, None) else {
            return Some("invalid_body");
        };
        if envelope.message_kind != record.message_kind {
            return Some("message_kind_changed");
        }
        if envelope.method != record.method {
            return Some("method_changed");
        }
        let answers_upstream = matches!(
            record.message_kind,
            McpMessageKind::Response | McpMessageKind::ErrorResponse
        );
        if answers_upstream && envelope.id != record.response_id {
            return Some("response_id_changed");
        }
        // A passthrough method or a response has no admitted item beyond the
        // checks above.
        let target = record.target.as_ref()?;
        let Some(params) = envelope.params.as_ref().and_then(Value::as_object) else {
            return Some("target_changed");
        };
        // Only the gateway's own recorded rewrite is admissible: the upstream
        // must receive exactly the recorded upstream identity, never the public
        // spelling and never a value a later transform substituted.
        let final_target = params.get(target.param).and_then(Value::as_str);
        if final_target != Some(target.upstream_value.as_str()) {
            return Some("target_changed");
        }
        if target.binds_arguments && params.get("arguments") != target.arguments.as_ref() {
            return Some("arguments_changed");
        }
        None
    }

    /// Re-decide the recorded per-consumer grant of an admitted `tools/call`.
    /// `None` when the call carries no group condition or is still granted.
    fn final_grant_denial(&self, ctx: &RequestContext) -> Option<McpGrantDenial> {
        let grant = ctx
            .mcp_admission
            .as_deref()
            .and_then(|record| record.target.as_ref())
            .and_then(|target| target.grant)?;
        let view = self.policy.grant_view(ctx.identified_consumer.as_deref());
        grant.decide(&view).err()
    }

    /// Whether the admitted tool's instance-wide schema quarantine is set.
    fn final_schema_quarantined(ctx: &RequestContext) -> bool {
        ctx.mcp_admission
            .as_deref()
            .and_then(|record| record.target.as_ref())
            .and_then(|target| target.schema_quarantine.as_ref())
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn reject_final_grant(&self, ctx: &mut RequestContext, denial: McpGrantDenial) -> PluginResult {
        if self.observability.emit_metadata {
            ctx.metadata.insert(
                "mcp.policy_decision".to_string(),
                denial.as_policy_decision().to_string(),
            );
            self.note_route_decision(ctx, "deny");
        }
        Self::correlate_gateway_terminal(ctx, tool_call_denied(None), &[])
    }

    fn reject_admission_drift(
        &self,
        ctx: &mut RequestContext,
        reason: &'static str,
    ) -> PluginResult {
        if self.observability.emit_metadata {
            ctx.metadata
                .insert("mcp.policy_decision".to_string(), "deny".to_string());
            self.note_route_decision(ctx, "deny");
            ctx.metadata
                .insert("mcp.admission_violation".to_string(), reason.to_string());
        }
        warn_sampled!(
            reason,
            "MCP gateway refusing a request that changed after admission"
        );
        let rejection = json_rpc_error(
            None,
            MCP_ADMISSION_DRIFT,
            "MCP request changed after gateway admission",
            None,
        );
        Self::correlate_gateway_terminal(ctx, rejection, &[])
    }

    /// Name the pending request on a gateway-authored terminal.
    ///
    /// The admitted request id retained on the context is authoritative: it is
    /// the exact wire token the client sent, and it is available on paths where
    /// the response body carries no usable id at all (an upstream 5xx page, a
    /// backend timeout, an uninspectable representation). The response body's
    /// own id is only a fallback for a context that never admitted a singleton
    /// id, and it can preserve an existing token but never fill in `null`.
    fn correlate_gateway_terminal(
        ctx: &RequestContext,
        result: PluginResult,
        body: &[u8],
    ) -> PluginResult {
        match ctx
            .mcp_request_json_rpc_id
            .clone()
            .and_then(|id| RawValue::from_string(id).ok())
        {
            Some(id) => correlate_response_id(result, &id),
            None => restore_response_id(result, raw_json_rpc_field(body, "id")),
        }
    }

    /// Refuse a tool result at response-header time, naming the admitted
    /// request id. No response body is available at this phase, so the retained
    /// id is the only thing that can correlate the refusal.
    fn reject_invalid_tool_result_for_request(
        &self,
        ctx: &mut RequestContext,
        reason: &str,
    ) -> PluginResult {
        let rejection = self.reject_invalid_tool_result(ctx, None, reason);
        Self::correlate_gateway_terminal(ctx, rejection, &[])
    }

    fn reject_invalid_tool_result(
        &self,
        ctx: &mut RequestContext,
        id: Option<Value>,
        reason: &str,
    ) -> PluginResult {
        if self.observability.emit_metadata {
            ctx.metadata.insert(
                "mcp.result_schema_validation".to_string(),
                "fail".to_string(),
            );
            self.note_route_decision(ctx, "deny");
        }
        // Reason is a gateway-controlled category string — never a result body.
        warn_sampled!(
            reason,
            "MCP gateway rejecting tools/call result that failed outputSchema validation"
        );
        let error = json!({
            "code": MCP_INVALID_TOOL_RESULT,
            "message": "Invalid MCP tool result",
        });
        let body = json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": error,
        });
        match serde_json::to_string(&body) {
            Ok(body) => PluginResult::Reject {
                status_code: 200,
                body,
                headers: HashMap::from([("content-type".to_string(), "application/json".to_string())]),
            },
            Err(_) => PluginResult::Reject {
                status_code: 200,
                body: "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32012,\"message\":\"Invalid MCP tool result\"}}".to_string(),
                headers: HashMap::from([("content-type".to_string(), "application/json".to_string())]),
            },
        }
    }
}

/// Read-only Admin API view of one instance's cached tool catalog
/// (issue #5926).
///
/// Taken from state the instance already holds: its load-time configuration
/// and the most recently refreshed per-session catalog. Taking it never
/// contacts an upstream, never starts or waits for a refresh, and never waits
/// on a session: a catalog whose lock a refresh holds at that moment is
/// skipped for this read. Upstream URLs are carried raw; the Admin API
/// projects them before anything is serialized.
pub(crate) struct McpAdminCatalogSnapshot {
    pub(crate) mode: &'static str,
    pub(crate) enabled: bool,
    pub(crate) endpoint_path: String,
    pub(crate) cache_ttl_seconds: u64,
    pub(crate) on_new_tool: &'static str,
    pub(crate) on_schema_change: &'static str,
    pub(crate) default_action: &'static str,
    /// Whether a denied tool is left out of `tools/list`
    /// (`policy.hide_denied_tools`).
    pub(crate) hide_denied_tools: bool,
    pub(crate) max_catalog_items_per_list: usize,
    pub(crate) max_catalog_bytes_per_list: usize,
    /// Downstream sessions currently holding a catalog on this instance.
    pub(crate) cached_sessions: usize,
    /// Wall-clock time of the reported catalog's last refresh; `None` when no
    /// session has refreshed one yet.
    pub(crate) refreshed_at: Option<UtcTimestamp>,
    /// True when no catalog was refreshed, or the newest one is older than
    /// `discovery.cache_ttl_seconds`.
    pub(crate) stale: bool,
    pub(crate) catalog_version: Option<u64>,
    /// The tools family failed on every attempted upstream with no last-good
    /// state, so `tools/list` answers JSON-RPC `-32006` from this catalog.
    pub(crate) tools_unavailable: bool,
    pub(crate) servers: Vec<McpAdminServerSnapshot>,
    /// Sorted by public name.
    pub(crate) tools: Vec<McpAdminToolSnapshot>,
}

/// One configured server of an [`McpAdminCatalogSnapshot`].
pub(crate) struct McpAdminServerSnapshot {
    pub(crate) server_id: String,
    pub(crate) namespace: String,
    /// `mcp` for an upstream MCP server, `openapi` for generated tools.
    pub(crate) kind: &'static str,
    /// Raw `upstream_url`; never serialized without the Admin API projection.
    pub(crate) upstream_url: Option<String>,
    pub(crate) enabled: bool,
    pub(crate) expose_tools: bool,
    /// `ok`, `stale` (the last `tools/list` failed; last-good entries are
    /// served), `failed` (it failed with no last-good state), `pending` (not
    /// listed yet), `not_listed` (tools are not aggregated from this server),
    /// or `disabled`.
    pub(crate) tools_refresh: &'static str,
}

/// One tool of an [`McpAdminCatalogSnapshot`].
pub(crate) struct McpAdminToolSnapshot {
    pub(crate) name: String,
    pub(crate) title: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) annotations: Option<Value>,
    pub(crate) server_id: String,
    pub(crate) namespace: String,
    pub(crate) upstream_name: String,
    /// `(method, path template)` of the OpenAPI operation that generates this
    /// tool; `None` for a tool listed by an upstream MCP server.
    pub(crate) operation: Option<(&'static str, String)>,
    /// The configured action: the `policy.tools` entry, else
    /// `policy.default_action`.
    pub(crate) action: &'static str,
    pub(crate) explicitly_configured: bool,
    /// `hidden_schema_changed`, `hidden_until_configured`, or the configured
    /// action.
    pub(crate) effective: &'static str,
    /// Whether `tools/list` includes it for a consumer its grant admits.
    pub(crate) listed: bool,
    /// Whether `tools/call` is admitted for a consumer its grant admits.
    pub(crate) callable: bool,
    /// `None` when every consumer is admitted subject to the action.
    pub(crate) allowed_groups: Option<Vec<String>>,
    pub(crate) denied_groups: Vec<String>,
    pub(crate) schema_hash: String,
    pub(crate) discovered_at: UtcTimestamp,
}

impl McpGateway {
    /// Cold-path snapshot of the cached tool catalog for the Admin API.
    ///
    /// Catalogs are per downstream session, so this reports the most recently
    /// refreshed one. It is bounded by the catalog caps the refresh already
    /// enforced, plus one `Arc` clone per cached session.
    pub(crate) fn admin_catalog_snapshot(
        &self,
        allowed_methods: Option<&[String]>,
    ) -> McpAdminCatalogSnapshot {
        let mediated = self.mode == McpGatewayMode::AggregateRouter;
        let catalogs: Vec<Arc<RwLock<McpCatalog>>> = if mediated {
            self.session_catalogs_by_hash
                .iter()
                .map(|entry| Arc::clone(entry.value()))
                .collect()
        } else {
            Vec::new()
        };
        let mut newest: Option<(Instant, tokio::sync::RwLockReadGuard<'_, McpCatalog>)> = None;
        for catalog in &catalogs {
            // Never wait: a refresh holding the write lock skips this session.
            let Ok(guard) = catalog.try_read() else {
                continue;
            };
            let Some(refreshed) = guard.last_refreshed_at else {
                continue;
            };
            if newest.as_ref().is_none_or(|(best, _)| refreshed > *best) {
                newest = Some((refreshed, guard));
            }
        }
        let catalog = newest.as_ref().map(|(_, guard)| &**guard);

        let mut group_names: Vec<&str> = vec![""; self.policy.grant_groups.len()];
        for (name, index) in &self.policy.grant_groups {
            if let Some(slot) = group_names.get_mut(*index) {
                *slot = name.as_str();
            }
        }
        let hide_denied_tools = self.policy.hide_denied_tools;
        let mut tools: Vec<McpAdminToolSnapshot> = catalog
            .map(|catalog| {
                catalog
                    .tools
                    .values()
                    .map(|entry| {
                        self.admin_tool_snapshot(
                            entry,
                            &group_names,
                            hide_denied_tools,
                            allowed_methods,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        tools.sort_unstable_by(|left, right| left.name.cmp(&right.name));

        let mut servers: Vec<McpAdminServerSnapshot> = self
            .servers
            .values()
            .map(|server| McpAdminServerSnapshot {
                server_id: server.server_id.clone(),
                namespace: server.namespace.clone(),
                kind: if server.bridge().is_some() {
                    "openapi"
                } else {
                    "mcp"
                },
                upstream_url: server.upstream().map(|(url, _)| url.to_string()),
                enabled: server.enabled,
                expose_tools: server.expose_tools,
                tools_refresh: self.admin_tools_refresh_status(server, mediated, catalog),
            })
            .collect();
        servers.sort_unstable_by(|left, right| left.server_id.cmp(&right.server_id));

        McpAdminCatalogSnapshot {
            mode: self.mode.as_str(),
            enabled: self.enabled,
            endpoint_path: self.endpoint_path.clone(),
            cache_ttl_seconds: self.discovery.cache_ttl.as_secs(),
            on_new_tool: self.discovery.on_new_tool.as_str(),
            on_schema_change: self.discovery.on_schema_change.as_str(),
            default_action: self.policy.default_action.as_str(),
            hide_denied_tools,
            max_catalog_items_per_list: self.validation.max_catalog_items_per_list,
            max_catalog_bytes_per_list: self.validation.max_catalog_bytes_per_list,
            cached_sessions: catalogs.len(),
            refreshed_at: catalog.and_then(|catalog| catalog.tools_refreshed_wall),
            stale: catalog.is_none_or(|catalog| catalog.is_stale(self.discovery.cache_ttl)),
            catalog_version: catalog.map(|catalog| catalog.version),
            tools_unavailable: catalog.is_some_and(|catalog| {
                catalog.unavailable.contains("tools")
                    || catalog.collision_tombstone_overflow.contains("tools")
            }),
            servers,
            tools,
        }
    }

    fn admin_tool_snapshot(
        &self,
        entry: &ToolCatalogEntry,
        group_names: &[&str],
        hide_denied_tools: bool,
        allowed_methods: Option<&[String]>,
    ) -> McpAdminToolSnapshot {
        let action = self.policy.action_for_tool(&entry.public_name);
        let schema_quarantined = entry.schema_quarantined();
        let effective = if schema_quarantined {
            "hidden_schema_changed"
        } else if entry.hidden_by_discovery {
            "hidden_until_configured"
        } else {
            action.as_str()
        };
        let grant = self.policy.grant_for_tool(&entry.public_name);
        let route_allowed = self
            .bridge_operation_method(entry)
            .is_none_or(|method| bridge_method_is_allowed(allowed_methods, method));
        McpAdminToolSnapshot {
            name: entry.public_name.clone(),
            title: entry.title.clone(),
            description: entry.description.clone(),
            annotations: entry.annotations.clone(),
            server_id: entry.server_id.clone(),
            namespace: entry.namespace.clone(),
            upstream_name: entry.upstream_name.clone(),
            operation: self.admin_bridge_operation(entry),
            action: action.as_str(),
            explicitly_configured: self.policy.tools.contains_key(&entry.public_name),
            effective,
            listed: route_allowed
                && !schema_quarantined
                && !entry.hidden_from_discovery
                && (entry.enabled || !hide_denied_tools),
            callable: route_allowed && !schema_quarantined && entry.enabled,
            allowed_groups: grant
                .and_then(|grant| grant.allowed)
                .map(|allowed| admin_group_names(&allowed, group_names)),
            denied_groups: grant
                .map(|grant| admin_group_names(&grant.denied, group_names))
                .unwrap_or_default(),
            schema_hash: entry.schema_hash.clone(),
            discovered_at: entry.discovered_at,
        }
    }

    /// `(method, path template)` of the OpenAPI operation behind a generated
    /// tool, `None` for a tool an upstream MCP server listed.
    fn admin_bridge_operation(&self, entry: &ToolCatalogEntry) -> Option<(&'static str, String)> {
        let operation = self
            .servers
            .get(&entry.server_id)?
            .bridge()?
            .operation(&entry.upstream_name)?;
        Some((
            operation.method().as_str(),
            operation.path_template().to_string(),
        ))
    }

    fn admin_tools_refresh_status(
        &self,
        server: &McpServerConfig,
        mediated: bool,
        catalog: Option<&McpCatalog>,
    ) -> &'static str {
        if !server.enabled {
            return "disabled";
        }
        if !mediated || !self.discovery.aggregate_tools || !server.expose_tools {
            return "not_listed";
        }
        let Some(catalog) = catalog else {
            return "pending";
        };
        let key = (server.server_id.clone(), "tools");
        let last_good = catalog.last_good.contains(&key);
        match (catalog.degraded.contains(&key), last_good) {
            (true, true) => "stale",
            (true, false) => "failed",
            (false, true) => "ok",
            (false, false) => "pending",
        }
    }
}

/// Sorted ACL group names of an interned policy group set.
fn admin_group_names(set: &McpGroupSet, group_names: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = set
        .indices()
        .filter_map(|index| group_names.get(index))
        .map(|name| (*name).to_string())
        .collect();
    names.sort();
    names
}

/// Test-only observability; nothing here is on a request path.
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[allow(dead_code)] // used only by tests/
impl McpGateway {
    /// Stored sessions read so far to admit new ones.
    pub fn session_admission_visits_for_tests(&self) -> u64 {
        self.session_admission_visits.load(Ordering::Relaxed)
    }

    /// Retire the aggregate SSE broker, so pairing a new session with it fails.
    pub fn retire_sse_broker_for_tests(&self) {
        self.sse_broker.retire_generation();
    }

    /// Compare the admission index with the session store and return the number
    /// of stored sessions. Meaningful only while no request is in flight.
    pub fn check_session_index_for_tests(&self) -> Result<usize, String> {
        let index = lock_session_index(&self.session_index);
        let stored = self.session_store.len();
        let owned: usize = index.by_quota_key.values().map(BTreeSet::len).sum();
        if [index.sessions.len(), index.by_seen.len(), owned] != [stored; 3] {
            return Err(format!(
                "{stored} stored, {} indexed, {} scheduled, {owned} owned",
                index.sessions.len(),
                index.by_seen.len()
            ));
        }
        for entry in self.session_store.iter() {
            let id: Arc<str> = Arc::from(entry.key().as_str());
            let indexed = index
                .sessions
                .get(&id)
                .ok_or("a stored session is not indexed")?;
            let same_owner = match (&indexed.quota_key, &entry.principal) {
                (McpSessionQuotaKey::Principal(owner), Some(principal)) => owner == principal,
                (McpSessionQuotaKey::Anonymous(_), None) => true,
                _ => false,
            };
            if !same_owner
                || !index
                    .by_quota_key
                    .get(&indexed.quota_key)
                    .is_some_and(|owned| owned.contains(&id))
            {
                return Err("a session is indexed under another quota key".to_string());
            }
            if indexed.seen > entry.last_seen || !index.by_seen.contains(&(indexed.seen, id)) {
                return Err("a session is scheduled after its real expiry".to_string());
            }
        }
        Ok(stored)
    }

    /// Read `chunks` as an upstream SSE body. Returns the JSON-RPC response (or
    /// a fixed error token) and how many buffered bytes compaction moved.
    pub fn read_upstream_sse_for_tests(
        chunks: &[&[u8]],
    ) -> (Result<Option<Value>, &'static str>, usize) {
        let mut events = UpstreamSseEvents::default();
        for chunk in chunks {
            match events.push(chunk) {
                Ok(None) => {}
                Ok(Some(value)) => return (Ok(Some(value)), events.shifted),
                Err(UpstreamSseError::TooLarge) => return (Err("too_large"), events.shifted),
                Err(UpstreamSseError::NotUtf8(_)) => return (Err("not_utf8"), events.shifted),
            }
        }
        let end = events.finish().map_err(|_| "not_utf8");
        (end, events.shifted)
    }
}

#[async_trait]
impl Plugin for McpGateway {
    fn name(&self) -> &str {
        "mcp_gateway"
    }

    fn is_authorize_plugin(&self) -> bool {
        false
    }

    /// Start the at-rest session expiry sweep once the generation that owns
    /// this instance is installed. Only an enabled aggregate instance mints
    /// sessions, so only it needs the sweep. Idempotent: a concurrent second
    /// call drops its own guard, which aborts the duplicate tasks.
    fn commit_background_tasks(&self) {
        if !self.enabled
            || self.mode != McpGatewayMode::AggregateRouter
            || self.session_reaper.get().is_some()
        {
            return;
        }
        if let Some(reaper) = spawn_session_reaper(self) {
            let _ = self.session_reaper.set(reaper);
        }
    }

    /// MCP session IDs are bearer-like: report the configured session header
    /// names so they are redacted and withheld from secondary egress.
    fn request_headers_to_redact(&self) -> &[String] {
        &self.session_header_names
    }

    fn mcp_gateway(&self) -> Option<&McpGateway> {
        Some(self)
    }

    fn priority(&self) -> u16 {
        super::priority::MCP_GATEWAY
    }

    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        crate::plugins::PluginHooks::BEFORE_PROXY | crate::plugins::PluginHooks::AFTER_PROXY
    }

    fn supported_protocols(&self) -> &'static [super::ProxyProtocol] {
        HTTP_ONLY_PROTOCOLS
    }

    fn gates_request_admission(&self) -> bool {
        self.enabled
    }

    /// The public-URI/name rewrite this plugin applies to `resources/read`,
    /// `tools/call`, and `prompts/get` results is **not** a function of static
    /// configuration, so it cannot be reduced to a construction-time digest.
    ///
    /// `transform_response_body_with_context` resolves the rewrite against
    /// [`McpCatalog`] — the per-downstream-session resources, resource
    /// templates, tools, and prompts this gateway discovers from upstream and
    /// re-lists whenever `discovery.cache_ttl` expires. Which public URI maps
    /// to which upstream URI, which entries are hidden, and which are ambiguous
    /// all change with no config edit, no plugin-cache rebuild, and no new
    /// plugin instance. The catalog is also per session and per process: its
    /// `version` counter is a local monotonic value, so it is meaningless to a
    /// representation replayed in another session or by another gateway.
    /// Digesting the static config would therefore assert a compatibility claim
    /// the catalog can invalidate at any moment while the digest still matches.
    ///
    /// The ordering makes this unrecoverable rather than merely awkward:
    /// `request_deduplication` (priority
    /// `priorities::REQUEST_DEDUPLICATION`) short-circuits in `before_proxy`
    /// ahead of this plugin (`priorities::MCP_GATEWAY`), so a replay never runs
    /// the MCP validation/routing that would observe the current catalog or
    /// stamp `mcp.response_rewrite.*` metadata. There is no request-scoped
    /// dynamic provenance to pin before the dedup lookup, and establishing one
    /// would require an upstream discovery refresh — a network round trip under
    /// a per-session lock — on the dedup hot path.
    ///
    /// Reporting `Dynamic` collapses the proxy's presentation digest to `None`,
    /// which makes every replay consumer fail closed. Config admission rejects
    /// the composition outright
    /// (`request_deduplication::validate_composition`); this is the runtime
    /// backstop for admission paths that only warn.
    fn response_presentation_policy(&self) -> Option<super::ResponsePresentationPolicy> {
        self.enabled
            .then_some(super::ResponsePresentationPolicy::Dynamic)
    }

    fn modifies_request_headers(&self) -> bool {
        self.enabled
    }

    fn modifies_request_destination(&self) -> bool {
        // Routed MCP calls replace the backend scheme/host/port, authority,
        // and path with the selected catalog server destination.
        self.enabled
    }

    fn modifies_request_body(&self) -> bool {
        self.enabled && self.mode == McpGatewayMode::AggregateRouter
    }

    fn requires_request_body_before_before_proxy(&self) -> bool {
        self.enabled
    }

    fn needs_request_body_bytes(&self) -> bool {
        self.enabled
    }

    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        self.enabled && self.matches_endpoint(ctx) && ctx.method.eq_ignore_ascii_case("POST")
    }

    fn requires_response_body_buffering(&self) -> bool {
        self.enabled && self.mode == McpGatewayMode::AggregateRouter
    }

    fn should_buffer_response_body(&self, ctx: &RequestContext) -> bool {
        self.requires_response_body_buffering()
            && self.owns_request(ctx)
            && (ctx.mcp_validate_tool_result.is_some()
                // An OpenAPI bridge call is answered with a JSON-RPC tool
                // result built from the complete backend response.
                || ctx.mcp_bridge.is_some()
                // A routed request that opened a stream identity needs its
                // complete client-visible representation to frame the one SSE
                // event its POST answers with. If the refinement below declines
                // to buffer it, the response is streamed inline instead and the
                // lease releases the identity — never lost either way.
                || ctx.mcp_sse_stream.is_some()
                || ctx
                    .metadata
                    .get(METADATA_RESPONSE_REWRITE_KEY)
                    .is_some_and(|value| value == "true"))
    }

    fn may_release_response_body_under_retries(&self, ctx: &RequestContext) -> bool {
        self.should_buffer_response_body(ctx)
    }

    fn should_release_response_body_under_retries(
        &self,
        ctx: &RequestContext,
        _response_status: u16,
        response_headers: &HashMap<String, String>,
    ) -> bool {
        // A bridged response must be converted, never released as the raw
        // backend representation.
        self.should_buffer_response_body(ctx)
            && ctx.mcp_bridge.is_none()
            && !(header_value(response_headers, "content-type")
                .is_none_or(mcp_content_type_is_json)
                && Self::response_encoding_allows_rewrite(response_headers)
                && self.response_length_allows_rewrite(response_headers))
    }

    fn should_buffer_response_body_for_content_type(
        &self,
        ctx: &RequestContext,
        content_type: Option<&str>,
        _response_status: u16,
        response_headers: &HashMap<String, String>,
    ) -> bool {
        self.should_buffer_response_body(ctx)
            && (ctx.mcp_bridge.is_some()
                || (content_type.is_none_or(mcp_content_type_is_json)
                    && Self::response_encoding_allows_rewrite(response_headers)
                    && self.response_length_allows_rewrite(response_headers)))
    }

    fn needs_final_request_body_context(&self) -> bool {
        self.enabled && self.mode == McpGatewayMode::AggregateRouter
    }

    /// The mediated upstream session header is gateway-owned on every request
    /// this instance routed, so it is re-asserted over the finalized backend
    /// header map, including after a finalized-request-egress header overlay
    /// (a `serverless_function` `pre_proxy` response) that runs after the final
    /// request-body hook.
    fn enforces_final_backend_header_policy(&self) -> bool {
        self.enabled && self.mode == McpGatewayMode::AggregateRouter
    }

    /// Remove every spelling of the upstream session header and re-insert
    /// exactly the recorded value (none when the gateway selected none).
    /// Idempotent and non-rejecting; tampering observed here is latched on the
    /// admission record so the final request-body hook refuses it.
    fn enforce_final_backend_header_policy(
        &self,
        ctx: &RequestContext,
        headers: &mut HashMap<String, String>,
    ) {
        if self.mode != McpGatewayMode::AggregateRouter || !self.owns_request(ctx) {
            return;
        }
        let Some(record) = ctx.mcp_admission.as_deref() else {
            return;
        };
        if record.owner != self.instance_id {
            return;
        }
        let name = self.sessions.upstream_session_header.as_str();
        let recorded = record.upstream_session.as_deref();
        let session_intact = self.upstream_session_intact(recorded, headers);
        if !session_intact {
            record.upstream_session_drift.store(true, Ordering::Relaxed);
        }
        // The selected MCP upstream's credential boundary is re-asserted over
        // the FINAL header map too: a later generic header rule or a
        // finalized-egress overlay must neither carry a client / normal-backend
        // credential to the tool-selected upstream nor replace that server's
        // configured credential. Unrelated headers are left alone. An OpenAPI
        // bridge call targets this proxy's own backend and keeps its
        // allowlist.
        if record.bridge.is_none()
            && let Some(server) = self.servers.get(&record.server_id)
            && server.upstream().is_some()
        {
            if !server.forward_client_credentials {
                strip_client_credential_headers(ctx, headers);
            }
            server.headers.apply_to_map(headers);
        }
        if session_intact && (recorded.is_none() || header_value(headers, name).is_some()) {
            // Already exactly the recorded state.
            return;
        }
        remove_header(headers, name);
        if let Some(session) = recorded {
            headers.insert(name.to_ascii_lowercase(), session.to_string());
        }
    }

    /// Aggregate admission is re-decided over the finalized request, so an
    /// earlier-egressing plugin could send bytes this policy would refuse.
    fn enforces_finalized_request_policy(&self) -> bool {
        self.enabled && self.mode == McpGatewayMode::AggregateRouter
    }

    /// Claim exactly the requests this instance routed upstream, so the shared
    /// representation gate decodes a content coding into the plaintext the
    /// admission re-check reads — or fails the request closed.
    fn enforces_final_request_body_policy(
        &self,
        ctx: &RequestContext,
        _headers: &HashMap<String, String>,
        _body: &[u8],
    ) -> bool {
        self.mode == McpGatewayMode::AggregateRouter
            && self.owns_request(ctx)
            && ctx.mcp_admission.is_some()
    }

    /// Re-check aggregate MCP admission over the FINAL backend-visible request.
    ///
    /// Runs after every `transform_request_body` hook, including this plugin's
    /// own public→upstream rewrite and any later `request_transformer` body
    /// rule, so `body` is exactly what the selected upstream would receive. The
    /// request must still be the admitted message kind and method (and, for a
    /// response, answer the admitted upstream request id), aimed at the
    /// admitted destination and mediated upstream session, naming the admitted
    /// item by its recorded upstream identity, and carrying the admitted
    /// arguments. Every failure is fail-closed with a
    /// fixed-cardinality reason; no body, name, URI, or argument is echoed or
    /// logged.
    async fn on_final_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if self.mode != McpGatewayMode::AggregateRouter || !self.owns_request(ctx) {
            return PluginResult::Continue;
        }
        let violation = {
            let body = ctx.inspectable_final_request_body(body);
            self.final_admission_violation(ctx, headers, body)
        };
        if let Some(reason) = violation {
            return self.reject_admission_drift(ctx, reason);
        }
        // Only now that the final body is proven to still name the admitted
        // tool is its per-consumer grant re-decided, against the consumer on
        // the context at this point: a later plugin that swapped or cleared
        // the identified consumer after `before_proxy` cannot carry an
        // ungranted call to the upstream.
        if let Some(denial) = self.final_grant_denial(ctx) {
            return self.reject_final_grant(ctx, denial);
        }
        // A schema-change quarantine set by any session after admission still
        // stops the call before egress.
        if Self::final_schema_quarantined(ctx) {
            if self.observability.emit_metadata {
                ctx.metadata.insert(
                    "mcp.policy_decision".to_string(),
                    "hidden_schema_changed".to_string(),
                );
                self.note_route_decision(ctx, "deny");
            }
            return Self::correlate_gateway_terminal(ctx, tool_call_denied(None), &[]);
        }
        PluginResult::Continue
    }

    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        // Read the PRIVATE typed claim, not the public
        // `ai_stream_router_claimed` metadata key: MCP routing rewrites the
        // backend destination, so a later plugin deleting that observability
        // marker must not be able to redirect a request whose provider
        // credential is already committed to a different destination
        // (`GHSA-xhp5-hqj8-3mwg`).
        if ctx.has_ai_stream_router_claim() {
            return PluginResult::Continue;
        }
        if !self.enabled || !self.within_endpoint_scope(ctx) {
            return PluginResult::Continue;
        }
        // From here on this instance owns the request. Every response phase
        // reads that claim before touching this request's private MCP state.
        self.claim_request(ctx);
        self.emit_base_metadata(ctx);
        if !self.matches_endpoint(ctx) {
            // A reserved descendant is refused, exactly like the 405 below, so
            // the decision has to read as a denial rather than as this plugin
            // never having applied.
            self.note_route_decision(ctx, "deny");
            return PluginResult::Reject {
                status_code: 404,
                body: json_rpc_error_value(None, -32600, "Unknown MCP endpoint").to_string(),
                headers: HashMap::from([(
                    "content-type".to_string(),
                    "application/json".to_string(),
                )]),
            };
        }
        if ctx.method.eq_ignore_ascii_case("GET") {
            if self.mode == McpGatewayMode::TransparentProxy {
                if let Some(server) = self.primary_server() {
                    let downstream_session_id = self.downstream_session_id_from_headers(headers);
                    self.set_route_to_server(
                        ctx,
                        headers,
                        server,
                        downstream_session_id.as_deref(),
                    );
                }
                return PluginResult::Continue;
            }
            return self.handle_aggregate_sse_get(ctx, headers).await;
        }

        if ctx.method.eq_ignore_ascii_case("DELETE") {
            if self.mode == McpGatewayMode::TransparentProxy {
                if let Some(server) = self.primary_server() {
                    let downstream_session_id = self.downstream_session_id_from_headers(headers);
                    self.set_route_to_server(
                        ctx,
                        headers,
                        server,
                        downstream_session_id.as_deref(),
                    );
                }
                return PluginResult::Continue;
            }
            // A DELETE that names no session terminates nothing. Answer the
            // same HTTP 400 the POST path returns for a missing session header
            // rather than a success the client cannot tell from a real
            // termination.
            let Some(session_id) = self.downstream_session_id_from_headers(headers) else {
                self.note_route_decision(ctx, "deny");
                return missing_session_response(None);
            };
            if !self.touch_downstream_session(&session_id, ctx).await {
                return session_not_found_response();
            }
            self.remove_downstream_session(&session_id, ctx).await;
            self.note_downstream_session(ctx, &session_id);
            self.note_route_decision(ctx, "synthetic_response");
            return PluginResult::Reject {
                status_code: 200,
                body: "{}".to_string(),
                headers: HashMap::from([(
                    "content-type".to_string(),
                    "application/json".to_string(),
                )]),
            };
        }

        if !ctx.method.eq_ignore_ascii_case("POST") {
            self.note_route_decision(ctx, "deny");
            return PluginResult::Reject {
                status_code: 405,
                body: json!({"error": "unsupported MCP HTTP method"}).to_string(),
                headers: HashMap::from([
                    ("content-type".to_string(), "application/json".to_string()),
                    ("allow".to_string(), "GET, POST, DELETE".to_string()),
                ]),
            };
        }
        if !Self::content_type_is_json(headers) {
            return json_rpc_error(None, -32600, "Invalid MCP JSON-RPC request", None);
        }
        let Some(body) = self.request_body(ctx) else {
            return json_rpc_error(None, -32600, "Invalid MCP JSON-RPC request", None);
        };
        // Enforce the advertised aggregate batch byte cap on the raw body,
        // before serde_json allocates a `Value` tree for it. A body whose first
        // non-whitespace byte is `[` is array-shaped, so an oversized batch is
        // refused without paying parse cost, and the per-member cap is then
        // enforced on each member's raw wire slice before that member is
        // materialized. Array-shaped bodies that are malformed still fail
        // closed, and singleton bodies are untouched by these caps.
        if Self::body_is_jsonrpc_batch_shaped(body) {
            let batch = match self.admit_raw_jsonrpc_batch(body) {
                Ok(batch) => batch,
                Err(response) => return response,
            };
            return self.handle_jsonrpc_batch(ctx, headers, &batch).await;
        }
        if crate::util::json_dup_keys::slice_ambiguity(body).is_some() {
            return json_rpc_error(None, -32600, "Invalid MCP JSON-RPC request", None);
        }
        let parsed: Value = match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(_) => return json_rpc_error(None, -32600, "Invalid MCP JSON-RPC request", None),
        };
        let (raw_id, raw_cancel_id) = raw_json_rpc_correlation_ids(body);
        let mut envelope = match parse_mcp_envelope_value(&parsed, raw_id) {
            Ok(envelope) => envelope,
            Err(_) => return json_rpc_error(None, -32600, "Invalid MCP JSON-RPC request", None),
        };
        envelope.raw_cancel_id = raw_cancel_id;
        // Retain the admitted request id privately. A gateway-authored terminal
        // decided in a RESPONSE phase (result validation, an uninspectable
        // upstream representation, an upstream transport failure) is authored
        // long after the request body is gone, and an error carrying `id: null`
        // never resolves the call the client is still waiting on. Only a
        // bounded request-form id is retained; notifications, batch bodies, and
        // unparsable requests stay eligible for `id: null`.
        if envelope.message_kind == McpMessageKind::Request
            && let Some(raw_id) = envelope.raw_id.as_deref()
            && raw_id.get().len() <= MCP_MAX_REFLECTED_ID_BYTES
        {
            ctx.mcp_request_json_rpc_id = Some(raw_id.get().to_string());
        }
        self.dispatch_post_envelope(ctx, headers, &envelope).await
    }

    async fn transform_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        _content_type: Option<&str>,
        _request_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        // Every enabled aggregate instance on a proxy is invoked for every
        // buffered request body, so ownership gates the WHOLE hook: a sibling
        // instance on a disjoint endpoint must never consume the rewrite
        // marker staged by the owning instance, nor clear the private
        // tool-name mapping that keeps public governor policy identity across
        // the owner's rewrite.
        if self.mode != McpGatewayMode::AggregateRouter || !self.owns_request(ctx) {
            return None;
        }
        // A bridged call's backend body is the REST body built from the
        // admitted arguments: the JSON-RPC envelope never reaches the REST
        // backend. An earlier transform's change to the envelope is carried
        // into that body or refused, never discarded.
        if let Some(state) = ctx.mcp_bridge.as_ref()
            && state.claim.owner == self.instance_id
        {
            let claim = Arc::clone(&state.claim);
            return Some(self.bridge_transformed_body(ctx, &claim, body));
        }
        if ctx.metadata.remove(METADATA_REWRITE_KEY).as_deref() != Some("true") {
            // Routing stages rewrite metadata and the private tool-name mapping
            // together. If a later before_proxy hook stripped the marker before
            // this transform ran, drop pending trust so an incomplete rewrite
            // cannot remap governor policy identity. This hook runs once per
            // request, so a successful rewrite (which consumes the marker) is
            // not cleared here.
            ctx.mcp_trusted_tool_name_rewrite = None;
            return None;
        }
        let Some(method) = ctx.metadata.remove(METADATA_REWRITE_METHOD_KEY) else {
            ctx.mcp_trusted_tool_name_rewrite = None;
            return None;
        };
        let Some(param) = ctx.metadata.remove(METADATA_REWRITE_PARAM_KEY) else {
            ctx.mcp_trusted_tool_name_rewrite = None;
            return None;
        };
        let Some(public_value) = ctx.metadata.remove(METADATA_REWRITE_PUBLIC_VALUE_KEY) else {
            ctx.mcp_trusted_tool_name_rewrite = None;
            return None;
        };
        let Some(upstream_value) = ctx.metadata.remove(METADATA_REWRITE_UPSTREAM_VALUE_KEY) else {
            ctx.mcp_trusted_tool_name_rewrite = None;
            return None;
        };
        let trusted_tool_rewrite = method == "tools/call" && param == "name";
        // Forgeable rewrite metadata cannot mint governor trust on its own: a
        // tools/call name rewrite must match the private mapping staged by
        // `mark_request_rewrite`. Any mismatch or failed rewrite clears it so
        // the final governor recheck fails closed on untrusted aliases.
        if trusted_tool_rewrite {
            match &ctx.mcp_trusted_tool_name_rewrite {
                Some((trusted_public, trusted_upstream))
                    if trusted_public == &public_value && trusted_upstream == &upstream_value => {}
                _ => {
                    ctx.mcp_trusted_tool_name_rewrite = None;
                    return None;
                }
            }
        }

        let mut value: Value = match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(_) => {
                if trusted_tool_rewrite {
                    ctx.mcp_trusted_tool_name_rewrite = None;
                }
                return None;
            }
        };
        let request_method = match value.get("method").and_then(Value::as_str) {
            Some(request_method) => request_method,
            None => {
                if trusted_tool_rewrite {
                    ctx.mcp_trusted_tool_name_rewrite = None;
                }
                return None;
            }
        };
        if request_method != method {
            warn!(
                expected_method = %method,
                actual_method = %request_method,
                "Skipping MCP request rewrite because routed method does not match buffered body"
            );
            if trusted_tool_rewrite {
                ctx.mcp_trusted_tool_name_rewrite = None;
            }
            return None;
        }
        let Some(params) = value.get_mut("params").and_then(Value::as_object_mut) else {
            if trusted_tool_rewrite {
                ctx.mcp_trusted_tool_name_rewrite = None;
            }
            return None;
        };
        let Some(current_value) = params.get(&param).and_then(Value::as_str) else {
            if trusted_tool_rewrite {
                ctx.mcp_trusted_tool_name_rewrite = None;
            }
            return None;
        };
        if current_value != public_value {
            warn!(
                method = %method,
                param = %param,
                expected_value_hash = %hash_str(&public_value),
                actual_value_hash = %hash_str(current_value),
                "Skipping MCP request rewrite because routed value does not match buffered body"
            );
            if trusted_tool_rewrite {
                ctx.mcp_trusted_tool_name_rewrite = None;
            }
            return None;
        }
        params.insert(param, Value::String(upstream_value));
        let preserved = JsonRpcWithRawId::preserving(&value, raw_json_rpc_field(body, "id"));
        match serde_json::to_vec(&preserved) {
            Ok(rewritten) => Some(rewritten),
            Err(_) => {
                if trusted_tool_rewrite {
                    ctx.mcp_trusted_tool_name_rewrite = None;
                }
                None
            }
        }
    }

    async fn transform_response_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        // A bridged call was already converted by the normalize phase.
        if ctx.mcp_bridge.is_some() {
            return None;
        }
        let retained_ceiling = ctx.retained_response_body_ceiling();
        let original_metadata_stamped = ctx
            .metadata
            .contains_key(crate::proxy::ORIGINAL_RESPONSE_METADATA_STAMPED_KEY);
        let origin_encoded = if original_metadata_stamped {
            ctx.metadata
                .contains_key(crate::proxy::ORIGIN_ENCODED_RESPONSE_METADATA_KEY)
        } else {
            header_value(response_headers, "content-encoding")
                .is_some_and(|encoding| !encoding.eq_ignore_ascii_case("identity"))
        };
        let original_content_length = if original_metadata_stamped {
            ctx.metadata
                .get(crate::proxy::ORIGINAL_RESPONSE_CONTENT_LENGTH_METADATA_KEY)
                .and_then(|value| value.parse::<usize>().ok())
        } else {
            header_value(response_headers, "content-length")
                .and_then(|value| value.parse::<usize>().ok())
        };
        if !self.should_buffer_response_body(ctx)
            || content_type.is_some_and(|value| {
                super::utils::body_transform::is_event_stream_content_type(value)
            })
            || content_type.is_some_and(|value| !mcp_content_type_is_json(value))
            || origin_encoded
            || original_content_length
                .is_none_or(|length| length > self.validation.max_upstream_response_bytes)
        {
            return None;
        }
        if body.len() > self.validation.max_upstream_response_bytes {
            warn!(
                method = ctx
                    .metadata
                    .get(METADATA_RESPONSE_REWRITE_METHOD_KEY)
                    .map(String::as_str)
                    .unwrap_or("unknown"),
                max_bytes = self.validation.max_upstream_response_bytes,
                actual_bytes = body.len(),
                "Skipping MCP response rewrite because upstream JSON response exceeded size limit"
            );
            return None;
        }
        // Screen the exact upstream bytes before any serde materialization can
        // collapse duplicate members. Returning `None` preserves those bytes
        // for the authoritative final hook, which will reject the same
        // ambiguity (reusing the bounded memo for larger bodies) when
        // outputSchema enforcement is active.
        if ctx.json_scan_memo.ambiguity(body).is_some() {
            return None;
        }

        let method = ctx.metadata.get(METADATA_RESPONSE_REWRITE_METHOD_KEY)?;
        if !matches!(
            method.as_str(),
            "resources/read" | "tools/call" | "prompts/get"
        ) {
            return None;
        }
        let server_id = ctx.metadata.get(METADATA_RESPONSE_REWRITE_SERVER_KEY)?;
        let session_hash = ctx.metadata.get(METADATA_RESPONSE_REWRITE_SESSION_KEY)?;
        let expected_catalog_version = ctx
            .metadata
            .get(METADATA_RESPONSE_REWRITE_CATALOG_VERSION_KEY)?
            .parse::<u64>()
            .ok()?;
        let catalog_lock = self
            .session_catalogs_by_hash
            .get(session_hash)
            .map(|catalog| Arc::clone(catalog.value()));
        let catalog = match &catalog_lock {
            Some(catalog) => Some(catalog.read().await),
            None => None,
        };
        let catalog_version_matches = catalog
            .as_ref()
            .is_some_and(|catalog| catalog.version == expected_catalog_version);
        if !catalog_version_matches
            && (method != "resources/read" || ctx.mcp_response_resource_binding.is_none())
        {
            return None;
        }
        let mut value: Value = serde_json::from_slice(body).ok()?;
        let result = value.get_mut("result")?;

        let outcome = match method.as_str() {
            "resources/read" => rewrite_resource_read_result(
                result,
                catalog.as_deref(),
                server_id,
                ctx.mcp_response_resource_binding
                    .as_ref()
                    .map(|(upstream, public)| (upstream.as_str(), public.as_str())),
                catalog_version_matches,
            ),
            "tools/call" => rewrite_tool_call_result(result, catalog.as_deref()?, server_id),
            "prompts/get" => rewrite_prompt_get_result(result, catalog.as_deref()?, server_id),
            _ => ResponseRewriteOutcome::Unchanged,
        };
        if outcome != ResponseRewriteOutcome::Changed {
            return None;
        }
        // Serialized through a sink bounded by this response's retained ceiling
        // — the same size as the window the transform phase reserved — so an
        // amplifying rewrite is refused while it is written rather than after a
        // larger buffer is resident (GHSA-pwcm-6rh8-f2gh). A claimed rewrite
        // that cannot fit marks the pending capacity-refusal signal so the
        // shared transform loop installs the gateway terminal instead of
        // forwarding the original upstream body.
        let preserved = JsonRpcWithRawId::preserving(&value, raw_json_rpc_field(body, "id"));
        match crate::proxy::response_buffer_budget::bounded_json_vec(&preserved, retained_ceiling) {
            Some(rewritten) => Some(rewritten),
            None => {
                ctx.mark_buffered_response_capacity_refusal_pending();
                None
            }
        }
    }

    fn on_response_body_transformed(
        &self,
        _ctx: &mut RequestContext,
        response_headers: &mut HashMap<String, String>,
    ) {
        // The selected representation changed. Origin validators and integrity
        // hashes describe the upstream-native bytes, not the public-URI body.
        for header in MCP_REWRITTEN_RESPONSE_VALIDATORS {
            remove_header(response_headers, header);
        }
    }

    fn may_replace_rejection_response(&self) -> bool {
        // SSE / uninspectable tool-result responses must be replaceable when
        // `validation.validate_tool_results` is enforcing.
        true
    }

    fn rejection_replacement_is_final_body_policy_terminal(&self) -> bool {
        // Enforcement replacements are gateway-authored JSON-RPC error
        // envelopes and never retain the refused backend tool-result bytes.
        true
    }

    fn may_enforce_response_body_policy(&self, ctx: &RequestContext) -> bool {
        self.owns_request(ctx)
            && self.mode == McpGatewayMode::AggregateRouter
            && self.validation.validate_tool_results
            && ctx.mcp_validate_tool_result.is_some()
    }

    fn enforces_response_body_policy(
        &self,
        ctx: &RequestContext,
        _response_content_type: Option<&str>,
        _response_body: &[u8],
    ) -> bool {
        self.may_enforce_response_body_policy(ctx)
    }

    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        if self.owns_bridge_call(ctx) {
            return self.bridge_after_proxy(ctx, response_status, response_headers);
        }
        // Response-phase policy is instance-scoped: a sibling instance on a
        // disjoint endpoint (or one configured off) must not consume this
        // request's validator claim or apply its own response bounds to it.
        if !self.owns_request(ctx) || ctx.mcp_validate_tool_result.is_none() {
            return PluginResult::Continue;
        }
        // Streamed SSE cannot be validated against a compiled output schema
        // without a separate streaming validator. Fail closed rather than
        // releasing an unvalidated tool result.
        if super::utils::sse::original_response_is_event_stream(ctx, response_headers) {
            return self.reject_invalid_tool_result_for_request(
                ctx,
                "event-stream tool results require a bounded JSON representation",
            );
        }
        if header_value(response_headers, "content-type")
            .is_some_and(|value| !mcp_content_type_is_json(value))
        {
            return self.reject_invalid_tool_result_for_request(
                ctx,
                "tool result content-type is not inspectable JSON",
            );
        }
        if !Self::response_encoding_allows_rewrite(response_headers) {
            return self.reject_invalid_tool_result_for_request(
                ctx,
                "encoded tool results require an identity representation",
            );
        }
        // Header-time buffer refinement deliberately releases responses whose
        // declared size is missing, malformed, or above the plugin's cap. Once
        // released, `on_final_response_body` cannot validate them, so reject
        // here instead of allowing that optimization to become an enforcement
        // bypass. The actual collected length is checked again in the final
        // hook to cover a lying upstream.
        if !self.response_length_allows_rewrite(response_headers) {
            return self.reject_invalid_tool_result_for_request(
                ctx,
                "tool result lacks a bounded acceptable content-length",
            );
        }
        PluginResult::Continue
    }

    /// Final client-visible buffered response.
    ///
    /// Two things happen here, in this order. First the plugin's own fail-closed
    /// enforcement decides the response; a replacement it authors is answered
    /// inline on the POST, and the request's stream identity is released rather
    /// than framing a gateway error as this request's event stream. Only a
    /// response that survived enforcement unchanged is eligible for
    /// POST-attached event-stream delivery.
    ///
    /// This is the SINGLE delivery point for a DEFERRED request — `tools/call`,
    /// `prompts/get`, `resources/read`, and every passthrough method routed to
    /// the primary upstream. Gateway-authored responses (`tools/list`,
    /// `prompts/list`, `resources/list`, `ping`, gateway JSON-RPC errors) are
    /// already complete at dispatch, so they were settled in `before_proxy` and
    /// reach this hook with no stream identity left to deliver. Either way the
    /// bytes written to the client are the ones the configured response-body
    /// policies have already accepted.
    async fn on_final_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if !self.owns_request(ctx) {
            return PluginResult::Continue;
        }
        // A bridged backend response that reached this phase without being
        // converted (normalization skipped, or its replacement refused by the
        // retained-response budget) is never released as the raw REST body.
        if self.bridge_response_unconverted(ctx) {
            self.settle_sse_stream_inline(ctx);
            let observed = ctx
                .mcp_bridge
                .as_ref()
                .and_then(|state| state.response.as_ref());
            let result = unconverted_result(observed);
            return self.bridge_terminal(ctx, &result);
        }
        let enforced = self.enforce_final_response_body(ctx, response_headers, body);
        if !matches!(enforced, PluginResult::Continue) {
            self.settle_sse_stream_inline(ctx);
            return Self::correlate_gateway_terminal(ctx, enforced, body);
        }
        let deferred =
            self.deliver_deferred_response_on_post(ctx, response_status, response_headers, body);
        match deferred {
            Some(replacement) => replacement,
            None => PluginResult::Continue,
        }
    }

    /// Convert an OpenAPI bridge call's buffered backend response into the
    /// JSON-RPC `tools/call` result the MCP client receives.
    ///
    /// This is the protocol-adapter phase: it runs before response-body
    /// inspection, transforms, and the authoritative final client-visible
    /// policies, so every one of them decides over the representation the
    /// client actually receives. The HTTP status becomes `200` — a JSON-RPC
    /// response always rides HTTP 200 — and the backend status survives in
    /// the result (`isError`, the status line) and in
    /// `mcp.bridge.upstream_status`.
    async fn normalize_response_body_with_context(
        &self,
        ctx: &mut RequestContext,
        _response_status: u16,
        body: &[u8],
        _content_type: Option<&str>,
        _response_headers: &HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        if !self.owns_bridge_call(ctx) {
            return None;
        }
        let state = ctx.mcp_bridge.as_ref()?;
        if state.converted {
            return None;
        }
        let observed = state.response.as_ref()?;
        let result = body_result(observed, body, state.claim.limits);
        let converted = json_rpc_result_bytes(
            ctx.mcp_request_json_rpc_id.as_deref(),
            &result,
            ctx.retained_response_body_ceiling(),
        )?;
        if let Some(state) = ctx.mcp_bridge.as_mut() {
            state.converted = true;
        }
        ctx.normalized_response_status = Some(200);
        Some(converted)
    }

    fn warmup_hostnames(&self) -> Vec<String> {
        self.servers
            .values()
            .filter(|server| server.enabled)
            .filter_map(|server| server.upstream().map(|(_, target)| target.host.clone()))
            .collect()
    }
}

/// Fail-closed response-body enforcement, split out of the trait hook so the
/// POST-attached SSE delivery decision has exactly one place to read its
/// verdict: a gateway-authored replacement is answered inline as JSON, never
/// framed as the caller's own event stream.
impl McpGateway {
    fn enforce_final_response_body(
        &self,
        ctx: &mut RequestContext,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        // Rewrite-only responses have no outputSchema validator to reject the
        // raw body after the transform hook declines to materialize ambiguous
        // JSON. Fail closed here rather than forwarding upstream-native URIs.
        if ctx.mcp_validate_tool_result.is_none()
            && ctx
                .metadata
                .get(METADATA_RESPONSE_REWRITE_KEY)
                .is_some_and(|value| value == "true")
            && ctx.json_scan_memo.ambiguity(body).is_some()
        {
            if self.observability.emit_metadata {
                ctx.metadata
                    .insert("mcp.route_decision".to_string(), "deny".to_string());
            }
            warn!("MCP gateway rejecting ambiguous response that requires public URI rewriting");
            return json_rpc_error(None, -32603, "Invalid upstream MCP response", None);
        }
        // Authoritative enforcement identity is the validator Arc pinned at
        // route time — never re-resolved through public rewrite metadata.
        let Some(validator) = ctx.mcp_validate_tool_result.clone() else {
            return PluginResult::Continue;
        };
        if body.len() > self.validation.max_upstream_response_bytes {
            return self.reject_invalid_tool_result(
                ctx,
                None,
                "tool result exceeded validation.max_upstream_response_bytes",
            );
        }
        if header_value(response_headers, "content-type").is_some_and(|value| {
            super::utils::body_transform::is_event_stream_content_type(value)
                || !mcp_content_type_is_json(value)
        }) {
            return self.reject_invalid_tool_result(
                ctx,
                None,
                "tool result content-type is not inspectable JSON",
            );
        }
        // Screen the exact decoded bytes before `serde_json` collapses
        // duplicate members (last-wins). Other MCP clients may keep the first,
        // so an ambiguous document would make the gateway validate a different
        // `result` / `structuredContent` / nested value than the caller sees.
        // `reason` is fixed-cardinality and never echoes body bytes.
        if let Some(reason) = ctx.json_scan_memo.ambiguity(body) {
            return self.reject_invalid_tool_result(ctx, None, reason);
        }
        let value: Value = match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(_) => {
                return self.reject_invalid_tool_result(ctx, None, "tool result is not valid JSON");
            }
        };
        let response_id = valid_json_rpc_response_id(&value);
        // Preserve only well-formed, error-only JSON-RPC responses. Merely
        // adding an `error` key must not let an upstream bypass validation of
        // a simultaneously supplied tool result.
        if is_well_formed_json_rpc_error_response(&value) {
            return PluginResult::Continue;
        }
        if !is_well_formed_json_rpc_result_response(&value) {
            return self.reject_invalid_tool_result(
                ctx,
                response_id,
                "tools/call response has a malformed JSON-RPC result envelope",
            );
        }
        let result = &value["result"];
        // Legitimate tool execution errors are reported in-band with isError.
        // A non-boolean isError must not collapse to success, and isError:true
        // requires an array `content` representation (MCP CallToolResult shape)
        // rather than escaping with a bare flag.
        match result.get("isError") {
            None | Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => {
                if !result.get("content").is_some_and(Value::is_array) {
                    return self.reject_invalid_tool_result(
                        ctx,
                        response_id,
                        "isError tool result requires array content",
                    );
                }
                return PluginResult::Continue;
            }
            Some(_) => {
                return self.reject_invalid_tool_result(
                    ctx,
                    response_id,
                    "isError must be a boolean",
                );
            }
        }

        let payload = match extract_tool_result_validation_payload(
            result,
            self.validation.max_upstream_response_bytes,
        ) {
            Ok(payload) => payload,
            Err(reason) => {
                return self.reject_invalid_tool_result(ctx, response_id, reason);
            }
        };
        match validate_json_schema(&validator, &payload) {
            Ok(()) => {
                if self.observability.emit_metadata {
                    ctx.metadata.insert(
                        "mcp.result_schema_validation".to_string(),
                        "pass".to_string(),
                    );
                }
                PluginResult::Continue
            }
            Err(_) => {
                // Never log the result body or schema instance paths that may
                // embed credentials; only a coarse failure marker is emitted.
                self.reject_invalid_tool_result(
                    ctx,
                    response_id,
                    "tool result failed outputSchema validation",
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseRewriteOutcome {
    Unchanged,
    Changed,
    Ambiguous,
}

/// Strip the client credential headers an aggregate-routed call must not carry
/// to the tool-selected upstream: [`MCP_CLIENT_CREDENTIAL_HEADERS`] and every
/// name in the route's credential-header registry (which also lists the
/// configured `servers.*.headers` names, so a client copy cannot survive).
/// Matched the way a CGI-style backend reads a field name (ASCII
/// case-insensitive, `_` read as `-`), allocation-free, and never logs a value.
fn strip_client_credential_headers(ctx: &RequestContext, headers: &mut HashMap<String, String>) {
    use crate::proxy::headers::field_names_equivalent_for_backends;

    let route_credentials = ctx.request_headers_requiring_redaction();
    headers.retain(|name, _| {
        !(MCP_CLIENT_CREDENTIAL_HEADERS
            .iter()
            .any(|credential| field_names_equivalent_for_backends(name, credential))
            || route_credentials
                .iter()
                .any(|credential| field_names_equivalent_for_backends(name, credential)))
    });
}

/// Everything needed to delete an upstream MCP session independently of the
/// request that minted it.
struct PendingUpstreamCleanup {
    http_client: PluginHttpClient,
    server: McpServerConfig,
    upstream_session_header: String,
    teardown: UpstreamSessionTeardown,
    hops: Option<u8>,
}

impl PendingUpstreamCleanup {
    async fn run(self, accumulator: &AtomicU64) {
        delete_upstream_session(
            &self.http_client,
            &self.server,
            &self.upstream_session_header,
            self.teardown,
            self.hops,
            accumulator,
        )
        .await;
    }

    /// Own the DELETE independently of the request, including while its caller
    /// awaits completion. Dropping the returned handle detaches the task.
    fn spawn(self, accumulator: Arc<AtomicU64>) -> Option<tokio::task::JoinHandle<()>> {
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        let server_id = self.server.server_id.clone();
        Some(runtime.spawn(async move {
            if tokio::time::timeout(REAPER_TEARDOWN_TIMEOUT, self.run(&accumulator))
                .await
                .is_err()
            {
                warn_sampled!(
                    server_id = %server_id,
                    "MCP upstream session cleanup after a failed initialize timed out"
                );
            }
        }))
    }
}

/// Cleanup ownership of an upstream session minted by an in-flight
/// `initialize` that has not yet been committed to its downstream session.
///
/// Until [`Self::disarm`] runs, dropping the guard — an error return or a
/// cancelled request future — spawns a bounded best-effort `DELETE` for the
/// minted id, so neither a failed `notifications/initialized` nor a vanished
/// downstream owner can leave the upstream session orphaned.
struct PendingUpstreamSession {
    cleanup: Option<PendingUpstreamCleanup>,
}

impl PendingUpstreamSession {
    fn new(cleanup: Option<PendingUpstreamCleanup>) -> Self {
        Self { cleanup }
    }

    /// Record the negotiated protocol version the cleanup `DELETE` carries.
    fn set_protocol_version(&mut self, protocol_version: &str) {
        if let Some(cleanup) = self.cleanup.as_mut() {
            cleanup.teardown.protocol_version = protocol_version.to_string();
        }
    }

    /// The upstream session was committed to its downstream session, whose
    /// removal now owns its teardown.
    fn disarm(&mut self) {
        self.cleanup = None;
    }

    /// Await independently owned cleanup (the downstream owner is already
    /// gone), charging the call to `accumulator` even if this request is cancelled.
    async fn clean_up_now(&mut self, accumulator: &Arc<AtomicU64>) {
        if let Some(cleanup) = self.cleanup.take()
            && let Some(task) = cleanup.spawn(Arc::clone(accumulator))
            && let Err(error) = task.await
        {
            warn_sampled!(error = %error, "MCP upstream session cleanup task failed");
        }
    }
}

impl Drop for PendingUpstreamSession {
    fn drop(&mut self) {
        let Some(cleanup) = self.cleanup.take() else {
            return;
        };
        let _ = cleanup.spawn(Arc::new(AtomicU64::new(0)));
    }
}

/// One initialized upstream MCP session to tear down, detached from its
/// downstream session so the session's catalog and other state can be released
/// before any network I/O.
struct UpstreamSessionTeardown {
    server_id: String,
    upstream_session_id: String,
    protocol_version: String,
}

/// The initialized upstream sessions of an already-removed downstream session.
fn upstream_session_teardowns(session: DownstreamMcpSession) -> Vec<UpstreamSessionTeardown> {
    let fallback_protocol_version = session.protocol_version;
    session
        .upstream_sessions
        .into_iter()
        .filter_map(|(server_id, upstream)| {
            if !upstream.initialized {
                return None;
            }
            let upstream_session_id = upstream.upstream_session_id?;
            Some(UpstreamSessionTeardown {
                server_id,
                upstream_session_id,
                protocol_version: upstream
                    .protocol_version
                    .unwrap_or_else(|| fallback_protocol_version.clone()),
            })
        })
        .collect()
}

/// Issue the upstream `DELETE` for one upstream MCP session, carrying the
/// server's configured `servers.*.headers`. Failures are logged, not fatal.
async fn delete_upstream_session(
    http_client: &PluginHttpClient,
    server: &McpServerConfig,
    upstream_session_header: &str,
    teardown: UpstreamSessionTeardown,
    hops: Option<u8>,
    accumulator: &AtomicU64,
) {
    let Some((upstream_url, _)) = server.upstream() else {
        return;
    };
    let Ok(client) = http_client.get() else {
        return;
    };
    let request = client
        .delete(upstream_url)
        .header(
            upstream_session_header,
            teardown.upstream_session_id.as_bytes(),
        )
        .header("mcp-protocol-version", teardown.protocol_version.as_bytes());
    let request = server.headers.apply_to_request(request);
    let request = crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(request, hops);
    match http_client
        .execute_redacted_tracked(
            request,
            "mcp_gateway.session_delete",
            &redacted_endpoint_url_str(upstream_url),
            accumulator,
        )
        .await
    {
        Ok(response) if response.status().is_success() => {}
        Ok(response) => {
            warn!(
                server_id = %server.server_id,
                status = %response.status(),
                "MCP upstream session delete returned non-success status"
            );
        }
        Err(error) => {
            warn!(
                server_id = %server.server_id,
                error = %error,
                "MCP upstream session delete failed"
            );
        }
    }
}

/// Issue the upstream `DELETE` for each initialized upstream session of an
/// already-removed downstream session, one server at a time. Used by
/// `initialize` eviction, which runs one of these per evicted session
/// concurrently; the single-session request paths use
/// [`delete_one_session_upstreams_concurrently`]. Request-scoped teardown
/// passes the request's hop count.
async fn delete_upstream_session_set(
    http_client: &PluginHttpClient,
    servers: &HashMap<String, McpServerConfig>,
    upstream_session_header: &str,
    session: DownstreamMcpSession,
    hops: Option<u8>,
    accumulator: &AtomicU64,
) {
    for teardown in upstream_session_teardowns(session) {
        let Some(server) = servers.get(&teardown.server_id) else {
            continue;
        };
        delete_upstream_session(
            http_client,
            server,
            upstream_session_header,
            teardown,
            hops,
            accumulator,
        )
        .await;
    }
}

/// Issue the upstream `DELETE` for each initialized upstream session of ONE
/// already-removed downstream session on its request path (session `DELETE`,
/// expiry on touch), passing the request's hop count.
///
/// The `DELETE`s run concurrently, at most [`MAX_CONCURRENT_REAPER_TEARDOWNS`]
/// in flight, so the request waits about one upstream round trip per wave of 8
/// rather than one per upstream server. That is safe because each record names
/// a distinct (server, upstream session) pair, no `DELETE` reads another's
/// result, every failure is only logged, and the session is already out of the
/// store; the reaper's cleanup worker already runs these same calls
/// concurrently.
///
/// The calls overlap, so their individual durations are NOT summed into the
/// request's external-I/O accumulator (that would report more I/O than
/// wall-clock time); the batch's wall-clock wait is recorded once.
async fn delete_one_session_upstreams_concurrently(
    http_client: &PluginHttpClient,
    servers: &HashMap<String, McpServerConfig>,
    upstream_session_header: &str,
    session: DownstreamMcpSession,
    hops: Option<u8>,
    accumulator: &AtomicU64,
) {
    let deletes: Vec<(&McpServerConfig, UpstreamSessionTeardown)> =
        upstream_session_teardowns(session)
            .into_iter()
            .filter_map(|teardown| {
                let server = servers.get(&teardown.server_id)?;
                Some((server, teardown))
            })
            .collect();
    if deletes.is_empty() {
        return;
    }
    // Per-call durations land here and are discarded; see above.
    let overlapping_call_ns = AtomicU64::new(0);
    let overlapping_call_ns = &overlapping_call_ns;
    // Credits the batch's wall-clock wait when this future completes OR is
    // dropped mid-batch (client abort), so completed DELETEs stay counted.
    let _wait_credit = TeardownWaitCredit {
        accumulator,
        started: Instant::now(),
    };
    futures_util::stream::iter(deletes)
        .for_each_concurrent(
            MAX_CONCURRENT_REAPER_TEARDOWNS,
            move |(server, teardown)| {
                delete_upstream_session(
                    http_client,
                    server,
                    upstream_session_header,
                    teardown,
                    hops,
                    overlapping_call_ns,
                )
            },
        )
        .await;
}

/// Credits one request-path teardown batch's wall-clock wait to the request's
/// external-I/O accumulator exactly once, on drop: when the batch completes
/// and when the request future is dropped mid-batch.
struct TeardownWaitCredit<'a> {
    accumulator: &'a AtomicU64,
    started: Instant,
}

impl Drop for TeardownWaitCredit<'_> {
    fn drop(&mut self) {
        let waited_ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.accumulator.fetch_add(waited_ns, Ordering::Relaxed);
    }
}

/// Shortest and longest period of the background session expiry sweep. The
/// sweep runs every half `sessions.session_ttl_seconds`, within these bounds.
const MIN_SESSION_REAP_INTERVAL: Duration = Duration::from_secs(1);
const MAX_SESSION_REAP_INTERVAL: Duration = Duration::from_secs(60);
/// Upstream `DELETE`s the reaper's cleanup worker queues before it drops new
/// ones (best-effort teardown never grows without bound).
const MAX_PENDING_REAPER_TEARDOWNS: usize = 4096;
/// Upstream `DELETE`s the cleanup worker runs at once.
const MAX_CONCURRENT_REAPER_TEARDOWNS: usize = 8;
/// Bound on one reaper upstream `DELETE`, so a slow upstream holds one of
/// the worker's slots at most this long.
const REAPER_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Owns one instance's background session reaper tasks — the expiry sweep and
/// its upstream-cleanup worker — and aborts both on drop, so a reloaded,
/// updated, or deleted instance never leaves maintenance running.
struct McpSessionReaperGuard {
    sweep: tokio::task::JoinHandle<()>,
    cleanup: tokio::task::JoinHandle<()>,
}

impl Drop for McpSessionReaperGuard {
    fn drop(&mut self) {
        self.sweep.abort();
        self.cleanup.abort();
    }
}

/// Spawn the periodic sweep that reclaims expired downstream sessions at rest.
///
/// Without it a session whose client vanished without `DELETE` is reclaimed
/// only when that session id is presented again or a later `initialize`
/// reclaims it, so `sessions.session_ttl_seconds` would not bound how long
/// its catalog, SSE broker slot, and upstream MCP sessions are retained. The
/// sweep holds only WEAK references to the instance's session state, so it
/// never extends the generation's lifetime (in particular the SSE broker's
/// `Drop`-driven retirement), and exits once that state is gone. Removal goes
/// through the same store / catalog-index / broker funnel as every other
/// teardown, re-checking expiry atomically per entry.
///
/// The sweep never waits on the network. Each removed session is reduced to
/// lightweight teardown records at once (its catalog is released) and handed
/// to a separate cleanup worker through a bounded queue; the worker keeps at
/// most [`MAX_CONCURRENT_REAPER_TEARDOWNS`] upstream `DELETE`s in flight, each
/// bounded by [`REAPER_TEARDOWN_TIMEOUT`], starting the next as soon as one
/// finishes, and a full queue drops new records (teardown is best-effort). A
/// slow upstream therefore delays only its own cleanup, never the next expiry
/// sweep. These calls are not request-scoped
/// and carry no hop count. `None` when no Tokio runtime is current.
fn spawn_session_reaper(gateway: &McpGateway) -> Option<McpSessionReaperGuard> {
    let runtime = tokio::runtime::Handle::try_current().ok()?;
    let store = Arc::downgrade(&gateway.session_store);
    let index = Arc::downgrade(&gateway.session_index);
    let catalogs = Arc::downgrade(&gateway.session_catalogs_by_hash);
    let broker = Arc::downgrade(&gateway.sse_broker);
    let session_ttl = gateway.sessions.session_ttl;
    let servers = gateway.servers.clone();
    let upstream_session_header = gateway.sessions.upstream_session_header.clone();
    let http_client = gateway.http_client.clone();
    let interval = (session_ttl / 2).clamp(MIN_SESSION_REAP_INTERVAL, MAX_SESSION_REAP_INTERVAL);
    let (sender, mut receiver) =
        tokio::sync::mpsc::channel::<UpstreamSessionTeardown>(MAX_PENDING_REAPER_TEARDOWNS);
    let sweep = runtime.spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let reaped = {
                let (Some(store), Some(index), Some(catalogs), Some(broker)) = (
                    store.upgrade(),
                    index.upgrade(),
                    catalogs.upgrade(),
                    broker.upgrade(),
                ) else {
                    return;
                };
                reap_expired_sessions(&store, &index, &catalogs, &broker, session_ttl)
            };
            for session in reaped {
                for teardown in upstream_session_teardowns(session) {
                    if sender.try_send(teardown).is_err() {
                        warn_sampled!(
                            "MCP session reaper cleanup queue is full; dropping a best-effort upstream session delete"
                        );
                    }
                }
            }
        }
    });
    let cleanup = runtime.spawn(async move {
        let servers = Arc::new(servers);
        let upstream_session_header: Arc<str> = Arc::from(upstream_session_header);
        let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_REAPER_TEARDOWNS));
        // Owned by this task: aborting the worker drops the set, which aborts
        // every in-flight delete with it.
        let mut in_flight = tokio::task::JoinSet::new();
        while let Some(teardown) = receiver.recv().await {
            while in_flight.try_join_next().is_some() {}
            let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
                break;
            };
            let servers = Arc::clone(&servers);
            let http_client = http_client.clone();
            let upstream_session_header = Arc::clone(&upstream_session_header);
            in_flight.spawn(async move {
                let _permit = permit;
                let Some(server) = servers.get(&teardown.server_id) else {
                    return;
                };
                // Not request-scoped: there is no request to attribute call
                // time to.
                let accumulator = AtomicU64::new(0);
                let delete = delete_upstream_session(
                    &http_client,
                    server,
                    &upstream_session_header,
                    teardown,
                    None,
                    &accumulator,
                );
                if tokio::time::timeout(REAPER_TEARDOWN_TIMEOUT, delete)
                    .await
                    .is_err()
                {
                    warn_sampled!(
                        server_id = %server.server_id,
                        "MCP session reaper upstream session delete timed out"
                    );
                }
            });
        }
        while in_flight.join_next().await.is_some() {}
    });
    Some(McpSessionReaperGuard { sweep, cleanup })
}

/// Remove every downstream session idle for at least `session_ttl`, with its
/// admission index entry, catalog index entry and SSE broker session, returning the removed sessions
/// for upstream teardown. Expiry is re-checked atomically per entry, so a
/// session touched after the scan is kept.
fn reap_expired_sessions(
    session_store: &DashMap<String, DownstreamMcpSession>,
    session_index: &std::sync::Mutex<McpSessionIndex>,
    session_catalogs_by_hash: &DashMap<String, Arc<RwLock<McpCatalog>>>,
    sse_broker: &AggregateSseBroker,
    session_ttl: Duration,
) -> Vec<DownstreamMcpSession> {
    let expired: Vec<String> = session_store
        .iter()
        .filter(|entry| entry.value().last_seen.elapsed() >= session_ttl)
        .map(|entry| entry.key().clone())
        .collect();
    let mut reaped = Vec::with_capacity(expired.len());
    for key in expired {
        if let Some((_, session)) = session_store.remove_if(&key, |_, session| {
            session.last_seen.elapsed() >= session_ttl
        }) {
            lock_session_index(session_index).remove(&key);
            session_catalogs_by_hash.remove(&hash_str(&key));
            sse_broker.remove_session(&key);
            reaped.push(session);
        }
    }
    reaped
}

/// Stamp the request's gateway hop count on an upstream MCP call made on its
/// behalf (initialize, the initialized notification, discovery, session
/// `DELETE`) through the shared plugin-call helper.
fn stamp_upstream_proxy_hops(
    request: reqwest::RequestBuilder,
    ctx: &RequestContext,
) -> reqwest::RequestBuilder {
    crate::proxy::hop_limit::stamp_plugin_call_proxy_hops(
        request,
        crate::proxy::hop_limit::plugin_call_proxy_hops(ctx),
    )
}

fn mcp_content_type_is_json(value: &str) -> bool {
    mcp_jsonrpc::content_type_is_json(value)
}

/// Request-side admission: a JSON media type with no `charset` or a UTF-8 one.
/// The gateway reads JSON-RPC as UTF-8; a body declared in another charset
/// (UTF-7 is plain ASCII and still parses) would be routed, policy-checked,
/// and governed as one text and decoded as another by a charset-aware upstream
/// (GHSA-4f9m-cfqg-fhx9). Responses keep the plain media-type check.
fn mcp_request_content_type_is_json(value: &str) -> bool {
    mcp_content_type_is_json(value) && mcp_jsonrpc::content_type_charset_is_utf8(value)
}

pub(crate) fn redact_internal_log_metadata<MS: std::hash::BuildHasher>(
    metadata: &mut HashMap<String, String, MS>,
) {
    metadata.remove(METADATA_RESPONSE_REWRITE_KEY);
    metadata.remove(METADATA_RESPONSE_REWRITE_METHOD_KEY);
    metadata.remove(METADATA_RESPONSE_REWRITE_SERVER_KEY);
    metadata.remove(METADATA_RESPONSE_REWRITE_SESSION_KEY);
    metadata.remove(METADATA_RESPONSE_REWRITE_CATALOG_VERSION_KEY);
}

impl ResponseRewriteOutcome {
    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Ambiguous, _) | (_, Self::Ambiguous) => Self::Ambiguous,
            (Self::Changed, _) | (_, Self::Changed) => Self::Changed,
            _ => Self::Unchanged,
        }
    }
}

fn rewrite_resource_read_result(
    result: &mut Value,
    catalog: Option<&McpCatalog>,
    server_id: &str,
    routed_binding: Option<(&str, &str)>,
    allow_catalog_fallback: bool,
) -> ResponseRewriteOutcome {
    let Some(contents) = result.get_mut("contents").and_then(Value::as_array_mut) else {
        return ResponseRewriteOutcome::Unchanged;
    };
    contents
        .iter_mut()
        .fold(ResponseRewriteOutcome::Unchanged, |outcome, content| {
            let rewritten = match routed_binding {
                Some((upstream_uri, public_uri))
                    if content.get("uri").and_then(Value::as_str) == Some(upstream_uri) =>
                {
                    rewrite_uri_field_to(content, "uri", public_uri)
                }
                _ if allow_catalog_fallback => catalog
                    .map(|catalog| rewrite_uri_field(content, "uri", catalog, server_id))
                    .unwrap_or(ResponseRewriteOutcome::Unchanged),
                _ => ResponseRewriteOutcome::Unchanged,
            };
            outcome.merge(rewritten)
        })
}

fn rewrite_tool_call_result(
    result: &mut Value,
    catalog: &McpCatalog,
    server_id: &str,
) -> ResponseRewriteOutcome {
    let mut outcome = ResponseRewriteOutcome::Unchanged;
    if let Some(content) = result.get_mut("content") {
        outcome = outcome.merge(rewrite_content_blocks(content, catalog, server_id));
    }
    // Some upstreams use the resources/read-style plural shape for embedded
    // resources in tool results. Keep this narrow to direct `contents[].uri`
    // fields rather than walking arbitrary structured tool output.
    if let Some(contents) = result.get_mut("contents").and_then(Value::as_array_mut) {
        for content in contents {
            outcome = outcome.merge(rewrite_uri_field(content, "uri", catalog, server_id));
        }
    }
    outcome
}

fn rewrite_prompt_get_result(
    result: &mut Value,
    catalog: &McpCatalog,
    server_id: &str,
) -> ResponseRewriteOutcome {
    let Some(messages) = result.get_mut("messages").and_then(Value::as_array_mut) else {
        return ResponseRewriteOutcome::Unchanged;
    };
    messages
        .iter_mut()
        .fold(ResponseRewriteOutcome::Unchanged, |outcome, message| {
            let rewritten = message
                .get_mut("content")
                .map(|content| rewrite_content_blocks(content, catalog, server_id))
                .unwrap_or(ResponseRewriteOutcome::Unchanged);
            outcome.merge(rewritten)
        })
}

fn rewrite_content_blocks(
    content: &mut Value,
    catalog: &McpCatalog,
    server_id: &str,
) -> ResponseRewriteOutcome {
    match content {
        Value::Array(items) => items
            .iter_mut()
            .fold(ResponseRewriteOutcome::Unchanged, |outcome, item| {
                outcome.merge(rewrite_content_block(item, catalog, server_id))
            }),
        Value::Object(_) => rewrite_content_block(content, catalog, server_id),
        _ => ResponseRewriteOutcome::Unchanged,
    }
}

fn rewrite_content_block(
    content: &mut Value,
    catalog: &McpCatalog,
    server_id: &str,
) -> ResponseRewriteOutcome {
    let content_kind = match content.get("type").and_then(Value::as_str) {
        Some("resource_link") => 1,
        Some("resource") => 2,
        _ => 0,
    };
    match content_kind {
        1 => rewrite_uri_field(content, "uri", catalog, server_id),
        2 => content
            .get_mut("resource")
            .map(|resource| rewrite_uri_field(resource, "uri", catalog, server_id))
            .unwrap_or(ResponseRewriteOutcome::Unchanged),
        _ => ResponseRewriteOutcome::Unchanged,
    }
}

fn rewrite_uri_field(
    value: &mut Value,
    field: &str,
    catalog: &McpCatalog,
    server_id: &str,
) -> ResponseRewriteOutcome {
    let Some(uri) = value.get(field).and_then(Value::as_str) else {
        return ResponseRewriteOutcome::Unchanged;
    };
    let public_uri = match reverse_resource_uri(catalog, server_id, uri) {
        ReverseResourceUri::Mapped(public_uri) => Some(public_uri),
        ReverseResourceUri::Unchanged => None,
        ReverseResourceUri::Ambiguous => return ResponseRewriteOutcome::Ambiguous,
    };
    let Some(public_uri) = public_uri else {
        return ResponseRewriteOutcome::Unchanged;
    };
    if public_uri == uri {
        return ResponseRewriteOutcome::Unchanged;
    }
    rewrite_uri_field_to(value, field, &public_uri)
}

fn rewrite_uri_field_to(
    value: &mut Value,
    field: &str,
    public_uri: &str,
) -> ResponseRewriteOutcome {
    if let Some(object) = value.as_object_mut() {
        object.insert(field.to_string(), Value::String(public_uri.to_string()));
        ResponseRewriteOutcome::Changed
    } else {
        ResponseRewriteOutcome::Unchanged
    }
}

enum ReverseResourceUri {
    Unchanged,
    Mapped(String),
    Ambiguous,
}

fn reverse_resource_uri(
    catalog: &McpCatalog,
    server_id: &str,
    upstream_uri: &str,
) -> ReverseResourceUri {
    let mut matched_public_uri: Option<&str> = None;
    for entry in catalog
        .resources
        .values()
        .filter(|entry| entry.server_id == server_id && entry.upstream_uri == upstream_uri)
    {
        if matched_public_uri.is_some_and(|public_uri| public_uri != entry.public_uri.as_str()) {
            return ReverseResourceUri::Ambiguous;
        }
        matched_public_uri = Some(&entry.public_uri);
    }
    if let Some(public_uri) = matched_public_uri {
        return ReverseResourceUri::Mapped(public_uri.to_string());
    }

    let mut matched_template_uri: Option<String> = None;
    for entry in catalog
        .resource_templates
        .values()
        .filter(|entry| entry.server_id == server_id)
    {
        let Some(public_uri) = expand_public_resource_template(entry, upstream_uri) else {
            continue;
        };
        if matched_template_uri
            .as_ref()
            .is_some_and(|matched| matched != &public_uri)
        {
            return ReverseResourceUri::Ambiguous;
        }
        matched_template_uri = Some(public_uri);
    }
    if let Some(public_uri) = matched_template_uri {
        return ReverseResourceUri::Mapped(public_uri);
    }

    // No exact resource or template binding matched. This includes native
    // `mcp://` URIs whose authority happens to equal this gateway's server id:
    // exact/template matching runs first (so a configured template still
    // namespaces them), and anything left over has no upstream binding to
    // reverse-map, so it must pass through unchanged.
    ReverseResourceUri::Unchanged
}

fn expand_public_resource_template(
    entry: &ResourceTemplateCatalogEntry,
    upstream_uri: &str,
) -> Option<String> {
    let captures = entry.uri_template_regex.captures(upstream_uri)?;
    let mut public_uri = String::with_capacity(entry.public_uri_template.len());
    let mut index = 0;
    let mut capture_index = 1;
    while let Some(open_offset) = entry.public_uri_template[index..].find('{') {
        let open = index + open_offset;
        let close_offset = entry.public_uri_template[open + 1..].find('}')?;
        let close = open + 1 + close_offset;
        public_uri.push_str(&entry.public_uri_template[index..open]);
        let expansion = captures.get(capture_index)?.as_str();
        let expression = &entry.public_uri_template[open + 1..close];
        if expression
            .as_bytes()
            .first()
            .is_some_and(|operator| b"+#./;?&".contains(operator))
        {
            // The public URI suffix is percent-decoded once by
            // `public_resource_uri_parts`. Keep RFC 3986 reserved/unreserved
            // bytes literal, encode invalid URI bytes, and encode `%` as `%25`
            // so existing upstream escapes survive that single decode.
            public_uri.push_str(
                &utf8_percent_encode(expansion, MCP_RESERVED_TEMPLATE_RESOURCE_URI_ENCODE_SET)
                    .to_string(),
            );
        } else {
            public_uri.push_str(
                &utf8_percent_encode(expansion, MCP_TEMPLATE_RESOURCE_URI_ENCODE_SET).to_string(),
            );
        }
        capture_index += 1;
        index = close + 1;
    }
    public_uri.push_str(&entry.public_uri_template[index..]);
    (capture_index == captures.len()).then_some(public_uri)
}

fn parse_mcp_envelope_value(
    value: &Value,
    raw_id: Option<Box<RawValue>>,
) -> Result<McpEnvelope, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "JSON-RPC envelope must be an object".to_string())?;
    // Some servers read `Method` as `method`. The envelope below is read by its
    // exact names and forwarded, so it must mean the same to all of them.
    if mcp_jsonrpc::envelope_case_varies(object) {
        return Err("JSON-RPC envelope spells a member name in another letter case".to_string());
    }
    let jsonrpc = object
        .get("jsonrpc")
        .and_then(Value::as_str)
        .ok_or_else(|| "JSON-RPC envelope missing jsonrpc".to_string())?
        .to_string();
    if jsonrpc != "2.0" {
        return Err("JSON-RPC version must be 2.0".to_string());
    }
    let id = object.get("id").cloned();
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let params = object.get("params").cloned();
    // Only the presence of `result` / `error` classifies the message; their
    // values are forwarded in the body, never read here, so they are not copied.
    let has_result = object.contains_key("result");
    let has_error = object.contains_key("error");
    // JSON-RPC 2.0 forbids a message that is both a call and a reply. Such a
    // body would be classified as a reply yet dispatched by its method, so it
    // is refused rather than guessed at.
    if object.contains_key("method") && (has_result || has_error) {
        return Err("JSON-RPC envelope must not mix method with result or error".to_string());
    }
    let message_kind = if has_error {
        McpMessageKind::ErrorResponse
    } else if has_result {
        McpMessageKind::Response
    } else if method.is_some() && id.is_none() {
        McpMessageKind::Notification
    } else if method.is_some() {
        McpMessageKind::Request
    } else {
        return Err("JSON-RPC envelope must contain method, result, or error".to_string());
    };
    Ok(McpEnvelope {
        jsonrpc,
        id,
        raw_id,
        raw_cancel_id: None,
        method,
        params,
        message_kind,
    })
}

fn valid_json_rpc_response_id(value: &Value) -> Option<Value> {
    value
        .as_object()?
        .get("id")
        .filter(|id| id.is_null() || id.is_string() || id.is_number())
        .cloned()
}

fn is_well_formed_json_rpc_error_response(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || object.contains_key("result")
        || valid_json_rpc_response_id(value).is_none()
    {
        return false;
    }
    object.get("error").is_some_and(|error| {
        error.as_object().is_some_and(|error| {
            error.get("code").and_then(Value::as_i64).is_some()
                && error.get("message").and_then(Value::as_str).is_some()
        })
    })
}

fn is_well_formed_json_rpc_result_response(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && object.contains_key("result")
        && !object.contains_key("error")
        && valid_json_rpc_response_id(value).is_some()
}

async fn upstream_response_json(
    response: reqwest::Response,
    server_id: &str,
    method: &str,
    max_response_bytes: usize,
) -> Result<Value, String> {
    let is_sse = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|content_type| {
            content_type
                .trim()
                .eq_ignore_ascii_case("text/event-stream")
        });
    if is_sse {
        return upstream_sse_json_rpc_response(response, server_id, method).await;
    }

    let body =
        bounded_upstream_response_text(response, server_id, method, max_response_bytes).await?;

    serde_json::from_str::<Value>(&body)
        .or_else(|error| parse_sse_json_rpc_response(&body).ok_or(error))
        .map_err(|error| {
            warn!(
                server_id,
                method,
                error = %error,
                "MCP upstream response was neither JSON nor SSE JSON-RPC"
            );
            format!("upstream MCP response was neither JSON nor SSE JSON-RPC: {error}")
        })
}

async fn bounded_upstream_response_text(
    response: reqwest::Response,
    server_id: &str,
    method: &str,
    max_response_bytes: usize,
) -> Result<String, String> {
    if response
        .content_length()
        .is_some_and(|length| length > max_response_bytes as u64)
    {
        warn!(
            server_id,
            method,
            max_bytes = max_response_bytes,
            "MCP upstream JSON response exceeded size limit"
        );
        return Err(format!(
            "upstream MCP response exceeded {max_response_bytes} bytes"
        ));
    }

    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            warn!(
                server_id,
                method,
                error = %error,
                "MCP upstream response body could not be read"
            );
            format!("upstream MCP response body could not be read: {error}")
        })?;
        if body.len().saturating_add(chunk.len()) > max_response_bytes {
            warn!(
                server_id,
                method,
                max_bytes = max_response_bytes,
                "MCP upstream JSON response exceeded size limit"
            );
            return Err(format!(
                "upstream MCP response exceeded {max_response_bytes} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }

    String::from_utf8(body).map_err(|error| {
        warn!(
            server_id,
            method,
            error = %error,
            "MCP upstream response body was not UTF-8"
        );
        format!("upstream MCP response body was not UTF-8: {error}")
    })
}

async fn upstream_sse_json_rpc_response(
    response: reqwest::Response,
    server_id: &str,
    method: &str,
) -> Result<Value, String> {
    let not_utf8 = |error: std::str::Utf8Error| {
        warn!(
            server_id,
            method,
            error = %error,
            "MCP upstream SSE event was not UTF-8"
        );
        format!("upstream MCP SSE event was not UTF-8: {error}")
    };
    let mut stream = response.bytes_stream();
    let mut events = UpstreamSseEvents::default();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            warn!(
                server_id,
                method,
                error = %error,
                "MCP upstream SSE response body could not be read"
            );
            format!("upstream MCP SSE response body could not be read: {error}")
        })?;
        match events.push(&chunk) {
            Ok(Some(value)) => return Ok(value),
            Ok(None) => {}
            Err(UpstreamSseError::TooLarge) => {
                warn!(
                    server_id,
                    method,
                    max_bytes = MAX_UPSTREAM_SSE_EVENT_BYTES,
                    "MCP upstream SSE event exceeded size limit"
                );
                return Err(format!(
                    "upstream MCP SSE event exceeded {MAX_UPSTREAM_SSE_EVENT_BYTES} bytes"
                ));
            }
            Err(UpstreamSseError::NotUtf8(error)) => return Err(not_utf8(error)),
        }
    }

    if let Some(value) = events.finish().map_err(not_utf8)? {
        return Ok(value);
    }

    warn!(
        server_id,
        method, "MCP upstream SSE response did not contain a JSON-RPC response"
    );
    Err("upstream MCP SSE response did not contain a JSON-RPC response".to_string())
}

/// Why [`UpstreamSseEvents::push`] refused a chunk.
enum UpstreamSseError {
    /// The unread tail plus the chunk passed [`MAX_UPSTREAM_SSE_EVENT_BYTES`].
    TooLarge,
    NotUtf8(std::str::Utf8Error),
}

/// Incremental reader for the JSON-RPC response in an upstream SSE body.
#[derive(Default)]
struct UpstreamSseEvents {
    /// Bytes not yet part of a complete event.
    buffer: Vec<u8>,
    /// Bytes of `buffer` already searched without finding an event delimiter.
    /// Each chunk resumes the search just before this point instead of
    /// rescanning the whole buffer.
    scanned: usize,
    /// Bytes moved to the front of `buffer` by compaction.
    #[cfg(feature = "test-support")]
    shifted: usize,
}

impl UpstreamSseEvents {
    /// Append one chunk and read every event it completes, returning the first
    /// JSON-RPC response. Read events are skipped with an offset and removed
    /// once per chunk, so many small events in one chunk do not each move the
    /// bytes behind them.
    fn push(&mut self, chunk: &[u8]) -> Result<Option<Value>, UpstreamSseError> {
        self.buffer.extend_from_slice(chunk);
        if self.buffer.len() > MAX_UPSTREAM_SSE_EVENT_BYTES {
            return Err(UpstreamSseError::TooLarge);
        }
        let mut consumed = 0usize;
        while let Some((event_end, delimiter_len)) =
            find_sse_event_delimiter(&self.buffer[consumed..], self.scanned)
        {
            let event = std::str::from_utf8(&self.buffer[consumed..consumed + event_end])
                .map_err(UpstreamSseError::NotUtf8)?;
            if let Some(value) = parse_sse_json_rpc_response(event) {
                return Ok(Some(value));
            }
            consumed += event_end + delimiter_len;
            self.scanned = 0;
        }
        if consumed > 0 {
            self.buffer.drain(..consumed);
            #[cfg(feature = "test-support")]
            {
                self.shifted += self.buffer.len();
            }
        }
        self.scanned = self.buffer.len();
        Ok(None)
    }

    /// Read the unterminated tail at the end of the body.
    fn finish(&self) -> Result<Option<Value>, std::str::Utf8Error> {
        if self.buffer.is_empty() {
            return Ok(None);
        }
        std::str::from_utf8(&self.buffer).map(parse_sse_json_rpc_response)
    }
}

/// Earliest SSE event delimiter in `buffer`, searching from just before
/// `scanned` (the prefix a previous call already searched). Backing up by one
/// byte less than the longest delimiter finds a delimiter that straddles the
/// previous end; one wholly inside the searched prefix would have been found
/// then, so the earliest delimiter is never missed. The search stops at the
/// first delimiter of any form, so it never reads past the event it returns.
fn find_sse_event_delimiter(buffer: &[u8], scanned: usize) -> Option<(usize, usize)> {
    const DELIMITERS: [&[u8]; 3] = [b"\n\n", b"\r\n\r\n", b"\r\r"];
    const LONGEST_DELIMITER: usize = 4;
    let start = scanned
        .saturating_sub(LONGEST_DELIMITER - 1)
        .min(buffer.len());
    (start..buffer.len()).find_map(|position| {
        if !matches!(buffer[position], b'\n' | b'\r') {
            return None;
        }
        DELIMITERS
            .iter()
            .find(|delimiter| buffer[position..].starts_with(delimiter))
            .map(|delimiter| (position, delimiter.len()))
    })
}

fn parse_sse_json_rpc_response(body: &str) -> Option<Value> {
    let normalized = body.replace("\r\n", "\n");
    for event in normalized.split("\n\n") {
        let data = event
            .lines()
            .filter_map(|line| {
                line.trim_start()
                    .strip_prefix("data:")
                    .map(|data| data.strip_prefix(' ').unwrap_or(data))
            })
            .collect::<Vec<_>>()
            .join("\n");
        if data.trim().is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(&data) else {
            continue;
        };
        if value.get("id").is_some()
            && (value.get("result").is_some() || value.get("error").is_some())
        {
            return Some(value);
        }
    }
    None
}

fn validate_json_schema(validator: &jsonschema::Validator, instance: &Value) -> Result<(), String> {
    validator
        .validate(instance)
        .map_err(|error| format!("schema validation failed: {error}"))
}

/// Audit and compile a discovered tool `outputSchema` at catalog construction.
///
/// External `$ref` / `$dynamicRef` targets are refused (the `jsonschema` crate
/// is built without retrievers). Document depth, document node count, and local
/// reference-resolution depth budgets bound both the audit and compile work.
pub(crate) fn compile_tool_output_schema(
    schema: &Value,
) -> Result<Arc<jsonschema::Validator>, String> {
    if !schema.is_object() && !schema.is_boolean() {
        return Err("outputSchema must be a JSON Schema object or boolean".to_string());
    }
    audit_tool_schema(schema, "outputSchema")?;
    config_pattern::build_schema_validator(
        jsonschema::draft202012::options().should_validate_formats(true),
        schema,
    )
    .map(Arc::new)
    .map_err(|error| format!("outputSchema is not a valid JSON Schema: {error}"))
}

/// Audit a generated OpenAPI bridge tool schema under the same depth, node,
/// and local-reference budgets as a discovered `outputSchema`.
pub(crate) fn audit_bridge_tool_schema(schema: &Value) -> Result<(), String> {
    audit_tool_schema(schema, "inputSchema")
}

/// Bounded structural and local-reference audit shared by every tool schema
/// the gateway compiles: discovered `inputSchema` and `outputSchema`, and
/// generated OpenAPI bridge schemas.
///
/// `jsonschema` compiles a chain of distinct local references by recursing
/// once per link, and nothing in the JSON parser bounds a flat `$defs` chain,
/// so every upstream-supplied schema must pass this audit BEFORE it reaches
/// the compiler on the request worker. `label` names the schema in the
/// diagnostic (`inputSchema` / `outputSchema`).
fn audit_tool_schema(schema: &Value, label: &'static str) -> Result<(), String> {
    let mut nodes = 0usize;
    audit_output_schema_structure(schema, 0, &mut nodes, label)?;
    let mut max_depth_seen = HashMap::new();
    let mut active = HashSet::new();
    audit_output_schema_node(schema, schema, 0, &mut max_depth_seen, &mut active, label)
}

fn audit_output_schema_structure(
    node: &Value,
    depth: usize,
    nodes: &mut usize,
    label: &'static str,
) -> Result<(), String> {
    if depth > MAX_OUTPUT_SCHEMA_DEPTH {
        return Err(format!(
            "{label} nests deeper than the {MAX_OUTPUT_SCHEMA_DEPTH}-level schema budget"
        ));
    }
    *nodes += 1;
    if *nodes > MAX_OUTPUT_SCHEMA_NODES {
        return Err(format!(
            "{label} exceeds the {MAX_OUTPUT_SCHEMA_NODES}-node schema budget"
        ));
    }
    match node {
        Value::Array(items) => {
            for item in items {
                audit_output_schema_structure(item, depth + 1, nodes, label)?;
            }
        }
        Value::Object(map) => {
            for value in map.values() {
                audit_output_schema_structure(value, depth + 1, nodes, label)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn audit_output_schema_node(
    node: &Value,
    document: &Value,
    depth: usize,
    max_depth_seen: &mut HashMap<usize, usize>,
    active: &mut HashSet<usize>,
    label: &'static str,
) -> Result<(), String> {
    if depth > MAX_OUTPUT_SCHEMA_REF_DEPTH {
        return Err(format!(
            "{label} exceeds the {MAX_OUTPUT_SCHEMA_REF_DEPTH}-level schema-walk budget"
        ));
    }
    let identity = std::ptr::from_ref(node) as usize;
    if active.contains(&identity) {
        return Ok(());
    }
    if max_depth_seen
        .get(&identity)
        .is_some_and(|seen_depth| *seen_depth >= depth)
    {
        return Ok(());
    }
    max_depth_seen.insert(identity, depth);
    let Value::Object(map) = node else {
        return Ok(());
    };
    active.insert(identity);
    // Every reference keyword any supported draft compiles: `$ref`, the
    // 2020-12 `$dynamicRef`, and the 2019-09 `$recursiveRef`.
    for key in ["$ref", "$dynamicRef", "$recursiveRef"] {
        if let Some(value) = map.get(key) {
            let Some(reference) = value.as_str() else {
                return Err(format!("{label} has a non-string '{key}'"));
            };
            if !reference.starts_with('#') {
                return Err(format!(
                    "{label} has a non-local '{key}'; only local references (starting with '#') are supported and no external reference is ever retrieved"
                ));
            }
            if let Some(target) =
                local_output_schema_pointer_target(document, reference, key, label)?
            {
                audit_output_schema_node(
                    target,
                    document,
                    depth + 1,
                    max_depth_seen,
                    active,
                    label,
                )?;
            }
        }
    }
    for key in ["$id", "id"] {
        if let Some(value) = map.get(key) {
            let Some(id) = value.as_str() else {
                return Err(format!("{label} has a non-string '{key}'"));
            };
            if !id.starts_with('#') && !id.is_empty() {
                return Err(format!(
                    "{label} has a non-local '{key}'; only fragment identifiers are supported"
                ));
            }
        }
    }
    if map.contains_key("$vocabulary") {
        return Err(format!(
            "{label} declares '$vocabulary', which is not supported"
        ));
    }
    for (key, value) in map {
        match key.as_str() {
            "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas" => {
                if let Some(object) = value.as_object() {
                    for child in object.values() {
                        audit_output_schema_node(
                            child,
                            document,
                            depth + 1,
                            max_depth_seen,
                            active,
                            label,
                        )?;
                    }
                }
            }
            "items" => match value {
                Value::Array(items) => {
                    for child in items {
                        audit_output_schema_node(
                            child,
                            document,
                            depth + 1,
                            max_depth_seen,
                            active,
                            label,
                        )?;
                    }
                }
                other => audit_output_schema_node(
                    other,
                    document,
                    depth + 1,
                    max_depth_seen,
                    active,
                    label,
                )?,
            },
            // Draft 4-7 `dependencies`: a schema-valued entry is compiled like
            // `dependentSchemas`; an array-valued entry is a property list.
            "dependencies" => {
                if let Some(object) = value.as_object() {
                    for child in object.values().filter(|child| !child.is_array()) {
                        audit_output_schema_node(
                            child,
                            document,
                            depth + 1,
                            max_depth_seen,
                            active,
                            label,
                        )?;
                    }
                }
            }
            "additionalProperties"
            | "additionalItems"
            | "unevaluatedProperties"
            | "unevaluatedItems"
            | "contains"
            | "propertyNames"
            | "not"
            | "if"
            | "then"
            | "else"
            | "contentSchema" => {
                audit_output_schema_node(
                    value,
                    document,
                    depth + 1,
                    max_depth_seen,
                    active,
                    label,
                )?;
            }
            "allOf" | "anyOf" | "oneOf" | "prefixItems" => {
                if let Some(items) = value.as_array() {
                    for child in items {
                        audit_output_schema_node(
                            child,
                            document,
                            depth + 1,
                            max_depth_seen,
                            active,
                            label,
                        )?;
                    }
                }
            }
            _ => {}
        }
    }
    active.remove(&identity);
    Ok(())
}

fn local_output_schema_pointer_target<'a>(
    document: &'a Value,
    reference: &str,
    key: &str,
    label: &'static str,
) -> Result<Option<&'a Value>, String> {
    let Some(pointer) = reference.strip_prefix('#') else {
        return Ok(None);
    };
    if pointer.is_empty() {
        return Ok(Some(document));
    }
    let pointer = percent_decode_str(pointer).decode_utf8().map_err(|_| {
        format!("{label} '{key}' has a local JSON Pointer fragment that is not valid UTF-8")
    })?;
    if !pointer.starts_with('/') {
        return Err(format!(
            "{label} '{key}' must be a JSON Pointer fragment (starting with '#/')"
        ));
    }
    match document.pointer(pointer.as_ref()) {
        Some(target) => Ok(Some(target)),
        None => Err(format!(
            "{label} '{key}' target '{reference}' was not found"
        )),
    }
}

/// Select the caller-visible representation that `outputSchema` constrains.
///
/// Prefer `structuredContent` when present. Fall back to a single JSON text
/// content block when structured content is absent. When both are present they
/// must agree so validation never accepts a different representation than the
/// caller receives.
fn extract_tool_result_validation_payload(
    result: &Value,
    max_json_text_bytes: usize,
) -> Result<Value, &'static str> {
    let structured = result.get("structuredContent").cloned();
    let content_json =
        extract_tool_result_content_json(result.get("content"), max_json_text_bytes)?;
    match (structured, content_json) {
        (Some(structured), Some(content)) => {
            if structured == content {
                Ok(structured)
            } else {
                Err("structuredContent and content JSON disagree")
            }
        }
        (Some(structured), None) => Ok(structured),
        (None, Some(content)) => Ok(content),
        (None, None) => Err("tool result missing structuredContent and JSON text content"),
    }
}

fn extract_tool_result_content_json(
    content: Option<&Value>,
    max_json_text_bytes: usize,
) -> Result<Option<Value>, &'static str> {
    let Some(content) = content else {
        return Ok(None);
    };
    let Some(items) = content.as_array() else {
        return Err("tool result content must be an array");
    };
    let mut parsed_json: Option<Value> = None;
    for item in items {
        let Some(kind) = item.get("type").and_then(Value::as_str) else {
            continue;
        };
        if kind != "text" {
            continue;
        }
        let Some(text) = item.get("text").and_then(Value::as_str) else {
            return Err("tool result text content missing text");
        };
        if text.len() > max_json_text_bytes {
            return Err("tool result text content exceeded decode budget");
        }
        if crate::util::json_dup_keys::str_ambiguity(text).is_some() {
            return Err("tool result JSON text content is ambiguous");
        }
        let Ok(parsed) = serde_json::from_str::<Value>(text) else {
            // Non-JSON text is ordinary unstructured companion content.
            continue;
        };
        if parsed_json.is_some() {
            return Err("tool result has multiple JSON text content blocks");
        }
        parsed_json = Some(parsed);
    }
    Ok(parsed_json)
}

fn json_rpc_error(
    id: Option<Value>,
    code: i64,
    message: &str,
    internal_detail: Option<String>,
) -> PluginResult {
    let mut metadata = Map::new();
    if let Some(detail) = internal_detail.as_deref() {
        warn_sampled!(
            code,
            message,
            internal_detail = %detail,
            "MCP gateway returning JSON-RPC error"
        );
        metadata.insert(
            "gateway".to_string(),
            Value::String("mcp_gateway".to_string()),
        );
    }
    let error = if metadata.is_empty() {
        json!({ "code": code, "message": message })
    } else {
        json!({ "code": code, "message": message, "data": metadata })
    };
    json_response(
        200,
        json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": error,
        }),
        None,
    )
}

/// The one `tools/call` refusal for a denied, hidden, ungranted, or (with
/// per-consumer grants configured) unknown tool. It never names the tool, a
/// group, or the reason, so the answer reveals nothing about which tools exist
/// or who may call them; the reason is recorded only in
/// `mcp.policy_decision`.
fn tool_call_denied(id: Option<Value>) -> PluginResult {
    json_rpc_error(id, -32001, "MCP tool call denied by gateway policy", None)
}

fn json_rpc_error_value(id: Option<Value>, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message,
        }
    })
}

/// Methods whose aggregate handling routes to an upstream MCP server. Inside an
/// aggregate batch both their request and notification forms are rejected before
/// dispatch (session touch, catalog refresh, policy/schema work, or network I/O)
/// under the singleton-routing restriction.
fn aggregate_method_requires_upstream_routing(method: &str) -> bool {
    matches!(method, "tools/call" | "prompts/get" | "resources/read")
}

enum BatchItemOutcome {
    Notification,
    /// A notification member whose dispatch did not succeed. A notification
    /// never carries a per-item response element, so the batch reports the
    /// failure once at batch level instead of silently claiming success or
    /// answering a message that must not be answered.
    FailedNotification,
    Response {
        value: Value,
        session_header: Option<(String, String)>,
    },
    /// Member prepared a backend route (`PluginResult::Continue`). Aggregate
    /// batches must not dial that route from `before_proxy`; notifications omit
    /// a response element entirely.
    UpstreamBound {
        id: Option<Value>,
        is_notification: bool,
    },
}

fn classify_batch_item_result(
    result: PluginResult,
    id: Option<Value>,
    is_notification: bool,
    downstream_session_header: &str,
) -> BatchItemOutcome {
    match result {
        PluginResult::Continue => BatchItemOutcome::UpstreamBound {
            id,
            is_notification,
        },
        PluginResult::Reject {
            status_code: 202,
            body,
            ..
        } if body.is_empty() => BatchItemOutcome::Notification,
        // An empty 202 is the only success shape for a notification. Any other
        // terminal result is a failure that must not become a response element.
        _ if is_notification => BatchItemOutcome::FailedNotification,
        PluginResult::Reject {
            status_code: 404,
            body,
            ..
        } if body.is_empty() => BatchItemOutcome::Response {
            value: json_rpc_error_value(id, -32004, "MCP session not found"),
            session_header: None,
        },
        PluginResult::Reject {
            status_code,
            body,
            headers,
        } => {
            // Only the configured downstream session header is eligible for
            // batch propagation / final response stamping (case-insensitive).
            let session_header = headers.iter().find_map(|(name, value)| {
                if name.eq_ignore_ascii_case(downstream_session_header) {
                    Some((
                        downstream_session_header.to_ascii_lowercase(),
                        value.clone(),
                    ))
                } else {
                    None
                }
            });
            if let Ok(value) = serde_json::from_str::<Value>(&body)
                && value.is_object()
            {
                return BatchItemOutcome::Response {
                    value,
                    session_header,
                };
            }
            // Non-JSON terminal responses (and empty bodies) become bounded
            // per-item errors so sibling batch members still validate.
            let message = match status_code {
                400 => "Invalid MCP JSON-RPC request",
                404 => "MCP session not found",
                405 => "Unsupported MCP aggregate HTTP method",
                _ => "MCP gateway request failed",
            };
            BatchItemOutcome::Response {
                value: json_rpc_error_value(id, -32600, message),
                session_header: None,
            }
        }
        // Other plugin results are not produced by MCP dispatch today; fail closed.
        _ => BatchItemOutcome::Response {
            value: json_rpc_error_value(id, -32603, "Internal MCP gateway error"),
            session_header: None,
        },
    }
}

fn catalog_error_response(
    id: Option<Value>,
    message: &str,
    error: McpCatalogError,
) -> PluginResult {
    match error {
        McpCatalogError::SessionNotFound => session_not_found_response(),
        McpCatalogError::Refresh(error) => json_rpc_error(id, -32006, message, Some(error)),
    }
}

/// `-32006` when a request targets a catalog family whose most recent refresh
/// failed on every attempted upstream with no last-good state to serve, or
/// whose bounded collision history overflowed during degraded refreshes.
/// Returns `None` when the family is available.
fn family_unavailable_error(
    catalog: &McpCatalog,
    family: &'static str,
    id: Option<Value>,
) -> Option<PluginResult> {
    if catalog.collision_tombstone_overflow.contains(family) {
        return Some(json_rpc_error(
            id,
            -32006,
            "MCP catalog unavailable",
            Some(format!(
                "{family} collision history exceeded bounded retention; a fully authoritative refresh is required"
            )),
        ));
    }
    if !catalog.unavailable.contains(family) {
        return None;
    }
    Some(json_rpc_error(
        id,
        -32006,
        "MCP catalog unavailable",
        Some(format!(
            "every upstream {family} list failed and no last-good {family} catalog exists"
        )),
    ))
}

fn json_response(
    status_code: u16,
    body: Value,
    session_header: Option<(&str, &str)>,
) -> PluginResult {
    json_body_response(status_code, body.to_string(), session_header)
}

/// [`json_response`] for a body that is already serialized JSON.
fn json_body_response(
    status_code: u16,
    body: String,
    session_header: Option<(&str, &str)>,
) -> PluginResult {
    let mut headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);
    if let Some((name, value)) = session_header {
        headers.insert(name.to_ascii_lowercase(), value.to_string());
    }
    PluginResult::Reject {
        status_code,
        body,
        headers,
    }
}

fn empty_response(status_code: u16) -> PluginResult {
    PluginResult::Reject {
        status_code,
        body: String::new(),
        headers: HashMap::new(),
    }
}

/// Response headers for an attached aggregate SSE listener. `no-cache` plus the
/// nginx-style `x-accel-buffering: no` keep intermediaries from buffering an
/// event stream; `Content-Length` is never authored here — the reject builder
/// selects streaming framing instead.
fn sse_listener_headers() -> HashMap<String, String> {
    let mut headers = HashMap::new();
    insert_header(&mut headers, "content-type", "text/event-stream");
    insert_header(&mut headers, "cache-control", "no-cache");
    insert_header(&mut headers, "x-accel-buffering", "no");
    headers
}

fn insert_header(headers: &mut HashMap<String, String>, name: &str, value: &str) {
    headers.insert(name.to_string(), value.to_string());
}

fn session_not_found_response() -> PluginResult {
    empty_response(404)
}

/// Insert a discovered catalog entry under `key`, skipping (and warning on) any
/// public-name collision across upstreams. A colliding name is exposed by
/// *neither* upstream: that prevents silent routing to the wrong upstream (the
/// original collision concern) while keeping the rest of the catalog usable
/// rather than failing discovery wholesale. Applied uniformly to tools, prompts,
/// and resources so collision behavior is consistent across item types.
fn insert_catalog_entry<T>(
    map: &mut HashMap<String, T>,
    collided: &mut HashSet<String>,
    key: String,
    entry: T,
    server_id: &str,
    item_kind: &str,
) {
    if collided.contains(&key) {
        warn!(
            public_name = %key,
            server_id,
            item_kind,
            "skipping MCP catalog entry: public name already collided across upstreams"
        );
        return;
    }
    if map.remove(&key).is_some() {
        collided.insert(key.clone());
        warn!(
            public_name = %key,
            server_id,
            item_kind,
            "skipping colliding MCP catalog entries: duplicate public name across upstreams"
        );
        return;
    }
    map.insert(key, entry);
}

/// Carry one failed upstream's last-good entries for a single catalog family
/// into the rebuilt catalog so a per-upstream refresh failure degrades only
/// that upstream. Carried entries still pass through `insert_catalog_entry`,
/// so a stale name colliding with another upstream's fresh name is dropped for
/// both and can never route ambiguously.
fn carry_stale_entries<T: Clone>(
    old_entries: &HashMap<String, T>,
    entries: &mut HashMap<String, T>,
    collided: &mut HashSet<String>,
    belongs_to_server: impl Fn(&T) -> bool,
    server_id: &str,
    item_kind: &str,
) {
    for (key, entry) in old_entries {
        if !belongs_to_server(entry) {
            continue;
        }
        insert_catalog_entry(
            entries,
            collided,
            key.clone(),
            entry.clone(),
            server_id,
            item_kind,
        );
    }
}

/// Bound collision history by the aggregate number of items all attempted
/// upstream lists can return in one family refresh. A single per-list limit is
/// insufficient because several servers can contribute distinct collisions.
fn family_collision_tombstone_limit(
    refresh_stats: Option<&FamilyRefreshStats>,
    max_items_per_list: usize,
) -> usize {
    refresh_stats.map_or(0, |stats| {
        stats.attempted.saturating_mul(max_items_per_list)
    })
}

/// Keep every previously ambiguous public key suppressed unless the current
/// family refresh is authoritative. If the union of current and historical
/// collisions exceeds the aggregate refresh bound, retain no attacker-chosen
/// subset: clear the family map and replace the keys with one sticky overflow
/// bit. This prevents lexicographic/hash ordering or repeated degraded
/// refreshes from resurrecting a suppressed route. A fully authoritative
/// refresh discards historical uncertainty and rebuilds from current results.
fn reconcile_collision_tombstones<T>(
    old_collisions: &HashSet<String>,
    collisions: &mut HashSet<String>,
    entries: &mut HashMap<String, T>,
    refresh_stats: Option<&FamilyRefreshStats>,
    max_tombstones: usize,
    previously_overflowed: bool,
) -> bool {
    let fully_authoritative = refresh_stats.is_some_and(FamilyRefreshStats::fully_authoritative);
    let mut overflowed = collisions.len() > max_tombstones;

    if !fully_authoritative {
        overflowed |= previously_overflowed;
        if !overflowed {
            for key in old_collisions {
                entries.remove(key);
                if collisions.contains(key) {
                    continue;
                }
                if collisions.len() == max_tombstones {
                    overflowed = true;
                    break;
                }
                collisions.insert(key.clone());
            }
        }
    }

    if overflowed {
        entries.clear();
        collisions.clear();
    }
    overflowed
}

/// HTTP 400 for a request that requires an MCP session but carried no session
/// header. Distinct from `session_not_found_response` (404 = terminated/unknown
/// session): the message reflects the real cause (the client never sent
/// `Mcp-Session-Id`) rather than attributing it to the upstream.
fn missing_session_response(id: Option<Value>) -> PluginResult {
    json_response(
        400,
        json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": {
                "code": -32600,
                "message": "Missing Mcp-Session-Id header; call initialize to obtain a session"
            }
        }),
        None,
    )
}

/// The session-independent part of a catalog tool entry: its public name,
/// schemas, compiled validators, and hashes. Schemas and validators are
/// `Arc`-shared, so cloning parts into another session's catalog copies no
/// schema and compiles nothing.
#[derive(Clone)]
struct ToolDefinitionParts {
    public_name: String,
    upstream_name: String,
    input_schema: Arc<Value>,
    output_schema: Option<Arc<Value>>,
    title: Option<String>,
    description: Option<String>,
    annotations: Option<Value>,
    input_validator: Arc<jsonschema::Validator>,
    output_validator: Option<Arc<jsonschema::Validator>>,
    schema_hash: String,
}

/// Session-independent catalog parts of one listed tool definition, or `None`
/// (with a warning) when its schemas cannot be compiled.
fn tool_definition_parts(
    server: &McpServerConfig,
    namespace_separator: &str,
    validate_tool_results: bool,
    item: Value,
) -> Option<ToolDefinitionParts> {
    let name = item.get("name")?.as_str()?.to_string();
    let public_name = namespaced(&server.namespace, namespace_separator, &name);
    let input_schema = item
        .get("inputSchema")
        .cloned()
        .unwrap_or_else(|| json!({"type": "object"}));
    let output_schema = item.get("outputSchema").cloned();
    let schema_hash = if validate_tool_results {
        hash_value(&json!({
            "inputSchema": input_schema,
            "outputSchema": output_schema,
        }))
    } else {
        // Preserve the pre-enforcement catalog contract when result
        // validation is disabled: an upstream outputSchema is descriptive
        // only, so it cannot hide or remove an otherwise valid tool.
        hash_value(&input_schema)
    };
    // The upstream-supplied inputSchema reaches the recursive `jsonschema`
    // compiler on the request worker, whether or not argument validation is
    // enforced, so it must pass the same bounded depth / node / local-`$ref`
    // walk audit as `outputSchema` first. A refused schema omits only this
    // tool; healthy siblings stay listed.
    if let Err(error) = audit_tool_schema(&input_schema, "inputSchema") {
        warn!(
            server_id = %server.server_id,
            tool = %name,
            error = %error,
            "Skipping MCP tool with an inputSchema outside the schema admission budget"
        );
        return None;
    }
    let input_validator =
        match config_pattern::build_schema_validator(jsonschema::options(), &input_schema) {
            Ok(validator) => Arc::new(validator),
            Err(error) => {
                warn!(
                    server_id = %server.server_id,
                    tool = %name,
                    error = %error,
                    "Skipping MCP tool with invalid inputSchema"
                );
                return None;
            }
        };
    let output_validator = if validate_tool_results {
        match output_schema.as_ref() {
            Some(schema) => match compile_tool_output_schema(schema) {
                Ok(validator) => Some(validator),
                Err(error) => {
                    warn!(
                        server_id = %server.server_id,
                        tool = %name,
                        error = %error,
                        "Skipping MCP tool with invalid outputSchema"
                    );
                    return None;
                }
            },
            None => None,
        }
    } else {
        None
    };
    let description = item
        .get("description")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Some(ToolDefinitionParts {
        public_name,
        upstream_name: name,
        input_schema: Arc::new(input_schema),
        output_schema: output_schema.map(Arc::new),
        title: item
            .get("title")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        description,
        annotations: item.get("annotations").cloned(),
        input_validator,
        output_validator,
        schema_hash,
    })
}

/// Catalog parts of every OpenAPI bridge tool, built once per plugin
/// instance. A bridge's tool list is static, so each session's catalog
/// refresh clones these `Arc`-shared parts instead of copying the
/// definitions and recompiling their validators on every refresh.
fn build_bridge_tool_parts(
    servers: &HashMap<String, McpServerConfig>,
    namespace_separator: &str,
    validate_tool_results: bool,
) -> HashMap<String, Arc<[ToolDefinitionParts]>> {
    let mut built = HashMap::new();
    for server in servers.values() {
        let Some(bridge) = server.bridge() else {
            continue;
        };
        let mut parts = Vec::with_capacity(bridge.tool_count());
        for (_, tool) in bridge.tools() {
            let item = tool.clone();
            if let Some(part) =
                tool_definition_parts(server, namespace_separator, validate_tool_results, item)
            {
                parts.push(part);
            }
        }
        built.insert(server.server_id.clone(), Arc::from(parts));
    }
    built
}

/// `tools/list` response, serialized by reference from the session catalog.
#[derive(serde::Serialize)]
struct ToolsListResponse<'a> {
    jsonrpc: &'static str,
    id: &'a Value,
    result: ToolsListResult<'a>,
}

#[derive(serde::Serialize)]
struct ToolsListResult<'a> {
    tools: Vec<PublicToolItem<'a>>,
}

/// One public `tools/list` item. Borrows the entry's `Arc`-shared schemas
/// instead of cloning them; only the namespaced description is built.
#[derive(serde::Serialize)]
struct PublicToolItem<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(rename = "inputSchema")]
    input_schema: &'a Value,
    #[serde(rename = "outputSchema", skip_serializing_if = "Option::is_none")]
    output_schema: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<&'a Value>,
}

impl<'a> PublicToolItem<'a> {
    fn from_entry(entry: &'a ToolCatalogEntry) -> Self {
        Self {
            name: &entry.public_name,
            title: entry.title.as_deref(),
            description: entry
                .description
                .as_ref()
                .map(|description| format!("[{}] {}", entry.namespace, description)),
            input_schema: &entry.input_schema,
            output_schema: entry.output_schema.as_deref(),
            annotations: entry.annotations.as_ref(),
        }
    }
}

/// Serialized size of `value` as compact JSON, without allocating the bytes.
fn serialized_json_len(value: &Value) -> serde_json::Result<usize> {
    struct ByteCounter(usize);
    impl std::io::Write for ByteCounter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.0)
}

fn prompt_entry_to_public_value(entry: &PromptCatalogEntry) -> Value {
    let mut object = Map::new();
    object.insert("name".to_string(), Value::String(entry.public_name.clone()));
    if let Some(title) = &entry.title {
        object.insert("title".to_string(), Value::String(title.clone()));
    }
    if let Some(description) = &entry.description {
        object.insert(
            "description".to_string(),
            Value::String(format!("[{}] {}", entry.namespace, description)),
        );
    }
    // Only the prompt NAME is namespaced. Argument names are prompt-local, so
    // the declared argument list is republished exactly as discovered — a
    // client that cannot see it cannot know what `prompts/get` requires.
    if let Some(arguments) = &entry.arguments {
        object.insert("arguments".to_string(), arguments.clone());
    }
    if let Some(arguments_schema) = &entry.arguments_schema {
        object.insert("argumentsSchema".to_string(), arguments_schema.clone());
    }
    Value::Object(object)
}

fn resource_entry_to_public_value(entry: &ResourceCatalogEntry) -> Value {
    let mut object = Map::new();
    object.insert("uri".to_string(), Value::String(entry.public_uri.clone()));
    if let Some(name) = &entry.name {
        object.insert("name".to_string(), Value::String(name.clone()));
    }
    if let Some(description) = &entry.description {
        object.insert(
            "description".to_string(),
            Value::String(format!("[{}] {}", entry.namespace, description)),
        );
    }
    if let Some(mime_type) = &entry.mime_type {
        object.insert("mimeType".to_string(), Value::String(mime_type.clone()));
    }
    Value::Object(object)
}

fn resource_template_entry_to_public_value(entry: &ResourceTemplateCatalogEntry) -> Value {
    let mut object = Map::new();
    object.insert(
        "uriTemplate".to_string(),
        Value::String(entry.public_uri_template.clone()),
    );
    if let Some(name) = &entry.name {
        object.insert("name".to_string(), Value::String(name.clone()));
    }
    if let Some(title) = &entry.title {
        object.insert("title".to_string(), Value::String(title.clone()));
    }
    if let Some(description) = &entry.description {
        object.insert(
            "description".to_string(),
            Value::String(format!("[{}] {}", entry.namespace, description)),
        );
    }
    if let Some(mime_type) = &entry.mime_type {
        object.insert("mimeType".to_string(), Value::String(mime_type.clone()));
    }
    if let Some(annotations) = &entry.annotations {
        object.insert("annotations".to_string(), annotations.clone());
    }
    if let Some(icons) = &entry.icons {
        object.insert("icons".to_string(), icons.clone());
    }
    Value::Object(object)
}

fn namespaced(namespace: &str, separator: &str, upstream_name: &str) -> String {
    let mut value = String::with_capacity(namespace.len() + separator.len() + upstream_name.len());
    value.push_str(namespace);
    value.push_str(separator);
    value.push_str(upstream_name);
    value
}

fn public_resource_uri(server_id: &str, upstream_uri: &str) -> String {
    format!(
        "mcp://{}/{}",
        server_id,
        utf8_percent_encode(upstream_uri, NON_ALPHANUMERIC)
    )
}

fn public_resource_template_uri(server_id: &str, upstream_uri_template: &str) -> String {
    let mut encoded = String::new();
    let mut index = 0;
    while let Some(open_offset) = upstream_uri_template[index..].find('{') {
        let open = index + open_offset;
        encoded.push_str(
            &utf8_percent_encode(&upstream_uri_template[index..open], NON_ALPHANUMERIC).to_string(),
        );
        let Some(close_offset) = upstream_uri_template[open + 1..].find('}') else {
            encoded.push_str(
                &utf8_percent_encode(&upstream_uri_template[open..], NON_ALPHANUMERIC).to_string(),
            );
            return format!("mcp://{server_id}/{encoded}");
        };
        let close = open + 1 + close_offset;
        encoded.push_str(&upstream_uri_template[open..=close]);
        index = close + 1;
    }
    encoded.push_str(
        &utf8_percent_encode(&upstream_uri_template[index..], NON_ALPHANUMERIC).to_string(),
    );
    format!("mcp://{server_id}/{encoded}")
}

fn public_resource_uri_parts(public_uri: &str) -> Option<(&str, String)> {
    let rest = public_uri.strip_prefix("mcp://")?;
    let (server_id, encoded_upstream_uri) = rest.split_once('/')?;
    let upstream_uri = percent_decode_str(encoded_upstream_uri)
        .decode_utf8()
        .ok()?
        .into_owned();
    Some((server_id, upstream_uri))
}

fn uri_template_regex(uri_template: &str) -> Result<Regex, String> {
    let mut pattern = String::from("^");
    let mut index = 0;
    while let Some(open_offset) = uri_template[index..].find('{') {
        let open = index + open_offset;
        pattern.push_str(&regex::escape(&uri_template[index..open]));
        let close_offset = uri_template[open + 1..]
            .find('}')
            .ok_or_else(|| "unclosed URI template expression".to_string())?;
        let close = open + 1 + close_offset;
        let expression = &uri_template[open + 1..close];
        if expression.trim().is_empty() || expression.contains('{') {
            return Err("invalid URI template expression".to_string());
        }
        pattern.push_str("(.*)");
        index = close + 1;
    }
    if uri_template[index..].contains('}') {
        return Err("unmatched URI template close brace".to_string());
    }
    pattern.push_str(&regex::escape(&uri_template[index..]));
    pattern.push('$');
    config_pattern::compile(&pattern).map_err(|error| error.to_string())
}

fn resource_template_route(catalog: &McpCatalog, public_uri: &str) -> Option<(String, String)> {
    let (server_id, upstream_uri) = public_resource_uri_parts(public_uri)?;
    catalog
        .resource_templates
        .values()
        .find(|entry| {
            entry.server_id == server_id && entry.uri_template_regex.is_match(&upstream_uri)
        })
        .map(|entry| (entry.server_id.clone(), upstream_uri))
}

fn hash_value(value: &Value) -> String {
    match serde_json::to_vec(value) {
        Ok(bytes) => hex::encode(Sha256::digest(bytes)),
        Err(_) => hash_str(&value.to_string()),
    }
}

/// Record a client-supplied identifier in request metadata, bounded by
/// [`MAX_LOGGED_IDENTIFIER_BYTES`]. A longer value keeps its prefix (cut at a
/// UTF-8 boundary) followed by `...sha256:` and the hex SHA-256 of the complete
/// value, so distinct long values stay distinguishable in logs without being
/// copied in full (`GHSA-f5px-j9pq-7cxm`).
fn bounded_metadata_identifier(value: &str) -> String {
    if value.len() <= MAX_LOGGED_IDENTIFIER_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_LOGGED_IDENTIFIER_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...sha256:{}", &value[..end], hash_str(value))
}

/// Verify-by-default backend TLS for every directly routed MCP upstream, built
/// once so routing a request clones an `Arc` instead of allocating a config.
static DEFAULT_UPSTREAM_TLS: LazyLock<Arc<BackendTlsConfig>> =
    LazyLock::new(|| Arc::new(BackendTlsConfig::default_verify()));

fn hash_str(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Case-insensitive header lookup that prefers the lowercase map key. Every
/// built-in caller passes a lowercase literal, so `name` is lowercased (one
/// allocation) only when it actually contains an uppercase byte, such as an
/// operator-configured session header name.
fn header_value<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    let lowercase_hit = if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        headers.get(&name.to_ascii_lowercase())
    } else {
        headers.get(name)
    };
    lowercase_hit
        .or_else(|| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value)
        })
        .map(String::as_str)
}

/// Remove every request-header entry an upstream would read as `name`: header
/// map keys are not guaranteed to be lowercased (see `header_value`'s
/// fallback), and a CGI-style upstream reads `_` as `-`, so a single lookup
/// would leave a client's `X_Upstream_Key` beside the gateway's value.
fn remove_header(headers: &mut HashMap<String, String>, name: &str) {
    crate::proxy::headers::remove_backend_equivalent_request_headers(headers, name);
}

fn optional_object<'a>(
    object: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a Map<String, Value>>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(value)) => Ok(Some(value)),
        Some(other) => Err(format!(
            "mcp_gateway: `{key}` must be an object, got {other:?}",
            other = other.to_string()
        )),
    }
}

fn optional_bool(object: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(other) => Err(format!(
            "mcp_gateway: `{key}` must be a boolean, got {other:?}",
            other = other.to_string()
        )),
    }
}

fn optional_string<'a>(
    object: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(other) => Err(format!(
            "mcp_gateway: `{key}` must be a string, got {other:?}",
            other = other.to_string()
        )),
    }
}

fn optional_string_from_object(
    object: Option<&Map<String, Value>>,
    key: &str,
) -> Result<Option<String>, String> {
    match object.and_then(|object| object.get(key)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(other) => Err(format!(
            "mcp_gateway: `{key}` must be a string, got {other:?}",
            other = other.to_string()
        )),
    }
}

fn optional_bool_from_object(
    object: Option<&Map<String, Value>>,
    key: &str,
) -> Result<Option<bool>, String> {
    match object.and_then(|object| object.get(key)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(other) => Err(format!(
            "mcp_gateway: `{key}` must be a boolean, got {other:?}",
            other = other.to_string()
        )),
    }
}

fn optional_u64_from_object(
    object: Option<&Map<String, Value>>,
    key: &str,
) -> Result<Option<u64>, String> {
    match object.and_then(|object| object.get(key)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(value)) => value
            .as_u64()
            .ok_or_else(|| format!("mcp_gateway: `{key}` must be a non-negative integer"))
            .map(Some),
        Some(other) => Err(format!(
            "mcp_gateway: `{key}` must be a non-negative integer, got {other:?}",
            other = other.to_string()
        )),
    }
}

fn optional_string_vec_from_object(
    object: Option<&Map<String, Value>>,
    key: &str,
) -> Result<Option<Vec<String>>, String> {
    let Some(value) = object.and_then(|object| object.get(key)) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let array = value
        .as_array()
        .ok_or_else(|| format!("mcp_gateway: `{key}` must be an array"))?;
    let mut values = Vec::with_capacity(array.len());
    for (idx, item) in array.iter().enumerate() {
        values.push(
            item.as_str()
                .ok_or_else(|| format!("mcp_gateway: `{key}[{idx}]` must be a string"))?
                .to_string(),
        );
    }
    Ok(Some(values))
}

/// Reject unknown keys after calling out Claude-Desktop-style stdio spawn fields.
/// `path` is a fixed schema path; callers must omit supplied map keys.
fn reject_unknown_mcp_keys(
    object: &Map<String, Value>,
    path: &str,
    allowed: &[&str],
) -> Result<(), String> {
    reject_stdio_transport_keys(object, path)?;
    reject_unknown_keys(object, path, allowed, &format!("mcp_gateway: `{path}`: "))
}

/// `command` / `args` / `stdio` look like a stdio MCP spawn. The plugin is HTTP-only.
fn reject_stdio_transport_keys(object: &Map<String, Value>, path: &str) -> Result<(), String> {
    let mut found: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| MCP_STDIO_TRANSPORT_KEYS.contains(key))
        .collect();
    if found.is_empty() {
        return Ok(());
    }
    found.sort_unstable();
    let names = found
        .iter()
        .map(|key| format!("`{key}`"))
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "mcp_gateway: `{path}` field(s) {names} are not supported because mcp_gateway is HTTP-only and does not spawn stdio MCP processes; set `servers.*.upstream_url` to an `http://` or `https://` MCP endpoint instead"
    ))
}

fn parse_discovery(object: &Map<String, Value>) -> Result<McpDiscoveryConfig, String> {
    let discovery = optional_object(object, "discovery")?;
    if let Some(discovery) = discovery {
        reject_unknown_mcp_keys(discovery, "config.discovery", MCP_DISCOVERY_KEYS)?;
    }
    let namespace_separator = optional_string_from_object(discovery, "namespace_separator")?
        .unwrap_or_else(|| ".".to_string());
    if namespace_separator.is_empty() {
        return Err("mcp_gateway: `discovery.namespace_separator` must not be empty".to_string());
    }
    let cache_ttl_seconds =
        optional_u64_from_object(discovery, "cache_ttl_seconds")?.unwrap_or(300);
    if cache_ttl_seconds == 0 {
        return Err(
            "mcp_gateway: `discovery.cache_ttl_seconds` must be greater than zero".to_string(),
        );
    }
    let on_new_tool = DiscoveryBehavior::parse(
        optional_string_from_object(discovery, "on_new_tool")?
            .as_deref()
            .unwrap_or("hide_until_configured"),
        "discovery.on_new_tool",
    )?;
    let on_schema_change = DiscoveryBehavior::parse(
        optional_string_from_object(discovery, "on_schema_change")?
            .as_deref()
            .unwrap_or("hide_until_configured"),
        "discovery.on_schema_change",
    )?;
    Ok(McpDiscoveryConfig {
        aggregate_tools: optional_bool_from_object(discovery, "aggregate_tools")?.unwrap_or(true),
        aggregate_resources: optional_bool_from_object(discovery, "aggregate_resources")?
            .unwrap_or(true),
        aggregate_prompts: optional_bool_from_object(discovery, "aggregate_prompts")?
            .unwrap_or(true),
        namespace_separator,
        cache_ttl: Duration::from_secs(cache_ttl_seconds),
        on_new_tool,
        on_schema_change,
    })
}

fn parse_sessions(object: &Map<String, Value>) -> Result<McpSessionConfig, String> {
    let sessions = optional_object(object, "sessions")?;
    if let Some(sessions) = sessions {
        reject_unknown_mcp_keys(sessions, "config.sessions", MCP_SESSIONS_KEYS)?;
    }
    let initialize_upstreams = InitializeStrategy::parse(
        optional_string_from_object(sessions, "initialize_upstreams")?
            .as_deref()
            .unwrap_or("lazy"),
        "sessions.initialize_upstreams",
    )?;
    let session_ttl_seconds = optional_u64_from_object(sessions, "session_ttl_seconds")?
        .unwrap_or(DEFAULT_SESSION_TTL_SECONDS);
    if session_ttl_seconds == 0 {
        return Err(
            "mcp_gateway: `sessions.session_ttl_seconds` must be greater than zero".to_string(),
        );
    }
    let max_sessions =
        optional_u64_from_object(sessions, "max_sessions")?.unwrap_or(DEFAULT_MAX_SESSIONS as u64);
    if max_sessions == 0 {
        return Err("mcp_gateway: `sessions.max_sessions` must be greater than zero".to_string());
    }
    let max_sessions = usize::try_from(max_sessions)
        .map_err(|_| "mcp_gateway: `sessions.max_sessions` is too large".to_string())?;
    let max_sessions_per_principal =
        optional_u64_from_object(sessions, "max_sessions_per_principal")?
            .unwrap_or(DEFAULT_MAX_SESSIONS_PER_PRINCIPAL.min(max_sessions) as u64);
    if max_sessions_per_principal == 0 || max_sessions_per_principal > max_sessions as u64 {
        return Err(
            "mcp_gateway: `sessions.max_sessions_per_principal` must be from 1 through `sessions.max_sessions`"
                .to_string(),
        );
    }
    let max_sessions_per_principal = usize::try_from(max_sessions_per_principal).map_err(|_| {
        "mcp_gateway: `sessions.max_sessions_per_principal` is too large".to_string()
    })?;
    let downstream_session_header =
        optional_string_from_object(sessions, "downstream_session_header")?
            .unwrap_or_else(|| "mcp-session-id".to_string());
    validate_session_header_name(
        &downstream_session_header,
        "sessions.downstream_session_header",
    )?;
    // This one is stamped onto the CLIENT response (`json_response` /
    // `classify_batch_item_result` insert it into a `PluginResult::Reject`
    // header map), so it is an arbitrary response-header destination. Reject
    // protocol-managed framing / connection-control names with the shared
    // case-insensitive predicate: the gateway's final wire boundary owns
    // Content-Length and the hop-by-hop set. `upstream_session_header` is a
    // backend REQUEST field and keeps its own contract.
    if crate::proxy::headers::is_protocol_managed_plugin_response_destination(
        &downstream_session_header,
    ) {
        return Err(format!(
            "mcp_gateway: `sessions.downstream_session_header` is protocol-managed (hop-by-hop or \
             framing) and cannot carry an MCP session id: {:?}",
            downstream_session_header.to_ascii_lowercase()
        ));
    }
    let upstream_session_header = optional_string_from_object(sessions, "upstream_session_header")?
        .unwrap_or_else(|| "mcp-session-id".to_string());
    validate_session_header_name(&upstream_session_header, "sessions.upstream_session_header")?;
    Ok(McpSessionConfig {
        downstream_session_header,
        upstream_session_header,
        initialize_upstreams,
        session_ttl: Duration::from_secs(session_ttl_seconds),
        max_sessions,
        max_sessions_per_principal,
        sse_multiplexing: optional_bool_from_object(sessions, "sse_multiplexing")?.unwrap_or(false),
        sse_bounds: parse_sse_bounds(sessions)?,
    })
}

/// Parse the `sessions.sse_*` bounds for the aggregate SSE broker.
///
/// Range enforcement lives in [`AggregateSseBounds::validate`], which produces
/// field-specific diagnostics that never echo the configured value; this only
/// reads the raw values and refuses ones a `usize` cannot represent.
fn parse_sse_bounds(sessions: Option<&Map<String, Value>>) -> Result<AggregateSseBounds, String> {
    let mut bounds = AggregateSseBounds::default();
    let key = "sse_max_streams_per_session";
    if let Some(value) = optional_u64_from_object(sessions, key)? {
        bounds.max_streams_per_session = sse_usize(value, key)?;
    }
    let key = "sse_max_retained_events";
    if let Some(value) = optional_u64_from_object(sessions, key)? {
        bounds.max_retained_events = sse_usize(value, key)?;
    }
    let key = "sse_max_retained_bytes";
    if let Some(value) = optional_u64_from_object(sessions, key)? {
        bounds.max_retained_bytes = sse_usize(value, key)?;
    }
    let key = "sse_max_event_bytes";
    if let Some(value) = optional_u64_from_object(sessions, key)? {
        bounds.max_event_bytes = sse_usize(value, key)?;
    }
    let key = "sse_max_replay_events";
    if let Some(value) = optional_u64_from_object(sessions, key)? {
        bounds.max_replay_events = sse_usize(value, key)?;
    }
    let key = "sse_max_stream_id_bytes";
    if let Some(value) = optional_u64_from_object(sessions, key)? {
        bounds.max_stream_id_bytes = sse_usize(value, key)?;
    }
    let key = "sse_max_last_event_id_bytes";
    if let Some(value) = optional_u64_from_object(sessions, key)? {
        bounds.max_last_event_id_bytes = sse_usize(value, key)?;
    }
    let key = "sse_listener_max_lifetime_seconds";
    if let Some(value) = optional_u64_from_object(sessions, key)? {
        bounds.listener_max_lifetime = Duration::from_secs(value);
    }
    let key = "sse_keepalive_seconds";
    if let Some(value) = optional_u64_from_object(sessions, key)? {
        bounds.keepalive_interval = Duration::from_secs(value);
    }
    bounds.validate()
}

fn sse_usize(value: u64, key: &str) -> Result<usize, String> {
    match usize::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(format!("mcp_gateway: `sessions.{key}` is too large")),
    }
}

fn parse_capabilities(object: &Map<String, Value>) -> Result<McpCapabilitiesConfig, String> {
    let capabilities = optional_object(object, "capabilities")?;
    if let Some(capabilities) = capabilities {
        reject_unknown_mcp_keys(capabilities, "config.capabilities", MCP_CAPABILITIES_KEYS)?;
    }
    Ok(McpCapabilitiesConfig {
        advertise_tools: optional_bool_from_object(capabilities, "advertise_tools")?
            .unwrap_or(true),
        advertise_resources: optional_bool_from_object(capabilities, "advertise_resources")?
            .unwrap_or(true),
        advertise_prompts: optional_bool_from_object(capabilities, "advertise_prompts")?
            .unwrap_or(true),
        advertise_logging: optional_bool_from_object(capabilities, "advertise_logging")?
            .unwrap_or(false),
        advertise_completions: optional_bool_from_object(capabilities, "advertise_completions")?
            .unwrap_or(false),
        advertise_tasks: optional_bool_from_object(capabilities, "advertise_tasks")?
            .unwrap_or(false),
        passthrough_unknown_methods: optional_bool_from_object(
            capabilities,
            "passthrough_unknown_methods",
        )?
        .unwrap_or(false),
    })
}

fn parse_policy(object: &Map<String, Value>) -> Result<McpPolicy, String> {
    let policy = optional_object(object, "policy")?;
    if let Some(policy) = policy {
        reject_unknown_mcp_keys(policy, "config.policy", MCP_POLICY_KEYS)?;
    }
    let default_action = match optional_string_from_object(policy, "default_action")?
        .as_deref()
        .unwrap_or("deny")
    {
        "allow" => PolicyAction::Allow,
        "deny" => PolicyAction::Deny,
        other => {
            return Err(format!(
                "mcp_gateway: `policy.default_action` must be `allow` or `deny`, got {other:?}"
            ));
        }
    };
    let hide_denied_tools = optional_bool_from_object(policy, "hide_denied_tools")?.unwrap_or(true);
    let mut tools = HashMap::new();
    let mut grant_groups = HashMap::new();
    if let Some(tools_object) = policy
        .and_then(|policy| policy.get("tools"))
        .and_then(Value::as_object)
    {
        for (tool_name, tool_policy) in tools_object {
            let object = tool_policy.as_object().ok_or_else(|| {
                format!("mcp_gateway: `policy.tools` entry {tool_name:?} must be an object")
            })?;
            reject_unknown_mcp_keys(object, "config.policy.tools.*", MCP_POLICY_TOOL_KEYS)?;
            let action = PolicyAction::parse(
                optional_string(object, "action")?.ok_or_else(|| {
                    format!(
                        "mcp_gateway: `policy.tools.*.action` is required for tool {tool_name:?}"
                    )
                })?,
                "policy.tools.*.action",
            )?;
            let grant = parse_tool_grant(object, tool_name, action, &mut grant_groups)?;
            tools.insert(tool_name.clone(), McpToolPolicy { action, grant });
        }
    } else if policy
        .and_then(|policy| policy.get("tools"))
        .is_some_and(|value| !value.is_null())
    {
        return Err("mcp_gateway: `policy.tools` must be an object".to_string());
    }
    let default_prompt_action =
        parse_item_default_action(policy, "default_prompt_action")?.unwrap_or(default_action);
    let default_resource_action =
        parse_item_default_action(policy, "default_resource_action")?.unwrap_or(default_action);
    let prompts = parse_item_policy_map(policy, "prompts")?;
    let resources = parse_item_policy_map(policy, "resources")?;
    let (exact_resource_denies, template_resource_denies) =
        parse_resource_deny_bindings(&resources)?;
    Ok(McpPolicy {
        default_action,
        hide_denied_tools,
        tools,
        default_prompt_action,
        default_resource_action,
        prompts,
        resources,
        exact_resource_denies,
        template_resource_denies,
        grant_groups,
    })
}

/// Decode every non-allow `policy.resources` key into the upstream identity it
/// denies, so resource denies are enforced from configuration and never fail
/// open because a session's catalog lacks the binding (a failed or partial
/// `resources/list` / `resources/templates/list`).
///
/// A key in `mcp://{server_id}/{percent-encoded upstream URI}` form is an exact
/// deny; one carrying a `{...}` expression is a template deny and must decode
/// to a valid URI template (the public template URI keeps expressions raw and
/// percent-encodes the literal parts). A template deny that cannot be compiled
/// is refused at load: silently ignoring it would leave its resources open, and
/// so is a deny whose percent-encoding is nested too deep to compare. An exact
/// key in any other form can only ever match that exact requested spelling,
/// which the per-key lookup already handles.
fn parse_resource_deny_bindings(
    resources: &HashMap<String, PolicyAction>,
) -> Result<ResourceDenyBindings, String> {
    let mut exact = HashSet::new();
    let mut templates = Vec::new();
    for (key, action) in resources {
        if *action == PolicyAction::Allow {
            continue;
        }
        let is_template = key.contains('{');
        let decoded = key
            .strip_prefix("mcp://")
            .and_then(|rest| rest.split_once('/'))
            .and_then(|(server_id, encoded)| {
                percent_decode_str(encoded)
                    .decode_utf8()
                    .ok()
                    .map(|upstream| (server_id.to_string(), upstream.into_owned()))
            });
        match (decoded, is_template) {
            (Some((server_id, upstream_template)), true) => {
                uri_template_regex(&upstream_template).map_err(|_| {
                    "mcp_gateway: `policy.resources` template deny keys must be public resource-template URIs (`mcp://{server_id}/...` with valid `{...}` expressions)".to_string()
                })?;
                let pattern = ResourceUriPattern::new(&upstream_template)
                    .ok_or_else(resource_deny_nesting_error)?;
                templates.push((server_id, pattern));
            }
            (None, true) => {
                return Err(
                    "mcp_gateway: `policy.resources` template deny keys must be public resource-template URIs (`mcp://{server_id}/...` with valid `{...}` expressions)".to_string(),
                );
            }
            (Some((server_id, upstream_uri)), false) => {
                let canonical = canonical_resource_uri(&upstream_uri)
                    .ok_or_else(resource_deny_nesting_error)?;
                exact.insert((server_id, canonical));
            }
            (None, false) => {}
        }
    }
    Ok((exact, templates))
}

fn resource_deny_nesting_error() -> String {
    "mcp_gateway: `policy.resources` deny keys must not nest percent-encoding more than 8 levels deep"
        .to_string()
}

/// Exact `(server_id, canonical upstream URI)` denies and template denies.
type ResourceDenyBindings = (HashSet<(String, String)>, Vec<(String, ResourceUriPattern)>);

/// `allow` / `deny` action spelling shared by the prompt and resource
/// families. `hide_from_discovery` is a tool-only action: a prompt or resource
/// that is not allowed is never listed and never routed.
fn parse_item_action(value: &str, field: &str) -> Result<PolicyAction, String> {
    match value {
        "allow" => Ok(PolicyAction::Allow),
        "deny" => Ok(PolicyAction::Deny),
        other => Err(format!(
            "mcp_gateway: `{field}` must be `allow` or `deny`, got {other:?}"
        )),
    }
}

/// `policy.default_prompt_action` / `policy.default_resource_action`, `None`
/// when omitted (the family then inherits `policy.default_action`).
fn parse_item_default_action(
    policy: Option<&Map<String, Value>>,
    key: &'static str,
) -> Result<Option<PolicyAction>, String> {
    optional_string_from_object(policy, key)?
        .map(|value| parse_item_action(&value, &format!("policy.{key}")))
        .transpose()
}

/// `policy.prompts` / `policy.resources`: an operator-keyed map whose entries
/// are closed `{ action }` objects.
fn parse_item_policy_map(
    policy: Option<&Map<String, Value>>,
    family: &'static str,
) -> Result<HashMap<String, PolicyAction>, String> {
    let mut entries = HashMap::new();
    match policy.and_then(|policy| policy.get(family)) {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (key, entry) in map {
                let object = entry.as_object().ok_or_else(|| {
                    format!("mcp_gateway: `policy.{family}` entries must be objects")
                })?;
                reject_unknown_mcp_keys(
                    object,
                    &format!("config.policy.{family}.*"),
                    MCP_POLICY_ITEM_KEYS,
                )?;
                let field = format!("policy.{family}.*.action");
                let action = optional_string(object, "action")?
                    .ok_or_else(|| format!("mcp_gateway: `{field}` is required"))?;
                entries.insert(key.clone(), parse_item_action(action, &field)?);
            }
        }
        Some(_) => {
            return Err(format!("mcp_gateway: `policy.{family}` must be an object"));
        }
    }
    Ok(entries)
}

/// Refuse a group-conditioned `policy.tools` key that no catalog tool can
/// have: one that is not a configured server's `namespace` followed by
/// `discovery.namespace_separator` and a non-empty name.
///
/// Such a grant (a typo, a missing namespace, the wrong separator) would never
/// apply, and under `default_action: allow` or `on_new_tool: allow` the real
/// tool it was meant to restrict would stay open to every caller.
///
/// Every configured server counts, whatever its `enabled` / `expose_tools`
/// setting: a disabled or tool-less server publishes no tools, so its grant
/// entries are inert and safe, and an operator switching an upstream off
/// during an incident must not have to delete them. That case only warns.
fn validate_grant_keys(
    policy: &McpPolicy,
    servers: &HashMap<String, McpServerConfig>,
    separator: &str,
) -> Result<(), String> {
    for (tool_name, tool) in &policy.tools {
        if tool.grant.is_none() {
            continue;
        }
        let mut owners = servers.values().filter(|server| {
            tool_name
                .strip_prefix(server.namespace.as_str())
                .and_then(|rest| rest.strip_prefix(separator))
                .is_some_and(|name| !name.is_empty())
        });
        let Some(first) = owners.next() else {
            return Err(format!(
                "mcp_gateway: `policy.tools` key {tool_name:?} carries `allowed_groups` / `denied_groups` but is not a configured server's `namespace` followed by `discovery.namespace_separator` and a tool name, so the grant could never apply"
            ));
        };
        let publishing = |server: &McpServerConfig| server.enabled && server.expose_tools;
        if !publishing(first) && !owners.any(publishing) {
            warn!(
                tool = %tool_name,
                "mcp_gateway tool grant names a server that is disabled or does not expose tools; the grant is inert until that server publishes tools"
            );
        }
    }
    Ok(())
}

/// Parse the optional `allowed_groups` / `denied_groups` condition of one
/// `policy.tools` entry, interning each group name into `grant_groups`.
///
/// Diagnostics name the schema path and the tool, never a supplied group.
fn parse_tool_grant(
    object: &Map<String, Value>,
    tool_name: &str,
    action: PolicyAction,
    grant_groups: &mut HashMap<String, usize>,
) -> Result<Option<McpToolGrant>, String> {
    let present = |key: &str| object.get(key).is_some_and(|value| !value.is_null());
    if !present("allowed_groups") && !present("denied_groups") {
        return Ok(None);
    }
    // A group condition narrows an allow. On `deny` or `hide_from_discovery`
    // it could never grant anything, so it is refused rather than stored
    // inert. Checked before the lists are read, so this is the error such an
    // entry gets whatever its lists hold.
    if action != PolicyAction::Allow {
        return Err(format!(
            "mcp_gateway: `policy.tools.*.allowed_groups` and `policy.tools.*.denied_groups` require `action: allow` for tool {tool_name:?}"
        ));
    }
    let allowed = parse_grant_group_list(object, "allowed_groups", tool_name, grant_groups)?;
    let denied = parse_grant_group_list(object, "denied_groups", tool_name, grant_groups)?;
    let denied = denied.unwrap_or_default();
    if allowed.is_some_and(|allowed| allowed.intersects(&denied)) {
        return Err(format!(
            "mcp_gateway: `policy.tools.*.allowed_groups` and `policy.tools.*.denied_groups` must not name the same group for tool {tool_name:?}"
        ));
    }
    Ok(Some(McpToolGrant { allowed, denied }))
}

fn parse_grant_group_list(
    object: &Map<String, Value>,
    key: &str,
    tool_name: &str,
    grant_groups: &mut HashMap<String, usize>,
) -> Result<Option<McpGroupSet>, String> {
    let Some(value) = object.get(key).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let entries = value.as_array().ok_or_else(|| {
        format!(
            "mcp_gateway: `policy.tools.*.{key}` must be an array of ACL group names for tool {tool_name:?}"
        )
    })?;
    // An empty list is ambiguous (nobody, or everybody?), so it is refused;
    // omitting `allowed_groups` is how a tool is granted to every consumer.
    if entries.is_empty() {
        return Err(format!(
            "mcp_gateway: `policy.tools.*.{key}` must not be empty for tool {tool_name:?}; omit it instead"
        ));
    }
    if entries.len() > MAX_MCP_POLICY_GRANT_GROUPS {
        return Err(format!(
            "mcp_gateway: `policy.tools.*.{key}` must not have more than {MAX_MCP_POLICY_GRANT_GROUPS} entries for tool {tool_name:?}"
        ));
    }
    let mut set = McpGroupSet::default();
    for entry in entries {
        let group = entry.as_str().ok_or_else(|| {
            format!(
                "mcp_gateway: `policy.tools.*.{key}` entries must be strings for tool {tool_name:?}"
            )
        })?;
        // Stored byte-for-byte like `access_control` group rules: a consumer
        // group is never canonicalized, so trimming would silently build a
        // rule that can never match. Only whitespace-only names are refused.
        if group.trim().is_empty() {
            return Err(format!(
                "mcp_gateway: `policy.tools.*.{key}` entries must contain non-whitespace characters for tool {tool_name:?}"
            ));
        }
        // The same bounds Consumer `acl_groups` admission applies (bytes, and
        // no control characters other than tab / LF / CR), so a policy can
        // never name a group no Consumer is able to hold.
        if group.len() > crate::config::types::MAX_ACL_GROUP_LENGTH {
            return Err(format!(
                "mcp_gateway: `policy.tools.*.{key}` entries must not exceed {} bytes for tool {tool_name:?}",
                crate::config::types::MAX_ACL_GROUP_LENGTH
            ));
        }
        if group
            .bytes()
            .any(|byte| byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r'))
        {
            return Err(format!(
                "mcp_gateway: `policy.tools.*.{key}` entries must not contain control characters for tool {tool_name:?}"
            ));
        }
        let index = match grant_groups.get(group) {
            Some(index) => *index,
            None => {
                let index = grant_groups.len();
                if index >= MAX_MCP_POLICY_GRANT_GROUPS {
                    return Err(format!(
                        "mcp_gateway: `policy.tools` must not reference more than {MAX_MCP_POLICY_GRANT_GROUPS} distinct ACL groups across `allowed_groups` and `denied_groups`"
                    ));
                }
                grant_groups.insert(group.to_string(), index);
                index
            }
        };
        set.insert(index);
    }
    Ok(Some(set))
}

fn parse_validation(object: &Map<String, Value>) -> Result<McpValidationConfig, String> {
    let validation = optional_object(object, "validation")?;
    if let Some(validation) = validation {
        reject_unknown_mcp_keys(validation, "config.validation", MCP_VALIDATION_KEYS)?;
    }
    let validate_tool_results =
        optional_bool_from_object(validation, "validate_tool_results")?.unwrap_or(false);
    let max_upstream_response_bytes =
        optional_u64_from_object(validation, "max_upstream_response_bytes")?
            .map(|value| value as usize)
            .unwrap_or(DEFAULT_MAX_UPSTREAM_JSON_RESPONSE_BYTES);
    if max_upstream_response_bytes == 0 {
        return Err(
            "mcp_gateway: `validation.max_upstream_response_bytes` must be greater than 0"
                .to_string(),
        );
    }
    let max_catalog_items_per_list =
        optional_u64_from_object(validation, "max_catalog_items_per_list")?
            .map(|value| value as usize)
            .unwrap_or(DEFAULT_MAX_MCP_CATALOG_ITEMS_PER_LIST);
    if max_catalog_items_per_list == 0 {
        return Err(
            "mcp_gateway: `validation.max_catalog_items_per_list` must be greater than 0"
                .to_string(),
        );
    }
    let max_catalog_bytes_per_list =
        optional_u64_from_object(validation, "max_catalog_bytes_per_list")?
            .map(|value| value as usize)
            .unwrap_or(DEFAULT_MAX_MCP_CATALOG_BYTES_PER_LIST);
    if max_catalog_bytes_per_list == 0 {
        return Err(
            "mcp_gateway: `validation.max_catalog_bytes_per_list` must be greater than 0"
                .to_string(),
        );
    }
    let max_batch_items = optional_u64_from_object(validation, "max_batch_items")?
        .map(|value| value as usize)
        .unwrap_or(DEFAULT_MAX_JSONRPC_BATCH_ITEMS);
    if max_batch_items == 0 {
        return Err("mcp_gateway: `validation.max_batch_items` must be greater than 0".to_string());
    }
    let max_batch_bytes = optional_u64_from_object(validation, "max_batch_bytes")?
        .map(|value| value as usize)
        .unwrap_or(DEFAULT_MAX_JSONRPC_BATCH_BYTES);
    if max_batch_bytes == 0 {
        return Err("mcp_gateway: `validation.max_batch_bytes` must be greater than 0".to_string());
    }
    let max_batch_item_bytes = optional_u64_from_object(validation, "max_batch_item_bytes")?
        .map(|value| value as usize)
        .unwrap_or(DEFAULT_MAX_JSONRPC_BATCH_ITEM_BYTES);
    if max_batch_item_bytes == 0 {
        return Err(
            "mcp_gateway: `validation.max_batch_item_bytes` must be greater than 0".to_string(),
        );
    }
    if max_batch_item_bytes > max_batch_bytes {
        return Err(
            "mcp_gateway: `validation.max_batch_item_bytes` must not exceed `validation.max_batch_bytes`"
                .to_string(),
        );
    }
    let max_batch_response_bytes =
        optional_u64_from_object(validation, "max_batch_response_bytes")?
            .map(|value| value as usize)
            .unwrap_or(DEFAULT_MAX_JSONRPC_BATCH_RESPONSE_BYTES);
    if max_batch_response_bytes == 0 {
        return Err(
            "mcp_gateway: `validation.max_batch_response_bytes` must be greater than 0".to_string(),
        );
    }
    Ok(McpValidationConfig {
        validate_tool_arguments: optional_bool_from_object(validation, "validate_tool_arguments")?
            .unwrap_or(true),
        validate_tool_results,
        max_upstream_response_bytes,
        max_catalog_items_per_list,
        max_catalog_bytes_per_list,
        max_batch_items,
        max_batch_bytes,
        max_batch_item_bytes,
        max_batch_response_bytes,
    })
}

fn parse_observability(object: &Map<String, Value>) -> Result<McpObservabilityConfig, String> {
    let observability = optional_object(object, "observability")?;
    if let Some(observability) = observability {
        reject_unknown_mcp_keys(
            observability,
            "config.observability",
            MCP_OBSERVABILITY_KEYS,
        )?;
    }
    Ok(McpObservabilityConfig {
        emit_metadata: optional_bool_from_object(observability, "emit_metadata")?.unwrap_or(true),
        log_raw_arguments: optional_bool_from_object(observability, "log_raw_arguments")?
            .unwrap_or(false),
        log_argument_hash: optional_bool_from_object(observability, "log_argument_hash")?
            .unwrap_or(true),
    })
}

fn parse_servers(
    object: &Map<String, Value>,
    default_initialize_strategy: InitializeStrategy,
    mode: McpGatewayMode,
) -> Result<HashMap<String, McpServerConfig>, String> {
    let servers_value = object
        .get("servers")
        .ok_or_else(|| "mcp_gateway: `servers` is required".to_string())?;
    let servers_object = servers_value
        .as_object()
        .ok_or_else(|| "mcp_gateway: `servers` must be an object".to_string())?;
    if servers_object.is_empty() {
        return Err("mcp_gateway: `servers` must not be empty".to_string());
    }
    let mut namespaces = HashSet::new();
    let mut servers = HashMap::with_capacity(servers_object.len());
    for (server_id, value) in servers_object {
        if server_id.trim().is_empty() {
            return Err("mcp_gateway: server IDs must not be empty".to_string());
        }
        validate_server_id(server_id)?;
        let object = value
            .as_object()
            .ok_or_else(|| format!("mcp_gateway: server {server_id:?} must be an object"))?;
        reject_unknown_mcp_keys(object, "config.servers.*", MCP_SERVER_KEYS)?;
        let upstream_url = optional_string(object, "upstream_url")?;
        let openapi = object.get("openapi").filter(|value| !value.is_null());
        let transport = match (upstream_url, openapi) {
            (Some(upstream_url), None) => McpServerTransport::Upstream {
                target: parse_upstream_target(upstream_url, server_id)?,
                upstream_url: upstream_url.to_string(),
            },
            (None, Some(openapi)) => {
                reject_bridge_server_fields(object, server_id)?;
                McpServerTransport::OpenApi(Arc::new(McpOpenApiBridge::parse(openapi, server_id)?))
            }
            (Some(_), Some(_)) => {
                return Err(format!(
                    "mcp_gateway: server {server_id:?} must set exactly one of `upstream_url` (an MCP server) or `openapi` (tools generated from OpenAPI operations), not both"
                ));
            }
            (None, None) => {
                return Err(format!(
                    "mcp_gateway: server {server_id:?} requires `upstream_url` or `openapi`"
                ));
            }
        };
        let namespace = optional_string(object, "namespace")?
            .ok_or_else(|| format!("mcp_gateway: server {server_id:?} requires `namespace`"))?
            .to_string();
        if namespace.trim().is_empty() {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `namespace` must not be empty"
            ));
        }
        if !namespaces.insert(namespace.clone()) {
            return Err(format!(
                "mcp_gateway: duplicate server `namespace` {namespace:?}"
            ));
        }
        let initialize_strategy = optional_string(object, "initialize_strategy")?
            .map(|value| InitializeStrategy::parse(value, "servers.*.initialize_strategy"))
            .transpose()?
            .unwrap_or(default_initialize_strategy);
        // Presence matters, as for the other inert transparent-mode fields:
        // transparent mode forwards the client's request unchanged to its one
        // upstream, so the opt-in has nothing to opt into.
        if mode == McpGatewayMode::TransparentProxy
            && object.contains_key("forward_client_credentials")
        {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `forward_client_credentials` requires mode `aggregate_router`; `transparent_proxy` forwards the client's request unchanged to its single upstream"
            ));
        }
        let forward_client_credentials =
            optional_bool(object, "forward_client_credentials")?.unwrap_or(false);
        let headers = parse_server_headers(object, server_id)?;
        servers.insert(
            server_id.clone(),
            McpServerConfig {
                server_id: server_id.clone(),
                namespace,
                transport,
                enabled: optional_bool(object, "enabled")?.unwrap_or(true),
                expose_tools: optional_bool(object, "expose_tools")?.unwrap_or(true),
                expose_resources: optional_bool(object, "expose_resources")?.unwrap_or(false),
                expose_prompts: optional_bool(object, "expose_prompts")?.unwrap_or(false),
                initialize_strategy,
                headers,
                forward_client_credentials,
            },
        );
    }
    Ok(servers)
}

/// Parse `servers.*.headers`: a closed name → value map applied to every
/// gateway-originated request to the server and to every routed call to it.
///
/// A value that is exactly `${FERRUM_PLUGIN_SECRET_<NAME>}` is resolved from
/// the process environment at load through the shared plugin-secret
/// namespace; any other `${...}` reference is refused before anything is read.
/// The final value must be a valid HTTP header value. Names must be valid
/// HTTP header names, unique case-insensitively with `_` read as `-` (a
/// CGI-style upstream reads both spellings as one field), and none of the
/// gateway-owned request headers (see [`MCP_SERVER_HEADER_RESERVED`]).
/// Diagnostics never echo a configured name or value.
fn parse_server_headers(
    object: &Map<String, Value>,
    server_id: &str,
) -> Result<McpUpstreamHeaders, String> {
    let map = match object.get("headers") {
        None | Some(Value::Null) => return Ok(McpUpstreamHeaders::empty()),
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `headers` must be an object"
            ));
        }
    };
    if map.len() > MAX_MCP_SERVER_HEADERS {
        return Err(format!(
            "mcp_gateway: server {server_id:?} `headers` must not configure more than {MAX_MCP_SERVER_HEADERS} headers"
        ));
    }
    let mut resolved: Vec<(String, String)> = Vec::with_capacity(map.len());
    for (name, value) in map {
        if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `headers` keys must be valid HTTP header names"
            ));
        }
        let lower = name.to_ascii_lowercase();
        if mcp_server_header_is_reserved(&lower) {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `headers` may not set a gateway-owned request header (hop-by-hop, framing, content negotiation, `mcp-protocol-version`, `last-event-id`, `host`, forwarding, hop-count, or `x-consumer-*` assertion headers)"
            ));
        }
        if resolved.iter().any(|(existing, _)| {
            crate::proxy::headers::field_names_equivalent_for_backends(existing, &lower)
        }) {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `headers` names one header more than once (names are case-insensitive, with `_` read as `-`)"
            ));
        }
        let Some(raw) = value.as_str() else {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `headers` values must be strings"
            ));
        };
        let field = format!("mcp_gateway: server {server_id:?} `headers` value");
        let value = match raw
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
        {
            Some(reference) => crate::plugins::utils::plugin_secret_env::resolve_plugin_secret_env(
                &field, reference,
            )?,
            None => raw.to_string(),
        };
        if value.is_empty() {
            return Err(format!("{field} must not be empty"));
        }
        if crate::util::http_headers::header_value_from_text(&value).is_err() {
            return Err(format!("{field} is not a valid HTTP header value"));
        }
        resolved.push((lower, value));
    }
    Ok(McpUpstreamHeaders(Arc::from(resolved)))
}

/// Whether a lowercase header name is owned by the gateway or the transport on
/// an upstream MCP request (session header names are checked separately,
/// against the configured `sessions.*` names).
fn mcp_server_header_is_reserved(lower: &str) -> bool {
    MCP_SERVER_HEADER_RESERVED.contains(&lower)
        || crate::proxy::headers::is_backend_request_strip_header(lower)
        || crate::proxy::headers::is_proxy_generated_forwarding_header(lower)
        || crate::proxy::headers::is_gateway_assertion_header(lower)
}

/// Whether the matched route's `allowed_methods` (when set) admits the method
/// an OpenAPI bridge call dispatches.
fn bridge_method_allowed_on_route(ctx: &RequestContext, method: &str) -> bool {
    bridge_method_is_allowed(
        ctx.matched_proxy
            .as_deref()
            .and_then(|proxy| proxy.allowed_methods.as_deref()),
        method,
    )
}

fn bridge_method_is_allowed(allowed_methods: Option<&[String]>, method: &str) -> bool {
    allowed_methods.is_none_or(|allowed| crate::proxy::request_method_is_allowed(allowed, method))
}

/// Map an OpenAPI bridge operation's public request path onto the backend path
/// the proxy dispatches for a direct request to that same public path.
///
/// The router matched this MCP request's own path, so its strip offset names
/// the proxy's listen prefix whether or not the proxy strips it. An operation
/// path must sit under that prefix on a segment boundary: otherwise a direct
/// request to it could never reach this proxy, so the bridge refuses (`None`)
/// rather than inventing a route. That containment is decided BEFORE
/// `strip_listen_path` is consulted (GHSA-26x8-8jq5-f73p): a non-stripping
/// proxy forwards the full public path, so skipping the check there let an
/// operation reach any backend path outside the route. With
/// `strip_listen_path` the operation path then loses the prefix exactly as a
/// direct request would, and the proxy joins the remainder onto its
/// `backend_path` as usual (a non-absolute route override). A host-only route
/// (offset 0) has no path boundary to enforce.
///
/// The offset is a listen PREFIX only on a literal-prefix route. An exact
/// (`=`) route serves only its own path, which is this MCP endpoint, and a
/// regex (`~`) route is anchored to the whole request path, so its offset is
/// the endpoint's full length too; neither route can serve another public
/// path that this gateway may bridge, and deciding regex reachability would
/// need the router's compiled matcher. Both refuse every bridged call.
fn bridge_backend_path(ctx: &RequestContext, public_path: &str) -> Option<String> {
    if ctx
        .matched_proxy
        .as_deref()
        .and_then(|proxy| proxy.listen_path.as_deref())
        .is_some_and(|listen_path| listen_path.starts_with(['=', '~']))
    {
        return None;
    }
    let strip_len = ctx.matched_path_strip_len();
    if strip_len == 0 {
        return Some(public_path.to_string());
    }
    let prefix = ctx.path.get(..strip_len)?;
    let rest = public_path.strip_prefix(prefix)?;
    if !(rest.is_empty() || rest.starts_with('/') || prefix.ends_with('/')) {
        return None;
    }
    let strips = ctx
        .matched_proxy
        .as_deref()
        .is_some_and(|proxy| proxy.strip_listen_path);
    if !strips {
        Some(public_path.to_string())
    } else if rest.is_empty() {
        Some("/".to_string())
    } else if rest.starts_with('/') {
        Some(rest.to_string())
    } else {
        Some(format!("/{rest}"))
    }
}

/// An OpenAPI bridge server publishes tools only and has no MCP upstream to
/// initialize, so the upstream-only fields are refused rather than ignored.
fn reject_bridge_server_fields(object: &Map<String, Value>, server_id: &str) -> Result<(), String> {
    // A bridged call goes to this proxy's own backend with an allowlisted
    // header set (`openapi.forward_request_headers`); MCP-upstream header
    // and credential-forwarding settings would be inert.
    for field in ["headers", "forward_client_credentials"] {
        if object.get(field).is_some_and(|value| !value.is_null()) {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `{field}` requires `upstream_url`: an `openapi` server calls this proxy's own backend"
            ));
        }
    }
    for field in ["expose_resources", "expose_prompts"] {
        if object.get(field).and_then(Value::as_bool) == Some(true) {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `{field}` requires `upstream_url`: an `openapi` server publishes tools only"
            ));
        }
    }
    if object
        .get("initialize_strategy")
        .is_some_and(|value| !value.is_null())
    {
        return Err(format!(
            "mcp_gateway: server {server_id:?} `initialize_strategy` requires `upstream_url`: an `openapi` server has no MCP upstream session"
        ));
    }
    Ok(())
}

/// Cross-field rules for OpenAPI bridge servers that a single server entry
/// cannot decide on its own.
fn validate_bridge_servers(
    mode: McpGatewayMode,
    endpoint_path: &str,
    servers: &HashMap<String, McpServerConfig>,
    sessions: &McpSessionConfig,
    validation: &McpValidationConfig,
    real_ip_header: Option<&str>,
) -> Result<(), String> {
    let endpoint_scope = endpoint_path.trim_end_matches('/');
    for server in servers.values() {
        let Some(bridge) = server.bridge() else {
            continue;
        };
        let server_id = server.server_id.as_str();
        if mode != McpGatewayMode::AggregateRouter {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `openapi` requires mode `aggregate_router` because `transparent_proxy` forwards MCP JSON-RPC to one MCP upstream"
            ));
        }
        // The endpoint claims its whole subtree (case variants and encoded
        // suffixes included) and answers 404 there, so an operation that can
        // land inside it, through a literal or a path parameter value, is
        // unreachable to direct clients of the same route (#7406).
        if bridge
            .operation_path_templates()
            .any(|path| path_template_may_enter_endpoint_scope(endpoint_scope, path))
        {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `openapi.operations` declares a `path` that can fall inside the `endpoint.path` scope (a literal match or a path parameter that can spell it); the MCP endpoint reserves its whole path subtree ASCII case-insensitively, so move `endpoint.path` to a path no operation can produce"
            ));
        }
        if bridge.tool_count() > validation.max_catalog_items_per_list {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `openapi.operations` exceeds `validation.max_catalog_items_per_list`"
            ));
        }
        if bridge.tool_definition_bytes() > validation.max_catalog_bytes_per_list {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `openapi.operations` tool definitions exceed `validation.max_catalog_bytes_per_list`"
            ));
        }
        let deployment_reserved = |name: &str| {
            bridge_header_names_match(name, &sessions.downstream_session_header)
                || bridge_header_names_match(name, &sessions.upstream_session_header)
                || real_ip_header.is_some_and(|header| bridge_header_names_match(name, header))
        };
        if bridge.header_parameter_names().any(deployment_reserved) {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `openapi` declares a header parameter named after an MCP session header or the configured `FERRUM_REAL_IP_HEADER`, which a tool argument may never set"
            ));
        }
        if bridge.forwarded_header_names().any(deployment_reserved) {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `openapi.forward_request_headers` names an MCP session header or the configured `FERRUM_REAL_IP_HEADER`, which a bridged call never forwards"
            ));
        }
    }
    Ok(())
}

fn parse_upstream_target(url: &str, server_id: &str) -> Result<McpUpstreamTarget, String> {
    let parsed = Url::parse(url).map_err(|_| {
        format!("mcp_gateway: server {server_id:?} `upstream_url` must be a valid URL")
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "mcp_gateway: server {server_id:?} `upstream_url` must not contain credentials"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "mcp_gateway: server {server_id:?} `upstream_url` must not contain query or fragment"
        ));
    }
    let scheme = match parsed.scheme() {
        "http" => BackendScheme::Http,
        "https" => BackendScheme::Https,
        other => {
            return Err(format!(
                "mcp_gateway: server {server_id:?} `upstream_url` scheme must be `http` or `https`, got {other:?}"
            ));
        }
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("mcp_gateway: server {server_id:?} `upstream_url` missing host"))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| format!("mcp_gateway: server {server_id:?} `upstream_url` missing port"))?;
    let path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    let authority = authority_for_host_port(&host, parsed.port(), scheme);
    Ok(McpUpstreamTarget {
        scheme,
        host,
        port,
        path,
        authority,
    })
}

fn authority_for_host_port(
    host: &str,
    explicit_port: Option<u16>,
    scheme: BackendScheme,
) -> String {
    let rendered_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default_port = match scheme {
        BackendScheme::Http => 80,
        BackendScheme::Https => 443,
        _ => 0,
    };
    match explicit_port {
        Some(port) if port != default_port => format!("{rendered_host}:{port}"),
        _ => rendered_host,
    }
}

/// Whether a request path falls inside the subtree an MCP endpoint scope
/// (`endpoint.path` with trailing slashes trimmed) reserves at runtime: the
/// scope itself and every descendant or `%`-encoded suffix, all compared
/// ASCII case-insensitively. This is exactly the predicate the gateway uses to
/// claim (and 404) requests, so admission checks that must agree with the
/// runtime claim (`openapi.operations[].path`, the `/api-specs`
/// `x-ferrum-mcp` generator) share it rather than re-deriving it (#7406).
pub(crate) fn endpoint_scope_reserves(scope: &str, path: &str) -> bool {
    path.eq_ignore_ascii_case(scope) || endpoint_scope_contains(scope, path)
}

/// Whether ANY request path an operation path template can produce is
/// claimed by an MCP endpoint scope at runtime ([`endpoint_scope_reserves`]
/// over the canonical request path).
///
/// The runtime claim is evaluated on `ctx.path`, the canonical policy path,
/// so each literal run of the template has its escapes decoded the same way
/// first (`/%6d%63p` is `/mcp`), independently of its neighbours: a run that
/// cannot be decoded (an encoded separator, say) is compared as written and
/// does not stop the others from being decoded. Segments then compare ASCII
/// case-insensitively:
///
/// - a whole-segment `{name}` stands for any non-empty value (a value can
///   never be empty, add a separator, or add an escape), and every repeat of
///   the same name must take the same value, so `/{id}/{id}` cannot spell
///   `/one/two`;
/// - an expression inside a segment (`v{n}`, `mcp{suffix}`) is treated as
///   able to match any text, INCLUDING none, because a direct client of an
///   unbridged operation can send such a segment with an empty value. This
///   is deliberately conservative: `/mcp{suffix}` overlaps `/mcp`.
///
/// When a run had to be compared as written, the claim's `%`-suffix rule is
/// also applied to the raw template. Admission-time only (allocates).
pub(crate) fn path_template_may_enter_endpoint_scope(scope: &str, template: &str) -> bool {
    let mut any_raw = false;
    let segments: Vec<TemplateSegmentPattern> = template
        .split('/')
        .map(|segment| template_segment_pattern(segment, &mut any_raw))
        .collect();
    let scope_segments: Vec<&str> = scope.split('/').collect();
    let mut bindings: Vec<(&str, String)> = Vec::new();
    let segment_overlap = segments.len() >= scope_segments.len()
        && scope_segments
            .iter()
            .zip(&segments)
            .all(|(scope_segment, pattern)| pattern.matches(scope_segment, &mut bindings));
    segment_overlap || (any_raw && endpoint_scope_reserves(scope, template))
}

/// One path segment of an operation template.
struct TemplateSegmentPattern<'a> {
    /// `Some(name)` when the whole segment is one `{name}` expression.
    whole_parameter: Option<&'a str>,
    /// Otherwise: decoded, lower-cased literal runs, separated by template
    /// expressions that match any text.
    literals: Vec<String>,
}

impl<'a> TemplateSegmentPattern<'a> {
    fn matches(&self, segment: &str, bindings: &mut Vec<(&'a str, String)>) -> bool {
        let segment = segment.to_ascii_lowercase();
        if let Some(name) = self.whole_parameter {
            if segment.is_empty() {
                return false;
            }
            if let Some((_, bound)) = bindings.iter().find(|(bound_name, _)| *bound_name == name) {
                return *bound == segment;
            }
            bindings.push((name, segment));
            return true;
        }
        // Glob match: the first and last literal runs anchor the ends (empty
        // when the segment starts or ends with an expression), and the inner
        // runs must appear in order between them.
        let Some((first, rest)) = self.literals.split_first() else {
            return segment.is_empty();
        };
        let Some(mut remaining) = segment.strip_prefix(first.as_str()) else {
            return false;
        };
        let Some((last, inner)) = rest.split_last() else {
            // No expression in this segment: an exact literal.
            return remaining.is_empty();
        };
        for literal in inner {
            let Some(index) = remaining.find(literal.as_str()) else {
                return false;
            };
            remaining = &remaining[index + literal.len()..];
        }
        remaining.len() >= last.len() && remaining.ends_with(last.as_str())
    }
}

/// Split one template segment on its `{...}` expressions and decode each
/// literal run; sets `any_raw` when a run had to be kept as written.
fn template_segment_pattern<'a>(
    segment: &'a str,
    any_raw: &mut bool,
) -> TemplateSegmentPattern<'a> {
    if let Some(name) = segment
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .filter(|name| !name.contains(['{', '}']))
    {
        return TemplateSegmentPattern {
            whole_parameter: Some(name),
            literals: Vec::new(),
        };
    }
    let mut literals = Vec::new();
    let mut rest = segment;
    loop {
        match rest.find('{') {
            Some(open) => {
                literals.push(decoded_literal_run(&rest[..open], any_raw));
                rest = match rest[open..].find('}') {
                    Some(close) => &rest[open + close + 1..],
                    None => "",
                };
            }
            None => {
                literals.push(decoded_literal_run(rest, any_raw));
                return TemplateSegmentPattern {
                    whole_parameter: None,
                    literals,
                };
            }
        }
    }
}

/// Decode one literal run's escapes exactly as request-path canonicalization
/// would, lower-cased. The run is decoded behind a fixed `/x` prefix so that a
/// fragment such as `.` (from `{name}.{ext}`) is not judged as a whole dot
/// segment; a run that does not decode is kept as written.
fn decoded_literal_run(run: &str, any_raw: &mut bool) -> String {
    if run.is_empty() {
        return String::new();
    }
    let rooted = format!("/x{run}");
    match crate::policy_path::canonicalize_policy_path(&rooted) {
        Ok(canonical) => match canonical.strip_prefix("/x") {
            Some(decoded) => decoded.to_ascii_lowercase(),
            None => {
                *any_raw = true;
                run.to_ascii_lowercase()
            }
        },
        Err(_) => {
            *any_raw = true;
            run.to_ascii_lowercase()
        }
    }
}

/// Reserve descendants and ambiguous encoded suffixes, including case variants.
fn endpoint_scope_contains(scope: &str, other: &str) -> bool {
    other
        .get(..scope.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scope))
        && other
            .get(scope.len()..)
            .is_some_and(|tail| tail.starts_with('/') || tail.starts_with('%'))
}

/// Whether two endpoint scopes reserve overlapping request paths.
///
/// Scopes are already trailing-slash trimmed, so `/mcp` and `/mcp/` are the
/// same scope, `/mcp` contains `/mcp/v2`, and `/mcp` is disjoint from `/mcpx`.
fn endpoint_scopes_nest(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
        || endpoint_scope_contains(left, right)
        || endpoint_scope_contains(right, left)
}

/// Reject two enabled `mcp_gateway` instances whose endpoint scopes nest on one
/// proxy.
///
/// Multiple scoped instances of one plugin are ordinarily allowed, but an MCP
/// endpoint reserves its whole slash-delimited subtree and answers 404 inside
/// it. A gateway on `/mcp/v2` under one on `/mcp` is therefore unreachable —
/// deterministically in transparent mode, and non-deterministically in
/// aggregate mode where both instances share the `MCP_GATEWAY` priority. No
/// single instance can see the conflict, so it is decided over the merged
/// configuration here.
pub fn validate_composition(
    config: &crate::config::types::GatewayConfig,
) -> Result<(), Vec<String>> {
    use crate::config::types::{PluginConfig, PluginScope};

    // Keyed by `(namespace, id)` exactly like the runtime merge's scoped-plugin
    // map: a proxy only resolves associations in its own namespace.
    let plugin_by_scoped_id: HashMap<(&str, &str), &PluginConfig> = config
        .plugin_configs
        .iter()
        .map(|plugin| ((plugin.namespace.as_str(), plugin.id.as_str()), plugin))
        .collect();
    // Resolved once: scanning every plugin config per proxy made this
    // O(proxies × plugin configs) on every reload (issue #6057).
    let global_gateways: Vec<&PluginConfig> = config
        .enabled_global_plugin_configs_by_name()
        .remove("mcp_gateway")
        .unwrap_or_default();

    let mut errors = Vec::new();
    for proxy in &config.proxies {
        // Shadowing is decided by the outer `enabled` flag alone: a scoped
        // instance replaces every same-named global for this proxy even when
        // its own inner switch is off, so the effective set is resolved first
        // and only then asked which members actually reserve a path.
        let local: Vec<&PluginConfig> = proxy
            .plugins
            .iter()
            .filter_map(|association| {
                let plugin = *plugin_by_scoped_id.get(&(
                    proxy.namespace.as_str(),
                    association.plugin_config_id.as_str(),
                ))?;
                if !plugin.enabled || plugin.plugin_name != "mcp_gateway" {
                    return None;
                }
                let scope_applies = match plugin.scope {
                    PluginScope::Proxy => plugin.proxy_id.as_deref() == Some(proxy.id.as_str()),
                    // Proxy-group instances are required to omit `proxy_id`;
                    // the explicit association is what makes them applicable.
                    PluginScope::ProxyGroup => true,
                    PluginScope::Global => false,
                };
                scope_applies.then_some(plugin)
            })
            .collect();
        let effective: Vec<&PluginConfig> = if local.is_empty() {
            global_gateways.clone()
        } else {
            local
        };

        // An instance whose inner `enabled` is false returns `Continue` for
        // every request, so it reserves nothing and cannot pre-empt a sibling.
        let scopes: Vec<(&str, &str)> = effective
            .into_iter()
            .filter(|plugin| {
                plugin
                    .config
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
            })
            .filter_map(|plugin| {
                let path = plugin
                    .config
                    .get("endpoint")
                    .and_then(|endpoint| endpoint.get("path"))
                    .and_then(Value::as_str)?;
                Some((plugin.id.as_str(), path.trim_end_matches('/')))
            })
            .collect();
        for (index, (id, scope)) in scopes.iter().enumerate() {
            for (other_id, other_scope) in scopes.iter().skip(index + 1) {
                if !endpoint_scopes_nest(scope, other_scope) {
                    continue;
                }
                errors.push(format!(
                    "mcp_gateway instances {id:?} and {other_id:?} on proxy {:?} have nesting \
                     `endpoint.path` scopes: an MCP endpoint reserves its whole path subtree and \
                     answers 404 inside it, so one of these gateways can never be reached. Give \
                     them disjoint `endpoint.path` values, or disable one of them on this proxy",
                    proxy.id
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_path(path: &str, field: &str) -> Result<(), String> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(format!("mcp_gateway: `{field}` must be a non-empty path"));
    }
    if let Some(reason) = crate::policy_path::non_canonical_policy_path_reason(path) {
        return Err(format!("mcp_gateway: `{field}` is not canonical: {reason}"));
    }
    Ok(())
}

/// Server ids are embedded verbatim into public `mcp://{server_id}/...` resource
/// and resource-template URIs that `public_resource_uri_parts` later parses back
/// by splitting at the first `/`. Restrict them to a URI-safe identifier subset
/// so a `/` (or other reserved delimiter) cannot make an advertised resource URI
/// parse back to the wrong server id and become unroutable.
fn validate_server_id(server_id: &str) -> Result<(), String> {
    if !server_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "mcp_gateway: server id {server_id:?} must contain only ASCII alphanumerics, `.`, `_`, or `-`"
        ));
    }
    Ok(())
}

/// Validate a configured MCP session header name as a syntactically valid HTTP
/// header name, so invalid characters (spaces, control bytes) are rejected at
/// config time instead of failing every routed upstream request at runtime.
///
/// Session headers are read from client requests and written onto backend
/// requests, so neither may name the gateway-owned `x-consumer-*` namespace:
/// the gateway strips it from every client request and scrubs it again before
/// dispatch, which would silently break session correlation.
fn validate_session_header_name(value: &str, field: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("mcp_gateway: `{field}` must not be empty"));
    }
    if http::HeaderName::from_bytes(value.as_bytes()).is_err() {
        return Err(format!(
            "mcp_gateway: `{field}` must be a valid HTTP header name, got {value:?}"
        ));
    }
    if crate::proxy::headers::is_consumer_assertion_header(value) {
        return Err(format!(
            "mcp_gateway: `{field}` is in the gateway-owned `x-consumer-*` consumer assertion \
             namespace, which the gateway strips from client and backend requests"
        ));
    }
    Ok(())
}
