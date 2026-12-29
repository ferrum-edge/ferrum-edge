//! Pre-resolved plugin cache for O(1) per-request plugin lookup.
//!
//! Plugins are created once at config load time — not per-request. This is
//! critical for stateful plugins (e.g., `rate_limiting`) whose internal DashMap
//! counters must persist across requests. Without caching, a fresh rate limiter
//! would be created per request and limits would never be enforced.
//!
//! Each proxy gets a merged plugin list: global plugins + proxy-scoped plugins,
//! sorted by priority. Pre-computed flags (`requires_response_body_buffering`,
//! `requires_request_body_buffering`, `requires_ws_frame_hooks`,
//! `uses_openai_auth_error_envelope`, and protocol-scoped response-stream hooks)
//! enable O(1) upper-bound decisions on the hot path instead of per-request plugin
//! iteration.
//!
//! Incremental updates via `apply_delta()` preserve unchanged proxy plugin
//! lists (including their stateful instances) and only rebuild affected proxies.

use arc_swap::ArcSwap;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::config::config_pattern::NamespacePatternBudgets;
use crate::config::db_backend::{
    NamespacedResourceId, namespaced_runtime_key, write_namespaced_runtime_key,
};
use crate::config::types::{
    BackendScheme, CountryMmdbLoadSession, CountryMmdbSnapshot, GatewayConfig,
    MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES, PluginScope, Proxy,
};
use tracing::{error, info, warn};

use crate::adaptive_concurrency::{
    AdaptiveConcurrencyConfig, AdaptiveConcurrencyKeyBy, AdaptiveConcurrencyLimiter,
    AdaptiveConcurrencySnapshot, AdaptiveConcurrencyTotals, adaptive_concurrency_scope,
};
use crate::config::types::PluginConfig;
use crate::plugins::early_route_total::{
    EarlyRouteTotalFacts, EarlyRouteTotalPlan, EarlyRouteTotalStep,
    undeclared_plugin_disabling_early_route_bound,
};
use crate::plugins::tcp_connection_throttle::{TcpConnectionThrottle, TcpConnectionThrottleState};
use crate::plugins::utils::jwks_cache::{JwksRefreshRequirement, retain_active_requirements};
use crate::plugins::utils::openai_error::proxy_has_openai_auth_error_envelope_plugin;
use crate::plugins::utils::policy_digest::presentation_policy_digest;
use crate::plugins::{
    HboneReuseContext, Plugin, PluginFailurePolicy, PluginHttpClient, ProxyProtocol,
    ResponsePresentationPolicy, create_plugin_with_http_client_and_config_id,
};

// ---------------------------------------------------------------------------
// PluginInstanceWrapper — per-instance priority override + execution trigger
// ---------------------------------------------------------------------------

use crate::plugins::trigger::{PluginTriggerGate, TriggerPhase};
use crate::plugins::{
    PluginResult, RequestContext, ResponseStreamInspector, StreamConnectionContext,
    StreamTransactionSummary, TransactionSummary, UdpDatagramContext, UdpDatagramVerdict,
    WebSocketFrameDirection, WebSocketSizeLimits,
};
use async_trait::async_trait;

/// Thin wrapper carrying the two generic per-instance `PluginConfig` controls
/// that are not part of a plugin's own configuration: `priority_override` and
/// the declarative execution `trigger`.
///
/// # Why one wrapper
///
/// This is the single central eligibility point for triggers, so built-in and
/// custom plugins get identical semantics without reimplementing matching.
/// Every capability declaration, protocol filter, scope merge, and priority
/// decision still comes from the inner plugin, so the published chain shape is
/// byte-for-byte what it would be without a trigger.
///
/// # What a false trigger suppresses
///
/// Every request/response/stream hook of THAT instance, plus its per-request
/// buffering, release, and policy-enforcement claims — so a skipped instance
/// performs no external call, takes no lease, retains no state, and never forces
/// a body buffer of its own. `on_stream_disconnect` is included: the connect
/// decision travels on the summary in an opaque crate-constructed carrier, so a
/// false connect trigger suppresses the disconnect hook too.
///
/// The response-body RELEASE predicates (`should_release_response_body_*`) are
/// gated to `true` rather than `false`, because `true` — not `false` — is the
/// no-contribution answer in the proxy's `all(...)` fold: a skipped instance may
/// neither need the body retained nor pin the response to the buffered path.
///
/// Fail-safe work is NOT suppressed: credential-redaction discovery, and the
/// removal of client copies of request headers the instance owns as gateway
/// assertions (`sanitize_owned_request_headers`, run where `before_proxy` would
/// have been). A trigger may only remove work, never add disclosure or let a
/// client forge a gateway assertion.
///
/// Static chain-shape declarations (`supported_protocols`,
/// `requires_*_body_buffering`, `modifies_request_*`) are deliberately NOT
/// gated: they describe the published generation, not one request, and gating
/// them would make the plugin cache's composition admission depend on request
/// data.
///
/// # Every hook must be forwarded
///
/// This wrapper stands in for the inner plugin at every call site, so a trait
/// method it does not override silently resolves to the TRAIT DEFAULT for the
/// wrapped instance — a capability regression that appears only when an operator
/// sets `priority_override` or a trigger. Adding a `Plugin` hook means adding it
/// here; `tests/unit/plugins/plugin_trigger_gate_tests.rs` pins the ones whose
/// default is a silent no-op, and `tests/unit/plugins/plugin_cache_tests.rs`
/// fails when any `Plugin` trait method lacks a forward here.
///
/// `is_deferred_cors_wrapper` is the one deliberate exception: this wrapper is
/// not that marker, and claiming it would stop `install_cors_finalizer` from
/// installing the deferral around a wrapped `cors` instance. The finalizer runs
/// after this wrapping, so a gated `cors` instance ends up INSIDE
/// `DeferredCorsPlugin` and its trigger still governs both hooks that wrapper
/// forwards.
///
/// # Contextless phases
///
/// The `log` phase, WS frame/reassembly/delivery/disconnect, and UDP datagram
/// hooks have no request context at the point they run. They are still gated,
/// by consuming ONE decision taken where authoritative facts existed and carried
/// to the hook: `TransactionSummary` / `StreamTransactionSummary` for the
/// terminal hooks, the upgrade's memoized decision for WebSocket (consumed while
/// the relay builds the session's plugin lists, before any capability set), and
/// the session's `StreamTriggerDecisions` for UDP/DTLS. Explicit `false` skips,
/// explicit `true` runs, and a MISSING carrier runs — missing state never
/// suppresses a security or audit hook. The initial response-header policy and
/// the other generation-folded capabilities remain REFUSED at publication rather
/// than half-applied. See `trigger_composition_error`.
struct PluginInstanceWrapper {
    inner: Arc<dyn Plugin>,
    priority: u16,
    /// `None` for a priority-only wrapper — the historical behavior.
    trigger: Option<PluginTriggerGate>,
}

impl PluginInstanceWrapper {
    /// Decide (and memoize) whether the instance runs for this request.
    #[inline]
    fn runs(&self, ctx: &mut RequestContext, phase: TriggerPhase) -> bool {
        match &self.trigger {
            Some(gate) => gate.admits_request(ctx, phase),
            None => true,
        }
    }

    /// Read an already-memoized decision; fails closed to "runs".
    #[inline]
    fn runs_cached(&self, ctx: &RequestContext) -> bool {
        match &self.trigger {
            Some(gate) => gate.request_decision_or_run(ctx),
            None => true,
        }
    }

    /// Decide (and memoize) whether the instance runs for a stream connection.
    #[inline]
    fn runs_stream(&self, ctx: &mut StreamConnectionContext) -> bool {
        match &self.trigger {
            Some(gate) => gate.admits_stream(ctx),
            None => true,
        }
    }

    /// Read the decision carried on a terminal transaction summary. Explicit
    /// `false` skips, explicit `true` runs, missing runs (and is counted).
    #[inline]
    fn runs_terminal_log(&self, summary: &TransactionSummary) -> bool {
        match &self.trigger {
            Some(gate) => gate.transaction_log_decision_or_run(summary),
            None => true,
        }
    }
}

/// Pure capability view used by candidate admission. Runtime construction of
/// `serverless_function` resolves node-local credentials and environment, which
/// must happen only where the data-plane plugin instance will execute.
struct ServerlessSecurityCompositionPlugin {
    priority: u16,
    terminate: bool,
}

#[async_trait]
impl Plugin for ServerlessSecurityCompositionPlugin {
    fn name(&self) -> &str {
        "serverless_function"
    }

    fn priority(&self) -> u16 {
        self.priority
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        crate::plugins::HTTP_GRPC_PROTOCOLS
    }

    fn modifies_request_headers(&self) -> bool {
        !self.terminate
    }

    /// `serverless_function` no longer egresses from `before_proxy`: body
    /// forwarding happens in the finalized-request-egress phase
    /// (GHSA-4vr5-4wm3-x5xv), so the pre-finalization capability is `false`
    /// even when `forward_body` is set.
    fn egresses_request_body_before_finalization(&self) -> bool {
        false
    }

    fn dispatches_finalized_request_egress(&self) -> bool {
        true
    }

    fn requires_prior_request_deduplication(&self) -> bool {
        self.terminate
    }
}

/// Pure capability view for built-in final request-body policy plugins whose
/// full construction would compile expensive rule sets, schema packs, or
/// remote-endpoint clients merely to learn static name/protocol/capability
/// metadata for candidate admission (GHSA-4vr5-4wm3-x5xv).
struct FinalizedRequestPolicyCompositionPlugin {
    name: &'static str,
    priority: u16,
    protocols: &'static [ProxyProtocol],
    request_headers_to_redact: Vec<String>,
}

#[async_trait]
impl Plugin for FinalizedRequestPolicyCompositionPlugin {
    fn name(&self) -> &str {
        self.name
    }

    fn priority(&self) -> u16 {
        self.priority
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        self.protocols
    }

    fn enforces_finalized_request_policy(&self) -> bool {
        true
    }

    fn request_headers_to_redact(&self) -> &[String] {
        &self.request_headers_to_redact
    }
}

/// Static inventory for [`FinalizedRequestPolicyCompositionPlugin`]. Keep this
/// aligned with every built-in that overrides `enforces_finalized_request_policy()`
/// to `true` and is *not* already constructed via
/// [`SECURITY_COMPOSITION_PLUGIN_NAMES`] for other composition-relevant
/// capabilities. A source-scan external test pins both inventories against
/// production capability overrides so candidate/runtime admission parity cannot
/// silently drift.
struct FinalizedRequestPolicyCompositionSpec {
    name: &'static str,
    default_priority: u16,
    protocols: &'static [ProxyProtocol],
}

const FINALIZED_REQUEST_POLICY_COMPOSITION_SPECS: &[FinalizedRequestPolicyCompositionSpec] = &[
    FinalizedRequestPolicyCompositionSpec {
        name: "ai_semantic_firewall",
        default_priority: crate::plugins::priority::AI_SEMANTIC_FIREWALL,
        protocols: crate::plugins::HTTP_ONLY_PROTOCOLS,
    },
    FinalizedRequestPolicyCompositionSpec {
        name: "ai_tool_governor",
        default_priority: crate::plugins::priority::AI_TOOL_GOVERNOR,
        protocols: crate::plugins::HTTP_ONLY_PROTOCOLS,
    },
    FinalizedRequestPolicyCompositionSpec {
        name: "body_validator",
        default_priority: crate::plugins::priority::BODY_VALIDATOR,
        protocols: crate::plugins::HTTP_GRPC_PROTOCOLS,
    },
    // Every `graphql` instance has a protection rule (the constructor refuses
    // one without), so it always enforces finalized request policy.
    FinalizedRequestPolicyCompositionSpec {
        name: "graphql",
        default_priority: crate::plugins::priority::GRAPHQL,
        protocols: crate::plugins::graphql::GRAPHQL_PROTOCOLS,
    },
    FinalizedRequestPolicyCompositionSpec {
        name: "openapi_validator",
        default_priority: crate::plugins::priority::OPENAPI_VALIDATOR,
        protocols: crate::plugins::HTTP_ONLY_PROTOCOLS,
    },
    FinalizedRequestPolicyCompositionSpec {
        name: "request_size_limiting",
        default_priority: crate::plugins::priority::REQUEST_SIZE_LIMITING,
        protocols: crate::plugins::HTTP_GRPC_PROTOCOLS,
    },
    FinalizedRequestPolicyCompositionSpec {
        name: "waf",
        default_priority: crate::plugins::priority::WAF,
        // Stream-enabled WAF expands to ALL_PROTOCOLS at runtime for separate
        // stream inspection. The early-body-egress vs finalized-request-body
        // policy gate is scoped to HTTP/gRPC request-body protocols, so a
        // TCP/UDP-only early-egress claim cannot collide with that expansion.
        // HTTP_FAMILY remains the cheap composition surface without compiling
        // rule packs or parsing stream config; overlapping HTTP/gRPC
        // collisions still fail closed.
        protocols: crate::plugins::HTTP_FAMILY_PROTOCOLS,
    },
];

fn finalized_request_policy_composition_spec(
    plugin_name: &str,
) -> Option<&'static FinalizedRequestPolicyCompositionSpec> {
    FINALIZED_REQUEST_POLICY_COMPOSITION_SPECS
        .iter()
        .find(|spec| spec.name == plugin_name)
}

/// Per-chain CORS wrapper. It avoids mutating a shared plugin instance when a
/// proxy-group or global CORS policy participates in a multiple-instance chain
/// for only some proxies.
struct DeferredCorsPlugin {
    inner: Arc<dyn Plugin>,
}

#[async_trait]
impl Plugin for DeferredCorsPlugin {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn priority(&self) -> u16 {
        self.inner.priority()
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        self.inner.supported_protocols()
    }

    async fn on_request_received(&self, ctx: &mut RequestContext) -> PluginResult {
        ctx.cors_state.defer_finalization = true;
        self.inner.on_request_received(ctx).await
    }

    fn execution_trigger_reads_query(&self) -> bool {
        self.inner.execution_trigger_reads_query()
    }

    fn is_deferred_cors_wrapper(&self) -> bool {
        true
    }

    fn cors_uses_strict_origin_policy(&self) -> bool {
        self.inner.cors_uses_strict_origin_policy()
    }

    fn answers_cors_preflights(&self) -> bool {
        self.inner.answers_cors_preflights()
    }

    fn response_body_production(&self) -> crate::plugins::ResponseBodyProduction {
        self.inner.response_body_production()
    }

    async fn after_proxy(
        &self,
        _ctx: &mut RequestContext,
        _response_status: u16,
        _response_headers: &mut std::collections::HashMap<String, String>,
    ) -> PluginResult {
        PluginResult::Continue
    }

    fn applies_after_proxy_on_reject(&self) -> bool {
        false
    }
}

/// How [`crate::plugins::is_builtin_plugin`] sees a plugin type this cache owns
/// (issue #6022).
pub(crate) enum CacheOwnedPlugin<'a> {
    /// A cache-internal built-in type: the route-dispatch finalizer sentinel,
    /// or a capability stand-in candidate admission builds in place of a
    /// configured built-in, so admission sees the built-in standing the
    /// runtime instance will have.
    Sentinel,
    /// A wrapper whose declarations are the wrapped instance's.
    Wraps(&'a (dyn Plugin + 'static)),
}

/// Classify `plugin` when it is one of this cache's own wrapper, sentinel, or
/// stand-in types. Keyed on the concrete type, so no other plugin can claim it.
pub(crate) fn cache_owned_plugin(plugin: &dyn std::any::Any) -> Option<CacheOwnedPlugin<'_>> {
    if let Some(wrapper) = plugin.downcast_ref::<PluginInstanceWrapper>() {
        return Some(CacheOwnedPlugin::Wraps(wrapper.inner.as_ref()));
    }
    if let Some(wrapper) = plugin.downcast_ref::<DeferredCorsPlugin>() {
        return Some(CacheOwnedPlugin::Wraps(wrapper.inner.as_ref()));
    }
    let builtin = plugin.is::<MeshRouteDispatchFinalizer>()
        || plugin.is::<RouteHeaderConsumerStandIn>()
        || plugin.is::<CompositionShapePlugin>()
        || plugin.is::<ServerlessSecurityCompositionPlugin>()
        || plugin.is::<FinalizedRequestPolicyCompositionPlugin>();
    builtin.then_some(CacheOwnedPlugin::Sentinel)
}

const MESH_ROUTE_DISPATCH_NAME: &str = "mesh_route_dispatch";
const REQUEST_TRANSFORMER_NAME: &str = "request_transformer";
const RESPONSE_TRANSFORMER_NAME: &str = "response_transformer";
const MESH_ROUTE_DISPATCH_FINALIZER_NAME: &str = "__mesh_route_dispatch_finalizer";
const ROUTE_HEADER_CONSUMER_STAND_IN_NAME: &str = "__route_header_transform_consumer";
const CORS_NAME: &str = "cors";

/// Warn when a proxy expresses a strict HTTP/gRPC CORS origin policy but leaves
/// WebSocket Origin admission at the default allow-all setting.
fn warn_if_cors_ws_origin_policy_gap(proxy: &Proxy, merged: &[Arc<dyn Plugin>]) {
    if !proxy.allowed_ws_origins.is_empty() {
        return;
    }
    let has_strict_cors = merged.iter().any(|plugin| {
        is_builtin_named(plugin, CORS_NAME) && plugin.cors_uses_strict_origin_policy()
    });
    if !has_strict_cors {
        return;
    }
    warn!(
        proxy = %crate::startup::sanitize_startup_scalar(&proxy.id),
        namespace = %crate::startup::sanitize_startup_scalar(&proxy.namespace),
        "Proxy has a strict CORS allowed_origins policy but allowed_ws_origins is empty; \
         the cors plugin does not run on WebSocket upgrades — configure allowed_ws_origins on \
         this proxy to enforce the same origin policy against Cross-Site WebSocket Hijacking \
         (CSWSH). See docs/cors_plugin.md and docs/routing.md."
    );
}

/// Cache-internal sentinel placed immediately after the last route-dispatch
/// instance. Individual instances stage fail-closed misses on `RequestContext`;
/// this sentinel rejects only when the aggregate chain produced neither a
/// match nor an override from an earlier routing plugin.
struct MeshRouteDispatchFinalizer {
    priority: u16,
    /// The chain's dispatch instances that carry weighted-split tables (issue
    /// #7387), collected once when the chain is assembled. Each is asked per
    /// request, so an instance its trigger skipped selects nothing.
    weighted_split_instances: Vec<Arc<dyn Plugin>>,
}

#[async_trait]
impl Plugin for MeshRouteDispatchFinalizer {
    fn name(&self) -> &str {
        MESH_ROUTE_DISPATCH_FINALIZER_NAME
    }

    fn priority(&self) -> u16 {
        self.priority
    }

    fn supported_protocols(&self) -> &'static [crate::plugins::ProxyProtocol] {
        crate::plugins::HTTP_FAMILY_PROTOCOLS
    }

    /// Cache-internal request-phase sentinel: never replaces a response body.
    /// Declare `Never` explicitly — the internal name is absent from the public
    /// built-in inventory, so the trait default would resolve to `Undeclared`
    /// and the shared producer gate would refuse ordinary buffered responses
    /// (GHSA-pwcm-6rh8-f2gh).
    fn response_body_production(&self) -> crate::plugins::ResponseBodyProduction {
        crate::plugins::ResponseBodyProduction::Never
    }

    /// Cache-internal sentinel: rewrites no request input of its own (issue
    /// #6008). On a NodeWaypoint route with per-destination verdicts it
    /// installs the selected destination's CUSTOM provider result (issue
    /// #7383), whose header names the owning `mesh_authz` instance declares;
    /// it runs after every dispatch instance and before request transformers,
    /// deduplication and caching.
    fn declares_request_input_mutations(&self) -> bool {
        true
    }

    /// A chain whose dispatch instances carry weighted splits (issue #7387)
    /// has its split resolved to a leg here, which moves the destination.
    fn modifies_request_destination(&self) -> bool {
        !self.weighted_split_instances.is_empty()
    }

    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut std::collections::HashMap<String, String>,
    ) -> PluginResult {
        if std::mem::take(&mut ctx.mesh_route_dispatch_reject_unmatched)
            && !ctx.mesh_route_dispatch_matched
            && !ctx.has_route_overrides()
        {
            return crate::plugins::mesh_route_dispatch::reject_unmatched_result();
        }
        // Weighted split dispatched leg by leg (issue #7387): every instance
        // has run, so the destination is final. When it is a weighted split,
        // pick its leg now and route the request through the leg's own
        // upstream, before the leg is judged below.
        if let Some(refusal) = crate::plugins::mesh_route_dispatch::select_weighted_split_leg(
            ctx,
            &self.weighted_split_instances,
        ) {
            return refusal;
        }
        // NodeWaypoint per-destination authorization (issue #7383): every
        // instance has run, so the effective destination is final. Admit it
        // on its own verdict and run its own CUSTOM check here, before any
        // request transformer.
        if let Some(refusal) =
            crate::plugins::mesh_route_dispatch::finalize_node_waypoint_route_branch(ctx, headers)
                .await
        {
            return refusal;
        }
        PluginResult::Continue
    }
}

/// Enable aggregate unmatched handling and install exactly one finalizer at
/// the execution boundary after the final `mesh_route_dispatch` instance.
/// Existing finalizers may be present when a global list is cloned during an
/// incremental rebuild, so remove them before recomputing the boundary.
pub(crate) fn install_mesh_route_dispatch_finalizer(
    plugins: &mut Vec<Arc<dyn Plugin>>,
) -> Result<(), String> {
    plugins.retain(|plugin| !is_builtin_named(plugin, MESH_ROUTE_DISPATCH_FINALIZER_NAME));
    let first_index = plugins
        .iter()
        .position(|plugin| is_builtin_named(plugin, MESH_ROUTE_DISPATCH_NAME));
    let Some(last_index) = plugins
        .iter()
        .rposition(|plugin| is_builtin_named(plugin, MESH_ROUTE_DISPATCH_NAME))
    else {
        return Ok(());
    };
    let first_index = first_index.unwrap_or(last_index);

    if plugins[first_index..=last_index].iter().any(|plugin| {
        !is_builtin_named(plugin, MESH_ROUTE_DISPATCH_NAME)
            && plugin
                .supported_protocols()
                .iter()
                .any(|protocol| crate::plugins::HTTP_FAMILY_PROTOCOLS.contains(protocol))
    }) {
        return Err(
            "mesh_route_dispatch instances must remain contiguous in HTTP-family chains so reject_unmatched is finalized before later short-circuit plugins; remove priority overrides that interleave another HTTP-family plugin"
                .to_string(),
        );
    }

    let mut weighted_split_instances = Vec::new();
    for plugin in plugins
        .iter()
        .filter(|plugin| is_builtin_named(plugin, MESH_ROUTE_DISPATCH_NAME))
    {
        plugin.enable_deferred_unmatched_rejection();
        if plugin.mesh_route_weighted_splits().is_some() {
            weighted_split_instances.push(Arc::clone(plugin));
        }
    }
    let priority = plugins[last_index].priority();
    plugins.insert(
        last_index + 1,
        Arc::new(MeshRouteDispatchFinalizer {
            priority,
            weighted_split_instances,
        }),
    );
    Ok(())
}

/// Cache-internal stand-in for an eligible route-header consumer in a protocol
/// view that consumer does not run on.
///
/// `response_transformer` runs on HTTP and gRPC only, while
/// `mesh_route_dispatch` also routes WebSocket handshakes. Without a stand-in
/// the WebSocket view has no eligible response consumer, so proxy core would
/// leave a matched rule's route response list unused. `request_transformer`
/// runs on WebSocket handshakes itself, so it stays the request list's sole
/// consumer there and no request stand-in is synthesized (the slot logic only
/// fills a direction the view has no eligible participant for, which keeps the
/// request list applied exactly once). The stand-in carries only the
/// route-header finalization participation of the consumer it replaces —
/// never that transformer's static header, query, or body rules — and sits at
/// that consumer's chain position.
struct RouteHeaderConsumerStandIn {
    priority: u16,
    request: bool,
    response: bool,
}

#[async_trait]
impl Plugin for RouteHeaderConsumerStandIn {
    fn name(&self) -> &str {
        ROUTE_HEADER_CONSUMER_STAND_IN_NAME
    }

    fn priority(&self) -> u16 {
        self.priority
    }

    fn supported_protocols(&self) -> &'static [crate::plugins::ProxyProtocol] {
        crate::plugins::HTTP_FAMILY_PROTOCOLS
    }

    /// Cache-internal sentinel: never replaces a response body. Declared
    /// explicitly for the same reason as the dispatch finalizer sentinel.
    fn response_body_production(&self) -> crate::plugins::ResponseBodyProduction {
        crate::plugins::ResponseBodyProduction::Never
    }

    /// Cache-internal sentinel: its only request-input effect is the declared
    /// header map the route finalization phase writes.
    fn declares_request_input_mutations(&self) -> bool {
        true
    }

    /// Route request writes must reach the backend request, so the dispatcher
    /// takes the cloned-header path exactly as for the replaced transformer.
    fn modifies_request_headers(&self) -> bool {
        self.request
    }

    fn participates_in_route_request_header_finalization(&self) -> bool {
        self.request
    }

    fn participates_in_route_response_header_finalization(&self) -> bool {
        self.response
    }

    /// The replaced `response_transformer` opts into reject hooks, so the
    /// stand-in must too: the rejection loop finalizes the route response
    /// list at this chain position, before later decorators such as
    /// `security_headers`, instead of in the end-of-chain fallback after
    /// them (which would let an earlier route write override a later scrub).
    fn applies_after_proxy_on_reject(&self) -> bool {
        self.response
    }
}

/// Where `filter_for_protocol` inserts route-header consumer stand-ins: the
/// full-chain index of the last eligible consumer for each direction that the
/// protocol view would otherwise lose, when a dispatcher in that view publishes
/// route lists for the direction.
#[derive(Default)]
struct RouteHeaderConsumerStandInSlots {
    request: Option<usize>,
    response: Option<usize>,
}

impl RouteHeaderConsumerStandInSlots {
    fn for_view(plugins: &[Arc<dyn Plugin>], protocol: ProxyProtocol) -> Self {
        Self {
            request: route_header_consumer_stand_in_slot(
                plugins,
                protocol,
                |plugin| plugin.publishes_route_request_header_transforms(),
                |plugin| plugin.participates_in_route_request_header_finalization(),
            ),
            response: route_header_consumer_stand_in_slot(
                plugins,
                protocol,
                |plugin| plugin.publishes_route_response_header_transforms(),
                |plugin| plugin.participates_in_route_response_header_finalization(),
            ),
        }
    }
}

/// The full-chain index of the last eligible consumer (`participates`) when a
/// dispatcher in `protocol`'s view publishes route lists (`publishes`) but the
/// view keeps no eligible consumer for them. `None` otherwise: an RTDS-disabled
/// consumer stays ineligible and its stand-in is never synthesized.
fn route_header_consumer_stand_in_slot(
    plugins: &[Arc<dyn Plugin>],
    protocol: ProxyProtocol,
    publishes: impl Fn(&Arc<dyn Plugin>) -> bool,
    participates: impl Fn(&Arc<dyn Plugin>) -> bool,
) -> Option<usize> {
    let in_view = |plugin: &Arc<dyn Plugin>| plugin.supported_protocols().contains(&protocol);
    let view_publishes = plugins.iter().any(|plugin| {
        in_view(plugin) && is_builtin_named(plugin, MESH_ROUTE_DISPATCH_NAME) && publishes(plugin)
    });
    if !view_publishes
        || plugins
            .iter()
            .any(|plugin| in_view(plugin) && participates(plugin))
    {
        return None;
    }
    plugins.iter().rposition(participates)
}

/// Refuse an effective chain whose `mesh_route_dispatch` rules publish
/// route-level header transforms that no configured transformer on the same
/// chain can apply.
///
/// Proxy core applies a matched rule's `request_transform` /
/// `response_transform` only when the chain carries an eligible
/// `request_transformer` / `response_transformer`; without one the published
/// list is silently dropped, so a rule that strips a sensitive request header
/// would forward it untouched. The translators auto-emit an empty
/// `apply_route_overrides: true` consumer; a hand-authored chain must attach
/// one too. Presence is judged by the configured built-in instance, not by its
/// RTDS gate: a transformer an RTDS overlay disables is still the operator's
/// configured consumer (its kill switch must not wedge every reload), and it
/// keeps the documented "not eligible, route list unused" behavior at runtime.
/// `request_transformer` runs in every view the dispatcher runs in; the
/// WebSocket view, which drops the HTTP/gRPC-only `response_transformer`, keeps
/// an eligible response consumer through [`RouteHeaderConsumerStandIn`], so
/// presence on the effective chain is sufficient for every view.
pub(crate) fn validate_mesh_route_transform_consumers(
    plugins: &[Arc<dyn Plugin>],
) -> Result<(), String> {
    let dispatchers = || {
        plugins
            .iter()
            .filter(|plugin| is_builtin_named(plugin, MESH_ROUTE_DISPATCH_NAME))
    };
    let publishes_request =
        dispatchers().any(|plugin| plugin.publishes_route_request_header_transforms());
    let publishes_response =
        dispatchers().any(|plugin| plugin.publishes_route_response_header_transforms());
    if publishes_request
        && !plugins
            .iter()
            .any(|plugin| is_builtin_named(plugin, REQUEST_TRANSFORMER_NAME))
    {
        return Err(
            "mesh_route_dispatch rules carry request_transform, but the effective plugin chain has no request_transformer to apply them, so the route-level request header policy would be silently dropped; attach a request_transformer to this proxy (`{\"rules\": [], \"apply_route_overrides\": true}` is enough) or remove the rules' request_transform"
                .to_string(),
        );
    }
    if publishes_response
        && !plugins
            .iter()
            .any(|plugin| is_builtin_named(plugin, RESPONSE_TRANSFORMER_NAME))
    {
        return Err(
            "mesh_route_dispatch rules carry response_transform, but the effective plugin chain has no response_transformer to apply them, so the route-level response header policy would be silently dropped; attach a response_transformer to this proxy (`{\"rules\": [], \"apply_route_overrides\": true}` is enough) or remove the rules' response_transform"
                .to_string(),
        );
    }
    Ok(())
}

/// Install one aggregate CORS boundary after every attached CORS instance has
/// evaluated the request. The chain must remain contiguous so an intervening
/// short-circuit plugin cannot bypass a later CORS policy.
pub(crate) fn install_cors_finalizer(plugins: &mut Vec<Arc<dyn Plugin>>) -> Result<(), String> {
    plugins.retain(|plugin| !is_builtin_named(plugin, crate::plugins::cors::CORS_FINALIZER_NAME));
    let Some(first_index) = plugins
        .iter()
        .position(|plugin| is_builtin_named(plugin, CORS_NAME))
    else {
        return Ok(());
    };
    let Some(last_index) = plugins
        .iter()
        .rposition(|plugin| is_builtin_named(plugin, CORS_NAME))
    else {
        return Err("cors cache invariant lost its first instance".to_string());
    };
    if first_index == last_index {
        return Ok(());
    }
    if plugins[first_index..=last_index].iter().any(|plugin| {
        !is_builtin_named(plugin, CORS_NAME)
            && plugin
                .supported_protocols()
                .iter()
                .any(|protocol| crate::plugins::HTTP_GRPC_PROTOCOLS.contains(protocol))
    }) {
        return Err(
            "cors instances must remain contiguous in HTTP/gRPC chains so their origin and preflight method/header policies can be intersected before any request short-circuits; remove priority overrides that interleave another HTTP/gRPC plugin"
                .to_string(),
        );
    }
    for plugin in &mut plugins[first_index..=last_index] {
        if is_builtin_named(plugin, CORS_NAME) && !plugin.is_deferred_cors_wrapper() {
            *plugin = Arc::new(DeferredCorsPlugin {
                inner: Arc::clone(plugin),
            });
        }
    }
    let priority = plugins[last_index].priority();
    plugins.insert(
        last_index + 1,
        Arc::new(crate::plugins::cors::CorsFinalizer::new(priority)),
    );
    Ok(())
}

/// Whether `plugin` is the built-in plugin `name`. Trust follows the type the
/// plugin was registered with, so a custom plugin reporting a built-in name
/// neither selects nor is exempted from that built-in's composition rules
/// (issue #6022).
fn is_builtin_named(plugin: &Arc<dyn Plugin>, name: &str) -> bool {
    plugin.name() == name && crate::plugins::is_builtin_plugin(plugin.as_ref())
}

/// The built-in `opa` instance behind `plugin`, looking through cache wrappers.
/// Keyed on the concrete type, never the reported name.
fn builtin_opa<'a>(plugin: &'a (dyn Plugin + 'static)) -> Option<&'a crate::plugins::opa::Opa> {
    let any: &dyn std::any::Any = plugin;
    if let Some(opa) = any.downcast_ref::<crate::plugins::opa::Opa>() {
        return Some(opa);
    }
    match cache_owned_plugin(any) {
        Some(CacheOwnedPlugin::Wraps(inner)) => builtin_opa(inner),
        _ => None,
    }
}

/// An `opa` allow obligation (`decision_request_headers`) must never author a
/// header any plugin on the same effective chain publishes as a
/// credential location: the policy would replace the client's credential on
/// the upstream request, or the owner's `hide_credentials` strip would silently
/// drop the obligation after OPA recorded an allow. Names are compared as
/// backends read them (ASCII case, `_` and `-` equivalent). OPA repeats this
/// refusal per request as a fail-closed backstop.
fn validate_opa_obligations_against_credential_owners(
    plugins: &[Arc<dyn Plugin>],
) -> Result<(), String> {
    for plugin in plugins {
        let Some(opa) = builtin_opa(plugin.as_ref()) else {
            continue;
        };
        let destinations = opa.decision_request_header_destinations();
        if destinations.is_empty() {
            continue;
        }
        for owner in plugins.iter().filter(|owner| {
            owner
                .supported_protocols()
                .iter()
                .any(|protocol| plugin.supported_protocols().contains(protocol))
        }) {
            if let Some(credential) = owner.request_headers_to_redact().iter().find(|credential| {
                destinations.iter().any(|destination| {
                    crate::proxy::headers::field_names_equivalent_for_backends(
                        destination,
                        credential,
                    )
                })
            }) {
                return Err(format!(
                    "opa `decision_request_headers` cannot name {credential:?}, which \
                     plugin {:?} on the same effective plugin chain publishes as a \
                     credential location; a policy decision must never author or replace a \
                     credential",
                    owner.name()
                ));
            }
        }
    }
    Ok(())
}

/// Refuse a configured request-header write (a `request_transformer` header
/// rule, a `mesh_route_dispatch` `request_transform`) that could re-author a
/// header another plugin on the same chain owns as a gateway assertion
/// (`Plugin::owned_request_assertion_header_names`): a `claim_headers`
/// destination, an OPA decision header, `x-ferrum-peer-spiffe-id`.
///
/// Those writes run in `before_proxy`, after the owner's sanitization, so a
/// template such as `$(header.x-user-email)` would copy the client's value
/// straight back into the destination the owner just stripped, and a literal
/// would assert a fixed identity no principal earned. On a chain that owns such
/// a header but carries no `grpc_web` translator, a write that could label the
/// request gRPC-Web (`content-type` with a request-derived value or a gRPC-Web
/// literal) is refused too: it would run after the untranslated gRPC-Web
/// refusal and send the client's body-embedded trailer frame to a gRPC-Web
/// backend. Removing an owned header stays legal.
fn validate_request_header_writes_against_owned_assertions(
    plugins: &[Arc<dyn Plugin>],
) -> Result<(), String> {
    use crate::proxy::headers::field_names_equivalent_for_backends;

    let owners: Vec<(&Arc<dyn Plugin>, Vec<String>)> = plugins
        .iter()
        .map(|plugin| (plugin, plugin.owned_request_assertion_header_names()))
        .filter(|(_, owned)| !owned.is_empty())
        .collect();
    if owners.is_empty() {
        return Ok(());
    }
    let translator_present = plugins
        .iter()
        .any(|plugin| is_builtin_named(plugin, "grpc_web"));
    for writer in plugins {
        for (name, literal) in writer.configured_request_header_writes() {
            for (owner, owned) in &owners {
                if Arc::ptr_eq(owner, writer) {
                    continue;
                }
                if owned
                    .iter()
                    .any(|owned| field_names_equivalent_for_backends(owned, &name))
                {
                    return Err(format!(
                        "plugin {:?} writes request header {name:?}, which plugin {:?} on the \
                         same effective plugin chain owns as a gateway assertion; a configured \
                         rule must never re-author a gateway-asserted header",
                        writer.name(),
                        owner.name()
                    ));
                }
            }
            if !translator_present
                && field_names_equivalent_for_backends(&name, "content-type")
                && literal
                    .as_deref()
                    .is_none_or(crate::plugins::grpc_web::is_grpc_web_content_type)
            {
                return Err(format!(
                    "plugin {:?} may set `content-type` to a gRPC-Web media type on a plugin \
                     chain that owns gateway-asserted request headers but has no `grpc_web` \
                     translator; untranslated gRPC-Web is refused there, and relabelling a \
                     request after that refusal would forward its body-embedded trailers",
                    writer.name()
                ));
            }
        }
    }
    Ok(())
}

/// Reject security-sensitive plugin compositions whose ordering or body view
/// cannot preserve the configured enforcement contract.
pub(crate) fn validate_plugin_security_composition(
    plugins: &[Arc<dyn Plugin>],
) -> Result<(), String> {
    // The client-request-contract phase runs only over the pre-`before_proxy`
    // buffer. A plugin that claims to decide a client-facing body contract but
    // does not also require that buffer would silently never be invoked, and its
    // declared contract would be inert on every request
    // (`GHSA-6p78-6x8c-9g9x` / `GHSA-896v-jx23-9g6p`). Reject the composition at
    // admission/cache construction instead of composing an unsafe cache; the
    // hot path stays free of this check.
    if let Some(plugin) = plugins.iter().find(|plugin| {
        plugin.validates_client_request_body_contract()
            && !plugin.requires_request_body_before_before_proxy()
    }) {
        return Err(format!(
            "plugin {:?} declares validates_client_request_body_contract() but not \
             requires_request_body_before_before_proxy(); the client-request-contract phase \
             runs only over the pre-before_proxy buffer, so the declared contract would never \
             be enforced",
            plugin.name()
        ));
    }

    validate_opa_obligations_against_credential_owners(plugins)?;
    validate_request_header_writes_against_owned_assertions(plugins)?;

    for protocol in ALL_PROXY_PROTOCOLS {
        let identity_soap_count = plugins
            .iter()
            .filter(|plugin| {
                plugin.supported_protocols().contains(&protocol)
                    && is_builtin_named(plugin, "soap_ws_security")
                    && plugin.is_auth_plugin()
            })
            .count();
        if identity_soap_count > 0 {
            let auth_plugins: Vec<&str> = plugins
                .iter()
                .filter(|plugin| {
                    plugin.supported_protocols().contains(&protocol) && plugin.is_auth_plugin()
                })
                .map(|plugin| plugin.name())
                .collect();
            if auth_plugins.len() != 1 {
                return Err(format!(
                    "identity-establishing soap_ws_security must be the sole authentication \
                     mechanism for protocol {protocol:?} on its effective plugin chain; found: {:?}",
                    auth_plugins.join(", ")
                ));
            }
        }

        let has_hmac = plugins
            .iter()
            .filter(|plugin| plugin.supported_protocols().contains(&protocol))
            .any(|plugin| is_builtin_named(plugin, "hmac_auth"));
        if has_hmac
            && let Some(transformer) = plugins
                .iter()
                .filter(|plugin| plugin.supported_protocols().contains(&protocol))
                .find(|plugin| plugin.modifies_request_body())
        {
            return Err(format!(
                "hmac_auth cannot be combined with request-body transformer {:?} for protocol {:?} on the same proxy; HMAC authenticates the client-to-gateway representation and Ferrum will not forward stale signed digest metadata",
                transformer.name(),
                protocol
            ));
        }

        // A plugin that egresses the request body from `before_proxy` decides
        // on a representation that is not yet the backend-visible one, and its
        // side effect cannot be retracted by a later local rejection
        // (GHSA-4vr5-4wm3-x5xv). Built-in egress plugins have moved to the
        // finalized-request-egress phase and no longer report this capability;
        // a registered custom plugin still can, and such a chain must fail
        // closed rather than silently promise a redaction or a fail-closed
        // validator that runs after the disclosure.
        if let Some(egress_plugin) = plugins
            .iter()
            .filter(|plugin| plugin.supported_protocols().contains(&protocol))
            .find(|plugin| plugin.egresses_request_body_before_finalization())
        {
            if let Some(transformer) = plugins
                .iter()
                .filter(|plugin| plugin.supported_protocols().contains(&protocol))
                .find(|plugin| plugin.modifies_request_body())
            {
                return Err(format!(
                    "request-body egress plugin {:?} cannot be combined with request-body transformer {:?} for protocol {:?} on the same proxy; the external decision runs before body transformation and Ferrum will not let it govern bytes different from those sent to the backend",
                    egress_plugin.name(),
                    transformer.name(),
                    protocol
                ));
            }
            // Final request-body policy is an HTTP/gRPC request-body lifecycle
            // contract. Plugins such as stream-enabled WAF may also advertise
            // TCP/UDP for unrelated stream inspection; do not treat that
            // advertisement as a body-policy collision with a TCP/UDP-only
            // early-egress claim. Same-protocol HTTP and gRPC still fail closed.
            if crate::plugins::HTTP_GRPC_PROTOCOLS.contains(&protocol)
                && let Some(validator) = plugins
                    .iter()
                    .filter(|plugin| plugin.supported_protocols().contains(&protocol))
                    .find(|plugin| plugin.enforces_finalized_request_policy())
            {
                return Err(format!(
                    "request-body egress plugin {:?} cannot be combined with final request-body policy plugin {:?} for protocol {:?} on the same proxy; {:?} only decides after the external request has already been sent, so its rejection could not retract the disclosure or side effect",
                    egress_plugin.name(),
                    validator.name(),
                    protocol,
                    validator.name(),
                ));
            }
        }

        // A single plugin cannot both egress before finalization and claim the
        // finalized-egress phase: the two contracts describe different
        // representations, and admitting both would leave which one governs
        // undefined.
        if let Some(contradictory) = plugins.iter().find(|plugin| {
            plugin.supported_protocols().contains(&protocol)
                && plugin.egresses_request_body_before_finalization()
                && plugin.dispatches_finalized_request_egress()
        }) {
            return Err(format!(
                "plugin {:?} declares both egresses_request_body_before_finalization() and dispatches_finalized_request_egress() for protocol {:?}; exactly one request-egress phase must govern the representation it transmits",
                contradictory.name(),
                protocol
            ));
        }

        for deduplication in plugins.iter().filter(|plugin| {
            plugin.supported_protocols().contains(&protocol)
                && is_builtin_named(plugin, "request_deduplication")
        }) {
            if let Some(transformer) = plugins.iter().find(|plugin| {
                plugin.supported_protocols().contains(&protocol)
                    && !is_builtin_named(plugin, "request_deduplication")
                    && plugin.modifies_request_body()
                    && !plugin.final_request_body_matches_pre_before_proxy_normalization()
            }) {
                return Err(format!(
                    "request_deduplication cannot be combined with deferred request-body \
                     transformer {:?} for protocol {:?} on the same proxy; deduplication \
                     fingerprints during before_proxy, before request-body transforms run, \
                     so a retained operation cannot witness the backend-visible body policy",
                    transformer.name(),
                    protocol
                ));
            }

            if let Some(later_mutator) = plugins.iter().find(|plugin| {
                plugin.supported_protocols().contains(&protocol)
                    && !is_builtin_named(plugin, "request_deduplication")
                    && plugin.priority() >= deduplication.priority()
                    && (plugin.modifies_request_headers()
                        || plugin.modifies_request_query()
                        || plugin.modifies_request_destination())
            }) {
                return Err(format!(
                    "request mutation plugin {:?} at effective priority \"{}\" must run before \
                     every request_deduplication instance for protocol {:?}; \
                     request_deduplication priority \"{}\" would fingerprint headers/query/destination \
                     before their backend-visible mutation",
                    later_mutator.name(),
                    later_mutator.priority(),
                    protocol,
                    deduplication.priority()
                ));
            }

            // A backend-boundary header policy is re-asserted after EVERY
            // `before_proxy` hook (`GHSA-xhp5-hqj8-3mwg`), so priority order
            // cannot make it visible to a fingerprint taken during that phase.
            // Same population as deduplication (both admit request-body POSTs),
            // so the composition fails closed rather than retaining an
            // operation keyed on headers the backend never receives.
            if let Some(final_header_policy) = plugins.iter().find(|plugin| {
                plugin.supported_protocols().contains(&protocol)
                    && !is_builtin_named(plugin, "request_deduplication")
                    && plugin.enforces_final_backend_header_policy()
            }) {
                return Err(format!(
                    "plugin {:?} re-asserts a backend-boundary header policy after every \
                     before_proxy hook for protocol {:?}; request_deduplication at priority \"{}\" \
                     fingerprints headers during before_proxy and cannot witness that final \
                     mutation",
                    final_header_policy.name(),
                    protocol,
                    deduplication.priority()
                ));
            }
        }

        for response_cache in plugins.iter().filter(|plugin| {
            plugin.supported_protocols().contains(&protocol)
                && is_builtin_named(plugin, "response_caching")
        }) {
            if let Some(transformer) = plugins.iter().find(|plugin| {
                plugin.supported_protocols().contains(&protocol)
                    && !is_builtin_named(plugin, "response_caching")
                    // gRPC-Web body translation is owned only for its
                    // content-types (normally POST). Response caching admits
                    // only GET/HEAD and additionally requires an observed empty
                    // upload, so the two request-time populations are disjoint.
                    && !is_builtin_named(plugin, "grpc_web")
                    && plugin.modifies_request_body()
                    && !plugin.final_request_body_matches_pre_before_proxy_normalization()
            }) {
                return Err(format!(
                    "response_caching cannot be combined with deferred request-body \
                     transformer {:?} for protocol {:?} on the same proxy; cache lookup runs \
                     during before_proxy and only admits a transport-proven empty body, so a \
                     later transform could synthesize backend-visible bytes after lookup",
                    transformer.name(),
                    protocol
                ));
            }

            if let Some(later_mutator) = plugins.iter().find(|plugin| {
                plugin.supported_protocols().contains(&protocol)
                    && !is_builtin_named(plugin, "response_caching")
                    // Compression's later header projection is a deterministic
                    // removal/normalization of fields already bound by the
                    // cache key; it cannot introduce an unbound origin-visible
                    // dimension. Response caching intentionally composes with
                    // compression to retain final encoded representations.
                    && !is_builtin_named(plugin, "compression")
                    && plugin.priority() >= response_cache.priority()
                    && (plugin.modifies_request_headers()
                        || plugin.modifies_request_query()
                        || plugin.modifies_request_destination())
            }) {
                return Err(format!(
                    "request mutation plugin {:?} at effective priority \"{}\" must run before \
                     every response_caching instance for protocol {:?}; response_caching \
                     priority \"{}\" would select a retained response before the final \
                     backend-visible headers/query/destination exist",
                    later_mutator.name(),
                    later_mutator.priority(),
                    protocol,
                    response_cache.priority()
                ));
            }
            // No separate `enforces_final_backend_header_policy` rule here
            // (`GHSA-xhp5-hqj8-3mwg`): today's declarers — `ai_stream_router`,
            // a streaming-enabled `ai_federation`, and an aggregate-mode
            // `mcp_gateway` — are already refused by the deferred request-body
            // transformer rule above (all three rewrite the backend-visible
            // body), and response caching admits only GET/HEAD
            // with a transport-proven empty upload — a population no POST JSON
            // claim can reach. Add one if a body-less plugin ever declares the
            // capability.
        }

        // `ai_semantic_cache` answers a HIT from its final-request-body hook,
        // and the final-body chain stops at the first `RejectBinary`, so every
        // fail-closed final-request-body policy on the route must run BEFORE
        // the cache — otherwise a `priority_override` on either side lets a
        // hit answer a request that policy would refuse. Equal priority is
        // refused too: the name tie-break would put `ai_semantic_cache` ahead
        // of e.g. `waf`. `ai_federation` is the documented downstream
        // dispatcher: its final-body checks govern only the provider request
        // it would send, which a hit never sends. Candidate admission needs no
        // full construction here: the cache's `CompositionShapePlugin`
        // stand-in carries its name and effective priority, and the cheap
        // finalized-policy views carry the enforcers'.
        for semantic_cache in plugins.iter().filter(|plugin| {
            plugin.supported_protocols().contains(&protocol)
                && is_builtin_named(plugin, "ai_semantic_cache")
        }) {
            if let Some(enforcer) = plugins.iter().find(|plugin| {
                plugin.supported_protocols().contains(&protocol)
                    && !Arc::ptr_eq(plugin, semantic_cache)
                    && !is_builtin_named(plugin, "ai_federation")
                    && plugin.enforces_finalized_request_policy()
                    && plugin.priority() >= semantic_cache.priority()
            }) {
                return Err(format!(
                    "final request-body policy plugin {:?} at effective priority \"{}\" must \
                     run before every ai_semantic_cache instance for protocol {:?}; \
                     ai_semantic_cache priority \"{}\" would answer a cache hit before that \
                     policy decides the finalized request",
                    enforcer.name(),
                    enforcer.priority(),
                    protocol,
                    semantic_cache.priority()
                ));
            }
        }

        for side_effecting_plugin in plugins.iter().filter(|plugin| {
            plugin.supported_protocols().contains(&protocol)
                && plugin.requires_prior_request_deduplication()
        }) {
            if let Some(deduplication) = plugins.iter().find(|plugin| {
                plugin.supported_protocols().contains(&protocol)
                    && is_builtin_named(plugin, "request_deduplication")
                    && plugin.priority() >= side_effecting_plugin.priority()
            }) {
                return Err(format!(
                    "{:?} at effective priority \"{}\" must run after every request_deduplication instance for protocol {:?}; request_deduplication priority \"{}\" would let a terminal external side effect execute before retry ownership is acquired",
                    side_effecting_plugin.name(),
                    side_effecting_plugin.priority(),
                    protocol,
                    deduplication.priority(),
                ));
            }
        }

        for audit in plugins.iter().filter(|plugin| {
            plugin.supported_protocols().contains(&protocol)
                && is_builtin_named(plugin, "ai_transcript_audit")
        }) {
            if let Some(deduplication) = plugins.iter().find(|plugin| {
                plugin.supported_protocols().contains(&protocol)
                    && is_builtin_named(plugin, "request_deduplication")
                    && plugin.priority() <= audit.priority()
            }) {
                return Err(format!(
                    "ai_transcript_audit at effective priority \"{}\" must run before every \
                     request_deduplication instance for protocol {:?}; request_deduplication \
                     priority \"{}\" could return a cached response before audit staging",
                    audit.priority(),
                    protocol,
                    deduplication.priority(),
                ));
            }
        }
    }
    Ok(())
}

/// Refuse a per-instance execution trigger whose phase surface the gate cannot
/// cover coherently, or whose input the plugin's own phase is what establishes.
///
/// This is deliberately validation-time, fail-closed rejection rather than a
/// partially-applied trigger: the failure mode of a half-gated instance is
/// exactly the asymmetric-skip / stale-state class the decide-once memo exists
/// to prevent.
///
/// The refused surfaces are:
///
/// WebSocket frame / framing / disconnect and UDP datagram hooks used to be
/// refused here. They are now ADMITTED, because every capability those surfaces
/// publish is bound to one decision taken where authoritative facts still exist —
/// the upgrade's `RequestContext` for WebSocket, the first-datagram
/// `on_stream_connect` chain for UDP/DTLS — and carried on the session, so no
/// hook of that surface is left half-gated (issue #3734). What remains refused:
///
/// * **Stream-only instances with an HTTP-only predicate.** See
///   `stream_only_trigger_field_error`.
/// * **The initial response-header policy.** `apply_initial_response_header_policy`
///   is a synchronous, contextless re-assertion of a plugin-owned header set
///   (`security_headers`), invoked from paths that hold no `RequestContext` at
///   all — the gateway's own error/short-circuit header assembly among them — and
///   its declared names are folded into a per-generation list the H3
///   cross-protocol bridge carries. There is nothing to evaluate at those call
///   sites and nothing per-request in the folded list, so gating the hook that
///   does have a context while the others keep applying would half-apply the
///   trigger: the same instance would own the header on one response and not on
///   the next. Refused instead.
/// * **Fixed request/response body ceilings.** These limits are folded into the
///   per-proxy/protocol request view and enforced by the core collectors before
///   a per-instance hook can evaluate a trigger. Accepting a trigger would make
///   a skipped instance keep enforcing its limit.
/// * **Contextless response-trailer declarations.** Named/prefixed/unbounded
///   trailer ownership is likewise folded per generation and consumed on paths
///   that do not call back into the instance with a request context. The
///   request-conditional unbounded variant is safe because its predicate is
///   evaluated through the wrapped plugin for each request.
/// * **Response route-header finalizers.** Proxy core picks the last
///   `participates_in_route_response_header_finalization()` instance and
///   applies the matched route override there without consulting the trigger.
///   A trigger-skipped rules-free `response_transformer` would then still see
///   the override applied while its request-conditional trailer policy
///   answered "not governed", forwarding a trailer a route `remove` targets.
/// * **An identity-reading trigger on an authentication plugin.** `authenticate`
///   is the phase that establishes `consumer` / `external_identity` / `external_identity_authority` / `auth_method` / `spiffe_id`, so
///   such a trigger could only ever read another mechanism's committed identity,
///   which makes the effective auth chain order-dependent.
/// * **An identity-reading trigger on a STREAM-ONLY plugin.** The stream
///   lifecycle has exactly one gated hook, `on_stream_connect`, and stream
///   authentication runs inside that same priority-ordered chain, so every gated
///   stream phase is at or before the stream authentication boundary. An
///   identity-reading trigger therefore never gates a stream connection
///   (`PluginTriggerGate::admits_stream` returns "run" without memoizing, the
///   same rule as `TriggerPhase::PreAuth`), and `spiffe_id` has no authoritative
///   stream fact at all. On a plugin that also serves HTTP that is a documented
///   per-protocol limitation and the trigger still governs its HTTP requests. On
///   a plugin whose protocols are stream-only it could gate nothing whatsoever,
///   so it is refused rather than accepted as an inert predicate.
fn trigger_composition_error(
    plugin: &dyn Plugin,
    gate: &PluginTriggerGate,
) -> Option<&'static str> {
    // WebSocket frame / framing / disconnect and UDP datagram hooks are no
    // longer refused: every capability those surfaces publish is now bound to
    // ONE decision taken at upgrade / first-datagram admission and carried on
    // the session (issue #3734). A UDP/DTLS-only instance still cannot carry a
    // predicate whose fact that transport never establishes — see
    // `stream_only_trigger_field_error`.
    if let Some(reason) = stream_only_trigger_field_error(plugin, gate) {
        return Some(reason);
    }
    if plugin.is_initial_response_header_policy() {
        return Some(
            "the plugin owns the initial response-header policy, which is re-asserted without a request context and whose declared header names are published per generation, so a trigger could only be half-applied",
        );
    }
    if plugin.enforced_request_body_limit().is_some() {
        return Some(
            "the plugin publishes a fixed per-proxy request-body ceiling that the proxy core enforces before a per-request trigger can be evaluated",
        );
    }
    if plugin.enforced_response_body_limit().is_some() {
        return Some(
            "the plugin publishes a fixed per-proxy response-body ceiling that the proxy core enforces outside the per-request plugin hook chain",
        );
    }
    if matches!(
        plugin.response_trailer_policy(),
        crate::plugins::ResponseTrailerPolicy::Names(_)
            | crate::plugins::ResponseTrailerPolicy::NamesAndPrefixes { .. }
            | crate::plugins::ResponseTrailerPolicy::Unbounded
    ) {
        return Some(
            "the plugin publishes contextless response-trailer ownership into the per-generation policy; use a plugin whose trailer policy is absent or request-conditional",
        );
    }
    if plugin.participates_in_route_response_header_finalization() {
        return Some(
            "the plugin is a response route-header finalizer, which proxy core selects without a request context; a skipped instance would still apply the route override while its request-conditional trailer policy stood down",
        );
    }
    if gate.reads_authenticated_identity() && plugin.is_auth_plugin() {
        return Some(
            "an authentication plugin cannot be gated on `consumer` / `external_identity` / `external_identity_authority` / `auth_method` / `spiffe_id`, which its own phase establishes",
        );
    }
    if gate.reads_authenticated_identity() && is_stream_only_plugin(plugin) {
        return Some(
            "a stream-only plugin cannot be gated on `consumer` / `external_identity` / `external_identity_authority` / `auth_method` / `spiffe_id`: the only gated phase of a stream connection is `on_stream_connect`, which is also where stream authentication runs, so an identity predicate never gates one — and a stream connection carries no authoritative peer SPIFFE fact at all",
        );
    }
    None
}

/// Refuse a predicate field that a stream-only (TCP / UDP / DTLS) instance can
/// never establish authoritatively.
///
/// A UDP/DTLS flow has a proxy/namespace, a direct and policy client IP, a
/// listener port, a transport protocol identity, and — for DTLS termination and
/// DTLS/TLS passthrough — an SNI from the ClientHello. It has no request line,
/// header block, query string, or cookie jar, and never will.
///
/// On a plugin that ALSO serves HTTP, an HTTP-only predicate is meaningful: it
/// evaluates to `false` for the stream leg and normally for the plugin's HTTP
/// requests, which is the documented per-protocol limitation. On a STREAM-ONLY
/// plugin the same predicate is a constant — silently "never runs", or, beneath
/// `not`, silently "always runs" — so it is refused at publication with the
/// offending field named, rather than reinterpreting an absent HTTP concept as
/// an empty string or a broad match.
fn stream_only_trigger_field_error(
    plugin: &dyn Plugin,
    gate: &PluginTriggerGate,
) -> Option<&'static str> {
    if !is_stream_only_plugin(plugin) {
        return None;
    }
    match gate.http_only_field()? {
        "method" => Some(
            "a stream-only (TCP/UDP/DTLS) plugin cannot be gated on `method`: a datagram or byte stream has no request line, so the predicate would be a constant rather than a condition",
        ),
        "path" => Some(
            "a stream-only (TCP/UDP/DTLS) plugin cannot be gated on `path`: a datagram or byte stream has no request target, so the predicate would be a constant rather than a condition",
        ),
        "host" => Some(
            "a stream-only (TCP/UDP/DTLS) plugin cannot be gated on `host`: a datagram or byte stream has no request authority; use `sni` for DTLS/TLS ClientHello routing facts",
        ),
        "header" => Some(
            "a stream-only (TCP/UDP/DTLS) plugin cannot be gated on `header`: a datagram or byte stream has no header block, so the predicate would be a constant rather than a condition",
        ),
        "query" => Some(
            "a stream-only (TCP/UDP/DTLS) plugin cannot be gated on `query`: a datagram or byte stream has no request target, so the predicate would be a constant rather than a condition",
        ),
        "cookie" => Some(
            "a stream-only (TCP/UDP/DTLS) plugin cannot be gated on `cookie`: a datagram or byte stream has no header block, so the predicate would be a constant rather than a condition",
        ),
        _ => None,
    }
}

/// Protocols whose plugin lifecycle is the stream connect/disconnect pair rather
/// than the HTTP request pipeline. `Udp` covers DTLS, which has no separate
/// [`ProxyProtocol`] variant.
const STREAM_PROXY_PROTOCOLS: &[ProxyProtocol] = &[ProxyProtocol::Tcp, ProxyProtocol::Udp];

/// Whether every protocol this plugin serves is a stream protocol, so it can
/// never reach the HTTP request pipeline where an identity predicate is
/// authoritative.
fn is_stream_only_plugin(plugin: &dyn Plugin) -> bool {
    let protocols = plugin.supported_protocols();
    !protocols.is_empty()
        && protocols
            .iter()
            .all(|protocol| STREAM_PROXY_PROTOCOLS.contains(protocol))
}

/// A correlation header names one trust-domain value. Allowing two instances
/// that can execute for the same protocol to own the same normalized header
/// would make their instance-scoped metadata and stream-generated IDs
/// contradictory. Equal priorities would make the canonical owner depend on
/// storage/load order. Reject either ambiguity before the chain is published,
/// while allowing disjoint protocol owners that can never contend at runtime.
pub(crate) fn validate_correlation_id_composition(
    plugins: &[Arc<dyn Plugin>],
    real_ip_header: Option<&str>,
) -> Result<(), String> {
    for protocol in ALL_PROXY_PROTOCOLS {
        let mut headers = HashSet::new();
        let mut priorities = HashSet::new();
        for plugin in plugins
            .iter()
            .filter(|plugin| plugin.supported_protocols().contains(&protocol))
        {
            let Some(header_name) = plugin.correlation_id_header_name() else {
                continue;
            };
            // Custom plugins are expected to normalize this capability, but
            // composition admission must not trust third-party implementations
            // to trim or case-fold it. This allocation happens only while
            // building/validating a cache generation, never on the request hot
            // path.
            let trimmed_header_name = header_name.trim();
            if trimmed_header_name.is_empty() {
                return Err(format!(
                    "correlation_id: plugin {:?} returned an empty correlation_id_header_name capability claim for protocol {protocol:?}; return None when the plugin does not own a correlation header",
                    plugin.name()
                ));
            }
            let normalized_header_name = trimmed_header_name.to_ascii_lowercase();
            if crate::plugins::correlation_id::is_reserved_header_name(&normalized_header_name) {
                return Err(format!(
                    "correlation_id: effective header_name {normalized_header_name:?} for plugin {:?} and protocol {protocol:?} violates reserved protocol-managed or security-sensitive header ownership",
                    plugin.name()
                ));
            }
            if real_ip_header
                .is_some_and(|configured| normalized_header_name.eq_ignore_ascii_case(configured))
            {
                return Err(format!(
                    "correlation_id: effective header_name {normalized_header_name:?} for plugin {:?} and protocol {protocol:?} conflicts with the effective FERRUM_REAL_IP_HEADER client-attribution header",
                    plugin.name()
                ));
            }
            if !headers.insert(normalized_header_name.clone()) {
                return Err(format!(
                    "correlation_id: duplicate effective header_name {normalized_header_name:?} for protocol {protocol:?} on the same plugin chain; each overlapping correlation trust domain must use a distinct header"
                ));
            }
            let priority = plugin.priority();
            if !priorities.insert(priority) {
                return Err(format!(
                    "correlation_id: duplicate effective priority \"{priority}\" for protocol {protocol:?} on the same plugin chain; configure distinct effective priorities with priority_override so canonical ownership is deterministic"
                ));
            }
        }
    }
    Ok(())
}

#[async_trait]
impl Plugin for PluginInstanceWrapper {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn early_route_total<'a>(
        &'a self,
        ctx: &'a RequestContext,
        host: Option<&'a str>,
        query: Option<&crate::plugins::utils::query::CanonicalQuery>,
        facts: EarlyRouteTotalFacts<'_>,
    ) -> Option<EarlyRouteTotalStep<'a>> {
        let step = self.inner.early_route_total(ctx, host, query, facts)?;
        let Some(gate) = &self.trigger else {
            return Some(step);
        };
        let decision =
            gate.early_route_decision(ctx, facts.identity_ready, facts.inputs_may_change());
        // An undecided trigger may skip the instance: keep the earlier
        // selection as a candidate rather than evaluating the trigger early.
        Some(match decision {
            Some(true) => step,
            Some(false) => EarlyRouteTotalStep::NoMatch {
                stages_unmatched: false,
            },
            None => step.or_skipped(),
        })
    }
    fn may_inject_route_fault(&self) -> bool {
        self.inner.may_inject_route_fault()
    }
    fn execution_trigger_reads_query(&self) -> bool {
        self.trigger
            .as_ref()
            .is_some_and(PluginTriggerGate::reads_query)
            || self.inner.execution_trigger_reads_query()
    }
    fn answers_cors_preflights(&self) -> bool {
        self.inner.answers_cors_preflights()
    }
    fn cors_uses_strict_origin_policy(&self) -> bool {
        self.inner.cors_uses_strict_origin_policy()
    }
    fn rejects_with_origin_response(&self) -> bool {
        self.inner.rejects_with_origin_response()
    }
    /// Forwarded regardless of the trigger: the kTLS handoff is decided before
    /// the handshake, when a gated instance may still admit a principal on
    /// this connection, so the listener must stay on the buffered path.
    fn admits_authenticated_stream_principal(&self) -> bool {
        self.inner.admits_authenticated_stream_principal()
    }
    fn country_mmdb_snapshot(&self) -> Option<&crate::config::types::CountryMmdbSnapshot> {
        self.inner.country_mmdb_snapshot()
    }
    fn country_mmdb_retained_load(
        &self,
    ) -> Option<(&str, Arc<crate::config::types::CountryMmdbSnapshot>)> {
        self.inner.country_mmdb_retained_load()
    }
    fn retain_active_proxy_state(&self, active_proxy_generations: &HashMap<&str, u64>) {
        self.inner
            .retain_active_proxy_state(active_proxy_generations);
    }
    fn seed_proxy_lifecycle_state_for_test(&self, proxy_id: &str, generation: u64) {
        self.inner
            .seed_proxy_lifecycle_state_for_test(proxy_id, generation);
    }
    fn has_proxy_lifecycle_state_for_test(&self, proxy_id: &str) -> bool {
        self.inner.has_proxy_lifecycle_state_for_test(proxy_id)
    }
    fn has_proxy_lifecycle_state_for_generation_for_test(
        &self,
        proxy_id: &str,
        generation: u64,
    ) -> bool {
        self.inner
            .has_proxy_lifecycle_state_for_generation_for_test(proxy_id, generation)
    }
    fn write_proxy_lifecycle_state_for_test(&self, proxy_id: &str, generation: u64) {
        self.inner
            .write_proxy_lifecycle_state_for_test(proxy_id, generation);
    }
    fn mesh_bpf_metrics_exporter(
        &self,
    ) -> Option<crate::plugins::mesh::bpf_metrics::MeshBpfMetricsExporter> {
        self.inner.mesh_bpf_metrics_exporter()
    }
    fn mcp_gateway(&self) -> Option<&crate::plugins::mcp_gateway::McpGateway> {
        self.inner.mcp_gateway()
    }
    fn correlation_id_header_name(&self) -> Option<&str> {
        self.inner.correlation_id_header_name()
    }
    fn metric_tag_override_plans(
        &self,
    ) -> &[(
        crate::plugins::mesh::prometheus_helpers::MeshMetricFamily,
        String,
    )] {
        self.inner.metric_tag_override_plans()
    }
    fn metric_tag_override_plans_are_conditional(&self) -> bool {
        self.trigger.is_some() || self.inner.metric_tag_override_plans_are_conditional()
    }
    fn uses_mesh_request_key(&self) -> bool {
        self.inner.uses_mesh_request_key()
    }
    fn records_mesh_service_graph(&self, summary: &TransactionSummary) -> bool {
        self.inner.records_mesh_service_graph(summary)
            && self
                .trigger
                .as_ref()
                .is_none_or(|gate| gate.transaction_log_enabled(summary))
    }
    fn workload_custom_trace_attributes(&self) -> Option<&str> {
        self.inner.workload_custom_trace_attributes()
    }
    fn priority(&self) -> u16 {
        self.priority
    }
    /// A priority-only wrapper forwards every one of these hooks unchanged,
    /// so it implements exactly what the wrapped plugin does. A trigger gate
    /// takes and memoizes its decision from inside these hooks (normally
    /// `on_request_received`, which the inner plugin need not implement), so a
    /// triggered instance keeps every hook dispatched (issue #6615).
    fn lifecycle_hooks(&self) -> crate::plugins::PluginHooks {
        if self.trigger.is_some() {
            crate::plugins::PluginHooks::ALL
        } else {
            self.inner.lifecycle_hooks()
        }
    }
    fn prepare_grpc_deadline(&self, ctx: &mut RequestContext) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PreAuth) {
            return PluginResult::Continue;
        }
        self.inner.prepare_grpc_deadline(ctx)
    }
    fn requires_grpc_deadline_preflight(&self) -> bool {
        self.inner.requires_grpc_deadline_preflight()
    }
    async fn on_request_received(&self, ctx: &mut RequestContext) -> PluginResult {
        // Every dispatcher runs this hook for every plugin on the chain, so
        // this is where a trigger decision is normally taken and memoized —
        // before any later `&RequestContext`-only capability predicate is
        // consulted.
        if !self.runs(ctx, TriggerPhase::PreAuth) {
            return PluginResult::Continue;
        }
        self.inner.on_request_received(ctx).await
    }
    async fn authenticate(
        &self,
        ctx: &mut RequestContext,
        consumer_index: &crate::consumer_index::ConsumerIndex,
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PreAuth) {
            return PluginResult::Continue;
        }
        self.inner.authenticate(ctx, consumer_index).await
    }
    /// Deliberately UNGATED, both of them. Credential-redaction discovery is
    /// fail-safe work: a skipped instance still knows which query parameters and
    /// headers of THIS request carry its credentials, and suppressing that would
    /// let a trigger leak a token into a log line. Gating here could only ever
    /// add disclosure, which is the one thing a trigger must never do.
    fn mark_query_credentials_for_redaction(&self, ctx: &mut RequestContext) {
        self.inner.mark_query_credentials_for_redaction(ctx);
    }
    fn has_query_credential_locations(&self) -> bool {
        self.inner.has_query_credential_locations()
    }
    /// Deliberately UNGATED, like redaction discovery: a skipped instance's
    /// query credential names still reach the backend, so a repeated one is
    /// refused for the whole request whatever the trigger decides.
    fn repeated_query_credential_rejection(&self, ctx: &RequestContext) -> Option<PluginResult> {
        self.inner.repeated_query_credential_rejection(ctx)
    }
    fn request_headers_to_redact(&self) -> &[String] {
        self.inner.request_headers_to_redact()
    }
    async fn authorize(&self, ctx: &mut RequestContext) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner.authorize(ctx).await
    }
    fn is_authorize_plugin(&self) -> bool {
        self.inner.is_authorize_plugin()
    }
    /// Both halves of the HBONE live-admission contract must be forwarded, and
    /// together (issues #5042, #5583). Both trait defaults are `false`, so an
    /// unforwarded pair resolves against THIS wrapper and silently reclassifies
    /// whatever it wraps. Neither direction of that is acceptable, and they are
    /// not symmetric: dropping `reevaluates_live_admission` would take a wrapped
    /// `mesh_authz` out of every fence sweep — the stranded-decision failure the
    /// reuse classification exists to prevent, and one the reuse half could not
    /// see, because a wrapper reports on its own behalf — while dropping
    /// `allows_hbone_inner_reuse_for` would lose context-aware opt-ins such as
    /// the registry's skipped CONNECTs on rows with `priority_override` or a
    /// trigger. Forward both classifiers and the admitting listener facts;
    /// neither contract depends on how a row was configured.
    fn reevaluates_live_admission(&self) -> bool {
        self.inner.reevaluates_live_admission()
    }
    fn allows_hbone_inner_reuse(&self) -> bool {
        self.inner.allows_hbone_inner_reuse()
    }
    fn allows_hbone_inner_reuse_for(&self, admission: &HboneReuseContext) -> bool {
        self.inner.allows_hbone_inner_reuse_for(admission)
    }
    /// A trigger only skips hooks and records its own skip key; it never reads
    /// the mesh label projection, so the wrapped plugin's answer stands.
    fn observes_mesh_label_metadata(&self) -> bool {
        self.inner.observes_mesh_label_metadata()
    }
    fn modifies_request_headers(&self) -> bool {
        self.inner.modifies_request_headers()
    }
    fn supports_request_header_passthrough(&self) -> bool {
        if self.trigger.is_some() {
            false
        } else {
            self.inner.supports_request_header_passthrough()
        }
    }
    fn participates_in_route_request_header_finalization(&self) -> bool {
        self.inner
            .participates_in_route_request_header_finalization()
    }
    fn participates_in_route_response_header_finalization(&self) -> bool {
        self.inner
            .participates_in_route_response_header_finalization()
    }
    fn publishes_route_request_header_transforms(&self) -> bool {
        self.inner.publishes_route_request_header_transforms()
    }
    fn replaces_route_request_header_transforms(&self) -> bool {
        self.inner.replaces_route_request_header_transforms()
    }
    fn publishes_route_response_header_transforms(&self) -> bool {
        self.inner.publishes_route_response_header_transforms()
    }
    fn modifies_request_query(&self) -> bool {
        self.inner.modifies_request_query()
    }
    fn modifies_request_destination(&self) -> bool {
        self.inner.modifies_request_destination()
    }
    fn modified_request_header_names(&self) -> Option<Vec<String>> {
        self.inner.modified_request_header_names()
    }
    fn declares_request_input_mutations(&self) -> bool {
        self.inner.declares_request_input_mutations()
    }
    fn modifies_request_body(&self) -> bool {
        self.inner.modifies_request_body()
    }
    fn egresses_request_body_before_finalization(&self) -> bool {
        self.inner.egresses_request_body_before_finalization()
    }
    fn enforces_finalized_request_policy(&self) -> bool {
        self.inner.enforces_finalized_request_policy()
    }
    fn dispatches_finalized_request_egress(&self) -> bool {
        self.inner.dispatches_finalized_request_egress()
    }
    fn enforces_final_backend_header_policy(&self) -> bool {
        self.inner.enforces_final_backend_header_policy()
    }
    fn enforce_final_backend_header_policy(
        &self,
        ctx: &RequestContext,
        headers: &mut std::collections::HashMap<String, String>,
    ) {
        if !self.runs_cached(ctx) {
            return;
        }
        self.inner.enforce_final_backend_header_policy(ctx, headers)
    }
    async fn dispatch_finalized_request_egress(
        &self,
        ctx: &mut RequestContext,
        headers: &std::collections::HashMap<String, String>,
        body: &[u8],
        backend_header_overlay: &mut std::collections::HashMap<String, String>,
    ) -> PluginResult {
        // Irreversible outbound egress. A skipped instance must contact
        // nothing, so this gate precedes the inner call.
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner
            .dispatch_finalized_request_egress(ctx, headers, body, backend_header_overlay)
            .await
    }
    fn requires_prior_request_deduplication(&self) -> bool {
        self.inner.requires_prior_request_deduplication()
    }
    fn requires_request_body_before_before_proxy(&self) -> bool {
        self.inner.requires_request_body_before_before_proxy()
    }
    fn normalizes_buffered_request_body_before_before_proxy(&self) -> bool {
        self.inner
            .normalizes_buffered_request_body_before_before_proxy()
    }
    fn final_request_body_matches_pre_before_proxy_normalization(&self) -> bool {
        self.inner
            .final_request_body_matches_pre_before_proxy_normalization()
    }
    async fn normalize_buffered_request_body_before_before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut std::collections::HashMap<String, String>,
        body: &mut Vec<u8>,
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner
            .normalize_buffered_request_body_before_before_proxy(ctx, headers, body)
            .await
    }
    fn validates_client_request_body_contract(&self) -> bool {
        self.inner.validates_client_request_body_contract()
    }
    async fn validate_client_request_body_contract(
        &self,
        ctx: &mut RequestContext,
        headers: &std::collections::HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner
            .validate_client_request_body_contract(ctx, headers, body)
            .await
    }
    fn requires_request_body_before_authenticate(&self) -> bool {
        self.inner.requires_request_body_before_authenticate()
    }
    fn should_buffer_request_body_before_authenticate(
        &self,
        ctx: &RequestContext,
        consumer_index: &crate::consumer_index::ConsumerIndex,
    ) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner
            .should_buffer_request_body_before_authenticate(ctx, consumer_index)
    }
    fn requires_request_body_before_authorize(&self) -> bool {
        self.inner.requires_request_body_before_authorize()
    }
    fn requires_request_body_buffering(&self) -> bool {
        self.inner.requires_request_body_buffering()
    }
    fn needs_request_body_bytes(&self) -> bool {
        self.inner.needs_request_body_bytes()
    }
    fn needs_request_body_digests(&self) -> bool {
        self.inner.needs_request_body_digests()
    }
    fn needs_request_body_text(&self) -> bool {
        self.inner.needs_request_body_text()
    }
    fn request_body_buffer_limit(&self) -> Option<usize> {
        self.inner.request_body_buffer_limit()
    }
    fn enforced_request_body_limit(&self) -> Option<u64> {
        self.inner.enforced_request_body_limit()
    }
    fn enforced_response_body_limit(&self) -> Option<u64> {
        self.inner.enforced_response_body_limit()
    }
    fn refuses_unprovable_response_stream(&self, ctx: &RequestContext) -> Option<u64> {
        // A skipped instance enforces nothing.
        if !self.runs_cached(ctx) {
            return None;
        }
        self.inner.refuses_unprovable_response_stream(ctx)
    }
    async fn before_proxy(
        &self,
        ctx: &mut RequestContext,
        headers: &mut std::collections::HashMap<String, String>,
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            // A skipped instance installs nothing, but it still owns the
            // headers it documents as always sanitized (`claim_headers`
            // destinations, `x-ferrum-peer-spiffe-id`, OPA decision headers).
            // Leaving their client
            // copies would let a trigger forward a client-chosen value the
            // backend reads as a gateway assertion; like credential-redaction
            // discovery, this fail-safe work is never gated.
            self.inner.sanitize_owned_request_headers(ctx, headers);
            return PluginResult::Continue;
        }
        self.inner.before_proxy(ctx, headers).await
    }
    /// Deliberately UNGATED: see `before_proxy` above, its only caller.
    fn sanitize_owned_request_headers(
        &self,
        ctx: &mut RequestContext,
        headers: &mut std::collections::HashMap<String, String>,
    ) {
        self.inner.sanitize_owned_request_headers(ctx, headers);
    }
    /// Static chain shape, never gated: the trailer strip list is per route.
    fn owned_request_assertion_header_names(&self) -> Vec<String> {
        self.inner.owned_request_assertion_header_names()
    }
    /// Static chain shape, never gated: refused at publication.
    fn configured_request_header_writes(&self) -> Vec<(String, Option<String>)> {
        self.inner.configured_request_header_writes()
    }
    fn defer_before_proxy_until_backend_path_resolved(&self) -> bool {
        self.inner.defer_before_proxy_until_backend_path_resolved()
    }
    fn deferred_before_proxy_may_change_routing_headers(&self) -> bool {
        self.inner
            .deferred_before_proxy_may_change_routing_headers()
    }
    fn requires_backend_path_resolution(&self) -> bool {
        self.inner.requires_backend_path_resolution()
    }
    async fn on_backend_path_resolved(
        &self,
        ctx: &mut RequestContext,
        backend_path: &str,
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner.on_backend_path_resolved(ctx, backend_path).await
    }
    fn apply_websocket_handshake_response_headers(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &mut std::collections::HashMap<String, String>,
    ) {
        if !self.runs_cached(ctx) {
            return;
        }
        self.inner.apply_websocket_handshake_response_headers(
            ctx,
            response_status,
            response_headers,
        );
    }
    fn enable_deferred_unmatched_rejection(&self) {
        self.inner.enable_deferred_unmatched_rejection();
    }
    fn mesh_route_weighted_splits(
        &self,
    ) -> Option<Arc<crate::plugins::mesh_route_dispatch::MeshRouteWeightedSplits>> {
        self.inner.mesh_route_weighted_splits()
    }
    /// Gated: a trigger-skipped instance resolves no weighted split.
    fn mesh_route_weighted_splits_for_request(
        &self,
        ctx: &RequestContext,
    ) -> Option<&crate::plugins::mesh_route_dispatch::MeshRouteWeightedSplits> {
        if !self.runs_cached(ctx) {
            return None;
        }
        self.inner.mesh_route_weighted_splits_for_request(ctx)
    }
    fn is_backend_admission_plugin(&self) -> bool {
        self.inner.is_backend_admission_plugin()
    }
    fn try_backend_admission(
        &self,
        ctx: &RequestContext,
        admission: &crate::plugins::BackendAdmissionContext<'_>,
    ) -> crate::plugins::BackendAdmissionDecision {
        if !self.runs_cached(ctx) {
            return crate::plugins::BackendAdmissionDecision::Continue;
        }
        self.inner.try_backend_admission(ctx, admission)
    }
    fn should_buffer_request_body(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.should_buffer_request_body(ctx)
    }
    fn supports_native_grpc_prefix_sniff(&self) -> bool {
        self.inner.supports_native_grpc_prefix_sniff()
    }
    fn sniffs_native_grpc_request_prefix(&self, ctx: &RequestContext) -> bool {
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.sniffs_native_grpc_request_prefix(ctx)
    }
    async fn after_proxy(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut std::collections::HashMap<String, String>,
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner
            .after_proxy(ctx, response_status, response_headers)
            .await
    }
    fn observe_origin_http_response_status(&self, ctx: &mut RequestContext, status: u16) {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return;
        }
        self.inner.observe_origin_http_response_status(ctx, status);
    }
    fn enforces_origin_response_header_policy(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.enforces_origin_response_header_policy(ctx)
    }
    fn enforce_origin_response_header_policy(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &mut std::collections::HashMap<String, String>,
    ) {
        if !self.runs_cached(ctx) {
            return;
        }
        self.inner
            .enforce_origin_response_header_policy(ctx, response_status, response_headers);
    }
    fn owns_deadline_response_header(&self, ctx: &RequestContext, name: &str) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.owns_deadline_response_header(ctx, name)
    }
    fn is_initial_response_header_policy(&self) -> bool {
        self.inner.is_initial_response_header_policy()
    }
    fn apply_initial_response_header_policy(
        &self,
        response_headers: &mut std::collections::HashMap<String, String>,
    ) {
        self.inner
            .apply_initial_response_header_policy(response_headers);
    }
    fn initial_response_header_policy_names(&self) -> &[String] {
        self.inner.initial_response_header_policy_names()
    }
    fn response_trailer_policy(&self) -> crate::plugins::ResponseTrailerPolicy<'_> {
        self.inner.response_trailer_policy()
    }
    fn request_applies_unbounded_response_trailer_policy(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner
            .request_applies_unbounded_response_trailer_policy(ctx)
    }
    fn may_modify_response_content_type(
        &self,
        ctx: &RequestContext,
        response_content_type: Option<&str>,
    ) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner
            .may_modify_response_content_type(ctx, response_content_type)
    }
    fn may_add_response_cache_control_no_transform(
        &self,
        ctx: &RequestContext,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner
            .may_add_response_cache_control_no_transform(ctx, response_headers)
    }
    fn may_add_response_strong_etag(
        &self,
        ctx: &RequestContext,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner
            .may_add_response_strong_etag(ctx, response_headers)
    }
    fn simulate_after_proxy_response_headers(
        &self,
        ctx: &mut RequestContext,
        response_headers: &mut std::collections::HashMap<String, String>,
    ) {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return;
        }
        self.inner
            .simulate_after_proxy_response_headers(ctx, response_headers);
    }
    fn needs_later_response_cache_control_no_transform(&self) -> bool {
        self.inner.needs_later_response_cache_control_no_transform()
    }
    fn needs_later_response_strong_etag(&self) -> bool {
        self.inner.needs_later_response_strong_etag()
    }
    fn applies_after_proxy_on_reject(&self) -> bool {
        self.inner.applies_after_proxy_on_reject()
    }
    fn may_replace_rejection_response(&self) -> bool {
        self.inner.may_replace_rejection_response()
    }
    fn rejection_replacement_is_final_body_policy_terminal(&self) -> bool {
        self.inner
            .rejection_replacement_is_final_body_policy_terminal()
    }
    fn warn_on_rejection_response_replacement(&self) -> bool {
        self.inner.warn_on_rejection_response_replacement()
    }
    fn requires_buffered_grpc_web_trailer_policy(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.requires_buffered_grpc_web_trailer_policy(ctx)
    }
    fn requires_response_body_buffering(&self) -> bool {
        self.inner.requires_response_body_buffering()
    }
    fn should_buffer_response_body(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.should_buffer_response_body(ctx)
    }
    fn may_release_response_body_under_retries(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.may_release_response_body_under_retries(ctx)
    }
    // The five release predicates below answer "may the response body be
    // released to the streaming path despite this instance?". The proxy folds
    // them with `all(...)` and only ever asks an instance whose
    // `should_buffer_response_body` said `true` — which a skipped instance never
    // does. `true` is therefore the NO-CONTRIBUTION answer here, and the
    // symmetric counterpart of the `false` those buffering predicates return: a
    // skipped instance runs no response hook, so it can neither need the body
    // retained nor pin the response to the buffered path.
    fn should_release_response_body_under_retries(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> bool {
        if !self.runs_cached(ctx) {
            return true;
        }
        self.inner.should_release_response_body_under_retries(
            ctx,
            response_status,
            response_headers,
        )
    }
    fn should_release_response_body_before_content_type_rewrite(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> bool {
        if !self.runs_cached(ctx) {
            return true;
        }
        self.inner
            .should_release_response_body_before_content_type_rewrite(
                ctx,
                response_status,
                response_headers,
            )
    }
    fn should_release_response_body_for_later_no_transform(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> bool {
        if !self.runs_cached(ctx) {
            return true;
        }
        self.inner
            .should_release_response_body_for_later_no_transform(
                ctx,
                response_status,
                response_headers,
            )
    }
    fn should_release_response_body_for_simulated_final_headers(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        final_response_headers: &std::collections::HashMap<String, String>,
    ) -> bool {
        if !self.runs_cached(ctx) {
            return true;
        }
        self.inner
            .should_release_response_body_for_simulated_final_headers(
                ctx,
                response_status,
                final_response_headers,
            )
    }
    fn should_release_response_body_for_later_strong_etag(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> bool {
        if !self.runs_cached(ctx) {
            return true;
        }
        self.inner
            .should_release_response_body_for_later_strong_etag(
                ctx,
                response_status,
                response_headers,
            )
    }
    fn should_process_empty_synthetic_response_body(
        &self,
        ctx: &RequestContext,
        response_status: u16,
    ) -> bool {
        // Opting a zero-byte synthetic response into the buffered body pipeline
        // is work this instance requests for itself. A skipped instance requests
        // none. Must also FORWARD (rather than fall back to the trait default)
        // so a priority-overridden `openapi_validator` keeps enforcing an empty
        // representation its contract distinguishes.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner
            .should_process_empty_synthetic_response_body(ctx, response_status)
    }
    fn should_buffer_response_body_for_content_type(
        &self,
        ctx: &RequestContext,
        content_type: Option<&str>,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> bool {
        if !self.runs_cached(ctx) {
            return false;
        }
        // Must forward, not fall back to the trait default (which ignores
        // content-type): a priority-overridden inspect-mode policy needs the
        // buffer->stream downgrade for SSE, else it buffers an unbounded stream.
        self.inner.should_buffer_response_body_for_content_type(
            ctx,
            content_type,
            response_status,
            response_headers,
        )
    }
    /// Must forward: this is the header-only half of the response phase
    /// (`response_caching`'s RFC 9111 invalidation and cacheability marking),
    /// and the trait default is a no-op. Omitting it silently dropped that work
    /// for any instance an operator gave a `priority_override` — the exact
    /// side effect `on_final_response_headers` exists to keep on the streaming
    /// path (GHSA-pwcm-6rh8-f2gh).
    fn on_final_response_headers(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
    ) {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return;
        }
        self.inner
            .on_final_response_headers(ctx, response_status, response_headers);
    }
    async fn on_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &mut std::collections::HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner
            .on_response_body(ctx, response_status, response_headers, body)
            .await
    }
    async fn normalize_response_body_with_context(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        body: &[u8],
        content_type: Option<&str>,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return None;
        }
        self.inner
            .normalize_response_body_with_context(
                ctx,
                response_status,
                body,
                content_type,
                response_headers,
            )
            .await
    }
    async fn transform_request_body(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        request_headers: &std::collections::HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        self.inner
            .transform_request_body(body, content_type, request_headers)
            .await
    }
    async fn transform_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        request_headers: &std::collections::HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return None;
        }
        self.inner
            .transform_request_body_with_context(ctx, body, content_type, request_headers)
            .await
    }
    async fn on_final_request_body(
        &self,
        headers: &std::collections::HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        self.inner.on_final_request_body(headers, body).await
    }
    async fn on_final_request_body_with_context(
        &self,
        ctx: &mut RequestContext,
        headers: &std::collections::HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner
            .on_final_request_body_with_context(ctx, headers, body)
            .await
    }
    fn enforces_final_request_body_policy(
        &self,
        ctx: &RequestContext,
        headers: &std::collections::HashMap<String, String>,
        body: &[u8],
    ) -> bool {
        // Security phase declarations must survive a priority-only wrapper.
        // They must NOT survive a false trigger: the claiming hook will not run,
        // so claiming here would reserve a decode budget nobody consumes.
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner
            .enforces_final_request_body_policy(ctx, headers, body)
    }
    fn needs_final_request_body_context(&self) -> bool {
        // Context-free transform/final hooks cannot evaluate this wrapper's
        // trigger. Force the production dispatcher onto the context-aware
        // compatibility methods whenever a trigger exists; those methods gate
        // first and then delegate to an inner context-free implementation when
        // necessary. Priority-only wrappers preserve the inner capability.
        self.trigger.is_some() || self.inner.needs_final_request_body_context()
    }
    fn requires_final_request_body_before_backend_dispatch(&self) -> bool {
        self.inner
            .requires_final_request_body_before_backend_dispatch()
    }
    async fn transform_response_body(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        self.inner
            .transform_response_body(body, content_type, response_headers)
            .await
    }
    async fn transform_response_body_with_context(
        &self,
        ctx: &mut RequestContext,
        body: &[u8],
        content_type: Option<&str>,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> Option<Vec<u8>> {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return None;
        }
        self.inner
            .transform_response_body_with_context(ctx, body, content_type, response_headers)
            .await
    }
    /// Must forward: this wrapper runs the inner plugin's producer hooks, so
    /// falling back to the trait default would resolve the declaration against
    /// the WRAPPER, not the plugin, and either deny a real producer its window
    /// or reserve one for a plugin that cannot produce (GHSA-pwcm-6rh8-f2gh).
    fn response_body_production(&self) -> crate::plugins::ResponseBodyProduction {
        self.inner.response_body_production()
    }
    fn requires_replay_response_body_transform(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.requires_replay_response_body_transform(ctx)
    }
    /// Must forward: this wrapper still runs the inner plugin's response-body
    /// transform above, so falling back to the trait default (`None`) would
    /// drop an enrolled instance out of the per-proxy replay-provenance fold
    /// purely because an operator set `priority_override`. A stored dedup
    /// replay would then keep matching across a redaction/header/body rule
    /// edit, and a `Dynamic` contribution would stop poisoning the fold — both
    /// exactly the replays `ResponsePolicyProvenance` exists to retire.
    fn response_presentation_policy(&self) -> Option<ResponsePresentationPolicy> {
        match (
            self.trigger.as_ref(),
            self.inner.response_presentation_policy(),
        ) {
            // A trigger makes a static transform request-dependent. Finalized
            // response-cache and dedup replays skip presentation transforms,
            // while their keys do not bind every pristine trigger input (for
            // example frontend SNI/protocol or a header removed before cache
            // lookup). Mark the whole proxy policy unprovable so both replay
            // consumers fail closed instead of crossing a trigger decision.
            (Some(_), Some(_)) => Some(ResponsePresentationPolicy::Dynamic),
            (_, policy) => policy,
        }
    }
    fn applies_response_transport_encoding(&self) -> bool {
        self.inner.applies_response_transport_encoding()
    }
    fn enforces_final_client_visible_response_body(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.enforces_final_client_visible_response_body(ctx)
    }
    fn has_staged_response_body_transform_refusal(&self, ctx: &RequestContext) -> bool {
        // A skipped instance ran no transform and staged nothing.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.has_staged_response_body_transform_refusal(ctx)
    }
    async fn finalize_client_visible_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner
            .finalize_client_visible_response_body(ctx, response_status, response_headers, body)
            .await
    }
    fn enforces_final_client_visible_response_headers(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner
            .enforces_final_client_visible_response_headers(ctx)
    }
    async fn finalize_client_visible_response_headers(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner
            .finalize_client_visible_response_headers(ctx, response_status, response_headers)
            .await
    }
    fn enforces_response_body_policy(
        &self,
        ctx: &RequestContext,
        response_content_type: Option<&str>,
        response_body: &[u8],
    ) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        // Must forward: falling back to the trait default (`false`) would make a
        // priority-overridden body policy invisible to the shared representation
        // gate, reopening the encoded/partial bypass for exactly the proxies that
        // reorder their plugins.
        self.inner
            .enforces_response_body_policy(ctx, response_content_type, response_body)
    }
    fn may_enforce_response_body_policy(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.may_enforce_response_body_policy(ctx)
    }
    fn on_response_body_transformed(
        &self,
        ctx: &mut RequestContext,
        response_headers: &mut std::collections::HashMap<String, String>,
    ) {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return;
        }
        self.inner
            .on_response_body_transformed(ctx, response_headers);
    }
    async fn on_final_response_body(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
        body: &[u8],
    ) -> PluginResult {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return PluginResult::Continue;
        }
        self.inner
            .on_final_response_body(ctx, response_status, response_headers, body)
            .await
    }
    fn requires_response_committed_hook(&self) -> bool {
        self.inner.requires_response_committed_hook()
    }
    async fn on_response_committed(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        response_headers: &std::collections::HashMap<String, String>,
        body: &[u8],
    ) {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return;
        }
        self.inner
            .on_response_committed(ctx, response_status, response_headers, body)
            .await;
    }
    async fn on_response_stream_terminated(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        outcome: &crate::proxy::deferred_log::BodyOutcome,
    ) {
        if !self.runs(ctx, TriggerPhase::PostAuth) {
            return;
        }
        self.inner
            .on_response_stream_terminated(ctx, response_status, outcome)
            .await;
    }
    /// Terminal transaction logging agrees with the instance's request/response
    /// hooks (issue #3733). The decision travels on the summary in an opaque
    /// crate-constructed carrier, never through the summary's plugin-writable
    /// `metadata` map, so a skipped instance cannot be re-admitted here by
    /// another plugin's metadata write and a mirror entry inherits the decision
    /// that applied to its originating request. A MISSING carrier RUNS.
    async fn log(&self, summary: &TransactionSummary) {
        if !self.runs_terminal_log(summary) {
            return;
        }
        self.inner.log(summary).await;
    }
    /// Must forward: the trait default degrades to `log()`, so a wrapped mesh
    /// observability sink would silently lose its precomputed RED key purely
    /// because the instance carries a `priority_override` or a trigger. Gated by
    /// the same carried decision as [`Self::log`].
    async fn log_with_mesh_key(
        &self,
        summary: &TransactionSummary,
        mesh_key: Option<&crate::plugins::mesh::prometheus_helpers::MeshRequestKey>,
    ) {
        if !self.runs_terminal_log(summary) {
            return;
        }
        self.inner.log_with_mesh_key(summary, mesh_key).await;
    }
    fn is_auth_plugin(&self) -> bool {
        self.inner.is_auth_plugin()
    }
    fn gates_request_admission(&self) -> bool {
        self.inner.gates_request_admission()
    }
    fn has_execution_trigger(&self) -> bool {
        self.trigger.is_some() || self.inner.has_execution_trigger()
    }
    fn admits_missing_credential(&self) -> bool {
        self.inner.admits_missing_credential()
    }
    fn authentication_applies(&self, ctx: &RequestContext) -> bool {
        self.runs_cached(ctx) && self.inner.authentication_applies(ctx)
    }
    fn authentication_challenge(&self) -> Option<&'static str> {
        self.inner.authentication_challenge()
    }
    fn start_background_tasks(&self) -> Result<(), String> {
        self.inner.start_background_tasks()
    }
    fn commit_background_tasks(&self) {
        self.inner.commit_background_tasks();
    }
    fn warmup_hostnames(&self) -> Vec<String> {
        self.inner.warmup_hostnames()
    }
    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        self.inner.supported_protocols()
    }
    fn tracked_keys_count(&self) -> Option<usize> {
        self.inner.tracked_keys_count()
    }
    async fn on_stream_connect(&self, ctx: &mut StreamConnectionContext) -> PluginResult {
        if !self.runs_stream(ctx) {
            return PluginResult::Continue;
        }
        self.inner.on_stream_connect(ctx).await
    }
    async fn on_stream_disconnect(&self, summary: &StreamTransactionSummary) {
        // Symmetry with `on_stream_connect`. The connection's decision travels
        // on the summary in an opaque crate-constructed carrier, never through
        // the summary's plugin-writable `metadata` map, so a skipped instance
        // cannot be re-admitted here by another plugin's metadata write.
        if let Some(gate) = &self.trigger
            && !gate.stream_disconnect_decision_or_run(summary)
        {
            return;
        }
        self.inner.on_stream_disconnect(summary).await;
    }
    fn requires_ws_frame_hooks(&self) -> bool {
        self.inner.requires_ws_frame_hooks()
    }
    fn observes_ws_frame_decisions(&self) -> bool {
        self.inner.observes_ws_frame_decisions()
    }
    fn websocket_size_limits(&self) -> Option<WebSocketSizeLimits> {
        self.inner.websocket_size_limits()
    }
    fn requires_websocket_framing(&self) -> bool {
        self.inner.requires_websocket_framing()
    }
    /// Evaluate (and memoize) this instance's execution trigger while the
    /// upgrade still holds authoritative request facts (issue #3734).
    ///
    /// The relay drops a `false` instance from every WebSocket list before it
    /// computes the session's capability set, so the skip costs nothing per
    /// frame and cannot force framing on a session that would otherwise be a raw
    /// tunnel.
    fn admits_ws_session(&self, ctx: &mut RequestContext) -> bool {
        match &self.trigger {
            Some(gate) => gate.admits_ws_session(ctx),
            None => true,
        }
    }
    /// Consume the decision this instance took at UDP/DTLS session admission.
    /// Missing state runs, matching the historical behavior, and is counted.
    fn admits_stream_session_hooks(
        &self,
        decisions: &crate::plugins::StreamTriggerDecisions,
    ) -> bool {
        match &self.trigger {
            Some(gate) => gate.stream_session_decision_or_run(decisions),
            None => true,
        }
    }
    /// Priority override affects chain ORDER, which the relay has already
    /// applied by the time sessions bind, so the inner plugin's session-bound
    /// substitute is returned directly. Admission is decided separately by
    /// [`Plugin::admits_ws_session`], which the relay calls first.
    fn bind_ws_session(self: Arc<Self>, ctx: &RequestContext) -> Option<Arc<dyn Plugin>> {
        Arc::clone(&self.inner).bind_ws_session(ctx)
    }
    async fn on_ws_frame(
        &self,
        proxy_id: &str,
        connection_id: u64,
        direction: WebSocketFrameDirection,
        message: &tokio_tungstenite::tungstenite::Message,
    ) -> Option<tokio_tungstenite::tungstenite::Message> {
        self.inner
            .on_ws_frame(proxy_id, connection_id, direction, message)
            .await
    }
    async fn on_ws_reassembly_frames(
        &self,
        proxy_id: &str,
        connection_id: u64,
        direction: WebSocketFrameDirection,
        fragment_frames: u64,
    ) -> Option<tokio_tungstenite::tungstenite::Message> {
        self.inner
            .on_ws_reassembly_frames(proxy_id, connection_id, direction, fragment_frames)
            .await
    }
    fn on_ws_policy_close(
        &self,
        proxy_id: &str,
        connection_id: u64,
        direction: WebSocketFrameDirection,
        close: Option<&tokio_tungstenite::tungstenite::protocol::CloseFrame>,
    ) {
        self.inner
            .on_ws_policy_close(proxy_id, connection_id, direction, close);
    }
    fn prepare_ws_frame_delivery(
        &self,
        connection_id: u64,
        direction: WebSocketFrameDirection,
        message: &tokio_tungstenite::tungstenite::Message,
    ) -> Option<crate::plugins::WsFrameDeliveryObservation> {
        self.inner
            .prepare_ws_frame_delivery(connection_id, direction, message)
    }
    fn emit_ws_frame_delivery(
        &self,
        proxy_id: &str,
        connection_id: u64,
        direction: WebSocketFrameDirection,
        observation: crate::plugins::WsFrameDeliveryObservation,
    ) {
        self.inner
            .emit_ws_frame_delivery(proxy_id, connection_id, direction, observation)
    }
    fn requires_response_stream_hooks(&self) -> bool {
        self.inner.requires_response_stream_hooks()
    }
    fn defers_response_stream_termination_until_after_peers(&self) -> bool {
        self.inner
            .defers_response_stream_termination_until_after_peers()
    }
    fn on_response_stream_selected(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        content_type: Option<&str>,
    ) {
        if !self.runs_cached(ctx) {
            return;
        }
        self.inner
            .on_response_stream_selected(ctx, response_status, content_type);
    }
    fn forces_reqwest_dispatch(&self, ctx: &RequestContext) -> bool {
        // A skipped instance enforces nothing and needs nothing buffered.
        if !self.runs_cached(ctx) {
            return false;
        }
        self.inner.forces_reqwest_dispatch(ctx)
    }
    fn response_stream_inspector(
        &self,
        ctx: &RequestContext,
        response_status: u16,
        content_type: Option<&str>,
    ) -> Option<Box<dyn ResponseStreamInspector>> {
        if !self.runs_cached(ctx) {
            return None;
        }
        self.inner
            .response_stream_inspector(ctx, response_status, content_type)
    }
    fn requires_udp_datagram_hooks(&self) -> bool {
        self.inner.requires_udp_datagram_hooks()
    }
    fn requires_stream_first_bytes(&self) -> bool {
        self.inner.requires_stream_first_bytes()
    }
    fn requires_stream_first_bytes_decrypted(&self) -> bool {
        self.inner.requires_stream_first_bytes_decrypted()
    }
    fn stream_first_bytes_min_len(&self) -> usize {
        self.inner.stream_first_bytes_min_len()
    }
    async fn on_udp_datagram(&self, ctx: &UdpDatagramContext<'_>) -> UdpDatagramVerdict {
        self.inner.on_udp_datagram(ctx).await
    }
    fn requires_ws_disconnect_hooks(&self) -> bool {
        self.inner.requires_ws_disconnect_hooks()
    }
    async fn on_ws_disconnect(&self, ctx: &crate::plugins::WsDisconnectContext) {
        self.inner.on_ws_disconnect(ctx).await;
    }
    fn requires_decoded_query_params(&self) -> bool {
        self.inner.requires_decoded_query_params()
    }
    fn active_jwks_uris(&self) -> Vec<String> {
        self.inner.active_jwks_uris()
    }
    fn active_jwks_refresh_requirements(&self) -> Vec<(String, JwksRefreshRequirement)> {
        self.inner.active_jwks_refresh_requirements()
    }
}

/// Plugins whose protection state is one shared admission domain, so more than
/// one effective instance on a proxy would ambiguously claim that identity.
///
/// * `api_chargeback` writes into the exactly-once process-global `/charges`
///   registry.
/// * `load_testing` admits at most one detached cohort per policy identity. Two
///   same-name effective instances would each hold their own admission flag and
///   could start overlapping high-cost cohorts against one gateway without any
///   reload at all (GHSA-wmqm-6mxj-gm9p). Rejecting the composition at cache
///   construction is what makes the shared per-identity guard authoritative.
/// * `otel_tracing` owns one gateway SERVER span per request: its trace
///   identity, sampling decision, and per-attempt CLIENT span recorder are
///   single request slots, so a second instance would overwrite the first's
///   trust/sampling decision and attempt recorder and orphan its spans.
const EXCLUSIVE_EFFECTIVE_INSTANCE_PLUGINS: &[(&str, &str)] = &[
    ("api_chargeback", "shared /charges registry is exactly-once"),
    (
        "api_chargeback_sink",
        "independent event_id dedup keys would duplicate durable billing rows",
    ),
    (
        "load_testing",
        "one detached run cohort is admitted per policy",
    ),
    (
        "otel_tracing",
        "one gateway SERVER span and attempt recorder per request",
    ),
];

/// Composition errors for plugins that admit at most one effective instance on
/// a proxy after global/proxy/proxy_group merge.
pub(crate) fn exclusive_effective_instance_errors(
    merged: &[Arc<dyn Plugin>],
    proxy_id: &str,
) -> Vec<String> {
    EXCLUSIVE_EFFECTIVE_INSTANCE_PLUGINS
        .iter()
        .filter_map(|(plugin_name, reason)| {
            let count = merged
                .iter()
                .filter(|plugin| is_builtin_named(plugin, plugin_name))
                .count();
            (count > 1).then(|| {
                format!(
                    "proxy_id={proxy_id:?}: {plugin_name} permits at most one effective instance \
                     per proxy ({reason}); found {count}"
                )
            })
        })
        .collect()
}

fn validate_tcp_connection_throttle_attachment(
    pc: &PluginConfig,
    gateway_config: &GatewayConfig,
) -> Result<(), String> {
    let attached = gateway_config
        .proxies
        .iter()
        .filter(|proxy| plugin_config_effectively_applies_to_proxy(pc, proxy, gateway_config));
    let mut attached_count = 0usize;
    let mut unsupported = Vec::new();
    for proxy in attached {
        attached_count += 1;
        if !matches!(
            proxy.effective_scheme(),
            BackendScheme::Tcp | BackendScheme::Tcps
        ) {
            unsupported.push(format!("{:?} ({})", proxy.id, proxy.effective_scheme()));
        }
    }

    match pc.scope {
        PluginScope::Global if attached_count > 0 && unsupported.len() == attached_count => {
            Err(format!(
                "tcp_connection_throttle: global plugin config {:?} has no TCP/TCP+TLS proxy to protect; UDP/DTLS and HTTP-family proxies are unsupported",
                pc.id
            ))
        }
        PluginScope::Proxy | PluginScope::ProxyGroup if !unsupported.is_empty() => Err(format!(
            "tcp_connection_throttle: plugin config {:?} is attached to unsupported UDP/DTLS or HTTP-family proxy/proxies {}; only TCP/TCP+TLS is supported (use udp_rate_limiting for datagram/session admission)",
            pc.id,
            unsupported.join(", ")
        )),
        _ => Ok(()),
    }
}

/// `udp_rate_limiting` runs only as a UDP/DTLS datagram hook. A proxy or
/// proxy-group attachment that reaches a TCP or HTTP-family proxy would be
/// filtered out of every protocol view that proxy runs — protection that
/// looks configured but never enforces — so it fails visibly, the mirror of
/// [`validate_tcp_connection_throttle_attachment`]. A global policy keeps the
/// ordinary per-protocol filtering, so a mixed deployment applies it to its
/// UDP/DTLS listeners only.
fn validate_udp_rate_limiting_attachment(
    pc: &PluginConfig,
    gateway_config: &GatewayConfig,
) -> Result<(), String> {
    if !pc.enabled {
        return Ok(());
    }
    if pc.scope == PluginScope::Global {
        // Filter-only by design (a mixed deployment applies it to its UDP/DTLS
        // listeners), but a global policy with no UDP/DTLS proxy at all
        // enforces nothing; say so instead of loading silently.
        let mut attached = gateway_config
            .proxies
            .iter()
            .filter(|proxy| plugin_config_effectively_applies_to_proxy(pc, proxy, gateway_config));
        let mut any_attached = false;
        let covers_udp = attached.any(|proxy| {
            any_attached = true;
            matches!(
                proxy.effective_scheme(),
                BackendScheme::Udp | BackendScheme::Dtls
            )
        });
        if any_attached && !covers_udp {
            warn!(
                plugin = "udp_rate_limiting",
                plugin_config_id = ?pc.id,
                "Global udp_rate_limiting has no UDP/DTLS proxy to protect; it is inert until one is configured"
            );
        }
        return Ok(());
    }
    let unsupported: Vec<String> = gateway_config
        .proxies
        .iter()
        .filter(|proxy| scoped_plugin_config_applies_to_proxy(pc, proxy))
        .filter(|proxy| {
            !matches!(
                proxy.effective_scheme(),
                BackendScheme::Udp | BackendScheme::Dtls
            )
        })
        .map(|proxy| format!("{:?} ({})", proxy.id, proxy.effective_scheme()))
        .collect();
    if unsupported.is_empty() {
        return Ok(());
    }
    Err(format!(
        "udp_rate_limiting: plugin config {:?} is attached to unsupported TCP or HTTP-family proxy/proxies {}; only UDP/DTLS is supported (use tcp_connection_throttle for TCP connection admission or rate_limiting for HTTP-family requests)",
        pc.id,
        unsupported.join(", ")
    ))
}

type StreamProtectionAttachmentValidator = fn(&PluginConfig, &GatewayConfig) -> Result<(), String>;

/// The stream-only protections and their attachment rules.
/// [`validate_tcp_connection_throttle_attachments`] dispatches from this table,
/// and guarded admin writes skip loading the policy graph when the namespace
/// stores none of these plugins
/// (`policy_graph_scope::is_guarded_admission_policy`), so the two cannot
/// disagree about which plugins matter.
const STREAM_PROTECTION_ATTACHMENT_VALIDATORS: &[(&str, StreamProtectionAttachmentValidator)] = &[
    (
        "tcp_connection_throttle",
        validate_tcp_connection_throttle_attachment,
    ),
    ("udp_rate_limiting", validate_udp_rate_limiting_attachment),
];

/// Plugin names in [`STREAM_PROTECTION_ATTACHMENT_VALIDATORS`].
pub(crate) fn stream_protection_plugin_names() -> impl Iterator<Item = &'static str> {
    STREAM_PROTECTION_ATTACHMENT_VALIDATORS
        .iter()
        .map(|(name, _)| *name)
}

/// The attachment rule an enabled stream-only protection must satisfy; `None`
/// for a disabled config and for every other plugin.
fn stream_protection_attachment_validator(
    pc: &PluginConfig,
) -> Option<StreamProtectionAttachmentValidator> {
    STREAM_PROTECTION_ATTACHMENT_VALIDATORS
        .iter()
        .find(|(name, _)| pc.enabled && *name == pc.plugin_name)
        .map(|(_, validate)| *validate)
}

/// Whether [`validate_tcp_connection_throttle_attachments`] checks `pc`.
pub(crate) fn is_stream_protection_policy(pc: &PluginConfig) -> bool {
    stream_protection_attachment_validator(pc).is_some()
}

/// Validate protocol attachment semantics for every enabled stream-only
/// protection — `tcp_connection_throttle` and `udp_rate_limiting` — in a
/// complete candidate graph. Admin admission and config-source validation use
/// this before persistence/publication so unsupported protection is never
/// accepted only to be silently filtered from another protocol's plugin list.
pub(crate) fn validate_tcp_connection_throttle_attachments(
    gateway_config: &GatewayConfig,
) -> Result<(), Vec<String>> {
    let errors: Vec<String> = gateway_config
        .plugin_configs
        .iter()
        .filter_map(|pc| {
            let validate = stream_protection_attachment_validator(pc)?;
            validate(pc, gateway_config).err()
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Whether an effective plugin config can require the parsed WebSocket relay.
///
/// Built-ins answer from the config-independent
/// [`crate::plugins::BUILTIN_WEBSOCKET_FRAMING_PLUGINS`] declaration, except
/// `api_chargeback`, which needs the parsed relay only when it prices
/// bandwidth and answers from its parsed pricing without being constructed. An
/// out-of-tree plugin is constructed and asked through
/// [`Plugin::requires_websocket_framing`]. One that cannot be constructed needs
/// no relay when the cache omits it, and is reported as an error otherwise so
/// the caller fails closed.
fn plugin_config_may_require_websocket_framing(
    pc: &PluginConfig,
    http_client: &PluginHttpClient,
) -> Result<bool, String> {
    let name = pc.plugin_name.as_str();
    if crate::plugins::BUILTIN_WEBSOCKET_FRAMING_PLUGINS.contains(&name) {
        return Ok(true);
    }
    // The one built-in whose framing need depends on its config: a
    // bandwidth-priced `api_chargeback` bills WebSocket sessions from the
    // parsed relay's payload counters, which a compressed passthrough session
    // relayed as raw bytes would not provide.
    if name == "api_chargeback" {
        return crate::plugins::api_chargeback::config_requires_websocket_framing(&pc.config);
    }
    if crate::plugins::builtin_plugin_parity_meta(name).is_some() {
        return Ok(false);
    }
    match crate::plugins::create_plugin_with_http_client(name, &pc.config, http_client.clone()) {
        Ok(Some(plugin)) => Ok(plugin.requires_websocket_framing()),
        Ok(None) => Err(format!("unknown plugin {name:?}")),
        Err(_) if unconstructible_plugin_is_omitted(name) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Refuse `websocket_permessage_deflate: passthrough` on every proxy whose
/// effective plugin chain can require the parsed WebSocket relay.
///
/// A session that negotiates `permessage-deflate` carries RSV1-compressed
/// frames the gateway framer cannot decode, so the proxy relays it as raw
/// bytes and a plugin that inspects, counts, or bounds WebSocket messages
/// would silently see nothing. Every enabled plugin config that effectively
/// applies to the proxy counts — proxy-scoped, proxy-group, or an inherited
/// global — and an execution trigger does not exempt it. The runtime also
/// keeps stripping the offer whenever the live chain requires framing, so a
/// graph that bypassed this gate still fails closed to the default.
pub(crate) fn websocket_permessage_deflate_passthrough_errors(
    gateway_config: &GatewayConfig,
    http_client: &PluginHttpClient,
) -> Vec<String> {
    let mut errors = Vec::new();
    for proxy in gateway_config
        .proxies
        .iter()
        .filter(|proxy| proxy.websocket_permessage_deflate.is_passthrough())
    {
        for pc in &gateway_config.plugin_configs {
            if !plugin_config_effectively_applies_to_proxy(pc, proxy, gateway_config) {
                continue;
            }
            match plugin_config_may_require_websocket_framing(pc, http_client) {
                Ok(false) => {}
                Ok(true) => errors.push(format!(
                    "proxy_id={:?}: `websocket_permessage_deflate: passthrough` cannot be \
                     combined with plugin {:?} (`id`={:?}): it requires the parsed WebSocket \
                     relay, and a negotiated permessage-deflate session is relayed as compressed \
                     raw bytes it could not inspect",
                    proxy.id, pc.plugin_name, pc.id
                )),
                Err(error) => errors.push(format!(
                    "proxy_id={:?}: `websocket_permessage_deflate: passthrough` requires every \
                     effective plugin to declare its WebSocket framing needs; plugin {:?} \
                     (`id`={:?}) could not be evaluated: {error}",
                    proxy.id, pc.plugin_name, pc.id
                )),
            }
        }
    }
    errors
}

fn create_tcp_connection_throttle_plugin(
    pc: &PluginConfig,
    gateway_config: &GatewayConfig,
    http_client: &PluginHttpClient,
    current: &TcpConnectionThrottleInstanceMap,
    staged: &mut TcpConnectionThrottleInstanceMap,
) -> Result<Option<Arc<dyn Plugin>>, String> {
    validate_tcp_connection_throttle_attachment(pc, gateway_config)?;
    let identity = tcp_connection_throttle_policy_id(pc);
    let existing_state = staged
        .get(&identity)
        .or_else(|| current.get(&identity))
        .map(|instance| Arc::clone(&instance.state));
    let plugin = match existing_state {
        Some(state) => TcpConnectionThrottle::with_shared_state(&pc.config, state)?,
        None => TcpConnectionThrottle::new_with_pool_shard_amount(
            &pc.config,
            http_client.pool_shard_amount(),
        )?,
    };
    staged.insert(
        identity,
        TcpConnectionThrottleInstance {
            state: plugin.shared_state(),
        },
    );
    Ok(Some(Arc::new(plugin)))
}

/// Construct one of the six local rate-limit plugins with enforcement state
/// bound to its stable policy identity.
///
/// Identity is `(namespace, plugin kind, plugin-config id)`, so the same bare
/// id in two namespaces, or two different limiter plugin kinds sharing one id,
/// never share a budget. Each plugin declares the config fields that change
/// what its retained counters mean; anything else — an unrelated plugin, a
/// reordering, a proxy-association edit, or a rebuilt HTTP client — inherits
/// the live state.
///
/// A candidate generation that fails to build simply drops its `Arc`; it never
/// mutates or steals the live generation's counters, so a rejected config
/// leaves the currently published cache enforcing exactly as before.
fn create_local_rate_limit_plugin(
    pc: &PluginConfig,
    http_client: &PluginHttpClient,
) -> Result<Option<Arc<dyn Plugin>>, String> {
    // The shared factory screens literal client endpoints before construction.
    // None of these six dial a configured endpoint directly today, but keeping
    // the screen on this path means a future field cannot quietly skip it.
    crate::plugins::screen_direct_client_endpoint_egress(
        &pc.plugin_name,
        &pc.config,
        http_client.backend_allow_ips(),
    )?;
    let config = &pc.config;
    let client = http_client.clone();
    let namespace = pc.namespace.as_str();
    let id = pc.id.as_str();
    let plugin: Arc<dyn Plugin> = match pc.plugin_name.as_str() {
        "rate_limiting" => Arc::new(
            crate::plugins::rate_limiting::RateLimiting::new_with_policy_identity(
                config, client, namespace, id,
            )?,
        ),
        "graphql" => Arc::new(
            crate::plugins::graphql::GraphqlPlugin::new_with_policy_identity(
                config, client, namespace, id,
            )?,
        ),
        "grpc_method_router" => Arc::new(
            crate::plugins::grpc_method_router::GrpcMethodRouter::new_with_policy_identity(
                config, client, namespace, id,
            )?,
        ),
        "ai_rate_limiter" => Arc::new(
            crate::plugins::ai_rate_limiter::AiRateLimiter::new_with_policy_identity(
                config, client, namespace, id,
            )?,
        ),
        "ws_rate_limiting" => Arc::new(
            crate::plugins::ws_rate_limiting::WsRateLimiting::new_with_policy_identity(
                config, client, namespace, id,
            )?,
        ),
        "udp_rate_limiting" => Arc::new(
            crate::plugins::udp_rate_limiting::UdpRateLimiting::new_with_policy_identity(
                config, client, namespace, id,
            )?,
        ),
        // Unreachable: the caller matches exactly the six names above. Return
        // the unknown-plugin signal rather than panicking on the config path.
        _ => return Ok(None),
    };
    Ok(Some(plugin))
}

/// Try to create a plugin and apply `priority_override` from the plugin config.
///
/// Enabled plugin configs are load-bearing configuration: unknown plugin names
/// and required-plugin validation failures reject the whole cache generation.
/// Optional plugins may be omitted only when their registration metadata allows
/// fail-open behavior.
#[allow(clippy::too_many_arguments)]
fn try_create_plugin(
    pc: &PluginConfig,
    gateway_config: &GatewayConfig,
    http_client: &PluginHttpClient,
    country_mmdb_load_session: &CountryMmdbLoadSession,
    current_adaptive_states: &AdaptiveConcurrencyInstanceMap,
    staged_adaptive_states: &mut AdaptiveConcurrencyInstanceMap,
    route_override_memo: &mut RouteOverrideFactsMemo<'_>,
    current_tcp_throttle_states: &TcpConnectionThrottleInstanceMap,
    staged_tcp_throttle_states: &mut TcpConnectionThrottleInstanceMap,
) -> Result<Option<Arc<dyn Plugin>>, String> {
    debug_assert!(
        std::ptr::eq(route_override_memo.config(), gateway_config),
        "a route-override memo must belong to the generation being built"
    );
    let created = if pc.plugin_name == "adaptive_concurrency" {
        create_adaptive_concurrency_plugin(
            pc,
            http_client,
            current_adaptive_states,
            staged_adaptive_states,
            route_override_memo,
        )
    } else if pc.plugin_name == "geo_restriction" {
        crate::plugins::geo_restriction::GeoRestriction::new_with_load_session(
            &pc.config,
            country_mmdb_load_session,
        )
        .map(|plugin| Some(Arc::new(plugin) as Arc<dyn Plugin>))
    } else if pc.plugin_name == "serverless_function" {
        crate::plugins::serverless_function::ServerlessFunction::new_with_instance_id(
            &pc.config,
            http_client.clone(),
            &pc.id,
        )
        .map(|plugin| Some(Arc::new(plugin) as Arc<dyn Plugin>))
    } else if matches!(
        pc.plugin_name.as_str(),
        "rate_limiting"
            | "graphql"
            | "grpc_method_router"
            | "udp_rate_limiting"
            | "ws_rate_limiting"
            | "ai_rate_limiter"
    ) {
        // Local rate-limit counters are owned by the stable policy identity
        // (`namespace` + plugin kind + plugin-config id), not by the instance
        // this cache generation happened to construct. Without this, a full
        // reload, a global plugin-config change or deletion anywhere in the
        // namespace, or a change to the owning proxy's associations handed
        // every caller a brand new empty budget with no log, metric, or
        // counter recording the reset — so a configured ceiling became
        // effectively unbounded for anyone able to churn configuration
        // (issue #4268).
        //
        // The same stable id remains the default Redis key partition, so
        // cross-gateway behavior is unchanged. A semantic policy change
        // (limit dimension, windows, maximums, algorithm parameters, sync
        // mode, Redis key prefix, or failure posture) isolates onto fresh
        // state instead of inheriting.
        create_local_rate_limit_plugin(pc, http_client)
    } else if pc.plugin_name == "request_deduplication" {
        // Share local idempotency state (active leases, retained completions,
        // execution barriers, and their accounting) across compatible reload
        // generations for the same plugin-config identity. Without this a
        // routine plugin-cache rebuild would hand a replacement instance an
        // empty map while the original request is still executing, and the
        // retry would re-run the side effect (GHSA-wmqm-6mxj-gm9p).
        //
        // The same stable id is still the Redis keyspace partition, so
        // cross-gateway behavior is unchanged.
        crate::plugins::request_deduplication::RequestDeduplication::new_with_policy_identity(
            &pc.config,
            http_client.clone(),
            &pc.namespace,
            &pc.id,
        )
        .map(|plugin| Some(Arc::new(plugin) as Arc<dyn Plugin>))
    } else if pc.plugin_name == "tcp_connection_throttle" {
        create_tcp_connection_throttle_plugin(
            pc,
            gateway_config,
            http_client,
            current_tcp_throttle_states,
            staged_tcp_throttle_states,
        )
    } else if pc.plugin_name == "load_testing" {
        // Share run-admission state across compatible reload generations for
        // the same plugin-config identity so a replacement instance cannot
        // start a second high-cost cohort while a prior detached run is active.
        crate::plugins::load_testing::LoadTesting::new_with_instance_id(
            &pc.config,
            http_client.clone(),
            &pc.namespace,
            &pc.id,
        )
        .map(|plugin| Some(Arc::new(plugin) as Arc<dyn Plugin>))
    } else {
        // Configured runtime construction always has a plugin-config resource
        // id. Pass it through so identity-aware plugins (and any future ones
        // that opt into the factory argument) cannot fall back to a
        // process-local standalone identity on this path. It must be the
        // configured resource id, not a process-local runtime instance id:
        // replicas of the same policy on separate data planes must keep
        // sharing one distributed keyspace (`request_mirror`,
        // `api_chargeback_sink`, `jwks_auth`, `hmac_auth`), `soap_ws_security`
        // keys its replay registry and Redis keyspace on it, and `waf` uses it
        // as the operator-facing anomaly-score identity (issue #3940).
        create_plugin_with_http_client_and_config_id(
            &pc.plugin_name,
            &pc.config,
            http_client.clone(),
            Some(&pc.id),
        )
    };

    finalize_created_plugin(pc, created)
}

/// SHA-256 policy digest of a UDP datagram-hook plugin set.
pub(crate) type UdpDatagramPolicyDigest = [u8; 32];

/// Live datagram-hook plugin instance (keyed by its `Arc` data pointer) →
/// digest of the plugin config it was built from.
type UdpDatagramPolicyRegistry =
    std::sync::RwLock<HashMap<usize, (std::sync::Weak<dyn Plugin>, UdpDatagramPolicyDigest)>>;

/// Process registry of datagram-hook instance policy digests, filled once per
/// constructed instance at the cache-construction funnel and read only while
/// a protocol entry is built. Entries are `Weak`, pruned on every insert, so
/// retention is bounded by the live plugin generations. Never touched on a
/// datagram path.
static UDP_DATAGRAM_POLICY_DIGESTS: std::sync::OnceLock<UdpDatagramPolicyRegistry> =
    std::sync::OnceLock::new();

fn plugin_instance_key(plugin: &Arc<dyn Plugin>) -> usize {
    Arc::as_ptr(plugin) as *const () as usize
}

/// Digest of everything in one plugin config that decides how its instance
/// treats datagrams: identity (namespace, id, kind), scope and target,
/// priority override, execution trigger, and the full config document.
/// Timestamps and labels are excluded, so a full reload that reconstructs an
/// unchanged config yields the same digest. `None` (fall back to instance
/// identity) only if a component cannot be serialized.
fn udp_datagram_plugin_config_digest(pc: &PluginConfig) -> Option<UdpDatagramPolicyDigest> {
    use crate::fips::approved::Sha256;

    let scope = serde_json::to_vec(&pc.scope).ok()?;
    let trigger = serde_json::to_vec(&pc.trigger).ok()?;
    let config = serde_json::to_vec(&pc.config).ok()?;
    let priority_override = pc.priority_override.map(u16::to_le_bytes);
    let mut hasher = Sha256::new();
    // Length-prefixed framing: no component can be re-read as part of another.
    let mut absorb = |label: &str, value: &[u8]| {
        hasher.update((label.len() as u64).to_le_bytes());
        hasher.update(label.as_bytes());
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value);
    };
    absorb("v", b"ferrum-edge/udp-datagram-plugin-policy/v1");
    absorb("namespace", pc.namespace.as_bytes());
    absorb("id", pc.id.as_bytes());
    absorb("plugin_name", pc.plugin_name.as_bytes());
    absorb("scope", &scope);
    absorb("proxy_id", pc.proxy_id.as_deref().unwrap_or("").as_bytes());
    absorb(
        "priority_override",
        priority_override
            .as_ref()
            .map_or(&[][..], |bytes| &bytes[..]),
    );
    absorb("trigger", &trigger);
    absorb("config", &config);
    Some(hasher.finalize())
}

fn register_udp_datagram_policy_digest(pc: &PluginConfig, plugin: &Arc<dyn Plugin>) {
    let Some(digest) = udp_datagram_plugin_config_digest(pc) else {
        return;
    };
    let registry = UDP_DATAGRAM_POLICY_DIGESTS.get_or_init(Default::default);
    let mut guard = registry
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.retain(|_, (weak, _)| weak.strong_count() > 0);
    guard.insert(
        plugin_instance_key(plugin),
        (Arc::downgrade(plugin), digest),
    );
}

fn registered_udp_datagram_policy_digest(
    plugin: &Arc<dyn Plugin>,
) -> Option<UdpDatagramPolicyDigest> {
    let registry = UDP_DATAGRAM_POLICY_DIGESTS.get()?;
    let guard = registry
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (weak, digest) = guard.get(&plugin_instance_key(plugin))?;
    let live = weak.upgrade()?;
    Arc::ptr_eq(&live, plugin).then_some(*digest)
}

/// Stable policy digest of the datagram-hook plugins in `plugins`, in chain
/// order (`udp_rate_limiting` and every other `requires_udp_datagram_hooks`
/// plugin; the rest are ignored because an established session never re-runs
/// them).
///
/// Each instance contributes the digest of the plugin config it was built
/// from, so a full rebuild that reconstructs semantically identical instances
/// (file-mode `SIGHUP`, a DP full snapshot, a DB-mode full reload) yields the
/// SAME digest and established UDP/DTLS sessions continue, while any change to
/// a datagram plugin's config, trigger, priority, presence, or order changes
/// it. An instance that was not built through the cache funnel contributes its
/// `Arc` identity instead, which is the conservative (session-ending) answer.
pub(crate) fn udp_datagram_policy_digest(plugins: &[Arc<dyn Plugin>]) -> UdpDatagramPolicyDigest {
    use crate::fips::approved::Sha256;

    let mut hasher = Sha256::new();
    hasher.update(b"ferrum-edge/udp-datagram-policy/v1");
    for plugin in plugins
        .iter()
        .filter(|plugin| plugin.requires_udp_datagram_hooks())
    {
        match registered_udp_datagram_policy_digest(plugin) {
            Some(digest) => {
                hasher.update(b"cfg");
                hasher.update(digest);
            }
            None => {
                hasher.update(b"ptr");
                hasher.update((plugin_instance_key(plugin) as u64).to_le_bytes());
            }
        }
    }
    hasher.finalize()
}

/// Whether the cache leaves out an instance of `plugin_name` that cannot be
/// constructed, instead of refusing the whole generation.
fn unconstructible_plugin_is_omitted(plugin_name: &str) -> bool {
    crate::plugins::plugin_failure_policy(plugin_name)
        == Some(PluginFailurePolicy::OptionalFailOpen)
}

/// Apply the shared post-construction contract to a plugin instance built for
/// `pc`: compile and admit an execution trigger, wrap a priority override, and
/// turn a construction failure into the configured failure-policy outcome.
///
/// Split out of [`try_create_plugin`] so a caller that must build one plugin
/// through a non-production constructor (candidate composition admission uses a
/// worker-free `oidc_relying_party`) still gets the identical trigger,
/// priority, and failure-policy handling instead of a second, drifting copy.
/// Cache identities are Debug-quoted and log copies are sanitized before
/// emission. Constructors remain responsible for safe value interpolation in
/// their own causes; keep their field/reason text in the returned diagnostic.
fn finalize_created_plugin(
    pc: &PluginConfig,
    created: Result<Option<Arc<dyn Plugin>>, String>,
) -> Result<Option<Arc<dyn Plugin>>, String> {
    match created {
        Ok(Some(plugin)) => {
            let trigger = match pc.trigger.as_ref() {
                Some(trigger) => {
                    let gate = PluginTriggerGate::compile(trigger, &pc.id).map_err(|error| {
                        let msg = format!(
                            "Plugin {:?} (plugin_config_id={:?}, scope={:?}, proxy_id={:?}) execution trigger is invalid: {}",
                            pc.plugin_name,
                            pc.id,
                            pc.scope,
                            pc.proxy_id.as_deref().unwrap_or("<none>"),
                            error
                        );
                        error!(
                            "Config rejected: {}",
                            crate::startup::sanitize_startup_cause(&msg, &[])
                        );
                        msg
                    })?;
                    if let Some(reason) = trigger_composition_error(plugin.as_ref(), &gate) {
                        let msg = format!(
                            "Plugin {:?} (plugin_config_id={:?}, scope={:?}, proxy_id={:?}) cannot carry an execution trigger: {}",
                            pc.plugin_name,
                            pc.id,
                            pc.scope,
                            pc.proxy_id.as_deref().unwrap_or("<none>"),
                            reason
                        );
                        error!(
                            "Config rejected: {}",
                            crate::startup::sanitize_startup_cause(&msg, &[])
                        );
                        return Err(msg);
                    }
                    Some(gate)
                }
                None => None,
            };
            let plugin: Arc<dyn Plugin> = if pc.priority_override.is_some() || trigger.is_some() {
                let priority = pc.priority_override.unwrap_or_else(|| plugin.priority());
                Arc::new(PluginInstanceWrapper {
                    inner: plugin,
                    priority,
                    trigger,
                })
            } else {
                plugin
            };
            if plugin.requires_udp_datagram_hooks() {
                register_udp_datagram_policy_digest(pc, &plugin);
            }
            Ok(Some(plugin))
        }
        Ok(None) => {
            if crate::plugins::removed_plugin_registration(&pc.plugin_name).is_some() {
                let msg = format!(
                    "Removed security plugin {:?} (plugin_config_id={:?}) is not supported; migrate to a supported auth plugin before startup/reload",
                    pc.plugin_name, pc.id
                );
                error!(
                    "FATAL: {}",
                    crate::startup::sanitize_startup_cause(&msg, &[])
                );
                Err(msg)
            } else {
                let msg = format!(
                    "Unknown enabled plugin {:?} (plugin_config_id={:?}, scope={:?}, proxy_id={:?})",
                    pc.plugin_name,
                    pc.id,
                    pc.scope,
                    pc.proxy_id.as_deref().unwrap_or("<none>")
                );
                error!(
                    "Config rejected: {}",
                    crate::startup::sanitize_startup_cause(&msg, &[])
                );
                Err(msg)
            }
        }
        Err(e) => {
            let msg = format!(
                "Plugin {:?} (plugin_config_id={:?}, scope={:?}, proxy_id={:?}) config validation failed: {}",
                pc.plugin_name,
                pc.id,
                pc.scope,
                pc.proxy_id.as_deref().unwrap_or("<none>"),
                e
            );
            if unconstructible_plugin_is_omitted(&pc.plugin_name) {
                warn!(
                    "Optional plugin omitted after validation failure: {}",
                    crate::startup::sanitize_startup_cause(&msg, &[])
                );
                Ok(None)
            } else {
                error!(
                    "Config rejected: {}",
                    crate::startup::sanitize_startup_cause(&msg, &[])
                );
                Err(msg)
            }
        }
    }
}

/// A list of plugins shared across requests via Arc.
type PluginList = Arc<Vec<Arc<dyn Plugin>>>;
/// Map from namespace-qualified proxy key (`namespace|id`) to its pre-resolved
/// plugin list.
type ProxyPluginMap = HashMap<String, PluginList>;
/// Map from namespace-qualified proxy key to whether any plugin requires
/// response body buffering.
type BufferingMap = HashMap<String, bool>;
/// Map from namespace-qualified proxy key to whether any plugin may require
/// request body buffering for at least some requests.
type RequestBufferingMap = HashMap<String, bool>;
/// Map from namespace-qualified proxy key to whether any plugin requires parsed
/// WebSocket framing.
type WsFrameMap = HashMap<String, bool>;
/// Map from namespace-qualified proxy key to whether authentication rejects on
/// that proxy should use the OpenAI nested error envelope.
type OpenAiAuthErrorEnvelopeMap = HashMap<String, bool>;
/// Map from the namespace-qualified proxy_group plugin config identity
/// (`(namespace, plugin_config_id)`) to its shared plugin instance. Keying on a
/// bare config id would share one stateful group instance between two tenants
/// that happen to reuse the same plugin config id.
type ProxyGroupInstanceMap = HashMap<NamespacedResourceId, ProxyGroupPluginInstance>;
/// Cold-build index of `Proxy`-scoped plugin configs, keyed by the borrowed
/// `(namespace, proxy_id)` pair the owning proxy resolves with.
type ProxyScopedConfigIndex<'a> = HashMap<(&'a str, &'a str), Vec<&'a PluginConfig>>;
/// Cold-build index of `ProxyGroup`-scoped plugin configs, keyed by the
/// `(namespace, plugin_config_id)` identity a proxy association resolves with.
type ProxyGroupConfigIndex<'a> = HashMap<NamespacedResourceId, &'a PluginConfig>;
type SecurityCompositionPluginMap<'a> =
    HashMap<(&'a str, &'a str), (&'a PluginConfig, Arc<dyn Plugin>)>;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct CountryMmdbPluginId {
    namespace: String,
    plugin_config_id: String,
}

type CountryMmdbPluginInstanceMap = HashMap<CountryMmdbPluginId, Arc<dyn Plugin>>;

/// Collect the live generation's validated MMDB snapshots, keyed by the
/// `db_path` each was loaded from, so a DP node-local refresh can fall back on
/// a last-known-good snapshot for a path that is temporarily unreadable on this
/// node.
///
/// Keying on the path — not on the plugin id — is what keeps retention safe:
/// the replacement instance is still constructed from the *incoming* config, so
/// a concurrent change to `allow_countries`, `deny_countries`, `inject_headers`,
/// or `on_lookup_failure` takes effect normally, and a config that repoints
/// `db_path` finds no retained entry and falls back as documented. Instances
/// sharing a path already share one snapshot, so collisions are identical.
fn retained_country_mmdb_snapshots(
    current: &PluginCacheInner,
) -> HashMap<std::path::PathBuf, Arc<CountryMmdbSnapshot>> {
    current
        .country_mmdb_instances
        .values()
        .filter_map(|plugin| plugin.country_mmdb_retained_load())
        .map(|(db_path, snapshot)| (std::path::PathBuf::from(db_path.trim()), snapshot))
        .collect()
}

fn proxy_runtime_key(proxy: &crate::config::types::Proxy) -> String {
    namespaced_runtime_key(&proxy.namespace, &proxy.id)
}

fn proxy_namespaced_id(proxy: &crate::config::types::Proxy) -> NamespacedResourceId {
    NamespacedResourceId::new(proxy.namespace.as_str(), proxy.id.as_str())
}

fn country_mmdb_plugin_id(plugin_config: &PluginConfig) -> CountryMmdbPluginId {
    CountryMmdbPluginId {
        namespace: plugin_config.namespace.clone(),
        plugin_config_id: plugin_config.id.clone(),
    }
}

fn country_mmdb_plugin_is_active(config: &GatewayConfig, plugin_config: &PluginConfig) -> bool {
    if !plugin_config.enabled || plugin_config.plugin_name != "geo_restriction" {
        return false;
    }
    match &plugin_config.scope {
        PluginScope::Global => true,
        // Scoped configs only ever attach to proxies in their own namespace, so
        // a bare id match in another tenant must not mark this config active.
        PluginScope::Proxy => plugin_config.proxy_id.as_ref().is_some_and(|proxy_id| {
            config.proxies.iter().any(|proxy| {
                proxy.namespace == plugin_config.namespace
                    && &proxy.id == proxy_id
                    && proxy
                        .plugins
                        .iter()
                        .any(|association| association.plugin_config_id == plugin_config.id)
            })
        }),
        PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
            proxy.namespace == plugin_config.namespace
                && proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == plugin_config.id)
        }),
    }
}

/// Whether an incremental cache stage would construct at least one active geo
/// plugin and therefore needs an off-thread MMDB validation handoff first.
fn country_mmdb_preload_required_for_scope(
    config: &GatewayConfig,
    proxy_ids_to_rebuild: &HashSet<NamespacedResourceId>,
    rebuild_globals: bool,
) -> bool {
    config.plugin_configs.iter().any(|plugin_config| {
        country_mmdb_plugin_is_active(config, plugin_config)
            && country_mmdb_plugin_is_in_rebuild_scope(
                config,
                plugin_config,
                proxy_ids_to_rebuild,
                rebuild_globals,
            )
    })
}

fn body_validator_descriptor_is_active(
    config: &GatewayConfig,
    plugin_config: &PluginConfig,
) -> bool {
    if !plugin_config.enabled
        || plugin_config.plugin_name != "body_validator"
        || plugin_config
            .config
            .get("protobuf_descriptor_path")
            .and_then(serde_json::Value::as_str)
            .is_none()
    {
        return false;
    }
    match &plugin_config.scope {
        PluginScope::Global => true,
        // Same-namespace attachment only; a colliding bare proxy/config id in
        // another tenant must not keep this descriptor alive.
        PluginScope::Proxy => plugin_config.proxy_id.as_ref().is_some_and(|proxy_id| {
            config.proxies.iter().any(|proxy| {
                proxy.namespace == plugin_config.namespace
                    && &proxy.id == proxy_id
                    && proxy
                        .plugins
                        .iter()
                        .any(|association| association.plugin_config_id == plugin_config.id)
            })
        }),
        PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
            proxy.namespace == plugin_config.namespace
                && proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == plugin_config.id)
        }),
    }
}

fn body_validator_descriptor_preload_required_for_scope(
    config: &GatewayConfig,
    proxy_ids_to_rebuild: &HashSet<NamespacedResourceId>,
    rebuild_globals: bool,
) -> bool {
    config.plugin_configs.iter().any(|plugin_config| {
        body_validator_descriptor_is_active(config, plugin_config)
            && match &plugin_config.scope {
                PluginScope::Global => rebuild_globals,
                PluginScope::Proxy => plugin_config.proxy_id.as_ref().is_some_and(|proxy_id| {
                    proxy_ids_to_rebuild.contains(&NamespacedResourceId::new(
                        plugin_config.namespace.as_str(),
                        proxy_id.as_str(),
                    ))
                }),
                PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
                    proxy.namespace == plugin_config.namespace
                        && proxy_ids_to_rebuild.contains(&proxy_namespaced_id(proxy))
                        && proxy
                            .plugins
                            .iter()
                            .any(|association| association.plugin_config_id == plugin_config.id)
                }),
            }
    })
}

fn ai_response_guard_descriptor_is_active(
    config: &GatewayConfig,
    plugin_config: &PluginConfig,
) -> bool {
    if !plugin_config.enabled
        || plugin_config.plugin_name != "ai_response_guard"
        || plugin_config
            .config
            .get("grpc")
            .and_then(|grpc| grpc.get("descriptor_path"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .is_none()
    {
        return false;
    }
    match &plugin_config.scope {
        PluginScope::Global => true,
        PluginScope::Proxy => plugin_config.proxy_id.as_ref().is_some_and(|proxy_id| {
            config.proxies.iter().any(|proxy| {
                proxy.namespace == plugin_config.namespace
                    && &proxy.id == proxy_id
                    && proxy
                        .plugins
                        .iter()
                        .any(|association| association.plugin_config_id == plugin_config.id)
            })
        }),
        PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
            proxy.namespace == plugin_config.namespace
                && proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == plugin_config.id)
        }),
    }
}

fn ai_response_guard_descriptor_preload_required_for_scope(
    config: &GatewayConfig,
    proxy_ids_to_rebuild: &HashSet<NamespacedResourceId>,
    rebuild_globals: bool,
) -> bool {
    config.plugin_configs.iter().any(|plugin_config| {
        ai_response_guard_descriptor_is_active(config, plugin_config)
            && match &plugin_config.scope {
                PluginScope::Global => rebuild_globals,
                PluginScope::Proxy => plugin_config.proxy_id.as_ref().is_some_and(|proxy_id| {
                    proxy_ids_to_rebuild.contains(&NamespacedResourceId::new(
                        plugin_config.namespace.as_str(),
                        proxy_id.as_str(),
                    ))
                }),
                PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
                    proxy.namespace == plugin_config.namespace
                        && proxy_ids_to_rebuild.contains(&proxy_namespaced_id(proxy))
                        && proxy
                            .plugins
                            .iter()
                            .any(|association| association.plugin_config_id == plugin_config.id)
                }),
            }
    })
}

fn ai_transcript_audit_descriptor_is_active(
    config: &GatewayConfig,
    plugin_config: &PluginConfig,
) -> bool {
    if !plugin_config.enabled
        || plugin_config.plugin_name != "ai_transcript_audit"
        || plugin_config
            .config
            .get("grpc")
            .and_then(|grpc| grpc.get("descriptor_path"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .is_none()
    {
        return false;
    }
    match &plugin_config.scope {
        PluginScope::Global => true,
        PluginScope::Proxy => plugin_config.proxy_id.as_ref().is_some_and(|proxy_id| {
            config.proxies.iter().any(|proxy| {
                proxy.namespace == plugin_config.namespace
                    && &proxy.id == proxy_id
                    && proxy
                        .plugins
                        .iter()
                        .any(|association| association.plugin_config_id == plugin_config.id)
            })
        }),
        PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
            proxy.namespace == plugin_config.namespace
                && proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == plugin_config.id)
        }),
    }
}

fn ai_transcript_audit_descriptor_preload_required_for_scope(
    config: &GatewayConfig,
    proxy_ids_to_rebuild: &HashSet<NamespacedResourceId>,
    rebuild_globals: bool,
) -> bool {
    config.plugin_configs.iter().any(|plugin_config| {
        ai_transcript_audit_descriptor_is_active(config, plugin_config)
            && match &plugin_config.scope {
                PluginScope::Global => rebuild_globals,
                PluginScope::Proxy => plugin_config.proxy_id.as_ref().is_some_and(|proxy_id| {
                    proxy_ids_to_rebuild.contains(&NamespacedResourceId::new(
                        plugin_config.namespace.as_str(),
                        proxy_id.as_str(),
                    ))
                }),
                PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
                    proxy.namespace == plugin_config.namespace
                        && proxy_ids_to_rebuild.contains(&proxy_namespaced_id(proxy))
                        && proxy
                            .plugins
                            .iter()
                            .any(|association| association.plugin_config_id == plugin_config.id)
                }),
            }
    })
}

/// Whether `plugin_config` is an active plugin of any kind that
/// [`PluginFilePreloadScope`] reports.
fn plugin_file_dependency_is_active(config: &GatewayConfig, plugin_config: &PluginConfig) -> bool {
    country_mmdb_plugin_is_active(config, plugin_config)
        || body_validator_descriptor_is_active(config, plugin_config)
        || ai_response_guard_descriptor_is_active(config, plugin_config)
        || ai_transcript_audit_descriptor_is_active(config, plugin_config)
}

/// The plugin kinds with node-local files that one incremental cache build
/// reconstructs. See [`PluginCache::plugin_file_preload_scope`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PluginFilePreloadScope {
    /// An active geo plugin (country MMDB).
    pub(crate) country_mmdb: bool,
    /// An active `body_validator` with a `protobuf_descriptor_path`.
    pub(crate) body_validator_descriptor: bool,
    /// An active `ai_response_guard` with a `grpc.descriptor_path`.
    pub(crate) ai_response_guard_descriptor: bool,
    /// An active `ai_transcript_audit` with a `grpc.descriptor_path`.
    pub(crate) ai_transcript_audit_descriptor: bool,
}

impl PluginFilePreloadScope {
    /// Whether any file must be validated before the build.
    pub(crate) fn required(self) -> bool {
        self.country_mmdb
            || self.body_validator_descriptor
            || self.ai_response_guard_descriptor
            || self.ai_transcript_audit_descriptor
    }
}

fn country_mmdb_plugin_is_in_rebuild_scope(
    config: &GatewayConfig,
    plugin_config: &PluginConfig,
    proxy_ids_to_rebuild: &HashSet<NamespacedResourceId>,
    rebuild_globals: bool,
) -> bool {
    match &plugin_config.scope {
        PluginScope::Global => rebuild_globals,
        PluginScope::Proxy => plugin_config.proxy_id.as_ref().is_some_and(|proxy_id| {
            proxy_ids_to_rebuild.contains(&NamespacedResourceId::new(
                plugin_config.namespace.as_str(),
                proxy_id.as_str(),
            ))
        }),
        PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
            proxy.namespace == plugin_config.namespace
                && proxy_ids_to_rebuild.contains(&proxy_namespaced_id(proxy))
                && proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == plugin_config.id)
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn try_create_plugin_for_cache(
    plugin_config: &PluginConfig,
    gateway_config: &GatewayConfig,
    http_client: &PluginHttpClient,
    country_mmdb_load_session: &CountryMmdbLoadSession,
    forced_country_mmdb_instances: Option<&CountryMmdbPluginInstanceMap>,
    country_mmdb_instances: &mut CountryMmdbPluginInstanceMap,
    current_adaptive_states: &AdaptiveConcurrencyInstanceMap,
    staged_adaptive_states: &mut AdaptiveConcurrencyInstanceMap,
    route_override_memo: &mut RouteOverrideFactsMemo<'_>,
    current_tcp_throttle_states: &TcpConnectionThrottleInstanceMap,
    staged_tcp_throttle_states: &mut TcpConnectionThrottleInstanceMap,
) -> Result<Option<Arc<dyn Plugin>>, String> {
    let country_mmdb_id = (plugin_config.plugin_name == "geo_restriction")
        .then(|| country_mmdb_plugin_id(plugin_config));
    let plugin = if let Some(forced) = forced_country_mmdb_instances
        && let Some(country_mmdb_id) = &country_mmdb_id
        && let Some(plugin) = forced.get(country_mmdb_id)
    {
        Some(Arc::clone(plugin))
    } else {
        try_create_plugin(
            plugin_config,
            gateway_config,
            http_client,
            country_mmdb_load_session,
            current_adaptive_states,
            staged_adaptive_states,
            route_override_memo,
            current_tcp_throttle_states,
            staged_tcp_throttle_states,
        )?
    };
    if let (Some(country_mmdb_id), Some(plugin)) = (country_mmdb_id, &plugin) {
        country_mmdb_instances.insert(country_mmdb_id, Arc::clone(plugin));
    }
    Ok(plugin)
}

fn replace_country_mmdb_instances(
    plugins: &PluginList,
    replacements: &HashMap<usize, Arc<dyn Plugin>>,
) -> (PluginList, bool) {
    let mut changed = false;
    let plugins = plugins
        .iter()
        .map(|plugin| {
            let pointer = Arc::as_ptr(plugin) as *const () as usize;
            if let Some(replacement) = replacements.get(&pointer) {
                changed = true;
                Arc::clone(replacement)
            } else {
                Arc::clone(plugin)
            }
        })
        .collect();
    (Arc::new(plugins), changed)
}

fn country_mmdb_snapshot_bytes(
    proxy_plugins: &ProxyPluginMap,
    global_plugins: &[Arc<dyn Plugin>],
) -> Result<u64, String> {
    let mut snapshots = HashSet::new();
    let mut bytes = 0u64;
    for plugin in global_plugins
        .iter()
        .chain(proxy_plugins.values().flat_map(|plugins| plugins.iter()))
    {
        let Some(snapshot) = plugin.country_mmdb_snapshot() else {
            continue;
        };
        let pointer = snapshot as *const _ as usize;
        if !snapshots.insert(pointer) {
            continue;
        }
        bytes = bytes.checked_add(snapshot.size_bytes()).ok_or_else(|| {
            "MaxMind database resulting-generation snapshot size overflow".to_string()
        })?;
        if bytes > MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES {
            return Err(format!(
                "MaxMind database aggregate snapshot budget exceeded: the resulting plugin-cache generation retains {bytes} bytes across distinct snapshots; maximum aggregate size is {MAX_COUNTRY_MMDB_AGGREGATE_SIZE_BYTES} bytes"
            ));
        }
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct AdaptiveConcurrencyPolicyId {
    namespace: String,
    plugin_config_id: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct AdaptiveConcurrencyRouteKey {
    scope: String,
    host: Option<String>,
    port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq)]
struct AdaptiveConcurrencyRouteOverride {
    /// Namespace-qualified proxy runtime key (`namespace|id`), not a bare id:
    /// two tenants may reuse the same proxy id under one global policy.
    proxy_key: String,
    plugin_name: String,
    effective_priority: u16,
    /// The execution trigger decides which requests the route plugin rewrites
    /// at all, so editing it can move traffic between destinations that are
    /// all already route keys.
    trigger: Option<crate::config::plugin_trigger::PluginTrigger>,
    /// Shared across every protected proxy the config attaches to: it is
    /// resolved once per pass by [`RouteOverrideFactsMemo`].
    destination_fingerprint: Arc<serde_json::Value>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct AdaptiveConcurrencyUpstreamRoute {
    scope: String,
    namespace: String,
    upstream_id: String,
    subset: Option<String>,
    backend_port: u16,
    port_override_keys: Vec<u16>,
    resolved_port_override_keys: Vec<u16>,
}

#[derive(Clone, Debug, PartialEq)]
struct AdaptiveConcurrencyRouteDefinition {
    /// Namespace-qualified proxy runtime keys (`namespace|id`).
    protected_proxy_keys: Vec<String>,
    keys: Vec<AdaptiveConcurrencyRouteKey>,
    overrides: Vec<AdaptiveConcurrencyRouteOverride>,
    upstream_routes: Vec<AdaptiveConcurrencyUpstreamRoute>,
}

#[derive(Clone)]
struct AdaptiveConcurrencyInstance {
    limiter: Arc<AdaptiveConcurrencyLimiter>,
    config: Arc<AdaptiveConcurrencyConfig>,
    config_value: serde_json::Value,
    scope: PluginScope,
    proxy_id: Option<String>,
    route_definition: AdaptiveConcurrencyRouteDefinition,
    generation: u64,
    reset_tracking_space: bool,
}

type AdaptiveConcurrencyInstanceMap =
    HashMap<AdaptiveConcurrencyPolicyId, AdaptiveConcurrencyInstance>;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct TcpConnectionThrottlePolicyId {
    namespace: String,
    plugin_config_id: String,
}

#[derive(Clone)]
struct TcpConnectionThrottleInstance {
    state: Arc<TcpConnectionThrottleState>,
}

type TcpConnectionThrottleInstanceMap =
    HashMap<TcpConnectionThrottlePolicyId, TcpConnectionThrottleInstance>;

fn tcp_connection_throttle_policy_id(pc: &PluginConfig) -> TcpConnectionThrottlePolicyId {
    TcpConnectionThrottlePolicyId {
        namespace: pc.namespace.clone(),
        plugin_config_id: pc.id.clone(),
    }
}

fn adaptive_concurrency_policy_id(pc: &PluginConfig) -> AdaptiveConcurrencyPolicyId {
    AdaptiveConcurrencyPolicyId {
        namespace: pc.namespace.clone(),
        plugin_config_id: pc.id.clone(),
    }
}

fn adaptive_definition_matches(
    state: &AdaptiveConcurrencyInstance,
    pc: &PluginConfig,
    route_definition: &AdaptiveConcurrencyRouteDefinition,
) -> bool {
    state.config_value == pc.config
        && state.scope == pc.scope
        && state.proxy_id == pc.proxy_id
        && state.route_definition.eq(route_definition)
}

/// Whether a namespace-scoped (`Proxy`/`ProxyGroup`) plugin config attaches to
/// `proxy`. Attachment identity is `(namespace, id)`: the plugin cache only ever
/// resolves a proxy's association list against configs in the proxy's own
/// namespace, so two tenants reusing the same bare proxy id or the same bare
/// plugin config id must never see each other's configs here.
fn scoped_plugin_config_applies_to_proxy(
    pc: &PluginConfig,
    proxy: &crate::config::types::Proxy,
) -> bool {
    if pc.namespace != proxy.namespace {
        return false;
    }
    match &pc.scope {
        PluginScope::Global => false,
        PluginScope::Proxy => {
            pc.proxy_id.as_deref() == Some(proxy.id.as_str())
                && proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == pc.id)
        }
        PluginScope::ProxyGroup => proxy
            .plugins
            .iter()
            .any(|association| association.plugin_config_id == pc.id),
    }
}

pub(crate) fn plugin_config_effectively_applies_to_proxy(
    pc: &PluginConfig,
    proxy: &crate::config::types::Proxy,
    config: &GatewayConfig,
) -> bool {
    if !pc.enabled {
        return false;
    }
    match &pc.scope {
        PluginScope::Global => !config.plugin_configs.iter().any(|candidate| {
            candidate.enabled
                && candidate.plugin_name == pc.plugin_name
                && scoped_plugin_config_applies_to_proxy(candidate, proxy)
        }),
        PluginScope::Proxy | PluginScope::ProxyGroup => {
            scoped_plugin_config_applies_to_proxy(pc, proxy)
        }
    }
}

fn tcp_connection_throttle_policy_is_active(pc: &PluginConfig, config: &GatewayConfig) -> bool {
    match pc.scope {
        PluginScope::Global => true,
        PluginScope::Proxy | PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
            proxy.namespace == pc.namespace && scoped_plugin_config_applies_to_proxy(pc, proxy)
        }),
    }
}

fn retained_tcp_connection_throttle_states(
    current: &TcpConnectionThrottleInstanceMap,
    config: &GatewayConfig,
) -> TcpConnectionThrottleInstanceMap {
    let mut retained = HashMap::new();
    for pc in &config.plugin_configs {
        if !pc.enabled
            || pc.plugin_name != "tcp_connection_throttle"
            || !tcp_connection_throttle_policy_is_active(pc, config)
        {
            continue;
        }
        let identity = tcp_connection_throttle_policy_id(pc);
        if let Some(existing) = current.get(&identity) {
            retained.insert(identity, existing.clone());
        }
    }
    retained
}

fn target_matches_subset(
    upstream: &crate::config::types::Upstream,
    target: &crate::config::types::UpstreamTarget,
    subset_name: Option<&str>,
) -> bool {
    let Some(subset_name) = subset_name else {
        return true;
    };
    upstream
        .subsets
        .as_ref()
        .and_then(|subsets| subsets.iter().find(|subset| subset.name == subset_name))
        .is_some_and(|subset| {
            subset
                .labels
                .iter()
                .all(|(key, value)| target.tags.get(key) == Some(value))
        })
}

#[allow(clippy::too_many_arguments)]
fn push_upstream_route(
    keys: &mut Vec<AdaptiveConcurrencyRouteKey>,
    upstream_routes: &mut Vec<AdaptiveConcurrencyUpstreamRoute>,
    scope: String,
    namespace: &str,
    upstream_id: &str,
    subset: Option<&str>,
    backend_port: u16,
    upstream: Option<&crate::config::types::Upstream>,
) {
    let port_override_keys = upstream
        .map(adaptive_concurrency_port_override_keys)
        .unwrap_or_default();
    let resolved_port_override_keys = upstream
        .map(adaptive_concurrency_resolved_port_override_keys)
        .unwrap_or_default();
    let port_scope = upstream.and_then(|upstream| {
        adaptive_concurrency_upstream_port_scope(
            backend_port,
            &port_override_keys,
            &resolved_port_override_keys,
            &upstream.targets,
        )
    });
    upstream_routes.push(AdaptiveConcurrencyUpstreamRoute {
        scope: scope.clone(),
        namespace: namespace.to_string(),
        upstream_id: upstream_id.to_string(),
        subset: subset.map(ToOwned::to_owned),
        backend_port,
        port_override_keys,
        resolved_port_override_keys,
    });
    let key_count = keys.len();
    if let Some(upstream) = upstream {
        keys.extend(
            upstream
                .targets
                .iter()
                .filter(|target| target_matches_subset(upstream, target, subset))
                .filter(|target| {
                    port_scope.is_none_or(|port| target.dispatch_policy_port() == port)
                })
                .map(|target| AdaptiveConcurrencyRouteKey {
                    scope: scope.clone(),
                    host: Some(target.host.clone()),
                    port: Some(target.port),
                }),
        );
    }
    if keys.len() == key_count {
        // Preserve the route source while service discovery has no effective
        // target for this upstream/subset.
        keys.push(AdaptiveConcurrencyRouteKey {
            scope,
            host: None,
            port: None,
        });
    }
}

fn adaptive_concurrency_port_override_keys(upstream: &crate::config::types::Upstream) -> Vec<u16> {
    let mut keys = upstream.port_overrides.keys().copied().collect::<Vec<_>>();
    keys.sort_unstable();
    keys
}

fn adaptive_concurrency_resolved_port_override_keys(
    upstream: &crate::config::types::Upstream,
) -> Vec<u16> {
    let mut keys = upstream
        .port_overrides
        .iter()
        .filter_map(|(port, value)| {
            crate::config::types::ResolvedPortOverride::from_upstream_override(value).map(|_| *port)
        })
        .collect::<Vec<_>>();
    keys.sort_unstable();
    keys.dedup();
    keys
}

fn adaptive_concurrency_upstream_port_scope(
    backend_port: u16,
    port_override_keys: &[u16],
    resolved_port_override_keys: &[u16],
    targets: &[crate::config::types::UpstreamTarget],
) -> Option<u16> {
    if port_override_keys.is_empty() || targets.is_empty() {
        return None;
    }

    let mut full_coverage_port = None;
    let mut full_coverage_count = 0usize;
    for port in port_override_keys {
        if targets
            .iter()
            .all(|target| target.dispatch_policy_port() == *port)
        {
            full_coverage_count += 1;
            full_coverage_port = Some(*port);
        }
    }
    let dispatch_port = if full_coverage_count == 1 {
        full_coverage_port.unwrap_or(backend_port)
    } else {
        backend_port
    };
    (resolved_port_override_keys
        .binary_search(&dispatch_port)
        .is_ok()
        && targets
            .iter()
            .any(|target| target.dispatch_policy_port() == dispatch_port))
    .then_some(dispatch_port)
}

fn push_direct_route_key(
    keys: &mut Vec<AdaptiveConcurrencyRouteKey>,
    key_by: AdaptiveConcurrencyKeyBy,
    proxy: &crate::config::types::Proxy,
    host: &str,
    port: u16,
) {
    keys.push(AdaptiveConcurrencyRouteKey {
        scope: adaptive_concurrency_scope(key_by, proxy, None),
        host: Some(normalize_adaptive_concurrency_direct_host(host)),
        port: Some(port),
    });
}

fn normalize_adaptive_concurrency_direct_host(host: &str) -> String {
    // GatewayConfig::normalize_fields delegates configured destinations to
    // Proxy::normalize_fields and Upstream::normalize_fields. Route overrides
    // bypass those host fields, so mirror their lowercase contract here.
    host.trim().to_ascii_lowercase()
}

fn route_override_priority(pc: &PluginConfig) -> u16 {
    pc.priority_override
        .unwrap_or(match pc.plugin_name.as_str() {
            "ai_federation" => crate::plugins::priority::AI_FEDERATION,
            "ai_stream_router" => crate::plugins::priority::AI_STREAM_ROUTER,
            "mcp_gateway" => crate::plugins::priority::MCP_GATEWAY,
            "mesh_route_dispatch" => crate::plugins::priority::MESH_ROUTE_DISPATCH,
            _ => crate::plugins::priority::DEFAULT,
        })
}

/// Whether this plugin config can rewrite proxy dispatch through
/// `route_override_*`.
///
/// `ai_federation` does so only on its streaming path (issue #3298); with
/// `streaming` disabled it makes its own plugin-client call outside proxy
/// dispatch, so it contributes no route destination. This is a scan predicate
/// evaluated for every config against every protected proxy, so it checks
/// `streaming.enabled` alone and never resolves the provider plan: the plan
/// is built once per pass, only for configs that also attach to a protected
/// proxy (issue #7018).
fn plugin_config_writes_route_overrides(pc: &PluginConfig) -> bool {
    match pc.plugin_name.as_str() {
        "ai_stream_router" | "mcp_gateway" | "mesh_route_dispatch" => true,
        "ai_federation" => crate::plugins::ai_federation::streaming_enabled(&pc.config),
        _ => false,
    }
}

/// The proxy-independent part of one route-override config's contribution to
/// an `adaptive_concurrency` route definition.
struct RouteOverrideFacts {
    destination_fingerprint: Arc<serde_json::Value>,
    /// `ai_federation` streaming destinations `(dial host, port)` in dispatch
    /// order. Empty for every other route-override plugin, whose destinations
    /// depend on the proxy (upstream subsets, backend ports) and are collected
    /// per proxy.
    federation_destinations: Vec<(String, u16)>,
}

/// Memoizes [`RouteOverrideFacts`] for one candidate generation, keyed by the
/// config's index in `GatewayConfig::plugin_configs`.
///
/// A config attached to many protected proxies, or shared by many adaptive
/// policies, is otherwise resolved once per proxy and per policy, and for
/// `ai_federation` that means a provider loop, a sort, and one URL parse per
/// provider for the fingerprint and again for the destinations (issue #7018).
/// One memo is owned by each cache build (full, incremental, or composition
/// candidate) and threaded through the retain, rebuild-scope, and plugin
/// creation passes, so every adaptive policy in that build shares it. Facts
/// are resolved lazily, only when an adaptive policy's route definition asks
/// for them.
///
/// The memo borrows the one `GatewayConfig` whose indexes it is keyed by, and
/// route definitions read that config from the memo, so it can never serve
/// facts for a different generation.
struct RouteOverrideFactsMemo<'cfg> {
    config: &'cfg GatewayConfig,
    by_config_index: HashMap<usize, RouteOverrideFacts>,
    upstreams: Option<Arc<UpstreamIndex<'cfg>>>,
}

/// One config's upstreams by `(namespace, id)`.
type UpstreamIndex<'cfg> = HashMap<(&'cfg str, &'cfg str), &'cfg crate::config::types::Upstream>;

impl<'cfg> RouteOverrideFactsMemo<'cfg> {
    fn new(config: &'cfg GatewayConfig) -> Self {
        Self {
            config,
            by_config_index: HashMap::new(),
            upstreams: None,
        }
    }

    fn config(&self) -> &'cfg GatewayConfig {
        self.config
    }

    /// The config's upstream index, built on first use. The first of several
    /// upstreams with one identity wins, as in a front-to-back search.
    fn upstreams(&mut self) -> Arc<UpstreamIndex<'cfg>> {
        let config = self.config;
        Arc::clone(self.upstreams.get_or_insert_with(|| {
            let mut index = UpstreamIndex::with_capacity(config.upstreams.len());
            for upstream in &config.upstreams {
                index
                    .entry((upstream.namespace.as_str(), upstream.id.as_str()))
                    .or_insert(upstream);
            }
            Arc::new(index)
        }))
    }

    /// Facts for `pc`, which must be `self.config().plugin_configs[config_index]`.
    fn facts(&mut self, config_index: usize, pc: &PluginConfig) -> &RouteOverrideFacts {
        debug_assert!(
            self.config
                .plugin_configs
                .get(config_index)
                .is_some_and(|indexed| std::ptr::eq(indexed, pc)),
            "route-override facts must be keyed by the memo's own config"
        );
        self.by_config_index
            .entry(config_index)
            .or_insert_with(|| route_override_facts(pc))
    }
}

thread_local! {
    /// `ai_federation` route plans resolved on this thread, so a test can prove
    /// a build resolves each config's plan once (issue #7018). Thread-local so
    /// a parallel cache build on another test thread cannot perturb the count.
    static AI_FEDERATION_ROUTE_PLAN_RESOLUTIONS: Cell<u64> = const { Cell::new(0) };

    /// Adaptive-concurrency route definitions computed on this thread, so a
    /// test can prove the file-preload prechecks share one expansion and skip
    /// it when nothing needs a file (issue #8268).
    static ADAPTIVE_ROUTE_DEFINITION_COMPUTATIONS: Cell<u64> = const { Cell::new(0) };
}

/// Number of adaptive-concurrency route definitions computed on the calling
/// thread since it started.
#[doc(hidden)]
pub fn adaptive_route_definition_computations_for_test() -> u64 {
    ADAPTIVE_ROUTE_DEFINITION_COMPUTATIONS.with(Cell::get)
}

/// Number of `ai_federation` streaming route plans resolved on the calling
/// thread since it started.
#[doc(hidden)]
pub fn ai_federation_route_plan_resolutions_for_test() -> u64 {
    AI_FEDERATION_ROUTE_PLAN_RESOLUTIONS.with(Cell::get)
}

fn route_override_facts(pc: &PluginConfig) -> RouteOverrideFacts {
    if pc.plugin_name != "ai_federation" {
        return RouteOverrideFacts {
            destination_fingerprint: Arc::new(route_override_destination_fingerprint(pc)),
            federation_destinations: Vec::new(),
        };
    }
    AI_FEDERATION_ROUTE_PLAN_RESOLUTIONS.with(|count| count.set(count.get().saturating_add(1)));
    // One plan serves both the fingerprint and the destinations.
    let plan = crate::plugins::ai_federation::stream_route_plan(&pc.config);
    let federation_destinations: Vec<(String, u16)> = plan
        .iter()
        .flat_map(|plan| plan.providers.iter())
        .filter_map(|provider| provider.destination.as_ref())
        .map(|destination| (destination.host.clone(), destination.port))
        .collect();
    let destination_fingerprint = plan
        .and_then(|plan| serde_json::to_value(plan).ok())
        .unwrap_or_else(|| serde_json::json!({"streaming": false}));
    RouteOverrideFacts {
        destination_fingerprint: Arc::new(destination_fingerprint),
        federation_destinations,
    }
}

/// The route-override configs effective on `proxy`, in execution order, each
/// paired with its index in `config.plugin_configs` (the
/// [`RouteOverrideFactsMemo`] key).
fn effective_route_override_configs_for_proxy<'a>(
    proxy: &crate::config::types::Proxy,
    config: &'a GatewayConfig,
) -> Vec<(usize, &'a PluginConfig)> {
    let mut route_configs = Vec::new();

    // Match PluginCache construction order before its stable
    // `(priority, name)` sort: globals, then proxy-scoped configs, then
    // proxy-group configs, each class in ascending plugin-config id. Only the
    // few matching route-override configs are ordered, never the whole set.
    let by_canonical_id = |(_, left): &(usize, &PluginConfig),
                           (_, right): &(usize, &PluginConfig)| {
        left.id
            .cmp(&right.id)
            .then_with(|| left.namespace.cmp(&right.namespace))
    };
    let mut globals: Vec<(usize, &PluginConfig)> = config
        .plugin_configs
        .iter()
        .enumerate()
        .filter(|(_, pc)| {
            pc.scope == PluginScope::Global
                && plugin_config_writes_route_overrides(pc)
                && plugin_config_effectively_applies_to_proxy(pc, proxy, config)
        })
        .collect();
    globals.sort_by(by_canonical_id);
    route_configs.extend(globals);
    let mut scoped: Vec<(usize, &PluginConfig)> = config
        .plugin_configs
        .iter()
        .enumerate()
        .filter(|(_, pc)| {
            pc.scope == PluginScope::Proxy
                && plugin_config_writes_route_overrides(pc)
                && plugin_config_effectively_applies_to_proxy(pc, proxy, config)
        })
        .collect();
    scoped.sort_by(by_canonical_id);
    route_configs.extend(scoped);
    for association in proxy_plugin_associations_in_canonical_order(proxy) {
        if let Some(entry) = config.plugin_configs.iter().enumerate().find(|(_, pc)| {
            pc.id == association.plugin_config_id
                && pc.namespace == proxy.namespace
                && pc.scope == PluginScope::ProxyGroup
                && plugin_config_writes_route_overrides(pc)
                && plugin_config_effectively_applies_to_proxy(pc, proxy, config)
        }) {
            route_configs.push(entry);
        }
    }
    route_configs.sort_by(|(_, left), (_, right)| {
        route_override_priority(left)
            .cmp(&route_override_priority(right))
            .then_with(|| left.plugin_name.cmp(&right.plugin_name))
    });
    route_configs
}

fn url_destination_fingerprint(url: &str) -> serde_json::Value {
    let parse_source = url.replace("{model}", "__FERRUM_MODEL__");
    if let Ok(parsed) = url::Url::parse(&parse_source)
        && let (Some(host), Some(port)) = (parsed.host_str(), parsed.port_or_known_default())
    {
        return serde_json::json!({
            "host": host.to_ascii_lowercase(),
            "port": port
        });
    }
    // Invalid route configs fail their own constructor validation. Retaining
    // the raw value here keeps staged fingerprinting deterministic until that
    // validation rejects the generation.
    serde_json::Value::String(url.to_string())
}

/// Fingerprint of a non-`ai_federation` route-override config. `ai_federation`
/// is fingerprinted by [`route_override_facts`], which builds its plan once
/// for both the fingerprint and the destinations.
fn route_override_destination_fingerprint(pc: &PluginConfig) -> serde_json::Value {
    match pc.plugin_name.as_str() {
        "mesh_route_dispatch" => {
            let normalized_config =
                crate::plugins::mesh_route_dispatch::MeshRouteDispatchConfig::from_value_normalized(
                    &pc.config,
                )
                .ok()
                .and_then(|config| serde_json::to_value(config).ok());
            let fingerprint_config = normalized_config.as_ref().unwrap_or(&pc.config);
            let rules = fingerprint_config
                .get("rules")
                .and_then(serde_json::Value::as_array)
                .map(|rules| {
                    rules
                        .iter()
                        .map(|rule| {
                            let redirects = rule
                                .get("redirect")
                                .is_some_and(|redirect| !redirect.is_null());
                            let destination = if redirects {
                                None
                            } else {
                                rule.get("destination")
                                    .and_then(serde_json::Value::as_object)
                            };
                            let upstream_id = destination
                                .and_then(|value| value.get("upstream_id"))
                                .cloned();
                            let backend_host = destination
                                .and_then(|value| value.get("backend_host"))
                                .map(|value| {
                                    value.as_str().map_or_else(
                                        || value.clone(),
                                        |host| {
                                            serde_json::Value::String(
                                                normalize_adaptive_concurrency_direct_host(host),
                                            )
                                        },
                                    )
                                });
                            let backend_port = destination
                                .and_then(|value| value.get("backend_port"))
                                .cloned();
                            let backend_tls = destination
                                .and_then(|value| value.get("backend_tls"))
                                .cloned();
                            let requires_node_waypoint_authz = destination
                                .and_then(|value| value.get("requires_node_waypoint_authz"))
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            serde_json::json!({
                                "match": rule
                                    .get("match")
                                    .cloned()
                                    .unwrap_or_else(|| serde_json::json!({})),
                                "destination": {
                                    "upstream_id": upstream_id,
                                    "backend_host": backend_host,
                                    "backend_port": backend_port,
                                    "backend_tls": backend_tls,
                                    "requires_node_waypoint_authz": requires_node_waypoint_authz
                                },
                                // Redirect presence suppresses backend dispatch; its
                                // response-only fields do not affect limiter keys.
                                "redirects": redirects
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let mut fingerprint = serde_json::json!({
                "reject_unmatched": fingerprint_config
                    .get("reject_unmatched")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                "rules": rules
            });
            // Weighted-split legs (issue #7387) are route-override
            // destinations too.
            if let Some(splits) = fingerprint_config.get("weighted_splits") {
                fingerprint["weighted_splits"] = splits.clone();
            }
            fingerprint
        }
        "ai_stream_router" => {
            let enabled = pc
                .config
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            if !enabled {
                return serde_json::json!({"enabled": false});
            }
            let mut providers = pc
                .config
                .get("providers")
                .and_then(serde_json::Value::as_array)
                .map(|providers| {
                    providers
                        .iter()
                        .enumerate()
                        .map(|(index, provider)| {
                            let priority = provider
                                .get("priority")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or((index as u64).saturating_add(1));
                            serde_json::json!({
                                "priority": priority,
                                "model_patterns": provider
                                    .get("model_patterns")
                                    .cloned()
                                    .unwrap_or_else(|| serde_json::json!([])),
                                "destination": provider
                                    .get("endpoint")
                                    .and_then(serde_json::Value::as_str)
                                    .map(url_destination_fingerprint)
                                    .unwrap_or(serde_json::Value::Null)
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            providers.sort_by_key(|provider| {
                provider
                    .get("priority")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(u64::MAX)
            });
            serde_json::json!({
                "enabled": true,
                "fail_on_missing_model": pc
                    .config
                    .get("fail_on_missing_model")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true),
                "fail_on_no_matching_provider": pc
                    .config
                    .get("fail_on_no_matching_provider")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true),
                "providers": providers
            })
        }
        "mcp_gateway" => {
            let enabled = pc
                .config
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            if !enabled {
                return serde_json::json!({"enabled": false});
            }
            let mut servers = pc
                .config
                .get("servers")
                .and_then(serde_json::Value::as_object)
                .map(|servers| {
                    servers
                        .iter()
                        .map(|(server_id, server)| {
                            let enabled = server
                                .get("enabled")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(true);
                            if !enabled {
                                return serde_json::json!({
                                    "server_id": server_id,
                                    "enabled": false
                                });
                            }
                            serde_json::json!({
                                "server_id": server_id,
                                "namespace": server.get("namespace").cloned(),
                                "enabled": true,
                                "expose_tools": server
                                    .get("expose_tools")
                                    .and_then(serde_json::Value::as_bool)
                                    .unwrap_or(true),
                                "expose_resources": server
                                    .get("expose_resources")
                                    .and_then(serde_json::Value::as_bool)
                                    .unwrap_or(false),
                                "expose_prompts": server
                                    .get("expose_prompts")
                                    .and_then(serde_json::Value::as_bool)
                                    .unwrap_or(false),
                                "destination": server
                                    .get("upstream_url")
                                    .and_then(serde_json::Value::as_str)
                                    .map(url_destination_fingerprint)
                                    .unwrap_or(serde_json::Value::Null)
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            servers.sort_by(|left, right| {
                left.get("server_id")
                    .and_then(serde_json::Value::as_str)
                    .cmp(&right.get("server_id").and_then(serde_json::Value::as_str))
            });
            serde_json::json!({
                "enabled": true,
                "mode": pc.config.get("mode").cloned(),
                "endpoint_path": pc
                    .config
                    .get("endpoint")
                    .and_then(|value| value.get("path"))
                    .cloned(),
                "namespace_separator": pc
                    .config
                    .get("discovery")
                    .and_then(|value| value.get("namespace_separator"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("."),
                "passthrough_unknown_methods": pc
                    .config
                    .get("capabilities")
                    .and_then(|value| value.get("passthrough_unknown_methods"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                "servers": servers
            })
        }
        _ => serde_json::Value::Null,
    }
}

fn collect_route_override_destinations(
    route_pc: &PluginConfig,
    facts: &RouteOverrideFacts,
    proxy: &crate::config::types::Proxy,
    key_by: AdaptiveConcurrencyKeyBy,
    upstreams: &UpstreamIndex<'_>,
    keys: &mut Vec<AdaptiveConcurrencyRouteKey>,
    upstream_routes: &mut Vec<AdaptiveConcurrencyUpstreamRoute>,
) {
    match route_pc.plugin_name.as_str() {
        "ai_federation" => {
            for (host, port) in &facts.federation_destinations {
                push_direct_route_key(keys, key_by, proxy, host, *port);
            }
        }
        "mesh_route_dispatch" => {
            // `rules` is optional when `weighted_splits` is set (issue
            // #7387): never return before the legs below are walked.
            for destination in route_pc
                .config
                .get("rules")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter(|rule| rule.get("redirect").is_none_or(serde_json::Value::is_null))
                .filter_map(|rule| {
                    rule.get("destination")
                        .and_then(serde_json::Value::as_object)
                })
            {
                if let Some(upstream_id) = destination
                    .get("upstream_id")
                    .and_then(serde_json::Value::as_str)
                {
                    let subset = if proxy.upstream_id.as_deref() == Some(upstream_id) {
                        proxy.upstream_subset.as_deref()
                    } else {
                        None
                    };
                    let upstream = upstreams
                        .get(&(proxy.namespace.as_str(), upstream_id))
                        .copied();
                    push_upstream_route(
                        keys,
                        upstream_routes,
                        adaptive_concurrency_scope(key_by, proxy, Some(upstream_id)),
                        &proxy.namespace,
                        upstream_id,
                        subset,
                        proxy.backend_port,
                        upstream,
                    );
                } else if let (Some(host), Some(port)) = (
                    destination
                        .get("backend_host")
                        .and_then(serde_json::Value::as_str),
                    destination
                        .get("backend_port")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|port| u16::try_from(port).ok()),
                ) {
                    push_direct_route_key(keys, key_by, proxy, host, port);
                }
            }
            // Weighted-split legs (issue #7387) are dispatched through their
            // own upstreams exactly like a rule's `upstream_id`.
            for leg_id in route_pc
                .config
                .get("weighted_splits")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|split| split.get("legs").and_then(serde_json::Value::as_array))
                .flatten()
                .filter_map(|leg| leg.get("upstream_id").and_then(serde_json::Value::as_str))
            {
                let upstream = upstreams.get(&(proxy.namespace.as_str(), leg_id)).copied();
                push_upstream_route(
                    keys,
                    upstream_routes,
                    adaptive_concurrency_scope(key_by, proxy, Some(leg_id)),
                    &proxy.namespace,
                    leg_id,
                    None,
                    proxy.backend_port,
                    upstream,
                );
            }
        }
        "ai_stream_router" => {
            if route_pc
                .config
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                == Some(false)
            {
                return;
            }
            if let Some(providers) = route_pc
                .config
                .get("providers")
                .and_then(serde_json::Value::as_array)
            {
                for endpoint in providers.iter().filter_map(|provider| {
                    provider.get("endpoint").and_then(serde_json::Value::as_str)
                }) {
                    let parse_source = endpoint.replace("{model}", "__FERRUM_MODEL__");
                    if let Ok(parsed) = url::Url::parse(&parse_source)
                        && let (Some(host), Some(port)) =
                            (parsed.host_str(), parsed.port_or_known_default())
                    {
                        push_direct_route_key(keys, key_by, proxy, host, port);
                    }
                }
            }
        }
        "mcp_gateway" => {
            if route_pc
                .config
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                == Some(false)
            {
                return;
            }
            if let Some(servers) = route_pc
                .config
                .get("servers")
                .and_then(serde_json::Value::as_object)
            {
                for upstream_url in servers
                    .values()
                    .filter(|server| {
                        server
                            .get("enabled")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(true)
                    })
                    .filter_map(|server| {
                        server
                            .get("upstream_url")
                            .and_then(serde_json::Value::as_str)
                    })
                {
                    if let Ok(parsed) = url::Url::parse(upstream_url)
                        && let (Some(host), Some(port)) =
                            (parsed.host_str(), parsed.port_or_known_default())
                    {
                        push_direct_route_key(keys, key_by, proxy, host, port);
                    }
                }
            }
        }
        _ => {}
    }
}

/// The route definition of adaptive policy `pc` in the generation the memo
/// was created for; the config is read from the memo so the two cannot drift.
fn adaptive_concurrency_route_definition(
    pc: &PluginConfig,
    key_by: AdaptiveConcurrencyKeyBy,
    route_override_memo: &mut RouteOverrideFactsMemo<'_>,
) -> AdaptiveConcurrencyRouteDefinition {
    ADAPTIVE_ROUTE_DEFINITION_COMPUTATIONS.with(|count| count.set(count.get().saturating_add(1)));
    let config = route_override_memo.config();
    let upstreams = route_override_memo.upstreams();
    let mut protected_proxy_keys = Vec::new();
    let mut keys = Vec::new();
    let mut overrides = Vec::new();
    let mut upstream_routes = Vec::new();
    for proxy in &config.proxies {
        if !plugin_config_effectively_applies_to_proxy(pc, proxy, config) {
            continue;
        }
        protected_proxy_keys.push(proxy_runtime_key(proxy));

        for (config_index, route_pc) in effective_route_override_configs_for_proxy(proxy, config) {
            let facts = route_override_memo.facts(config_index, route_pc);
            collect_route_override_destinations(
                route_pc,
                facts,
                proxy,
                key_by,
                &upstreams,
                &mut keys,
                &mut upstream_routes,
            );
            overrides.push(AdaptiveConcurrencyRouteOverride {
                proxy_key: proxy_runtime_key(proxy),
                plugin_name: route_pc.plugin_name.clone(),
                effective_priority: route_override_priority(route_pc),
                trigger: route_pc.trigger.clone(),
                destination_fingerprint: Arc::clone(&facts.destination_fingerprint),
            });
        }

        if let Some(upstream_id) = proxy.upstream_id.as_deref() {
            let upstream = upstreams
                .get(&(proxy.namespace.as_str(), upstream_id))
                .copied();
            push_upstream_route(
                &mut keys,
                &mut upstream_routes,
                adaptive_concurrency_scope(key_by, proxy, Some(upstream_id)),
                &proxy.namespace,
                upstream_id,
                proxy.upstream_subset.as_deref(),
                proxy.backend_port,
                upstream,
            );
        } else {
            push_direct_route_key(
                &mut keys,
                key_by,
                proxy,
                &proxy.backend_host,
                proxy.backend_port,
            );
        }
    }
    keys.sort_unstable();
    keys.dedup();
    // Proxy ordering in GatewayConfig is not execution ordering. Stable-sort
    // only by proxy ID so the effective route-plugin order within each proxy
    // remains visible to compatibility checks.
    overrides.sort_by(|left, right| left.proxy_key.cmp(&right.proxy_key));
    protected_proxy_keys.sort_unstable();
    protected_proxy_keys.dedup();
    upstream_routes.sort_unstable();
    upstream_routes.dedup();
    AdaptiveConcurrencyRouteDefinition {
        protected_proxy_keys,
        keys,
        overrides,
        upstream_routes,
    }
}

fn adaptive_concurrency_effective_lb_keys(
    route_definition: &AdaptiveConcurrencyRouteDefinition,
    load_balancer: &crate::load_balancer::LoadBalancerCacheInner,
) -> Vec<AdaptiveConcurrencyRouteKey> {
    let mut keys = Vec::new();
    for route in &route_definition.upstream_routes {
        let key_count = keys.len();
        if let Some(upstream) = load_balancer.upstreams().get(&namespaced_runtime_key(
            &route.namespace,
            &route.upstream_id,
        )) {
            let port_scope = adaptive_concurrency_upstream_port_scope(
                route.backend_port,
                &route.port_override_keys,
                &route.resolved_port_override_keys,
                &upstream.targets,
            );
            keys.extend(
                upstream
                    .targets
                    .iter()
                    .filter(|target| {
                        target_matches_subset(upstream, target, route.subset.as_deref())
                    })
                    .filter(|target| {
                        port_scope.is_none_or(|port| target.dispatch_policy_port() == port)
                    })
                    .map(|target| AdaptiveConcurrencyRouteKey {
                        scope: route.scope.clone(),
                        host: Some(target.host.clone()),
                        port: Some(target.port),
                    }),
            );
        }
        if keys.len() == key_count {
            keys.push(AdaptiveConcurrencyRouteKey {
                scope: route.scope.clone(),
                host: None,
                port: None,
            });
        }
    }
    keys.sort_unstable();
    keys.dedup();
    keys
}

fn adaptive_concurrency_has_zero_target_sentinel(keys: &[AdaptiveConcurrencyRouteKey]) -> bool {
    keys.iter()
        .any(|key| key.host.is_none() && key.port.is_none())
}

/// Existing target keys keep their counters during strict scale-out. Any
/// retirement/replacement requires an independent tracking space, as do
/// expansions involving the zero-target sentinel because it identifies a route
/// source rather than a concrete limiter key and can collide across sources
/// sharing one scope.
fn adaptive_concurrency_key_space_requires_reset(
    current: &[AdaptiveConcurrencyRouteKey],
    replacement: &[AdaptiveConcurrencyRouteKey],
) -> bool {
    if current == replacement {
        return false;
    }
    if adaptive_concurrency_has_zero_target_sentinel(current)
        || adaptive_concurrency_has_zero_target_sentinel(replacement)
    {
        return true;
    }
    !current
        .iter()
        .all(|key| replacement.binary_search(key).is_ok())
}

fn adaptive_concurrency_route_definition_requires_reset(
    current: &AdaptiveConcurrencyRouteDefinition,
    replacement: &AdaptiveConcurrencyRouteDefinition,
) -> bool {
    if current == replacement {
        return false;
    }
    let existing_proxy_scopes_preserved = current.protected_proxy_keys.iter().all(|proxy_key| {
        replacement
            .protected_proxy_keys
            .binary_search(proxy_key)
            .is_ok()
    });
    let existing_override_semantics_preserved =
        current.protected_proxy_keys.iter().all(|proxy_key| {
            current
                .overrides
                .iter()
                .filter(|route| route.proxy_key.as_str() == proxy_key.as_str())
                .eq(replacement
                    .overrides
                    .iter()
                    .filter(|route| route.proxy_key.as_str() == proxy_key.as_str()))
        });
    if !existing_proxy_scopes_preserved
        || !existing_override_semantics_preserved
        || adaptive_concurrency_has_zero_target_sentinel(&current.keys)
        || adaptive_concurrency_has_zero_target_sentinel(&replacement.keys)
        || !current
            .upstream_routes
            .iter()
            .all(|route| replacement.upstream_routes.binary_search(route).is_ok())
    {
        return true;
    }
    adaptive_concurrency_key_space_requires_reset(&current.keys, &replacement.keys)
}

fn adaptive_concurrency_lb_key_space_changed(
    instance: &AdaptiveConcurrencyInstance,
    current: &crate::load_balancer::LoadBalancerCacheInner,
    replacement: &crate::load_balancer::LoadBalancerCacheInner,
) -> bool {
    let current_keys = adaptive_concurrency_effective_lb_keys(&instance.route_definition, current);
    let replacement_keys =
        adaptive_concurrency_effective_lb_keys(&instance.route_definition, replacement);
    adaptive_concurrency_key_space_requires_reset(&current_keys, &replacement_keys)
}

fn retained_adaptive_concurrency_states(
    current: &AdaptiveConcurrencyInstanceMap,
    route_override_memo: &mut RouteOverrideFactsMemo<'_>,
) -> AdaptiveConcurrencyInstanceMap {
    let config = route_override_memo.config();
    let mut retained = HashMap::new();
    for pc in &config.plugin_configs {
        if !pc.enabled
            || pc.plugin_name != "adaptive_concurrency"
            || !adaptive_concurrency_policy_is_active(pc, config)
        {
            continue;
        }
        let identity = adaptive_concurrency_policy_id(pc);
        if let Some(existing) = current.get(&identity) {
            let route_definition = adaptive_concurrency_route_definition(
                pc,
                existing.config.key_by,
                route_override_memo,
            );
            if adaptive_definition_matches(existing, pc, &route_definition) {
                retained.insert(identity, existing.clone());
            }
        }
    }
    retained
}

fn adaptive_concurrency_policy_is_active(pc: &PluginConfig, config: &GatewayConfig) -> bool {
    match &pc.scope {
        PluginScope::Global => true,
        // `(namespace, id)` attachment identity — a colliding bare proxy or
        // plugin config id in another tenant never keeps this policy alive.
        PluginScope::Proxy => pc.proxy_id.as_deref().is_some_and(|proxy_id| {
            config.proxies.iter().any(|proxy| {
                proxy.namespace == pc.namespace
                    && proxy.id == proxy_id
                    && proxy
                        .plugins
                        .iter()
                        .any(|association| association.plugin_config_id == pc.id)
            })
        }),
        PluginScope::ProxyGroup => config.proxies.iter().any(|proxy| {
            proxy.namespace == pc.namespace
                && proxy
                    .plugins
                    .iter()
                    .any(|association| association.plugin_config_id == pc.id)
        }),
    }
}

fn include_adaptive_concurrency_route_rebuilds(
    current: &AdaptiveConcurrencyInstanceMap,
    route_override_memo: &mut RouteOverrideFactsMemo<'_>,
    proxy_ids_to_rebuild: &mut HashSet<NamespacedResourceId>,
    rebuild_adaptive_globals: &mut bool,
) {
    let config = route_override_memo.config();
    for (identity, existing) in current {
        let Some(pc) = config.plugin_configs.iter().find(|pc| {
            pc.enabled
                && pc.plugin_name == "adaptive_concurrency"
                && pc.namespace == identity.namespace
                && pc.id == identity.plugin_config_id
        }) else {
            continue;
        };
        let route_definition =
            adaptive_concurrency_route_definition(pc, existing.config.key_by, route_override_memo);
        if route_definition == existing.route_definition {
            continue;
        }

        match &pc.scope {
            PluginScope::Global => {
                *rebuild_adaptive_globals = true;
                proxy_ids_to_rebuild.extend(config.proxies.iter().map(proxy_namespaced_id));
            }
            PluginScope::Proxy => {
                if let Some(proxy_id) = pc.proxy_id.as_ref() {
                    proxy_ids_to_rebuild.insert(NamespacedResourceId::new(
                        pc.namespace.as_str(),
                        proxy_id.as_str(),
                    ));
                }
            }
            PluginScope::ProxyGroup => {
                proxy_ids_to_rebuild.extend(
                    config
                        .proxies
                        .iter()
                        .filter(|proxy| {
                            proxy.namespace == pc.namespace
                                && proxy
                                    .plugins
                                    .iter()
                                    .any(|association| association.plugin_config_id == pc.id)
                        })
                        .map(proxy_namespaced_id),
                );
            }
        }
    }
}

fn create_adaptive_concurrency_plugin(
    pc: &PluginConfig,
    http_client: &PluginHttpClient,
    current: &AdaptiveConcurrencyInstanceMap,
    staged: &mut AdaptiveConcurrencyInstanceMap,
    route_override_memo: &mut RouteOverrideFactsMemo<'_>,
) -> Result<Option<Arc<dyn Plugin>>, String> {
    let identity = adaptive_concurrency_policy_id(pc);
    let parsed = Arc::new(crate::plugins::adaptive_concurrency::parse_config_value(
        &pc.config,
    )?);
    let route_definition =
        adaptive_concurrency_route_definition(pc, parsed.key_by, route_override_memo);
    if let Some(existing) = staged.get(&identity) {
        if !adaptive_definition_matches(existing, pc, &route_definition) {
            return Err(format!(
                "adaptive_concurrency: plugin config identity (namespace={:?}, plugin_config_id={:?}) resolves to conflicting policy definitions",
                pc.namespace, pc.id
            ));
        }
        return Ok(Some(Arc::new(
            crate::plugins::adaptive_concurrency::AdaptiveConcurrency::with_shared_limiter(
                Arc::clone(&existing.config),
                Arc::clone(&existing.limiter),
                existing.generation,
            ),
        )));
    }

    let (limiter, generation, reset_tracking_space) = if let Some(existing) = current.get(&identity)
    {
        let generation = existing.generation.checked_add(1).ok_or_else(|| {
            format!(
                "adaptive_concurrency: plugin config (namespace={:?}, plugin_config_id={:?}) exhausted its reload generation counter",
                pc.namespace, pc.id
            )
        })?;
        let structural_change = existing.config.key_by != parsed.key_by
            || parsed.max_tracked_keys < existing.config.max_tracked_keys
            || existing.scope != pc.scope
            || existing.proxy_id != pc.proxy_id
            || adaptive_concurrency_route_definition_requires_reset(
                &existing.route_definition,
                &route_definition,
            );
        // Keep the generation lifecycle shared so pinned retired cache views
        // are rejected after a structural cutover. The limiter rotates its
        // target-tracking space at commit, allowing permits from the detached
        // space to finish without blocking or training the replacement.
        (Arc::clone(&existing.limiter), generation, structural_change)
    } else {
        (
            Arc::new(AdaptiveConcurrencyLimiter::new(
                http_client.pool_shard_amount(),
            )),
            1,
            false,
        )
    };

    let plugin = crate::plugins::adaptive_concurrency::AdaptiveConcurrency::with_shared_limiter(
        Arc::clone(&parsed),
        Arc::clone(&limiter),
        generation,
    );
    staged.insert(
        identity,
        AdaptiveConcurrencyInstance {
            limiter,
            config: parsed,
            config_value: pc.config.clone(),
            scope: pc.scope.clone(),
            proxy_id: pc.proxy_id.clone(),
            route_definition,
            generation,
            reset_tracking_space,
        },
    );
    Ok(Some(Arc::new(plugin)))
}

#[derive(Clone)]
struct ProxyGroupPluginInstance {
    plugin: Arc<dyn Plugin>,
    config: PluginConfig,
    /// Raw named-schema definition the instance's `schema_ref` resolved to
    /// when it was constructed (`None` when the config carries no
    /// `schema_ref`, or the name was unresolved). Loggers compile `schema_ref`
    /// once at construction, so the referenced definition is part of what the
    /// shared instance IS: an incremental rebuild must not retain a group
    /// instance whose own row is unchanged when the definition it resolved has
    /// since changed.
    schema_ref_definition: Option<Arc<serde_json::Value>>,
}

impl ProxyGroupPluginInstance {
    /// Record a freshly constructed group instance together with the
    /// named-schema definition its `schema_ref` resolves to right now. Called
    /// on the same thread, inside the same reload bracket, as the
    /// construction itself, so the captured definition is the one the
    /// constructor compiled.
    fn new(plugin: Arc<dyn Plugin>, config: PluginConfig) -> Self {
        let schema_ref_definition = proxy_group_schema_ref_definition(&config);
        Self {
            plugin,
            config,
            schema_ref_definition,
        }
    }
}

/// The raw named-schema definition a plugin config's `schema_ref` resolves to
/// in the registry view of the calling thread (the open reload staging map on
/// the reload thread, the live map elsewhere).
fn proxy_group_schema_ref_definition(config: &PluginConfig) -> Option<Arc<serde_json::Value>> {
    let name = config.config.get("schema_ref")?.as_str()?;
    crate::plugins::utils::log_schema::registry::lookup_named_raw(name)
}

/// Built-in plugin types whose constructed instance can participate in a
/// security or cross-plugin composition invariant. Keep this list aligned with
/// the relevant `Plugin` capabilities (`modifies_request_headers()`,
/// `modifies_request_query()`, `modifies_request_body()`,
/// `egresses_request_body_before_finalization()`, `requires_prior_request_deduplication()`,
/// and `correlation_id_header_name()`). Registered custom plugins are also
/// constructed because their capability is defined by their implementation
/// rather than a core allowlist.
///
/// Built-ins that only need `enforces_finalized_request_policy()` for the
/// early-egress composition gate are *not* listed here: they live in
/// [`FINALIZED_REQUEST_POLICY_COMPOSITION_SPECS`] and are admitted through a
/// pure capability view so candidate writes do not compile expensive rule sets
/// merely to learn static protocol/capability metadata. Plugins that both
/// enforce finalized request policy *and* participate in another composition
/// invariant (body/header mutation, auth sole-gate, etc.) remain here and are
/// fully constructed.
const SECURITY_COMPOSITION_PLUGIN_NAMES: &[&str] = &[
    "a2a_gateway",
    // A streaming-enabled `ai_federation` reports request header/body/destination
    // mutation and a backend-boundary header policy, so candidate admission must
    // construct it: otherwise the documented `request_deduplication` /
    // `response_caching` / `hmac_auth` refusals would only appear at runtime cache
    // construction, letting an admin write persist a config that then rejects
    // every subsequent reload. Construction is pure config parsing.
    "ai_federation",
    "ai_prompt_compressor",
    "ai_prompt_shield",
    "ai_rate_limiter",
    "ai_request_guard",
    "ai_stream_router",
    "ai_transcript_audit",
    "compression",
    "correlation_id",
    "cors",
    "grpc_deadline",
    "grpc_web",
    "hmac_auth",
    "jwks_auth",
    // `jwt_auth` publishes its configured token header as a credential
    // location, which the `opa` obligation-destination refusal reads; the
    // candidate view must see it exactly as runtime construction does.
    // Construction is pure config parsing.
    "jwt_auth",
    "key_auth",
    "load_testing",
    "mcp_gateway",
    "mesh_route_dispatch",
    "oauth2_introspection",
    "oidc_relying_party",
    // `opa` with `decision_request_headers` reports request-header mutation
    // from `authorize`, so the `response_caching` / `request_deduplication`
    // ordering gates must see the constructed instance in candidate admission
    // too, not a capability-less shape. Construction is pure config parsing.
    "opa",
    "otel_tracing",
    "rate_limiting",
    "request_deduplication",
    "response_caching",
    "request_transformer",
    "serverless_function",
    "soap_ws_security",
    // `spiffe_identity` with `forward_identity` owns `x-ferrum-peer-spiffe-id`
    // as a gateway assertion, which the request-header-write refusal reads.
    // Construction is pure config parsing.
    "spiffe_identity",
    "sse",
    "workload_metrics",
];

fn is_security_composition_candidate_plugin(
    plugin_name: &str,
    custom_plugin_names: &[&str],
) -> bool {
    SECURITY_COMPOSITION_PLUGIN_NAMES.contains(&plugin_name)
        || finalized_request_policy_composition_spec(plugin_name).is_some()
        || custom_plugin_names.contains(&plugin_name)
}

/// A topology-only view for built-ins whose capabilities are not otherwise
/// needed by security admission. This keeps every intervening plugin in the
/// effective chain without opening node-local files or starting runtime clients.
/// The existing built-in parity tests pin priority/protocol metadata to the
/// concrete implementations; config-dependent security capabilities below
/// continue to use their established constructors or dedicated pure views.
struct CompositionShapePlugin {
    name: &'static str,
    priority: u16,
    protocols: &'static [ProxyProtocol],
}

#[async_trait]
impl Plugin for CompositionShapePlugin {
    fn name(&self) -> &str {
        self.name
    }

    fn priority(&self) -> u16 {
        self.priority
    }

    fn supported_protocols(&self) -> &'static [ProxyProtocol] {
        self.protocols
    }
}

pub(crate) fn composition_shape_plugin(config: &PluginConfig) -> Option<Arc<dyn Plugin>> {
    let metadata = crate::plugins::builtin_plugin_parity_meta(&config.plugin_name)?;
    if metadata.classification == crate::plugins::BuiltinPluginClassification::ConfigOnly {
        return None;
    }
    Some(Arc::new(CompositionShapePlugin {
        name: metadata.name,
        priority: config.priority_override.unwrap_or(metadata.priority),
        protocols: metadata.matrix_protocols,
    }))
}

/// Total order of one effective chain: effective priority, then plugin name.
///
/// The sort that uses it is stable, so instances that tie on both keep their
/// assembly order. Every assembly site builds that order canonically (globals,
/// then proxy-scoped instances, then proxy-group instances, each class in
/// ascending plugin-config id; see [`plugin_configs_in_canonical_order`] and
/// [`proxy_plugin_associations_in_canonical_order`]), so the complete tie order
/// is `(priority, name, scope class, id)`. That makes the chain independent of
/// database row order, file entry order, and which incremental rebuild path
/// produced it (issue #6614).
fn plugin_chain_order(left: &Arc<dyn Plugin>, right: &Arc<dyn Plugin>) -> std::cmp::Ordering {
    left.priority()
        .cmp(&right.priority())
        .then_with(|| left.name().cmp(right.name()))
}

/// Plugin configs in the canonical assembly order chain construction iterates:
/// ascending plugin-config id, then namespace (global fallback chains span
/// namespaces, where bare ids may repeat).
///
/// Built once per cache generation; the request path never sees it.
fn plugin_configs_in_canonical_order(configs: &[PluginConfig]) -> Vec<&PluginConfig> {
    let mut ordered: Vec<&PluginConfig> = configs.iter().collect();
    ordered.sort_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then_with(|| left.namespace.cmp(&right.namespace))
    });
    ordered
}

/// A proxy's plugin associations in ascending plugin-config id, so proxy-group
/// instances join the chain independently of association row order.
fn proxy_plugin_associations_in_canonical_order(
    proxy: &Proxy,
) -> Vec<&crate::config::types::PluginAssociation> {
    let mut ordered: Vec<&crate::config::types::PluginAssociation> = proxy.plugins.iter().collect();
    ordered.sort_by(|left, right| left.plugin_config_id.cmp(&right.plugin_config_id));
    ordered
}

/// One assembly gate for admission, full construction and incremental rebuilds.
/// Call only with the complete effective chain, including topology-only entries
/// during admission, so an omitted plugin cannot conceal an interleaving.
fn prepare_plugin_chain(
    plugins: &mut Vec<Arc<dyn Plugin>>,
    proxy: Option<&Proxy>,
    real_ip_header: Option<&str>,
) -> Vec<String> {
    let context = proxy.map_or_else(
        || "global plugins".to_string(),
        |proxy| format!("proxy_id={:?}", proxy.id),
    );
    let mut errors = Vec::new();
    plugins.sort_by(plugin_chain_order);
    for result in [
        install_cors_finalizer(plugins),
        install_mesh_route_dispatch_finalizer(plugins),
        validate_mesh_route_transform_consumers(plugins),
        validate_plugin_security_composition(plugins),
        validate_correlation_id_composition(plugins, real_ip_header),
    ] {
        if let Err(error) = result {
            errors.push(format!("{context}: {error}"));
        }
    }
    if let Some(proxy) = proxy {
        warn_if_cors_ws_origin_policy_gap(proxy, plugins);
        errors.extend(exclusive_effective_instance_errors(plugins, &proxy.id));
        if let Err(error) =
            crate::plugins::mesh::workload_metrics::validate_effective_metric_tag_override_plan_budget(
                plugins,
                &proxy.id,
            )
        {
            errors.push(error);
        }
    }
    errors
}

/// Validate security-sensitive and cross-plugin composition invariants against a
/// candidate config before an admin Proxy or PluginConfig write is persisted.
/// Runtime cache construction repeats the same checks as a fail-closed backstop.
pub(crate) fn validate_plugin_security_composition_candidate(
    config: &GatewayConfig,
    http_client: &PluginHttpClient,
) -> Result<(), String> {
    validate_gateway_plugin_composition(config)?;
    let mut errors = websocket_permessage_deflate_passthrough_errors(config, http_client);
    let mut global_plugins: Vec<Arc<dyn Plugin>> = Vec::new();
    let mut scoped_plugins: SecurityCompositionPluginMap<'_> = HashMap::new();
    let mut proxy_scoped_configs: ProxyScopedConfigIndex = HashMap::new();
    let custom_plugin_names = crate::custom_plugins::custom_plugin_names();
    let current_adaptive_states = AdaptiveConcurrencyInstanceMap::new();
    let mut staged_adaptive_states = AdaptiveConcurrencyInstanceMap::new();
    let mut route_override_memo = RouteOverrideFactsMemo::new(config);
    let country_mmdb_load_session = CountryMmdbLoadSession::default();
    let current_tcp_throttle_states = TcpConnectionThrottleInstanceMap::new();
    let mut staged_tcp_throttle_states = TcpConnectionThrottleInstanceMap::new();
    let mut pattern_budgets = NamespacePatternBudgets::default();

    for plugin_config in plugin_configs_in_canonical_order(&config.plugin_configs) {
        let has_trigger = plugin_config.trigger.is_some();
        if !plugin_config.enabled {
            continue;
        }
        // Every instance built here is kept until the sweep ends, so the
        // patterns they compile are bounded per namespace as they accumulate.
        let pattern_scope = pattern_budgets.enter(&plugin_config.namespace);
        // A trigger's composition safety depends on the concrete plugin's
        // contextless hooks and generation-folded capabilities. Construct every
        // triggered instance through the production factory even when ordinary
        // cross-plugin admission can use a cheap capability stand-in; otherwise
        // an admin write can accept a row that runtime publication rejects and
        // wedge every subsequent reload behind it.
        let created = if plugin_config.plugin_name == "oidc_relying_party" {
            // The production constructor starts a discovery task and a JWKS
            // refresh worker. Candidate admission also runs on the synchronous
            // `ferrum-edge validate` CLI path, which has no Tokio reactor, so
            // constructing it here aborted the process for a configuration that
            // starts cleanly under `run` (issue #5024). Every capability this
            // gate inspects is derived from parsed config, so the worker-free
            // instance is an exact stand-in and still rejects the same shapes.
            finalize_created_plugin(
                plugin_config,
                crate::plugins::oidc_relying_party::OidcRelyingParty::new_without_workers(
                    &plugin_config.config,
                    http_client.clone(),
                )
                .map(|plugin| Some(Arc::new(plugin) as Arc<dyn Plugin>)),
            )
        } else if has_trigger && plugin_config.plugin_name == "geo_restriction" {
            // GeoRestriction's constructor opens a node-local MMDB. Its plugin
            // capabilities are trigger-neutral (all protocols, no contextless
            // hooks, limits, trailer policy, or auth role), so candidate
            // admission can validate the exact trigger and policy shape without
            // turning CP/admin validation into a data-plane file dependency.
            plugin_config.trigger.as_ref().map_or(Ok(None), |trigger| {
                trigger
                    .validate()
                    .and_then(|()| {
                        crate::plugins::geo_restriction::GeoRestriction::validate_config(
                            &plugin_config.config,
                        )
                    })
                    .map(|()| composition_shape_plugin(plugin_config))
            })
        } else if !has_trigger
            && !is_security_composition_candidate_plugin(
                plugin_config.plugin_name.as_str(),
                &custom_plugin_names,
            )
        {
            Ok(composition_shape_plugin(plugin_config))
        } else if has_trigger {
            try_create_plugin(
                plugin_config,
                config,
                http_client,
                &country_mmdb_load_session,
                &current_adaptive_states,
                &mut staged_adaptive_states,
                &mut route_override_memo,
                &current_tcp_throttle_states,
                &mut staged_tcp_throttle_states,
            )
        } else if plugin_config.plugin_name == "serverless_function" {
            crate::plugins::serverless_function::security_composition_capabilities(
                &plugin_config.config,
            )
            .map(|(_forward_body, terminate)| {
                Some(Arc::new(ServerlessSecurityCompositionPlugin {
                    priority: plugin_config
                        .priority_override
                        .unwrap_or(crate::plugins::priority::SERVERLESS_FUNCTION),
                    terminate,
                }) as Arc<dyn Plugin>)
            })
        } else if let Some(spec) =
            finalized_request_policy_composition_spec(plugin_config.plugin_name.as_str())
        {
            // Preserve credential publishers in the cheap view too: WAF and
            // OpenAPI bypass headers contain reusable secrets even though
            // neither plugin participates in authentication. Reuse their
            // parsers without compiling rule packs or operation schemas.
            let credential_headers = match spec.name {
                "waf" => crate::plugins::waf::Waf::credential_headers_for_composition(
                    &plugin_config.config,
                ),
                "openapi_validator" => {
                    crate::plugins::openapi_validator::OpenapiValidator::credential_headers_for_composition(
                        &plugin_config.config,
                    )
                }
                _ => Ok(Vec::new()),
            };
            credential_headers.map(|request_headers_to_redact| {
                Some(Arc::new(FinalizedRequestPolicyCompositionPlugin {
                    name: spec.name,
                    priority: plugin_config
                        .priority_override
                        .unwrap_or(spec.default_priority),
                    protocols: spec.protocols,
                    request_headers_to_redact,
                }) as Arc<dyn Plugin>)
            })
        } else {
            try_create_plugin(
                plugin_config,
                config,
                http_client,
                &country_mmdb_load_session,
                &current_adaptive_states,
                &mut staged_adaptive_states,
                &mut route_override_memo,
                &current_tcp_throttle_states,
                &mut staged_tcp_throttle_states,
            )
        };
        match pattern_scope.finish(created) {
            Ok(Some(plugin)) if plugin_config.scope == PluginScope::Global => {
                global_plugins.push(plugin);
            }
            Ok(Some(plugin)) => {
                if plugin_config.scope == PluginScope::Proxy
                    && let Some(proxy_id) = plugin_config.proxy_id.as_deref()
                {
                    proxy_scoped_configs
                        .entry((plugin_config.namespace.as_str(), proxy_id))
                        .or_default()
                        .push(plugin_config);
                }
                scoped_plugins.insert(
                    (plugin_config.namespace.as_str(), plugin_config.id.as_str()),
                    (plugin_config, plugin),
                );
            }
            Ok(None) => {}
            Err(error) => errors.push(error),
        }
    }

    for proxy in &config.proxies {
        let mut merged = global_plugins.clone();
        let global_ptrs: HashSet<usize> = merged
            .iter()
            .map(|plugin| Arc::as_ptr(plugin) as *const () as usize)
            .collect();
        // Match runtime's canonical tie ordering: id-ordered proxy instances,
        // then id-ordered proxy-group instances, after all globals.
        let attached_ids: HashSet<&str> = proxy
            .plugins
            .iter()
            .map(|association| association.plugin_config_id.as_str())
            .collect();
        let local_configs = proxy_scoped_configs
            .get(&(proxy.namespace.as_str(), proxy.id.as_str()))
            .into_iter()
            .flatten()
            .copied()
            .filter(|pc| attached_ids.contains(pc.id.as_str()));
        let group_configs = proxy_plugin_associations_in_canonical_order(proxy)
            .into_iter()
            .filter_map(|association| {
                let (pc, _) = scoped_plugins.get(&(
                    proxy.namespace.as_str(),
                    association.plugin_config_id.as_str(),
                ))?;
                (pc.scope == PluginScope::ProxyGroup && pc.proxy_id.is_none()).then_some(*pc)
            });
        for plugin_config in local_configs.chain(group_configs) {
            let Some((_, plugin)) =
                scoped_plugins.get(&(plugin_config.namespace.as_str(), plugin_config.id.as_str()))
            else {
                continue;
            };
            if !is_istio_route_transform_consumer(plugin_config, &proxy.id) {
                remove_shadowed_global_plugin(&mut merged, &global_ptrs, plugin);
            }
            merged.push(Arc::clone(plugin));
        }
        errors.extend(prepare_plugin_chain(
            &mut merged,
            Some(proxy),
            http_client.real_ip_header(),
        ));
    }

    // Globals share one process-wide fallback chain across namespaces.
    errors.extend(prepare_plugin_chain(
        &mut global_plugins,
        None,
        http_client.real_ip_header(),
    ));

    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} plugin security composition error(s): {}",
            errors.len(),
            errors.join("; ")
        ))
    }
}

/// Drop the global instances a scoped plugin replaces on one proxy.
fn remove_shadowed_global_plugin(
    plugins: &mut Vec<Arc<dyn Plugin>>,
    global_ptrs: &HashSet<usize>,
    scoped: &Arc<dyn Plugin>,
) {
    let builtin = crate::plugins::is_builtin_plugin(scoped.as_ref());
    remove_shadowed_globals(plugins, global_ptrs, scoped.name(), builtin);
}

/// [`remove_shadowed_global_plugin`] for a scoped config that built no
/// instance (an omitted optional plugin), keyed on its registered name.
fn remove_shadowed_global_plugin_by_name(
    plugins: &mut Vec<Arc<dyn Plugin>>,
    global_ptrs: &HashSet<usize>,
    plugin_name: &str,
) {
    let builtin = crate::plugins::is_builtin_plugin_name(plugin_name);
    remove_shadowed_globals(plugins, global_ptrs, plugin_name, builtin);
}

/// A scoped instance replaces the globals that report its name AND share its
/// built-in standing. Standing follows the registered type, so a custom plugin
/// reporting a built-in name cannot remove that built-in's global policy, and a
/// built-in never removes a custom global that reports the same name (issue
/// #6022).
fn remove_shadowed_globals(
    plugins: &mut Vec<Arc<dyn Plugin>>,
    global_ptrs: &HashSet<usize>,
    plugin_name: &str,
    builtin: bool,
) {
    // Size policy is conjunctive, not replaceable configuration. Retain a
    // global limiter beside same-name scoped instances so every hook remains
    // active and the precomputed route ceiling can fold all configured bounds
    // to their minimum. Letting a looser scoped instance shadow a stricter
    // global one would silently relax a security boundary. The exception is
    // the registered built-in limiters': a custom plugin reporting one of
    // these names follows the ordinary same-standing rule below.
    if !scoped_plugin_may_shadow_globals(plugin_name, builtin) {
        return;
    }
    plugins.retain(|plugin| {
        plugin.name() != plugin_name
            || !global_ptrs.contains(&(Arc::as_ptr(plugin) as *const () as usize))
            || crate::plugins::is_builtin_plugin(plugin.as_ref()) != builtin
    });
}

/// Whether a scoped instance named `scoped_name` (built-in standing
/// `scoped_builtin`) may replace same-name globals at all: the registered
/// built-in size limiters never do (see [`remove_shadowed_globals`]).
fn scoped_plugin_may_shadow_globals(scoped_name: &str, scoped_builtin: bool) -> bool {
    let size_limit = matches!(
        scoped_name,
        "request_size_limiting" | "response_size_limiting"
    );
    !(scoped_builtin && size_limit)
}

/// The global-shadowing rule [`remove_shadowed_globals`] applies, at the
/// configuration level: a scoped config replaces a global when the shadowing
/// is allowed ([`scoped_plugin_may_shadow_globals`]), the names match and the
/// built-in standings match. Used by [`plugin_configs_applied_to_proxy`].
fn scoped_plugin_shadows_global(
    scoped_name: &str,
    scoped_builtin: bool,
    global_name: &str,
    global_builtin: bool,
) -> bool {
    scoped_plugin_may_shadow_globals(scoped_name, scoped_builtin)
        && scoped_name == global_name
        && scoped_builtin == global_builtin
}

/// The plugin configurations the plugin cache runs on `proxy` within `proxy`'s
/// own namespace, evaluated at the configuration level from `plugin_configs`
/// (every config of the proxy's namespace, or a superset that contains at least
/// its `global` configs and the configs its association list names). Configs of
/// another namespace are intentionally excluded to preserve `X-Ferrum-Namespace`
/// authorization boundaries (even when a multi-namespace mesh data plane
/// injects process-wide globals in a waypoint namespace while materializing
/// bound-Service proxies in a tenant namespace).
///
/// This is the cold-build resolution in `PluginCache::build_cache`, minus
/// instance construction (the config-only `transaction_log_schema` is never
/// chained in any scope): every enabled `global` config, then each enabled
/// `proxy`-scoped
/// config whose `proxy_id` is the proxy and which the proxy's association
/// list names, then each enabled `proxy_group` config the association list
/// names; each scoped config removes the globals it shadows under
/// [`scoped_plugin_shadows_global`] (a scoped Istio route-transform consumer
/// shadows nothing). It shares those helpers with the runtime build rather
/// than restating them. A config whose plugin this build omits at
/// construction (an optional plugin returning no instance) is still listed:
/// it is configured to apply, and it still shadows globals at runtime.
///
/// The result is ordered by plugin-config id. The Admin API's
/// `GET /plugins/config?applies_to_proxy=` answers with exactly this set.
pub fn plugin_configs_applied_to_proxy<'a>(
    proxy: &Proxy,
    plugin_configs: &'a [PluginConfig],
) -> Vec<&'a PluginConfig> {
    // `transaction_log_schema` is config-only in every scope: the build
    // constructs it to stage the schema registry but never chains it.
    let in_namespace = |pc: &&'a PluginConfig| {
        pc.namespace == proxy.namespace && pc.enabled && pc.plugin_name != "transaction_log_schema"
    };
    let mut globals: Vec<&'a PluginConfig> = plugin_configs
        .iter()
        .filter(in_namespace)
        .filter(|pc| pc.scope == PluginScope::Global)
        .collect();
    let mut scoped: Vec<&'a PluginConfig> = Vec::new();
    let attached: HashSet<&str> = proxy
        .plugins
        .iter()
        .map(|association| association.plugin_config_id.as_str())
        .collect();
    let mut proxy_scoped: Vec<&'a PluginConfig> = plugin_configs
        .iter()
        .filter(in_namespace)
        .filter(|pc| {
            pc.scope == PluginScope::Proxy
                && pc.proxy_id.as_deref() == Some(proxy.id.as_str())
                && attached.contains(pc.id.as_str())
        })
        .collect();
    proxy_scoped.sort_by(|left, right| left.id.cmp(&right.id));
    proxy_scoped.dedup_by(|left, right| left.id == right.id);
    for pc in proxy_scoped {
        if !is_istio_route_transform_consumer(pc, &proxy.id) {
            shadow_global_configs(&mut globals, pc);
        }
        scoped.push(pc);
    }
    let mut seen_group: HashSet<&str> = HashSet::new();
    for association in proxy_plugin_associations_in_canonical_order(proxy) {
        if !seen_group.insert(association.plugin_config_id.as_str()) {
            continue;
        }
        if let Some(pc) = plugin_configs
            .iter()
            .filter(in_namespace)
            .find(|pc| pc.scope == PluginScope::ProxyGroup && pc.id == association.plugin_config_id)
        {
            shadow_global_configs(&mut globals, pc);
            scoped.push(pc);
        }
    }
    globals.extend(scoped);
    globals.sort_by(|left, right| left.id.cmp(&right.id));
    globals
}

/// Config-level [`remove_shadowed_global_plugin_by_name`].
fn shadow_global_configs(globals: &mut Vec<&PluginConfig>, scoped: &PluginConfig) {
    let scoped_builtin = crate::plugins::is_builtin_plugin_name(&scoped.plugin_name);
    globals.retain(|global| {
        !scoped_plugin_shadows_global(
            &scoped.plugin_name,
            scoped_builtin,
            &global.plugin_name,
            crate::plugins::is_builtin_plugin_name(&global.plugin_name),
        )
    });
}

/// Test hook: merge `scoped` over `globals` the way every chain build does.
pub(crate) fn shadow_global_plugins_for_test(
    globals: &[Arc<dyn Plugin>],
    scoped: &Arc<dyn Plugin>,
) -> Vec<Arc<dyn Plugin>> {
    let mut merged = globals.to_vec();
    let global_ptrs: HashSet<usize> = merged
        .iter()
        .map(|plugin| Arc::as_ptr(plugin) as *const () as usize)
        .collect();
    remove_shadowed_global_plugin(&mut merged, &global_ptrs, scoped);
    merged.push(Arc::clone(scoped));
    merged
}

/// Test hook: drop the `globals` that a scoped `plugin_name` config which
/// built no instance replaces, the way every chain build does.
pub(crate) fn shadow_global_plugins_by_name_for_test(
    globals: &[Arc<dyn Plugin>],
    plugin_name: &str,
) -> Vec<Arc<dyn Plugin>> {
    let mut merged = globals.to_vec();
    let global_ptrs: HashSet<usize> = merged
        .iter()
        .map(|plugin| Arc::as_ptr(plugin) as *const () as usize)
        .collect();
    remove_shadowed_global_plugin_by_name(&mut merged, &global_ptrs, plugin_name);
    merged
}

/// Whether this is the exact no-static-rules transformer instance emitted by
/// the Istio VirtualService translator to consume per-route header overrides.
///
/// These instances are additive to a same-name global transformer: dropping
/// the global would also drop unrelated operator-authored static rules merely
/// because one VirtualService route declares a header transform. Exact id,
/// scope, proxy ownership, and config-shape checks keep ordinary operator
/// proxy configs on the established proxy-overrides-global path.
fn is_istio_route_transform_consumer(config: &PluginConfig, proxy_id: &str) -> bool {
    if config.scope != PluginScope::Proxy || config.proxy_id.as_deref() != Some(proxy_id) {
        return false;
    }
    let expected_prefix = match config.plugin_name.as_str() {
        "request_transformer" => "istio-vs-req-xform-",
        "response_transformer" => "istio-vs-resp-xform-",
        _ => return false,
    };
    config.id.strip_prefix(expected_prefix) == Some(proxy_id)
        && config
            .config
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .is_some_and(Vec::is_empty)
        && config
            .config
            .get("apply_route_overrides")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
}

/// Cross-plugin composition candidate validation. The security composition
/// candidate walker constructs every composition-relevant plugin once, plus
/// every instance carrying a trigger — using a pure capability view only for
/// untriggered environment-bound `serverless_function` and expensive final
/// request-body policy plugins — and runs both the security-sensitive
/// ordering/body-view invariants and the correlation-header invariants. This
/// remains the single admission entrypoint for both concerns.
pub(crate) fn validate_plugin_composition_candidate(
    config: &GatewayConfig,
    http_client: &PluginHttpClient,
) -> Result<(), String> {
    validate_plugin_security_composition_candidate(config, http_client)
}

fn same_proxy_group_plugin_config(left: &PluginConfig, right: &PluginConfig) -> bool {
    left.id == right.id
        && left.namespace == right.namespace
        && left.plugin_name == right.plugin_name
        && left.config == right.config
        && left.scope == right.scope
        && left.proxy_id == right.proxy_id
        && left.enabled == right.enabled
        && left.priority_override == right.priority_override
        // A proxy-group instance is shared across its associated proxies, so a
        // changed execution trigger is a different policy and must not be
        // treated as the same shared instance.
        && left.trigger == right.trigger
}

// ---------------------------------------------------------------------------
// Per-protocol phase data — precomputed at config reload time
// ---------------------------------------------------------------------------

/// Bitflags for per-protocol plugin capability checks. Avoids per-request
/// `plugins.iter().any(|p| p.some_flag())` scans on the hot path.
#[derive(Clone, Copy, Default)]
pub struct PluginCapabilities(u32);

impl PluginCapabilities {
    // `1 << 0` was `HAS_AUTH_PLUGINS`; no frontend read it (they check
    // `auth_plugins()` directly).
    pub const MODIFIES_REQUEST_HEADERS: u32 = 1 << 1;
    pub const MODIFIES_REQUEST_BODY: u32 = 1 << 2;
    pub const HAS_BODY_BEFORE_BEFORE_PROXY: u32 = 1 << 3;
    // `1 << 4` was `NEEDS_REQUEST_BODY_BYTES`; no frontend read it.
    pub const HAS_BODY_BEFORE_AUTHENTICATE: u32 = 1 << 5;
    // `1 << 6` was `NEEDS_DECODED_QUERY_PARAMS`; HTTP/3 now always decodes
    // query params (#6580), so no frontend reads that bit.
    pub const NEEDS_FINAL_REQUEST_BODY_CONTEXT: u32 = 1 << 7;
    pub const HAS_RESPONSE_COMMITTED_HOOK: u32 = 1 << 8;
    pub const HAS_RESPONSE_STREAM_HOOKS: u32 = 1 << 9;
    pub const HAS_BODY_BEFORE_AUTHORIZE: u32 = 1 << 10;
    pub const HAS_BACKEND_PATH_PLUGINS: u32 = 1 << 11;
    pub const HAS_DEFERRED_ROUTING_HEADER_HOOKS: u32 = 1 << 12;
    pub const FINAL_BODY_BEFORE_BACKEND_DISPATCH: u32 = 1 << 13;
    pub const NORMALIZES_BUFFERED_REQUEST_BODY_BEFORE_BEFORE_PROXY: u32 = 1 << 14;
    /// At least one plugin declared `ResponseTrailerPolicy::Unbounded`, so
    /// buffered and streaming paths that forward backend trailers must fail
    /// closed and drop the whole trailer section rather than reconcile field by
    /// field.
    ///
    /// UNCONDITIONAL declarations only. A plugin that governs trailers for some
    /// requests declares `RequestConditionalUnbounded` instead and lands in
    /// `PluginPhaseData::conditional_unbounded_trailer_policy_plugins`;
    /// request paths must therefore read
    /// `PluginCacheRequestView::unbounded_response_trailer_policy_applies`
    /// rather than testing this bit directly.
    pub const UNBOUNDED_RESPONSE_TRAILER_POLICY: u32 = 1 << 15;
    /// At least one plugin declared `dispatches_finalized_request_egress()`, so
    /// the dispatch ladders must run the finalized-request-egress phase after
    /// request-body finalization and before backend dispatch
    /// (GHSA-4vr5-4wm3-x5xv). Chains without an egress plugin skip the phase
    /// entirely — no extra scan, clone, or hook pass on the ordinary hot path.
    pub const DISPATCHES_FINALIZED_REQUEST_EGRESS: u32 = 1 << 16;
    /// At least one plugin declared `enforces_final_backend_header_policy()`,
    /// or the chain owns gateway-asserted request headers, so the dispatch
    /// ladders must re-assert the backend-boundary header policy (and the
    /// gateway-assertion boundary) over the finalized outbound header map after
    /// every generic `before_proxy` header transform (`GHSA-xhp5-hqj8-3mwg`).
    /// Chains without either skip the pass entirely — no extra scan or hook
    /// call on the ordinary hot path.
    pub const ENFORCES_FINAL_BACKEND_HEADER_POLICY: u32 = 1 << 17;
    /// This client-selected flavor view omits a request-admission instance
    /// (`Plugin::gates_request_admission`) that another view of the same
    /// chain runs: a native-gRPC or WebSocket view that drops an instance the
    /// HTTP view runs, or a plain HTTP or WebSocket view of a gRPC-intended
    /// route that drops a route-scoped instance the native-gRPC view runs
    /// (issue #6110), or the composed gRPC-Web view when it drops a gRPC-only
    /// admission instance (route-scoped or global) it cannot run. The request
    /// dispatchers refuse such a request before any plugin runs: the flavor is
    /// chosen by client headers, so serving it would let the client switch the
    /// route's authentication or admission policy off. One exemption, on the
    /// plain HTTP view only: a bodiless CORS preflight, which invokes no gRPC
    /// method (`proxy::is_cors_preflight_request`), when the view also carries
    /// [`Self::ANSWERS_CORS_PREFLIGHTS`]. An exempted preflight that no plugin
    /// answered is refused after `on_request_received`, never forwarded.
    pub const OMITS_ROUTE_ADMISSION_POLICY: u32 = 1 << 18;
    /// At least one plugin answers a matched CORS preflight itself
    /// (`Plugin::answers_cors_preflights`): the `cors` plugin without
    /// `preflight_continue`. Gates the one CORS-preflight exemption from
    /// [`Self::OMITS_ROUTE_ADMISSION_POLICY`] (issue #6110).
    pub const ANSWERS_CORS_PREFLIGHTS: u32 = 1 << 19;
    /// The view runs the BUILT-IN `grpc_web` translator, keyed on the type the
    /// plugin was registered with, never on the name it reports (issue
    /// #6022). The buffered H1/H2 response path relabels a native-gRPC
    /// response as gRPC-Web for that translator's body transform only when
    /// this is set, so a custom plugin reporting `grpc_web` cannot select it.
    pub const RUNS_BUILTIN_GRPC_WEB: u32 = 1 << 20;
    /// At least one instance carries an execution trigger that reads a
    /// `query` field (`Plugin::execution_trigger_reads_query`). Trigger query
    /// predicates split pairs only on `&`, while some backends also split on
    /// `;`, so the request dispatchers refuse a query containing an unencoded
    /// `;` with `400` (`semicolon_separator`) before any plugin phase runs
    /// (issue #6655). `%3B` is an unambiguous literal and is unaffected, and a
    /// view without such a trigger never inspects the query on this path.
    pub const HAS_QUERY_READING_TRIGGER: u32 = 1 << 21;
    /// No plugin in the view can observe the `mesh.source.*` /
    /// `mesh.destination.*` label projection
    /// (`Plugin::observes_mesh_label_metadata` is `false` for every instance),
    /// so `workload_metrics` may keep those labels only in typed request state
    /// (issue #6793). Set only when proven, so a view built without consulting
    /// its plugins, or from an empty plugin list, keeps the eager projection.
    pub const MESH_LABEL_PROJECTION_DEFERRABLE: u32 = 1 << 22;
    /// At least one plugin in the view declares `PluginHooks::ON_REQUEST_RECEIVED`.
    pub const HAS_ON_REQUEST_RECEIVED_HOOK: u32 = 1 << 23;
    /// At least one plugin in the view declares `PluginHooks::BEFORE_PROXY`.
    pub const HAS_BEFORE_PROXY_HOOK: u32 = 1 << 24;
    /// At least one plugin in the view may participate in `run_after_proxy_hooks`
    /// (`PluginHooks::AFTER_PROXY`, route response-header finalization, or any
    /// non-built-in/custom plugin, which may override auxiliary response-header
    /// trait hooks such as `enforces_final_client_visible_response_headers` or
    /// `on_final_response_headers` without declaring `PluginHooks::AFTER_PROXY`).
    pub const HAS_AFTER_PROXY_HOOK: u32 = 1 << 25;
    /// At least one plugin in the view consumes a terminal `TransactionSummary`
    /// or response-stream completion (`PluginHooks::LOG`,
    /// `PluginHooks::ON_RESPONSE_STREAM_TERMINATED`,
    /// `requires_response_stream_hooks()`, `uses_mesh_request_key()`, or any
    /// non-built-in/custom plugin, which may override
    /// `on_response_stream_terminated` without declaring the new hook bit).
    /// When unset (e.g. a built-in `key_auth`-only chain), the request path
    /// uses the compact runtime-metrics terminal instead of building a full
    /// `TransactionSummary` and spawning a deferred logging task.
    pub const HAS_TERMINAL_SUMMARY_CONSUMER: u32 = 1 << 26;
    /// Every plugin in a non-empty view supports `RequestHeaderPassthrough`
    /// (reads `ctx.raw_headers`, performs no query/body/response/logging hooks,
    /// and its only `before_proxy` mutation is stripping declared credential
    /// header names), allowing authenticated chains like header-only `key_auth`
    /// to avoid materializing and cloning `HashMap<String, String>`.
    pub const SUPPORTS_REQUEST_HEADER_PASSTHROUGH: u32 = 1 << 27;
    /// At least one plugin in the view inspects a bounded prefix of native
    /// non-`+json` gRPC `POST` requests (`Plugin::supports_native_grpc_prefix_sniff`)
    /// to separate genuine gRPC frame streams from non-gRPC payloads without
    /// eagerly buffering valid streams.
    pub const SNIFFS_NATIVE_GRPC_PREFIX: u32 = 1 << 28;

    // Bit 31 is the LAST bit of the `u32` backing store. A thirty-third flag
    // must widen `PluginCapabilities` (to `u64`) rather than shift further;
    // `1 << 32` would be a const-eval overflow, so the failure is a compile
    // error, not a silently dropped capability.

    #[inline(always)]
    pub fn has(self, flag: u32) -> bool {
        self.0 & flag != 0
    }
}

/// Pre-computed per-protocol plugin phase data for a single proxy.
/// Built at config reload time so the hot path does zero filtering or allocation.
#[derive(Clone)]
pub struct PluginPhaseData {
    /// Strictest active client-facing request-body ceiling declared by this
    /// proxy/protocol plugin set via `Plugin::enforced_request_body_limit`, or
    /// `None` when no matched plugin enforces one.
    ///
    /// Precomputed per cache generation so the request path never scans the
    /// plugin list to learn its own upload bound. Request paths fold this with
    /// the global limit through `crate::proxy::effective_request_body_limit`,
    /// which keeps an active route ceiling authoritative even when the global
    /// limit is the unlimited `0` (`GHSA-xrfj-852f-645j`).
    pub enforced_request_body_limit: Option<u64>,
    /// Strictest active client-facing response-body ceiling declared by this
    /// proxy/protocol plugin set via `Plugin::enforced_response_body_limit`, or
    /// `None` when no matched plugin enforces one. Folded exactly like
    /// `enforced_request_body_limit`; buffered collection aborts here instead of
    /// at the generally larger global allowance.
    pub enforced_response_body_limit: Option<u64>,
    /// gRPC deadline-policy plugins only, in configured priority order.
    pub grpc_deadline_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    /// Auth plugins only (pre-filtered from the protocol plugin list).
    pub auth_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    /// Authorization plugins only (pre-filtered from the protocol plugin list).
    pub authorize_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    /// Backend-admission plugins only (pre-filtered from the protocol plugin list).
    pub backend_admission_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    /// Plugins that inspect the backend-effective path after route resolution.
    pub backend_path_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    /// Credential-bearing request header names used by safe downstream views.
    pub request_headers_to_redact: Arc<Vec<String>>,
    /// Lowercase wire header names stripped by passthrough-safe auth plugins
    /// (`hide_credentials`) when `SUPPORTS_REQUEST_HEADER_PASSTHROUGH` is set.
    pub passthrough_strip_request_headers: Arc<Vec<String>>,
    /// Route-configured names every late request-trailer boundary strips:
    /// the credential locations above plus every request header a plugin on
    /// the route owns as a gateway assertion
    /// (`Plugin::owned_request_assertion_header_names`), whatever any trigger
    /// decides.
    pub request_trailer_strip_headers: Arc<Vec<String>>,
    /// Every gateway-assertion request header a plugin on the route owns
    /// (`Plugin::owned_request_assertion_header_names`), whatever any trigger
    /// decides. Non-empty sets `ENFORCES_FINAL_BACKEND_HEADER_POLICY`, so the
    /// final assertion pass (`proxy::enforce_route_owned_request_assertions`)
    /// runs on every dispatch ladder, and gates the untranslated gRPC-Web
    /// refusal.
    pub owned_request_assertion_headers: Arc<Vec<String>>,
    /// Deterministic initial-response header policy plugins, already filtered
    /// and kept in configured priority order for protocol boundary paths.
    pub initial_response_header_policy_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    /// Unique canonical field names touched by initial-response policy.
    pub initial_response_header_policy_names: Arc<Vec<String>>,
    /// Unique canonical field names whose response-header policy also binds the
    /// TRAILER section, unioned from `Plugin::response_trailer_policy()`.
    /// Trailer-forwarding paths drop exactly these names, so an
    /// auth/logging-only chain contributes nothing and keeps its trailers.
    ///
    /// Built-in coverage is the response-header owners, not a partial sample:
    /// `security_headers`, `sse`, `compression`, `grpc_web`,
    /// `correlation_id`, `otel_tracing`,
    /// `workload_metrics`, `response_caching`, `ai_semantic_cache`,
    /// `rate_limiting`, and `ai_rate_limiter` all declare bounded name sets;
    /// `cors` (+ the cache-internal finalizer) declares the open-ended
    /// `access-control-` prefix together with `vary`;
    /// `ai_stream_router` declares its bounded representation-metadata names
    /// plus the open-ended checksum prefixes; `response_transformer` declares
    /// `Unbounded` because route-override transforms are published at request
    /// time (its rules-free route-override consumer declares
    /// `RequestConditionalUnbounded`, governing only requests whose matched
    /// dispatch rule published one); `waf` declares
    /// `RequestConditionalUnbounded` because an enforcing
    /// response-header configuration governs every field name it cannot inspect,
    /// but only for requests its `global_exemptions` do not exempt.
    pub response_trailer_policy_names: Arc<Vec<String>>,
    /// Case-insensitive ASCII prefixes whose response-header policy also binds
    /// the TRAILER section, unioned from
    /// `Plugin::response_trailer_policy()` `NamesAndPrefixes` declarations.
    /// Empty for every chain that does not own an open-ended family.
    pub response_trailer_policy_prefixes: Arc<Vec<String>>,
    /// Instances that declared
    /// `ResponseTrailerPolicy::RequestConditionalUnbounded`, in configured
    /// priority order.
    ///
    /// Their fail-closed arm cannot be folded into
    /// [`PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY`] because it
    /// applies per request — `waf` governs trailers it cannot inspect, but a
    /// `global_exemptions` match means it never runs a response-header scan for
    /// that request. Precomputing the (almost always empty) contributor list
    /// here keeps the resolution to a short iteration over already-filtered
    /// instances instead of a full plugin-chain scan per response, and leaves
    /// the unconditional bit's zero-cost check untouched.
    pub conditional_unbounded_trailer_policy_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    /// Final committed-response observers only, in configured priority order.
    pub response_committed_plugins: Arc<Vec<Arc<dyn Plugin>>>,
    /// Pure route-total preview for early body collectors (issue #6008),
    /// compiled once per generation.
    early_route_total_plan: Arc<EarlyRouteTotalPlan>,
    /// Capability bitset for fast boolean checks.
    pub capabilities: PluginCapabilities,
    /// Content-derived digest of the effective static response-side
    /// *presentation* policy for this proxy/protocol pair, folded in configured
    /// execution order from every plugin that opted in through
    /// `Plugin::response_presentation_policy()`.
    ///
    /// Plugins that retain a finalized client representation for replay bind
    /// this value, so a stored representation can be proven compatible with the
    /// live rules in a different process and after arbitrary reloads. Computed
    /// once per cache generation; the request path only copies 32 bytes.
    ///
    /// `None` when any enrolled instance reported
    /// `ResponsePresentationPolicy::Dynamic` — its client-visible rewrite comes
    /// from live or per-request state the construction-time digest and replay
    /// partition do not prove, so this proxy has no provable presentation policy
    /// and every replay consumer must fail closed. Folding the remaining static
    /// members would produce a digest that matches while an undescribed
    /// transform silently changes.
    pub response_presentation_policy_digest: Option<[u8; 32]>,
}

/// Test-only helper exposing the precomputed `PluginCapabilities` for an
/// arbitrary plugin slice (including custom test plugins).
pub(crate) fn plugin_capabilities_for_plugins_for_test(
    plugins: &[Arc<dyn Plugin>],
) -> PluginCapabilities {
    build_phase_data(plugins).capabilities
}

/// Build `PluginPhaseData` from a protocol-filtered plugin list.
fn build_phase_data(plugins: &[Arc<dyn Plugin>]) -> PluginPhaseData {
    let mut caps = 0u32;
    let mut auth = Vec::new();
    let mut grpc_deadline = Vec::new();
    let mut authorize = Vec::new();
    let mut backend_admission = Vec::new();
    let mut backend_path = Vec::new();
    let mut request_headers_to_redact = Vec::new();
    let mut passthrough_strip_request_headers: Vec<String> = Vec::new();
    let mut supports_request_header_passthrough = !plugins.is_empty();
    let mut owned_request_assertion_headers: Vec<String> = Vec::new();
    let mut initial_response_header_policy_plugins = Vec::new();
    let mut initial_response_header_policy_names = Vec::new();
    let mut response_trailer_policy_names: Vec<String> = Vec::new();
    let mut response_trailer_policy_prefixes: Vec<String> = Vec::new();
    let mut conditional_unbounded_trailer_policy_plugins = Vec::new();
    let mut response_committed = Vec::new();
    // Ordered because response header/body rules are not commutative: the same
    // instances in a different order produce a different client-visible
    // representation and must not share replay provenance.
    let mut presentation_policy_contributions: Vec<(&str, [u8; 32])> = Vec::new();
    // Set by an enrolled instance whose rewrite is derived from live runtime
    // state. It poisons the whole fold rather than being skipped: a digest that
    // omitted an undescribable member would keep matching while that member's
    // behavior changed underneath every retained representation.
    let mut presentation_policy_unprovable = false;
    let mut enforced_request_body_limit: Option<u64> = None;
    let mut enforced_response_body_limit: Option<u64> = None;
    // An empty list proves nothing, so it keeps the eager projection.
    let mut mesh_label_projection_deferrable = !plugins.is_empty();
    for p in plugins {
        if p.observes_mesh_label_metadata() {
            mesh_label_projection_deferrable = false;
        }
        match p.response_presentation_policy() {
            Some(ResponsePresentationPolicy::Static(digest)) => {
                presentation_policy_contributions.push((p.name(), digest));
            }
            Some(ResponsePresentationPolicy::Dynamic) => presentation_policy_unprovable = true,
            None => {}
        }
        if p.requires_grpc_deadline_preflight() {
            grpc_deadline.push(Arc::clone(p));
        }
        if p.is_auth_plugin() {
            auth.push(Arc::clone(p));
        }
        if p.is_authorize_plugin() {
            authorize.push(Arc::clone(p));
        }
        if p.is_backend_admission_plugin() {
            backend_admission.push(Arc::clone(p));
        }
        if p.requires_backend_path_resolution() {
            caps |= PluginCapabilities::HAS_BACKEND_PATH_PLUGINS;
            backend_path.push(Arc::clone(p));
        }
        if p.deferred_before_proxy_may_change_routing_headers() {
            caps |= PluginCapabilities::HAS_DEFERRED_ROUTING_HEADER_HOOKS;
        }
        if p.execution_trigger_reads_query() {
            caps |= PluginCapabilities::HAS_QUERY_READING_TRIGGER;
        }
        if p.is_initial_response_header_policy() {
            initial_response_header_policy_plugins.push(Arc::clone(p));
            for name in p.initial_response_header_policy_names() {
                if !initial_response_header_policy_names.contains(name) {
                    initial_response_header_policy_names.push(name.clone());
                }
            }
        }
        match p.response_trailer_policy() {
            crate::plugins::ResponseTrailerPolicy::None => {}
            crate::plugins::ResponseTrailerPolicy::Names(names) => {
                for name in names {
                    if !response_trailer_policy_names
                        .iter()
                        .any(|known: &String| known.eq_ignore_ascii_case(name))
                    {
                        response_trailer_policy_names.push(name.to_ascii_lowercase());
                    }
                }
            }
            crate::plugins::ResponseTrailerPolicy::NamesAndPrefixes { names, prefixes } => {
                for name in names {
                    if !response_trailer_policy_names
                        .iter()
                        .any(|known: &String| known.eq_ignore_ascii_case(name))
                    {
                        response_trailer_policy_names.push(name.to_ascii_lowercase());
                    }
                }
                for prefix in prefixes {
                    if !response_trailer_policy_prefixes
                        .iter()
                        .any(|known: &String| known.eq_ignore_ascii_case(prefix))
                    {
                        response_trailer_policy_prefixes.push(prefix.to_ascii_lowercase());
                    }
                }
            }
            crate::plugins::ResponseTrailerPolicy::Unbounded => {
                caps |= PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY;
            }
            // Deliberately NOT folded into the capability bit: the same
            // fail-closed arm, but only for the requests this instance actually
            // governs. Resolved per response against the fully populated
            // request context — see
            // `PluginCacheRequestView::unbounded_response_trailer_policy_applies`.
            crate::plugins::ResponseTrailerPolicy::RequestConditionalUnbounded => {
                conditional_unbounded_trailer_policy_plugins.push(Arc::clone(p));
            }
        }
        for header in p.request_headers_to_redact() {
            if !request_headers_to_redact
                .iter()
                .any(|known: &String| known.eq_ignore_ascii_case(header))
            {
                request_headers_to_redact.push(header.clone());
            }
        }
        for header in p.owned_request_assertion_header_names() {
            if !owned_request_assertion_headers
                .iter()
                .any(|known| known.eq_ignore_ascii_case(&header))
            {
                owned_request_assertion_headers.push(header);
            }
        }
        if p.modifies_request_headers() {
            caps |= PluginCapabilities::MODIFIES_REQUEST_HEADERS;
        }
        if p.modifies_request_body() {
            caps |= PluginCapabilities::MODIFIES_REQUEST_BODY;
        }
        if p.requires_request_body_before_before_proxy() {
            caps |= PluginCapabilities::HAS_BODY_BEFORE_BEFORE_PROXY;
        }
        if p.supports_native_grpc_prefix_sniff() {
            caps |= PluginCapabilities::SNIFFS_NATIVE_GRPC_PREFIX;
        }
        if p.normalizes_buffered_request_body_before_before_proxy() {
            caps |= PluginCapabilities::NORMALIZES_BUFFERED_REQUEST_BODY_BEFORE_BEFORE_PROXY;
        }
        if p.requires_request_body_before_authenticate() {
            caps |= PluginCapabilities::HAS_BODY_BEFORE_AUTHENTICATE;
        }
        if p.requires_request_body_before_authorize() {
            caps |= PluginCapabilities::HAS_BODY_BEFORE_AUTHORIZE;
        }
        if p.needs_final_request_body_context() {
            caps |= PluginCapabilities::NEEDS_FINAL_REQUEST_BODY_CONTEXT;
        }
        if p.requires_final_request_body_before_backend_dispatch() {
            caps |= PluginCapabilities::FINAL_BODY_BEFORE_BACKEND_DISPATCH;
        }
        if p.dispatches_finalized_request_egress() {
            caps |= PluginCapabilities::DISPATCHES_FINALIZED_REQUEST_EGRESS;
        }
        if p.enforces_final_backend_header_policy() {
            caps |= PluginCapabilities::ENFORCES_FINAL_BACKEND_HEADER_POLICY;
        }
        if p.requires_response_committed_hook() {
            caps |= PluginCapabilities::HAS_RESPONSE_COMMITTED_HOOK;
            response_committed.push(Arc::clone(p));
        }
        if p.requires_response_stream_hooks() {
            caps |= PluginCapabilities::HAS_RESPONSE_STREAM_HOOKS;
            caps |= PluginCapabilities::HAS_TERMINAL_SUMMARY_CONSUMER;
        }
        let hooks = p.lifecycle_hooks();
        if hooks.contains(crate::plugins::PluginHooks::ON_REQUEST_RECEIVED) {
            caps |= PluginCapabilities::HAS_ON_REQUEST_RECEIVED_HOOK;
        }
        if hooks.contains(crate::plugins::PluginHooks::BEFORE_PROXY) {
            caps |= PluginCapabilities::HAS_BEFORE_PROXY_HOOK;
        }
        if hooks.contains(crate::plugins::PluginHooks::AFTER_PROXY)
            || p.participates_in_route_response_header_finalization()
            || !crate::plugins::is_builtin_plugin(p.as_ref())
        {
            caps |= PluginCapabilities::HAS_AFTER_PROXY_HOOK;
        }
        if hooks.contains(crate::plugins::PluginHooks::LOG)
            || hooks.contains(crate::plugins::PluginHooks::ON_RESPONSE_STREAM_TERMINATED)
            || p.uses_mesh_request_key()
            || !crate::plugins::is_builtin_plugin(p.as_ref())
        {
            caps |= PluginCapabilities::HAS_TERMINAL_SUMMARY_CONSUMER;
        }
        if p.answers_cors_preflights() {
            caps |= PluginCapabilities::ANSWERS_CORS_PREFLIGHTS;
        }
        if is_builtin_named(p, "grpc_web") {
            caps |= PluginCapabilities::RUNS_BUILTIN_GRPC_WEB;
        }
        // Strictest active client-facing body ceiling across the matched set.
        // Multiple instances (and a global plus a proxy-scoped instance) compose
        // to their minimum; a zero/disabled instance contributes nothing rather
        // than relaxing a sibling's active bound (`GHSA-xrfj-852f-645j`).
        // Only registered built-in plugins whose request-header reads and
        // assertions are audited for the wire passthrough lane may keep
        // `SUPPORTS_REQUEST_HEADER_PASSTHROUGH` active; custom plugins (including
        // an impostor reporting a built-in name) always stay on the materialized
        // path so their hooks can never be skipped. Built-ins with a
        // `BEFORE_PROXY` hook are excluded unless `key_auth` (whose `before_proxy`
        // only strips `request_headers_to_redact()`, elided into the passthrough
        // strip overlay).
        let passthrough_builtin_eligible = crate::plugins::is_builtin_plugin(p.as_ref())
            && p.supports_request_header_passthrough()
            && (!hooks.contains(crate::plugins::PluginHooks::BEFORE_PROXY)
                || is_builtin_named(p, "key_auth"));
        if !passthrough_builtin_eligible {
            supports_request_header_passthrough = false;
        } else if p.modifies_request_headers() {
            for name in p.request_headers_to_redact() {
                let lower = name.to_ascii_lowercase();
                if !passthrough_strip_request_headers.contains(&lower) {
                    passthrough_strip_request_headers.push(lower);
                }
            }
        }
        if let Some(limit) = p.enforced_request_body_limit().filter(|limit| *limit > 0) {
            enforced_request_body_limit =
                Some(enforced_request_body_limit.map_or(limit, |current: u64| current.min(limit)));
        }
        if let Some(limit) = p.enforced_response_body_limit().filter(|limit| *limit > 0) {
            enforced_response_body_limit =
                Some(enforced_response_body_limit.map_or(limit, |current: u64| current.min(limit)));
        }
    }
    if mesh_label_projection_deferrable {
        caps |= PluginCapabilities::MESH_LABEL_PROJECTION_DEFERRABLE;
    }
    if !owned_request_assertion_headers.is_empty() {
        // The final gateway-assertion pass rides the backend-boundary header
        // policy pass, which every H1/H2 and H3 ladder runs at each point the
        // outbound map is complete.
        caps |= PluginCapabilities::ENFORCES_FINAL_BACKEND_HEADER_POLICY;
    }
    let passthrough_blocked_caps = PluginCapabilities::MODIFIES_REQUEST_BODY
        | PluginCapabilities::HAS_BODY_BEFORE_BEFORE_PROXY
        | PluginCapabilities::HAS_BODY_BEFORE_AUTHENTICATE
        | PluginCapabilities::NEEDS_FINAL_REQUEST_BODY_CONTEXT
        | PluginCapabilities::HAS_RESPONSE_COMMITTED_HOOK
        | PluginCapabilities::HAS_RESPONSE_STREAM_HOOKS
        | PluginCapabilities::HAS_BODY_BEFORE_AUTHORIZE
        | PluginCapabilities::HAS_BACKEND_PATH_PLUGINS
        | PluginCapabilities::HAS_DEFERRED_ROUTING_HEADER_HOOKS
        | PluginCapabilities::FINAL_BODY_BEFORE_BACKEND_DISPATCH
        | PluginCapabilities::NORMALIZES_BUFFERED_REQUEST_BODY_BEFORE_BEFORE_PROXY
        | PluginCapabilities::DISPATCHES_FINALIZED_REQUEST_EGRESS
        | PluginCapabilities::ENFORCES_FINAL_BACKEND_HEADER_POLICY
        | PluginCapabilities::HAS_QUERY_READING_TRIGGER
        | PluginCapabilities::HAS_AFTER_PROXY_HOOK
        | PluginCapabilities::HAS_TERMINAL_SUMMARY_CONSUMER
        | PluginCapabilities::SNIFFS_NATIVE_GRPC_PREFIX;
    // `geo_restriction` writes `x-geo-country` into `ctx.headers` during
    // `on_request_received` on the materialized path, whereas passthrough holds
    // it in private state until dispatch. If an auth plugin on the same chain
    // also reads `x-geo-country` as a credential header, keep the chain on the
    // materialized path so credential lookup sees the exact same header state.
    let geo_credential_header_overlap = plugins
        .iter()
        .any(|p| is_builtin_named(p, "geo_restriction"))
        && request_headers_to_redact
            .iter()
            .any(|name| name.eq_ignore_ascii_case("x-geo-country"));
    if supports_request_header_passthrough
        && !geo_credential_header_overlap
        && (caps & passthrough_blocked_caps) == 0
        && backend_path.is_empty()
        && grpc_deadline.is_empty()
        && initial_response_header_policy_plugins.is_empty()
    {
        caps |= PluginCapabilities::SUPPORTS_REQUEST_HEADER_PASSTHROUGH;
    } else {
        passthrough_strip_request_headers.clear();
    }
    let mut request_trailer_strip_headers = request_headers_to_redact.clone();
    for header in &owned_request_assertion_headers {
        if !request_trailer_strip_headers
            .iter()
            .any(|known| known.eq_ignore_ascii_case(header))
        {
            request_trailer_strip_headers.push(header.clone());
        }
    }
    PluginPhaseData {
        enforced_request_body_limit,
        enforced_response_body_limit,
        grpc_deadline_plugins: Arc::new(grpc_deadline),
        auth_plugins: Arc::new(auth),
        authorize_plugins: Arc::new(authorize),
        backend_admission_plugins: Arc::new(backend_admission),
        backend_path_plugins: Arc::new(backend_path),
        request_headers_to_redact: Arc::new(request_headers_to_redact),
        passthrough_strip_request_headers: Arc::new(passthrough_strip_request_headers),
        request_trailer_strip_headers: Arc::new(request_trailer_strip_headers),
        owned_request_assertion_headers: Arc::new(owned_request_assertion_headers),
        initial_response_header_policy_plugins: Arc::new(initial_response_header_policy_plugins),
        initial_response_header_policy_names: Arc::new(initial_response_header_policy_names),
        response_trailer_policy_names: Arc::new(response_trailer_policy_names),
        response_trailer_policy_prefixes: Arc::new(response_trailer_policy_prefixes),
        conditional_unbounded_trailer_policy_plugins: Arc::new(
            conditional_unbounded_trailer_policy_plugins,
        ),
        response_committed_plugins: Arc::new(response_committed),
        early_route_total_plan: Arc::new(EarlyRouteTotalPlan::compile(plugins)),
        capabilities: PluginCapabilities(caps),
        response_presentation_policy_digest: (!presentation_policy_unprovable)
            .then(|| presentation_policy_digest(presentation_policy_contributions)),
    }
}

/// Filter a plugin list to only those supporting a given protocol.
fn filter_for_protocol(
    plugins: &[Arc<dyn Plugin>],
    protocol: ProxyProtocol,
) -> Arc<Vec<Arc<dyn Plugin>>> {
    // A WebSocket view drops the HTTP/gRPC-only `response_transformer` but
    // keeps `mesh_route_dispatch`; stand in for a route-header consumer the
    // view lost so the matched rule's route lists still apply to the
    // handshake. A direction the view already has an eligible consumer for
    // (the request side, via `request_transformer`) gets no stand-in, so each
    // list is still applied exactly once.
    let slots = RouteHeaderConsumerStandInSlots::for_view(plugins, protocol);
    let mut filtered = Vec::with_capacity(plugins.len());
    for (index, plugin) in plugins.iter().enumerate() {
        if plugin.supported_protocols().contains(&protocol) {
            filtered.push(Arc::clone(plugin));
        }
        let request = slots.request == Some(index);
        let response = slots.response == Some(index);
        if request || response {
            filtered.push(Arc::new(RouteHeaderConsumerStandIn {
                priority: plugin.priority(),
                request,
                response,
            }) as Arc<dyn Plugin>);
        }
    }
    Arc::new(filtered)
}

/// Config-side state of global `mesh_authz` rows for one generation.
///
/// `managed` is `true` only for the exact reserved row the mesh runtime injects
/// (`id == MESH_AUTHZ_PLUGIN_ID`, `plugin_name == "mesh_authz"`, enabled,
/// global scope) — an operator-authored global `mesh_authz` never satisfies it.
/// `enabled_global` counts every enabled global `mesh_authz` row, managed or
/// operator-authored, which is what makes the presence proof below exact.
fn mesh_authz_global_config_state(config: &GatewayConfig) -> (bool, usize) {
    let mut managed = false;
    let mut enabled_global = 0usize;
    for plugin in &config.plugin_configs {
        if !plugin.enabled
            || plugin.scope != PluginScope::Global
            || plugin.plugin_name != "mesh_authz"
        {
            continue;
        }
        enabled_global += 1;
        if plugin.id == crate::modes::mesh::MESH_AUTHZ_PLUGIN_ID {
            managed = true;
        }
    }
    (managed, enabled_global)
}

/// Decide NodeWaypoint destination-authz readiness from the three generation
/// counts, with no per-connection work.
///
/// The built plugin list holds trait objects, so an instance cannot be traced
/// back to the config row that produced it. Counting closes that gap exactly:
/// the global chain is built from enabled global rows at **most one instance
/// per row** (plus the CORS / mesh-route-dispatch finalizers, neither of which
/// is a `mesh_authz`). Requiring exact equality plus a managed row means the
/// managed instance itself constructed AND survived the TCP protocol filter.
/// Any construction failure, protocol-filter drop, or unexpected extra runtime
/// instance fails closed rather than weakening this proof.
///
/// `pub(crate)` so `_test_support` can pin the "managed row configured but its
/// runtime policy never reached the prebuilt TCP chain" arm directly, without
/// forging a plugin construction failure.
pub(crate) fn node_waypoint_destination_authz_ready_from_counts(
    managed_config_present: bool,
    enabled_global_mesh_authz_configs: usize,
    built_global_tcp_mesh_authz_plugins: usize,
) -> bool {
    managed_config_present
        && enabled_global_mesh_authz_configs > 0
        && built_global_tcp_mesh_authz_plugins == enabled_global_mesh_authz_configs
}

/// Precompute the generation-level NodeWaypoint destination-authz readiness
/// bit against the *actual* prebuilt global TCP protocol entry — the exact
/// entry `plugins_for_protocol` resolves for the dynamically synthesized
/// capture relay proxy, which is never in `config.proxies` and therefore always
/// falls back to the global chain.
///
/// Runs once per plugin-cache generation (build or reload), so the captured
/// connection path only ever reads a `bool`.
fn compute_node_waypoint_destination_authz_ready(
    config: &GatewayConfig,
    global: &HashMap<ProxyProtocol, SharedProtocolEntry>,
) -> bool {
    let (managed, enabled_global) = mesh_authz_global_config_state(config);
    let built = match global.get(&ProxyProtocol::Tcp) {
        Some(entry) => entry
            .plugins
            .iter()
            .filter(|plugin| is_builtin_named(plugin, "mesh_authz"))
            .count(),
        None => 0,
    };
    node_waypoint_destination_authz_ready_from_counts(managed, enabled_global, built)
}

/// Test hook: the NodeWaypoint destination-authz readiness `config` gets when
/// its prebuilt global chain is `globals` (issue #6022).
pub(crate) fn node_waypoint_destination_authz_ready_over_globals_for_test(
    config: &GatewayConfig,
    globals: &[Arc<dyn Plugin>],
) -> bool {
    let tcp = build_protocol_entry(globals, globals, ProxyProtocol::Tcp);
    let global = HashMap::from([(ProxyProtocol::Tcp, tcp)]);
    compute_node_waypoint_destination_authz_ready(config, &global)
}

// ---------------------------------------------------------------------------
// ProtocolSnapshot — bundles protocol-filtered plugins + phase data for
// atomic swap via a single ArcSwap. Ensures a request always reads a
// consistent pair of (plugin list, phase data) for the same config generation.
// ---------------------------------------------------------------------------

/// Per-proxy, per-protocol entry: the filtered plugin list and its derived phase data.
///
/// Built once per cache generation and only ever shared behind an `Arc`
/// ([`SharedProtocolEntry`]): a [`PluginCacheRequestView`] holds that one
/// `Arc`, so building a view costs one reference-count increment however many
/// phase lists the entry carries (issue #7207). Deliberately not `Clone`, so
/// nothing deep-copies an entry by accident.
struct ProtocolEntry {
    plugins: PluginList,
    phase: PluginPhaseData,
    /// [`udp_datagram_policy_digest`] of `plugins`, computed once when the
    /// entry is built. `Some` only for the UDP view.
    udp_datagram_policy_digest: Option<UdpDatagramPolicyDigest>,
    /// Proxy-wide flags precomputed from the full merged proxy (or global)
    /// chain so `request_view()` resolves everything in a single map lookup.
    requires_response_body_buffering: bool,
    requires_request_body_buffering: bool,
    requires_ws_frame_hooks: bool,
    uses_openai_auth_error_envelope: bool,
}

/// The shared handle every protocol map stores and every request view holds.
type SharedProtocolEntry = Arc<ProtocolEntry>;

impl ProtocolEntry {
    /// The entry a request view reads when no protocol entry resolves: every
    /// list empty, no capability bit, no body ceiling, and no provable
    /// response-presentation digest (`None`, never the digest of an empty
    /// chain, so replay consumers fail closed). Built once per process and
    /// shared, so even this fallback allocates nothing per request.
    fn empty_shared() -> SharedProtocolEntry {
        static EMPTY: std::sync::LazyLock<SharedProtocolEntry> = std::sync::LazyLock::new(|| {
            Arc::new(ProtocolEntry {
                plugins: Arc::new(Vec::new()),
                phase: PluginPhaseData {
                    enforced_request_body_limit: None,
                    enforced_response_body_limit: None,
                    grpc_deadline_plugins: Arc::new(Vec::new()),
                    auth_plugins: Arc::new(Vec::new()),
                    authorize_plugins: Arc::new(Vec::new()),
                    backend_admission_plugins: Arc::new(Vec::new()),
                    backend_path_plugins: Arc::new(Vec::new()),
                    request_headers_to_redact: Arc::new(Vec::new()),
                    passthrough_strip_request_headers: Arc::new(Vec::new()),
                    request_trailer_strip_headers: Arc::new(Vec::new()),
                    owned_request_assertion_headers: Arc::new(Vec::new()),
                    initial_response_header_policy_plugins: Arc::new(Vec::new()),
                    initial_response_header_policy_names: Arc::new(Vec::new()),
                    response_trailer_policy_names: Arc::new(Vec::new()),
                    response_trailer_policy_prefixes: Arc::new(Vec::new()),
                    conditional_unbounded_trailer_policy_plugins: Arc::new(Vec::new()),
                    response_committed_plugins: Arc::new(Vec::new()),
                    early_route_total_plan: Arc::default(),
                    capabilities: PluginCapabilities::default(),
                    response_presentation_policy_digest: None,
                },
                udp_datagram_policy_digest: None,
                requires_response_body_buffering: false,
                requires_request_body_buffering: false,
                requires_ws_frame_hooks: false,
                uses_openai_auth_error_envelope: false,
            })
        });
        Arc::clone(&EMPTY)
    }
}

/// All per-proxy protocol data, swapped atomically as one unit.
#[derive(Clone)]
struct ProtocolSnapshot {
    /// proxy_id → (protocol → ProtocolEntry)
    proxy: HashMap<String, HashMap<ProxyProtocol, SharedProtocolEntry>>,
    /// Global fallback: protocol → ProtocolEntry
    global: HashMap<ProxyProtocol, SharedProtocolEntry>,
    /// HTTP plugin view plus the two native-gRPC policies that are compatible
    /// with recognized H3 gRPC-Web requests.
    grpc_web_proxy: HashMap<String, SharedProtocolEntry>,
    /// Global fallback for the composed H3 gRPC-Web view.
    grpc_web_global: SharedProtocolEntry,
    /// Generation-level readiness bit for NodeWaypoint transparent-capture
    /// destination authorization: the mesh-managed `__mesh_authz` reserved
    /// global row is enabled AND its runtime policy is provably present in
    /// `global[Tcp]` — the chain the synthesized capture relay resolves.
    ///
    /// Precomputed here so `build_node_waypoint_capture_relay_entry` and the
    /// captured-connection handler are O(1) bool reads with no config-vector or
    /// plugin-vector scan (hot-path invariant). See
    /// [`compute_node_waypoint_destination_authz_ready`].
    node_waypoint_destination_authz_ready: bool,
}

const ALL_PROXY_PROTOCOLS: [ProxyProtocol; 5] = [
    ProxyProtocol::Http,
    ProxyProtocol::Grpc,
    ProxyProtocol::WebSocket,
    ProxyProtocol::Tcp,
    ProxyProtocol::Udp,
];

/// Tell the operator, once per proxy chain built, that an undeclared custom
/// plugin turns off the early `mesh_route_dispatch` route bound (issue #6008).
fn log_undeclared_early_route_bound_plugin(proxy_id: Option<&str>, plugins: &[Arc<dyn Plugin>]) {
    let Some(plugin) = undeclared_plugin_disabling_early_route_bound(plugins) else {
        return;
    };
    info!(
        scope = %crate::startup::sanitize_startup_scalar(proxy_id.unwrap_or("global")),
        plugin = %crate::startup::sanitize_startup_scalar(plugin),
        "Custom plugin does not declare its request input mutations \
         (`declares_request_input_mutations`); bodies collected before `before_proxy` \
         on this chain get no early `mesh_route_dispatch` route bound"
    );
}

/// Whether the client-selectable `proto` view of `plugins` drops an
/// admission-gating instance that another view of the same chain runs.
///
/// Native gRPC and WebSocket are selected per request from client headers on
/// any HTTP-family route, so a policy that only declares HTTP would otherwise
/// be switched off by the client. Plain HTTP is selected by the client too —
/// by NOT sending a gRPC `Content-Type` — so a route-scoped policy that only
/// declares gRPC is protected the same way
/// ([`view_omits_route_grpc_admission_policy`]). Stream protocols are selected
/// by listener, never by the client, so they are never marked.
///
/// `globals` is the gateway-wide chain that `plugins` was merged from.
fn view_omits_route_admission_policy(
    plugins: &[Arc<dyn Plugin>],
    globals: &[Arc<dyn Plugin>],
    proto: ProxyProtocol,
) -> bool {
    view_omits_http_admission_policy(plugins, proto)
        || view_omits_route_grpc_admission_policy(plugins, globals, proto)
}

/// The `Grpc` / `WebSocket` view omits an admission-gating instance that the
/// HTTP view of the same chain runs (issue #6087). The HTTP view is the
/// reference, so a global instance marks every route.
fn view_omits_http_admission_policy(plugins: &[Arc<dyn Plugin>], proto: ProxyProtocol) -> bool {
    matches!(proto, ProxyProtocol::Grpc | ProxyProtocol::WebSocket)
        && plugins.iter().any(|plugin| {
            let protocols = plugin.supported_protocols();
            plugin.gates_request_admission()
                && protocols.contains(&ProxyProtocol::Http)
                && !protocols.contains(&proto)
        })
}

/// The plain `Http` / `WebSocket` view of a gRPC-intended route omits an
/// admission-gating instance that the route's native-gRPC view runs (issue
/// #6110).
///
/// A route is gRPC-intended when it is itself configured (proxy or
/// proxy-group scope) with an admission-gating plugin that runs on native
/// gRPC but not on the requested flavor, such as `grpc_method_router`. A
/// request on that route that omits the gRPC `Content-Type` would otherwise
/// skip the policy. A GLOBAL gRPC-only instance does not mark a route: it
/// applies to every route, gRPC or not, so it says nothing about any one
/// route's intent, and refusing plain HTTP gateway-wide on its account would
/// take down every non-gRPC route. Global instances are recognized by pointer:
/// each route's merged chain shares the global `Arc`s rather than copies.
fn view_omits_route_grpc_admission_policy(
    plugins: &[Arc<dyn Plugin>],
    globals: &[Arc<dyn Plugin>],
    proto: ProxyProtocol,
) -> bool {
    matches!(proto, ProxyProtocol::Http | ProxyProtocol::WebSocket)
        && plugins.iter().any(|plugin| {
            let protocols = plugin.supported_protocols();
            plugin.gates_request_admission()
                && protocols.contains(&ProxyProtocol::Grpc)
                && !protocols.contains(&proto)
                && !is_global_plugin_instance(plugin, globals)
        })
}

/// Whether `plugin` is one of the gateway-wide `globals` instances (compared by
/// allocation address, ignoring the vtable) rather than one the route itself
/// is configured with.
fn is_global_plugin_instance(plugin: &Arc<dyn Plugin>, globals: &[Arc<dyn Plugin>]) -> bool {
    let instance = Arc::as_ptr(plugin) as *const ();
    globals
        .iter()
        .any(|global| std::ptr::eq(Arc::as_ptr(global) as *const (), instance))
}

/// Global `stdout_logging` instances a route-miss summary is delivered to.
///
/// Keyed on the registered built-in type, never the reported name, so a custom
/// plugin reporting `stdout_logging` is not handed proxy-less summaries. An
/// instance with an execution trigger is skipped: nothing evaluated its
/// trigger for a request that never reached a plugin phase.
fn collect_unrouted_transaction_log_plugins(globals: &[Arc<dyn Plugin>]) -> Option<PluginList> {
    let sinks: Vec<Arc<dyn Plugin>> = globals
        .iter()
        .filter(|plugin| {
            is_builtin_named(plugin, "stdout_logging")
                && !plugin.has_execution_trigger()
                && plugin.supported_protocols().contains(&ProxyProtocol::Http)
        })
        .cloned()
        .collect();
    (!sinks.is_empty()).then(|| Arc::new(sinks))
}

/// Only registered global correlation policies may run without a matched
/// proxy. Keep their lifecycle order and priority wrappers.
fn collect_unrouted_correlation_plugins(globals: &[Arc<dyn Plugin>]) -> Option<PluginList> {
    let policies: Vec<Arc<dyn Plugin>> = globals
        .iter()
        .filter(|plugin| is_builtin_named(plugin, "correlation_id"))
        .cloned()
        .collect();
    (!policies.is_empty()).then(|| Arc::new(policies))
}

fn build_protocol_entry(
    plugins: &[Arc<dyn Plugin>],
    globals: &[Arc<dyn Plugin>],
    proto: ProxyProtocol,
) -> SharedProtocolEntry {
    let filtered = filter_for_protocol(plugins, proto);
    let mut phase = build_phase_data(&filtered);
    if view_omits_route_admission_policy(plugins, globals, proto) {
        phase.capabilities.0 |= PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY;
    }
    let udp_datagram_policy_digest =
        (proto == ProxyProtocol::Udp).then(|| udp_datagram_policy_digest(&filtered));
    Arc::new(ProtocolEntry {
        plugins: filtered,
        phase,
        udp_datagram_policy_digest,
        requires_response_body_buffering: plugins
            .iter()
            .any(|p| p.requires_response_body_buffering()),
        requires_request_body_buffering: plugins
            .iter()
            .any(|p| p.requires_request_body_buffering()),
        requires_ws_frame_hooks: plugins.iter().any(|p| p.requires_websocket_framing()),
        uses_openai_auth_error_envelope: proxy_has_openai_auth_error_envelope_plugin(plugins),
    })
}

const H3_GRPC_WEB_NATIVE_POLICY_PLUGINS: [&str; 2] = ["grpc_method_router", "grpc_deadline"];

/// Whether `plugin` is one of the registered native-gRPC policies the composed
/// gRPC-Web view runs. Keyed on the built-in type, so a custom plugin
/// reporting one of these names neither joins the view nor exempts it from
/// the admission refusal (issue #6022).
fn is_grpc_web_native_policy(plugin: &Arc<dyn Plugin>) -> bool {
    H3_GRPC_WEB_NATIVE_POLICY_PLUGINS
        .iter()
        .any(|name| is_builtin_named(plugin, name))
}

fn build_grpc_web_protocol_entry(plugins: &[Arc<dyn Plugin>]) -> SharedProtocolEntry {
    // The merged proxy list is already in configured priority/config order.
    // Filtering it once preserves that order, retains every ordinary HTTP
    // guardrail, and includes each compatible native-gRPC policy instance at
    // most once even if a future implementation supports both protocols.
    let composed = Arc::new(
        plugins
            .iter()
            .filter(|plugin| {
                plugin.supported_protocols().contains(&ProxyProtocol::Http)
                    || (is_grpc_web_native_policy(plugin)
                        && plugin.supported_protocols().contains(&ProxyProtocol::Grpc))
            })
            .cloned()
            .collect::<Vec<_>>(),
    );
    let mut phase = build_phase_data(&composed);
    if grpc_web_view_omits_grpc_admission_policy(plugins) {
        phase.capabilities.0 |= PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY;
    }
    Arc::new(ProtocolEntry {
        plugins: composed,
        phase,
        udp_datagram_policy_digest: None,
        requires_response_body_buffering: plugins
            .iter()
            .any(|p| p.requires_response_body_buffering()),
        requires_request_body_buffering: plugins
            .iter()
            .any(|p| p.requires_request_body_buffering()),
        requires_ws_frame_hooks: plugins.iter().any(|p| p.requires_websocket_framing()),
        uses_openai_auth_error_envelope: proxy_has_openai_auth_error_envelope_plugin(plugins),
    })
}

/// Whether the composed gRPC-Web view of `plugins` drops an admission-gating
/// instance that runs on native gRPC (issue #6110).
///
/// The composed view keeps every HTTP plugin plus only the native-gRPC
/// policies it can run (`grpc_method_router`, `grpc_deadline`). A gRPC-only
/// gating instance outside that set, such as a custom gRPC authentication
/// plugin, would not run, while gateway translation (or a backend that speaks
/// gRPC-Web itself) still reaches the gRPC service. Unlike plain HTTP, a
/// gRPC-Web request DECLARES gRPC intent, so a GLOBAL instance counts too, the
/// same way a global HTTP-only instance marks every route's native-gRPC view.
fn grpc_web_view_omits_grpc_admission_policy(plugins: &[Arc<dyn Plugin>]) -> bool {
    plugins.iter().any(|plugin| {
        let protocols = plugin.supported_protocols();
        plugin.gates_request_admission()
            && protocols.contains(&ProxyProtocol::Grpc)
            && !protocols.contains(&ProxyProtocol::Http)
            && !is_grpc_web_native_policy(plugin)
    })
}

/// Test hook: whether the composed gRPC-Web view built from `plugins` is
/// marked [`PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY`] (issue #6110).
/// The global gRPC-Web view is built from the global chain exactly this way.
pub(crate) fn grpc_web_view_omits_admission_policy_for_test(plugins: &[Arc<dyn Plugin>]) -> bool {
    build_grpc_web_protocol_entry(plugins)
        .phase
        .capabilities
        .has(PluginCapabilities::OMITS_ROUTE_ADMISSION_POLICY)
}

/// Tell the operator, once per global chain built, that a GLOBAL gRPC-only
/// admission-gating instance (such as `grpc_method_router`) does not make any
/// route gRPC-only (issue #6110).
///
/// A global instance says nothing about one route's intent, so plain HTTP is
/// not refused on its account (see
/// [`view_omits_route_grpc_admission_policy`]). A backend that also serves
/// its methods over plain HTTP (Connect `application/json` or
/// `application/connect+proto`, grpc-gateway transcoding) is therefore
/// reachable without the policy. Attaching the plugin to the route closes
/// that.
fn log_global_grpc_only_admission_plugins(globals: &[Arc<dyn Plugin>]) {
    let Some(plugin) = globals.iter().find(|plugin| {
        let protocols = plugin.supported_protocols();
        plugin.gates_request_admission()
            && protocols.contains(&ProxyProtocol::Grpc)
            && !protocols.contains(&ProxyProtocol::Http)
    }) else {
        return;
    };
    warn!(
        plugin = %crate::startup::sanitize_startup_scalar(plugin.name()),
        "A global gRPC-only admission plugin applies to native gRPC (and gRPC-Web) \
         requests only; it does not constrain plain HTTP, Connect, or transcoded calls \
         to the same methods. Attach it to a proxy or proxy group to make that route \
         gRPC-only"
    );
}

/// Unwrap any cache-owned wrapper (`PluginInstanceWrapper`, `DeferredCorsPlugin`)
/// so capability inspection reads the underlying plugin's own declarations
/// (for example, a triggered response-only plugin's `lifecycle_hooks()` rather
/// than the wrapper's `PluginHooks::ALL`).
fn unwrap_cache_wrapper<'a>(mut plugin: &'a (dyn Plugin + 'static)) -> &'a (dyn Plugin + 'static) {
    while let Some(CacheOwnedPlugin::Wraps(inner)) = cache_owned_plugin(plugin) {
        plugin = inner;
    }
    plugin
}

/// If `plugin` is a custom plugin that runs in the request phase, is not
/// flagged as auth or admission-gating, and runs on HTTP while omitting native
/// gRPC and/or WebSocket, return `(omits_grpc, omits_websocket)`.
///
/// Built-in plugins, auth/admission-gating plugins, non-request-phase plugins
/// (response/log-only), stream-only plugins, and plugins that already declare
/// both gRPC and WebSocket support return `None` (#7811).
fn unprotected_custom_request_plugin_omitted_protocols(
    plugin: &(dyn Plugin + 'static),
) -> Option<(bool, bool)> {
    let inner = unwrap_cache_wrapper(plugin);
    if crate::plugins::is_builtin_plugin(inner)
        || inner.is_auth_plugin()
        || inner.gates_request_admission()
    {
        return None;
    }
    let hooks = inner.lifecycle_hooks();
    let runs_in_request_phase = inner.is_authorize_plugin()
        || hooks.contains(crate::plugins::PluginHooks::ON_REQUEST_RECEIVED)
        || hooks.contains(crate::plugins::PluginHooks::BEFORE_PROXY)
        || inner.requires_grpc_deadline_preflight()
        || inner.requires_request_body_buffering()
        || inner.requires_request_body_before_authenticate()
        || inner.requires_request_body_before_authorize()
        || inner.requires_request_body_before_before_proxy()
        || inner.normalizes_buffered_request_body_before_before_proxy()
        || inner.validates_client_request_body_contract()
        || inner.modifies_request_headers()
        || inner.modifies_request_body()
        || inner.enforces_finalized_request_policy()
        || inner.requires_final_request_body_before_backend_dispatch()
        || inner.needs_final_request_body_context()
        || inner.dispatches_finalized_request_egress()
        || inner.enforces_final_backend_header_policy()
        || inner.requires_backend_path_resolution()
        || inner.is_backend_admission_plugin()
        || inner.enforced_request_body_limit().is_some();
    if !runs_in_request_phase {
        return None;
    }
    let protocols = inner.supported_protocols();
    if !protocols.contains(&ProxyProtocol::Http) {
        return None;
    }
    let omits_grpc = !protocols.contains(&ProxyProtocol::Grpc);
    let omits_websocket = !protocols.contains(&ProxyProtocol::WebSocket);
    (omits_grpc || omits_websocket).then_some((omits_grpc, omits_websocket))
}

/// Emit a one-time structured `WARN` per custom plugin in this cache build
/// that runs in the request phase, is not flagged auth/admission-gating, and
/// omits native gRPC and/or WebSocket support (#7811).
///
/// Does not change which plugins run in any view; only alerts operators once
/// per cache build (not per request) and explains how to opt in.
fn log_unprotected_custom_request_plugins<'a>(
    globals: &'a [Arc<dyn Plugin>],
    proxy_chains: impl IntoIterator<Item = &'a [Arc<dyn Plugin>]>,
) {
    let mut warned: std::collections::BTreeMap<&'a str, (bool, bool)> =
        std::collections::BTreeMap::new();
    for plugin in globals
        .iter()
        .chain(proxy_chains.into_iter().flat_map(|chain| chain.iter()))
    {
        let Some((omits_grpc, omits_websocket)) =
            unprotected_custom_request_plugin_omitted_protocols(plugin.as_ref())
        else {
            continue;
        };
        let entry = warned.entry(plugin.name()).or_insert((false, false));
        entry.0 |= omits_grpc;
        entry.1 |= omits_websocket;
    }
    for (plugin_name, (omits_grpc, omits_websocket)) in warned {
        let omitted_protocols = match (omits_grpc, omits_websocket) {
            (true, true) => "grpc,websocket",
            (true, false) => "grpc",
            (false, true) => "websocket",
            (false, false) => continue,
        };
        warn!(
            plugin = %crate::startup::sanitize_plugin_identifier(plugin_name),
            omitted_protocols,
            "Custom request-phase plugin is not flagged as auth or admission-gating and \
             does not declare gRPC/WebSocket support; it will be skipped silently on \
             omitted client-selected protocol views. Override `supported_protocols()` \
             (for example `HTTP_FAMILY_PROTOCOLS` or `ALL_PROTOCOLS`) if the plugin \
             handles those flavors, override `gates_request_admission()` (or \
             `is_auth_plugin()`) to return `true` so unsupported flavors are refused \
             (`route_protocol_admission`), or narrow `lifecycle_hooks()` and \
             `is_authorize_plugin()` if the plugin does not enforce request policy"
        );
    }
}

/// Test hook: invoke [`log_unprotected_custom_request_plugins`] directly over
/// synthetic global and per-proxy chains (#7811).
pub(crate) fn log_unprotected_custom_request_plugins_for_test(
    globals: &[Arc<dyn Plugin>],
    proxy_chains: &[&[Arc<dyn Plugin>]],
) {
    log_unprotected_custom_request_plugins(globals, proxy_chains.iter().copied());
}

/// Build the full protocol snapshot from the plugin map + global fallback.
fn build_protocol_snapshot(
    config: &GatewayConfig,
    proxy_map: &ProxyPluginMap,
    globals: &[Arc<dyn Plugin>],
) -> ProtocolSnapshot {
    let mut proxy = HashMap::with_capacity(proxy_map.len());
    let mut grpc_web_proxy = HashMap::with_capacity(proxy_map.len());
    for (proxy_id, plugins) in proxy_map {
        let mut inner = HashMap::with_capacity(ALL_PROXY_PROTOCOLS.len());
        for &proto in &ALL_PROXY_PROTOCOLS {
            let entry = build_protocol_entry(plugins, globals, proto);
            if !entry.phase.auth_plugins.is_empty()
                && entry
                    .phase
                    .auth_plugins
                    .iter()
                    .all(|plugin| plugin.has_execution_trigger())
                && !entry
                    .phase
                    .auth_plugins
                    .iter()
                    .all(|plugin| plugin.admits_missing_credential())
            {
                warn!(
                    proxy_id = %crate::startup::sanitize_startup_scalar(proxy_id),
                    protocol = ?proto,
                    "Every authentication instance is trigger-gated; requests matching no \
                     authentication trigger are unauthenticated"
                );
            }
            inner.insert(proto, entry);
        }
        proxy.insert(proxy_id.clone(), inner);
        grpc_web_proxy.insert(proxy_id.clone(), build_grpc_web_protocol_entry(plugins));
        log_undeclared_early_route_bound_plugin(Some(proxy_id.as_str()), plugins);
    }

    let mut global = HashMap::with_capacity(ALL_PROXY_PROTOCOLS.len());
    for &proto in &ALL_PROXY_PROTOCOLS {
        global.insert(proto, build_protocol_entry(globals, globals, proto));
    }
    log_undeclared_early_route_bound_plugin(None, globals);
    log_global_grpc_only_admission_plugins(globals);
    log_unprotected_custom_request_plugins(
        globals,
        proxy_map.values().map(|plugins| plugins.as_slice()),
    );

    let grpc_web_global = build_grpc_web_protocol_entry(globals);

    let node_waypoint_destination_authz_ready =
        compute_node_waypoint_destination_authz_ready(config, &global);

    ProtocolSnapshot {
        proxy,
        global,
        grpc_web_proxy,
        grpc_web_global,
        node_waypoint_destination_authz_ready,
    }
}

/// Collect all JWKS URIs actively referenced by `jwks_auth` plugin instances
/// across all proxies and global plugins. Used to clean up stale JWKS cache
/// entries (and abort their background refresh tasks) on config reload.
fn collect_active_jwks_requirements(
    proxy_map: &ProxyPluginMap,
    globals: &[Arc<dyn Plugin>],
) -> HashMap<String, JwksRefreshRequirement> {
    let mut requirements = HashMap::new();
    for plugin in globals
        .iter()
        .chain(proxy_map.values().flat_map(|plugins| plugins.iter()))
    {
        for (uri, requirement) in plugin.active_jwks_refresh_requirements() {
            requirements
                .entry(uri)
                .and_modify(|current: &mut JwksRefreshRequirement| {
                    *current = current.strictest(requirement)
                })
                .or_insert(requirement);
        }
    }
    requirements
}

thread_local! {
    /// One-shot seam: reject a staged PluginCache after JWKS background startup
    /// on the requesting test thread. Thread-local state prevents an unrelated
    /// parallel PluginCache test from consuming the injected rejection.
    static REJECT_AFTER_JWKS_STARTUP_FOR_TEST: Cell<bool> = const { Cell::new(false) };
}

/// Arm a single post-JWKS-startup rejection for the next staged PluginCache
/// build. Consumed once by [`reject_after_jwks_startup_if_requested_for_test`].
#[doc(hidden)]
pub fn request_reject_after_jwks_startup_for_test() {
    REJECT_AFTER_JWKS_STARTUP_FOR_TEST.with(|requested| requested.set(true));
}

fn reject_after_jwks_startup_if_requested_for_test() -> Result<(), String> {
    let requested = REJECT_AFTER_JWKS_STARTUP_FOR_TEST.with(|requested| requested.replace(false));
    if requested {
        Err(
            "test-injected rejection after JWKS background startup (unpublished policy must not stick)"
                .to_string(),
        )
    } else {
        Ok(())
    }
}

/// Restores process-wide JWKS refresh/max-stale policy to a previously
/// published generation when a staged PluginCache is discarded.
///
/// Candidate construction may tighten shared stores (and replace refresh
/// workers) before publication. Dropping this guard without [`Self::disarm`]
/// reconciles the exact published requirements after the candidate maps have
/// been dropped, so a rejected generation cannot leave unpublished policy on
/// the still-live cache. Disarm only after the candidate has been published;
/// callers then call [`PluginCache::retain_active_uris_for_inner`] with the
/// committed generation (including relaxations).
pub(crate) struct StagedJwksPolicyRollback {
    restore: Option<HashMap<String, JwksRefreshRequirement>>,
}

impl StagedJwksPolicyRollback {
    /// Capture the exact JWKS requirements of a still-published generation.
    pub(crate) fn for_published(inner: &PluginCacheInner) -> Self {
        Self {
            restore: Some(collect_active_jwks_requirements(
                &inner.proxy_plugins,
                &inner.global_plugins,
            )),
        }
    }

    /// Initial startup has no published generation; a failed stage retires any
    /// stores the candidate acquired.
    pub(crate) fn empty() -> Self {
        Self {
            restore: Some(HashMap::new()),
        }
    }

    /// Successful publication path: leave shared-store policy alone until the
    /// caller reconciles the committed generation.
    pub(crate) fn disarm(mut self) {
        self.restore = None;
    }
}

impl Drop for StagedJwksPolicyRollback {
    fn drop(&mut self) {
        if let Some(requirements) = self.restore.take() {
            retain_active_requirements(&requirements);
        }
    }
}

/// Stage fallible background setup for every distinct plugin instance in a
/// not-yet-published generation. Workers must remain dormant until
/// [`commit_background_tasks`] runs after atomic installation; failure here
/// drops the staged maps and cancels any gated tasks without side effects.
fn start_background_tasks(
    proxy_map: &ProxyPluginMap,
    globals: &[Arc<dyn Plugin>],
) -> Result<(), String> {
    let mut started = HashSet::new();
    for plugin in globals
        .iter()
        .chain(proxy_map.values().flat_map(|plugins| plugins.iter()))
    {
        let pointer = Arc::as_ptr(plugin) as *const () as usize;
        if started.insert(pointer) {
            plugin.start_background_tasks().map_err(|error| {
                format!(
                    "plugin {:?} background startup failed: {error}",
                    plugin.name()
                )
            })?;
        }
    }
    Ok(())
}

/// Release staged workers and publish process-global sink state after the
/// generation has been installed. Must stay infallible and idempotent.
fn commit_background_tasks(proxy_map: &ProxyPluginMap, globals: &[Arc<dyn Plugin>]) {
    let generation = || {
        globals
            .iter()
            .chain(proxy_map.values().flat_map(|plugins| plugins.iter()))
    };
    let mut committed = HashSet::new();
    for plugin in generation() {
        let pointer = Arc::as_ptr(plugin) as *const () as usize;
        if committed.insert(pointer) {
            plugin.commit_background_tasks();
        }
    }
    // Instance commit publishes the `/charges` projection while at least one
    // enabled api_chargeback exists. A generation with zero instances has no
    // plugin callback, so publish absence explicitly after atomic installation
    // (never during candidate construction/validation).
    if !includes_api_chargeback(generation()) {
        crate::plugins::api_chargeback::publish_render_schema_absence();
    }
}

/// Whether `plugins` include a registered `api_chargeback`, whose commit
/// publishes the `/charges` projection. A custom plugin reporting that name
/// publishes nothing, so it must not suppress the absence publication (issue
/// #6022).
pub(crate) fn includes_api_chargeback<'a>(
    plugins: impl IntoIterator<Item = &'a Arc<dyn Plugin>>,
) -> bool {
    plugins
        .into_iter()
        .any(|plugin| is_builtin_named(plugin, "api_chargeback"))
}

// All plugin-cache state swapped as a single unit so a single load observes
// either the old generation or the new generation, never a partial rebuild.
thread_local! {
    /// Reusable scratch buffer for `namespace|proxy_id` runtime keys used by the
    /// per-request plugin-cache accessors.
    ///
    /// Every borrow is strictly synchronous within a single accessor call, is
    /// never held across an `await`, and never re-enters: the callee lookups
    /// take the key by `&str` and return owned/cloned data (`Arc` clones or
    /// `Copy` values), so nothing escapes borrowing this buffer. This keeps the
    /// request hot path allocation-free in steady state.
    static PROXY_KEY_BUF: std::cell::RefCell<String> =
        std::cell::RefCell::new(String::with_capacity(64));
}

pub(crate) struct PluginCacheInner {
    /// proxy_id -> pre-resolved plugin list (global + proxy-scoped, merged).
    ///
    /// `pub(crate)` so external namespace-prune coverage can assert key presence
    /// through [`crate::_test_support`] without a binary-only dead helper.
    pub(crate) proxy_plugins: ProxyPluginMap,
    /// Fallback: global plugins only (for proxies with no scoped overrides).
    global_plugins: PluginList,
    /// Global `stdout_logging` instances without an execution trigger, in
    /// configured order: the access logs a request that matched no proxy
    /// (route-miss `404`) is delivered to. `None` when there are none, so the
    /// route-miss arm pays one pointer check and nothing else. Trigger-gated
    /// instances are excluded because no request hook evaluated their trigger.
    unrouted_transaction_log_plugins: Option<PluginList>,
    /// Global correlation policies in lifecycle order. `None` keeps a route
    /// miss to one pointer check without header materialization or allocation.
    unrouted_correlation_plugins: Option<PluginList>,
    /// Pre-computed: does any plugin for this proxy require response body buffering?
    requires_buffering: BufferingMap,
    /// Whether global-only plugins require response body buffering (fallback).
    global_requires_buffering: bool,
    /// Pre-computed: does any plugin for this proxy ever require request body
    /// buffering?
    requires_request_buffering: RequestBufferingMap,
    /// Whether global-only plugins require request body buffering (fallback).
    global_requires_request_buffering: bool,
    /// Pre-computed per-protocol plugin lists + phase data (auth plugin lists,
    /// capability bitsets).
    protocol_snapshot: ProtocolSnapshot,
    /// Pre-computed: does any plugin require parser policy or message hooks?
    requires_ws_frame: WsFrameMap,
    /// Whether global-only plugins require parsed WebSocket framing (fallback).
    global_requires_ws_frame: bool,
    /// Pre-computed: does any plugin on this proxy require OpenAI-shaped auth
    /// rejects ahead of the AI gateway plugins?
    openai_auth_error_envelope: OpenAiAuthErrorEnvelopeMap,
    /// Whether global-only plugins require the OpenAI auth error envelope.
    global_openai_auth_error_envelope: bool,
    /// Shared proxy-group plugin instances, keyed by plugin_config_id. Kept
    /// across incremental updates so rebuilt proxies can keep sharing state
    /// with unchanged proxies when the proxy-group config itself did not change.
    proxy_group_plugins: ProxyGroupInstanceMap,
    /// Stable adaptive-concurrency policies keyed by namespace + plugin config
    /// ID. Replacement plugin objects share these limiters so live permits and
    /// learned target state remain coherent across cache generations.
    adaptive_concurrency_instances: AdaptiveConcurrencyInstanceMap,
    /// Live geo plugin instances keyed by stable config identity. This lets an
    /// accepted MMDB-only validation generation replace exactly the geo
    /// snapshots while retaining every unrelated stateful plugin instance.
    country_mmdb_instances: CountryMmdbPluginInstanceMap,
    /// Deduplicated immutable MMDB bytes retained by this cache generation.
    country_mmdb_snapshot_bytes: u64,
    /// Stable process-local TCP throttle accounting keyed by namespace +
    /// plugin config ID. Replacement plugin objects share these maps so live
    /// connection permits remain counted across cache generations.
    tcp_connection_throttle_instances: TcpConnectionThrottleInstanceMap,
    /// Per-proxy lifecycle ownership generations published with this cache
    /// generation. A proxy ID that remains continuously present keeps its
    /// generation; leaving and later returning advances it so delete→recreate
    /// cannot share cooldown/recovery/window ownership with in-flight samples
    /// admitted under the prior incarnation.
    proxy_lifecycle_generations: HashMap<String, u64>,
    /// Persistent monotonic high-water mark for lifecycle generation allocation.
    /// Survives empty active maps so remove-to-empty then identical-ID recreate
    /// cannot reuse a prior generation.
    proxy_lifecycle_generation_high_water: u64,
    /// Active `__mesh_bpf_metrics` scrape exporter for this generation, or
    /// `None` when the plugin is not present in the published configuration.
    /// Authenticated `/metrics` appends this exactly once per scrape via a
    /// single `ArcSwap` load — never by scanning plugins and never by
    /// retaining a stale removed/replaced instance across reloads.
    mesh_bpf_metrics_exporter: Option<crate::plugins::mesh::bpf_metrics::MeshBpfMetricsExporter>,
    /// Precreated aggregate rows are pinned before this generation is visible.
    /// Dropping a rejected stage releases unused rows and their byte budget.
    chargeback_overflow: Option<Arc<crate::plugins::api_chargeback::OverflowReservation>>,
}

/// Advance or assign per-proxy lifecycle ownership generations for `config`.
///
/// Continuously present proxy IDs keep their previous generation. IDs absent
/// from `previous` (new or recreated after removal) receive a fresh monotonic
/// generation allocated from `previous_high_water` so an empty active map
/// cannot reset the allocator and reuse incarnations.
///
/// Integer exhaustion fails closed with `Err` rather than wrapping, saturating,
/// or panicking.
pub(crate) fn build_proxy_lifecycle_generations(
    previous: &HashMap<String, u64>,
    previous_high_water: u64,
    config: &GatewayConfig,
) -> Result<(HashMap<String, u64>, u64), String> {
    build_proxy_lifecycle_generations_with_advances(
        previous,
        previous_high_water,
        config,
        &HashSet::new(),
    )
}

fn build_proxy_lifecycle_generations_with_advances(
    previous: &HashMap<String, u64>,
    previous_high_water: u64,
    config: &GatewayConfig,
    advance_proxy_keys: &HashSet<String>,
) -> Result<(HashMap<String, u64>, u64), String> {
    let mut next = HashMap::with_capacity(config.proxies.len());
    let previous_max = previous.values().copied().max().unwrap_or(0);
    let mut high = previous_high_water.max(previous_max);
    for proxy in &config.proxies {
        // Lifecycle ownership is keyed by the namespace-qualified runtime key
        // (`namespace|id`) so the same proxy id in two tenants owns independent
        // generations and cannot share, advance, or retain the other's state.
        let key = proxy_runtime_key(proxy);
        if !advance_proxy_keys.contains(key.as_str())
            && let Some(&generation) = previous.get(key.as_str())
        {
            next.insert(key, generation);
        } else {
            high = high
                .checked_add(1)
                .ok_or_else(|| "proxy lifecycle generation counter exhausted".to_string())?;
            next.insert(key, high);
        }
    }
    Ok((next, high))
}

/// The global chain without its registered `adaptive_concurrency` instances,
/// which an adaptive-only rebuild replaces. A custom plugin reporting that
/// name is not one of them and keeps its place (issue #6022).
pub(crate) fn globals_without_adaptive_concurrency(
    globals: &[Arc<dyn Plugin>],
) -> Vec<Arc<dyn Plugin>> {
    globals
        .iter()
        .filter(|plugin| !is_builtin_named(plugin, "adaptive_concurrency"))
        .cloned()
        .collect()
}

/// Whether the effective set of `proxy_alerts` instances changed for one
/// continuously present proxy. This catches proxy-group leave/rejoin without
/// resetting alert ownership for unrelated edits to the same proxy.
pub(crate) fn proxy_alerts_instances_changed(
    previous: &[Arc<dyn Plugin>],
    next: &[Arc<dyn Plugin>],
) -> bool {
    let instance_ids = |plugins: &[Arc<dyn Plugin>]| -> HashSet<usize> {
        plugins
            .iter()
            .filter(|plugin| is_builtin_named(plugin, "proxy_alerts"))
            .map(|plugin| Arc::as_ptr(plugin) as *const () as usize)
            .collect()
    };
    instance_ids(previous) != instance_ids(next)
}

/// Extract the active `__mesh_bpf_metrics` scrape exporter from a global
/// plugin list. At most one enabled global instance is accepted — duplicates
/// would double-emit series on `/metrics`.
fn extract_mesh_bpf_metrics_exporter(
    global_plugins: &[Arc<dyn Plugin>],
) -> Result<Option<crate::plugins::mesh::bpf_metrics::MeshBpfMetricsExporter>, String> {
    let mut found = None;
    for plugin in global_plugins {
        let Some(exporter) = plugin.mesh_bpf_metrics_exporter() else {
            continue;
        };
        if found.is_some() {
            return Err(
                "at most one enabled global __mesh_bpf_metrics instance is permitted \
                 (duplicate instances would double-emit Prometheus series)"
                    .to_string(),
            );
        }
        found = Some(exporter);
    }
    Ok(found)
}

impl PluginCacheInner {
    /// Admission-time ownership generation for `(namespace, proxy_id)`, or
    /// `None` when the proxy is absent from this published cache generation.
    ///
    /// Zero allocation beyond the reusable thread-local key buffer; the result
    /// is `Copy` so nothing borrows the buffer.
    pub(crate) fn proxy_lifecycle_generation(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> Option<u64> {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.proxy_lifecycle_generations.get(key.as_str()).copied()
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        proxy_plugins: ProxyPluginMap,
        global_plugins: PluginList,
        requires_buffering: BufferingMap,
        global_requires_buffering: bool,
        requires_request_buffering: RequestBufferingMap,
        global_requires_request_buffering: bool,
        protocol_snapshot: ProtocolSnapshot,
        requires_ws_frame: WsFrameMap,
        global_requires_ws_frame: bool,
        openai_auth_error_envelope: OpenAiAuthErrorEnvelopeMap,
        global_openai_auth_error_envelope: bool,
        proxy_group_plugins: ProxyGroupInstanceMap,
        adaptive_concurrency_instances: AdaptiveConcurrencyInstanceMap,
        country_mmdb_instances: CountryMmdbPluginInstanceMap,
        country_mmdb_snapshot_bytes: u64,
        tcp_connection_throttle_instances: TcpConnectionThrottleInstanceMap,
        proxy_lifecycle_generations: HashMap<String, u64>,
        proxy_lifecycle_generation_high_water: u64,
        mesh_bpf_metrics_exporter: Option<
            crate::plugins::mesh::bpf_metrics::MeshBpfMetricsExporter,
        >,
        chargeback_overflow: Option<Arc<crate::plugins::api_chargeback::OverflowReservation>>,
    ) -> Self {
        let unrouted_transaction_log_plugins =
            collect_unrouted_transaction_log_plugins(global_plugins.as_slice());
        let unrouted_correlation_plugins =
            collect_unrouted_correlation_plugins(global_plugins.as_slice());
        Self {
            proxy_plugins,
            global_plugins,
            unrouted_transaction_log_plugins,
            unrouted_correlation_plugins,
            requires_buffering,
            global_requires_buffering,
            requires_request_buffering,
            global_requires_request_buffering,
            protocol_snapshot,
            requires_ws_frame,
            global_requires_ws_frame,
            openai_auth_error_envelope,
            global_openai_auth_error_envelope,
            proxy_group_plugins,
            adaptive_concurrency_instances,
            country_mmdb_instances,
            country_mmdb_snapshot_bytes,
            tcp_connection_throttle_instances,
            proxy_lifecycle_generations,
            proxy_lifecycle_generation_high_water,
            mesh_bpf_metrics_exporter,
            chargeback_overflow,
        }
    }

    pub(crate) fn prepare_adaptive_concurrency_generations(&self) {
        for instance in self.adaptive_concurrency_instances.values() {
            instance
                .limiter
                .prepare_policy_generation(instance.generation, instance.reset_tracking_space);
        }
    }

    pub(crate) fn commit_adaptive_concurrency_generations(&self) {
        for instance in self.adaptive_concurrency_instances.values() {
            instance.limiter.commit_policy_generation(
                instance.generation,
                Arc::clone(&instance.config),
                instance.reset_tracking_space,
            );
        }
    }

    pub(crate) fn prepare_adaptive_concurrency_lb_generation(
        &self,
        generation: u64,
        current: &crate::load_balancer::LoadBalancerCacheInner,
        replacement: &crate::load_balancer::LoadBalancerCacheInner,
    ) {
        for instance in self.adaptive_concurrency_instances.values() {
            let reset_tracking_space =
                adaptive_concurrency_lb_key_space_changed(instance, current, replacement);
            instance
                .limiter
                .prepare_lb_generation(generation, reset_tracking_space);
        }
    }

    pub(crate) fn commit_adaptive_concurrency_lb_generation(
        &self,
        generation: u64,
        current: &crate::load_balancer::LoadBalancerCacheInner,
        replacement: &crate::load_balancer::LoadBalancerCacheInner,
    ) {
        for instance in self.adaptive_concurrency_instances.values() {
            let reset_tracking_space =
                adaptive_concurrency_lb_key_space_changed(instance, current, replacement);
            instance
                .limiter
                .commit_lb_generation(generation, reset_tracking_space);
        }
    }

    /// Merged (global + proxy-scoped) plugin list for `proxy_key`.
    ///
    /// `proxy_key` is the composed `namespace|proxy_id` runtime key, never a
    /// bare proxy ID — see [`Self::protocol_entry`] for why that distinction is
    /// load bearing.
    pub(crate) fn get_plugins(&self, proxy_key: &str) -> Arc<Vec<Arc<dyn Plugin>>> {
        if let Some(plugins) = self.proxy_plugins.get(proxy_key) {
            Arc::clone(plugins)
        } else {
            Arc::clone(&self.global_plugins)
        }
    }

    /// Whether this generation can enforce NodeWaypoint transparent-capture
    /// destination authorization.
    ///
    /// O(1) read of a bit precomputed at cache construction/reload — the
    /// captured-connection path must never re-derive this by scanning
    /// `config.plugin_configs` or the built plugin chain.
    #[inline]
    pub(crate) fn node_waypoint_destination_authz_ready(&self) -> bool {
        self.protocol_snapshot.node_waypoint_destination_authz_ready
    }

    /// Global access logs for a request that matched no proxy, or `None` when
    /// this generation has none. Precomputed at cache construction; an
    /// `Arc` clone on a route miss, nothing when no global logger exists.
    #[inline]
    pub(crate) fn unrouted_transaction_log_plugins(&self) -> Option<Arc<Vec<Arc<dyn Plugin>>>> {
        self.unrouted_transaction_log_plugins.clone()
    }

    #[inline]
    pub(crate) fn unrouted_correlation_plugins(&self) -> Option<PluginList> {
        self.unrouted_correlation_plugins.clone()
    }

    /// Per-protocol entry for one proxy, falling back to the global entry when
    /// the proxy has no protocol-scoped override.
    ///
    /// `proxy_key` MUST be the composed `namespace|proxy_id` runtime key
    /// produced by [`write_namespaced_runtime_key`]. The protocol snapshot is
    /// keyed that way, so a bare proxy ID never matches a proxy entry and
    /// silently resolves to the GLOBAL entry instead — a cross-tenant policy
    /// fail-open with no error and no log. Request paths holding a `Proxy`
    /// should go through [`Self::request_view`],
    /// [`Self::grpc_web_request_view`], or a namespace-taking accessor such as
    /// [`Self::initial_response_header_policy_plugins`] instead of passing
    /// `proxy.id` here.
    fn protocol_entry(
        &self,
        proxy_key: &str,
        protocol: ProxyProtocol,
    ) -> Option<&SharedProtocolEntry> {
        self.protocol_snapshot
            .proxy
            .get(proxy_key)
            .and_then(|m| m.get(&protocol))
            .or_else(|| self.protocol_snapshot.global.get(&protocol))
    }

    pub(crate) fn get_plugins_for_protocol(
        &self,
        proxy_key: &str,
        protocol: ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        self.protocol_entry(proxy_key, protocol)
            .map(|entry| Arc::clone(&entry.plugins))
            .unwrap_or_else(|| Arc::new(Vec::new()))
    }

    /// Namespace-aware protocol plugin lookup for stream/request paths that
    /// hold `(namespace, id)` rather than a precomposed runtime key.
    ///
    /// Composes through the thread-local `PROXY_KEY_BUF` so steady-state
    /// lookups stay allocation-free — the same contract as
    /// [`Self::initial_response_header_policy_plugins`]. TCP/UDP/DTLS/mesh
    /// connect paths must use this instead of allocating a
    /// `namespaced_runtime_key` and calling [`Self::get_plugins_for_protocol`].
    pub(crate) fn plugins_for_protocol(
        &self,
        namespace: &str,
        proxy_id: &str,
        protocol: ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.get_plugins_for_protocol(key.as_str(), protocol)
        })
    }

    /// Precomputed [`udp_datagram_policy_digest`] of the UDP plugin list
    /// [`Self::plugins_for_protocol`] returns for `(namespace, proxy_id)`.
    /// Lock-free and allocation-free when the entry exists (the digest was
    /// computed when the entry was built); a missing entry is the empty set.
    pub(crate) fn udp_datagram_policy_digest(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> UdpDatagramPolicyDigest {
        let precomputed = PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.protocol_entry(key.as_str(), ProxyProtocol::Udp)
                .and_then(|entry| entry.udp_datagram_policy_digest)
        });
        precomputed.unwrap_or_else(|| udp_datagram_policy_digest(&[]))
    }

    /// Authenticate-phase plugins for a composed `proxy_key` + protocol.
    ///
    /// `proxy_key` is the composed `namespace|proxy_id` runtime key, not a raw
    /// proxy ID — see [`Self::protocol_entry`].
    pub(crate) fn get_auth_plugins(
        &self,
        proxy_key: &str,
        protocol: ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        self.protocol_entry(proxy_key, protocol)
            .map(|entry| Arc::clone(&entry.phase.auth_plugins))
            .unwrap_or_else(|| Arc::new(Vec::new()))
    }

    /// Initial-response-header policy plugins for a composed `proxy_key` +
    /// protocol.
    ///
    /// `proxy_key` is the composed `namespace|proxy_id` runtime key, not a raw
    /// proxy ID — see [`Self::protocol_entry`]. Callers holding a `Proxy`
    /// should use [`Self::initial_response_header_policy_plugins`].
    pub(crate) fn get_initial_response_header_policy_plugins(
        &self,
        proxy_key: &str,
        protocol: ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        self.protocol_entry(proxy_key, protocol)
            .map(|entry| Arc::clone(&entry.phase.initial_response_header_policy_plugins))
            .unwrap_or_else(|| Arc::new(Vec::new()))
    }

    /// Pre-computed capability bitset for a composed `proxy_key` + protocol.
    ///
    /// `proxy_key` is the composed `namespace|proxy_id` runtime key, not a raw
    /// proxy ID — see [`Self::protocol_entry`].
    pub(crate) fn get_capabilities(
        &self,
        proxy_key: &str,
        protocol: ProxyProtocol,
    ) -> PluginCapabilities {
        self.protocol_entry(proxy_key, protocol)
            .map(|entry| entry.phase.capabilities)
            .unwrap_or_default()
    }

    /// Response-body buffering upper bound for a composed `proxy_key`.
    ///
    /// `proxy_key` is the composed `namespace|proxy_id` runtime key, not a raw
    /// proxy ID; a bare ID falls back to the global flag.
    pub(crate) fn requires_response_body_buffering(&self, proxy_key: &str) -> bool {
        self.requires_buffering
            .get(proxy_key)
            .copied()
            .unwrap_or(self.global_requires_buffering)
    }

    /// Request-body buffering upper bound for a composed `proxy_key`.
    ///
    /// `proxy_key` is the composed `namespace|proxy_id` runtime key, not a raw
    /// proxy ID; a bare ID falls back to the global flag.
    pub(crate) fn requires_request_body_buffering(&self, proxy_key: &str) -> bool {
        self.requires_request_buffering
            .get(proxy_key)
            .copied()
            .unwrap_or(self.global_requires_request_buffering)
    }

    /// Parsed-WebSocket-framing requirement for a composed `proxy_key`.
    ///
    /// `proxy_key` is the composed `namespace|proxy_id` runtime key, not a raw
    /// proxy ID; a bare ID falls back to the global flag.
    pub(crate) fn requires_ws_frame_hooks(&self, proxy_key: &str) -> bool {
        self.requires_ws_frame
            .get(proxy_key)
            .copied()
            .unwrap_or(self.global_requires_ws_frame)
    }

    /// OpenAI nested auth-reject envelope requirement for a composed `proxy_key`.
    pub(crate) fn uses_openai_auth_error_envelope(&self, proxy_key: &str) -> bool {
        self.openai_auth_error_envelope
            .get(proxy_key)
            .copied()
            .unwrap_or(self.global_openai_auth_error_envelope)
    }

    /// Initial-response-header policy plugins for `(namespace, proxy_id)`.
    ///
    /// Namespace-aware entry point for request paths that need only this one
    /// value and therefore do not build a full [`Self::request_view`]. It
    /// composes the runtime key exactly as `request_view` does, so a proxy in a
    /// non-default namespace resolves to its own policy chain instead of
    /// silently falling back to the global one.
    ///
    /// Zero allocation beyond the reusable thread-local key buffer; the result
    /// is an `Arc` clone so nothing borrows the buffer.
    pub(crate) fn initial_response_header_policy_plugins(
        &self,
        namespace: &str,
        proxy_id: &str,
        protocol: ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.get_initial_response_header_policy_plugins(key.as_str(), protocol)
        })
    }

    pub(crate) fn request_view(
        &self,
        namespace: &str,
        proxy_id: &str,
        protocol: ProxyProtocol,
    ) -> PluginCacheRequestView {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            let proxy_key = key.as_str();
            // One protocol lookup per request instead of one per field: every
            // accessor reads this same entry (issue #5588).
            let entry = self
                .protocol_entry(proxy_key, protocol)
                .map_or_else(ProtocolEntry::empty_shared, Arc::clone);
            PluginCacheRequestView { entry }
        })
    }

    pub(crate) fn grpc_web_request_view(
        &self,
        namespace: &str,
        proxy_id: &str,
    ) -> PluginCacheRequestView {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            let proxy_key = key.as_str();
            let entry = self
                .protocol_snapshot
                .grpc_web_proxy
                .get(proxy_key)
                .unwrap_or(&self.protocol_snapshot.grpc_web_global);
            PluginCacheRequestView {
                entry: Arc::clone(entry),
            }
        })
    }
}

/// Request-scoped plugin cache values for one proxy/protocol pair.
///
/// Built from one cache generation near the start of request handling. It
/// holds that generation's resolved [`ProtocolEntry`] for the pair — one
/// shared, immutable snapshot of the filtered plugin list, its phase data,
/// and the four proxy-wide flags. Building or cloning a view is therefore a
/// single HashMap lookup and one `Arc` increment, never a per-phase-list
/// fan-out of reference-count writes on shared cache lines (issue #7207).
/// Only that one entry stays pinned across plugin/backend awaits, not the
/// full plugin-cache snapshot.
#[derive(Clone)]
pub struct PluginCacheRequestView {
    entry: SharedProtocolEntry,
}

impl PluginCacheRequestView {
    /// The receipt-anchored route total deadline an early (pre-`before_proxy`)
    /// body collector must honour (issue #6008): the total the request's
    /// `mesh_route_dispatch` rule will arm, or the maximum among the rules it
    /// could still select. `None` when no total applies or any candidate is
    /// untimed; the read/RPC bounds then stand alone. Pure: no hook runs, no
    /// override is published, and no gRPC attempt clock starts.
    pub(crate) fn early_route_total_at(
        &self,
        ctx: &RequestContext,
        identity_ready: bool,
    ) -> Option<tokio::time::Instant> {
        let timeout_ms = self
            .entry
            .phase
            .early_route_total_plan
            .select_ms(ctx, identity_ready)?;
        ctx.grpc_deadline_received_at
            .checked_add(std::time::Duration::from_millis(timeout_ms))
    }

    /// Strictest active client-facing request-body ceiling for this
    /// proxy/protocol pair, or `None` when no matched plugin enforces one.
    ///
    /// Request paths fold this with the global ceiling via
    /// `crate::proxy::effective_request_body_limit` before forwarding or
    /// retaining any bytes (`GHSA-xrfj-852f-645j`).
    pub fn enforced_request_body_limit(&self) -> Option<u64> {
        self.entry.phase.enforced_request_body_limit
    }

    /// Strictest active client-facing response-body ceiling for this
    /// proxy/protocol pair, or `None` when no matched plugin enforces one.
    pub fn enforced_response_body_limit(&self) -> Option<u64> {
        self.entry.phase.enforced_response_body_limit
    }

    /// Publish this view's precomputed route body policy on the request
    /// context, before any body is forwarded, retained, or collected: the
    /// route request/response ceilings (`GHSA-xrfj-852f-645j`) and whether a
    /// streaming response inspector may rewrite the client-visible bytes.
    /// Every handler (H1/H2 and native H3) stamps through this one call, so
    /// the fields cannot drift apart. Three copies, no lookup, no allocation.
    pub fn stamp_route_body_policy(&self, ctx: &mut RequestContext) {
        ctx.route_request_body_limit_bytes = self.entry.phase.enforced_request_body_limit;
        ctx.route_response_body_limit_bytes = self.entry.phase.enforced_response_body_limit;
        ctx.route_may_rewrite_response_stream = Some(self.requires_response_stream_hooks());
    }

    /// Whether any protocol-compatible plugin is configured on this route.
    #[inline]
    pub fn has_plugins(&self) -> bool {
        !self.entry.plugins.is_empty()
    }

    /// Borrow pre-resolved protocol-filtered plugins without bumping an `Arc`.
    #[inline]
    pub fn plugins_slice(&self) -> &[Arc<dyn Plugin>] {
        self.entry.plugins.as_slice()
    }

    /// Get pre-resolved protocol-filtered plugins from this request view.
    pub fn plugins(&self) -> Arc<Vec<Arc<dyn Plugin>>> {
        Arc::clone(&self.entry.plugins)
    }

    /// Get the pre-filtered synchronous gRPC deadline-policy chain.
    pub fn grpc_deadline_plugins(&self) -> &[Arc<dyn Plugin>] {
        self.entry.phase.grpc_deadline_plugins.as_slice()
    }

    /// Borrow pre-computed auth plugins without bumping an `Arc`.
    #[inline]
    pub fn auth_plugins_slice(&self) -> &[Arc<dyn Plugin>] {
        self.entry.phase.auth_plugins.as_slice()
    }

    /// Get pre-computed auth plugins from this request view.
    pub fn auth_plugins(&self) -> Arc<Vec<Arc<dyn Plugin>>> {
        Arc::clone(&self.entry.phase.auth_plugins)
    }

    /// Borrow pre-computed authorization plugins without bumping an `Arc`.
    #[inline]
    pub fn authorize_plugins_slice(&self) -> &[Arc<dyn Plugin>] {
        self.entry.phase.authorize_plugins.as_slice()
    }

    /// Get pre-computed authorization plugins from this request view.
    pub fn authorize_plugins(&self) -> Arc<Vec<Arc<dyn Plugin>>> {
        Arc::clone(&self.entry.phase.authorize_plugins)
    }

    /// Borrow pre-computed backend admission plugins without bumping an `Arc`.
    #[inline]
    pub fn backend_admission_plugins_slice(&self) -> &[Arc<dyn Plugin>] {
        self.entry.phase.backend_admission_plugins.as_slice()
    }

    /// Get pre-computed backend admission plugins from this request view.
    pub fn backend_admission_plugins(&self) -> Arc<Vec<Arc<dyn Plugin>>> {
        Arc::clone(&self.entry.phase.backend_admission_plugins)
    }

    /// Get plugins that inspect the finalized backend path. Empty unless the
    /// entry's [`PluginCapabilities::HAS_BACKEND_PATH_PLUGINS`] bit is set.
    pub fn backend_path_plugins(&self) -> &[Arc<dyn Plugin>] {
        let phase = &self.entry.phase;
        if phase
            .capabilities
            .has(PluginCapabilities::HAS_BACKEND_PATH_PLUGINS)
        {
            phase.backend_path_plugins.as_slice()
        } else {
            &[]
        }
    }

    /// Borrow credential-bearing request headers without bumping an `Arc`.
    #[inline]
    pub fn request_headers_to_redact_slice(&self) -> &[String] {
        self.entry.phase.request_headers_to_redact.as_slice()
    }

    /// Get credential-bearing request headers precomputed for safe downstream views.
    pub fn request_headers_to_redact(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.entry.phase.request_headers_to_redact)
    }

    /// Borrow late request-trailer strip headers without bumping an `Arc`.
    #[inline]
    pub fn request_trailer_strip_headers_slice(&self) -> &[String] {
        self.entry.phase.request_trailer_strip_headers.as_slice()
    }

    /// Get the names every late request-trailer boundary strips on this route:
    /// the credential locations plus every owned gateway-assertion header.
    pub fn request_trailer_strip_headers(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.entry.phase.request_trailer_strip_headers)
    }

    /// Whether a plugin on this route owns any gateway-assertion request header
    /// (`claim_headers` destinations, OPA decision headers,
    /// `x-ferrum-peer-spiffe-id`).
    pub fn owns_request_assertion_headers(&self) -> bool {
        !self.entry.phase.owned_request_assertion_headers.is_empty()
    }

    /// Borrow gateway-assertion request headers without bumping an `Arc`.
    #[inline]
    pub fn owned_request_assertion_headers_slice(&self) -> &[String] {
        self.entry.phase.owned_request_assertion_headers.as_slice()
    }

    /// Every gateway-assertion request header a plugin on this route owns.
    pub fn owned_request_assertion_headers(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.entry.phase.owned_request_assertion_headers)
    }

    /// Borrow the pre-filtered deterministic initial-response header policy chain.
    #[inline]
    pub fn initial_response_header_policy_plugins_slice(&self) -> &[Arc<dyn Plugin>] {
        self.entry
            .phase
            .initial_response_header_policy_plugins
            .as_slice()
    }

    /// Get the pre-filtered deterministic initial-response header policy chain.
    pub fn initial_response_header_policy_plugins(&self) -> Arc<Vec<Arc<dyn Plugin>>> {
        Arc::clone(&self.entry.phase.initial_response_header_policy_plugins)
    }

    /// Get canonical field names touched by initial-response policy.
    pub fn initial_response_header_policy_names(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.entry.phase.initial_response_header_policy_names)
    }

    /// Canonical field names whose response-header policy also binds the
    /// trailer section. Empty for chains that only observe, authenticate, or
    /// authorize, so those chains forward backend trailers untouched.
    pub fn response_trailer_policy_names(&self) -> &[String] {
        self.entry.phase.response_trailer_policy_names.as_slice()
    }

    /// Shared handle to the same list, for relays whose trailer boundary is
    /// enforced by a response BODY that outlives the request handler (the
    /// streaming HTTP/2 arm). One `Arc` bump, no per-request allocation.
    pub fn response_trailer_policy_names_shared(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.entry.phase.response_trailer_policy_names)
    }

    pub fn passthrough_strip_request_headers_shared(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.entry.phase.passthrough_strip_request_headers)
    }

    /// Case-insensitive ASCII prefixes whose response-header policy also binds
    /// the trailer section. Empty unless a plugin declared
    /// `ResponseTrailerPolicy::NamesAndPrefixes`.
    pub fn response_trailer_policy_prefixes(&self) -> &[String] {
        self.entry.phase.response_trailer_policy_prefixes.as_slice()
    }

    /// Shared handle to the same prefix list, for the streaming HTTP/2 body
    /// governor. One `Arc` bump, no per-request allocation.
    pub fn response_trailer_policy_prefixes_shared(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.entry.phase.response_trailer_policy_prefixes)
    }

    /// Whether the fail-closed "drop the whole backend trailer section" arm is
    /// active for THIS request.
    ///
    /// `true` as soon as any instance declared the unconditional
    /// [`ResponseTrailerPolicy::Unbounded`][crate::plugins::ResponseTrailerPolicy::Unbounded]
    /// — that check is the precomputed capability bit and costs one `and`. Only
    /// then does it consult the request-conditional contributors, which is an
    /// empty slice for every chain that has none, so this is not a plugin-chain
    /// scan.
    ///
    /// Contributors are OR-ed: a request-exempt instance can never suppress
    /// another plugin's unconditional declaration, nor a second, non-exempt
    /// instance of its own type.
    ///
    /// Call this once the request context is fully populated — request-level
    /// exemptions may key on the authenticated consumer, which only exists after
    /// the authentication phase.
    pub fn unbounded_response_trailer_policy_applies(&self, ctx: &RequestContext) -> bool {
        let phase = &self.entry.phase;
        if phase
            .capabilities
            .has(PluginCapabilities::UNBOUNDED_RESPONSE_TRAILER_POLICY)
        {
            return true;
        }
        phase
            .conditional_unbounded_trailer_policy_plugins
            .iter()
            .any(|plugin| plugin.request_applies_unbounded_response_trailer_policy(ctx))
    }

    /// Get the pre-filtered committed-response observer chain.
    pub fn response_committed_plugins(&self) -> &[Arc<dyn Plugin>] {
        self.entry.phase.response_committed_plugins.as_slice()
    }

    /// Effective static response-presentation policy digest for this request,
    /// or `None` when it could not be established — no entry for the proxy and
    /// protocol in this cache generation, or an enrolled plugin whose rewrite
    /// is driven by live runtime state. Either way the policy is unknown, not
    /// empty, and replay consumers must fail closed.
    pub fn response_presentation_policy_digest(&self) -> Option<[u8; 32]> {
        self.entry.phase.response_presentation_policy_digest
    }

    /// Get pre-computed capability bitset from this request view.
    pub fn capabilities(&self) -> PluginCapabilities {
        self.entry.phase.capabilities
    }

    /// Check response-body buffering requirement from this request view.
    #[inline]
    pub fn requires_response_body_buffering(&self) -> bool {
        self.entry.requires_response_body_buffering
    }

    /// Check request-body buffering requirement from this request view.
    #[inline]
    pub fn requires_request_body_buffering(&self) -> bool {
        self.entry.requires_request_body_buffering
    }

    /// Check parsed WebSocket relay requirement from this request view.
    #[inline]
    pub fn requires_ws_frame_hooks(&self) -> bool {
        self.entry.requires_ws_frame_hooks
    }

    /// Whether authentication rejects on this proxy should use the OpenAI
    /// nested error envelope.
    #[inline]
    pub fn uses_openai_auth_error_envelope(&self) -> bool {
        self.entry.uses_openai_auth_error_envelope
    }

    /// Check whether any protocol-compatible plugin opted into response-stream
    /// inspection or terminal hooks. Precomputed at cache-build time so the
    /// common response path does not scan plugins per request.
    pub fn requires_response_stream_hooks(&self) -> bool {
        self.entry
            .phase
            .capabilities
            .has(PluginCapabilities::HAS_RESPONSE_STREAM_HOOKS)
    }
}

/// Pre-resolved plugin cache that avoids per-request plugin creation.
///
/// Plugins are created once at config load time and cached per proxy_id.
/// This is critical for stateful plugins like `rate_limiting` whose internal
/// DashMap state must persist across requests. Without caching, a new
/// rate limiter is created per request and limits are never enforced.
///
/// All mutable state is bundled inside a single `ArcSwap<PluginCacheInner>`
/// so every config reload swaps all fields atomically — readers see either
/// the old generation or the new generation, never a mix.
pub struct PluginCache {
    inner: ArcSwap<PluginCacheInner>,
    /// Shared HTTP client for plugins that make outbound network calls.
    http_client: PluginHttpClient,
}

#[derive(Clone, Copy)]
pub(crate) enum CountryMmdbLoadMode {
    Standard,
    NodeLocalRefresh,
    PreloadedOnly,
}

fn validate_gateway_plugin_composition(config: &GatewayConfig) -> Result<(), String> {
    validate_prometheus_metrics_ownership(config)?;
    validate_mesh_bpf_metrics_ownership(config)?;
    validate_api_chargeback_ownership(config)?;
    validate_replay_provenance_composition(config)?;
    validate_soap_ws_security_composition(config)
}

fn validate_prometheus_metrics_ownership(config: &GatewayConfig) -> Result<(), String> {
    let mut enabled = config
        .plugin_configs
        .iter()
        .filter(|plugin| plugin.enabled && plugin.plugin_name == "prometheus_metrics");
    let Some(first) = enabled.next() else {
        return Ok(());
    };
    if first.scope != PluginScope::Global {
        return Err(format!(
            "PluginConfig {:?} (prometheus_metrics) must have scope `global`",
            first.id
        ));
    }
    if let Some(second) = enabled.next() {
        return Err(format!(
            "prometheus_metrics permits at most one enabled global instance; found {:?} and {:?}",
            first.id, second.id
        ));
    }
    Ok(())
}

/// `api_chargeback` writes into one process-global `/charges` registry. Reject
/// multiple effective instances on one proxy and disagreeing shared tunables
/// before constructing plugins that would otherwise double-count or race on
/// ownership (issue #2564).
fn validate_api_chargeback_ownership(config: &GatewayConfig) -> Result<(), String> {
    crate::plugins::api_chargeback::validate_composition(config).map_err(|errors| errors.join("; "))
}

/// A `request_deduplication` replay is a finalized representation. Reject
/// composing it with a plugin whose skipped response rewrite is derived from
/// live upstream discovery state (`mcp_gateway`) before constructing a cache
/// generation that would otherwise replay under an unprovable policy.
fn validate_replay_provenance_composition(config: &GatewayConfig) -> Result<(), String> {
    crate::plugins::request_deduplication::validate_composition(config)
        .map_err(|errors| errors.join("; "))
}

/// `soap_ws_security` establishes SOAP identity in the `authenticate` phase, so
/// multi-auth composition would skip or override it and request decompression
/// would run after the message was already validated. Reject both before
/// constructing a generation whose ordering guarantees cannot hold.
fn validate_soap_ws_security_composition(config: &GatewayConfig) -> Result<(), String> {
    crate::plugins::soap_ws_security::validate_composition(config)
        .map_err(|errors| errors.join("; "))
}

/// `__mesh_bpf_metrics` is a single scrape exporter per process. Require at
/// most one enabled global instance so reload never registers duplicate
/// collectors / double-emits series on authenticated `/metrics`.
fn validate_mesh_bpf_metrics_ownership(config: &GatewayConfig) -> Result<(), String> {
    let mut enabled = config.plugin_configs.iter().filter(|plugin| {
        plugin.enabled && plugin.plugin_name == crate::plugins::mesh::bpf_metrics::PLUGIN_NAME
    });
    let Some(first) = enabled.next() else {
        return Ok(());
    };
    if first.scope != PluginScope::Global {
        return Err(format!(
            "PluginConfig {:?} ({}) must have scope `global`",
            first.id,
            crate::plugins::mesh::bpf_metrics::PLUGIN_NAME
        ));
    }
    if let Some(second) = enabled.next() {
        return Err(format!(
            "{} permits at most one enabled global instance; found {:?} and {:?}",
            crate::plugins::mesh::bpf_metrics::PLUGIN_NAME,
            first.id,
            second.id
        ));
    }
    Ok(())
}

impl PluginCache {
    /// Build a new plugin cache from the given config with a default HTTP client.
    pub fn new(config: &GatewayConfig) -> Result<Self, String> {
        let http_client = PluginHttpClient::default();
        Self::with_http_client(config, http_client)
    }

    /// Build a new plugin cache with a shared HTTP client configured from
    /// the gateway's pool settings. All plugins that make outbound HTTP calls
    /// (http_logging, future OTel exporters, etc.) share this client for
    /// connection reuse and keepalive.
    pub fn with_http_client(
        config: &GatewayConfig,
        http_client: PluginHttpClient,
    ) -> Result<Self, String> {
        // Capture empty published requirements so a failed initial stage cannot
        // leave candidate JWKS policy/workers in the process-wide store.
        let jwks_rollback = StagedJwksPolicyRollback::empty();
        let inner = Self::build_inner(config, &http_client)?;
        jwks_rollback.disarm();
        // Arm per-proxy ownership generations on the initial generation so
        // admission tokens are enforced even before the first incremental
        // update. No prior live instance exists yet, so this cannot mutate a
        // still-served cache the way a pre-commit retain on a staged build would.
        Self::retain_active_uris_for_inner(&inner);
        Self::retain_active_proxy_lifecycle_for_inner(&inner, config);
        let cache = Self {
            inner: ArcSwap::new(Arc::clone(&inner)),
            http_client,
        };
        commit_background_tasks(&inner.proxy_plugins, &inner.global_plugins);
        Ok(cache)
    }

    /// Borrow the shared HTTP client configured at construction. Used by
    /// out-of-band runtime tasks (mesh federation poller, etc.) that need
    /// the same DNS cache, pool settings, and TLS configuration as plugins.
    pub fn http_client(&self) -> &PluginHttpClient {
        &self.http_client
    }

    pub(crate) fn build_inner(
        config: &GatewayConfig,
        http_client: &PluginHttpClient,
    ) -> Result<Arc<PluginCacheInner>, String> {
        Self::build_inner_with_prior_states(
            config,
            http_client,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            0,
        )
    }

    fn build_inner_with_prior_states(
        config: &GatewayConfig,
        http_client: &PluginHttpClient,
        current_adaptive_states: &AdaptiveConcurrencyInstanceMap,
        current_tcp_throttle_states: &TcpConnectionThrottleInstanceMap,
        previous_lifecycle_generations: &HashMap<String, u64>,
        previous_lifecycle_generation_high_water: u64,
    ) -> Result<Arc<PluginCacheInner>, String> {
        validate_gateway_plugin_composition(config)?;
        validate_tcp_connection_throttle_attachments(config).map_err(|errors| errors.join("; "))?;
        let (
            proxy_map,
            globals,
            buffering_map,
            global_needs_buffering,
            req_buffering_map,
            global_needs_req_buffering,
            ws_frame_map,
            global_needs_ws_frame,
            openai_auth_error_envelope_map,
            global_openai_auth_error_envelope,
            proxy_group_plugins,
            adaptive_concurrency_instances,
            country_mmdb_instances,
            country_mmdb_snapshot_bytes,
            tcp_connection_throttle_instances,
            schema_reload_guard,
        ) = Self::build_cache(
            config,
            http_client,
            current_adaptive_states,
            current_tcp_throttle_states,
        )?;
        let snapshot = build_protocol_snapshot(config, &proxy_map, &globals);
        // `build_cache` returns with the named-schema reload bracket still
        // open. Run every remaining fallible step before promoting it, so a
        // refused build (duplicate mesh exporter, lifecycle generation
        // overflow, api_chargeback overflow budget) cannot leave the registry
        // on the rejected generation while the published cache stays on the
        // old one (issue #7198).
        let prepared = build_proxy_lifecycle_generations(
            previous_lifecycle_generations,
            previous_lifecycle_generation_high_water,
            config,
        )
        .and_then(|lifecycle| {
            extract_mesh_bpf_metrics_exporter(&globals).map(|exporter| (lifecycle, exporter))
        })
        .and_then(|(lifecycle, exporter)| {
            crate::plugins::api_chargeback::prepare_global_overflow_reservations(config)
                .map(|overflow| (lifecycle, exporter, overflow))
        });
        let (
            (proxy_lifecycle_generations, proxy_lifecycle_generation_high_water),
            mesh_bpf_metrics_exporter,
            overflow_reservations,
        ) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                crate::plugins::utils::log_schema::registry::abort_reload().map_err(
                    |registry_error| {
                        format!("{error}; registry abort also failed: {registry_error}")
                    },
                )?;
                return Err(error);
            }
        };
        // All plugins validated and every fallible step succeeded — promote
        // the staged named schemas to live. Pairs with the `begin_reload` in
        // `build_cache`.
        crate::plugins::utils::log_schema::registry::commit_reload()
            .map_err(|error| format!("Gateway startup aborted: {error}"))?;
        drop(schema_reload_guard);

        Ok(Arc::new(PluginCacheInner::new(
            proxy_map,
            globals,
            buffering_map,
            global_needs_buffering,
            req_buffering_map,
            global_needs_req_buffering,
            snapshot,
            ws_frame_map,
            global_needs_ws_frame,
            openai_auth_error_envelope_map,
            global_openai_auth_error_envelope,
            proxy_group_plugins,
            adaptive_concurrency_instances,
            country_mmdb_instances,
            country_mmdb_snapshot_bytes,
            tcp_connection_throttle_instances,
            proxy_lifecycle_generations,
            proxy_lifecycle_generation_high_water,
            mesh_bpf_metrics_exporter,
            overflow_reservations,
        )))
    }

    pub(crate) fn build_inner_with_existing_client(
        &self,
        config: &GatewayConfig,
    ) -> Result<Arc<PluginCacheInner>, String> {
        let current = self.inner.load();
        let jwks_rollback = StagedJwksPolicyRollback::for_published(&current);
        let inner = Self::build_inner_with_prior_states(
            config,
            &self.http_client,
            &current.adaptive_concurrency_instances,
            &current.tcp_connection_throttle_instances,
            &current.proxy_lifecycle_generations,
            current.proxy_lifecycle_generation_high_water,
        )?;
        // A successful candidate remains protected by its publication site's
        // outer rollback guard. This inner guard exists for build failures that
        // occur before those sites receive a candidate to publish.
        jwks_rollback.disarm();
        Ok(inner)
    }

    pub(crate) fn store_inner(&self, inner: Arc<PluginCacheInner>) {
        inner.prepare_adaptive_concurrency_generations();
        self.inner.store(Arc::clone(&inner));
        commit_background_tasks(&inner.proxy_plugins, &inner.global_plugins);
        inner.commit_adaptive_concurrency_generations();
    }

    pub(crate) fn load_inner(&self) -> Arc<PluginCacheInner> {
        self.inner.load_full()
    }

    /// Every target tracked by the live adaptive-concurrency policies.
    /// Inspection only, for in-process fixtures that settle real requests.
    pub(crate) fn adaptive_concurrency_snapshots(&self) -> Vec<AdaptiveConcurrencySnapshot> {
        self.inner
            .load()
            .adaptive_concurrency_instances
            .values()
            .flat_map(|instance| instance.limiter.snapshots())
            .collect()
    }

    /// Prepend `plugin` onto one proxy's resolved list and rebuild that proxy's
    /// protocol snapshots.
    ///
    /// External tests use this to inject a gated `on_stream_connect` admission
    /// seam without widening the production plugin catalog. Callers must build
    /// the request epoch *after* this mutation so the published snapshot sees
    /// the injected plugin.
    ///
    /// Keyed by the same `namespace|proxy_id` runtime key production composes,
    /// so the injected plugin is actually visible to
    /// [`Self::get_plugins_for_protocol`] and friends. A bare-id key would land
    /// in the map unreachable and the seam would silently no-op.
    pub(crate) fn prepend_proxy_plugin_for_test(
        &self,
        namespace: &str,
        proxy_id: &str,
        plugin: Arc<dyn Plugin>,
    ) -> Result<(), String> {
        let proxy_key = namespaced_runtime_key(namespace, proxy_id);
        let current = self.load_inner();
        let mut proxy_plugins = current.proxy_plugins.clone();
        let base = proxy_plugins
            .get(&proxy_key)
            .map(|list| list.as_slice())
            .unwrap_or(current.global_plugins.as_slice());
        let mut merged = Vec::with_capacity(base.len().saturating_add(1));
        merged.push(plugin);
        merged.extend(base.iter().cloned());
        proxy_plugins.insert(proxy_key.clone(), Arc::new(merged));

        let mut protocol_snapshot = current.protocol_snapshot.clone();
        let mut grpc_web_proxy = current.protocol_snapshot.grpc_web_proxy.clone();
        if let Some(plugins) = proxy_plugins.get(&proxy_key) {
            let mut inner = HashMap::with_capacity(ALL_PROXY_PROTOCOLS.len());
            for &proto in &ALL_PROXY_PROTOCOLS {
                inner.insert(
                    proto,
                    build_protocol_entry(plugins, current.global_plugins.as_slice(), proto),
                );
            }
            protocol_snapshot.proxy.insert(proxy_key.clone(), inner);
            grpc_web_proxy.insert(proxy_key.clone(), build_grpc_web_protocol_entry(plugins));
            log_unprotected_custom_request_plugins(&[], [plugins.as_slice()]);
        }
        protocol_snapshot.grpc_web_proxy = grpc_web_proxy;

        let mut openai_auth_error_envelope = current.openai_auth_error_envelope.clone();
        if let Some(plugins) = proxy_plugins.get(&proxy_key) {
            openai_auth_error_envelope.insert(
                proxy_key.clone(),
                proxy_has_openai_auth_error_envelope_plugin(plugins),
            );
        }

        let next = Arc::new(PluginCacheInner::new(
            proxy_plugins,
            Arc::clone(&current.global_plugins),
            current.requires_buffering.clone(),
            current.global_requires_buffering,
            current.requires_request_buffering.clone(),
            current.global_requires_request_buffering,
            protocol_snapshot,
            current.requires_ws_frame.clone(),
            current.global_requires_ws_frame,
            openai_auth_error_envelope,
            current.global_openai_auth_error_envelope,
            current.proxy_group_plugins.clone(),
            current.adaptive_concurrency_instances.clone(),
            current.country_mmdb_instances.clone(),
            current.country_mmdb_snapshot_bytes,
            current.tcp_connection_throttle_instances.clone(),
            current.proxy_lifecycle_generations.clone(),
            current.proxy_lifecycle_generation_high_water,
            current.mesh_bpf_metrics_exporter.clone(),
            current.chargeback_overflow.clone(),
        ));
        self.store_inner(next);
        Ok(())
    }

    /// Current-generation `__mesh_bpf_metrics` scrape exporter, if the plugin
    /// is active in the published configuration.
    ///
    /// Lock-free: one `ArcSwap` load of the plugin-cache generation. Returns
    /// a cheap clone of the precomputed exporter (prefix + shared state Arc)
    /// so authenticated `/metrics` never scans plugins or retains a stale
    /// removed/replaced instance across reload.
    pub fn mesh_bpf_metrics_exporter(
        &self,
    ) -> Option<crate::plugins::mesh::bpf_metrics::MeshBpfMetricsExporter> {
        self.inner.load().mesh_bpf_metrics_exporter.clone()
    }

    pub(crate) fn retain_active_uris_for_inner(inner: &PluginCacheInner) {
        let requirements =
            collect_active_jwks_requirements(&inner.proxy_plugins, &inner.global_plugins);
        retain_active_requirements(&requirements);
    }

    /// Retire per-proxy lifecycle state on preserved global and proxy-group
    /// plugin instances after an incremental cache generation is published.
    ///
    /// Must run only after commit: staging builds share Arcs with the live
    /// generation, so pruning before publication would mutate the still-served
    /// instance if the staged build later fails validation. Passes the
    /// published per-proxy ownership generations so preserved instances can
    /// reject in-flight samples from a prior delete→recreate incarnation.
    pub(crate) fn retain_active_proxy_lifecycle_for_inner(
        inner: &PluginCacheInner,
        config: &GatewayConfig,
    ) {
        // Publish chargeback display metadata only after this configuration has
        // committed. Renderers use this snapshot instead of request completion
        // order, so a late retired-generation request cannot restore an old
        // proxy name (issue #2572).
        crate::plugins::api_chargeback::publish_active_proxy_names(config);
        if let Some(reservation) = &inner.chargeback_overflow {
            reservation.activate();
        }

        // Ownership generations are keyed by the namespace-qualified runtime key
        // (`namespace|id`), the same identity the request/frame samples resolve,
        // so preserved global/group instances retire per-tenant rows precisely.
        let active_proxy_generations: HashMap<&str, u64> = inner
            .proxy_lifecycle_generations
            .iter()
            .map(|(key, generation)| (key.as_str(), *generation))
            .collect();
        // `config` is the published generation that produced `inner`; keep the
        // parameter so call sites stay explicitly paired with that commit.
        // Check per published proxy (not length equality) so duplicate IDs in
        // `config.proxies` cannot trip a debug assertion by themselves.
        debug_assert!(
            config.proxies.iter().all(|proxy| {
                active_proxy_generations.contains_key(proxy_runtime_key(proxy).as_str())
            }),
            "lifecycle generations must cover every published proxy"
        );
        for plugin in inner.global_plugins.iter() {
            plugin.retain_active_proxy_state(&active_proxy_generations);
        }

        // Group membership is resolved by `(namespace, plugin_config_id)`, the
        // same identity the group instance map is keyed by, so a proxy in one
        // tenant never registers as a member of another tenant's group plugin
        // that happens to reuse the config id.
        let mut group_members: HashMap<&NamespacedResourceId, HashMap<&str, u64>> = HashMap::new();
        for proxy in &config.proxies {
            // Borrow the stored composite key so group members carry the same
            // namespace-qualified identity as `active_proxy_generations`.
            let Some((owner_key, &generation)) = inner
                .proxy_lifecycle_generations
                .get_key_value(proxy_runtime_key(proxy).as_str())
            else {
                continue;
            };
            for assoc in &proxy.plugins {
                let group_identity = NamespacedResourceId::new(
                    proxy.namespace.as_str(),
                    assoc.plugin_config_id.as_str(),
                );
                if let Some((stored_identity, _)) =
                    inner.proxy_group_plugins.get_key_value(&group_identity)
                {
                    group_members
                        .entry(stored_identity)
                        .or_default()
                        .insert(owner_key.as_str(), generation);
                }
            }
        }
        for (group_identity, instance) in &inner.proxy_group_plugins {
            let members = group_members
                .get(group_identity)
                .cloned()
                .unwrap_or_default();
            instance.plugin.retain_active_proxy_state(&members);
        }
    }

    /// Admission-time ownership generation for `(namespace, proxy_id)` from the
    /// live cache.
    ///
    /// Returns `None` when the proxy is absent from the published generation.
    pub fn proxy_lifecycle_generation(&self, namespace: &str, proxy_id: &str) -> Option<u64> {
        self.inner
            .load()
            .proxy_lifecycle_generation(namespace, proxy_id)
    }

    /// Build a request-scoped view of plugin-cache values for one proxy/protocol.
    ///
    /// Use this when a request needs more than one plugin-cache-derived value.
    /// The cache is loaded once, all returned values come from that generation,
    /// and the full cache snapshot is released before request processing awaits.
    pub fn request_view(
        &self,
        namespace: &str,
        proxy_id: &str,
        protocol: ProxyProtocol,
    ) -> PluginCacheRequestView {
        let inner = self.inner.load();
        inner.request_view(namespace, proxy_id, protocol)
    }

    pub fn grpc_web_request_view(&self, namespace: &str, proxy_id: &str) -> PluginCacheRequestView {
        let inner = self.inner.load();
        inner.grpc_web_request_view(namespace, proxy_id)
    }

    /// Global access logs a request that matched no proxy is delivered to
    /// (route-miss `404`), in configured order; empty when the published
    /// generation has none.
    pub fn unrouted_transaction_log_plugins(&self) -> Vec<Arc<dyn Plugin>> {
        self.inner
            .load()
            .unrouted_transaction_log_plugins()
            .map(|plugins| plugins.to_vec())
            .unwrap_or_default()
    }

    /// Global correlation policies applied to route-miss responses, in
    /// lifecycle order; empty when this generation has none.
    pub fn unrouted_correlation_plugins(&self) -> Vec<Arc<dyn Plugin>> {
        self.inner
            .load()
            .unrouted_correlation_plugins()
            .map(|plugins| plugins.to_vec())
            .unwrap_or_default()
    }

    /// Atomically rebuild the cache when config changes. Most old plugin
    /// instances are dropped only after in-flight requests release them;
    /// adaptive-concurrency and TCP-throttle policies additionally carry
    /// coherent admission state into compatible replacement generations.
    ///
    /// Returns `Err` if any enabled plugin config cannot be resolved or fails validation.
    pub fn rebuild(&self, config: &GatewayConfig) -> Result<(), String> {
        let current = self.inner.load();
        let jwks_rollback = StagedJwksPolicyRollback::for_published(&current);
        let inner = self.build_inner_with_existing_client(config)?;
        // Candidate maps from a failed build are already dropped; disarm only
        // after a successful stage so Drop cannot undo the committed policy.
        jwks_rollback.disarm();

        // Single atomic swap — readers see either the old or new generation.
        self.store_inner(Arc::clone(&inner));

        // Clean up JWKS cache entries (and their background refresh tasks)
        // after commit so a staged rebuild that fails validation cannot prune
        // the still-live cache.
        Self::retain_active_uris_for_inner(&inner);
        Self::retain_active_proxy_lifecycle_for_inner(&inner, config);
        Ok(())
    }

    /// Which plugin kinds with node-local files an incremental build of
    /// `proxy_ids_to_rebuild` / globals reconstructs, so the caller can
    /// validate those files off the runtime worker first.
    ///
    /// All kinds are decided against the exact delta-build scope, including
    /// adaptive-concurrency route-definition expansion. That expansion walks
    /// every proxy each adaptive policy protects, so it runs once for all
    /// kinds, and not at all when no active plugin has a file dependency
    /// (issue #8268).
    pub(crate) fn plugin_file_preload_scope(
        &self,
        config: &GatewayConfig,
        proxy_ids_to_rebuild: &HashSet<NamespacedResourceId>,
        rebuild_globals: bool,
    ) -> PluginFilePreloadScope {
        if !config
            .plugin_configs
            .iter()
            .any(|plugin_config| plugin_file_dependency_is_active(config, plugin_config))
        {
            return PluginFilePreloadScope::default();
        }

        let current = self.inner.load();
        let mut expanded_proxy_ids = proxy_ids_to_rebuild.clone();
        let mut rebuild_adaptive_globals = false;
        // A preload-scope query, not a build: it owns its own memo. An
        // adaptive-only global refresh keeps every other global instance, so
        // `rebuild_adaptive_globals` never widens `rebuild_globals` here.
        include_adaptive_concurrency_route_rebuilds(
            &current.adaptive_concurrency_instances,
            &mut RouteOverrideFactsMemo::new(config),
            &mut expanded_proxy_ids,
            &mut rebuild_adaptive_globals,
        );
        PluginFilePreloadScope {
            country_mmdb: country_mmdb_preload_required_for_scope(
                config,
                &expanded_proxy_ids,
                rebuild_globals,
            ),
            body_validator_descriptor: body_validator_descriptor_preload_required_for_scope(
                config,
                &expanded_proxy_ids,
                rebuild_globals,
            ),
            ai_response_guard_descriptor: ai_response_guard_descriptor_preload_required_for_scope(
                config,
                &expanded_proxy_ids,
                rebuild_globals,
            ),
            ai_transcript_audit_descriptor:
                ai_transcript_audit_descriptor_preload_required_for_scope(
                    config,
                    &expanded_proxy_ids,
                    rebuild_globals,
                ),
        }
    }

    /// Incrementally update the plugin cache, only rebuilding plugins for
    /// proxies identified in `proxy_ids_to_rebuild`. All other proxy plugin
    /// lists — including their stateful plugin instances (rate limiters, etc.)
    /// — are preserved unchanged.
    ///
    /// Also rebuilds global plugins if `rebuild_globals` is true (i.e., a
    /// global-scoped plugin config was added/modified/removed).
    /// `CountryMmdbLoadMode::NodeLocalRefresh` additionally rebuilds every
    /// active country MMDB instance for DP full snapshots whose CP source
    /// cannot hand off node-local validation snapshots. `PreloadedOnly`
    /// forbids synchronous MMDB loading during an incremental async cache stage
    /// and refreshes only geo instances inside that stage's rebuild scope.
    /// Returns `Err` if any enabled plugin config cannot be resolved or fails
    /// validation during incremental update, matching the behavior of `rebuild()`.
    pub(crate) fn build_delta_inner(
        &self,
        current: &PluginCacheInner,
        config: &GatewayConfig,
        proxy_ids_to_rebuild: &HashSet<NamespacedResourceId>,
        removed_proxy_ids: &[NamespacedResourceId],
        rebuild_globals: bool,
        country_mmdb_load_mode: CountryMmdbLoadMode,
    ) -> Result<Arc<PluginCacheInner>, String> {
        validate_gateway_plugin_composition(config)?;
        let paths = config.country_mmdb_file_dependency_paths();
        let restrict_country_mmdb_refresh_to_rebuild_scope =
            matches!(country_mmdb_load_mode, CountryMmdbLoadMode::PreloadedOnly);
        let country_mmdb_load_session = match country_mmdb_load_mode {
            CountryMmdbLoadMode::NodeLocalRefresh if !paths.is_empty() => {
                CountryMmdbLoadSession::for_node_local_refresh(
                    &paths,
                    retained_country_mmdb_snapshots(current),
                )?
            }
            CountryMmdbLoadMode::PreloadedOnly => CountryMmdbLoadSession::claim_preloaded(&paths)?,
            CountryMmdbLoadMode::Standard | CountryMmdbLoadMode::NodeLocalRefresh => {
                CountryMmdbLoadSession::claim(&paths)?
            }
        };
        self.build_delta_inner_with_country_mmdb_session(
            current,
            config,
            proxy_ids_to_rebuild,
            removed_proxy_ids,
            rebuild_globals,
            &country_mmdb_load_session,
            restrict_country_mmdb_refresh_to_rebuild_scope,
        )
    }

    /// Refresh country MMDB plugins even when the serialized gateway config has
    /// no delta. Serving modes normally require an accepted validation handoff;
    /// DP full snapshots set `force_node_local_refresh` because CP intentionally
    /// skips node-local file validation and therefore cannot create one.
    /// Returning `None` means there was no handoff and no forced refresh, so the
    /// caller may keep the live plugin snapshot unchanged.
    pub(crate) fn build_country_mmdb_reload_inner(
        &self,
        current: &PluginCacheInner,
        config: &GatewayConfig,
        force_node_local_refresh: bool,
    ) -> Result<Option<Arc<PluginCacheInner>>, String> {
        validate_gateway_plugin_composition(config)?;
        let paths = config.country_mmdb_file_dependency_paths();
        if paths.is_empty() {
            return Ok(None);
        }
        let country_mmdb_load_session = if force_node_local_refresh {
            CountryMmdbLoadSession::for_node_local_refresh(
                &paths,
                retained_country_mmdb_snapshots(current),
            )?
        } else {
            CountryMmdbLoadSession::claim(&paths)?
        };
        if !country_mmdb_load_session.refresh_country_mmdb_plugins() {
            return Ok(None);
        }
        self.build_delta_inner_with_country_mmdb_session(
            current,
            config,
            &HashSet::new(),
            &[],
            false,
            &country_mmdb_load_session,
            false,
        )
        .map(Some)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_delta_inner_with_country_mmdb_session(
        &self,
        current: &PluginCacheInner,
        config: &GatewayConfig,
        proxy_ids_to_rebuild: &HashSet<NamespacedResourceId>,
        removed_proxy_ids: &[NamespacedResourceId],
        rebuild_globals: bool,
        country_mmdb_load_session: &CountryMmdbLoadSession,
        restrict_country_mmdb_refresh_to_rebuild_scope: bool,
    ) -> Result<Arc<PluginCacheInner>, String> {
        validate_tcp_connection_throttle_attachments(config).map_err(|errors| errors.join("; "))?;
        // All candidate plugin maps are declared after this guard, so an error
        // drops their shared-store references before restoring the exact live
        // requirements. Outer publication guards remain responsible for an
        // otherwise valid candidate that is abandoned after this returns.
        let jwks_rollback = StagedJwksPolicyRollback::for_published(current);
        let mut plugin_errors: Vec<String> = Vec::new();
        let mut proxy_ids_to_rebuild = proxy_ids_to_rebuild.clone();
        let mut rebuild_adaptive_globals = false;
        // One route-override memo for this candidate generation, shared by the
        // rebuild-scope expansion, the retain pass, and every adaptive policy
        // created below (issue #7018).
        let mut route_override_memo = RouteOverrideFactsMemo::new(config);
        include_adaptive_concurrency_route_rebuilds(
            &current.adaptive_concurrency_instances,
            &mut route_override_memo,
            &mut proxy_ids_to_rebuild,
            &mut rebuild_adaptive_globals,
        );
        let mut global_plugins_changed = rebuild_globals || rebuild_adaptive_globals;
        let mut adaptive_concurrency_instances = retained_adaptive_concurrency_states(
            &current.adaptive_concurrency_instances,
            &mut route_override_memo,
        );
        let mut tcp_connection_throttle_instances = retained_tcp_connection_throttle_states(
            &current.tcp_connection_throttle_instances,
            config,
        );
        let force_country_mmdb_refresh = country_mmdb_load_session.refresh_country_mmdb_plugins();
        let active_country_mmdb_configs: HashMap<CountryMmdbPluginId, &PluginConfig> = config
            .plugin_configs
            .iter()
            .filter(|plugin_config| country_mmdb_plugin_is_active(config, plugin_config))
            .map(|plugin_config| (country_mmdb_plugin_id(plugin_config), plugin_config))
            .collect();
        let mut forced_country_mmdb_instances = CountryMmdbPluginInstanceMap::new();
        if force_country_mmdb_refresh {
            for (id, plugin_config) in
                active_country_mmdb_configs
                    .iter()
                    .filter(|(_, plugin_config)| {
                        !restrict_country_mmdb_refresh_to_rebuild_scope
                            || country_mmdb_plugin_is_in_rebuild_scope(
                                config,
                                plugin_config,
                                &proxy_ids_to_rebuild,
                                rebuild_globals,
                            )
                    })
            {
                match try_create_plugin(
                    plugin_config,
                    config,
                    &self.http_client,
                    country_mmdb_load_session,
                    &current.adaptive_concurrency_instances,
                    &mut adaptive_concurrency_instances,
                    &mut route_override_memo,
                    &current.tcp_connection_throttle_instances,
                    &mut tcp_connection_throttle_instances,
                ) {
                    Ok(Some(plugin)) => {
                        // The replacement always comes from the incoming
                        // config. When its node-local file was temporarily
                        // unreadable the load session has already substituted
                        // the live generation's last-known-good snapshot, so
                        // the instance carries current policy over retained
                        // data rather than preserving a stale instance
                        // wholesale.
                        forced_country_mmdb_instances.insert(id.clone(), plugin);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        error!(
                            "Config reload: {}",
                            crate::startup::sanitize_startup_cause(&error, &[])
                        );
                        plugin_errors.push(error);
                    }
                }
            }
        }
        let mut country_mmdb_instances: CountryMmdbPluginInstanceMap = current
            .country_mmdb_instances
            .iter()
            .filter(|(id, _)| active_country_mmdb_configs.contains_key(*id))
            .map(|(id, plugin)| (id.clone(), Arc::clone(plugin)))
            .collect();
        if force_country_mmdb_refresh {
            country_mmdb_instances.extend(forced_country_mmdb_instances.clone());
        }
        let forced_country_mmdb_instances =
            force_country_mmdb_refresh.then_some(&forced_country_mmdb_instances);
        let country_mmdb_replacements: HashMap<usize, Arc<dyn Plugin>> =
            if let Some(forced) = forced_country_mmdb_instances {
                current
                    .country_mmdb_instances
                    .iter()
                    .filter_map(|(id, plugin)| {
                        forced.get(id).map(|replacement| {
                            (
                                Arc::as_ptr(plugin) as *const () as usize,
                                Arc::clone(replacement),
                            )
                        })
                    })
                    .collect()
            } else {
                HashMap::new()
            };

        // Unwind-safety net for the named-schema reload bracket opened below:
        // the explicit commit/abort calls on every normal path disarm it, and
        // its `Drop` discards the staging map if construction panics before
        // either runs (see `registry::begin_reload_guarded`).
        let _schema_reload_guard = if rebuild_globals {
            Some(
                crate::plugins::utils::log_schema::registry::begin_reload_guarded()
                    .map_err(|error| format!("Config reload rejected: {error}"))?,
            )
        } else {
            None
        };

        // Rebuild globals if any global plugin config changed
        let mut new_globals = if rebuild_globals {
            let mut global_plugins: Vec<Arc<dyn Plugin>> = Vec::new();

            // Stage the named-schema registry first so subsequent global /
            // proxy plugins can resolve `schema_ref` against the new state
            // via the reload thread's staging-visibility. The bracket is
            // left OPEN here — commit/abort runs once the rest of the
            // delta build has succeeded or failed (see plugin_errors
            // handling below), so the registry stays atomically tied to
            // the PluginCache that gets swapped in.
            //
            // This runs for every global-plugin rebuild, not just when
            // `transaction_log_schema` itself changed — the bracket is
            // cheap (one Mutex acquire + empty HashMap) and guarantees
            // the registry stays in sync even if a sibling global plugin
            // was the trigger for the rebuild. The bracket itself was opened
            // just above, guarded against unwinding.
            for pc in &config.plugin_configs {
                if !pc.enabled || pc.scope != PluginScope::Global {
                    continue;
                }
                if pc.plugin_name != "transaction_log_schema" {
                    continue;
                }
                match try_create_plugin_for_cache(
                    pc,
                    config,
                    &self.http_client,
                    country_mmdb_load_session,
                    forced_country_mmdb_instances,
                    &mut country_mmdb_instances,
                    &current.adaptive_concurrency_instances,
                    &mut adaptive_concurrency_instances,
                    &mut route_override_memo,
                    &current.tcp_connection_throttle_instances,
                    &mut tcp_connection_throttle_instances,
                ) {
                    // Config-only: construction stages the registry entry, but
                    // the instance must never enter runtime hook/cache lists.
                    Ok(Some(_)) => {}
                    Ok(None) => {}
                    Err(e) => {
                        error!(
                            "Config reload: {}",
                            crate::startup::sanitize_startup_cause(&e, &[])
                        );
                        plugin_errors.push(e);
                    }
                }
            }

            for pc in plugin_configs_in_canonical_order(&config.plugin_configs) {
                if !pc.enabled {
                    continue;
                }
                if pc.plugin_name == "transaction_log_schema" {
                    continue; // already constructed
                }
                if pc.scope == PluginScope::Global {
                    match try_create_plugin_for_cache(
                        pc,
                        config,
                        &self.http_client,
                        country_mmdb_load_session,
                        forced_country_mmdb_instances,
                        &mut country_mmdb_instances,
                        &current.adaptive_concurrency_instances,
                        &mut adaptive_concurrency_instances,
                        &mut route_override_memo,
                        &current.tcp_connection_throttle_instances,
                        &mut tcp_connection_throttle_instances,
                    ) {
                        Ok(Some(plugin)) => global_plugins.push(plugin),
                        Ok(None) => {}
                        Err(e) => {
                            error!(
                                "Config reload: {}",
                                crate::startup::sanitize_startup_cause(&e, &[])
                            );
                            plugin_errors.push(e);
                        }
                    }
                }
            }
            plugin_errors.extend(prepare_plugin_chain(
                &mut global_plugins,
                None,
                self.http_client.real_ip_header(),
            ));
            Arc::new(global_plugins)
        } else if rebuild_adaptive_globals {
            // Route compatibility can require a fresh global adaptive view
            // without any global PluginConfig changing. Replace only those
            // wrappers so unrelated stateful globals retain their Arc/state.
            let mut global_plugins = globals_without_adaptive_concurrency(&current.global_plugins);
            for pc in plugin_configs_in_canonical_order(&config.plugin_configs) {
                if !pc.enabled
                    || pc.scope != PluginScope::Global
                    || pc.plugin_name != "adaptive_concurrency"
                {
                    continue;
                }
                match try_create_plugin_for_cache(
                    pc,
                    config,
                    &self.http_client,
                    country_mmdb_load_session,
                    forced_country_mmdb_instances,
                    &mut country_mmdb_instances,
                    &current.adaptive_concurrency_instances,
                    &mut adaptive_concurrency_instances,
                    &mut route_override_memo,
                    &current.tcp_connection_throttle_instances,
                    &mut tcp_connection_throttle_instances,
                ) {
                    Ok(Some(plugin)) => global_plugins.push(plugin),
                    Ok(None) => {}
                    Err(e) => {
                        error!(
                            "Config reload: {}",
                            crate::startup::sanitize_startup_cause(&e, &[])
                        );
                        plugin_errors.push(e);
                    }
                }
            }
            plugin_errors.extend(prepare_plugin_chain(
                &mut global_plugins,
                None,
                self.http_client.real_ip_header(),
            ));
            Arc::new(global_plugins)
        } else {
            Arc::clone(&current.global_plugins)
        };
        if force_country_mmdb_refresh {
            let (replaced_globals, changed) =
                replace_country_mmdb_instances(&new_globals, &country_mmdb_replacements);
            new_globals = replaced_globals;
            global_plugins_changed |= changed;
        }

        // Build index of proxy-scoped plugin configs for efficient lookup.
        // Both indexes are keyed by `(namespace, id)` so a proxy only ever
        // resolves plugin configs from its own tenant.
        let mut proxy_scoped_configs: ProxyScopedConfigIndex = HashMap::new();
        let mut proxy_group_configs: ProxyGroupConfigIndex = HashMap::new();
        for pc in plugin_configs_in_canonical_order(&config.plugin_configs) {
            if !pc.enabled {
                continue;
            }
            if pc.scope == PluginScope::Proxy
                && let Some(ref proxy_id) = pc.proxy_id
            {
                proxy_scoped_configs
                    .entry((pc.namespace.as_str(), proxy_id.as_str()))
                    .or_default()
                    .push(pc);
            } else if pc.scope == PluginScope::ProxyGroup {
                proxy_group_configs.insert(
                    NamespacedResourceId::new(pc.namespace.as_str(), pc.id.as_str()),
                    pc,
                );
            }
        }

        let mut active_proxy_group_ids: HashSet<NamespacedResourceId> = HashSet::new();
        for proxy in &config.proxies {
            for assoc in &proxy.plugins {
                let identity = NamespacedResourceId::new(
                    proxy.namespace.as_str(),
                    assoc.plugin_config_id.as_str(),
                );
                if proxy_group_configs.contains_key(&identity) {
                    active_proxy_group_ids.insert(identity);
                }
            }
        }

        // Shared ProxyGroup plugin instances. Start with unchanged current
        // instances that are still referenced in the post-delta config. This
        // keeps state shared with unchanged proxies but drops cascade-deleted
        // group state once the last proxy association is removed.
        //
        // A retained instance must also still resolve the same named-schema
        // definition: loggers compile `schema_ref` at construction, so when a
        // global `transaction_log_schema` change re-staged the registry
        // (`rebuild_globals`) and the definition a group instance resolved has
        // changed, retaining it would keep emitting the old output contract
        // (for example a newly added privacy `omit`) indefinitely. Such groups
        // are reconstructed against the staged registry below, and every proxy
        // associated with them is rebuilt so they keep sharing one instance.
        let mut schema_invalidated_groups: Vec<NamespacedResourceId> = Vec::new();
        let mut group_plugin_instances: ProxyGroupInstanceMap = current
            .proxy_group_plugins
            .iter()
            .filter_map(|(identity, existing)| {
                if !active_proxy_group_ids.contains(identity) {
                    return None;
                }
                let pc = proxy_group_configs.get(identity)?;
                if rebuild_globals
                    && proxy_group_schema_ref_definition(pc) != existing.schema_ref_definition
                {
                    schema_invalidated_groups.push(identity.clone());
                    return None;
                }
                if pc.plugin_name == "adaptive_concurrency"
                    && !adaptive_concurrency_instances
                        .contains_key(&adaptive_concurrency_policy_id(pc))
                {
                    return None;
                }
                if pc.plugin_name == "geo_restriction"
                    && forced_country_mmdb_instances
                        .is_some_and(|forced| forced.contains_key(&country_mmdb_plugin_id(pc)))
                {
                    return None;
                }
                if same_proxy_group_plugin_config(&existing.config, pc) {
                    Some((identity.clone(), existing.clone()))
                } else {
                    None
                }
            })
            .collect();
        if !schema_invalidated_groups.is_empty() {
            for proxy in &config.proxies {
                let references_invalidated_group = proxy.plugins.iter().any(|assoc| {
                    schema_invalidated_groups.iter().any(|identity| {
                        *identity
                            == NamespacedResourceId::new(
                                proxy.namespace.as_str(),
                                assoc.plugin_config_id.as_str(),
                            )
                    })
                });
                if references_invalidated_group {
                    proxy_ids_to_rebuild.insert(proxy_namespaced_id(proxy));
                }
            }
        }
        if let Some(forced) = forced_country_mmdb_instances {
            for (id, plugin_config) in &active_country_mmdb_configs {
                if plugin_config.scope != PluginScope::ProxyGroup {
                    continue;
                }
                if let Some(plugin) = forced.get(id) {
                    group_plugin_instances.insert(
                        NamespacedResourceId::new(
                            plugin_config.namespace.as_str(),
                            plugin_config.id.as_str(),
                        ),
                        ProxyGroupPluginInstance::new(Arc::clone(plugin), (*plugin_config).clone()),
                    );
                }
            }
        }

        // Clone the current map and patch it
        let mut new_map: HashMap<String, Arc<Vec<Arc<dyn Plugin>>>> = current.proxy_plugins.clone();

        // Remove deleted proxies (namespace-qualified runtime keys)
        for resource in removed_proxy_ids {
            new_map.remove(&resource.runtime_key());
        }

        // Rebuild only the affected proxies' plugin lists
        for proxy in &config.proxies {
            if !proxy_ids_to_rebuild.contains(&proxy_namespaced_id(proxy)) {
                continue;
            }

            let mut merged: Vec<Arc<dyn Plugin>> = new_globals.as_ref().clone();
            let global_ptrs: HashSet<usize> = merged
                .iter()
                .map(|p| Arc::as_ptr(p) as *const () as usize)
                .collect();

            let proxy_plugin_ids: HashSet<&str> = proxy
                .plugins
                .iter()
                .map(|a| a.plugin_config_id.as_str())
                .collect();

            if let Some(scoped_configs) =
                proxy_scoped_configs.get(&(proxy.namespace.as_str(), proxy.id.as_str()))
            {
                for pc in scoped_configs {
                    if proxy_plugin_ids.contains(pc.id.as_str()) {
                        match try_create_plugin_for_cache(
                            pc,
                            config,
                            &self.http_client,
                            country_mmdb_load_session,
                            forced_country_mmdb_instances,
                            &mut country_mmdb_instances,
                            &current.adaptive_concurrency_instances,
                            &mut adaptive_concurrency_instances,
                            &mut route_override_memo,
                            &current.tcp_connection_throttle_instances,
                            &mut tcp_connection_throttle_instances,
                        ) {
                            Ok(Some(plugin)) => {
                                // Translator-owned no-static-rules consumers
                                // are additive: the global instance keeps its
                                // operator-authored rules, then this proxy-local
                                // instance applies the selected route override.
                                // Every ordinary scoped config keeps the normal
                                // proxy-overrides-global contract.
                                if !is_istio_route_transform_consumer(pc, &proxy.id) {
                                    remove_shadowed_global_plugin(
                                        &mut merged,
                                        &global_ptrs,
                                        &plugin,
                                    );
                                }
                                merged.push(plugin);
                            }
                            Ok(None) => {
                                if !is_istio_route_transform_consumer(pc, &proxy.id) {
                                    remove_shadowed_global_plugin_by_name(
                                        &mut merged,
                                        &global_ptrs,
                                        &pc.plugin_name,
                                    );
                                }
                            }
                            Err(e) => {
                                error!(
                                    proxy_id = %crate::startup::sanitize_startup_scalar(&proxy.id),
                                    "Config reload: {}",
                                    crate::startup::sanitize_startup_cause(&e, &[])
                                );
                                plugin_errors.push(format!("proxy_id={:?}: {}", proxy.id, e));
                            }
                        }
                    }
                }
            }

            // Resolve proxy_group-scoped plugins via the proxy's association
            // list, resolved within the proxy's own namespace.
            for assoc in proxy_plugin_associations_in_canonical_order(proxy) {
                let group_identity = NamespacedResourceId::new(
                    proxy.namespace.as_str(),
                    assoc.plugin_config_id.as_str(),
                );
                if let Some(pc) = proxy_group_configs.get(&group_identity) {
                    if let Some(existing) = group_plugin_instances.get(&group_identity) {
                        let plugin = Arc::clone(&existing.plugin);
                        remove_shadowed_global_plugin(&mut merged, &global_ptrs, &plugin);
                        merged.push(plugin);
                    } else {
                        match try_create_plugin_for_cache(
                            pc,
                            config,
                            &self.http_client,
                            country_mmdb_load_session,
                            forced_country_mmdb_instances,
                            &mut country_mmdb_instances,
                            &current.adaptive_concurrency_instances,
                            &mut adaptive_concurrency_instances,
                            &mut route_override_memo,
                            &current.tcp_connection_throttle_instances,
                            &mut tcp_connection_throttle_instances,
                        ) {
                            Ok(Some(plugin)) => {
                                group_plugin_instances.insert(
                                    group_identity.clone(),
                                    ProxyGroupPluginInstance::new(
                                        Arc::clone(&plugin),
                                        (*pc).clone(),
                                    ),
                                );
                                remove_shadowed_global_plugin(&mut merged, &global_ptrs, &plugin);
                                merged.push(plugin);
                            }
                            Ok(None) => {
                                remove_shadowed_global_plugin_by_name(
                                    &mut merged,
                                    &global_ptrs,
                                    &pc.plugin_name,
                                );
                            }
                            Err(e) => {
                                error!(
                                    proxy_id = %crate::startup::sanitize_startup_scalar(&proxy.id),
                                    plugin_config_id = %crate::startup::sanitize_startup_scalar(&pc.id),
                                    "Config reload: {}",
                                    crate::startup::sanitize_startup_cause(&e, &[])
                                );
                                plugin_errors.push(format!("proxy_id={:?}: {}", proxy.id, e));
                            }
                        }
                    }
                }
            }

            plugin_errors.extend(prepare_plugin_chain(
                &mut merged,
                Some(proxy),
                self.http_client.real_ip_header(),
            ));
            new_map.insert(proxy_runtime_key(proxy), Arc::new(merged));
        }

        // An accepted file-dependency generation is independent of serialized
        // ConfigDelta timestamps. Patch unchanged proxy views by old geo Arc
        // identity so only geo instances change and unrelated state survives.
        let mut proxy_keys_to_refresh: HashSet<String> = proxy_ids_to_rebuild
            .iter()
            .map(|resource| resource.runtime_key())
            .collect();
        if force_country_mmdb_refresh {
            for (proxy_key, plugins) in &mut new_map {
                let (replacement, changed) =
                    replace_country_mmdb_instances(plugins, &country_mmdb_replacements);
                if changed {
                    *plugins = replacement;
                    proxy_keys_to_refresh.insert(proxy_key.clone());
                }
            }
        }

        // Update buffering maps for changed proxies
        let mut new_buffering: BufferingMap = current.requires_buffering.clone();
        let mut new_req_buffering: RequestBufferingMap = current.requires_request_buffering.clone();
        let mut new_ws_frame: WsFrameMap = current.requires_ws_frame.clone();
        let mut new_openai_auth_error_envelope: OpenAiAuthErrorEnvelopeMap =
            current.openai_auth_error_envelope.clone();
        for resource in removed_proxy_ids {
            let key = resource.runtime_key();
            new_buffering.remove(&key);
            new_req_buffering.remove(&key);
            new_ws_frame.remove(&key);
            new_openai_auth_error_envelope.remove(&key);
        }
        for proxy in &config.proxies {
            let proxy_key = proxy_runtime_key(proxy);
            if proxy_keys_to_refresh.contains(&proxy_key)
                && let Some(plugins) = new_map.get(&proxy_key)
            {
                new_buffering.insert(
                    proxy_key.clone(),
                    plugins.iter().any(|p| p.requires_response_body_buffering()),
                );
                new_req_buffering.insert(
                    proxy_key.clone(),
                    plugins.iter().any(|p| p.requires_request_body_buffering()),
                );
                new_ws_frame.insert(
                    proxy_key.clone(),
                    plugins.iter().any(|p| p.requires_websocket_framing()),
                );
                new_openai_auth_error_envelope.insert(
                    proxy_key,
                    proxy_has_openai_auth_error_envelope_plugin(plugins),
                );
            }
        }

        // Reject the delta if any enabled plugin failed validation or could
        // not be resolved. The staged generation has not been published, so
        // callers keep serving the last known-good cache.
        // When `rebuild_globals` was true, we opened a registry reload
        // bracket above — abort it so the process-global named-schema
        // registry doesn't get mutated by a config that's being rejected.
        if !plugin_errors.is_empty() {
            if rebuild_globals
                && let Err(error) = crate::plugins::utils::log_schema::registry::abort_reload()
            {
                plugin_errors.push(error);
            }
            return Err(format!(
                "Config reload rejected: {} plugin config(s) failed validation: {}",
                plugin_errors.len(),
                plugin_errors.join("; ")
            ));
        }

        let country_mmdb_snapshot_bytes = match country_mmdb_snapshot_bytes(&new_map, &new_globals)
        {
            Ok(bytes) => bytes,
            Err(error) => {
                if rebuild_globals {
                    crate::plugins::utils::log_schema::registry::abort_reload().map_err(
                        |registry_error| {
                            format!(
                                "Config reload rejected: {error}; registry abort also failed: {registry_error}"
                            )
                        },
                    )?;
                }
                return Err(format!("Config reload rejected: {error}"));
            }
        };

        if let Err(error) = start_background_tasks(&new_map, &new_globals) {
            if rebuild_globals {
                crate::plugins::utils::log_schema::registry::abort_reload().map_err(
                    |registry_error| {
                        format!(
                            "Config reload rejected: {error}; registry abort also failed: {registry_error}"
                        )
                    },
                )?;
            }
            return Err(format!("Config reload rejected: {error}"));
        }
        if let Err(error) = reject_after_jwks_startup_if_requested_for_test() {
            if rebuild_globals {
                crate::plugins::utils::log_schema::registry::abort_reload().map_err(
                    |registry_error| {
                        format!(
                            "Config reload rejected: {error}; registry abort also failed: {registry_error}"
                        )
                    },
                )?;
            }
            return Err(format!("Config reload rejected: {error}"));
        }

        // Rebuild protocol snapshot (plugins + phase data) for changed proxies.
        // Clone-and-patch from the current snapshot so unchanged proxies are preserved.
        let mut new_proxy_proto = current.protocol_snapshot.proxy.clone();
        let mut new_grpc_web_proxy = current.protocol_snapshot.grpc_web_proxy.clone();
        for resource in removed_proxy_ids {
            let key = resource.runtime_key();
            new_proxy_proto.remove(&key);
            new_grpc_web_proxy.remove(&key);
        }
        let mut refreshed_proxy_chains: Vec<&[Arc<dyn Plugin>]> = Vec::new();
        for proxy in &config.proxies {
            let proxy_key = proxy_runtime_key(proxy);
            if proxy_keys_to_refresh.contains(&proxy_key)
                && let Some(plugins) = new_map.get(&proxy_key)
            {
                let mut inner = HashMap::with_capacity(ALL_PROXY_PROTOCOLS.len());
                for &proto in &ALL_PROXY_PROTOCOLS {
                    inner.insert(proto, build_protocol_entry(plugins, &new_globals, proto));
                }
                new_proxy_proto.insert(proxy_key.clone(), inner);
                log_undeclared_early_route_bound_plugin(Some(proxy_key.as_str()), plugins);
                refreshed_proxy_chains.push(plugins.as_slice());
                new_grpc_web_proxy.insert(proxy_key, build_grpc_web_protocol_entry(plugins));
            }
        }
        let new_global_proto = if global_plugins_changed {
            let mut g = HashMap::with_capacity(ALL_PROXY_PROTOCOLS.len());
            for &proto in &ALL_PROXY_PROTOCOLS {
                let entry = build_protocol_entry(&new_globals, &new_globals, proto);
                g.insert(proto, entry);
            }
            log_undeclared_early_route_bound_plugin(None, &new_globals);
            log_global_grpc_only_admission_plugins(&new_globals);
            g
        } else {
            current.protocol_snapshot.global.clone()
        };
        if global_plugins_changed || !refreshed_proxy_chains.is_empty() {
            let globals_to_check: &[Arc<dyn Plugin>] = if global_plugins_changed {
                &new_globals
            } else {
                &[]
            };
            log_unprotected_custom_request_plugins(globals_to_check, refreshed_proxy_chains);
        }
        let new_grpc_web_global = if global_plugins_changed {
            build_grpc_web_protocol_entry(&new_globals)
        } else {
            current.protocol_snapshot.grpc_web_global.clone()
        };

        let new_global_requires_buffering = if global_plugins_changed {
            new_globals
                .iter()
                .any(|p| p.requires_response_body_buffering())
        } else {
            current.global_requires_buffering
        };
        let new_global_requires_request_buffering = if global_plugins_changed {
            new_globals
                .iter()
                .any(|p| p.requires_request_body_buffering())
        } else {
            current.global_requires_request_buffering
        };
        let new_global_requires_ws_frame = if global_plugins_changed {
            new_globals.iter().any(|p| p.requires_websocket_framing())
        } else {
            current.global_requires_ws_frame
        };
        let new_global_openai_auth_error_envelope = if global_plugins_changed {
            proxy_has_openai_auth_error_envelope_plugin(&new_globals)
        } else {
            current.global_openai_auth_error_envelope
        };

        // Extract before commit_reload so a duplicate-exporter failure cannot
        // leave the named-schema registry promoted against a rejected cache.
        let mesh_bpf_metrics_exporter = match extract_mesh_bpf_metrics_exporter(&new_globals) {
            Ok(exporter) => exporter,
            Err(error) => {
                if rebuild_globals {
                    crate::plugins::utils::log_schema::registry::abort_reload().map_err(
                        |registry_error| {
                            format!(
                                "Config reload rejected: {error}; registry abort also failed: {registry_error}"
                            )
                        },
                    )?;
                }
                return Err(format!("Config reload rejected: {error}"));
            }
        };

        let lifecycle_advances: HashSet<String> = config
            .proxies
            .iter()
            .filter_map(|proxy| {
                let key = proxy_runtime_key(proxy);
                let previous = current
                    .proxy_plugins
                    .get(&key)
                    .map(Arc::as_ref)
                    .unwrap_or(current.global_plugins.as_ref());
                let next = new_map
                    .get(&key)
                    .map(Arc::as_ref)
                    .unwrap_or(new_globals.as_ref());
                proxy_alerts_instances_changed(previous, next).then_some(key)
            })
            .collect();
        // The lifecycle generations and the api_chargeback overflow
        // reservations are the last fallible steps; both run before
        // `commit_reload` so a refusal (for example an overflow budget that
        // cannot reserve the new rows) cannot leave the named-schema registry
        // promoted against a rejected cache (issue #7198).
        let prepared = build_proxy_lifecycle_generations_with_advances(
            &current.proxy_lifecycle_generations,
            current.proxy_lifecycle_generation_high_water,
            config,
            &lifecycle_advances,
        )
        .and_then(|lifecycle| {
            crate::plugins::api_chargeback::prepare_global_overflow_reservations(config)
                .map(|overflow| (lifecycle, overflow))
        });
        let (
            (proxy_lifecycle_generations, proxy_lifecycle_generation_high_water),
            overflow_reservations,
        ) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                if rebuild_globals {
                    crate::plugins::utils::log_schema::registry::abort_reload().map_err(
                        |registry_error| {
                            format!("{error}; registry abort also failed: {registry_error}")
                        },
                    )?;
                }
                return Err(error);
            }
        };

        // Delta build succeeded. If a registry reload bracket was opened
        // above (rebuild_globals == true), promote the staged named
        // schemas now — pairs with the `begin_reload` at the top.
        if rebuild_globals {
            crate::plugins::utils::log_schema::registry::commit_reload()
                .map_err(|error| format!("Config reload rejected: {error}"))?;
        }

        // Recomputed against the incoming config and the NEW global TCP entry
        // on every delta, including the `global_plugins_changed == false` reuse
        // path: a plugin-config row can be enabled or disabled without the
        // built global chain being rebuilt, and this bit derives from both.
        let node_waypoint_destination_authz_ready =
            compute_node_waypoint_destination_authz_ready(config, &new_global_proto);

        let inner = Arc::new(PluginCacheInner::new(
            new_map,
            new_globals,
            new_buffering,
            new_global_requires_buffering,
            new_req_buffering,
            new_global_requires_request_buffering,
            ProtocolSnapshot {
                node_waypoint_destination_authz_ready,
                proxy: new_proxy_proto,
                global: new_global_proto,
                grpc_web_proxy: new_grpc_web_proxy,
                grpc_web_global: new_grpc_web_global,
            },
            new_ws_frame,
            new_global_requires_ws_frame,
            new_openai_auth_error_envelope,
            new_global_openai_auth_error_envelope,
            group_plugin_instances,
            adaptive_concurrency_instances,
            country_mmdb_instances,
            country_mmdb_snapshot_bytes,
            tcp_connection_throttle_instances,
            proxy_lifecycle_generations,
            proxy_lifecycle_generation_high_water,
            mesh_bpf_metrics_exporter,
            overflow_reservations,
        ));
        jwks_rollback.disarm();
        Ok(inner)
    }

    pub fn apply_delta(
        &self,
        config: &GatewayConfig,
        proxy_ids_to_rebuild: &HashSet<NamespacedResourceId>,
        removed_proxy_ids: &[NamespacedResourceId],
        rebuild_globals: bool,
    ) -> Result<(), String> {
        let current = self.inner.load();
        let jwks_rollback = StagedJwksPolicyRollback::for_published(&current);
        let inner = self.build_delta_inner(
            &current,
            config,
            proxy_ids_to_rebuild,
            removed_proxy_ids,
            rebuild_globals,
            CountryMmdbLoadMode::Standard,
        )?;
        jwks_rollback.disarm();

        // Single atomic swap — readers see old or new, never a partial state.
        self.store_inner(Arc::clone(&inner));

        // Clean up JWKS cache entries (and their background refresh tasks)
        // after commit so a rejected staged cache never prunes the live set.
        Self::retain_active_uris_for_inner(&inner);
        // Retire per-proxy alert lifecycle rows on preserved global/group
        // instances so delete/rename/ID-reuse cannot inherit prior state.
        Self::retain_active_proxy_lifecycle_for_inner(&inner, config);

        Ok(())
    }

    /// Get the pre-resolved plugins for a proxy. Lock-free O(1) lookup.
    ///
    /// Returns an Arc to the cached plugin Vec — zero allocation per request.
    /// Callers iterate by reference; no Vec clone needed.
    pub fn get_plugins(&self, namespace: &str, proxy_id: &str) -> Arc<Vec<Arc<dyn Plugin>>> {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.inner.load().get_plugins(key.as_str())
        })
    }

    /// Get pre-resolved plugins for a proxy filtered by protocol. Lock-free O(1) lookup.
    ///
    /// Returns only plugins that declare support for the given protocol.
    /// Pre-computed at config reload time — zero filtering cost per request.
    pub fn get_plugins_for_protocol(
        &self,
        namespace: &str,
        proxy_id: &str,
        protocol: ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.inner
                .load()
                .get_plugins_for_protocol(key.as_str(), protocol)
        })
    }

    /// Get pre-computed auth plugins for a proxy+protocol. Lock-free O(1) lookup.
    /// Returns only plugins where `is_auth_plugin() == true`, pre-filtered at
    /// config reload time — eliminates the per-request `filter().collect()` Vec allocation.
    ///
    /// Standalone accessor: each call loads the cache independently. Request
    /// paths that need multiple plugin-cache values should use
    /// `request_view()` for cross-accessor generation consistency.
    pub fn get_auth_plugins(
        &self,
        namespace: &str,
        proxy_id: &str,
        protocol: ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.inner.load().get_auth_plugins(key.as_str(), protocol)
        })
    }

    /// Get pre-computed capability bitset for a proxy+protocol. Lock-free O(1) lookup.
    /// Replaces per-request `plugins.iter().any(|p| p.some_flag())` scans.
    ///
    /// Standalone accessor: each call loads the cache independently. Request
    /// paths that need multiple plugin-cache values should use
    /// `request_view()` for cross-accessor generation consistency.
    pub fn get_capabilities(
        &self,
        namespace: &str,
        proxy_id: &str,
        protocol: ProxyProtocol,
    ) -> PluginCapabilities {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.inner.load().get_capabilities(key.as_str(), protocol)
        })
    }

    /// Check whether any plugin for this proxy requires response body buffering.
    /// Pre-computed at config load time — O(1) lookup instead of per-request iteration.
    ///
    /// Standalone accessor: each call loads the cache independently. Request
    /// paths that need multiple plugin-cache values should use
    /// `request_view()` for cross-accessor generation consistency.
    pub fn requires_response_body_buffering(&self, namespace: &str, proxy_id: &str) -> bool {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.inner
                .load()
                .requires_response_body_buffering(key.as_str())
        })
    }

    /// Check whether any plugin for this proxy may require request body
    /// buffering. This is a config-time upper bound used to skip per-request
    /// plugin scans entirely when body-aware plugins are absent.
    /// Pre-computed at config load time — O(1) lookup instead of per-request iteration.
    pub fn requires_request_body_buffering(&self, namespace: &str, proxy_id: &str) -> bool {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.inner
                .load()
                .requires_request_body_buffering(key.as_str())
        })
    }

    /// Check whether any plugin for this proxy requires parsed WebSocket framing.
    /// When false, the WebSocket frame forwarding loop skips plugins entirely (zero overhead).
    /// Pre-computed at config load time — O(1) lookup instead of per-request iteration.
    ///
    /// Standalone accessor: each call loads the cache independently. Request
    /// paths that need multiple plugin-cache values should use
    /// `request_view()` for cross-accessor generation consistency.
    pub fn requires_ws_frame_hooks(&self, namespace: &str, proxy_id: &str) -> bool {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.inner.load().requires_ws_frame_hooks(key.as_str())
        })
    }

    /// Check whether authentication rejects on this proxy should use the OpenAI
    /// nested error envelope.
    pub fn uses_openai_auth_error_envelope(&self, namespace: &str, proxy_id: &str) -> bool {
        PROXY_KEY_BUF.with(|buf| {
            let mut key = buf.borrow_mut();
            write_namespaced_runtime_key(&mut key, namespace, proxy_id);
            self.inner
                .load()
                .uses_openai_auth_error_envelope(key.as_str())
        })
    }

    /// Collect all hostnames that plugins will send traffic to.
    ///
    /// Iterates all cached plugin instances (global + per-proxy) and calls
    /// `warmup_hostnames()` on each. Returns deduplicated hostnames suitable
    /// for feeding into `DnsCache::warmup()`.
    pub fn collect_warmup_hostnames(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut result = Vec::new();
        let inner = self.inner.load();

        // Collect from global plugins
        for plugin in inner.global_plugins.iter() {
            for host in plugin.warmup_hostnames() {
                if seen.insert(host.clone()) {
                    result.push(host);
                }
            }
        }

        // Collect from per-proxy plugins
        for plugins in inner.proxy_plugins.values() {
            for plugin in plugins.iter() {
                for host in plugin.warmup_hostnames() {
                    if seen.insert(host.clone()) {
                        result.push(host);
                    }
                }
            }
        }

        result
    }

    /// Live `adaptive_concurrency` policy count and their tracked targets'
    /// summed limits and in-flight admissions, for `GET /admin/metrics`.
    /// Summed at read time from each policy's active tracking space; never
    /// called on the request path.
    pub fn adaptive_concurrency_totals(&self) -> (usize, AdaptiveConcurrencyTotals) {
        let inner = self.inner.load();
        let mut totals = AdaptiveConcurrencyTotals::default();
        for instance in inner.adaptive_concurrency_instances.values() {
            let policy = instance.limiter.totals();
            totals.tracked_targets = totals
                .tracked_targets
                .saturating_add(policy.tracked_targets);
            totals.limit = totals.limit.saturating_add(policy.limit);
            totals.in_flight = totals.in_flight.saturating_add(policy.in_flight);
        }
        (inner.adaptive_concurrency_instances.len(), totals)
    }

    /// Total number of keys tracked across all plugin instances that report a
    /// count: rate limiters and other stateful plugins such as caches.
    pub fn total_rate_limiter_keys(&self) -> usize {
        let mut total = 0usize;
        let mut seen = std::collections::HashSet::new();
        let inner = self.inner.load();

        // Count from global plugins
        for plugin in inner.global_plugins.iter() {
            let ptr = Arc::as_ptr(plugin) as *const () as usize;
            if seen.insert(ptr)
                && let Some(count) = plugin.tracked_keys_count()
            {
                total += count;
            }
        }

        // Count from per-proxy plugins (deduplicate by pointer identity)
        for plugins in inner.proxy_plugins.values() {
            for plugin in plugins.iter() {
                let ptr = Arc::as_ptr(plugin) as *const () as usize;
                if seen.insert(ptr)
                    && let Some(count) = plugin.tracked_keys_count()
                {
                    total += count;
                }
            }
        }

        total
    }

    /// Live TCP connections currently admitted by every `tcp_connection_throttle`
    /// policy in the published generation, summed across keys.
    ///
    /// Read on demand for authenticated `/admin/metrics`: it walks each
    /// policy's counter map and adds nothing to the stream admission path.
    /// Connections still held by a policy that was since removed finish against
    /// their detached state and are not counted here.
    pub fn tcp_connection_throttle_active_connections(&self) -> u64 {
        self.inner
            .load()
            .tcp_connection_throttle_instances
            .values()
            .fold(0u64, |total, instance| {
                total.saturating_add(instance.state.active_connections())
            })
    }

    /// Deduplicated immutable country-MMDB bytes retained by the live cache
    /// generation. Exposed for diagnostics and admission regression tests.
    pub fn country_mmdb_snapshot_bytes(&self) -> u64 {
        self.inner.load().country_mmdb_snapshot_bytes
    }

    /// Number of proxy entries in the cache (for testing).
    pub fn proxy_count(&self) -> usize {
        self.inner.load().proxy_plugins.len()
    }

    #[allow(clippy::type_complexity)]
    fn build_cache(
        config: &GatewayConfig,
        http_client: &PluginHttpClient,
        current_adaptive_states: &AdaptiveConcurrencyInstanceMap,
        current_tcp_throttle_states: &TcpConnectionThrottleInstanceMap,
    ) -> Result<
        (
            ProxyPluginMap,
            PluginList,
            BufferingMap,
            bool,
            RequestBufferingMap,
            bool,
            WsFrameMap,
            bool,
            OpenAiAuthErrorEnvelopeMap,
            bool,
            ProxyGroupInstanceMap,
            AdaptiveConcurrencyInstanceMap,
            CountryMmdbPluginInstanceMap,
            u64,
            TcpConnectionThrottleInstanceMap,
            crate::plugins::utils::log_schema::registry::ReloadBracketGuard,
        ),
        String,
    > {
        let country_mmdb_load_session =
            CountryMmdbLoadSession::claim(&config.country_mmdb_file_dependency_paths())?;
        // Step 1: Create all enabled global plugins (shared across proxies)
        let mut global_plugins: Vec<Arc<dyn Plugin>> = Vec::new();
        // One route-override memo for this candidate generation, shared by the
        // retain pass and every adaptive policy created below (issue #7018).
        let mut route_override_memo = RouteOverrideFactsMemo::new(config);
        let mut adaptive_concurrency_instances =
            retained_adaptive_concurrency_states(current_adaptive_states, &mut route_override_memo);
        let mut country_mmdb_instances = CountryMmdbPluginInstanceMap::new();
        let mut tcp_connection_throttle_instances =
            retained_tcp_connection_throttle_states(current_tcp_throttle_states, config);

        // Pre-index proxy-scoped plugin configs by `(namespace, proxy_id)` for
        // O(1) lookup instead of scanning all plugin_configs for every proxy
        // (O(P×C) → O(P+C)). The namespace is part of the key so two tenants
        // reusing one bare proxy id never see each other's plugin configs.
        let mut proxy_scoped_configs: ProxyScopedConfigIndex = HashMap::new();

        // Collect all enabled-plugin construction errors to report before bailing.
        let mut plugin_errors: Vec<String> = Vec::new();

        // Pre-index proxy_group-scoped plugin configs by `(namespace, config
        // id)` for shared instance creation. A single ProxyGroup plugin instance
        // is shared across all proxies in that namespace which reference it, so
        // stateful plugins (e.g., rate_limiting) share counters across the group
        // — but never across tenants that reuse one bare config id.
        let mut proxy_group_configs: ProxyGroupConfigIndex = HashMap::new();

        // First pass: stage the named-schema registry from
        // `transaction_log_schema` global plugins so subsequent plugins
        // can resolve `schema_ref:` against the new state via the
        // reload thread's staging-visibility (see `registry::lookup_named`).
        // The bracket is left OPEN here — `commit_reload` only runs after
        // the rest of the plugin-cache build succeeds; `abort_reload`
        // runs if any plugin fails validation, so the process-global
        // registry stays atomically tied to the cache.
        // The guard is an unwind-safety net only: the explicit commit/abort
        // calls below close the bracket on every normal path.
        let schema_reload_guard =
            crate::plugins::utils::log_schema::registry::begin_reload_guarded()
                .map_err(|error| format!("Gateway startup aborted: {error}"))?;
        for pc in &config.plugin_configs {
            if !pc.enabled || pc.scope != PluginScope::Global {
                continue;
            }
            if pc.plugin_name != "transaction_log_schema" {
                continue;
            }
            match try_create_plugin_for_cache(
                pc,
                config,
                http_client,
                &country_mmdb_load_session,
                None,
                &mut country_mmdb_instances,
                current_adaptive_states,
                &mut adaptive_concurrency_instances,
                &mut route_override_memo,
                current_tcp_throttle_states,
                &mut tcp_connection_throttle_instances,
            ) {
                // Config-only: construction stages the registry entry, but
                // the instance must never enter runtime hook/cache lists.
                Ok(Some(_)) => {}
                Ok(None) => {}
                Err(e) => plugin_errors.push(e),
            }
        }

        // Second pass: everything else, including other globals,
        // proxy-scoped, and proxy_group-scoped configs.
        for pc in plugin_configs_in_canonical_order(&config.plugin_configs) {
            if !pc.enabled {
                continue;
            }
            if pc.plugin_name == "transaction_log_schema" {
                continue; // already constructed above
            }
            if pc.scope == PluginScope::Global {
                match try_create_plugin_for_cache(
                    pc,
                    config,
                    http_client,
                    &country_mmdb_load_session,
                    None,
                    &mut country_mmdb_instances,
                    current_adaptive_states,
                    &mut adaptive_concurrency_instances,
                    &mut route_override_memo,
                    current_tcp_throttle_states,
                    &mut tcp_connection_throttle_instances,
                ) {
                    Ok(Some(plugin)) => global_plugins.push(plugin),
                    Ok(None) => {}
                    Err(e) => plugin_errors.push(e),
                }
            } else if pc.scope == PluginScope::Proxy
                && let Some(ref proxy_id) = pc.proxy_id
            {
                proxy_scoped_configs
                    .entry((pc.namespace.as_str(), proxy_id.as_str()))
                    .or_default()
                    .push(pc);
            } else if pc.scope == PluginScope::ProxyGroup {
                proxy_group_configs.insert(
                    NamespacedResourceId::new(pc.namespace.as_str(), pc.id.as_str()),
                    pc,
                );
            }
        }

        // Lazily create shared ProxyGroup plugin instances (created on first
        // reference, then Arc-cloned for subsequent proxies in the group).
        let mut group_plugin_instances: ProxyGroupInstanceMap = HashMap::new();

        // Step 2: For each proxy, resolve its full plugin list
        // (global + proxy-scoped, with proxy overriding global of same name)
        let mut proxy_map: HashMap<String, Arc<Vec<Arc<dyn Plugin>>>> =
            HashMap::with_capacity(config.proxies.len());
        let mut buffering_map: BufferingMap = HashMap::with_capacity(config.proxies.len());
        let mut req_buffering_map: RequestBufferingMap =
            HashMap::with_capacity(config.proxies.len());
        let mut ws_frame_map: WsFrameMap = HashMap::with_capacity(config.proxies.len());
        let mut openai_auth_error_envelope_map: OpenAiAuthErrorEnvelopeMap =
            HashMap::with_capacity(config.proxies.len());

        for proxy in &config.proxies {
            // Start with global plugins
            let mut merged = global_plugins.clone(); // Clones Arcs, not instances
            // Track which Arc pointers came from the global list so we can
            // selectively remove only globals when a proxy-scoped plugin of
            // the same name is added (preserving other proxy-scoped instances).
            let global_ptrs: HashSet<usize> = merged
                .iter()
                .map(|p| Arc::as_ptr(p) as *const () as usize)
                .collect();

            // Collect which plugin config IDs this proxy explicitly references
            let proxy_plugin_ids: std::collections::HashSet<&str> = proxy
                .plugins
                .iter()
                .map(|a| a.plugin_config_id.as_str())
                .collect();

            // Resolve proxy-scoped plugins indexed by `(namespace, proxy_id)`
            // (O(plugins_per_proxy))
            if let Some(scoped_configs) =
                proxy_scoped_configs.get(&(proxy.namespace.as_str(), proxy.id.as_str()))
            {
                for pc in scoped_configs {
                    if proxy_plugin_ids.contains(pc.id.as_str()) {
                        match try_create_plugin_for_cache(
                            pc,
                            config,
                            http_client,
                            &country_mmdb_load_session,
                            None,
                            &mut country_mmdb_instances,
                            current_adaptive_states,
                            &mut adaptive_concurrency_instances,
                            &mut route_override_memo,
                            current_tcp_throttle_states,
                            &mut tcp_connection_throttle_instances,
                        ) {
                            Ok(Some(plugin)) => {
                                // Remove only GLOBAL plugins of the same name —
                                // other proxy-scoped instances are preserved,
                                // allowing multiple instances of the same plugin type.
                                if !is_istio_route_transform_consumer(pc, &proxy.id) {
                                    remove_shadowed_global_plugin(
                                        &mut merged,
                                        &global_ptrs,
                                        &plugin,
                                    );
                                }
                                merged.push(plugin);
                            }
                            Ok(None) => {
                                if !is_istio_route_transform_consumer(pc, &proxy.id) {
                                    remove_shadowed_global_plugin_by_name(
                                        &mut merged,
                                        &global_ptrs,
                                        &pc.plugin_name,
                                    );
                                }
                            }
                            Err(e) => plugin_errors.push(format!("proxy_id={:?}: {}", proxy.id, e)),
                        }
                    }
                }
            }

            // Resolve proxy_group-scoped plugins via the proxy's association
            // list, resolved within the proxy's own namespace. Shared Arc
            // instances are reused across all proxies in the group.
            for assoc in proxy_plugin_associations_in_canonical_order(proxy) {
                let group_identity = NamespacedResourceId::new(
                    proxy.namespace.as_str(),
                    assoc.plugin_config_id.as_str(),
                );
                if let Some(pc) = proxy_group_configs.get(&group_identity) {
                    if let Some(existing) = group_plugin_instances.get(&group_identity) {
                        // Reuse the shared instance (Arc::clone is ~5ns)
                        let plugin = Arc::clone(&existing.plugin);
                        remove_shadowed_global_plugin(&mut merged, &global_ptrs, &plugin);
                        merged.push(plugin);
                    } else {
                        // First proxy to reference this group plugin — create the instance
                        match try_create_plugin_for_cache(
                            pc,
                            config,
                            http_client,
                            &country_mmdb_load_session,
                            None,
                            &mut country_mmdb_instances,
                            current_adaptive_states,
                            &mut adaptive_concurrency_instances,
                            &mut route_override_memo,
                            current_tcp_throttle_states,
                            &mut tcp_connection_throttle_instances,
                        ) {
                            Ok(Some(plugin)) => {
                                group_plugin_instances.insert(
                                    group_identity.clone(),
                                    ProxyGroupPluginInstance::new(
                                        Arc::clone(&plugin),
                                        (*pc).clone(),
                                    ),
                                );
                                remove_shadowed_global_plugin(&mut merged, &global_ptrs, &plugin);
                                merged.push(plugin);
                            }
                            Ok(None) => {
                                remove_shadowed_global_plugin_by_name(
                                    &mut merged,
                                    &global_ptrs,
                                    &pc.plugin_name,
                                );
                            }
                            Err(e) => plugin_errors.push(format!("proxy_id={:?}: {}", proxy.id, e)),
                        }
                    }
                }
            }

            plugin_errors.extend(prepare_plugin_chain(
                &mut merged,
                Some(proxy),
                http_client.real_ip_header(),
            ));

            // Pre-compute whether any plugin requires response body buffering
            let needs_buffering = merged.iter().any(|p| p.requires_response_body_buffering());
            buffering_map.insert(proxy_runtime_key(proxy), needs_buffering);

            // Pre-compute whether any plugin may require request body buffering
            let needs_req_buffering = merged.iter().any(|p| p.requires_request_body_buffering());
            req_buffering_map.insert(proxy_runtime_key(proxy), needs_req_buffering);

            // Pre-compute whether any plugin requires WebSocket parsing for a
            // parser policy or post-reassembly message hook.
            let needs_ws_frame = merged.iter().any(|p| p.requires_websocket_framing());
            ws_frame_map.insert(proxy_runtime_key(proxy), needs_ws_frame);

            let needs_openai_auth_error_envelope =
                proxy_has_openai_auth_error_envelope_plugin(&merged);
            openai_auth_error_envelope_map
                .insert(proxy_runtime_key(proxy), needs_openai_auth_error_envelope);

            proxy_map.insert(proxy_runtime_key(proxy), Arc::new(merged));
        }

        // Sort and validate the global fallback list before committing the
        // staged registry so ordering errors reject the whole cache build.
        plugin_errors.extend(prepare_plugin_chain(
            &mut global_plugins,
            None,
            http_client.real_ip_header(),
        ));

        // If any enabled plugin failed validation or could not be resolved,
        // refuse to build the cache.
        // Abort the named-schema reload bracket so the process-global registry
        // is NOT mutated by a config that's being rejected — otherwise the
        // live PluginCache stays on the old plugins while the registry
        // already reflects the rejected reload's schemas.
        if !plugin_errors.is_empty() {
            if let Err(error) = crate::plugins::utils::log_schema::registry::abort_reload() {
                plugin_errors.push(error);
            }
            for err in &plugin_errors {
                error!("{}", crate::startup::sanitize_startup_cause(err, &[]));
            }
            return Err(format!(
                "Gateway startup aborted: {} plugin config(s) failed validation: {}",
                plugin_errors.len(),
                plugin_errors.join("; ")
            ));
        }

        let country_mmdb_snapshot_bytes = match country_mmdb_snapshot_bytes(
            &proxy_map,
            &global_plugins,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                crate::plugins::utils::log_schema::registry::abort_reload().map_err(
                    |registry_error| {
                        format!(
                            "Gateway startup aborted: {error}; registry abort also failed: {registry_error}"
                        )
                    },
                )?;
                return Err(format!("Gateway startup aborted: {error}"));
            }
        };

        if let Err(error) = start_background_tasks(&proxy_map, &global_plugins) {
            crate::plugins::utils::log_schema::registry::abort_reload().map_err(
                |registry_error| {
                    format!(
                        "Gateway startup aborted: {error}; registry abort also failed: {registry_error}"
                    )
                },
            )?;
            return Err(format!("Gateway startup aborted: {error}"));
        }
        if let Err(error) = reject_after_jwks_startup_if_requested_for_test() {
            crate::plugins::utils::log_schema::registry::abort_reload().map_err(
                |registry_error| {
                    format!(
                        "Gateway startup aborted: {error}; registry abort also failed: {registry_error}"
                    )
                },
            )?;
            return Err(format!("Gateway startup aborted: {error}"));
        }

        // All plugins validated. The bracket stays open and is returned to
        // the caller, which commits it only after its own remaining fallible
        // steps succeed (issue #7198).

        let global_needs_buffering = global_plugins
            .iter()
            .any(|p| p.requires_response_body_buffering());
        let global_needs_req_buffering = global_plugins
            .iter()
            .any(|p| p.requires_request_body_buffering());
        let global_needs_ws_frame = global_plugins
            .iter()
            .any(|p| p.requires_websocket_framing());
        let global_openai_auth_error_envelope =
            proxy_has_openai_auth_error_envelope_plugin(&global_plugins);

        Ok((
            proxy_map,
            Arc::new(global_plugins),
            buffering_map,
            global_needs_buffering,
            req_buffering_map,
            global_needs_req_buffering,
            ws_frame_map,
            global_needs_ws_frame,
            openai_auth_error_envelope_map,
            global_openai_auth_error_envelope,
            group_plugin_instances,
            adaptive_concurrency_instances,
            country_mmdb_instances,
            country_mmdb_snapshot_bytes,
            tcp_connection_throttle_instances,
            schema_reload_guard,
        ))
    }
}
