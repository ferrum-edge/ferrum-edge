//! Integration tests for deferred transaction logging.
//!
//! These tests verify that the `DeferredTransactionLogger` correctly
//! populates `TransactionSummary` body-outcome fields and invokes plugin
//! `log()` hooks when a streaming response reaches a terminal state:
//!
//! 1. Successful body completion → `body_completed=true`, `bytes_received=N`.
//! 2. Streaming errors (e.g. backend RST_STREAM mid-body in gRPC) → populate
//!    `body_error_class` while preserving the already-flushed `response_status_code`.
//! 3. Client disconnect detected mid-stream → `client_disconnected=true`.
//! 4. `Drop` safety net fires a client-disconnect summary when the body is
//!    dropped without ever completing (e.g. hyper cancelled the connection).
//!
//! Additional end-to-end coverage: attach a logger to `ProxyBody::full()` and
//! verify that driving it to completion via `poll_frame` fires exactly one
//! summary, and dropping a wrapped body without polling fires the Drop path.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;

use async_trait::async_trait;
use bytes::Bytes;
use http_body::Body as _;
use http_body::Frame;

use ferrum_edge::_test_support::{
    proxy_body_into_grpc_web_passthrough_streaming_for_test,
    proxy_body_into_grpc_web_passthrough_streaming_with_headers_for_test,
    proxy_body_streaming_for_test, proxy_body_with_grpc_admission_outcome_for_test,
};
use ferrum_edge::plugins::mesh::prometheus_helpers::MeshRequestKey;
use ferrum_edge::plugins::prometheus_metrics::{ClientDisconnectKey, MetricsRegistry};
use ferrum_edge::plugins::{
    MirrorResponseMeta, Plugin, RequestContext, ResponseDelivery, ResponseStreamAction,
    ResponseStreamInspector, TransactionSummary, create_plugin, create_response_stream_inspector,
    log_with_mirror, log_with_mirror_before_buffered_response, spawn_bounded_terminal_summary_log,
};
use ferrum_edge::proxy::ProxyBody;
use ferrum_edge::proxy::body::ProxyBodyError;
use ferrum_edge::proxy::deferred_log::{
    BodyOutcome, DeferredTransactionLogger, native_grpc_request_protocol_is_grpc,
    streaming_request_protocol_is_grpc,
};
use ferrum_edge::retry::ErrorClass;

/// Bounded authorization-termination class carried in summary metadata.
const TERMINATION_REASON_KEY: &str = "authorization.termination_reason";

/// Test plugin that captures every `TransactionSummary` passed to `log()`.
struct CapturingPlugin {
    captured: Arc<Mutex<Vec<TransactionSummary>>>,
}

impl CapturingPlugin {
    fn new() -> (Self, Arc<Mutex<Vec<TransactionSummary>>>) {
        let captured = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                captured: Arc::clone(&captured),
            },
            captured,
        )
    }
}

#[async_trait]
impl Plugin for CapturingPlugin {
    fn name(&self) -> &str {
        "capturing"
    }

    fn priority(&self) -> u16 {
        9000
    }

    async fn log(&self, summary: &TransactionSummary) {
        self.captured.lock().unwrap().push(summary.clone());
    }
}

/// Test plugin that records the order of stream termination and log hooks.
struct StreamTerminationCapturingPlugin {
    events: Arc<Mutex<Vec<&'static str>>>,
    status: Arc<Mutex<Option<u16>>>,
    outcome: Arc<Mutex<Option<BodyOutcome>>>,
    summaries: Arc<Mutex<Vec<TransactionSummary>>>,
}

struct PassthroughInspector;

struct OrderedLogPlugin {
    label: &'static str,
    events: Arc<Mutex<Vec<&'static str>>>,
    started: Option<Arc<tokio::sync::Notify>>,
    release: Option<Arc<tokio::sync::Notify>>,
}

#[async_trait]
impl ResponseStreamInspector for PassthroughInspector {
    async fn on_chunk(&mut self, chunk: &Bytes) -> ResponseStreamAction {
        ResponseStreamAction::Forward(chunk.clone())
    }
}

#[async_trait]
impl Plugin for StreamTerminationCapturingPlugin {
    fn name(&self) -> &str {
        "stream-termination-capturing"
    }

    fn priority(&self) -> u16 {
        9000
    }

    fn requires_response_stream_hooks(&self) -> bool {
        true
    }

    fn response_stream_inspector(
        &self,
        _ctx: &RequestContext,
        _response_status: u16,
        _content_type: Option<&str>,
    ) -> Option<Box<dyn ResponseStreamInspector>> {
        Some(Box::new(PassthroughInspector))
    }

    async fn on_response_stream_terminated(
        &self,
        ctx: &mut RequestContext,
        response_status: u16,
        outcome: &BodyOutcome,
    ) {
        ctx.metadata.insert(
            "stream.finalized".to_string(),
            "before_summary_log".to_string(),
        );
        self.events.lock().unwrap().push("stream_terminated");
        *self.status.lock().unwrap() = Some(response_status);
        *self.outcome.lock().unwrap() = Some(outcome.clone());
    }

    async fn log(&self, summary: &TransactionSummary) {
        self.summaries.lock().unwrap().push(summary.clone());
        self.events.lock().unwrap().push("log");
    }
}

#[async_trait]
impl Plugin for OrderedLogPlugin {
    fn name(&self) -> &str {
        self.label
    }

    async fn log(&self, _summary: &TransactionSummary) {
        self.events.lock().unwrap().push(self.label);
        if let Some(started) = &self.started {
            started.notify_one();
        }
        if let Some(release) = &self.release {
            release.notified().await;
            self.events.lock().unwrap().push("first-finished");
        }
    }
}

fn make_summary_with_status(status: u16) -> TransactionSummary {
    TransactionSummary {
        // Terminal-log trigger carrier: stamped centrally by
        // `log_with_mirror` from the authoritative RequestContext.
        plugin_trigger_decisions: Default::default(),
        namespace: "ferrum".to_string(),
        timestamp_received: "2026-04-16T00:00:00Z".to_string(),
        client_ip: "10.0.0.1".to_string(),
        consumer_username: None,
        principal_origin: None,
        auth_method: None,
        http_method: "GET".to_string(),
        request_path: "/things/42".to_string(),
        proxy_id: Some("proxy-1".to_string()),
        proxy_name: Some("things".to_string()),
        backend_target: Some("http://upstream:8080/things/42".to_string()),
        backend_resolved_ip: Some("127.0.0.1".to_string()),
        response_status_code: status,
        latency_total_ms: 0.0,
        latency_gateway_processing_ms: 0.0,
        latency_backend_ttfb_ms: 0.0,
        latency_backend_total_ms: -1.0,
        latency_plugin_execution_ms: 0.0,
        latency_plugin_external_io_ms: 0.0,
        latency_gateway_overhead_ms: 0.0,
        request_user_agent: None,
        response_streamed: true,
        client_disconnected: false,
        error_class: None,
        body_error_class: None,
        body_completed: false,
        response_delivery: Default::default(),
        bytes_sent: 0,
        bytes_received: 0,
        grpc_request_messages: 0,
        grpc_response_messages: 0,
        mirror: false,
        metadata: ferrum_edge::plugins::MetadataMap::default(),
        ai_usage_export: None,
        proxy_lifecycle_generation: None,
    }
}

/// The fixture request context every direct-dispatch case here builds.
///
/// Building one also opens observability delivery for this process, because
/// each of those cases hands terminal work to the process-global delivery
/// lifecycle without ever starting a serving cycle. Another test in this binary
/// may already have run an in-process gateway through `modes::file::serve`, and
/// that fixture's shutdown drains and permanently CLOSES the delivery
/// generation it was serving on. A closed generation admits nothing: the
/// dispatch is dropped and a fixture waiting on the resulting notification waits
/// forever (issue #4987).
///
/// This is `begin_serving_cycle`, not a reset: an open generation is reused
/// untouched, and a fresh one is installed only when the current one is already
/// draining or closed — exactly the start -> drain -> start transition an
/// in-process embedder performs, and never a generation another serving cycle
/// still owns.
fn make_ctx() -> RequestContext {
    ferrum_edge::observability_delivery::begin_serving_cycle();
    RequestContext::new(
        "10.0.0.1".to_string(),
        "GET".to_string(),
        "/things/42".to_string(),
    )
}

/// Longest a fixture here waits for a signal produced by detached delivery work.
const FIXTURE_SIGNAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Await a fixture notification under a bound.
///
/// A dropped dispatch produces no signal at all, and an unbounded `notified()`
/// would then park the whole test binary instead of failing one test. Bounding
/// the wait turns that into an assertion naming what never arrived.
async fn notified_within(notify: &tokio::sync::Notify, what: &str) {
    tokio::time::timeout(FIXTURE_SIGNAL_TIMEOUT, notify.notified())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

/// Wait until the spawned `log_with_mirror` task has run and pushed a summary
/// into the shared vec. `DeferredTransactionLogger::fire` spawns a tokio task,
/// so callers must yield before asserting.
async fn wait_for_captures(
    captured: &Arc<Mutex<Vec<TransactionSummary>>>,
    expected: usize,
) -> Vec<TransactionSummary> {
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        let guard = captured.lock().unwrap();
        if guard.len() >= expected {
            return guard.clone();
        }
    }
    captured.lock().unwrap().clone()
}

async fn wait_for_events(
    events: &Arc<Mutex<Vec<&'static str>>>,
    expected: usize,
) -> Vec<&'static str> {
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        let guard = events.lock().unwrap();
        if guard.len() >= expected {
            return guard.clone();
        }
    }
    events.lock().unwrap().clone()
}

/// The dropped-dispatch shape from issue #4987, stated as an assertion.
///
/// Terminal dispatch here is admitted through the process-global observability
/// delivery lifecycle, and an in-process gateway fixture elsewhere in this
/// binary permanently closes that lifecycle when it shuts down. Nothing in
/// libtest lets a fixture control which of those runs first, so this pins the
/// property the whole module depends on instead: after the fixture context is
/// built, a terminal summary handed to detached delivery actually reaches the
/// log sinks. Without the reopen in `make_ctx` this fails with a delivered
/// count of zero once a serving fixture has run in the same process.
#[tokio::test(flavor = "multi_thread")]
async fn direct_terminal_dispatch_reaches_log_sinks() {
    let (capturing, captured) = CapturingPlugin::new();
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(capturing)];
    let ctx = make_ctx();

    spawn_bounded_terminal_summary_log(&plugins, make_summary_with_status(200), &ctx);

    let delivered = wait_for_captures(&captured, 1).await;
    assert_eq!(
        delivered.len(),
        1,
        "detached terminal delivery must be admitted for a fixture that opened it"
    );
    assert_eq!(delivered[0].response_status_code, 200);
}

/// Records the mesh key terminal delivery precomputes. It declares
/// `uses_mesh_request_key` like the built-in consumers, so `log_with_mirror`
/// computes the key for it.
struct MeshKeyCapture {
    keys: Arc<Mutex<Vec<Option<MeshRequestKey>>>>,
}

#[async_trait]
impl Plugin for MeshKeyCapture {
    fn name(&self) -> &str {
        "workload_metrics"
    }

    fn uses_mesh_request_key(&self) -> bool {
        true
    }

    async fn log_with_mesh_key(
        &self,
        _summary: &TransactionSummary,
        mesh_key: Option<&MeshRequestKey>,
    ) {
        self.keys.lock().unwrap().push(mesh_key.cloned());
    }
}

/// Detached terminal delivery hands its task a slim copy of the request
/// context instead of a deep clone (issue #6793). The sinks must still receive
/// exactly what an inline delivery of the same summary gives them, with every
/// context field that delivery reads set to a non-default value: the `HEAD`
/// delivered-byte rule, the WebSocket flavor, a trigger decision, a response
/// size refusal, the deferred typed mesh labels behind the metric key, and the
/// mirror summary.
#[tokio::test(flavor = "multi_thread")]
async fn detached_terminal_delivery_matches_inline_delivery() {
    async fn deliver(detached: bool) -> (Vec<TransactionSummary>, Vec<Option<MeshRequestKey>>) {
        let (capturing, captured) = CapturingPlugin::new();
        let keys = Arc::new(Mutex::new(Vec::new()));
        // Key capture runs first: each summary's plugins run in order, so a
        // captured summary implies its key was already recorded.
        let plugins: Vec<Arc<dyn Plugin>> = vec![
            Arc::new(MeshKeyCapture {
                keys: Arc::clone(&keys),
            }),
            Arc::new(capturing),
        ];
        let mut ctx = make_ctx();
        ctx.method = "HEAD".to_string();
        ferrum_edge::_test_support::populate_terminal_delivery_state_for_test(&mut ctx);
        ferrum_edge::_test_support::defer_mesh_label_projection_for_test(&mut ctx);
        ferrum_edge::_test_support::annotate_gateway_mesh_dispatch_for_test(
            &mut ctx,
            HashMap::from([
                (
                    "mesh.spiffe_id".to_string(),
                    "spiffe://cluster.local/ns/shop/sa/orders".to_string(),
                ),
                ("mesh.namespace".to_string(), "shop".to_string()),
            ]),
        );
        let (mirror_tx, mirror_rx) = tokio::sync::watch::channel(None);
        ctx.mirror_result_rxs.push(mirror_rx);
        let mut summary = make_summary_with_status(200);
        summary.http_method = "HEAD".to_string();
        summary.bytes_received = 512;
        summary
            .metadata
            .insert("mesh.request_protocol".to_string(), "http".to_string());
        if detached {
            spawn_bounded_terminal_summary_log(&plugins, summary, &ctx);
        } else {
            log_with_mirror(&plugins, &summary, &ctx).await;
        }
        drop(ctx);
        mirror_tx.send_replace(Some(MirrorResponseMeta {
            mirror_plugin_id: Some("mirror-1".to_string()),
            mirror_target_url: "http://shadow:8080/things/42".to_string(),
            mirror_response_status_code: Some(204),
            mirror_response_size_bytes: Some(0),
            mirror_response_advertised_size_bytes: None,
            mirror_latency_ms: 1.5,
            mirror_error: None,
        }));
        let mut delivered = wait_for_captures(&captured, 2).await;
        delivered.sort_by_key(|summary| summary.mirror);
        let keys = keys.lock().unwrap().clone();
        (delivered, keys)
    }

    let (inline, inline_keys) = deliver(false).await;
    let (detached, detached_keys) = deliver(true).await;
    assert_eq!(inline.len(), 2, "inline: primary and mirror summaries");
    assert_eq!(detached.len(), 2, "detached: primary and mirror summaries");
    assert_eq!(inline_keys.len(), 2, "inline: primary and mirror keys");
    assert_eq!(detached_keys.len(), 2, "detached: primary and mirror keys");
    // The fixture really exercises each context-derived stamp.
    let primary = &inline[0];
    assert_eq!(
        primary.bytes_received, 0,
        "a HEAD response delivers no body"
    );
    assert_eq!(
        primary.metadata.get("request_protocol").map(String::as_str),
        Some("ws")
    );
    assert_eq!(
        primary.error_class,
        Some(ErrorClass::DispatchPolicyRejected)
    );
    assert_ne!(
        format!("{:?}", primary.plugin_trigger_decisions),
        format!(
            "{:?}",
            TransactionSummary::default().plugin_trigger_decisions
        )
    );
    let primary_key = inline_keys
        .first()
        .and_then(Option::as_ref)
        .expect("a mesh key from the typed labels");
    assert_eq!(
        &*primary_key.destination_principal,
        "spiffe://cluster.local/ns/shop/sa/orders"
    );
    for (inline, detached) in inline.iter().zip(&detached) {
        assert_eq!(inline.mirror, detached.mirror);
        assert_eq!(inline.response_status_code, detached.response_status_code);
        assert_eq!(inline.bytes_received, detached.bytes_received);
        assert_eq!(inline.backend_target, detached.backend_target);
        assert_eq!(inline.error_class, detached.error_class);
        assert_eq!(inline.metadata, detached.metadata);
        assert_eq!(
            format!("{:?}", inline.plugin_trigger_decisions),
            format!("{:?}", detached.plugin_trigger_decisions)
        );
    }
    assert_eq!(
        inline_keys, detached_keys,
        "the same mesh keys, primary and mirror"
    );
}

/// Every context read on the detached terminal-delivery path is one the slim
/// detached context carries (issue #6793). A new `ctx.` read there must be
/// added to `RequestContext::clone_for_detached_terminal_log` and this list.
#[test]
fn detached_terminal_delivery_reads_only_what_its_slim_context_carries() {
    fn item<'a>(source: &'a str, start: &str) -> &'a str {
        let begin = source
            .find(start)
            .unwrap_or_else(|| panic!("missing {start}"));
        let rest = &source[begin..];
        &rest[..rest.find("\n}\n").unwrap_or(rest.len())]
    }
    fn context_reads(body: &str, reads: &mut std::collections::BTreeSet<String>) {
        for (index, _) in body.match_indices("ctx.") {
            if index > 0
                && body[..index]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            {
                continue;
            }
            let name: String = body[index + 4..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            reads.insert(name);
        }
    }
    let plugins = include_str!("../../src/plugins/mod.rs");
    let mut reads = std::collections::BTreeSet::new();
    for start in [
        "async fn log_with_mirror_inner(",
        "fn finish_terminal_delivery(",
        "impl Drop for TerminalDeliveryGuard",
    ] {
        context_reads(item(plugins, start), &mut reads);
    }
    context_reads(
        item(
            include_str!("../../src/diagnostic_ref.rs"),
            "pub(crate) fn record_request_detail(",
        ),
        &mut reads,
    );
    context_reads(
        item(
            include_str!("../../src/plugins/mesh/prometheus_helpers.rs"),
            "pub fn mesh_request_key_for_request(",
        ),
        &mut reads,
    );
    let carried: std::collections::BTreeSet<String> = [
        "backend_dispatch_state",
        "clone",
        "diagnostic_slot",
        "grpc_deadline_at",
        "has_plugin_trigger_decisions",
        "mark_terminal_record_finished",
        "mark_terminal_record_started",
        "mesh_label_projection_deferred",
        "mesh_label_shadow",
        "method",
        "mirror_result_rxs",
        "plugin_trigger_decisions",
        "request_http_flavor",
        "response_policy_error_class",
        "route_request_timeout_phase",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let uncarried: Vec<_> = reads.difference(&carried).collect();
    assert!(
        uncarried.is_empty(),
        "detached terminal delivery reads context state its slim copy does not carry: {uncarried:?}"
    );
    let slim = {
        let start = "pub(crate) fn clone_for_detached_terminal_log(";
        let rest = &plugins[plugins.find(start).expect("slim detached context")..];
        &rest[..rest.find("\n    }\n").expect("end of the method")]
    };
    assert!(slim.contains("Self::new(String::new(), self.method.clone(), String::new())"));
    for field in [
        "plugin_trigger_decisions",
        "request_http_flavor",
        "response_transform_size_refusal_selected",
        "route_request_timeout_phase",
        "backend_dispatch_state",
        "diagnostic_slot",
        "grpc_deadline_at",
        "mesh_labels",
        "mesh_label_projection_deferred",
        "mirror_result_rxs",
    ] {
        assert!(
            slim.contains(&format!("ctx.{field} =")) && slim.contains(&format!("self.{field}")),
            "the slim detached context must carry `{field}`"
        );
    }
}

/// The streaming terminal logger moves the context's metadata into the summary
/// instead of cloning it (issue #6793): the projected map must be exactly the
/// one `clone_log_metadata` produces, redaction and stripping included.
#[tokio::test]
async fn taking_log_metadata_projects_exactly_what_cloning_it_does() {
    let (mut ctx, request_id) = seeded_log_metadata_ctx().await;
    let cloned = ferrum_edge::_test_support::clone_log_metadata(&ctx);
    let taken = ferrum_edge::_test_support::take_log_metadata(&mut ctx);

    assert_eq!(taken, cloned);
    assert!(ctx.metadata.is_empty(), "the map is moved, not copied");
    assert_seeded_projection(&taken, &request_id);
}

/// End to end: a streamed terminal delivers exactly the projection
/// `clone_log_metadata` gives for the same context, whatever reads the
/// projection or the rest of the delivery task performs.
#[tokio::test(flavor = "multi_thread")]
async fn streamed_terminal_delivers_the_cloned_projection_after_moving_it() {
    let (ctx, request_id) = seeded_log_metadata_ctx().await;
    let expected = ferrum_edge::_test_support::clone_log_metadata(&ctx);
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = DeferredTransactionLogger::new(make_summary_with_status(200), plugins, ctx);

    logger.fire(BodyOutcome::success(64));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let delivered: HashMap<String, String> = captures[0]
        .metadata
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    assert_eq!(delivered, expected);
    assert_seeded_projection(&delivered, &request_id);
}

/// A context whose log projection exercises every step: retention, stripping
/// and redaction of the map, plus re-application of each typed source (the
/// authorization-termination latch, the canonical correlation id, and
/// WAF-owned fields). The public copies of the typed values are overwritten,
/// so only the typed sources can produce the projected values. Returns the
/// canonical request id.
async fn seeded_log_metadata_ctx() -> (RequestContext, String) {
    let mut ctx = make_ctx();
    let correlation =
        ferrum_edge::plugins::correlation_id::CorrelationId::new(&serde_json::json!({}))
            .expect("valid correlation config");
    let _ = correlation.on_request_received(&mut ctx).await;
    let request_id = ctx
        .metadata
        .get(ferrum_edge::plugins::REQUEST_ID_METADATA_KEY)
        .expect("canonical request id published")
        .clone();
    ferrum_edge::_test_support::latch_credential_expired_termination_for_test(&ctx);
    ferrum_edge::_test_support::set_waf_metadata_for_test(&mut ctx, "waf.action", "block");
    for (key, value) in [
        (ferrum_edge::plugins::REQUEST_ID_METADATA_KEY, "forged"),
        ("authorization.termination_reason", "forged"),
        ("trace_id", "trace-visible"),
        ("mesh.source.workload", "client"),
        ("mesh.metrics.request_count.tag_overrides", "plan"),
        ("request_body", "raw-body-sentinel"),
        ("_dedup_key", "dedup-sentinel"),
        ("waf.score", "plugin-written"),
    ] {
        ctx.metadata.insert(key.to_string(), value.to_string());
    }
    (ctx, request_id)
}

fn assert_seeded_projection(projected: &HashMap<String, String>, request_id: &str) {
    for (key, value) in [
        ("trace_id", "trace-visible"),
        (ferrum_edge::plugins::REQUEST_ID_METADATA_KEY, request_id),
        ("authorization.termination_reason", "credential_expired"),
        ("waf.action", "block"),
    ] {
        assert_eq!(
            projected.get(key).map(String::as_str),
            Some(value),
            "{key} must come from its authoritative source"
        );
    }
    for stripped in ["request_body", "_dedup_key", "waf.score"] {
        assert!(
            !projected.contains_key(stripped),
            "{stripped} must be projected out"
        );
    }
}

/// Moving the map is sound only while nothing after the move reads
/// `ctx.metadata`: the projection itself and the rest of the deferred delivery
/// task. Terminal delivery is pinned separately by
/// `detached_terminal_delivery_reads_only_what_its_slim_context_carries`.
#[test]
fn nothing_reads_context_metadata_after_the_streaming_terminal_takes_it() {
    let proxy = include_str!("../../src/proxy/mod.rs");
    let start = "fn project_log_metadata(";
    let projection = &proxy[proxy.find(start).expect("log metadata projection")..];
    let projection = &projection[..projection.find("\n}\n").expect("end of projection")];
    assert!(
        !projection.contains("ctx.metadata"),
        "the log metadata projection must not read the map it may have been handed"
    );

    let deferred = include_str!("../../src/proxy/deferred_log.rs");
    let take = "summary.metadata = crate::proxy::take_log_metadata(&mut ctx);";
    let after = &deferred[deferred
        .find(take)
        .expect("streaming terminal takes the metadata")
        + take.len()..];
    let funnel = "log_with_mirror(plugins.as_slice(), &summary, &ctx).await;";
    assert!(after.contains(funnel), "deferred delivery funnel");
    // The whole remainder of the delivery task, not just up to the funnel.
    let task_end = after
        .find("\n        };\n")
        .expect("end of the delivery task");
    assert!(after[..task_end].contains(funnel));
    assert!(
        !after[..task_end].contains("ctx.metadata"),
        "the deferred task must not read ctx.metadata after taking it"
    );
    assert!(
        !deferred.contains("clone_log_metadata("),
        "the streaming terminal must move, not clone, its log metadata"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn buffered_logging_without_deadline_awaits_plugins_sequentially() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(OrderedLogPlugin {
            label: "first-started",
            events: Arc::clone(&events),
            started: Some(Arc::clone(&started)),
            release: Some(Arc::clone(&release)),
        }),
        Arc::new(OrderedLogPlugin {
            label: "second-started",
            events: Arc::clone(&events),
            started: None,
            release: None,
        }),
    ];
    let summary = make_summary_with_status(200);
    let ctx = make_ctx();

    let log_task = tokio::spawn(async move {
        log_with_mirror_before_buffered_response(&plugins, summary, &ctx).await;
    });
    notified_within(&started, "the first buffered log hook to start").await;

    assert!(
        !log_task.is_finished(),
        "the caller must await the first hook"
    );
    assert_eq!(events.lock().unwrap().as_slice(), ["first-started"]);

    release.notify_one();
    log_task.await.expect("buffered log task joined");
    assert_eq!(
        events.lock().unwrap().as_slice(),
        ["first-started", "first-finished", "second-started"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deadline_buffered_logging_does_not_await_a_blocked_sink() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let plugins: Vec<Arc<dyn Plugin>> = vec![Arc::new(OrderedLogPlugin {
        label: "deadline-log-started",
        events: Arc::clone(&events),
        started: Some(Arc::clone(&started)),
        release: Some(Arc::clone(&release)),
    })];
    let summary = make_summary_with_status(200);
    let mut ctx = make_ctx();
    ferrum_edge::_test_support::set_grpc_deadline_budget_for_test(&mut ctx, Some(5_000));

    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        log_with_mirror_before_buffered_response(&plugins, summary, &ctx),
    )
    .await
    .expect("deadline-bearing response must not await the blocked log sink");

    notified_within(&started, "the detached deadline log hook to start").await;
    assert_eq!(events.lock().unwrap().as_slice(), ["deadline-log-started"]);
    release.notify_one();
    assert_eq!(
        wait_for_events(&events, 2).await.as_slice(),
        ["deadline-log-started", "first-finished"]
    );
}

/// An authenticated buffered response delivers ONE terminal summary — the
/// post-gate one — to every applicable plugin, without the request task ever
/// awaiting a logging plugin (issue #3815).
///
/// The buffered path runs its authoritative authorization gate before building
/// the summary, so this is the only summary the exchange produces. Awaiting the
/// chain here would let the credential expire while one sink blocked, after
/// earlier sinks had already emitted the still-protected outcome; a later gate
/// can repair the response but cannot retract an emitted audit record. This
/// delivery is therefore synchronous to the caller — that it is not an `async
/// fn` is the structural half of the proof — and orders the plugins inside the
/// single detached, finitely bounded task instead.
#[tokio::test(flavor = "multi_thread")]
async fn the_authenticated_buffered_terminal_summary_is_delivered_once_and_never_awaited() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (capturing, captured) = CapturingPlugin::new();
    let plugins: Vec<Arc<dyn Plugin>> = vec![
        Arc::new(OrderedLogPlugin {
            label: "blocked-sink",
            events: Arc::clone(&events),
            started: Some(Arc::clone(&started)),
            release: Some(Arc::clone(&release)),
        }),
        Arc::new(capturing),
    ];

    // The one terminal summary the buffered path builds from post-gate state:
    // the fixed 401, buffered rather than streamed, carrying the bounded class
    // the gate latched into the request metadata.
    let mut summary = make_summary_with_status(401);
    summary.response_streamed = false;
    summary.metadata.insert(
        TERMINATION_REASON_KEY.to_string(),
        "credential_expired".to_string(),
    );
    let mut ctx = make_ctx();
    ctx.authenticated_identity = Some("spiffe://example/sa/api".to_string());

    spawn_bounded_terminal_summary_log(&plugins, summary, &ctx);

    // Configured plugin order is preserved inside the detached task: the second
    // sink does not run until the blocked one finishes.
    notified_within(&started, "the detached terminal summary hook to start").await;
    assert_eq!(events.lock().unwrap().as_slice(), ["blocked-sink"]);
    assert!(captured.lock().unwrap().is_empty());

    release.notify_one();
    let delivered = wait_for_captures(&captured, 1).await;
    // Each applicable plugin receives at most one summary for the exchange, and
    // it describes the terminal the client received rather than the protected
    // status the backend produced.
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].response_status_code, 401);
    assert!(!delivered[0].response_streamed);
    let reason = delivered[0].metadata.get(TERMINATION_REASON_KEY);
    assert_eq!(reason.map(String::as_str), Some("credential_expired"));
}

#[tokio::test(flavor = "multi_thread")]
async fn streamed_terminal_logging_is_spawned_after_body_completion() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let plugin: Arc<dyn Plugin> = Arc::new(OrderedLogPlugin {
        label: "stream-log-started",
        events: Arc::clone(&events),
        started: Some(Arc::clone(&started)),
        release: Some(Arc::clone(&release)),
    });
    let logger = DeferredTransactionLogger::new(
        make_summary_with_status(200),
        Arc::new(vec![plugin]),
        make_ctx(),
    );

    logger.fire(BodyOutcome::success(64));
    notified_within(&started, "the streamed terminal log hook to start").await;
    assert_eq!(events.lock().unwrap().as_slice(), ["stream-log-started"]);

    release.notify_one();
    let completed = wait_for_events(&events, 2).await;
    assert_eq!(
        completed.as_slice(),
        ["stream-log-started", "first-finished"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn success_outcome_populates_body_fields() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    logger.fire(BodyOutcome::success(4096));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    let got = &captures[0];
    assert!(got.body_completed, "success outcome sets body_completed");
    assert_eq!(got.bytes_received, 4096);
    assert!(!got.client_disconnected);
    assert!(got.body_error_class.is_none());
    assert_eq!(
        got.response_status_code, 200,
        "status flushed at header time is preserved"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn fire_with_response_status_logs_the_status_actually_sent() {
    // #6775: when the H1/H2 response builder rejects a prepared response, the
    // client receives the gateway's 500 fallback instead, so the single
    // terminal record must carry 500 rather than the status captured at
    // header commit — and still fire exactly once.
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    logger.fire_with_response_status(BodyOutcome::error(ErrorClass::RequestError, 0, false), 500);
    logger.fire(BodyOutcome::success(10));
    drop(logger);

    let captures = wait_for_captures(&captured, 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let captures_after = captured.lock().unwrap().len();
    assert_eq!(captures.len(), 1);
    assert_eq!(captures_after, 1, "later fire/Drop must not log again");
    let got = &captures[0];
    assert_eq!(got.response_status_code, 500);
    assert_eq!(got.body_error_class, Some(ErrorClass::RequestError));
    assert!(!got.body_completed);
    assert!(!got.client_disconnected);
}

#[tokio::test(flavor = "multi_thread")]
async fn fire_invokes_response_stream_termination_before_log() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let status = Arc::new(Mutex::new(None));
    let outcome = Arc::new(Mutex::new(None));
    let summaries = Arc::new(Mutex::new(Vec::new()));
    let plugin: Arc<dyn Plugin> = Arc::new(StreamTerminationCapturingPlugin {
        events: events.clone(),
        status: status.clone(),
        outcome: outcome.clone(),
        summaries: summaries.clone(),
    });
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![plugin]);
    let mut summary = make_summary_with_status(206);
    summary.response_streamed = true;
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    logger.fire(BodyOutcome::error(ErrorClass::ReadWriteTimeout, 77, false));

    let events = wait_for_events(&events, 2).await;
    assert_eq!(events.as_slice(), ["stream_terminated", "log"]);
    assert_eq!(*status.lock().unwrap(), Some(206));
    let outcome = outcome
        .lock()
        .unwrap()
        .clone()
        .expect("stream termination hook fired");
    assert!(!outcome.body_completed);
    assert_eq!(outcome.body_error_class, Some(ErrorClass::ReadWriteTimeout));
    assert!(!outcome.client_disconnected);
    assert_eq!(outcome.bytes_streamed, 77);
    let summaries = summaries.lock().unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(
        summaries[0]
            .metadata
            .get("stream.finalized")
            .map(String::as_str),
        Some("before_summary_log"),
        "metadata written by the terminal hook must reach TransactionSummary"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_grpc_deadline_still_runs_stream_cleanup_before_log() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let status = Arc::new(Mutex::new(None));
    let outcome = Arc::new(Mutex::new(None));
    let summaries = Arc::new(Mutex::new(Vec::new()));
    let deadline_plugin = create_plugin(
        "grpc_deadline",
        &serde_json::json!({ "default_deadline_ms": 1 }),
    )
    .unwrap()
    .unwrap();
    let capturing_plugin: Arc<dyn Plugin> = Arc::new(StreamTerminationCapturingPlugin {
        events: events.clone(),
        status,
        outcome,
        summaries,
    });
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![deadline_plugin, capturing_plugin]);
    let mut ctx = make_ctx();
    ctx.headers
        .insert("content-type".to_string(), "application/grpc".to_string());
    assert!(matches!(
        ferrum_edge::plugins::grpc_deadline::prepare_request_deadline(plugins.as_slice(), &mut ctx,),
        ferrum_edge::plugins::PluginResult::Continue
    ));
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let logger = DeferredTransactionLogger::new(make_summary_with_status(200), plugins, ctx);

    logger.fire(BodyOutcome::error(ErrorClass::ReadWriteTimeout, 0, false));

    let events = wait_for_events(&events, 2).await;
    assert_eq!(events.as_slice(), ["stream_terminated", "log"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn deferred_log_waits_for_detached_inspector_completion() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let status = Arc::new(Mutex::new(None));
    let outcome = Arc::new(Mutex::new(None));
    let summaries = Arc::new(Mutex::new(Vec::new()));
    let plugin: Arc<dyn Plugin> = Arc::new(StreamTerminationCapturingPlugin {
        events: events.clone(),
        status,
        outcome,
        summaries,
    });
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![plugin]);
    let mut ctx = make_ctx();
    let inspector = create_response_stream_inspector(
        plugins.as_slice(),
        &mut ctx,
        200,
        Some("text/event-stream"),
    )
    .expect("inspector");
    let logger = DeferredTransactionLogger::new(make_summary_with_status(200), plugins, ctx);

    logger.fire(BodyOutcome::client_disconnect(0));
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert!(
        events.lock().unwrap().is_empty(),
        "terminal hooks must wait while the detached inspector is still alive"
    );

    drop(inspector);
    let events = wait_for_events(&events, 2).await;
    assert_eq!(events.as_slice(), ["stream_terminated", "log"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn error_outcome_preserves_status_code() {
    // Models the gRPC mid-body RST case: response headers already flushed with
    // status 200 (trailers-only), body errored out partway through. The log
    // entry must keep status=200 while recording the body error.
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    logger.fire(BodyOutcome::error(ErrorClass::ProtocolError, 1234, false));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert_eq!(
        got.response_status_code, 200,
        "status is not rewritten by body error"
    );
    assert!(!got.body_completed);
    assert_eq!(got.bytes_received, 1234);
    assert!(!got.client_disconnected, "error was not a disconnect");
    assert_eq!(got.body_error_class, Some(ErrorClass::ProtocolError));
}

#[tokio::test(flavor = "multi_thread")]
async fn client_disconnect_outcome_sets_flag() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    logger.fire(BodyOutcome::client_disconnect(512));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(got.client_disconnected);
    assert_eq!(got.bytes_received, 512);
    assert!(!got.body_completed);
    assert_eq!(got.body_error_class, Some(ErrorClass::ClientDisconnect));
    // Issue #6768 / #6769: the head was committed, so a later disconnect keeps
    // the status the client saw (never a `499`, RFC 9112 §8) and the record
    // says it observed the body's transport terminal.
    assert_eq!(got.response_status_code, 200);
    assert_eq!(got.response_delivery, ResponseDelivery::Observed);
}

#[tokio::test(flavor = "multi_thread")]
async fn error_outcome_can_also_mark_client_disconnect() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    logger.fire(BodyOutcome::error(ErrorClass::ReadWriteTimeout, 321, true));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(got.client_disconnected);
    assert_eq!(got.bytes_received, 321);
    assert!(!got.body_completed);
    assert_eq!(got.body_error_class, Some(ErrorClass::ReadWriteTimeout));
}

#[tokio::test(flavor = "multi_thread")]
async fn start_time_rederives_gateway_latency_from_backend_total_when_available() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let mut summary = make_summary_with_status(200);
    summary.latency_total_ms = 1.0;
    summary.latency_backend_ttfb_ms = 3.0;
    summary.latency_backend_total_ms = 25.0;
    summary.latency_plugin_execution_ms = 7.0;
    summary.latency_gateway_processing_ms = 0.0;
    summary.latency_gateway_overhead_ms = 0.0;
    summary.response_streamed = false;
    let start_time = std::time::Instant::now();
    let logger = DeferredTransactionLogger::new_with_start_time(
        summary,
        plugins,
        make_ctx(),
        start_time,
        false,
    );

    tokio::time::sleep(std::time::Duration::from_millis(45)).await;
    logger.fire(BodyOutcome::success(1));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(
        got.latency_total_ms >= 35.0,
        "total latency should be re-derived at fire time, got {}",
        got.latency_total_ms
    );
    assert_eq!(got.latency_backend_ttfb_ms, 3.0);
    assert_eq!(got.latency_backend_total_ms, 25.0);
    assert_eq!(
        got.latency_gateway_processing_ms,
        (got.latency_total_ms - 25.0).max(0.0)
    );
    assert_eq!(
        got.latency_gateway_overhead_ms,
        (got.latency_total_ms - 25.0 - 7.0).max(0.0)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn start_time_keeps_gateway_sentinel_when_streaming_backend_total_unknown() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let mut summary = make_summary_with_status(200);
    summary.latency_total_ms = 1.0;
    summary.latency_backend_ttfb_ms = 0.8;
    summary.latency_backend_total_ms = -1.0;
    summary.latency_plugin_execution_ms = 0.5;
    summary.latency_gateway_processing_ms = -1.0;
    summary.latency_gateway_overhead_ms = -1.0;
    summary.response_streamed = true;
    let start_time = std::time::Instant::now();
    let logger = DeferredTransactionLogger::new_with_start_time(
        summary,
        plugins,
        make_ctx(),
        start_time,
        false,
    );

    tokio::time::sleep(std::time::Duration::from_millis(45)).await;
    logger.fire(BodyOutcome::success(1));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(
        got.latency_total_ms >= 35.0,
        "total latency should be re-derived at fire time, got {}",
        got.latency_total_ms
    );
    assert_eq!(got.latency_backend_ttfb_ms, 0.8);
    assert_eq!(got.latency_backend_total_ms, -1.0);
    // Issue #2532: never substitute TTFB and inflate gateway fields.
    assert_eq!(got.latency_gateway_processing_ms, -1.0);
    assert_eq!(got.latency_gateway_overhead_ms, -1.0);
}

#[tokio::test(flavor = "multi_thread")]
async fn drop_without_fire_is_safety_net() {
    // If hyper cancels the connection right after the header flush but before
    // any body frame is polled, the body — and therefore the logger — is
    // dropped without an explicit fire. The Drop impl must still log a
    // client-disconnect summary.
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());
    drop(logger);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "Drop safety net fires exactly one log");
    let got = &captures[0];
    assert!(got.client_disconnected);
    assert_eq!(got.body_error_class, Some(ErrorClass::ClientDisconnect));
    assert!(!got.body_completed);
    assert_eq!(got.bytes_received, 0);
    assert_eq!(
        got.response_status_code, 200,
        "a committed status is never rewritten to 499"
    );
    assert_eq!(got.response_delivery, ResponseDelivery::Observed);
}

#[tokio::test(flavor = "multi_thread")]
async fn double_fire_is_a_no_op() {
    // Single-fire semantics: a stray second fire (e.g. caller bug) must not
    // double-log.
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    logger.fire(BodyOutcome::success(100));
    logger.fire(BodyOutcome::error(ErrorClass::ProtocolError, 9_999, true));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "second fire must be a no-op");
    let got = &captures[0];
    assert!(got.body_completed, "first fire's outcome wins");
    assert_eq!(got.bytes_received, 100);
    assert!(!got.client_disconnected);
}

#[tokio::test(flavor = "multi_thread")]
async fn drop_after_explicit_fire_does_not_double_log() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());
    logger.fire(BodyOutcome::success(42));
    drop(logger);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(
        captures.len(),
        1,
        "Drop after explicit fire must not emit a second log"
    );
    assert!(captures[0].body_completed);
    assert_eq!(captures[0].bytes_received, 42);
}

#[tokio::test(flavor = "multi_thread")]
async fn all_plugins_receive_the_final_summary() {
    let (plugin_a, captured_a) = CapturingPlugin::new();
    let (plugin_b, captured_b) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin_a), Arc::new(plugin_b)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    logger.fire(BodyOutcome::success(777));

    let a = wait_for_captures(&captured_a, 1).await;
    let b = wait_for_captures(&captured_b, 1).await;
    assert_eq!(a.len(), 1);
    assert_eq!(b.len(), 1);
    assert_eq!(a[0].bytes_received, 777);
    assert_eq!(b[0].bytes_received, 777);
    assert!(a[0].body_completed);
    assert!(b[0].body_completed);
}

#[tokio::test(flavor = "multi_thread")]
async fn body_polled_to_completion_fires_logger_once_with_success() {
    // Wire the logger into a real ProxyBody wrapper and verify that driving
    // the body to completion via poll_frame fires the logger with
    // body_completed=true and an accurate byte count.
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    let payload = Bytes::from_static(b"hello world, streaming deferred log");
    let expected_len = payload.len() as u64;
    let mut body = ProxyBody::full(payload).with_logger(logger);

    // Poll until the body returns None (end-of-stream). Full<Bytes> always
    // yields data without Pending, so a synchronous poll loop is sufficient.
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(_frame))) => continue,
            Poll::Ready(None) => break,
            Poll::Ready(Some(Err(e))) => panic!("unexpected body error: {e}"),
            Poll::Pending => panic!("Full body should never pend"),
        }
    }
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(
        captures.len(),
        1,
        "Drop after successful fire must not double-log"
    );
    let got = &captures[0];
    assert!(got.body_completed);
    assert_eq!(got.bytes_received, expected_len);
    assert!(!got.client_disconnected);
    assert!(got.body_error_class.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn body_dropped_before_polling_fires_client_disconnect() {
    // Simulates hyper cancelling the connection immediately after header flush:
    // the ProxyBody is dropped before poll_frame ever runs.
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    let body = ProxyBody::full(Bytes::from_static(b"never polled")).with_logger(logger);
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(got.client_disconnected);
    assert_eq!(got.body_error_class, Some(ErrorClass::ClientDisconnect));
    assert_eq!(got.bytes_received, 0, "no bytes streamed before drop");
    assert!(!got.body_completed);
}

/// Regression: HEAD / 204 / zero-length responses drop the body without
/// ever polling it — hyper sees from the response metadata that there's
/// nothing to stream. Before the fix, the `Drop` safety net checked
/// `is_end_stream()` on the inner body, which for streaming wrappers
/// (`DirectH3Body`, partially-polled H3 `Coalescing<S>`) returns `false`
/// even for successful zero-length streams. That misclassified every
/// HEAD / 204 streaming response as `client_disconnected=true`.
///
/// After the fix, the Drop path distinguishes "never polled" from
/// "polled but not drained" via a `polled: AtomicBool` on `ProxyBody`.
/// Never-polled streaming bodies are treated as success — hyper chose
/// not to stream them, which is a healthy zero-length response.
#[tokio::test(flavor = "multi_thread")]
async fn unpolled_empty_streaming_body_is_not_client_disconnect() {
    use http_body_util::Empty;

    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(204);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    // Build a `ProxyBodyKind::Stream`-kind body. The inner body here is
    // `Empty<Bytes>` with `is_end_stream() == true`, but what this test
    // exercises is the STRUCTURAL path — when `kind` is `Stream` and the
    // body is dropped unpolled, the Drop impl MUST treat it as success
    // regardless of `is_end_stream()`, because streaming wrappers like
    // `DirectH3Body` and partially-polled H3 `Coalescing<S>` return
    // `false` from `is_end_stream()` even for successful zero-length
    // streams. The pre-fix Drop consulted `is_end_stream()` on the inner
    // body and flipped H3 wrappers into `client_disconnect`. The post-fix
    // Drop relies on `polled` (never set here → never-polled → streaming
    // success).
    use http_body_util::BodyExt;
    let inner: Pin<
        Box<
            dyn http_body::Body<Data = Bytes, Error = Box<dyn std::error::Error + Send + Sync>>
                + Send,
        >,
    > = Box::pin(
        Empty::<Bytes>::new()
            .map_err(|never| -> Box<dyn std::error::Error + Send + Sync> { match never {} }),
    );
    let body = ferrum_edge::_test_support::proxy_body_streaming_for_test(inner).with_logger(logger);
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(
        !got.client_disconnected,
        "never-polled streaming body is a HEAD/204-style success, not a client disconnect"
    );
    assert!(got.body_error_class.is_none(), "no error occurred");
    assert!(
        got.body_completed,
        "Drop path treats never-polled streaming bodies as successful completion"
    );
    assert_eq!(got.bytes_received, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_deadline_terminal_data_logs_deadline_exceeded() {
    use futures_util::stream;
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    let inner = StreamBody::new(stream::pending::<
        Result<Frame<Bytes>, ferrum_edge::proxy::body::ProxyBodyError>,
    >());
    let body = ferrum_edge::_test_support::proxy_body_streaming_for_test(Box::pin(inner));
    let deadline = tokio::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("one second before now is representable");
    let mut body = ferrum_edge::_test_support::proxy_body_with_client_grpc_deadline_for_test(
        body,
        deadline,
        Some("application/grpc-web+proto"),
    )
    .with_logger(logger);

    let frame = body
        .frame()
        .await
        .expect("deadline must emit a terminal gRPC-Web DATA frame")
        .expect("terminal deadline frame must be readable");
    let data = frame
        .data_ref()
        .expect("gRPC-Web terminal metadata is encoded as DATA");
    assert!(!data.is_empty());

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "terminal DATA must fire one log entry");
    let got = &captures[0];
    assert!(got.body_completed);
    assert!(!got.client_disconnected);
    assert!(got.body_error_class.is_none());
    assert_eq!(got.bytes_received, data.len() as u64);
    assert_eq!(
        got.metadata.get("grpc_status").map(String::as_str),
        Some("4"),
        "the delivered terminal gRPC-Web frame must log DEADLINE_EXCEEDED"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_deadline_after_partial_data_logs_deadline_exceeded() {
    use futures_util::StreamExt as _;
    use futures_util::stream;
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    let source = stream::once(async {
        Ok::<_, ferrum_edge::proxy::body::ProxyBodyError>(Frame::data(Bytes::from_static(
            b"partial response",
        )))
    })
    .chain(stream::pending());
    let body = ferrum_edge::_test_support::proxy_body_streaming_for_test(Box::pin(
        StreamBody::new(source),
    ));
    let deadline = tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(1))
        .expect("one second after now is representable");
    let mut body = ferrum_edge::_test_support::proxy_body_with_client_grpc_deadline_for_test(
        body, deadline, None,
    )
    .with_logger(logger);

    let data = body
        .frame()
        .await
        .expect("the first DATA frame must remain visible")
        .expect("the first DATA frame must be readable");
    assert_eq!(
        data.data_ref().map(Bytes::as_ref),
        Some(&b"partial response"[..])
    );
    tokio::time::sleep_until(deadline).await;
    assert!(
        body.frame()
            .await
            .expect("a partial native gRPC response must terminate with an error")
            .is_err(),
        "deadline after DATA must surface a terminal body error"
    );

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(!got.body_completed);
    assert!(got.client_disconnected);
    assert_eq!(got.body_error_class, Some(ErrorClass::ClientDisconnect));
    assert_eq!(got.bytes_received, b"partial response".len() as u64);
    assert_eq!(
        got.metadata.get("grpc_status").map(String::as_str),
        Some("4"),
        "a deadline error after partial DATA must log DEADLINE_EXCEEDED"
    );
}

struct HoldingResponseInspector {
    saw_backend_chunk: Arc<tokio::sync::Notify>,
    dropped: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl ResponseStreamInspector for HoldingResponseInspector {
    async fn on_chunk(&mut self, _chunk: &Bytes) -> ResponseStreamAction {
        self.saw_backend_chunk.notify_one();
        std::future::pending::<ResponseStreamAction>().await
    }
}

impl Drop for HoldingResponseInspector {
    fn drop(&mut self) {
        self.dropped.notify_one();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_deadline_uses_bytes_emitted_after_stream_inspection() {
    use futures_util::StreamExt as _;
    use futures_util::stream;
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    let source = stream::once(async {
        Ok::<_, ferrum_edge::proxy::body::ProxyBodyError>(Frame::data(Bytes::from_static(
            b"backend bytes held by inspector",
        )))
    })
    .chain(stream::pending());
    let backend_body = ferrum_edge::_test_support::proxy_body_streaming_for_test(Box::pin(
        StreamBody::new(source),
    ));
    let saw_backend_chunk = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(tokio::sync::Notify::new());
    let dropped_notified = dropped.notified();
    let inspected = ferrum_edge::_test_support::inspected_proxy_body_for_test(
        backend_body,
        Box::new(HoldingResponseInspector {
            saw_backend_chunk: Arc::clone(&saw_backend_chunk),
            dropped: Arc::clone(&dropped),
        }),
    );

    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        saw_backend_chunk.notified(),
    )
    .await
    .expect("inspector must consume and hold the backend chunk");

    let deadline = tokio::time::Instant::now()
        .checked_sub(std::time::Duration::from_millis(1))
        .expect("one millisecond before now is representable");
    let mut body = ferrum_edge::_test_support::proxy_body_with_client_grpc_deadline_for_test(
        inspected, deadline, None,
    );
    let frame = body
        .frame()
        .await
        .expect("zero client-visible bytes must yield terminal deadline trailers")
        .expect("deadline trailer frame must be readable");
    let trailers = frame
        .trailers_ref()
        .expect("native gRPC deadline before emitted DATA uses trailers");
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("4")
    );
    tokio::time::timeout(std::time::Duration::from_secs(1), dropped_notified)
        .await
        .expect("dropping the deadline receiver must cancel a blocked inspector");
}

#[tokio::test]
async fn grpc_deadline_body_does_not_restore_stripped_content_length() {
    use http_body_util::{BodyExt as _, Full};

    let exact = Full::new(Bytes::from_static(b"backend representation")).map_err(
        |never: std::convert::Infallible| -> ferrum_edge::proxy::body::ProxyBodyError {
            match never {}
        },
    );
    let body = ferrum_edge::_test_support::proxy_body_streaming_for_test(Box::pin(exact));
    assert_eq!(body.size_hint().exact(), Some(22));

    let deadline = tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(1))
        .expect("one second after now is representable");
    let body = ferrum_edge::_test_support::proxy_body_with_client_grpc_deadline_for_test(
        body, deadline, None,
    );
    assert_eq!(
        body.size_hint().exact(),
        None,
        "the deadline wrapper must not let hyper infer the backend Content-Length"
    );
}

/// Test plugin that feeds every logged summary into a real `MetricsRegistry`,
/// mirroring what the `prometheus_metrics` plugin's `log()` hook does. Uses an
/// owned registry rather than `global_registry()` so concurrent tests cannot
/// observe each other's counters.
struct MetricsRecordingPlugin {
    registry: Arc<MetricsRegistry>,
    captured: Arc<Mutex<Vec<TransactionSummary>>>,
}

impl MetricsRecordingPlugin {
    fn new() -> (
        Self,
        Arc<MetricsRegistry>,
        Arc<Mutex<Vec<TransactionSummary>>>,
    ) {
        let registry = Arc::new(MetricsRegistry::new());
        let captured = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                registry: Arc::clone(&registry),
                captured: Arc::clone(&captured),
            },
            registry,
            captured,
        )
    }
}

#[async_trait]
impl Plugin for MetricsRecordingPlugin {
    fn name(&self) -> &str {
        "metrics-recording"
    }

    fn priority(&self) -> u16 {
        9000
    }

    async fn log(&self, summary: &TransactionSummary) {
        self.registry.record(summary);
        self.captured.lock().unwrap().push(summary.clone());
    }
}

/// End-to-end: a response body abandoned mid-stream must travel
/// `ProxyBody` → `DeferredTransactionLogger` → `TransactionSummary` →
/// `ferrum_client_disconnects_total`.
///
/// Every link existed already, but nothing tied the terminal body
/// classification to the rendered metric, so a break anywhere along the chain
/// would have surfaced only as a permanently-zero dashboard.
#[tokio::test(flavor = "multi_thread")]
async fn client_disconnect_reaches_prometheus_counter() {
    let (plugin, registry, captured) = MetricsRecordingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    // Poll once so the body is "polled but not drained", then drop it. That is
    // the hyper-cancelled-mid-stream shape the Drop safety net classifies as a
    // client disconnect.
    let payload = Bytes::from_static(b"first chunk of a stream the client abandons");
    let expected_len = payload.len() as u64;
    let mut body = ProxyBody::full(payload).with_logger(logger);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(
        matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ),
        "the first poll must yield a data frame before the client aborts"
    );
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    assert!(captures[0].client_disconnected);
    assert_eq!(captures[0].bytes_received, expected_len);
    assert_eq!(
        captures[0].body_error_class,
        Some(ErrorClass::ClientDisconnect)
    );

    let key = ClientDisconnectKey {
        proxy_id: Arc::from("proxy-1"),
    };
    assert_eq!(
        registry
            .client_disconnect_counter
            .get(&key)
            .expect("the abandoned stream must open the disconnect series")
            .value
            .load(Ordering::Relaxed),
        1,
        "the deferred summary must increment ferrum_client_disconnects_total"
    );
    let output = registry.render_uncached();
    assert!(
        output.contains("ferrum_client_disconnects_total{proxy_id=\"proxy-1\"} 1"),
        "the disconnect series must reach the exposition: {output}"
    );
}

/// A body drained to completion must leave the disconnect series closed, so a
/// healthy stream can never inflate the counter.
#[tokio::test(flavor = "multi_thread")]
async fn completed_body_does_not_reach_prometheus_counter() {
    let (plugin, registry, captured) = MetricsRecordingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    let mut body = ProxyBody::full(Bytes::from_static(b"fully delivered")).with_logger(logger);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(_frame))) => continue,
            Poll::Ready(None) => break,
            Poll::Ready(Some(Err(e))) => panic!("unexpected body error: {e}"),
            Poll::Pending => panic!("Full body should never pend"),
        }
    }
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    assert!(captures[0].body_completed);
    assert!(!captures[0].client_disconnected);

    assert!(
        registry.client_disconnect_counter.is_empty(),
        "a fully delivered response must not open the disconnect series"
    );
    let output = registry.render_uncached();
    assert!(
        !output.contains("ferrum_client_disconnects_total"),
        "an untouched disconnect family must stay out of the exposition: {output}"
    );
}

/// A streaming adapter with the shape every real relay adapter has once the
/// backend has finished: it yields its last buffered DATA frame and reports
/// `is_end_stream()` immediately, without waiting to be polled again. Hyper is
/// then allowed to drop the body without one redundant `Ready(None)` poll.
struct EndStreamAfterFinalFrame {
    data: Option<Bytes>,
}

impl http_body::Body for EndStreamAfterFinalFrame {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.data.take() {
            Some(data) => Poll::Ready(Some(Ok(Frame::data(data)))),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }
}

/// The genuine mid-stream abandonment: a frame was delivered, more is coming,
/// and the wrapper has NOT terminated.
struct StillStreamingAfterFrame {
    data: Option<Bytes>,
}

impl http_body::Body for StillStreamingAfterFrame {
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.data.take() {
            Some(data) => Poll::Ready(Some(Ok(Frame::data(data)))),
            None => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        false
    }
}

/// Poll exactly once and return the DATA byte count of the frame produced.
fn poll_one_data_frame(body: &mut ProxyBody) -> usize {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match Pin::new(body).poll_frame(&mut cx) {
        Poll::Ready(Some(Ok(frame))) => frame.data_ref().map_or(0, Bytes::len),
        Poll::Ready(Some(Err(e))) => panic!("unexpected body error: {e}"),
        Poll::Ready(None) => panic!("expected a data frame, saw end of stream"),
        Poll::Pending => panic!("expected a data frame, saw Pending"),
    }
}

/// Issue #5072: a finite stream that was fully delivered must be classified as
/// a completion, not a client disconnect.
///
/// The trigger is not framing but `is_end_stream()`: a length-delimited backend
/// body (a `Content-Length` `text/event-stream` response on H1 or H2) leaves the
/// relay adapter reporting end-of-stream as soon as it hands over its final DATA
/// frame, so hyper stops polling and drops the body one poll early. Classifying
/// that as a disconnect made `request_deduplication` hold its in-flight lease
/// until `inflight_ttl_seconds` — a same-key retry got 409 for a response the
/// client received in full — and trained the adaptive limiter on a disconnect
/// that never happened.
#[tokio::test(flavor = "multi_thread")]
async fn drop_after_a_proven_end_of_stream_is_a_completion() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    let payload = Bytes::from_static(b"data: first\n\ndata: last\n\n");
    let expected_len = payload.len();
    let inner = Box::pin(EndStreamAfterFinalFrame {
        data: Some(payload),
    });
    let mut body = proxy_body_streaming_for_test(inner).with_logger(logger);

    // Exactly one poll: hyper sees the terminal DATA frame, observes
    // `is_end_stream()`, and never polls for `Ready(None)`.
    assert_eq!(poll_one_data_frame(&mut body), expected_len);
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(
        got.body_completed,
        "a proven end-of-stream is a completion, not a disconnect"
    );
    assert!(!got.client_disconnected);
    assert_eq!(got.body_error_class, None);
    assert_eq!(got.bytes_received, expected_len as u64);
}

/// The other direction of the same gate: only a `true` end-of-stream is
/// trusted, so a body abandoned while it still had frames to produce stays a
/// client disconnect and deduplication still retains its lease.
#[tokio::test(flavor = "multi_thread")]
async fn drop_while_still_streaming_is_still_a_client_disconnect() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let summary = make_summary_with_status(200);
    let logger = DeferredTransactionLogger::new(summary, plugins, make_ctx());

    let payload = Bytes::from_static(b"data: first\n\n");
    let expected_len = payload.len();
    let inner = Box::pin(StillStreamingAfterFrame {
        data: Some(payload),
    });
    let mut body = proxy_body_streaming_for_test(inner).with_logger(logger);

    assert_eq!(poll_one_data_frame(&mut body), expected_len);
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(!got.body_completed);
    assert!(got.client_disconnected);
    assert_eq!(got.body_error_class, Some(ErrorClass::ClientDisconnect));
    assert_eq!(got.bytes_received, expected_len as u64);
}

// ── Compact terminal (no plugin observes the stream) ─────────────────────────

/// Read one `(class, proxy)` cell of a runtime-metrics error map.
fn error_count(
    map: &ferrum_edge::runtime_metrics::ErrorCounterMap,
    class: ErrorClass,
    proxy_id: &str,
) -> u64 {
    map.get(class.as_str())
        .and_then(|by_proxy| by_proxy.get(proxy_id).map(|c| c.load(Ordering::Relaxed)))
        .unwrap_or(0)
}

/// The process-wide client-disconnect counter, as `/metrics/runtime` reports it.
fn global_client_disconnects() -> u64 {
    ferrum_edge::runtime_metrics::build_snapshot("test", None)
        .http
        .client_disconnects
}

/// Every counter `record_transaction` derives from a summary, read for one
/// proxy so tests sharing the global registry cannot see each other.
fn proxy_terminal_counts(
    metrics: &ferrum_edge::runtime_metrics::RuntimeMetrics,
    proxy_id: &str,
) -> Vec<(&'static str, ErrorClass, u64)> {
    let mut counts = Vec::new();
    for (name, map) in [
        ("http", &metrics.http_errors_by_class),
        ("grpc", &metrics.grpc_errors_by_class),
        ("body", &metrics.body_errors_by_class),
    ] {
        for class in [
            ErrorClass::TlsError,
            ErrorClass::ConnectionReset,
            ErrorClass::ClientDisconnect,
            ErrorClass::DispatchPolicyRejected,
            ErrorClass::RequestError,
        ] {
            let n = error_count(map, class, proxy_id);
            if n > 0 {
                counts.push((name, class, n));
            }
        }
    }
    counts
}

/// The compact terminal must file exactly the counters the summary path
/// files, for every terminal shape, without a summary.
#[tokio::test(flavor = "multi_thread")]
async fn a_compact_terminal_records_exactly_what_the_summary_path_records() {
    let cases: Vec<(&str, bool, Option<ErrorClass>, BodyOutcome)> = vec![
        ("compact-success", false, None, BodyOutcome::success(10)),
        (
            "compact-backend-error",
            false,
            Some(ErrorClass::TlsError),
            BodyOutcome::error(ErrorClass::ConnectionReset, 5, false),
        ),
        (
            "compact-disconnect",
            false,
            Some(ErrorClass::ConnectionReset),
            BodyOutcome::client_disconnect(0),
        ),
        (
            "compact-grpc-protocol",
            true,
            Some(ErrorClass::ConnectionReset),
            BodyOutcome::success(1),
        ),
        (
            "compact-grpc-status-in-trailers",
            false,
            Some(ErrorClass::ConnectionReset),
            BodyOutcome::success(1).with_grpc_status(Some(13)),
        ),
    ];
    let global = ferrum_edge::runtime_metrics::global_ref();
    for (proxy_id, grpc, error_class, outcome) in cases {
        let proxy_id = format!("{proxy_id}-{}", std::process::id());
        assert!(proxy_terminal_counts(global, &proxy_id).is_empty());

        // What the full path records: the same fields on a summary.
        let reference = ferrum_edge::runtime_metrics::RuntimeMetrics::new();
        let mut summary = make_summary_with_status(200);
        summary.proxy_id = Some(proxy_id.clone());
        summary.error_class = error_class;
        summary.body_error_class = outcome.body_error_class;
        summary.client_disconnected = outcome.client_disconnected;
        if grpc {
            summary
                .metadata
                .insert("request_protocol".to_string(), "grpc".to_string());
        }
        if let Some(status) = outcome.grpc_status {
            summary
                .metadata
                .insert("grpc_status".to_string(), status.to_string());
        }
        reference.record_transaction(&summary);

        let before_disconnects = global_client_disconnects();
        let logger = DeferredTransactionLogger::compact(proxy_id.clone(), grpc, error_class);
        logger.fire(outcome.clone());

        assert_eq!(
            proxy_terminal_counts(global, &proxy_id),
            proxy_terminal_counts(&reference, &proxy_id),
            "{proxy_id}: compact terminal and summary path disagree"
        );
        if outcome.client_disconnected {
            assert!(
                global_client_disconnects() > before_disconnects,
                "{proxy_id}: a disconnect must count"
            );
        }
    }
}

/// Exactly once: an explicit fire wins over the Drop safety net, and a body
/// dropped without firing is one client disconnect — the same latch as the
/// summary path.
#[tokio::test(flavor = "multi_thread")]
async fn a_compact_terminal_fires_once_through_the_same_latch_and_drop_net() {
    let global = ferrum_edge::runtime_metrics::global_ref();
    let fired_then_dropped = format!("compact-fired-then-dropped-{}", std::process::id());
    let logger = DeferredTransactionLogger::compact(fired_then_dropped.clone(), false, None);
    logger.fire(BodyOutcome::success(3));
    logger.fire(BodyOutcome::client_disconnect(3));
    drop(logger);
    assert!(
        proxy_terminal_counts(global, &fired_then_dropped).is_empty(),
        "a completed body must not be recounted as a disconnect"
    );

    let dropped_unfired = format!("compact-dropped-unfired-{}", std::process::id());
    let before = global_client_disconnects();
    let logger = DeferredTransactionLogger::compact(dropped_unfired.clone(), false, None);
    drop(logger);
    assert_eq!(
        proxy_terminal_counts(global, &dropped_unfired),
        vec![("body", ErrorClass::ClientDisconnect, 1)]
    );
    assert!(global_client_disconnects() > before);
}

/// Attached to a real streaming body, the compact terminal sees the same
/// outcomes the body wrapper hands the summary path: a proven end of stream is
/// a completion, a body abandoned mid-stream is a disconnect.
#[tokio::test(flavor = "multi_thread")]
async fn a_compact_terminal_on_a_streaming_body_classifies_like_the_summary_path() {
    let global = ferrum_edge::runtime_metrics::global_ref();

    let completed = format!("compact-body-completed-{}", std::process::id());
    let logger = DeferredTransactionLogger::compact(completed.clone(), false, None);
    let inner = Box::pin(EndStreamAfterFinalFrame {
        data: Some(Bytes::from_static(b"data: only\n\n")),
    });
    let mut body = proxy_body_streaming_for_test(inner).with_logger(logger);
    assert!(poll_one_data_frame(&mut body) > 0);
    drop(body);
    assert!(
        proxy_terminal_counts(global, &completed).is_empty(),
        "a proven end-of-stream is a completion, not a disconnect"
    );

    let abandoned = format!("compact-body-abandoned-{}", std::process::id());
    let logger = DeferredTransactionLogger::compact(abandoned.clone(), false, None);
    let inner = Box::pin(StillStreamingAfterFrame {
        data: Some(Bytes::from_static(b"data: first\n\n")),
    });
    let mut body = proxy_body_streaming_for_test(inner).with_logger(logger);
    assert!(poll_one_data_frame(&mut body) > 0);
    drop(body);
    assert_eq!(
        proxy_terminal_counts(global, &abandoned),
        vec![("body", ErrorClass::ClientDisconnect, 1)]
    );
}

// ── Issue #5537: the streaming terminal projects log metadata exactly once ───
//
// The handler used to build `summary.metadata` with `clone_log_metadata` at
// header commit and then throw it away: `fire_once` rebuilds the projection
// from the finalized context before handing the summary to the sinks. The only
// thing that header-commit copy was ever read for was the "is this a gRPC
// terminal?" probe that decides whether a stream ending without a trailer
// status is UNKNOWN rather than an unqualified 200, so the streaming arm now
// captures that one fact and leaves the map empty. These tests pin that the
// delivered record is unchanged either way.

#[tokio::test(flavor = "multi_thread")]
async fn deferred_terminal_projects_context_metadata_without_a_header_commit_copy() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let mut ctx = make_ctx();
    ctx.metadata
        .insert("request_protocol".to_string(), "http".to_string());
    ctx.metadata
        .insert("route_id".to_string(), "things".to_string());

    // Exactly what the streaming arm now hands in: no header-commit projection.
    let mut summary = make_summary_with_status(200);
    summary.metadata = ferrum_edge::plugins::MetadataMap::default();

    let logger = DeferredTransactionLogger::new_with_start_time(
        summary,
        plugins,
        ctx,
        std::time::Instant::now(),
        false,
    );
    logger.fire(BodyOutcome::success(4096));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    let got = &captures[0];
    assert_eq!(
        got.metadata.get("request_protocol").map(String::as_str),
        Some("http"),
        "the fire-time projection carries the request's metadata"
    );
    assert_eq!(
        got.metadata.get("route_id").map(String::as_str),
        Some("things")
    );
    assert!(
        !got.metadata.contains_key("grpc_status"),
        "a non-gRPC terminal must not be stamped with a gRPC status"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deferred_grpc_terminal_without_trailer_status_is_unknown_with_empty_summary_metadata() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let mut ctx = make_ctx();
    ctx.metadata
        .insert("request_protocol".to_string(), "grpc".to_string());

    let mut summary = make_summary_with_status(200);
    summary.metadata = ferrum_edge::plugins::MetadataMap::default();

    let logger = DeferredTransactionLogger::new_with_start_time(
        summary,
        plugins,
        ctx,
        std::time::Instant::now(),
        true,
    );
    logger.fire(BodyOutcome::success(0));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    let got = &captures[0];
    assert_eq!(
        got.metadata.get("grpc_status").map(String::as_str),
        Some("2"),
        "a gRPC stream ending without a terminal status is UNKNOWN"
    );
    assert_eq!(got.grpc_status(), Some(2));
    assert!(got.is_terminal_failure());
}

/// A gRPC context whose deferred terminal is classified as native gRPC.
fn grpc_ctx() -> RequestContext {
    let mut ctx = make_ctx();
    ctx.metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    ctx
}

/// Issue #7826: a client that cancels a streaming RPC after the response head
/// left no terminal status. The record is `CANCELLED` under the committed HTTP
/// `200`, never the `UNKNOWN` of a stream that ended without trailers.
#[tokio::test(flavor = "multi_thread")]
async fn deferred_grpc_terminal_after_client_disconnect_is_cancelled() {
    for outcome in [
        BodyOutcome::client_disconnect(64),
        BodyOutcome::error(ErrorClass::ClientDisconnect, 64, true),
    ] {
        let (plugin, captured) = CapturingPlugin::new();
        let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
        let logger =
            DeferredTransactionLogger::new(make_summary_with_status(200), plugins, grpc_ctx());
        logger.fire(outcome);

        let captures = wait_for_captures(&captured, 1).await;
        assert_eq!(captures.len(), 1);
        let got = &captures[0];
        assert!(got.client_disconnected);
        assert_eq!(got.response_status_code, 200, "the committed status stands");
        assert_eq!(
            got.metadata.get("grpc_status").map(String::as_str),
            Some("1"),
            "a client-cancelled RPC is CANCELLED, never a fallback UNKNOWN"
        );
        assert_eq!(got.grpc_status(), Some(1));
    }
}

/// A status already on the wire still wins over the cancellation: a
/// Trailers-Only header status, a backend trailer, or a gateway terminal.
#[tokio::test(flavor = "multi_thread")]
async fn deferred_grpc_client_disconnect_keeps_a_status_already_recorded() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let mut ctx = grpc_ctx();
    ctx.metadata
        .insert("grpc_status".to_string(), "5".to_string());
    let logger = DeferredTransactionLogger::new(make_summary_with_status(200), plugins, ctx);
    logger.fire(BodyOutcome::client_disconnect(0));
    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(
        captures[0].metadata.get("grpc_status").map(String::as_str),
        Some("5")
    );

    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = DeferredTransactionLogger::new(make_summary_with_status(200), plugins, grpc_ctx());
    logger.fire(
        BodyOutcome::error(ErrorClass::ClientDisconnect, 0, true).with_grpc_status(Some(
            ferrum_edge::proxy::grpc_proxy::grpc_status::DEADLINE_EXCEEDED,
        )),
    );
    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(
        captures[0].metadata.get("grpc_status").map(String::as_str),
        Some("4")
    );
}

/// A gRPC stream that failed while the client was still connected keeps the
/// `UNKNOWN` fallback.
#[tokio::test(flavor = "multi_thread")]
async fn deferred_grpc_backend_failure_without_status_stays_unknown() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = DeferredTransactionLogger::new(make_summary_with_status(200), plugins, grpc_ctx());
    logger.fire(BodyOutcome::error(ErrorClass::ConnectionClosed, 10, false));
    let captures = wait_for_captures(&captured, 1).await;
    assert!(!captures[0].client_disconnected);
    assert_eq!(
        captures[0].metadata.get("grpc_status").map(String::as_str),
        Some("2")
    );
}

/// An authorization lifetime that ended a gRPC stream hyper dropped before its
/// terminal poll is the gateway's `UNAUTHENTICATED`, never the client's
/// cancellation; on a non-gRPC stream it adds no gRPC status at all.
#[tokio::test(flavor = "multi_thread")]
async fn deferred_authorization_expiry_without_status_is_unauthenticated_for_grpc_only() {
    use ferrum_edge::proxy::auth_lifetime::StreamAuthTermination;
    for (ctx, expected) in [(grpc_ctx(), Some("16")), (make_ctx(), None)] {
        let (plugin, captured) = CapturingPlugin::new();
        let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
        let logger = DeferredTransactionLogger::new(make_summary_with_status(200), plugins, ctx);
        logger.fire(
            BodyOutcome::client_disconnect(8)
                .with_authorization_termination(Some(StreamAuthTermination::CredentialExpired)),
        );
        let captures = wait_for_captures(&captured, 1).await;
        assert_eq!(
            captures[0].metadata.get("grpc_status").map(String::as_str),
            expected
        );
    }
}

/// The HTTP/1.1 and HTTP/2 path end to end (issue #7826): hyper drops the
/// response body of a streaming RPC after it started sending it, which is how
/// a client's `RST_STREAM(CANCEL)` reaches the gateway, with the request
/// already half-closed or still open alike.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_body_dropped_mid_stream_logs_cancelled() {
    use futures_util::StreamExt as _;
    use futures_util::stream;
    use http_body_util::{BodyExt, StreamBody};

    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = DeferredTransactionLogger::new(make_summary_with_status(200), plugins, grpc_ctx());

    let source = stream::once(async {
        Ok::<_, ProxyBodyError>(Frame::data(Bytes::from_static(b"\0\0\0\0\x05hello")))
    })
    .chain(stream::pending());
    let mut body =
        proxy_body_streaming_for_test(Box::pin(StreamBody::new(source))).with_logger(logger);
    let first = body
        .frame()
        .await
        .expect("the first message is streamed")
        .expect("the first message is readable");
    assert!(first.is_data());
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1);
    let got = &captures[0];
    assert!(got.client_disconnected);
    assert_eq!(got.body_error_class, Some(ErrorClass::ClientDisconnect));
    assert_eq!(got.response_status_code, 200);
    assert_eq!(
        got.metadata.get("grpc_status").map(String::as_str),
        Some("1"),
        "a streaming RPC the client cancelled after headers is CANCELLED"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deferred_terminal_without_grpc_classification_leaves_status_unstamped() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let mut ctx = make_ctx();
    // The request declared gRPC-Web, which the probe has never treated as a
    // native gRPC terminal: the classification travels with the logger, so the
    // empty summary projection cannot change the answer either way.
    ctx.metadata
        .insert("request_protocol".to_string(), "grpc-web".to_string());

    let mut summary = make_summary_with_status(200);
    summary.metadata = ferrum_edge::plugins::MetadataMap::default();

    let logger = DeferredTransactionLogger::new_with_start_time(
        summary,
        plugins,
        ctx,
        std::time::Instant::now(),
        false,
    );
    logger.fire(BodyOutcome::success(16));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    assert!(
        !captures[0].metadata.contains_key("grpc_status"),
        "a grpc-web terminal is not stamped with a native gRPC status"
    );
}

// ── Issue #5537: the deferred terminal formats its rfc3339 timestamp at fire
// ── time, not at header commit ───────────────────────────────────────────────
//
// `timestamp_received` is fixed when the request context is built and no sink
// sees the summary before `fire_once` rebuilds it, so the streaming arms hand
// the logger an EMPTY string and let the fire-time fill format it from the
// context the logger owns. That one line is the only thing standing between a
// streamed response and an empty `timestamp_received` on every sink — it is the
// OTel span start, the Loki timestamp, and the `epoch_ms` source for
// `transaction_log_schema` renames — so both halves are pinned here.

#[tokio::test(flavor = "multi_thread")]
async fn deferred_terminal_formats_rfc3339_timestamp_at_fire_time() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let ctx = make_ctx();
    // The context owns the instant; the logger is about to own the context.
    let expected = ctx.timestamp_received.to_rfc3339();

    // Exactly what both streaming arms now hand in.
    let mut summary = make_summary_with_status(200);
    summary.timestamp_received = String::new();

    let logger = DeferredTransactionLogger::new_with_start_time(
        summary,
        plugins,
        ctx,
        std::time::Instant::now(),
        false,
    );
    logger.fire(BodyOutcome::success(1024));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    assert_eq!(
        captures[0].timestamp_received, expected,
        "the fire-time fill formats the context's own receipt instant"
    );
    assert!(
        ferrum_edge::time_compat::parse_rfc3339_chrono(&captures[0].timestamp_received).is_ok(),
        "the delivered timestamp must be parseable rfc3339, not an empty string"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn deferred_terminal_keeps_a_timestamp_its_caller_already_formatted() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let ctx = make_ctx();
    let context_instant = ctx.timestamp_received.to_rfc3339();

    // The gRPC body-exceeded arm and `DeferredTransactionLogger::new` still
    // format eagerly; the fire-time fill must leave such a value alone.
    let summary = make_summary_with_status(200);
    let preformatted = summary.timestamp_received.clone();
    assert_ne!(
        preformatted, context_instant,
        "fixture precondition: the caller's value differs from the context's"
    );

    let logger = DeferredTransactionLogger::new_with_start_time(
        summary,
        plugins,
        ctx,
        std::time::Instant::now(),
        false,
    );
    logger.fire(BodyOutcome::success(1024));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    assert_eq!(
        captures[0].timestamp_received, preformatted,
        "a caller-formatted timestamp is preserved verbatim"
    );
}

// ── Issue #5537: the two handler-side gRPC classifications ───────────────────
//
// `new_with_start_time` takes the classification as a parameter, and the two
// production arms disagree on the absent-key case on purpose. Both derivations
// are named helpers so the asymmetry is pinned in one place rather than
// re-derived inline at two call sites 3,600 lines apart.

#[test]
fn streaming_classification_treats_an_absent_protocol_as_not_grpc() {
    let empty = HashMap::new();
    assert!(
        !streaming_request_protocol_is_grpc(&empty),
        "the generic streaming arm serves every HTTP-family response; an \
         unlabelled one must not be stamped with a gRPC terminal status"
    );

    let mut grpc = HashMap::new();
    grpc.insert("request_protocol".to_string(), "grpc".to_string());
    assert!(streaming_request_protocol_is_grpc(&grpc));

    let mut grpc_web = HashMap::new();
    grpc_web.insert("request_protocol".to_string(), "grpc-web".to_string());
    assert!(
        !streaming_request_protocol_is_grpc(&grpc_web),
        "another declared protocol is not a native gRPC terminal"
    );
}

#[test]
fn native_grpc_classification_treats_an_absent_protocol_as_grpc() {
    let empty = HashMap::new();
    assert!(
        native_grpc_request_protocol_is_grpc(&empty),
        "the native-gRPC arm's summary projection used to run through \
         `entry(\"request_protocol\").or_insert(\"grpc\")`, so an absent key \
         resolved to gRPC; a stream without trailers is UNKNOWN, not a 200"
    );

    let mut grpc = HashMap::new();
    grpc.insert("request_protocol".to_string(), "grpc".to_string());
    assert!(native_grpc_request_protocol_is_grpc(&grpc));

    let mut grpc_web = HashMap::new();
    grpc_web.insert("request_protocol".to_string(), "grpc-web".to_string());
    assert!(
        !native_grpc_request_protocol_is_grpc(&grpc_web),
        "a request that declared another protocol keeps it"
    );
}

/// A backend's complete pass-through gRPC-Web body: one message frame and the
/// backend's own trailer frame (issue #5758).
fn grpc_web_passthrough_wire(trailer: &[u8]) -> Vec<u8> {
    let mut wire = vec![0x00];
    wire.extend_from_slice(&5u32.to_be_bytes());
    wire.extend_from_slice(b"hello");
    wire.push(0x80);
    wire.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    wire.extend_from_slice(trailer);
    wire
}

fn grpc_terminal_logger(plugins: Arc<Vec<Arc<dyn Plugin>>>) -> Arc<DeferredTransactionLogger> {
    let mut ctx = make_ctx();
    ctx.metadata
        .insert("request_protocol".to_string(), "grpc".to_string());
    let mut summary = make_summary_with_status(200);
    summary.metadata = ferrum_edge::plugins::MetadataMap::default();
    DeferredTransactionLogger::new_with_start_time(
        summary,
        plugins,
        ctx,
        std::time::Instant::now(),
        true,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_passthrough_logs_the_backend_trailer_frame_status() {
    use futures_util::stream;
    use http_body_util::{BodyExt, StreamBody};

    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = grpc_terminal_logger(plugins);

    let wire = grpc_web_passthrough_wire(b"grpc-status: 7\r\ngrpc-message: denied\r\n");
    let (first, second) = wire.split_at(9);
    let frames = vec![
        Ok::<_, ProxyBodyError>(Frame::data(Bytes::copy_from_slice(first))),
        Ok(Frame::data(Bytes::copy_from_slice(second))),
    ];
    let inner = proxy_body_streaming_for_test(Box::pin(StreamBody::new(stream::iter(frames))));
    let mut body = proxy_body_into_grpc_web_passthrough_streaming_for_test(inner, false, 200)
        .with_logger(logger);

    let mut delivered = Vec::new();
    while let Some(frame) = body.frame().await {
        let data = frame
            .expect("pass-through frame")
            .into_data()
            .expect("pass-through gRPC-Web is DATA only");
        delivered.extend_from_slice(&data);
    }
    assert_eq!(delivered, wire, "the body is relayed unchanged");

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    let got = &captures[0];
    assert!(got.body_completed);
    assert_eq!(got.bytes_received, wire.len() as u64);
    assert_eq!(
        got.metadata.get("grpc_status").map(String::as_str),
        Some("7"),
        "the logged status is the backend's own trailer frame, not UNKNOWN"
    );
    assert_eq!(got.grpc_status(), Some(7));
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_passthrough_drop_after_final_frame_logs_the_backend_status() {
    use http_body_util::BodyExt;

    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = grpc_terminal_logger(plugins);

    // A body whose last DATA frame already reports end-of-stream: hyper may
    // drop it without the EOF poll, and the Drop safety net must still log the
    // backend's terminal status rather than UNKNOWN.
    let wire = grpc_web_passthrough_wire(b"grpc-status: 0\r\n");
    let inner = ProxyBody::full(Bytes::from(wire.clone()));
    let mut body = proxy_body_into_grpc_web_passthrough_streaming_for_test(inner, false, 200)
        .with_logger(logger);

    let data = body
        .frame()
        .await
        .expect("the whole body is one frame")
        .expect("pass-through frame")
        .into_data()
        .expect("pass-through gRPC-Web is DATA only");
    assert_eq!(data.as_ref(), wire.as_slice());
    assert!(body.is_end_stream());
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    let got = &captures[0];
    assert!(got.body_completed);
    assert!(!got.client_disconnected);
    assert_eq!(
        got.metadata.get("grpc_status").map(String::as_str),
        Some("0")
    );
    assert!(!got.is_terminal_failure());
}

/// Drain a pass-through body to EOF and return the bytes it delivered.
async fn drain_passthrough(mut body: ProxyBody) -> Vec<u8> {
    use http_body_util::BodyExt;

    let mut delivered = Vec::new();
    while let Some(frame) = body.frame().await {
        let data = frame
            .expect("pass-through frame")
            .into_data()
            .expect("pass-through gRPC-Web is DATA only");
        delivered.extend_from_slice(&data);
    }
    delivered
}

/// A streaming source that yields `wire` as one DATA frame.
fn single_frame_source(wire: &[u8]) -> ProxyBody {
    use futures_util::stream;
    use http_body_util::StreamBody;

    let frame = Frame::data(Bytes::copy_from_slice(wire));
    let frames = vec![Ok::<_, ProxyBodyError>(frame)];
    proxy_body_streaming_for_test(Box::pin(StreamBody::new(stream::iter(frames))))
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_passthrough_unreadable_trailer_frame_leaves_grpc_status_unset() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = grpc_terminal_logger(plugins);

    // The backend's final frame is a COMPRESSED trailer frame (flag 0x81): its
    // status is on the wire, but the gateway cannot read it.
    let mut wire = vec![0x00];
    wire.extend_from_slice(&5u32.to_be_bytes());
    wire.extend_from_slice(b"hello");
    wire.push(0x81);
    wire.extend_from_slice(&8u32.to_be_bytes());
    wire.extend_from_slice(b"deflated");
    let inner = single_frame_source(&wire);
    let body = proxy_body_into_grpc_web_passthrough_streaming_for_test(inner, false, 200)
        .with_logger(logger);
    assert_eq!(drain_passthrough(body).await, wire);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    let got = &captures[0];
    assert!(got.body_completed);
    assert_eq!(
        got.metadata.get("grpc_status"),
        None,
        "a status present but unreadable is not reported as UNKNOWN"
    );
    let reason = got.metadata.get("grpc_status_unreadable");
    assert_eq!(
        reason.map(String::as_str),
        Some("compressed_trailer_frame"),
        "the log names why the status is unset"
    );
    assert_eq!(got.grpc_status(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_passthrough_content_encoded_body_leaves_grpc_status_unset() {
    use http_body_util::BodyExt;

    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = grpc_terminal_logger(plugins);

    // Under a content-coding the relayed bytes are not gRPC-Web frames the
    // gateway can parse, even when they happen to look like one. Drop after the
    // final frame so the Drop safety net reports it too.
    let wire = grpc_web_passthrough_wire(b"grpc-status: 0\r\n");
    let content_type = "application/grpc-web+proto".to_string();
    let mut headers = HashMap::new();
    headers.insert("content-type".to_string(), content_type);
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let inner = ProxyBody::full(Bytes::from(wire.clone()));
    let body = proxy_body_into_grpc_web_passthrough_streaming_with_headers_for_test(
        inner, false, &headers, 200,
    );
    let mut body = body.with_logger(logger);
    let data = body
        .frame()
        .await
        .expect("the whole body is one frame")
        .expect("pass-through frame")
        .into_data()
        .expect("pass-through gRPC-Web is DATA only");
    assert_eq!(data.as_ref(), wire.as_slice());
    assert!(body.is_end_stream());
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    let got = &captures[0];
    assert!(got.body_completed);
    assert_eq!(got.metadata.get("grpc_status"), None);
    let reason = got.metadata.get("grpc_status_unreadable");
    assert_eq!(
        reason.map(String::as_str),
        Some("content_encoded_body"),
        "the log names why the status is unset"
    );
    assert_eq!(got.grpc_status(), None);
}

/// Issue #5784: a content-coded pass-through body that hyper never polls (so no
/// body byte reached the client) relayed no status at all. The Drop safety net
/// must log it as missing (`UNKNOWN`), not as present but unreadable.
#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_passthrough_never_polled_content_encoded_body_is_unknown() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = grpc_terminal_logger(plugins);

    let wire = grpc_web_passthrough_wire(b"grpc-status: 0\r\n");
    let mut headers = HashMap::new();
    headers.insert(
        "content-type".to_string(),
        "application/grpc-web+proto".to_string(),
    );
    headers.insert("content-encoding".to_string(), "gzip".to_string());
    let body = proxy_body_into_grpc_web_passthrough_streaming_with_headers_for_test(
        single_frame_source(&wire),
        false,
        &headers,
        200,
    )
    .with_logger(logger);
    drop(body);

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    let got = &captures[0];
    assert_eq!(
        got.metadata.get("grpc_status_unreadable"),
        None,
        "no body byte was relayed, so no status is present to call unreadable"
    );
    assert_eq!(got.grpc_status(), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_web_passthrough_without_a_trailer_frame_is_unknown() {
    let (plugin, captured) = CapturingPlugin::new();
    let plugins: Arc<Vec<Arc<dyn Plugin>>> = Arc::new(vec![Arc::new(plugin)]);
    let logger = grpc_terminal_logger(plugins);

    // A truly missing final trailer frame is still UNKNOWN (2).
    let mut wire = vec![0x00];
    wire.extend_from_slice(&5u32.to_be_bytes());
    wire.extend_from_slice(b"hello");
    let inner = single_frame_source(&wire);
    let body = proxy_body_into_grpc_web_passthrough_streaming_for_test(inner, false, 200)
        .with_logger(logger);
    assert_eq!(drain_passthrough(body).await, wire);

    let captures = wait_for_captures(&captured, 1).await;
    let got = &captures[0];
    assert_eq!(
        got.metadata.get("grpc_status").map(String::as_str),
        Some("2")
    );
    assert!(!got.metadata.contains_key("grpc_status_unreadable"));
}

#[derive(Default)]
struct RecordedAdmission {
    statuses: Mutex<Vec<u16>>,
}

impl RecordedAdmission {
    fn statuses(&self) -> Vec<u16> {
        self.statuses
            .lock()
            .expect("recorded admission statuses")
            .clone()
    }
}

struct RecordingAdmissionPermit {
    recorded: Arc<RecordedAdmission>,
}

impl ferrum_edge::plugins::BackendAdmissionPermit for RecordingAdmissionPermit {
    fn record_backend_outcome(&self, outcome: ferrum_edge::plugins::BackendAdmissionOutcome) {
        self.recorded
            .statuses
            .lock()
            .expect("recorded admission statuses")
            .push(outcome.response_status);
    }
}

fn recording_admission_permits(
    recorded: &Arc<RecordedAdmission>,
) -> ferrum_edge::plugins::BackendAdmissionPermitSet {
    let permit: Arc<dyn ferrum_edge::plugins::BackendAdmissionPermit> =
        Arc::new(RecordingAdmissionPermit {
            recorded: Arc::clone(recorded),
        });
    ferrum_edge::plugins::BackendAdmissionPermitSet::new(vec![permit])
        .expect("a one-permit set is non-empty")
}

#[tokio::test]
async fn grpc_web_passthrough_drop_without_a_logger_classifies_the_backend_status() {
    use http_body_util::BodyExt;

    // No deferred logger: hyper drops the body after its final frame without
    // the EOF poll. The backend's UNAVAILABLE (14) must still reach admission
    // accounting as its mapped 503, not as the HTTP 200 the stream began with.
    let recorded = Arc::new(RecordedAdmission::default());
    let permits = recording_admission_permits(&recorded);
    let wire = grpc_web_passthrough_wire(b"grpc-status: 14\r\n");
    let inner = ProxyBody::full(Bytes::from(wire.clone()));
    let inner = proxy_body_with_grpc_admission_outcome_for_test(inner, permits, 200);
    let mut body = proxy_body_into_grpc_web_passthrough_streaming_for_test(inner, false, 200);
    let data = body
        .frame()
        .await
        .expect("the whole body is one frame")
        .expect("pass-through frame")
        .into_data()
        .expect("pass-through gRPC-Web is DATA only");
    assert_eq!(data.as_ref(), wire.as_slice());
    assert!(body.is_end_stream());
    drop(body);
    assert_eq!(recorded.statuses(), vec![503]);

    // The same body polled to EOF classifies identically.
    let recorded = Arc::new(RecordedAdmission::default());
    let permits = recording_admission_permits(&recorded);
    let inner = ProxyBody::full(Bytes::from(wire.clone()));
    let inner = proxy_body_with_grpc_admission_outcome_for_test(inner, permits, 200);
    let body = proxy_body_into_grpc_web_passthrough_streaming_for_test(inner, false, 200);
    assert_eq!(drain_passthrough(body).await, wire);
    assert_eq!(recorded.statuses(), vec![503]);
}

/// A stream observer publishes typed AI usage from its terminal hook, after the
/// header-commit summary skeleton was captured. The fired summary must carry
/// that usage, or `prometheus_metrics` never counts streamed tokens or cost
/// (ai_token_metrics-SOL-2).
#[tokio::test(flavor = "multi_thread")]
async fn terminal_hook_ai_usage_export_reaches_the_logged_summary() {
    let token_metrics: Arc<dyn Plugin> = Arc::new(
        ferrum_edge::plugins::ai_token_metrics::AiTokenMetrics::new(&serde_json::json!({
            "cost_per_prompt_token": 0.000001,
            "cost_per_completion_token": 0.000002
        }))
        .expect("valid ai_token_metrics config"),
    );
    let (capturing, captured) = CapturingPlugin::new();
    let plugins: Vec<Arc<dyn Plugin>> = vec![token_metrics, Arc::new(capturing)];
    let mut ctx = make_ctx();
    let body: &[u8] = b"data: {\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7,\"total_tokens\":18}}\n\ndata: [DONE]\n\n";
    let mut inspector =
        create_response_stream_inspector(&plugins, &mut ctx, 200, Some("text/event-stream"))
            .expect("ai_token_metrics observes a 2xx SSE stream");
    match inspector.on_chunk(&Bytes::copy_from_slice(body)).await {
        ResponseStreamAction::Forward(bytes) => assert_eq!(&bytes[..], body),
        ResponseStreamAction::Terminate(_) => panic!("observer must not truncate"),
    }
    let _ = inspector.on_end().await;
    drop(inspector);
    assert!(
        ctx.authoritative_ai_usage_export().is_none(),
        "usage is published by the terminal hook, not at header commit"
    );

    let logger =
        DeferredTransactionLogger::new(make_summary_with_status(200), Arc::new(plugins), ctx);
    logger.fire(BodyOutcome::success(body.len() as u64));

    let captures = wait_for_captures(&captured, 1).await;
    assert_eq!(captures.len(), 1, "log should fire exactly once");
    let export = captures[0]
        .ai_usage_export
        .as_ref()
        .expect("terminal-hook usage must reach the logged summary");
    assert_eq!(export.provider, "openai");
    assert_eq!(export.prompt_tokens, Some(11));
    assert_eq!(export.completion_tokens, Some(7));
    assert_eq!(export.total_tokens, Some(18));
    assert!(export.cost.is_some());
    assert_eq!(
        captures[0]
            .metadata
            .get("ai_total_tokens")
            .map(String::as_str),
        Some("18")
    );
}
