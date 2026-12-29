use super::native_grpc_dispatch_auth_lifetime_tests::{direct_source_statement, source_group};

/// Require both markers before inspecting a structural proof's source region.
fn source_region<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start_at = source
        .find(start)
        .unwrap_or_else(|| panic!("missing region start {start:?}"));
    let tail = &source[start_at + start.len()..];
    let end_at = tail
        .find(end)
        .unwrap_or_else(|| panic!("missing region end {end:?}"));
    &tail[..end_at]
}

/// Strip line comments and whitespace from structural source assertions.
fn compact_code(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .replace(",)", ")")
}

#[test]
fn h3_native_forces_mesh_onto_bridge_and_refuses_unix_before_dispatch() {
    let src = include_str!("../../../src/http3/server.rs");
    assert!(
        src.contains("target_requires_http_mesh_egress")
            && src.contains("&& !mesh_egress_required"),
        "native H3 pool selection must force mesh-tagged targets onto the bridge (issue #3620)"
    );
    let native_gate = src
        .find("let native_h3_direct_dispatch = use_native_h3_pool || use_native_h3_grpc;")
        .expect("native H3 direct-dispatch gate must remain explicit");
    let after_gate = &src[native_gate..];
    let refusal = after_gate
        .find("h3_bridge_transport_refusal(")
        .expect("native H3 dispatch must screen Unix-only bridge refusal");
    let native_grpc = after_gate
        .find("if use_native_h3_grpc")
        .expect("native H3 gRPC dispatch branch must remain present");
    let native_plain_bridge_bypass = after_gate
        .find("if !use_native_h3_pool")
        .expect("native plain H3 bridge-bypass branch must remain present");

    assert!(
        refusal < native_grpc,
        "Unix-transport-tagged gRPC targets must fail closed before native H3 gRPC dispatch can dial the QUIC pool"
    );
    assert!(
        refusal < native_plain_bridge_bypass,
        "Unix-transport-tagged plain targets must fail closed before native H3 plain dispatch can bypass the bridge"
    );

    let dispatch_src = include_str!("../../../src/proxy/backend_dispatch.rs");
    assert!(
        dispatch_src.contains("pub(crate) fn h3_bridge_transport_refusal(")
            && dispatch_src.contains("pub(crate) fn h3_dispatch_target_eligible("),
        "issue #3620 helpers for H3 bridge Unix refusal and retry eligibility must remain present"
    );
}

#[test]
fn h3_plain_bridge_dispatches_mesh_through_shared_pools() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let plain = source
        .split("async fn dispatch_plain<S>(")
        .nth(1)
        .expect("H3→HTTP plain dispatcher must remain present")
        .split("async fn dispatch_grpc<S>(")
        .next()
        .expect("H3→HTTP plain dispatcher must remain bounded");
    assert!(
        plain.contains("run_plain_attempt_local_policy_or_reject("),
        "every plain attempt must pass through the local transport-policy gate"
    );
    assert!(
        source.contains("async fn run_plain_attempt_local_policy_or_reject")
            && source.contains("h3_bridge_transport_refusal(current_target)"),
        "the shared per-attempt policy gate must refuse Unix targets, not all mesh tags"
    );
    assert!(
        plain.contains("boxed_proxy_h3_plain_http_mesh_buffered("),
        "mesh-tagged plain attempts must dial through the boxed shared mesh helper"
    );
    assert!(
        !plain.contains("crate::proxy::proxy_h3_plain_http_mesh_buffered("),
        "H3 plain mesh dispatch must not materialize the helper in the bridge poll frame"
    );
    assert!(
        plain.contains("select_next_cross_protocol_retry_target("),
        "mixed-upstream retry rotation must go through the shared cross-protocol selector"
    );
    let retry_selector = source
        .split("fn select_next_cross_protocol_retry_target(")
        .nth(1)
        .expect("cross-protocol retry selector must remain present")
        .split("async fn resolve_cross_protocol_backend_ip(")
        .next()
        .expect("bounded cross-protocol retry selector");
    assert!(
        retry_selector.contains("select_next_h3_eligible_retry_target("),
        "mixed-upstream retry rotation must filter H3-ineligible candidates via the shared helper"
    );
    assert!(
        plain.contains("target_requires_http_mesh_egress"),
        "streaming mesh uploads must force-buffer for replayable mesh dispatch"
    );
    assert!(
        plain.contains("run_after_proxy_hooks("),
        "mesh terminal writes must still run after_proxy (issue #3620)"
    );
}

#[test]
fn h3_plain_dispatcher_is_boxed_off_the_cross_protocol_run_stack() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let entry = source
        .split("pub(crate) fn run<'a, S>(")
        .nth(1)
        .expect("out-of-line cross-protocol entry")
        .split("async fn run_inner<S>(")
        .next()
        .expect("bounded entry factory");
    assert!(
        source.contains("#[inline(never)]\npub(crate) fn run<'a, S>(")
            && entry.contains("Box::pin(run_inner(request))"),
        "the enclosing bridge future must leave the H3 request frame before mesh dispatch is polled"
    );
    let run = source
        .split("async fn run_inner<S>(")
        .nth(1)
        .expect("cross-protocol run dispatcher")
        .split("type BoxedPlainDispatchFuture<'a>")
        .next()
        .expect("bounded run dispatcher");
    assert!(
        run.contains("boxed_dispatch_plain(") && !run.contains("\n            dispatch_plain("),
        "run must not materialize the oversized plain bridge future in its poll frame"
    );

    let boxed = source
        .split("fn boxed_dispatch_plain<'a, S>(")
        .nth(1)
        .expect("boxed plain-dispatch factory")
        .split("async fn dispatch_plain<S>(")
        .next()
        .expect("bounded boxed plain-dispatch factory");
    assert!(
        source.contains("#[inline(never)]\nfn boxed_dispatch_plain<'a, S>(")
            && boxed.contains("Box::pin(async move {")
            && boxed.contains("dispatch_plain(")
            && !boxed.contains("Box::pin(dispatch_plain("),
        "plain-dispatch boxing must use an out-of-line trampoline, not a stack temporary"
    );
}

#[test]
fn h3_plain_mesh_upload_collection_releases_half_open_probe_before_terminal_write() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let plain = source
        .split("async fn dispatch_plain<S>(")
        .nth(1)
        .expect("H3→HTTP plain dispatcher must remain present")
        .split("async fn dispatch_grpc<S>(")
        .next()
        .expect("H3→HTTP plain dispatcher must remain bounded");
    let mesh_block_start = plain
        .find("target_requires_http_mesh_egress")
        .expect("mesh force-buffer gate must remain present");
    let mesh_block = &plain[mesh_block_start..];
    let mesh_block_end = mesh_block
        .find("let (response, bytes_sent, mut backend_admission_permits")
        .expect("mesh force-buffer block must remain bounded");
    let mesh_collection = &mesh_block[..mesh_block_end];

    assert!(
        mesh_collection.contains("collect_h3_request_body_under_authorization("),
        "mesh uploads must force-collect via collect_h3_request_body_under_authorization"
    );
    // Buffering a mesh upload is a gateway-local phase: it drains under
    // `plain_local_bound`, the authorization plan composed with the earliest of
    // the client RPC deadline and the route rule's total deadline (#5646).
    let mesh_collection_compact: String = mesh_collection
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let mesh_drain_args = mesh_collection_compact
        .split_once("collect_h3_request_body_under_authorization(")
        .expect("mesh uploads must force-collect under the authorization bound")
        .1;
    assert!(
        mesh_drain_args
            .starts_with("drain_h3_body(stream,upload,&mutmesh_upload_charge),plain_local_bound,"),
        "mesh force-buffer must drain under the composed authorization bound"
    );
    assert!(
        !mesh_collection.contains("grpc_web_deadline_at"),
        "mesh force-buffer must not drain under the client RPC deadline wrapper"
    );
    assert_eq!(
        mesh_collection.matches("cb_probe.release_neutral(").count(),
        5,
        "mesh upload collection must release the HALF_OPEN probe on each terminal reject branch, \
         including capacity, oversize, deadline, read failure, and timeout"
    );

    let oversize = mesh_collection
        .split("RetainRejection::TooLarge")
        .nth(1)
        .expect("missing mesh collection branch: TooLarge")
        .split("H3RequestBodyReadError::DeadlineExceeded")
        .next()
        .expect("bounded mesh collection TooLarge branch");
    let oversize_release = oversize
        .find("cb_probe.release_neutral()")
        .expect("TooLarge must release HALF_OPEN probe");
    // The oversize refusal commits through the shared reject path, so the
    // reject hooks and the transaction log run (issue #6022).
    let oversize_write = oversize
        .find("write_bridge_upload_refusal(")
        .expect("TooLarge must refuse through the shared bridge reject path");
    assert!(
        oversize_release < oversize_write,
        "TooLarge must release probe before terminal write"
    );

    // Bind the exact force-buffer DeadlineExceeded arm, including the typed
    // capture, then compare ordering in one whitespace-normalized slice so a
    // rustfmt wrap cannot point the test at a comment or a nested-arm offset.
    let deadline_start = mesh_collection
        .find("H3RequestBodyReadError::DeadlineExceeded")
        .expect("missing mesh collection branch: DeadlineExceeded");
    let deadline = mesh_collection[deadline_start..]
        .split("H3RequestBodyReadError::Read(error)")
        .next()
        .expect("bounded mesh collection DeadlineExceeded branch");
    let deadline_compact: String = deadline.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        deadline_compact.contains("DeadlineExceeded(authorization_expiry)")
            || deadline_compact.contains("DeadlineExceeded(authorization_expiry,)"),
        "the mesh force-buffer must bind the captured winner rather than a unit variant"
    );
    let deadline_release = deadline_compact
        .find("cb_probe.release_neutral()")
        .expect("DeadlineExceeded must release HALF_OPEN probe");
    let auth_record = deadline_compact
        .find("record_authorization_termination_once(")
        .expect("Some(termination) must record the bounded class");
    let auth_write = deadline_compact
        .find("write_plain_authorization_expired_terminal(")
        .expect("Some(termination) must write the grace-bounded 401");
    assert!(
        deadline_compact.contains("StreamAuthProtocolFamily::Http"),
        "mesh force-buffer authorization expiry is the HTTP family"
    );
    assert!(
        !deadline_compact.contains("write_plain_gateway_error("),
        "mesh force-buffer authorization expiry must not use the unbounded reject writer"
    );
    let deadline_write = deadline_compact
        .find("write_plain_grpc_web_client_deadline(")
        .expect("DeadlineExceeded(None) must keep the gRPC-Web/client deadline response");
    assert!(
        deadline_release < auth_record,
        "DeadlineExceeded must release the probe before recording authorization expiry"
    );
    assert!(
        auth_record < auth_write,
        "fixed-cardinality authorization termination must be recorded before the 401 write"
    );
    assert!(
        deadline_release < deadline_write,
        "DeadlineExceeded(None) must release the probe before the client-deadline terminal"
    );

    let read_failure = mesh_collection
        .split("H3RequestBodyReadError::Read(error)")
        .nth(1)
        .expect("missing mesh collection branch: Read")
        .split("H3RequestBodyReadError::TimedOut")
        .next()
        .expect("bounded mesh collection Read branch");
    let read_release = read_failure
        .find("cb_probe.release_neutral()")
        .expect("Read must release HALF_OPEN probe");
    let disconnect_write = read_failure
        .find("write_bridge_upload_client_disconnect(")
        .expect("Read must finalize a disconnected upload");
    let malformed_write = read_failure
        .find("write_plain_gateway_error(")
        .expect("Read must reject malformed uploads");
    assert!(read_release < disconnect_write && read_release < malformed_write);

    let timeout = mesh_collection
        .split("H3RequestBodyReadError::TimedOut")
        .nth(1)
        .expect("missing mesh collection branch: TimedOut/Read")
        .split("} else {")
        .next()
        .expect("bounded mesh collection TimedOut/Read branch");
    let timeout_release = timeout
        .find("cb_probe.release_neutral()")
        .expect("TimedOut/Read must release HALF_OPEN probe");
    let timeout_write = timeout
        .find("boxed_write_plain_gateway_error_terminal(")
        .expect("TimedOut/Read must write plain gateway error terminal");
    assert!(
        timeout_release < timeout_write,
        "TimedOut/Read must release probe before terminal write"
    );
}

#[test]
fn h3_reject_writer_skips_empty_data_frames() {
    let src = include_str!("../../../src/http3/server.rs");
    let helper = src
        .find("async fn send_h3_finalized_reject_response(")
        .expect("H3 finalized reject writer must remain present");
    let body = &src[helper..];
    assert!(
        body.contains("if !body.is_empty()") && body.contains("stream.send_data("),
        "H3 reject writer must skip DATA when the shared no-body preparation emptied the body"
    );
    let proxy_src = include_str!("../../../src/proxy/mod.rs");
    assert!(
        proxy_src.contains("prepare_synthetic_response_wire("),
        "shared reject finalizer must centralize HEAD/204/205/304 wire preparation"
    );
    let shared_finalizer_start = proxy_src
        .find("pub(crate) async fn apply_reject_after_proxy_and_synthetic_body_hooks(")
        .expect("shared reject finalizer must remain present");
    let shared_finalizer = &proxy_src[shared_finalizer_start..];
    let shared_finalizer_end = shared_finalizer
        .find("pub(crate) struct AfterProxyReject")
        .expect("shared reject finalizer boundary must remain present");
    assert!(
        shared_finalizer[..shared_finalizer_end].contains("*body = Bytes::new();"),
        "shared no-body finalization must drop retained body allocation rather than clear-in-place"
    );
    assert!(
        !shared_finalizer[..shared_finalizer_end].contains("body.clear();"),
        "shared no-body finalization must not retain large synthetic body capacity"
    );
    let streaming_start = src
        .find("async fn run_h3_streaming_after_proxy_hooks(")
        .expect("H3 streaming after_proxy helper must remain present");
    let streaming_tail = &src[streaming_start..];
    let streaming_end = streaming_tail
        .find("\n#[allow(clippy::too_many_arguments)]\nasync fn proxy_to_backend_h3_refined_response(")
        .expect("H3 streaming after_proxy helper boundary must remain present");
    assert!(
        streaming_tail[..streaming_end].contains("prepare_synthetic_response_wire("),
        "streaming after_proxy rejections must also apply shared HEAD/no-body wire preparation"
    );
    assert!(
        streaming_tail[..streaming_end].contains("reject.body = Bytes::new();"),
        "H3 streaming no-body finalization must drop retained body allocation rather than clear-in-place"
    );
    assert!(
        !streaming_tail[..streaming_end].contains("reject.body.clear();"),
        "H3 streaming no-body finalization must not retain large reject body capacity"
    );
}

#[test]
fn h3_final_body_rejects_use_complete_synthetic_response_pipeline() {
    let src = include_str!("../../../src/http3/server.rs");
    let request_scoped_gate = src
        .find("let has_terminal_body_dispatch = capabilities")
        .expect("H3 terminal dispatch must retain a request-scoped applicability gate");
    let dispatch_marker = src
        .find("// Terminal final-body hooks may perform provider egress.")
        .expect("H3 terminal final-body dispatch boundary must remain present");
    let early_dispatch = src[dispatch_marker..]
        .find("if final_body_before_backend_dispatch {")
        .map(|offset| dispatch_marker + offset)
        .expect("H3 terminal final-body dispatch gate must remain present");
    let applicability = &src[request_scoped_gate..early_dispatch];
    assert!(applicability.contains("if let Some(transformed_headers)"));
    assert!(applicability.contains("std::mem::swap(&mut ctx.headers, transformed_headers)"));
    assert!(applicability.contains("crate::proxy::final_request_body_requirements("));

    let early_start = src
        .find("let raw_request_body_bytes = body_data.len() as u64;")
        .expect("H3 early request-body finalization must remain present");
    let early_end = src[early_start..]
        .find("let backend_admission_plugins = plugin_cache_view.backend_admission_plugins();")
        .map(|offset| early_start + offset)
        .expect("H3 early finalization boundary must remain present");
    let early = &src[early_start..early_end];
    assert!(early.contains("apply_reject_after_proxy_and_synthetic_body_hooks("));
    assert!(!early.contains("apply_replaceable_after_proxy_hooks_to_rejection("));
    assert!(early.contains("matches!(http_flavor, HttpFlavor::Grpc)"));
    let terminal_reject = early
        .split("let rejection_hook_start = std::time::Instant::now();")
        .nth(1)
        .expect("H3 terminal rejection latency timer must remain present");
    let commit = terminal_reject
        .find("run_h3_reject_response_committed_hooks(")
        .expect("H3 terminal rejection commit hook");
    let account = terminal_reject
        .find("plugin_execution_ns += rejection_hook_start.elapsed().as_nanos() as u64;")
        .expect("H3 terminal rejection hook latency accounting");
    let log = terminal_reject
        .find("log_rejected_request_with_path(")
        .expect("H3 terminal rejection log");
    assert!(commit < account && account < log);

    let late_start = src
        .find("// Skip the per-plugin context-aware dispatch")
        .expect("H3 late request-body finalization must remain present");
    let late_end = src[late_start..]
        .find("backend_admission_start = std::time::Instant::now();")
        .map(|offset| late_start + offset)
        .expect("H3 backend-admission boundary must remain present");
    let late = &src[late_start..late_end];
    assert!(late.contains("apply_reject_after_proxy_and_synthetic_body_hooks("));
    assert!(!late.contains("apply_replaceable_after_proxy_hooks_to_rejection("));
    assert!(late.contains("matches!(http_flavor, HttpFlavor::Grpc)"));
}

#[test]
fn h3_terminal_body_read_failures_commit_dedup_cleanup_once() {
    let src = include_str!("../../../src/http3/server.rs");
    let finalizer = src
        .split("async fn finalize_h3_terminal_body_read_rejection(")
        .nth(1)
        .expect("H3 terminal-body rejection finalizer must remain present")
        .split("/// Optional HTTP/3 listener settings")
        .next()
        .expect("H3 terminal-body rejection finalizer must remain bounded");
    assert!(finalizer.contains("RELEASE_INFLIGHT_ON_COMMIT_METADATA_KEY"));
    assert_eq!(
        finalizer
            .matches("apply_reject_after_proxy_and_synthetic_body_hooks(")
            .count(),
        1
    );
    assert!(finalizer.contains("matches!(http_flavor, HttpFlavor::Grpc),\n        false,"));
    assert_eq!(
        finalizer
            .matches("run_h3_reject_response_committed_hooks(")
            .count(),
        1
    );
    assert_eq!(
        finalizer.matches("log_rejected_request_with_path(").count(),
        1
    );
    assert_eq!(finalizer.matches("record_request(state,").count(), 1);
    let decorate = finalizer
        .find("apply_reject_after_proxy_and_synthetic_body_hooks(")
        .expect("terminal rejection decorators");
    let commit = finalizer
        .find("run_h3_reject_response_committed_hooks(")
        .expect("terminal rejection commit");
    let account = finalizer
        .find("*plugin_execution_ns += rejection_hook_start.elapsed().as_nanos() as u64;")
        .expect("terminal rejection hook latency accounting");
    let log = finalizer
        .find("log_rejected_request_with_path(")
        .expect("terminal rejection log");
    let metric = finalizer
        .find("record_request(state,")
        .expect("terminal rejection metric");
    assert!(decorate < commit && commit < account && account < log && log < metric);
    assert!(finalizer.contains("FinalizedH3TerminalBodyRejection {"));
    assert!(finalizer.contains("http_status,\n        headers,\n        body,"));

    let content_length_fast_path = src
        .split("// Enforce request body size limit via Content-Length fast path.")
        .nth(1)
        .expect("H3 Content-Length fast path must remain present")
        .split("// Finalize a body that can affect response streaming")
        .next()
        .expect("H3 Content-Length fast path must remain bounded");
    assert!(content_length_fast_path.contains("if final_body_before_backend_dispatch"));
    let content_length_finalize = content_length_fast_path
        .find("finalize_h3_terminal_body_read_rejection(")
        .expect("Content-Length rejection finalizer");
    let content_length_send = content_length_fast_path
        .find("send_h3_plugin_reject_flavor_aware(")
        .expect("Content-Length rejection send");
    assert!(content_length_finalize < content_length_send);
    assert!(content_length_fast_path.contains("rejection.body.clone()"));
    assert!(content_length_fast_path.contains("&rejection.headers"));

    let terminal_dispatch = src
        .split("// Terminal final-body hooks may perform provider egress.")
        .nth(1)
        .expect("H3 terminal provider dispatch must remain present")
        .split("let backend_admission_plugins = plugin_cache_view.backend_admission_plugins();")
        .next()
        .expect("H3 terminal provider dispatch must remain bounded");
    assert!(terminal_dispatch.contains("collect_h3_request_body_under_authorization("));
    assert!(terminal_dispatch.contains("drain_h3_request_body("));
    // TooLarge: idle recv after a completed oversize drain — the flavor-aware
    // writer already halts after HEADERS; do not duplicate STOP_SENDING.
    // Read: client gone — halt, finalize cleanup, no response write.
    // TimedOut: mid-recv_data cancel — write under post-deadline grace with
    // halt_recv=false, then let the wrapper halt through the vendored transport.
    let oversize = terminal_dispatch
        .split("RetainRejection::TooLarge")
        .nth(1)
        .expect("missing terminal upload branch: TooLarge")
        .split("H3RequestBodyReadError::Read(error)")
        .next()
        .expect("bounded terminal upload branch");
    assert_eq!(
        oversize
            .matches("finalize_h3_terminal_body_read_rejection(")
            .count(),
        1
    );
    let oversize_finalize = oversize
        .find("finalize_h3_terminal_body_read_rejection(")
        .expect("terminal upload rejection finalizer");
    let oversize_send = oversize
        .find("send_h3_plugin_reject_flavor_aware(")
        .expect("terminal upload rejection send");
    assert!(oversize_finalize < oversize_send);
    assert!(
        !oversize.contains("halt_cancelled_h3_upload("),
        "oversize terminal upload must rely on the writer's post-HEADERS halt"
    );
    assert!(oversize.contains("rejection.body.clone()"));
    assert!(oversize.contains("&rejection.headers"));

    let disconnected = terminal_dispatch
        .split("H3RequestBodyReadError::Read(error)")
        .nth(1)
        .expect("missing terminal upload branch: Read")
        .split("H3RequestBodyReadError::TimedOut")
        .next()
        .expect("bounded terminal upload branch");
    // `halt_failed_h3_upload` is `halt_cancelled_h3_upload` plus the
    // `H3_MESSAGE_ERROR` response reset of a content-length mismatch (#7679).
    let disconnected_halt = disconnected
        .find("halt_failed_h3_upload(")
        .expect("disconnected terminal upload must STOP_SENDING");
    let disconnected_finalize = disconnected
        .find("boxed_finalize_h3_upload_read_failure(")
        .expect("disconnected terminal upload rejection finalizer");
    assert!(disconnected_halt < disconnected_finalize);
    assert_eq!(
        disconnected
            .matches("boxed_finalize_h3_upload_read_failure(")
            .count(),
        1
    );
    let read_finalizer = src
        .split("fn boxed_finalize_h3_upload_read_failure<'a>(")
        .nth(1)
        .expect("failed-read finalizer")
        .split("/// Optional HTTP/3 listener settings")
        .next()
        .expect("bounded failed-read finalizer");
    assert_eq!(
        read_finalizer
            .matches("finalize_h3_terminal_body_rejection_with_headers(")
            .count(),
        1
    );
    assert!(
        !disconnected.contains("send_h3_plugin_reject_flavor_aware("),
        "a disconnected H3 stream must finalize cleanup without attempting a write"
    );

    let timed_out = terminal_dispatch
        .split("H3RequestBodyReadError::TimedOut")
        .nth(1)
        .expect("missing terminal upload branch: TimedOut")
        .split("H3RequestBodyReadError::DeadlineExceeded")
        .next()
        .expect("bounded terminal upload branch");
    assert_eq!(
        timed_out
            .matches("finalize_h3_terminal_body_read_rejection(")
            .count(),
        1
    );
    let timed_out_finalize = timed_out
        .find("finalize_h3_terminal_body_read_rejection(")
        .expect("timed-out terminal upload rejection finalizer");
    let timed_out_send = timed_out
        .find("send_h3_plugin_reject_flavor_aware_with_recv_halt(")
        .expect("timed-out terminal upload must use the recv-halt-aware sender");
    assert!(timed_out_finalize < timed_out_send);
    assert!(timed_out.contains("rejection.body.clone()"));
    assert!(timed_out.contains("&rejection.headers"));
    assert!(
        timed_out.contains("false,\n                    )\n                    .await?;"),
        "timed-out terminal upload must defer the halt until its bounded write settles"
    );
    assert!(
        !timed_out.contains("halt_cancelled_h3_upload("),
        "the timed-out branch must not halt before the response writer runs"
    );

    assert!(terminal_dispatch.contains("H3RequestBodyReadError::DeadlineExceeded"));
    assert!(terminal_dispatch.contains("finalize_h3_upload_deadline_rejection("));
}

#[test]
fn shared_reject_finalizer_records_finalized_synthetic_signal_for_2xx() {
    let proxy_src = include_str!("../../../src/proxy/mod.rs");
    let finalizer = proxy_src
        .split("pub(crate) async fn apply_reject_after_proxy_and_synthetic_body_hooks(")
        .nth(1)
        .expect("shared reject finalizer must remain present")
        .split("pub(crate) struct AfterProxyReject")
        .next()
        .expect("shared reject finalizer must remain bounded");
    assert!(
        finalizer.contains("FINALIZED_SYNTHETIC_RESPONSE_METADATA_KEY"),
        "H1/H2/H3 shared reject finalizer must record the body-independent finalized-synthetic signal"
    );
    assert!(
        finalizer.contains("(200..300).contains(status)"),
        "finalized-synthetic signal must gate on final HTTP 2xx so non-2xx rejects stay TTL-backed"
    );
    assert!(
        proxy_src.contains("pub(crate) const FINALIZED_SYNTHETIC_RESPONSE_METADATA_KEY"),
        "finalized-synthetic lifecycle key must remain a shared proxy constant"
    );

    let dedup_src = include_str!("../../../src/plugins/request_deduplication.rs");
    assert!(
        dedup_src.contains("FINALIZED_SYNTHETIC_RESPONSE_METADATA_KEY"),
        "request_deduplication must release ownership from the finalized-synthetic commit signal"
    );
}

#[test]
fn translated_h3_grpc_web_threads_preacquired_admission_into_grpc_dispatch() {
    let server = include_str!("../../../src/http3/server.rs");
    let bridge = server
        .find(
            "crate::http3::cross_protocol::run(crate::http3::cross_protocol::CrossProtocolRequest",
        )
        .expect("H3 cross-protocol bridge request must remain present");
    let bridge = &server[bridge..];
    assert!(
        bridge.contains("preacquired_backend_admission,"),
        "the H3 frontend must transfer its preacquired admission owner into the bridge"
    );

    let cross_protocol = include_str!("../../../src/http3/cross_protocol.rs");
    let run = cross_protocol
        .find("async fn run_inner<S>(")
        .expect("cross-protocol run entry point must remain present");
    let grpc_arm = cross_protocol[run..]
        .find("HttpFlavor::Grpc => {")
        .map(|offset| run + offset)
        .expect("cross-protocol gRPC dispatch arm must remain present");
    let grpc_call = &cross_protocol[grpc_arm..];
    let call_end = grpc_call
        .find(".await\n        }")
        .expect("cross-protocol gRPC dispatch call must remain present");
    assert!(
        grpc_call[..call_end].contains("preacquired_backend_admission,"),
        "the gRPC arm must pass through the admission owner instead of dropping it"
    );

    let dispatch = cross_protocol
        .find("async fn dispatch_grpc<S>(")
        .expect("buffered cross-protocol gRPC dispatcher must remain present");
    let dispatch_body = &cross_protocol[dispatch..];
    let first_admission = dispatch_body
        .find("let mut backend_admission_permits =")
        .expect("initial gRPC backend admission must remain present");
    let initial = &dispatch_body[first_admission..];
    let consume = initial
        .find("preacquired_backend_admission.take_if_acquired()")
        .expect("initial gRPC dispatch must consume preacquired admission");
    let fallback = initial
        .find("run_cross_protocol_backend_admission_or_reject(")
        .expect("initial gRPC dispatch must retain an admission fallback");
    assert!(
        consume < fallback,
        "preacquired admission must be consumed before a fallback acquisition can run"
    );

    let retry = dispatch_body
        .find("Retrying cross-protocol H3→gRPC backend request")
        .expect("cross-protocol gRPC retry path must remain present");
    let retry_admission = &dispatch_body[retry..];
    let retry_admission_end = retry_admission
        .find("record_cross_protocol_connection_start")
        .expect("retry admission block must remain present");
    assert!(
        retry_admission[..retry_admission_end]
            .contains("run_cross_protocol_backend_admission_or_reject("),
        "a rotated retry target must acquire its own fresh admission"
    );
    assert!(
        !retry_admission[..retry_admission_end].contains("take_if_acquired"),
        "the initial target's preacquired permit must never be reused by a retry"
    );
}

#[test]
fn buffered_h3_deadline_replacements_keep_grpc_web_wire_flavor() {
    let server = include_str!("../../../src/http3/server.rs");
    let committed = server
        .find("// transform_response_body hooks — only for buffered responses.")
        .expect("buffered H3 response-hook pipeline must remain present");
    let committed = &server[committed..];
    let transform = committed
        .find("transform_buffered_response_body_with_deadline(")
        .expect("buffered H3 deadline transforms must remain present");
    let replacement = committed
        .find("run_deadline_bounded_response_committed_hooks(")
        .expect("buffered H3 deadline replacement and decoration must remain present");
    let response_write = committed
        .find("apply_response_headers(Response::builder().status(status), &response_headers)")
        .expect("buffered H3 direct response write must remain present");
    assert!(transform < replacement && replacement < response_write);
    assert!(
        committed[..response_write].contains("grpc_web_response_content_type,"),
        "the direct H3 buffered pipeline must retain the original gRPC-Web flavor before writing"
    );

    let shared = include_str!("../../../src/proxy/mod.rs");
    let committed_hooks = shared
        .split("pub(crate) async fn run_deadline_bounded_response_committed_hooks(")
        .nth(1)
        .expect("shared committed-hook deadline pipeline must remain present")
        .split("pub(crate) async fn")
        .next()
        .expect("shared committed-hook deadline pipeline must remain bounded");
    assert!(committed_hooks.contains("replace_buffered_grpc_response_with_deadline("));

    let cross_protocol = include_str!("../../../src/http3/cross_protocol.rs");
    let transform = cross_protocol
        .find("crate::proxy::transform_buffered_response_body_with_deadline(")
        .expect("cross-protocol buffered response transform must remain present");
    let transform = &cross_protocol[transform..];
    let committed = transform
        .find("run_deadline_bounded_response_committed_hooks(")
        .expect("cross-protocol committed-hook pipeline must remain present");
    assert!(transform[..committed].contains("grpc_web_response_content_type,"));

    let shared_transform = shared
        .split("pub(crate) async fn transform_buffered_response_body_with_deadline(")
        .nth(1)
        .expect("shared buffered transform deadline pipeline must remain present")
        .split("pub(crate) async fn")
        .next()
        .expect("shared buffered transform deadline pipeline must remain bounded");
    assert!(shared_transform.contains("replace_buffered_grpc_response_with_deadline("));
}

// Buffered response-body policy enforcement across encoded, partial, and
// non-parseable representations is covered behaviorally — by driving the real
// shared transform phase with a real `response_transformer` — in
// `gateway_core::response_representation_tests`. Source-text assertions were
// removed: they passed while the runtime still forwarded protected bytes.

#[test]
fn h3_grpc_web_upload_deadlines_use_request_aware_writer() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let body = source_region(source, "async fn dispatch_grpc<S>(", "\n}\n");
    let body_start = body
        .find("let body = if let Some(buffered)")
        .expect("H3 gRPC upload buffering must remain present");
    let body = &body[body_start..];
    let body_end = body
        .find("let bytes_sent = if body_was_prebuffered")
        .expect("H3 gRPC upload buffering must remain bounded");
    let body = &body[..body_end];
    let timed_out = body
        .find("H3RequestBodyReadError::TimedOut")
        .expect("missing timed-out upload branch");
    let timed_out = &body[timed_out..];
    let timed_out_end = timed_out[1..]
        .find("H3RequestBodyReadError::")
        .expect("bounded timed-out upload branch");
    let timed_out = &timed_out[..timed_out_end + 1];
    assert!(timed_out.contains("write_grpc_error_for_request_with_recv_halt("));
    assert!(timed_out.contains("ctx,"));
    assert!(
        timed_out.contains("false,\n                )"),
        "timed-out bridge upload must defer STOP_SENDING until after the bounded write"
    );
    assert!(timed_out.contains("await_post_deadline_terminal_response_write("));
    assert!(
        timed_out.contains("halt_request_body(stream)"),
        "the full-stream bridge must halt after the bounded terminal write settles"
    );
    let authorization = source_region(
        body,
        "H3RequestBodyReadError::DeadlineExceeded(Some(termination))) => {",
        "H3RequestBodyReadError::DeadlineExceeded(None)) => {",
    );
    assert!(authorization.contains("record_authorization_termination_once("));
    assert!(authorization.contains("write_grpc_authorization_expired_terminal("));
    assert!(!authorization.contains("halt_request_body(stream)"));
    let deadline = body
        .find("H3RequestBodyReadError::DeadlineExceeded(None)")
        .expect("missing deadline upload branch");
    let deadline = &body[deadline..];
    let deadline_end = deadline
        .find("\n            }\n")
        .expect("bounded deadline upload branch");
    let deadline = &deadline[..deadline_end];
    assert!(deadline.contains("write_final_body_reject("));
    assert!(deadline.contains("grpc_deadline_exceeded_plugin_result()"));
    assert!(deadline.contains("log_rejected_request("));

    let writer = source
        .find("async fn write_grpc_error_for_request_with_recv_halt<S>(")
        .expect("request-aware H3 gRPC error writer must remain present");
    let writer = &source[writer..];
    let writer_end = writer
        .find("async fn write_grpc_error_send<S>(")
        .expect("request-aware H3 gRPC error writer must remain bounded");
    let writer = &writer[..writer_end];
    assert!(writer.contains("translated_error_response("));
    assert!(writer.contains("write_reject_with_headers_and_recv_halt("));
    assert!(writer.contains("write_grpc_error_send_with_policy("));
}

/// Assert that a client-owned termination arm of the native-H3 gRPC relay
/// records ONLY health-neutral error classes.
///
/// The contract is "every classification this arm makes is neutral", not "this
/// arm contains exactly N neutral literals": a stale occurrence count silently
/// passes when a new sub-path is added without a class, and has to be re-tuned
/// whenever a neutral path is added. So this compares the number of
/// `body_error_class` assignments against the number that are
/// `ClientDisconnect` — adding a neutral path is free, adding a non-neutral one
/// fails, and dropping the classification entirely fails the floor below.
fn assert_h3_arm_health_neutral(arm: &str, min_paths: usize, what: &str) {
    let assignments = arm.matches("body_error_class =").count();
    assert!(
        assignments >= min_paths,
        "{what}: every terminating path must classify the outcome \
         (found {assignments} assignments, expected at least {min_paths})"
    );
    let neutral = arm
        .matches("Some(crate::retry::ErrorClass::ClientDisconnect)")
        .count()
        + arm.matches("Some(fault.post_header_error_class())").count();
    assert_eq!(
        neutral, assignments,
        "{what}: a client-owned termination must never be charged to backend \
         health — every classification in this arm must be health-neutral"
    );
    assert!(
        !arm.contains("ErrorClass::ReadWriteTimeout"),
        "{what}: a client-owned termination must not be recorded as a backend \
         read/write timeout"
    );
}

/// Slice one arm out of the native-H3 gRPC relay's response `select!`.
///
/// Bounded by the NEXT arm rather than by an arbitrary later token, so the
/// region stays exactly one arm as the relay grows.
fn native_h3_grpc_select_arm(start: &str, next_arm: &str) -> &'static str {
    let source = include_str!("../../../src/http3/server.rs");
    let Some(begin) = source.find(start) else {
        panic!("native H3 gRPC relay arm must remain present: {start}");
    };
    let remaining = &source[begin..];
    let Some(end) = remaining.find(next_arm) else {
        panic!("native H3 gRPC relay arm must remain bounded by: {next_arm}");
    };
    &remaining[..end]
}

#[test]
fn native_h3_client_deadlines_remain_health_neutral() {
    let source = include_str!("../../../src/http3/server.rs");

    // The absolute client-deadline arm: clean terminal trailer, terminal-trailer
    // send failure, and the post-DATA reset. Bounded by the arm that must follow
    // it — the terminating upload fault, which is asserted below and whose
    // placement (deadline, then fault, then backend DATA) is itself the contract
    // that a fault cannot lose a race to a simultaneously-ready response frame.
    let body_deadline = native_h3_grpc_select_arm(
        "_ = &mut grpc_deadline_sleep, if grpc_deadline_active && !stream_done =>",
        "fault = &mut upload_fault_wait =>",
    );
    assert!(
        body_deadline.contains("settle_client_grpc_deadline!();"),
        "the body-deadline arm must settle through the shared client-deadline terminal"
    );
    // That terminal is shared with a backend failure observed at/after the
    // deadline before its sleep fired (issue #6022), so its classifications are
    // asserted once, on the macro body.
    let deadline_terminal = native_h3_grpc_select_arm(
        "macro_rules! settle_client_grpc_deadline {",
        "'outer: loop {",
    );
    assert_h3_arm_health_neutral(
        deadline_terminal,
        3,
        "native H3 gRPC client-deadline terminal",
    );

    // The terminating request-upload fault arm is client-caused too (client
    // abort, malformed trailing metadata, oversized upload), so it obeys the
    // same rule. Bounded by the backend-DATA arm that follows it.
    let fault_arm = native_h3_grpc_select_arm(
        "fault = &mut upload_fault_wait =>",
        "chunk_result = backend_recv.recv_data(), if !stream_done =>",
    );
    assert_h3_arm_health_neutral(fault_arm, 1, "native H3 gRPC upload-fault arm");
    // Every class returned by `post_header_error_class` must itself be
    // health-neutral (`ClientDisconnect` or `RequestHeaderTooLarge`).
    let post_header_class_fn = source
        .split("fn post_header_error_class(self) -> crate::retry::ErrorClass {")
        .nth(1)
        .expect("post_header_error_class helper")
        .split("\n    }\n")
        .next()
        .expect("bounded post_header_error_class helper");
    assert!(
        post_header_class_fn.contains("crate::retry::ErrorClass::ClientDisconnect")
            && post_header_class_fn.contains("crate::retry::ErrorClass::RequestHeaderTooLarge")
            && !post_header_class_fn.contains("ReadWriteTimeout")
            && !post_header_class_fn.contains("ProtocolError")
            && !post_header_class_fn.contains("RequestError"),
        "post_header_error_class must return only health-neutral classes"
    );
    assert!(
        ferrum_edge::_test_support::error_class_is_health_neutral_for_test(
            ferrum_edge::retry::ErrorClass::ClientDisconnect
        ) && ferrum_edge::_test_support::error_class_is_health_neutral_for_test(
            ferrum_edge::retry::ErrorClass::RequestHeaderTooLarge
        ),
        "both post_header_error_class return values must be health-neutral"
    );
    assert!(
        !fault_arm.contains("grpc_trailer_status ="),
        "a gateway-authored fault status must not be latched as the backend's \
         terminal grpc-status (it would train the adaptive-concurrency limiter)"
    );

    // Trailer-wait timeout is expiry-first `await_deadline_first` → `Err(())`
    // → `expired_authorization()`. Client-owned gRPC deadline completion is
    // the `None if trailer_timeout_is_deadline` arm; the following `None =>`
    // arm is a backend read-timeout and must stay out of this health-neutral
    // region.
    let trailer_deadline = source
        .find("None if trailer_timeout_is_deadline =>")
        .expect("native H3 trailer deadline branch must remain present");
    let trailer_deadline = &source[trailer_deadline..];
    let trailer_end = trailer_deadline
        .find("None =>")
        .expect("native H3 trailer deadline branch must remain bounded");
    let trailer_deadline = &trailer_deadline[..trailer_end];
    assert_h3_arm_health_neutral(trailer_deadline, 3, "native H3 gRPC trailer-deadline arm");
}

#[test]
fn h3_cross_protocol_streaming_grpc_consumes_deadline_and_read_bounds() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let handler = source
        .split("async fn handle_h3_grpc_streaming_response")
        .nth(1)
        .expect("H3 cross-protocol streaming gRPC response handler")
        .split("/// Resolve the gRPC dispatch transport")
        .next()
        .expect("bounded streaming handler body");
    let strip = handler
        .find("strip_content_length_for_streaming_grpc_deadline(")
        .expect("deadline-capable relay must strip Content-Length");
    let header_write = handler
        .find("send_response_headers_with_framing(")
        .expect("streaming response header write");
    assert!(
        strip < header_write,
        "Content-Length must be removed before H3 response headers commit"
    );
    assert!(handler.contains("streaming.response_read_timeout_ms,"));
    assert!(handler.contains("streaming.grpc_deadline_at,"));

    let relay = source
        .split("async fn stream_hyper_incoming")
        .nth(1)
        .expect("H3 cross-protocol hyper body relay")
        .split("fn should_finish_h3_stream_without_trailers")
        .next()
        .expect("bounded relay body");
    assert!(relay.contains("_ = &mut grpc_deadline"));
    assert!(relay.contains("GATEWAY_DEADLINE_EXCEEDED_STATUS_HEADER"));
    assert_eq!(
        relay
            .matches("grpc_deadline_can_send_terminal_status(")
            .count(),
        3,
        "write-bound client expiry plus the authorization and client select arms must all use \
         offered DATA"
    );
    assert!(relay.contains("abort_response_stream(stream)"));
    // `read_deadline` is an `Option<Sleep>`, so its arm goes through the
    // optional-sleep helper rather than taking `&mut` on a bare `Sleep`
    // the way `grpc_deadline` above does.
    assert!(relay.contains("optional_sleep_elapsed(read_deadline.as_mut())"));
    assert!(relay.contains("await_response_write_before_deadline("));
    assert!(relay.contains("await_downstream_write!(stream.send_data"));
}

#[test]
fn h3_cross_protocol_buffered_grpc_writes_and_fin_are_deadline_bounded() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let buffered = source
        .split("Ok(GrpcResponseKind::Buffered(resp)) => {")
        .nth(1)
        .expect("buffered cross-protocol gRPC response arm")
        .split("Ok(GrpcResponseKind::Streaming(streaming)) => {")
        .next()
        .expect("bounded buffered gRPC response arm");
    assert!(buffered.contains("await_response_write_before_deadline("));
    assert!(buffered.contains("await_terminal_response_write_before_deadline("));
    assert!(buffered.contains("stream.send_data(response_body)"));
    assert!(buffered.contains("stream.send_trailers(trailer_map)"));
    assert!(
        buffered.matches("stream.finish()").count() >= 2,
        "both trailer and no-trailer buffered responses must send a deadline-bounded FIN"
    );
}

#[test]
fn h3_native_buffered_response_writes_are_deadline_bounded() {
    let source = include_str!("../../../src/http3/server.rs");
    let writer = source
        .split("// Build and send buffered response")
        .nth(1)
        .expect("native H3 buffered response writer")
        .split("pub(crate) fn h3_plugin_protocol_for_request")
        .next()
        .expect("bounded native H3 buffered response writer");
    assert!(writer.contains("macro_rules! await_buffered_h3_write"));
    assert!(writer.contains("await_buffered_h3_write!(stream.send_response(resp))"));
    assert!(writer.contains("await_buffered_h3_write!(stream.send_data"));
    assert!(writer.contains("await_response_write_before_deadline("));
    assert!(writer.contains("await_terminal_response_write_before_deadline("));
    assert!(writer.contains("await_buffered_h3_write!(stream.finish())"));
    assert!(writer.contains("terminal_authorization_write_at"));
    assert!(writer.contains("H3_POST_DEADLINE_TERMINAL_WRITE_GRACE"));
    assert!(writer.contains("await_buffered_h3_write!(stream.send_trailers(trailers), true)"));
}

#[test]
fn h3_native_buffered_deadline_outcome_is_recorded_before_transaction_logging() {
    let source = include_str!("../../../src/http3/server.rs");
    let writer = source
        .split("// Build and send buffered response")
        .nth(1)
        .expect("native H3 buffered response writer")
        .split("pub(crate) fn h3_plugin_protocol_for_request")
        .next()
        .expect("bounded native H3 buffered response writer");
    let deadline_metadata = writer
        .rfind("insert_grpc_error_metadata(")
        .expect("write deadline must update transaction metadata");
    let summary = writer
        .find("let summary = TransactionSummary {")
        .expect("buffered transaction summary must remain present");
    let log = writer
        .find("log_with_mirror(&plugins, &summary, &ctx)")
        .expect("buffered transaction log call must remain present");
    assert!(deadline_metadata < summary && summary < log);
    assert!(writer[..summary].contains("body_completed = false"));
    assert!(writer[..summary].contains("bytes_received = response_body_bytes"));
    assert!(writer[summary..log].contains("body_completed,"));
    assert!(writer[summary..log].contains("bytes_received,"));
}

#[test]
fn h3_buffered_terminal_write_bias_uses_typed_gateway_provenance() {
    let context = include_str!("../../../src/plugins/mod.rs");
    assert!(context.contains("gateway_deadline_response_selected: bool"));
    assert!(context.contains("fn mark_gateway_deadline_response_selected"));

    let proxy = include_str!("../../../src/proxy/mod.rs");
    let replacement = source_region(
        proxy,
        "pub(crate) fn replace_buffered_grpc_response_with_deadline(",
        "pub(crate) async fn transform_buffered_response_body_with_deadline",
    );
    assert!(replacement.contains("ctx.mark_gateway_deadline_response_selected()"));

    let cross_protocol = include_str!("../../../src/http3/cross_protocol.rs");
    let buffered = source_region(
        cross_protocol,
        "Ok(GrpcResponseKind::Buffered(resp)) => {",
        "Ok(GrpcResponseKind::Streaming(streaming)) => {",
    );
    let writer = buffered
        .split("let response_bound = crate::proxy::auth_lifetime::ComposedAuthBound::compose(")
        .nth(1)
        .expect("buffered cross-protocol writer");
    let header_write = writer
        .find("let header_write =")
        .expect("buffered cross-protocol header write");
    assert!(writer[..header_write].contains("ctx.gateway_deadline_response_selected()"));
    assert!(!writer[..header_write].contains("metadata.get(\"grpc_status\")"));

    let native = include_str!("../../../src/http3/server.rs");
    let native_writer = source_region(
        native,
        "// Build and send buffered response",
        "macro_rules! await_buffered_h3_write",
    );
    assert!(native_writer.contains("ctx.gateway_deadline_response_selected()"));
    assert!(!native_writer.contains("metadata.get(\"grpc_status\")"));
}

#[test]
fn h3_request_plugin_deadlines_mark_and_bound_terminal_rejections() {
    let plugins = include_str!("../../../src/plugins/mod.rs");
    assert!(plugins.contains("enum RequestPluginDeadlineResult"));
    assert!(plugins.contains("Self::DeadlineExceeded =>"));
    assert!(plugins.contains("ctx.mark_gateway_deadline_response_selected()"));

    let proxy = include_str!("../../../src/proxy/mod.rs");
    let authentication = proxy
        .split("pub async fn run_authentication_phase(")
        .nth(1)
        .expect("shared authentication phase must remain present")
        .split("pub async fn handle_proxy_request(")
        .next()
        .expect("shared authentication phase must remain bounded");
    assert!(authentication.contains("await_request_plugin_deadline_with_provenance("));
    assert!(authentication.contains("ctx.mark_gateway_deadline_response_selected()"));

    let server = include_str!("../../../src/http3/server.rs");
    for (start_marker, end_marker, phase) in [
        (
            "// Execute on_request_received hooks",
            "// Materialize query params before authentication.",
            "on_request_received",
        ),
        (
            "// Authorization phase (pre-computed authorize plugin list",
            "let maybe_needs_request_buffering =",
            "authorize",
        ),
        (
            "async fn run_h3_backend_path_plugins_or_send_reject(",
            "async fn run_h3_backend_admission_or_send_reject(",
            "on_backend_path_resolved",
        ),
    ] {
        let start = server
            .find(start_marker)
            .unwrap_or_else(|| panic!("native H3 {phase} phase must remain present"));
        let end = server[start..]
            .find(end_marker)
            .map(|offset| start + offset)
            .unwrap_or_else(|| panic!("native H3 {phase} phase must remain bounded"));
        let phase_source = &server[start..end];
        assert!(
            phase_source.contains("await_request_plugin_deadline_with_provenance("),
            "native H3 {phase} must retain provenance-aware deadline awaits"
        );
        assert!(
            phase_source.contains(".into_plugin_result("),
            "native H3 {phase} must convert deadline outcomes with the live context"
        );
    }
    assert_eq!(
        server
            .matches("await_request_plugin_deadline_with_provenance(")
            .count(),
        3,
        "only native H3 request-plugin phases retain direct deadline awaits in server.rs"
    );

    let before_proxy_helper = proxy
        .split("pub(crate) async fn run_before_proxy_hooks_for_backend_path_policy(")
        .nth(1)
        .expect("shared before_proxy backend-path policy helper must remain present")
        .split("const MAX_SET_COOKIE_NAME_VALUE_BYTES")
        .next()
        .expect("shared before_proxy backend-path policy helper must remain bounded");
    assert!(before_proxy_helper.contains("await_request_plugin_deadline_with_provenance("));
    assert!(before_proxy_helper.contains("plugin.before_proxy(ctx, headers)"));
    assert!(before_proxy_helper.contains(".into_plugin_result(ctx)"));

    let initial_before_proxy_start = server
        .find("// before_proxy hooks — only clone headers if at least one plugin modifies them.")
        .expect("native H3 initial before_proxy block must remain present");
    let initial_before_proxy_end = server[initial_before_proxy_start..]
        .find("// Keep H3 body-plugin applicability aligned with the H1/H2 path:")
        .map(|offset| initial_before_proxy_start + offset)
        .expect("native H3 initial before_proxy block must remain bounded");
    let initial_before_proxy = &server[initial_before_proxy_start..initial_before_proxy_end];

    let initial_clone_before_proxy = initial_before_proxy
        .split("let mut cloned = ctx.headers.clone();")
        .nth(1)
        .expect("native H3 header-clone before_proxy path must remain present")
        .split("owned_proxy_headers = Some(cloned);")
        .next()
        .expect("native H3 header-clone before_proxy path must remain bounded");
    assert!(
        initial_clone_before_proxy.contains("run_before_proxy_hooks_for_backend_path_policy(")
            && initial_clone_before_proxy.contains("BackendPathBeforeProxyPass::Initial"),
        "native H3 header-clone path must delegate before_proxy to the shared helper"
    );

    let initial_take_before_proxy = initial_before_proxy
        .split("let mut tmp_headers = std::mem::take(&mut ctx.headers);")
        .nth(1)
        .expect("native H3 zero-clone before_proxy path must remain present")
        .split("ctx.headers = tmp_headers;")
        .next()
        .expect("native H3 zero-clone before_proxy path must remain bounded");
    assert!(
        initial_take_before_proxy.contains("run_before_proxy_hooks_for_backend_path_policy(")
            && initial_take_before_proxy.contains("BackendPathBeforeProxyPass::Initial"),
        "native H3 zero-clone path must delegate before_proxy to the shared helper"
    );

    let routing_deferred_before_proxy = server
        .split("if has_deferred_routing_header_hooks {")
        .nth(1)
        .expect("native H3 routing-header deferred block must remain present")
        .split("if backend_path_is_policy_bound {")
        .next()
        .expect("native H3 routing-header deferred block must remain bounded");
    assert!(
        routing_deferred_before_proxy.contains("run_before_proxy_hooks_for_backend_path_policy(")
            && routing_deferred_before_proxy
                .contains("BackendPathBeforeProxyPass::RoutingHeaderDeferred"),
        "native H3 routing-header deferred pass must delegate before_proxy to the shared helper"
    );

    let remaining_deferred_before_proxy = server
        .split("if has_deferred_routing_header_hooks {")
        .nth(1)
        .expect("native H3 remaining deferred block must remain present")
        .split("if backend_path_is_policy_bound {")
        .nth(1)
        .expect("native H3 remaining deferred pass must remain present")
        .split("match deferred_result {")
        .next()
        .expect("native H3 remaining deferred pass must remain bounded");
    assert!(
        remaining_deferred_before_proxy.contains("run_before_proxy_hooks_for_backend_path_policy(")
            && remaining_deferred_before_proxy
                .contains("BackendPathBeforeProxyPass::RemainingDeferred"),
        "native H3 remaining deferred pass must delegate before_proxy to the shared helper"
    );
    assert_eq!(
        server
            .matches("run_before_proxy_hooks_for_backend_path_policy(")
            .count(),
        4,
        "native H3 must delegate both initial header paths and each deferred pass"
    );

    // Bound the region at the CLOSING BRACE of the recv-halt wrapper rather than
    // at whatever item happens to follow it. The counted grace-expiry arms below
    // are a property of these two functions alone, so an unrelated writer added
    // after them (the aggregate MCP SSE pump, for one) must not be swept in.
    let writer_start = server
        .find("async fn send_h3_plugin_reject_flavor_aware(")
        .expect("native H3 plugin rejection writer must remain present");
    let recv_halt_start = server[writer_start..]
        .find("async fn send_h3_plugin_reject_flavor_aware_with_recv_halt(")
        .map(|offset| writer_start + offset)
        .expect("native H3 recv-halt rejection writer must remain present");
    let writer_end = server[recv_halt_start..]
        .find("\n}\n")
        .map(|offset| recv_halt_start + offset)
        .expect("native H3 plugin rejection deadline wrapper must remain bounded");
    let writer = &server[writer_start..writer_end];
    assert!(writer.contains("ctx.gateway_deadline_response_selected()"));
    assert!(writer.contains("replace_buffered_h3_response_with_grpc_deadline("));
    // Already-selected gateway deadline rejections use the shared post-deadline
    // grace (not the expired absolute deadline), then halt the full request
    // stream through the vendored transport even after a mid-recv cancel.
    assert!(writer.contains("await_post_deadline_terminal_response_write("));
    assert!(!writer.contains("await_terminal_response_write_before_deadline("));
    assert_eq!(
        writer
            .matches("H3ResponseWriteError::DeadlineExceeded")
            .count(),
        2,
        "terminal-deadline and halt_recv=false cancel branches must both handle grace expiry"
    );
    assert_eq!(
        writer.matches("abort_response_stream(stream)").count(),
        2,
        "each grace-expiry arm must abort the response send half"
    );
    assert_eq!(
        writer.matches("halt_request_body(stream)").count(),
        2,
        "each bounded full-stream branch must halt the request direction after the write settles"
    );

    // The aggregate MCP SSE lease is adopted from the SAME rejection funnel, so
    // it must be taken (and therefore released) exactly once, and adopted only
    // while the gateway-authored event stream is still the final representation.
    assert_eq!(
        writer.matches("ctx.mcp_aggregate_sse.take()").count(),
        1,
        "the SSE listener lease must be taken exactly once on the H3 reject funnel"
    );
    for conjunct in [
        "matches!(flavor, HttpFlavor::Plain)",
        "grpc_web_response_content_type.is_none()",
        "!terminal_gateway_deadline",
        "http_status == StatusCode::OK",
        "body.is_empty()",
        "crate::proxy::response_headers_select_event_stream(headers)",
    ] {
        assert!(
            writer.contains(conjunct),
            "H3 SSE adoption must keep the `{conjunct}` representation guard"
        );
    }
}

/// The native H3 aggregate MCP SSE writer is a long-lived pump rather than a
/// buffered representation, so its framing decision, its composed
/// listener/authorization bound, its fail-closed terminals, and its
/// listener-slot release order are the properties worth freezing.
#[test]
fn h3_aggregate_sse_writer_streams_under_a_hard_listener_bound() {
    let server = include_str!("../../../src/http3/server.rs");
    let start = server
        .find("async fn send_h3_aggregate_sse_response(")
        .expect("native H3 aggregate SSE writer must remain present");
    let end = server[start..]
        .find("\n}\n")
        .map(|offset| start + offset)
        .expect("native H3 aggregate SSE writer must remain bounded");
    let sse_writer = &server[start..end];

    // Streaming framing: no `Content-Length` may be published for bytes that
    // have not been written yet.
    assert!(
        sse_writer.contains("sanitize_client_response_headers_for_wire("),
        "the H3 SSE response must pass the final wire header boundary"
    );
    assert!(
        sse_writer.contains("ClientResponseFraming::Streaming"),
        "the H3 SSE response must be framed as a streaming body"
    );
    assert!(
        !sse_writer.contains("ClientResponseFraming::ExactBody"),
        "an SSE stream has no exact body length to publish"
    );

    // The listener lifetime is composed with the captured authorization plan;
    // the plan is taken once from the request and never recomputed from activity.
    assert!(
        sse_writer.contains("effective_request_auth_deadline("),
        "the H3 SSE writer must capture the accepted request's authorization plan"
    );
    assert!(
        sse_writer.contains("compose_aggregate_sse_bound(body.deadline(), auth_plan)"),
        "the H3 SSE writer must compose the listener lifetime with that captured plan"
    );
    assert!(
        sse_writer.contains("await_offered_authorized_headers_write("),
        "the H3 SSE HEADERS write must race the composed bound"
    );
    assert!(
        sse_writer.contains("await_response_write_before_deadline("),
        "every flow-control-blocked DATA/FIN write must race the composed bound"
    );
    assert!(
        sse_writer.contains("tokio::time::timeout_at(deadline, pump)"),
        "waiting for the next event must also sit inside the composed bound"
    );

    // Authorization before commitment uses the fixed redacted terminal under
    // grace, otherwise resets. After commitment it resets rather than finishing.
    assert!(
        sse_writer.contains("authorization_expired_pre_commitment_response("),
        "pre-commit authorization expiry must use the fixed redacted terminal"
    );
    assert!(
        sse_writer.contains("await_post_deadline_terminal_response_write("),
        "the pre-commit authorization terminal must be written under the bounded grace"
    );
    assert!(
        sse_writer.contains("record_authorization_termination_once("),
        "post-commit authorization expiry must record through the shared once-only latch"
    );
    assert!(
        sse_writer.contains("StreamAuthProtocolFamily::Http"),
        "aggregate SSE is the HTTP family, not an unbounded label"
    );
    assert!(
        sse_writer.contains("latch_authorization_termination("),
        "the bounded class must be latched into request/transaction metadata"
    );
    let auth_abort = sse_writer
        .find("if let Some(termination) = aggregate_sse_bound.expired_authorization()")
        .expect("post-commit authorization attribution");
    let auth_abort_reset = sse_writer[auth_abort..]
        .find("abort_response_stream(stream)")
        .map(|offset| auth_abort + offset)
        .expect("post-commit authorization expiry must reset");
    let listener_grace = sse_writer[auth_abort..]
        .find("await_post_deadline_terminal_response_write(")
        .map(|offset| auth_abort + offset)
        .expect("listener-lifetime expiry must finish under the bounded terminal grace");
    assert!(
        auth_abort_reset < listener_grace,
        "authorization after commitment must reset before the listener-lifetime finish arm"
    );
    let listener_else = sse_writer[auth_abort..]
        .split("} else {")
        .nth(1)
        .expect("listener-lifetime else arm")
        .split("    } else {")
        .next()
        .expect("listener-lifetime else arm bounded");
    assert!(
        listener_else.contains("await_post_deadline_terminal_response_write("),
        "listener-lifetime expiry must bound the clean-FIN attempt"
    );
    assert!(
        listener_else.contains("abort_response_stream(stream)"),
        "listener-lifetime FIN blocked past grace must reset the response stream"
    );
    assert!(
        !listener_else.contains("record_authorization_termination_once("),
        "listener-lifetime expiry must not increment authorization accounting"
    );
    assert!(
        !listener_else.contains("let _ = stream.finish().await"),
        "listener-lifetime expiry must not await finish unbounded"
    );
    assert_eq!(
        sse_writer
            .matches("await_post_deadline_terminal_response_write(")
            .count(),
        2,
        "exactly two bounded-grace writes: the pre-commit authorization terminal, and the \
         single post-pump FIN every pump exit settles at"
    );

    // Dropping the body is what returns the session's single-listener slot, so
    // every exit must release it, and the ordinary path must release it BEFORE
    // the QUIC stream teardown a reconnecting client races.
    assert!(
        sse_writer.matches("drop(body);").count() >= 4,
        "every H3 SSE exit must release the listener slot"
    );
    let release = sse_writer
        .rfind("drop(body);")
        .expect("the pump exit must release the listener slot");
    let finish = sse_writer
        .find("stream.finish()")
        .expect("the H3 SSE writer must finish the response stream");
    assert!(
        release < finish,
        "the listener slot must be released before the QUIC stream teardown"
    );
    assert!(
        sse_writer.contains("halt_request_body(stream)"),
        "every H3 SSE exit must preserve receive-half teardown"
    );

    // Nothing here may collect the stream: a buffered SSE body is unbounded.
    for buffering in ["collect()", "to_bytes(", "Vec::from", "BytesMut"] {
        assert!(
            !sse_writer.contains(buffering),
            "the H3 SSE pump must never buffer the stream (`{buffering}`)"
        );
    }
}

/// An authorization expiry that cancels the aggregate SSE HEADERS write after
/// h3 took the frame resets the stream instead of writing the `401` HEADERS
/// (#5745): h3-quinn would fail that second write with a connection-level
/// error and h3 would close the whole QUIC connection. A bound that elapsed
/// before the write began still gets the `401`.
#[test]
fn h3_aggregate_sse_resets_after_an_offered_protected_head() {
    let server = include_str!("../../../src/http3/server.rs");
    let start = server
        .find("async fn send_h3_aggregate_sse_response(")
        .expect("native H3 aggregate SSE writer");
    let end = server[start..]
        .find("\n}\n")
        .map(|offset| start + offset)
        .expect("bounded aggregate SSE writer");
    let sse_writer = &server[start..end];

    assert!(
        sse_writer.contains("let (headers_write, head_offered) ="),
        "the HEADERS write must report whether it was offered"
    );
    let expired = sse_writer
        .find("H3AuthorizedHeadersWrite::AuthorizationExpired(termination) => {")
        .expect("the authorization-expired arm");
    let arm = &sse_writer[expired..];
    let reset = arm
        .find("if head_offered {")
        .expect("an offered head must be reset");
    let terminal = arm
        .find("authorization_expired_pre_commitment_response(")
        .expect("the pre-commitment 401 terminal");
    assert!(
        reset < terminal,
        "the offered-head reset must come before the 401"
    );
    let reset_arm = &arm[reset..terminal];
    assert!(reset_arm.contains("abort_response_stream(stream);"));
    assert!(reset_arm.contains("return Ok(());"));
    assert!(
        !reset_arm.contains("send_h3_finalized_reject_response_with_recv_halt("),
        "an offered head must never be followed by a second HEADERS"
    );
}

#[test]
fn h1_h2_request_plugin_awaits_and_body_hook_clones_preserve_deadline_provenance() {
    let proxy = include_str!("../../../src/proxy/mod.rs");

    assert!(
        !proxy.contains("await_request_plugin_deadline("),
        "proxy request hooks must retain typed timeout provenance until conversion with the live context"
    );
    // Every final-body compatibility-clone merge goes through the one shared
    // `RequestContext` hand-back, which propagates terminal deadline ownership
    // (issues #7161, #7223);
    // `run_buffered_request_body_hook_round_trip_for_test` executes it.
    assert!(
        proxy
            .matches("ctx.adopt_final_request_body_hook_context(*body_hook_ctx)")
            .count()
            >= 5,
        "every final-body compatibility-clone merge must use the shared hand-back"
    );
    assert!(
        !proxy.contains("ctx.metadata = body_hook_ctx.metadata"),
        "no dispatch path may hand the hook context back field by field"
    );
}

#[test]
fn buffered_http3_backend_upload_honors_client_grpc_deadline() {
    let proxy = include_str!("../../../src/proxy/mod.rs");
    let http3 = proxy
        .split("async fn proxy_to_backend_http3(")
        .nth(1)
        .expect("HTTP/3 backend dispatcher must remain present")
        .split("\nasync fn ")
        .next()
        .expect("HTTP/3 backend dispatcher must remain bounded");
    let buffering = http3
        // Issue #4231 rebound this match to also yield the request-buffer
        // permit, so the anchor is the match on `client_request_body` itself
        // rather than the binding pattern in front of it. Anchoring on the
        // binding made this guard fail closed on a legitimate rebind.
        .split(") = match client_request_body")
        .nth(1)
        .expect("HTTP/3 backend request buffering must remain present")
        .split("// Prepared buffers have already contributed")
        .next()
        .expect("HTTP/3 backend request buffering must remain bounded");
    // Issue #4153 folded the former "unlimited" branch into the bounded one, so
    // there is a single buffering path here instead of two. The invariant is
    // unchanged and is pinned harder than the old pair of counts: EVERY collect
    // in this region has to be an argument of the deadline-aware collector, so a
    // re-added raw `body.collect()` fails here even though it would not move the
    // deadline-aware count on its own.
    let deadline_aware = buffering
        .matches("collect_request_body_under_authorization(")
        .count();
    assert_eq!(
        deadline_aware, 1,
        "HTTP/3 upload buffering must keep exactly one deadline-aware collect site"
    );
    assert_eq!(
        buffering.matches(".collect()").count(),
        0,
        "an HTTP/3 upload buffering collect bypassed the charged collector"
    );
    assert_eq!(
        buffering
            .matches("collect_charged_request_body(gated, collector)")
            .count(),
        deadline_aware,
        "an HTTP/3 upload buffering collect bypassed the charged collector"
    );
    assert!(
        !buffering.contains("collect_request_body_with_deadline("),
        "the post-admission HTTP/3 collect must keep the admitted stream's \
         authorization bound, not only the client deadline"
    );
    // And the surviving branch is never run unbounded: the retained ceiling is
    // fail-closed and the collect is charged by what it retains under it.
    assert!(buffering.contains("buffered_request_body_ceiling("));
    assert!(buffering.contains("ChargedRequestCollector::new(retained_ceiling)"));
    // Each terminal the deadline-aware collect can yield, once per collect site.
    assert_eq!(
        buffering
            .matches("RequestBodyWaitError::DeadlineExceeded")
            .count(),
        deadline_aware
    );
    assert_eq!(
        buffering
            .matches("AuthorizedUploadWaitError::AuthorizationExpired(")
            .count(),
        deadline_aware,
        "the buffering branch must also carry the admitted stream's authorization bound"
    );
    assert_eq!(
        buffering
            .matches("client_grpc_deadline_exceeded_response_for_optional_request(")
            .count(),
        deadline_aware,
        "the buffering branch must preserve native gRPC versus gRPC-Web wire flavor"
    );
}

#[test]
fn native_h3_response_header_deadline_is_not_a_client_disconnect() {
    let source = include_str!("../../../src/http3/server.rs");
    let branch = source
        .split("if let Err(write_error) = response_header_write {")
        .nth(1)
        .expect("native H3 response-header failure branch")
        .split("// Stream the response body with the shared QUIC coalescer")
        .next()
        .expect("bounded response-header failure branch");
    assert!(branch.contains("H3ResponseWriteError::DeadlineExceeded =>"));
    assert!(branch.contains("(true, false)"));
    assert!(branch.contains("H3ResponseWriteError::Write(_) => (false, true)"));
    assert!(branch.contains("response_header_client_disconnected,"));
    assert!(branch.contains("response_header_client_disconnected\n                .then_some"));
}

#[test]
fn h3_send_only_terminal_rejection_write_is_deadline_bounded() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let writer = source
        .split("async fn write_final_grpc_body_reject_send<S>(")
        .nth(1)
        .expect("send-only terminal gRPC rejection writer")
        .split("async fn acquire_cross_protocol_pool_client(")
        .next()
        .expect("bounded send-only terminal gRPC rejection writer");
    assert!(writer.contains("ctx.gateway_deadline_response_selected()"));
    assert!(writer.contains("await_post_deadline_terminal_response_write("));
    assert!(!writer.contains("await_terminal_response_write_before_deadline("));
    assert!(writer.contains("abort_response_stream(stream)"));
    assert!(writer.contains("terminal_deadline_write_aborted_outcome("));
    assert!(
        writer.contains("H3ResponseWriteError::Write(_)"),
        "client-reset post-deadline writes must map to an accounting outcome"
    );
    assert!(
        writer.contains("bytes_sent,\n                true,"),
        "client-reset post-deadline writes must report client_disconnected"
    );
    assert!(writer.contains("bytes_sent,\n                false,"));
    let grace_arm = writer
        .split("H3ResponseWriteError::DeadlineExceeded")
        .nth(1)
        .expect("send-only grace expiry arm");
    assert!(grace_arm.contains("abort_response_stream(stream)"));
    assert!(
        !grace_arm.contains("halt_request_body(stream)"),
        "grace expiry must abort the send half without STOP_SENDING"
    );

    let outcome = source
        .split("fn terminal_deadline_write_aborted_outcome(")
        .nth(1)
        .expect("terminal deadline write outcome")
        .split("async fn write_final_body_reject<S>(")
        .next()
        .expect("bounded terminal deadline write outcome");
    assert!(
        outcome.contains("client_disconnected.then_some(ErrorClass::ClientDisconnect)"),
        "deadline expiry must not be reported as a disconnect-oriented body error"
    );
}

#[test]
fn h3_native_grpc_write_deadlines_remain_client_owned_and_observable() {
    let source = include_str!("../../../src/http3/server.rs");
    let relay = source
        .split("async fn dispatch_grpc_native_h3(")
        .nth(1)
        .expect("native H3 gRPC relay")
        .split("async fn log_h3_grpc_transaction(")
        .next()
        .expect("bounded native H3 gRPC relay");
    assert!(relay.contains("await_downstream_grpc_write!(send_half.send_data"));
    assert!(relay.contains("let mut client_deadline_expired = false"));
    assert!(relay.contains("H3GrpcResponseFinish::DeadlineExceeded"));
    assert!(relay.contains("if client_deadline_expired"));
    assert!(relay.contains("insert_grpc_error_metadata("));
}

#[tokio::test]
async fn stalled_h3_flow_control_write_is_cancelled_by_rpc_deadline() {
    let deadline = tokio::time::Instant::now()
        .checked_add(std::time::Duration::from_millis(10))
        .expect("ten milliseconds after now is representable");
    assert!(
        ferrum_edge::_test_support::stalled_h3_response_write_expires_for_test(deadline).await,
        "a permanently pending QUIC write must not outlive the absolute RPC deadline"
    );
}

#[tokio::test]
async fn ready_h3_terminal_status_can_finish_after_deadline_selection() {
    let deadline = tokio::time::Instant::now()
        .checked_sub(std::time::Duration::from_millis(1))
        .expect("one millisecond before now is representable");
    assert!(
        ferrum_edge::_test_support::ready_h3_terminal_write_wins_expired_deadline_for_test(
            deadline
        )
        .await,
        "an immediately-ready status-4 trailer must retain the clean zero-DATA completion path"
    );
}

#[tokio::test]
async fn ready_h3_post_deadline_terminal_write_completes_within_grace() {
    assert!(
        ferrum_edge::_test_support::ready_h3_post_deadline_terminal_write_completes_for_test()
            .await,
        "an immediately-ready post-deadline rejection write, including the \
         post-authorization 401, must complete within the grace"
    );
}

#[test]
fn native_h3_upload_expiry_terminal_uses_post_deadline_grace() {
    let server = include_str!("../../../src/http3/server.rs");
    let finalizer = server
        .split("async fn finalize_h3_upload_deadline_rejection(")
        .nth(1)
        .expect("native H3 upload deadline finalizer")
        .split("async fn send_h3_plugin_reject_flavor_aware(")
        .next()
        .expect("bounded native H3 upload deadline finalizer");

    assert!(finalizer.contains("send_h3_plugin_reject_flavor_aware_with_recv_halt("));
    assert!(
        finalizer.contains("&reject.headers,\n        false,"),
        "an expired upload must defer STOP_SENDING so the rejection write uses the post-deadline grace"
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_h3_post_deadline_terminal_write_expires_grace() {
    let task = ferrum_edge::_test_support::spawn_stalled_h3_post_deadline_terminal_write_for_test();
    tokio::task::yield_now().await;
    tokio::time::advance(
        ferrum_edge::_test_support::h3_post_deadline_terminal_write_grace_for_test(),
    )
    .await;
    tokio::task::yield_now().await;
    assert!(
        task.await.expect("join"),
        "a flow-control-blocked post-deadline rejection write, including the \
         post-authorization 401, must not outlive the grace"
    );
}

#[test]
fn h3_post_deadline_terminal_write_grace_is_fixed_one_second() {
    assert_eq!(
        ferrum_edge::_test_support::h3_post_deadline_terminal_write_grace_for_test(),
        std::time::Duration::from_secs(1)
    );
    let util = include_str!("../../../src/http3/stream_util.rs");
    assert!(util.contains("H3_POST_DEADLINE_TERMINAL_WRITE_GRACE"));
    assert!(util.contains("await_post_deadline_terminal_response_write"));
}

#[test]
fn cross_protocol_plain_authorization_expired_terminal_uses_post_deadline_grace() {
    let cross = include_str!("../../../src/http3/cross_protocol.rs");
    let dispatch = cross
        .split("async fn dispatch_plain<S>(")
        .nth(1)
        .expect("cross-protocol plain dispatcher")
        .split("async fn dispatch_grpc<S>(")
        .next()
        .expect("bounded cross-protocol plain dispatcher");
    assert_eq!(
        dispatch
            .matches("write_plain_authorization_expired_terminal(")
            .count(),
        10,
        "mesh force-buffer upload, buffered client acquisition, buffered header-wait, \
         mesh retry-delay, two reqwest retry-delays, streaming client acquisition, \
         streaming upload, and both pre-commitment response-header expiry arms \
         must share the bounded 401 writer"
    );
    assert!(
        !dispatch.contains("StatusCode::UNAUTHORIZED"),
        "dispatch_plain must not emit the fixed 401 through the unbounded reject writer"
    );
    assert!(
        !dispatch.contains(r#"{"error":"Unauthorized"}"#),
        "the compiled-in 401 body must live only in the bounded authorization terminal helper"
    );

    let helper = cross
        .split("async fn write_plain_authorization_expired_terminal<S>(")
        .nth(1)
        .expect("bounded plain authorization-expiry terminal writer")
        .split("async fn write_reject_with_headers<S>(")
        .next()
        .expect("bounded plain authorization-expiry terminal writer body");
    assert!(helper.contains("await_post_deadline_terminal_response_write(write)"));
    assert!(
        !helper.contains("await_terminal_response_write_before_deadline("),
        "the already-expired authorization instant must not race the selected 401"
    );
    assert!(
        !helper.contains("await_response_write_before_deadline("),
        "the selected 401 must not reuse the ordinary in-lifetime write bound"
    );
    assert!(helper.contains("StatusCode::UNAUTHORIZED"));
    assert!(helper.contains(r#"{"error":"Unauthorized"}"#));
    assert!(
        helper.contains("write_plain_gateway_reject_with_recv_halt("),
        "plain HTTP must keep the compiled-in 401 rather than a fabricated gRPC status"
    );
    let inner_write = helper
        .split("write_plain_gateway_reject_with_recv_halt(")
        .nth(1)
        .expect("inner send-only 401 writer")
        .split(");")
        .next()
        .expect("bounded inner send-only 401 writer");
    assert!(
        inner_write.contains("false,"),
        "the inner 401 writer must defer STOP_SENDING until the bounded write settles"
    );
    assert_eq!(
        helper.matches("abort_response_stream(stream)").count(),
        2,
        "a blocked or failed post-authorization terminal must reset the response send half"
    );
    assert!(helper.contains("H3ResponseWriteError::Write(_)"));
    assert!(helper.contains("H3ResponseWriteError::DeadlineExceeded"));
    assert!(helper.contains("terminal_deadline_write_aborted_outcome("));
    let write_fail = helper
        .split("H3ResponseWriteError::Write(_)")
        .nth(1)
        .expect("client-reset post-authorization arm")
        .split("H3ResponseWriteError::DeadlineExceeded")
        .next()
        .expect("bounded client-reset post-authorization arm");
    assert!(
        write_fail.contains("true,"),
        "a client-reset post-authorization write must report client_disconnected"
    );
    let grace_expire = helper
        .split("H3ResponseWriteError::DeadlineExceeded")
        .nth(1)
        .expect("grace-expired post-authorization arm");
    assert!(
        grace_expire.contains("false,"),
        "a grace-expired post-authorization write must not claim a client disconnect"
    );
    let grace_write = helper
        .find("await_post_deadline_terminal_response_write(write)")
        .expect("post-authorization 401 must use the shared grace");
    let halt_after_grace = helper
        .find("halt_request_body(stream)")
        .expect("post-authorization 401 must halt the receive half after the bounded write");
    assert!(
        grace_write < halt_after_grace,
        "STOP_SENDING must follow the bounded 401 write, not precede response settlement"
    );
    assert_eq!(
        helper.matches("halt_request_body(stream)").count(),
        1,
        "the receive half must halt exactly once after the bounded write settles"
    );
    assert!(
        !helper[..halt_after_grace].contains("halt_request_body(stream)"),
        "halt_request_body must not run until await_post_deadline_terminal_response_write returns"
    );

    let ordinary = cross
        .split("async fn write_plain_gateway_error<S>(")
        .nth(1)
        .expect("ordinary plain gateway error writer")
        .split("async fn write_plain_gateway_reject<S>(")
        .next()
        .expect("bounded ordinary plain gateway error writer");
    assert!(
        !ordinary.contains("await_post_deadline_terminal_response_write("),
        "ordinary non-authorization rejects must keep the unbounded writer"
    );
}

#[test]
fn h3_native_and_cross_protocol_cancel_writers_use_post_deadline_grace() {
    let server = include_str!("../../../src/http3/server.rs");
    let error_writer = source_region(
        server,
        "async fn send_h3_error_flavor_aware_with_policy_and_recv_halt(",
        "async fn send_h3_reject_flavor_aware(",
    );
    assert!(error_writer.contains("if !halt_recv"));
    assert!(error_writer.contains("await_post_deadline_terminal_response_write("));
    assert!(error_writer.contains("abort_response_stream(stream)"));
    assert_eq!(
        error_writer.matches("halt_request_body(stream)").count(),
        1,
        "the halt_recv=false branch must halt the request direction after the bounded write settles"
    );
    let grace_start = error_writer
        .find("if !halt_recv {")
        .expect("native H3 error writer halt_recv=false branch");
    let grace_arm = &error_writer[grace_start..];
    let grace_write = grace_arm
        .find("await_post_deadline_terminal_response_write(")
        .expect("native H3 error writer must use post-deadline grace");
    let halt_after_grace = grace_arm
        .find("halt_request_body(stream)")
        .expect("native H3 error writer must halt after grace settles");
    assert!(
        grace_write < halt_after_grace,
        "STOP_SENDING must follow the bounded terminal write, not precede response settlement"
    );
    assert!(
        !grace_arm[..halt_after_grace].contains("halt_request_body(stream)"),
        "halt_request_body must not run until await_post_deadline_terminal_response_write returns"
    );

    let cross = include_str!("../../../src/http3/cross_protocol.rs");
    let final_reject = source_region(
        cross,
        "async fn write_final_body_reject<S>(",
        "fn normalize_h3_grpc_reject(",
    );
    assert_eq!(
        final_reject
            .matches("await_post_deadline_terminal_response_write(")
            .count(),
        3,
        "gRPC-Web, native gRPC, and plain terminal-deadline branches must share the grace helper"
    );
    assert_eq!(
        final_reject
            .matches("abort_response_stream(stream)")
            .count(),
        6,
        "each terminal-deadline branch must abort on both write failure and grace expiry"
    );
    let dispatch = source_region(cross, "async fn dispatch_grpc<S>(", "\n}\n");
    let dispatch = source_region(
        dispatch,
        "let body = if let Some(buffered) = prebuffered_body",
        "let bytes_sent = if body_was_prebuffered",
    );
    let timed_out = source_region(
        dispatch,
        "Err(super::server::H3RequestBodyReadError::TimedOut) => {",
        "H3RequestBodyReadError::DeadlineExceeded(Some(termination))) => {",
    );
    assert!(timed_out.contains("await_post_deadline_terminal_response_write("));
    assert!(timed_out.contains("abort_response_stream(stream)"));
    assert_eq!(
        timed_out.matches("halt_request_body(stream)").count(),
        1,
        "timed-out bridge arm must halt the request direction after the bounded write settles"
    );
    let grace_write = timed_out
        .find("await_post_deadline_terminal_response_write(")
        .expect("timed-out bridge arm must use post-deadline grace");
    let halt_after_grace = timed_out
        .find("halt_request_body(stream)")
        .expect("timed-out bridge arm must halt after grace settles");
    assert!(
        grace_write < halt_after_grace,
        "cross-protocol timed-out STOP_SENDING must follow the bounded terminal write"
    );
    assert!(
        !timed_out[..halt_after_grace].contains("halt_request_body(stream)"),
        "halt_request_body must not run until await_post_deadline_terminal_response_write returns"
    );
}

#[test]
fn h3_grpc_deadline_terminal_status_depends_on_client_visible_data() {
    assert!(
        ferrum_edge::_test_support::grpc_deadline_can_send_terminal_status_for_test(0),
        "clean trailers are legal only while no DATA has been offered to the H3 send half"
    );
    assert!(
        !ferrum_edge::_test_support::grpc_deadline_can_send_terminal_status_for_test(1),
        "once any DATA is offered the stream must reset instead of hiding a partial message"
    );

    let native = include_str!("../../../src/http3/server.rs");
    let native = native
        .split("async fn dispatch_grpc_native_h3(")
        .nth(1)
        .expect("native H3 gRPC relay")
        .split("async fn log_h3_grpc_transaction(")
        .next()
        .expect("bounded native H3 gRPC relay");
    let native_loop = native
        .split("'outer: loop")
        .nth(1)
        .expect("native response loop");
    let native_select = native_loop
        .split("tokio::select! {")
        .nth(1)
        .expect("native response select");
    let native_deadline = native_select
        .find("_ = &mut grpc_deadline_sleep")
        .expect("native response deadline arm");
    let native_data = native_select
        .find("backend_recv.recv_data()")
        .expect("native response DATA arm");
    assert!(native_select[..native_deadline].contains("biased;"));
    assert!(
        native_deadline < native_data,
        "simultaneously-ready native DATA must lose to the absolute deadline"
    );
    assert!(native.contains("await_downstream_grpc_write!"));
    assert!(native.contains("grpc_deadline_can_send_terminal_status("));

    let bridge = include_str!("../../../src/http3/cross_protocol.rs");
    let bridge = bridge
        .split("async fn stream_hyper_incoming<S>(")
        .nth(1)
        .expect("H3-to-H2 gRPC response relay")
        .split("fn should_finish_h3_stream_without_trailers(")
        .next()
        .expect("bounded H3-to-H2 gRPC response relay");
    assert!(bridge.contains("await_downstream_write!"));
    assert!(bridge.contains("grpc_deadline_can_send_terminal_status("));
    assert!(bridge.contains("trailers = Some(deadline_trailers);"));
    assert!(bridge.contains("abort_response_stream(stream);"));
}

#[test]
fn h3_grpc_relays_charge_offered_data_before_awaiting_send_data() {
    fn assert_offer_is_charged_before_await(relay: &str, macro_name: &str) {
        let macro_body = relay
            .split(&format!("macro_rules! {macro_name}"))
            .nth(1)
            .unwrap_or_else(|| panic!("{macro_name} must remain the downstream-write seam"))
            .split("'outer: loop")
            .next()
            .unwrap_or_else(|| panic!("{macro_name} must be declared before the relay loop"));
        let offer = macro_body
            .find("bytes_offered = bytes_offered.saturating_add")
            .unwrap_or_else(|| {
                panic!("{macro_name} must charge offered DATA when send_data is polled")
            });
        let raced = macro_body.find("let write = async").unwrap_or_else(|| {
            panic!("{macro_name} must race a polled wrapper so unpolled writes stay pre-DATA")
        });
        assert!(
            raced < offer,
            "{macro_name} must charge offered DATA inside the raced write future, not before it \
             is polled"
        );
        let write_await = macro_body[offer..]
            .find(".await")
            .map(|at| offer + at)
            .unwrap_or_else(|| panic!("{macro_name} must still await the H3 send_data"));
        assert!(
            offer < write_await,
            "{macro_name} must charge offered DATA before h3 queues the frame and poll_ready parks"
        );
        let after_helper = macro_body
            .split("grpc_deadline_can_send_terminal_status(")
            .nth(1)
            .unwrap_or_else(|| {
                panic!("{macro_name} client-deadline branch must keep the message-safe rule")
            });
        assert!(
            after_helper.trim_start().starts_with("bytes_offered"),
            "{macro_name} client-deadline branch must use offered DATA after a cancelled write"
        );
    }

    let native = include_str!("../../../src/http3/server.rs");
    let native = native
        .split("async fn dispatch_grpc_native_h3(")
        .nth(1)
        .expect("native H3 gRPC relay")
        .split("async fn log_h3_grpc_transaction(")
        .next()
        .expect("bounded native H3 gRPC relay");
    assert_offer_is_charged_before_await(native, "await_downstream_grpc_write");

    let bridge = include_str!("../../../src/http3/cross_protocol.rs");
    let bridge = bridge
        .split("async fn stream_hyper_incoming<S>(")
        .nth(1)
        .expect("H3-to-H2 gRPC response relay")
        .split("fn should_finish_h3_stream_without_trailers(")
        .next()
        .expect("bounded H3-to-H2 gRPC response relay");
    assert_offer_is_charged_before_await(bridge, "await_downstream_write");
}

#[test]
fn streaming_h3_grpc_web_dispatch_is_bounded_before_response_headers() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let dispatch = source
        .split("async fn dispatch_plain<S>(")
        .nth(1)
        .expect("cross-protocol plain dispatcher")
        .split("async fn dispatch_grpc<S>(")
        .next()
        .expect("bounded cross-protocol plain dispatcher");
    // The streaming upload/backend-response race runs under the COMPOSED bound
    // `plain_write_bound` — the client's optional gRPC-Web deadline together
    // with the admitted credential's authorization lifetime (issue #3815) — so
    // a plain HTTP client with no RPC deadline is bounded too.
    let bridge = dispatch
        .split("let send_result = if upload_bound_elapsed {")
        .nth(1)
        .expect("streaming upload/backend response race");
    // An ALREADY-elapsed composed bound must not poll the race at all: the
    // backend send and the frontend reader are both dropped, and the owner is
    // read from the captured composition rather than from a second clock read.
    // The elapsed check sits with the refusal it decides, with no await in
    // between (issue #5875).
    let elapsed_check = dispatch
        .split("let upload_bound_elapsed = plain_write_bound")
        .nth(1)
        .expect("the already-elapsed check of the composed bound")
        .split("let send_result = if upload_bound_elapsed {")
        .next()
        .expect("bounded already-elapsed check");
    assert!(
        elapsed_check.contains("tokio::time::Instant::now() >= at"),
        "an already-elapsed composed bound must refuse before polling the race"
    );
    assert!(
        !elapsed_check.contains(".await"),
        "no await may separate the already-elapsed check from its refusal"
    );
    let refusal = bridge
        .split("} else {")
        .next()
        .expect("bounded already-elapsed refusal arm");
    assert!(
        refusal.contains("plain_write_bound.expired_authorization()"),
        "the refusal must attribute from the captured composition"
    );
    // A refused upload was never handed to the backend, so the attempt record
    // is gated on the refusal's own check, not on the earlier sample that
    // decided whether to begin the attempt's span.
    let record_gate = bridge
        .split("if !upload_bound_elapsed {")
        .nth(1)
        .expect("the attempt record must be gated on the refusal")
        .split('}')
        .next()
        .expect("bounded attempt record gate");
    // The record also carries the client-upload stall judged at the header
    // bound, so that expiry is recorded with the class its `408` reports.
    assert!(
        record_gate.contains("attempt_end.record_after_header_bound(")
            && record_gate.contains(
                "client_upload_stalled_at_header_expiry && !backend_write_watermark_expired,"
            ),
        "a refused upload must record no attempt"
    );
    let deadline = bridge
        .find("_ = &mut upload_deadline, if upload_deadline_active =>")
        .expect("composed authorization/deadline arm");
    let response = bridge
        .find("result = &mut send_future")
        .expect("backend response-header arm");
    assert!(bridge[..deadline].contains("biased;"));
    assert!(
        deadline < response,
        "a simultaneous backend response must not outlive the composed bound"
    );
    assert!(
        bridge[deadline..response].contains("plain_write_bound.expired_authorization()"),
        "the winning owner must be captured before the race breaks"
    );
    assert!(bridge[deadline..response].contains("drop(pending_slot.take());"));
    assert!(bridge[deadline..response].contains("break None;"));
    assert!(bridge.contains("halt_request_body(stream);"));
    // No response header was committed, so an authorization expiry takes the
    // fixed `401` pre-commitment terminal while the client's own gRPC-Web
    // deadline keeps its own.
    assert!(bridge.contains("write_plain_authorization_expired_terminal("));
    assert!(bridge.contains("record_plain_grpc_web_client_deadline("));
    assert!(bridge.contains("write_plain_grpc_web_client_deadline("));
}

#[test]
fn deadline_bound_h3_grpc_web_pass_through_bypasses_native_backend_h3() {
    let source = include_str!("../../../src/http3/server.rs");
    let dispatch = source
        .split("let deadline_bound_grpc_web_pass_through =")
        .nth(1)
        .expect("deadline-bound gRPC-Web pass-through classifier")
        .split("let backend_url =")
        .next()
        .expect("native H3 selection block");
    assert!(dispatch.contains("ctx.grpc_deadline_at().is_some()"));
    assert!(dispatch.contains("let use_native_h3_pool ="));
    assert!(dispatch.contains("&& !deadline_bound_grpc_web_pass_through"));

    let bridge = source
        .split("let native_h3_direct_dispatch = use_native_h3_pool || use_native_h3_grpc;")
        .nth(1)
        .expect("native H3 direct-dispatch gate");
    assert!(bridge.contains("if !use_native_h3_pool"));
}

#[test]
fn h3_plain_grpc_web_client_acquisition_is_deadline_bounded() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let dispatch = source
        .split("async fn dispatch_plain<S>(")
        .nth(1)
        .expect("cross-protocol plain dispatcher")
        .split("async fn dispatch_grpc<S>(")
        .next()
        .expect("bounded cross-protocol plain dispatcher");
    assert_eq!(
        dispatch.matches("get_cross_protocol_client(").count(),
        2,
        "both buffered and streaming client acquisitions must remain explicit"
    );
    assert_eq!(
        dispatch
            .matches("let client_result = match crate::plugins::await_deadline_first(")
            .count(),
        2,
        "both client acquisitions must use the composed expiry-first bound"
    );
    // Client acquisition is a gateway-local phase, so it waits under
    // `plain_local_bound`: the authorization plan composed with the earliest of
    // the client RPC deadline and the route rule's total deadline (#5646).
    let dispatch_compact: String = dispatch.chars().filter(|c| !c.is_whitespace()).collect();
    let acquisition_wait =
        "letclient_result=matchcrate::plugins::await_deadline_first(plain_local_bound.deadline(),";
    assert_eq!(
        dispatch_compact.matches(acquisition_wait).count(),
        2,
        "client acquisition must wait under the captured composed bound, not the client deadline alone"
    );
    assert!(dispatch.contains("drop(pending_slot);"));
    assert!(dispatch.contains("halt_request_body(stream);"));
    assert!(dispatch.contains("record_plain_grpc_web_client_deadline("));
    assert!(dispatch.contains("write_plain_grpc_web_client_deadline("));
    assert!(
        dispatch.contains("write_plain_authorization_expired_terminal("),
        "an authorization-owned acquisition expiry must stay on the fixed 401, not the client-deadline writer"
    );
}

#[test]
fn h3_buffered_upload_deadlines_run_rejection_cleanup_and_logging() {
    let source = include_str!("../../../src/http3/server.rs");
    let helper = source
        .split("async fn finalize_h3_upload_deadline_rejection(")
        .nth(1)
        .expect("shared H3 upload-deadline finalizer")
        .split("async fn send_h3_plugin_reject_flavor_aware(")
        .next()
        .expect("bounded H3 upload-deadline finalizer");
    assert!(helper.contains("apply_reject_after_proxy_and_synthetic_body_hooks("));
    assert!(helper.contains("run_h3_reject_response_committed_hooks("));
    assert!(helper.contains("log_rejected_request_with_path("));
    assert!(helper.contains("send_h3_plugin_reject_flavor_aware_with_recv_halt("));
    // Upload-deadline rejection is already selected; the terminal write must use
    // the shared post-deadline grace (via the plugin reject writer) rather than
    // re-racing the expired absolute deadline.
    assert!(!helper.contains("await_terminal_response_write_before_deadline("));
    assert!(!helper.contains("await_post_deadline_terminal_response_write("));
    assert_eq!(
        helper
            .matches("apply_reject_after_proxy_and_synthetic_body_hooks(")
            .count(),
        1
    );
    assert_eq!(
        helper
            .matches("run_h3_reject_response_committed_hooks(")
            .count(),
        1
    );
    assert_eq!(helper.matches("log_rejected_request_with_path(").count(), 1);
    assert_eq!(helper.matches("record_request(state,").count(), 1);
    assert_eq!(
        helper
            .matches("send_h3_plugin_reject_flavor_aware_with_recv_halt(")
            .count(),
        1
    );
    let decorate = helper
        .find("apply_reject_after_proxy_and_synthetic_body_hooks(")
        .expect("upload deadline decorators");
    let commit = helper
        .find("run_h3_reject_response_committed_hooks(")
        .expect("upload deadline commit");
    let log = helper
        .find("log_rejected_request_with_path(")
        .expect("upload deadline log");
    let metric = helper
        .find("record_request(state,")
        .expect("upload deadline metric");
    let send = helper
        .find("send_h3_plugin_reject_flavor_aware_with_recv_halt(")
        .expect("upload deadline send");
    assert!(decorate < commit && commit < log && log < metric && metric < send);
    for phase in [
        "grpc_deadline_upload_before_authenticate",
        "grpc_deadline_upload_before_authorize",
        "grpc_deadline_upload_before_before_proxy",
        "grpc_deadline_terminal_h3_upload",
        "grpc_deadline_upload_before_dispatch",
        "grpc_deadline_upload_before_cross_protocol_dispatch",
        "grpc_deadline_buffered_h3_upload",
    ] {
        assert!(
            source.contains(phase),
            "missing finalized H3 upload deadline phase {phase}"
        );
    }
    assert_eq!(
        source
            .matches("finalize_h3_upload_deadline_rejection(")
            .count(),
        9,
        "the helper definition plus all seven native H3 buffered upload exits and the bounded native-gRPC prefix peek must remain finalized"
    );
}

#[test]
fn h3_deadline_preflight_runs_committed_hooks_exactly_once() {
    let source = include_str!("../../../src/http3/server.rs");
    let preflight = source
        .find("// Resolve the effective gRPC policy before any plugin/body await.")
        .expect("H3 gRPC deadline preflight must remain present");
    let preflight = &source[preflight..];
    let preflight_end = preflight
        .find("// Pre-computed capability bitset")
        .expect("H3 gRPC deadline preflight must remain bounded");
    let preflight = &preflight[..preflight_end];

    let reject_hooks = preflight
        .find("apply_reject_after_proxy_and_synthetic_body_hooks(")
        .expect("H3 preflight reject body hooks must remain present");
    let reject_hooks = &preflight[reject_hooks..];
    let reject_hooks_end = reject_hooks
        .find(")\n            .await;")
        .expect("H3 preflight reject body hooks must remain bounded");
    assert!(
        reject_hooks[..reject_hooks_end]
            .trim_end()
            .ends_with("false,"),
        "generic reject finalization must not invoke committed hooks before the bounded helper"
    );
    assert!(preflight.contains("run_h3_deadline_bounded_reject_committed_hooks("));
    assert!(
        preflight.contains("run_h3_reject_response_committed_hooks("),
        "the impossible normalization fallback must retain the same committed-hook contract"
    );
    assert!(preflight.contains("send_h3_finalized_reject_response("));
}

#[test]
fn preacquired_admission_has_exactly_once_outcome_and_release_ownership() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use ferrum_edge::_test_support::PreacquiredBackendAdmissionForTest;
    use ferrum_edge::plugins::{
        BackendAdmissionOutcome, BackendAdmissionPermit, BackendAdmissionPermitSet,
    };
    use ferrum_edge::retry::ErrorClass;

    #[derive(Default)]
    struct PermitState {
        outcomes: AtomicUsize,
        drops: AtomicUsize,
    }

    struct CountingPermit {
        state: Arc<PermitState>,
    }

    impl BackendAdmissionPermit for CountingPermit {
        fn record_backend_outcome(&self, _outcome: BackendAdmissionOutcome) {
            self.state.outcomes.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Drop for CountingPermit {
        fn drop(&mut self) {
            self.state.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn owner() -> (PreacquiredBackendAdmissionForTest, Arc<PermitState>) {
        let state = Arc::new(PermitState::default());
        let permit: Arc<dyn BackendAdmissionPermit> = Arc::new(CountingPermit {
            state: Arc::clone(&state),
        });
        let permits = BackendAdmissionPermitSet::new(vec![permit])
            .expect("the counting permit set must be non-empty");
        (
            PreacquiredBackendAdmissionForTest::acquired(Some(permits)),
            state,
        )
    }

    for outcome in [
        BackendAdmissionOutcome {
            response_status: 200,
            connection_error: false,
            error_class: None,
            backend_elapsed: Duration::from_millis(5),
        },
        BackendAdmissionOutcome {
            response_status: 502,
            connection_error: true,
            error_class: Some(ErrorClass::ConnectionRefused),
            backend_elapsed: Duration::from_millis(5),
        },
    ] {
        let (mut owner, state) = owner();
        let permits = owner
            .take_if_acquired()
            .expect("preacquired admission must be consumable once")
            .expect("the preacquired permit set must be preserved");
        assert!(
            owner.take_if_acquired().is_none(),
            "a consumed admission owner must not yield a second acquisition"
        );
        permits.record_backend_outcome(outcome);
        drop(permits);
        drop(owner);
        assert_eq!(state.outcomes.load(Ordering::Relaxed), 1);
        assert_eq!(state.drops.load(Ordering::Relaxed), 1);
    }

    let (owner_before_reject, rejected_state) = owner();
    drop(owner_before_reject);
    assert_eq!(rejected_state.outcomes.load(Ordering::Relaxed), 0);
    assert_eq!(rejected_state.drops.load(Ordering::Relaxed), 1);

    let (mut owner_before_cancel, cancelled_state) = owner();
    let permits = owner_before_cancel
        .take_if_acquired()
        .expect("cancelled dispatch must first take ownership")
        .expect("cancelled dispatch must retain the permit set");
    drop(permits);
    drop(owner_before_cancel);
    assert_eq!(cancelled_state.outcomes.load(Ordering::Relaxed), 0);
    assert_eq!(cancelled_state.drops.load(Ordering::Relaxed), 1);

    let mut permitless = PreacquiredBackendAdmissionForTest::acquired(None);
    assert!(matches!(permitless.take_if_acquired(), Some(None)));
    assert!(permitless.take_if_acquired().is_none());
}

#[test]
fn h3_header_limits_precede_grpc_web_response_negotiation() {
    let src = include_str!("../../../src/http3/server.rs");
    let detected = src
        .find(
            "let detected_http_flavor = crate::proxy::backend_dispatch::detect_http_flavor(&req);",
        )
        .expect("H3 handler must classify base request flavor");
    let header_limits = src[detected..]
        .find("// Enforce configured HTTP/3 header limits before deriving any gRPC-Web")
        .map(|offset| detected + offset)
        .expect("H3 handler must validate header limits before gRPC-Web negotiation");
    let grpc_web_negotiation = src[detected..]
        .find("let grpc_web_response_content_type_owned =")
        .map(|offset| detected + offset)
        .expect("H3 handler must retain gRPC-Web response content-type negotiation");
    let context_build = src[detected..]
        .find("let mut ctx = RequestContext::new")
        .map(|offset| detected + offset)
        .expect("H3 handler must retain request context construction");
    let header_limit_block = &src[header_limits..grpc_web_negotiation];

    assert!(
        header_limits < grpc_web_negotiation,
        "H3 must reject oversized headers before parsing attacker-controlled gRPC-Web suffixes"
    );
    assert!(
        grpc_web_negotiation < context_build,
        "valid gRPC-Web requests must still retain negotiated response content type on the request context"
    );
    assert!(header_limit_block.contains("state.max_single_header_size_bytes"));
    assert!(header_limit_block.contains("state.max_header_size_bytes"));
    assert!(header_limit_block.contains("state.max_header_count"));
    assert!(
        !header_limit_block.contains("grpc_web_response_content_type"),
        "header-limit rejection must not depend on pre-validation gRPC-Web response negotiation"
    );
}

#[test]
fn h3_streaming_grpc_web_preserves_native_statuses_and_metadata() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let handler = source
        .split("async fn handle_h3_grpc_streaming_response")
        .nth(1)
        .expect("H3 cross-protocol streaming gRPC response handler")
        .split("/// Resolve the gRPC dispatch transport")
        .next()
        .expect("bounded streaming handler body");

    let translation_gate = handler
        .find("response_body_rewrite_allowed(streaming.status)")
        .expect("H3 gRPC-Web streaming adapter must honor preserved statuses");
    let terminal_take = handler
        .find("take_streaming_initial_terminal_metadata(")
        .expect("H3 streaming terminal metadata extraction");
    assert!(
        translation_gate < terminal_take,
        "preserved statuses must bypass H3 body and terminal translation"
    );

    let metadata_refresh = handler
        .find("refresh_grpc_status_metadata(")
        .expect("H3 client-visible gRPC status refresh");
    assert!(
        metadata_refresh < terminal_take,
        "Trailers-Only status must be recorded before translation removes it from headers"
    );
    assert!(handler.contains("grpc_web_translation_mode"));
    assert!(!handler.contains("grpc_web_text_mode"));
}

#[test]
fn h3_buffered_retry_recomputes_native_h3_on_target_rotation() {
    let src = include_str!("../../../src/http3/server.rs");
    let retry = src
        .split("// ===== BUFFERED RESPONSE PATH =====")
        .nth(1)
        .expect("buffered H3 response path")
        .split("// Record outcome against the final target")
        .next()
        .expect("bounded buffered retry loop");
    assert!(
        retry.contains("let mut current_dispatch_h3 = true;"),
        "H3 buffered retry must lock native-H3 for the first already-selected target"
    );
    assert!(
        retry.contains("if target_changed {")
            && retry.contains("current_dispatch_h3 = crate::proxy::supports_native_http3_backend("),
        "H3 buffered retry must recompute native-H3 eligibility when the concrete target changes"
    );
    // The rotated attempt dispatches natively only while `current_dispatch_h3`
    // holds; its `else` arm is the Unknown/Unsupported bridge, which must use
    // the buffered reqwest path and convert its response for the H3 frontend.
    let native_arm = retry
        .find("} else if current_dispatch_h3 {")
        .expect("rotated attempts must branch on native-H3 eligibility");
    let bridge_arm = retry[native_arm..]
        .split_once("} else {")
        .expect("Unknown/Unsupported rotated targets must have a bridge arm")
        .1;
    let bridge_arm = bridge_arm
        .split("result = match attempt_result {")
        .next()
        .expect("bounded Unknown/Unsupported bridge arm");
    assert!(
        bridge_arm.contains("crate::proxy::proxy_to_backend_retry(")
            && bridge_arm.contains(".map(h3_buffered_result_from_backend_response)")
            && !bridge_arm.contains("proxy_to_backend_h3("),
        "Unknown/Unsupported rotated targets must bridge via the buffered cross-protocol path"
    );
    assert!(
        src.contains("fn h3_buffered_result_from_backend_response("),
        "bridge conversion helper must exist"
    );
}

#[test]
fn plain_h3_streaming_body_and_trailer_faults_downgrade_capability() {
    let src = include_str!("../../../src/http3/server.rs");
    // Inline native-H3 streaming body fault (handle_h3_request).
    let inline_body = src
        .split("Error reading backend h3 response during streaming: {}")
        .nth(1)
        .expect("inline streaming body fault log")
        .split("break 'outer;")
        .next()
        .expect("bounded inline body fault arm");
    assert!(
        inline_body.contains("is_h3_transport_error_class(class)")
            && inline_body.contains("mark_h3_unsupported("),
        "plain inline streaming body transport faults must downgrade H3 capability"
    );
    assert!(
        inline_body.contains("!crate::http3::client::is_h3_graceful_close(&e)"),
        "an H3_NO_ERROR / GOAWAY teardown must never downgrade H3 capability"
    );

    // Inline trailer-finish Backend arm.
    let inline_trailer = src
        .split("Error reading backend h3 response trailers during streaming: {}")
        .nth(1)
        .expect("inline streaming trailer fault log")
        .split("H3TrailerFinishError::BackendTimeout")
        .next()
        .expect("bounded inline trailer fault arm");
    assert!(
        inline_trailer.contains("is_h3_transport_error_class(class)")
            && inline_trailer.contains("mark_h3_unsupported("),
        "plain inline streaming trailer transport faults must downgrade H3 capability"
    );
    assert!(
        inline_trailer.contains("!crate::http3::client::is_h3_graceful_close(&err)"),
        "a graceful trailer-boundary teardown must never downgrade H3 capability"
    );

    // Refined streaming body fault.
    let refined_body = src
        .split("Error reading backend h3 response during refined streaming: {}")
        .nth(1)
        .expect("refined streaming body fault log")
        .split("break 'outer;")
        .next()
        .expect("bounded refined body fault arm");
    assert!(
        refined_body.contains("is_h3_transport_error_class(class)")
            && refined_body.contains("mark_h3_unsupported("),
        "refined streaming body transport faults must downgrade H3 capability"
    );
    assert!(
        refined_body.contains("!crate::http3::client::is_h3_graceful_close(&error)"),
        "refined streaming must exclude graceful close from the downgrade signal"
    );

    // The buffered-request streaming path keeps no relay copy of its own
    // (issue #7190): it hands the committed response to the shared relay whose
    // body and trailer downgrades are pinned above, and downgrades only its own
    // pre-header dispatch failure.
    let buffered_req = src
        .split("async fn proxy_to_backend_h3_streaming(")
        .nth(1)
        .expect("buffered-request streaming function")
        .split("Outcome of a buffered HTTP/3 backend request.")
        .next()
        .expect("bounded buffered-request streaming body");
    assert!(
        buffered_req.contains("stream_h3_open_response_to_client("),
        "buffered-request streaming must relay through the shared committed-response relay"
    );
    assert!(
        !buffered_req.contains("recv_data()") && !buffered_req.contains("recv_trailers"),
        "buffered-request streaming must not keep its own body or trailer relay"
    );
    assert_eq!(
        buffered_req
            .matches("mark_h3_unsupported(proxy, upstream_target)")
            .count(),
        1,
        "only the pre-header dispatch failure downgrades in the buffered-request path"
    );
}

#[test]
fn buffered_h3_trailers_reconcile_with_response_policy_not_chain_emptiness() {
    let src = include_str!("../../../src/http3/server.rs");

    // The witness must be captured BEFORE the first response-header phase,
    // otherwise the "did the chain change this field?" comparison is against a
    // map the chain already rewrote and every mutation reads as a no-op.
    let buffered_response_region = src
        .split("        // buffered native-H3 path. Unlike the streamed paths")
        .nth(1)
        .expect("buffered native-H3 response region")
        .split("// Build and send buffered response")
        .next()
        .expect("bounded buffered native-H3 response region");
    let (before_capture, after_capture) = buffered_response_region
        .split_once("        // after_proxy hooks")
        .expect("buffered after_proxy phase");
    let capture = after_capture
        .split("// Sticky session cookie injection.")
        .next()
        .expect("bounded after_proxy trailer region");
    assert!(
        before_capture.contains("ResponseTrailerPolicyWitness::capture(")
            && before_capture.contains("ResponseTrailerPolicyWitness::Unproven"),
        "buffered H3 must witness the backend's pre-policy header values before after_proxy runs"
    );
    assert!(
        !capture.contains("if !plugins.is_empty()"),
        "buffered H3 must not wipe trailers merely because the plugin chain is nonempty"
    );

    let gate = src
        .split("        let mut response_body_rejected = false;")
        .nth(1)
        .expect("buffered response body phases")
        .split("// on_response_body hooks")
        .next()
        .expect("bounded trailer gate");
    assert!(
        gate.contains("crate::proxy::response_body_plugins_process_body(&plugins, &ctx)")
            && gate.contains("response_trailers = None;"),
        "buffered H3 must drop trailers exactly when a response-body plugin phase \
         processes this response"
    );
    assert!(
        !gate.contains("if !plugins.is_empty()"),
        "buffered H3 must not wipe trailers merely because the plugin chain is nonempty"
    );

    // Reconciliation runs after the LAST header phase and before the response
    // is built, so sticky-cookie injection and committed hooks are covered too.
    let reconcile = src
        .split("        // Final protocol-aware strip after after_proxy / committed hooks")
        .nth(1)
        .expect("buffered final response-header sanitizer")
        .split("// Build and send buffered response")
        .next()
        .expect("bounded reconciliation region");
    assert!(
        reconcile.contains("reconcile_backend_trailers_with_response_policy(")
            && reconcile.contains("plugin_cache_view.response_trailer_policy_names()")
            && reconcile.contains("plugin_cache_view.response_trailer_policy_prefixes()")
            && reconcile.contains("response_trailer_governance.unbounded"),
        "buffered H3 must reconcile surviving trailers against the precomputed \
         response-header policy names/prefixes and the same request-resolved \
         fail-closed unbounded arm the streaming relays received"
    );

    // Hop-by-hop trailer names are stripped BEFORE the reconciliation, matching
    // `finish_h3_response_with_backend_trailers`. Either order drops the same
    // fields from the wire, but reconciling first counts them as policy-governed
    // removals and inflates the `removed` telemetry.
    let strip_at = reconcile
        .find("strip_response_hop_by_hop_trailers(trailers);")
        .expect("buffered H3 hop-by-hop trailer strip");
    let reconcile_at = reconcile
        .find("reconcile_backend_trailers_with_response_policy(")
        .expect("buffered H3 reconciliation");
    let sanitize_at = reconcile
        .find("sanitize_client_response_headers_for_wire(&mut response_headers, framing);")
        .expect("buffered H3 response-header sanitization");
    assert!(
        sanitize_at < strip_at && strip_at < reconcile_at,
        "buffered H3 must sanitize final response headers, then strip hop-by-hop \
         trailer names, before reconciling surviving trailers"
    );
    let forward_region = src
        .split("// Forward backend response trailers, if any (issue #1630).")
        .nth(1)
        .expect("buffered trailer forward region")
        .split("stream.send_trailers(")
        .next()
        .expect("bounded buffered trailer forward region");
    assert!(
        !forward_region.contains("strip_response_hop_by_hop_trailers("),
        "buffered H3 must not strip hop-by-hop trailer names a second time"
    );

    let send = src
        .split("// Backend trailers survive to here only when no response-body plugin")
        .nth(1)
        .expect("buffered trailer retention comment")
        .split("// Forward backend response trailers, if any (issue #1630).")
        .next()
        .expect("bounded trailer forward comment");
    assert!(
        send.contains("Auth/logging-only plugins must not"),
        "retention rationale for auth/logging-only plugins must remain documented"
    );
}

/// The binding produced by the three PLAIN native/refined H3 streaming relays'
/// pre-policy capture. The native gRPC relay's capture binds
/// `grpc_pre_policy_response_headers` instead, so anchoring on this exact
/// `let` keeps the two families countable apart while the bare
/// `capture_for_streaming(` count still pins the file-wide total.
const PLAIN_STREAMING_CAPTURE: &str = "let pre_policy_response_headers = \
                                       PrePolicyResponseHeaders::capture_for_streaming(";

/// The native gRPC H3 relay's counterpart binding.
const GRPC_STREAMING_CAPTURE: &str = "let grpc_pre_policy_response_headers =";

#[test]
fn streaming_h3_relays_reconcile_backend_trailers_with_response_policy() {
    let src = include_str!("../../../src/http3/server.rs");

    // The shared trailer-finish helper must reconcile BEFORE `send_trailers`:
    // a streaming relay's initial HEADERS frame is already on the wire, so this
    // is the last point at which the response-header policy can bind the
    // trailer section.
    let helper = src
        .split("async fn finish_h3_response_with_backend_trailers<S>")
        .nth(1)
        .expect("trailer finish helper")
        .split("/// Start the HTTP/3 listener")
        .next()
        .expect("bounded trailer finish helper");
    let reconcile_at = helper
        .find("reconcile_streaming_backend_trailers(")
        .expect("streaming trailer reconciliation");
    let send_at = helper.find(".send_trailers(").expect("trailer send");
    assert!(
        reconcile_at < send_at,
        "streaming H3 must reconcile backend trailers before they reach the wire"
    );
    assert!(
        helper.contains("strip_response_hop_by_hop_trailers(&mut trailers);"),
        "streaming H3 must keep the hop-by-hop trailer strip"
    );

    // This file holds THREE streaming relays that cross the response-header
    // policy boundary, and every one of them must capture pre-policy evidence:
    // the two plain native relays (the inline stream, and the committed-response
    // relay the refined and buffered-request streaming paths share since issue
    // #7190) plus the native gRPC relay, which inlines its own trailer finish
    // and is pinned separately below. Counting the total — not just the plain
    // subset — is what makes a silently added fourth relay fail here instead of
    // shipping ungoverned.
    assert_eq!(
        src.matches("PrePolicyResponseHeaders::capture_for_streaming(")
            .count(),
        3,
        "every H3 streaming relay must capture its pre-policy response headers: \
         two plain native relays plus the native gRPC relay"
    );
    // The two families are told apart by the binding they produce, never by
    // position, so adding a relay of either kind moves exactly one count.
    assert_eq!(
        src.matches(GRPC_STREAMING_CAPTURE).count(),
        1,
        "the native gRPC H3 relay must own exactly one pre-policy capture"
    );
    assert_eq!(
        src.matches("H3StreamingTrailerPolicy {").count(),
        2,
        "every plain native H3 streaming relay must bind the response \
         trailer policy at its trailer frame"
    );
    let captures: Vec<&str> = src.split(PLAIN_STREAMING_CAPTURE).skip(1).collect();
    assert_eq!(
        captures.len(),
        2,
        "every plain native H3 streaming relay must capture its \
         pre-policy response headers"
    );
    for region in captures {
        let hooks = region.find("run_h3_streaming_after_proxy_hooks(");
        let finish = region.find("finish_h3_response_with_backend_trailers(");
        assert!(
            hooks.is_some() && finish.is_some() && hooks < finish,
            "the pre-policy capture must precede the response-header phases, \
             which must precede the trailer frame"
        );
    }

    // Governance is read once from the precomputed plugin-cache view, not
    // rebuilt per response, and keeps the fail-closed unbounded arm. The
    // unbounded arm is REQUEST-resolved (a `waf` instance governs only the
    // requests its `global_exemptions` do not exempt, and a consumer exemption
    // is known only after authentication), so it must be taken from the
    // request-aware resolver on the finalized context and not from the
    // config-time capability bit.
    let governance = src
        .split("let response_trailer_governance = ResponseTrailerGovernance {")
        .nth(1)
        .expect("streaming trailer governance")
        .split("};")
        .next()
        .expect("bounded streaming trailer governance");
    assert!(
        governance.contains("policy_names: plugin_cache_view.response_trailer_policy_names(),"),
        "streaming governance names must come from the per-reload plugin cache view"
    );
    assert!(
        governance
            .contains("policy_prefixes: plugin_cache_view.response_trailer_policy_prefixes(),"),
        "streaming governance prefixes must come from the per-reload plugin cache view"
    );
    assert!(
        governance.contains(
            "unbounded: plugin_cache_view.unbounded_response_trailer_policy_applies(&ctx),"
        ),
        "streaming governance must keep the fail-closed unbounded arm and resolve it \
         against the finalized request context"
    );
    // The resolution point must be after the request-side phases. Anchoring it to
    // `should_stream_response_body` — which already evaluates the sibling
    // per-request WAF trailer predicate — pins it to the same finalized context
    // and fails if it drifts back to intake.
    let stream_decision_at = src
        .find("let should_stream_response = crate::proxy::should_stream_response_body(")
        .expect("H3 response-body streaming decision");
    let governance_at = src
        .find("let response_trailer_governance = ResponseTrailerGovernance {")
        .expect("H3 streaming trailer governance");
    assert!(
        stream_decision_at < governance_at,
        "the request-resolved trailer governance must be built from the finalized \
         request context, not before the request-side plugin phases"
    );

    // GHSA-r78v-rc86-6r86: native gRPC over H3 inlines its own trailer finish,
    // but that trailer section crosses the SAME response-header policy boundary
    // — its application metadata was the advisory's reproduction. It must
    // reconcile, and it must do so as a NATIVE GRPC TERMINAL section so the
    // reserved status fields survive.
    let grpc = src
        .split("async fn dispatch_grpc_native_h3(")
        .nth(1)
        .expect("native gRPC H3 dispatch")
        .split("async fn log_h3_grpc_transaction(")
        .next()
        .expect("bounded native gRPC H3 dispatch");
    assert!(
        grpc.contains("reconcile_streaming_backend_trailers("),
        "native gRPC H3 application metadata must be reconciled against the \
         response-header policy"
    );
    assert!(
        grpc.contains("TrailerSectionKind::NativeGrpcTerminal"),
        "native gRPC H3 must reconcile as a gRPC terminal section so grpc-status \
         survives"
    );
    assert!(
        !grpc.contains("TrailerSectionKind::PlainResponse"),
        "native gRPC H3 must not reconcile any trailer section as plain"
    );
    // Evidence must predate every response-header phase, and the reconciliation
    // must run before the trailers reach the client.
    let capture_at = grpc
        .find("let grpc_pre_policy_response_headers =")
        .expect("native gRPC H3 pre-policy capture");
    let after_proxy_at = grpc
        .find("run_h3_streaming_after_proxy_hooks(")
        .expect("native gRPC H3 after_proxy phase");
    let reconcile_at = grpc
        .find("reconcile_streaming_backend_trailers(")
        .expect("native gRPC H3 reconciliation");
    let send_at = grpc
        .find("send_h3_grpc_trailers_and_finish_before_deadline(")
        .expect("native gRPC H3 trailer send");
    assert!(
        capture_at < after_proxy_at,
        "the pre-policy capture must precede the first response-header phase"
    );
    assert!(
        reconcile_at < send_at,
        "native gRPC H3 trailers must be reconciled before they are sent"
    );
}

#[test]
fn the_h3_to_h2_grpc_streaming_bridge_governs_its_terminal_metadata() {
    // The advisory's second reproduction: an H3 client against an H2 gRPC
    // backend. The bridge commits its initial HEADERS frame, runs `after_proxy`
    // on headers only, then forwards the backend trailer section verbatim.
    let src = include_str!("../../../src/http3/cross_protocol.rs");
    let relay = src
        .split("async fn handle_h3_grpc_streaming_response<S>(")
        .nth(1)
        .expect("cross-protocol H3 gRPC streaming relay")
        .split("\nasync fn dispatch_grpc<S>(")
        .next()
        .expect("bounded cross-protocol H3 gRPC streaming relay");
    assert!(
        relay.contains("reconcile_streaming_backend_trailers("),
        "the H3->H2 gRPC bridge must reconcile its trailer section"
    );
    assert!(
        relay.contains("TrailerSectionKind::NativeGrpcTerminal"),
        "the H3->H2 gRPC bridge must reconcile as a gRPC terminal section"
    );
    let capture_at = relay
        .find("let grpc_pre_policy_response_headers =")
        .expect("bridge pre-policy capture");
    let after_proxy_at = relay
        .find("crate::proxy::run_after_proxy_hooks(")
        .expect("bridge after_proxy phase");
    let reconcile_at = relay
        .find("reconcile_streaming_backend_trailers(")
        .expect("bridge reconciliation");
    let send_at = relay
        .find("stream.send_trailers(trailers)")
        .expect("bridge trailer send");
    assert!(
        capture_at < after_proxy_at,
        "the bridge capture must precede the first response-header phase"
    );
    assert!(
        reconcile_at < send_at,
        "the bridge must reconcile before sending trailers"
    );
}

#[test]
fn streaming_h3_relays_put_the_default_content_type_on_the_final_header_map() {
    let src = include_str!("../../../src/http3/server.rs");

    // The default `content-type` must reach the response-header MAP, not just
    // the response builder. `H3StreamingTrailerPolicy.final_headers` points at
    // that map, so a builder-only default would leave the trailer boundary
    // reconciling a field set the client never actually received: a backend
    // `content-type` trailer would prove absent -> absent and land on the wire
    // contradicting the media type the gateway itself synthesized.
    assert!(
        !src.contains(r#"resp_builder = resp_builder.header("content-type", "application/json");"#),
        "no streaming relay may add the default content-type to the builder alone"
    );
    // Per relay: the pre-policy capture comes first, then the default lands in
    // the header map, then the response is built from that same map, and only
    // then does the trailer frame bind the policy. Bounded to each relay's own
    // region rather than counted across the file.
    //
    // Scoped to the PLAIN relays by their binding. The fourth streaming capture
    // in this file belongs to the native gRPC relay
    // (`grpc_pre_policy_response_headers`), which never synthesizes a default
    // `content-type` — a gRPC response carries `application/grpc` from the
    // backend — so it has no map write for this contract to order. That
    // exclusion is checked below rather than assumed.
    let relays: Vec<&str> = src
        .split(PLAIN_STREAMING_CAPTURE)
        .skip(1)
        .map(|tail| {
            tail.split("H3StreamingTrailerPolicy {")
                .next()
                .expect("bounded streaming relay region")
        })
        .collect();
    assert_eq!(relays.len(), 2, "two plain native streaming relays");
    for relay in &relays {
        let map_write = relay
            .find(r#".entry("content-type".to_string())"#)
            .expect("streaming relay must default content-type onto the header map");
        let build = relay
            .find("apply_response_headers(Response::builder().status(")
            .expect("streaming relay must build its response");
        assert!(
            map_write < build,
            "the default content-type must be in the header map BEFORE the \
             response is built, so the map and the wire agree"
        );
        assert!(
            relay[map_write..build].contains(r#""application/json".to_string()"#),
            "the map write must carry the same default the builder used to add"
        );
    }

    // Synthesizing that field is a gateway-authored wire mutation, so it counts
    // as a response-header phase for the pre-policy capture decision. Without
    // that, an auth/logging-only chain would take the no-clone #2941
    // pass-through and forward a conflicting backend `content-type` trailer.
    for tail in src.split(PLAIN_STREAMING_CAPTURE).skip(1) {
        let args = tail.split(");").next().expect("capture argument list");
        assert!(
            args.contains("gateway_synthesizes_content_type"),
            "the capture predicate must fold in the synthesized default \
             content-type: {args}"
        );
    }
    // The native gRPC relay is exempt only because it authors no default
    // media type. If one is ever added there, this fails and the predicate
    // above has to grow a fourth site rather than silently under-capturing.
    let grpc_relay = src
        .split("async fn dispatch_grpc_native_h3(")
        .nth(1)
        .expect("native gRPC H3 dispatch")
        .split("async fn log_h3_grpc_transaction(")
        .next()
        .expect("bounded native gRPC H3 dispatch");
    assert!(
        !grpc_relay.contains(r#".entry("content-type".to_string())"#),
        "the native gRPC H3 relay must not synthesize a default content-type; \
         if it does, its pre-policy capture predicate must fold that in"
    );
    let flags: Vec<&str> = src
        .split("let gateway_synthesizes_content_type = ")
        .skip(1)
        .collect();
    assert_eq!(
        flags.len(),
        2,
        "each streaming relay decides the synthesis for itself"
    );
    for tail in flags {
        assert!(
            tail.starts_with("!response_headers.contains_key(\"content-type\");"),
            "the synthesis flag must come from this relay's own backend headers"
        );
    }
}

#[test]
fn the_trailer_reconciliation_exempts_no_field_name() {
    let src = include_str!("../../../src/proxy/headers.rs");
    let body = src
        .split("pub(crate) fn reconcile_backend_trailers_with_response_policy(")
        .nth(1)
        .expect("reconciliation function")
        .split("\n/// ")
        .next()
        .expect("bounded reconciliation function");

    // A NAME-based exemption here is a bypass, not a protocol accommodation: a
    // non-gRPC backend could smuggle a governed field past an observed or
    // unbounded policy just by naming its trailer `grpc-status`. Reserved-field
    // handling must therefore be reached STRUCTURALLY, through the `section`
    // the call site chose from the dispatch it committed to — never from a
    // literal field name in this function.
    assert!(
        !body.contains("grpc-status")
            && !body.contains("grpc-message")
            && !body.contains("GRPC_CONTROL_TRAILER_NAMES"),
        "the reconciliation must not name any exempt field: {body}"
    );
    // Exactly one early-out, and it must be the structural section check.
    assert_eq!(
        body.matches("continue;").count(),
        1,
        "the reconciliation must have exactly one early-out: {body}"
    );
    let early_out = body
        .split("continue;")
        .next()
        .expect("region above the early-out");
    let guard = early_out
        .rsplit("if ")
        .next()
        .expect("early-out guard")
        .lines()
        .next()
        .expect("early-out guard line");
    assert!(
        guard.contains("section.field_is_reserved("),
        "the only early-out must be the structural section check, not a name \
         comparison: {guard}"
    );
    // Governance stays the union of every independent signal. Asserted term by
    // term rather than as one formatted line so `cargo fmt` rewrapping the
    // expression cannot silently retire the contract.
    let union = body
        .split("let governed = ")
        .nth(1)
        .expect("governance union")
        .split(';')
        .next()
        .expect("bounded governance union");
    for term in [
        "explicitly_named",
        "prefix_owned",
        "gateway_owned",
        "unbounded_policy",
        "witness.was_mutated(",
    ] {
        assert!(
            union.contains(term),
            "governance must keep the {term} signal in its union: {union}"
        );
    }
    assert!(
        !union.contains("&&"),
        "the governance signals must be OR-ed; ANDing any pair would let one \
         signal veto another: {union}"
    );
}

/// GHSA-484w-rxg2-7jg5: an HTTP/3 request stream is served by a detached task
/// that owns the stream, its `RequestGuard`, and the plugin snapshot. If a
/// fault-injection delay cannot observe the client leaving, a peer that opens
/// streams and immediately closes the QUIC connection multiplies short-lived
/// clients into long-lived server-side retention.
#[test]
fn h3_stamps_a_connection_close_watch_so_injected_delays_cannot_outlive_the_peer() {
    let src = include_str!("../../../src/http3/server.rs");

    // The watch is connection-scoped and built exactly once per connection,
    // before the accept loop, so each stream costs one `Arc` bump.
    let watch = src
        .find("struct QuicPeerConnectionWatch {")
        .expect("HTTP/3 must define a QUIC peer-connection watch");
    let watch_tail = &src[watch..];
    let watch_end = watch_tail
        .find("/// Handle a single HTTP/3 request stream.")
        .expect("the watch must sit immediately before handle_h3_request");
    let watch_body = &watch_tail[..watch_end];
    assert!(
        watch_body.contains("self.connection.closed().await"),
        "the watch must observe QUIC connection close"
    );
    assert!(
        watch_body.contains("self.observe_close().is_some()")
            && watch_body.contains("self.connection\n                .close_reason()"),
        "the watch must offer a non-blocking already-closed check over the latched close"
    );
    // Ownership guard: the watch must never touch the request stream. Reading
    // or polling it from a detached watcher would race the proxy path for
    // request bytes and could mask a stream-accounting failure.
    for forbidden in [
        "recv_data",
        "poll_recv_data",
        "recv_trailers",
        "stop_sending",
        "stop_stream",
    ] {
        assert!(
            !watch_body.contains(forbidden),
            "the peer watch must not touch the request stream ({forbidden})"
        );
    }

    let construction = src
        .find("PeerConnectionSignal::new(")
        .expect("the connection loop must build the peer-connection signal");
    let accept_loop = src
        .find("let is_early_data = identity.is_early_data;")
        .expect("per-stream identity snapshot must remain in the accept loop");
    assert!(
        construction < accept_loop,
        "the watch must be built once per connection, not once per stream"
    );

    let handler = src
        .find("async fn handle_h3_request(")
        .expect("handle_h3_request must exist");
    assert!(
        src[handler..].contains("peer_connection: crate::plugins::PeerConnectionSignal"),
        "each request stream must receive the connection-close watch"
    );
    assert!(
        src[handler..].contains("ctx.peer_connection = Some(peer_connection);"),
        "the watch must reach the plugin pipeline through the request context"
    );
}

/// Issue #3775: destination `http2MaxRequests` is a per-exchange cap. Cancelling
/// one H3 stream must release the permit even when the multiplexed QUIC
/// connection stays open. The header-wait race therefore has to observe
/// per-stream STOP_SENDING (`peer_response_cancelled` / `SendStreamStopped`),
/// not only `PeerConnectionSignal` (whole-connection close).
#[test]
fn h3_plain_header_wait_races_per_stream_stop_sending_not_only_connection_close() {
    let src = include_str!("../../../src/http3/cross_protocol.rs");
    let helper = src
        .split("async fn await_h3_backend_or_peer<")
        .nth(1)
        .expect("await_h3_backend_or_peer must exist")
        .split("\nfn plain_peer_gone_before_response_headers(")
        .next()
        .expect("bounded await_h3_backend_or_peer");
    assert!(
        helper.contains("stream_cancelled"),
        "the header-wait helper must take a per-stream cancellation future: {helper}"
    );
    assert!(
        helper.contains("_ = &mut stream_cancelled => H3BackendOrPeer::PeerGone"),
        "per-stream STOP_SENDING must release the wait as PeerGone: {helper}"
    );
    assert!(
        helper.contains("_ = &mut peer_closed => H3BackendOrPeer::PeerGone"),
        "whole-connection close must remain a PeerGone arm: {helper}"
    );
    assert!(
        helper.contains("H3BackendOrPeer::Deadline"),
        "the gRPC-Web absolute deadline race must be preserved: {helper}"
    );
    assert!(
        helper.contains("if let Some(deadline) = deadline")
            && helper.contains("tokio::time::Instant::now() >= deadline"),
        "an already-elapsed composed bound must refuse before polling the backend: {helper}"
    );
    let bounded = helper
        .split("Some(deadline) => {")
        .nth(1)
        .expect("bounded deadline select")
        .split("}\n        }")
        .next()
        .expect("bounded deadline select body");
    let biased_at = bounded
        .find("biased;")
        .expect("deadline-first biased select");
    let sleep_at = bounded.find("sleep_until(deadline)").expect("deadline arm");
    let ready_at = bounded
        .find("value = &mut future")
        .expect("backend-ready arm");
    assert!(
        biased_at < sleep_at && sleep_at < ready_at,
        "the composed bound must beat a simultaneously ready backend: {bounded}"
    );

    let dispatch = src
        .split("async fn dispatch_plain<S>(")
        .nth(1)
        .expect("dispatch_plain must exist")
        .split("\n#[allow(clippy::too_many_arguments)]\nasync fn dispatch_grpc<S>(")
        .next()
        .expect("bounded dispatch_plain");
    assert!(
        dispatch.contains("crate::http3::stream_util::peer_response_cancelled("),
        "the prebuffered/no-body header wait must watch per-stream STOP_SENDING"
    );
    assert!(
        dispatch.matches("peer_response_cancelled(").count() >= 2,
        "both prebuffered and streaming-upload header waits must watch per-stream STOP_SENDING"
    );
    assert!(
        dispatch.contains("_ = &mut stream_cancelled =>"),
        "the streaming-upload select must race STOP_SENDING, not only connection close"
    );
    assert!(
        dispatch.contains("reader_peer_reset"),
        "streaming-upload request-stream reset must be treated as downstream cancellation"
    );
    let send_arm = dispatch
        .split("result = &mut send_future =>")
        .nth(1)
        .expect("streaming send_future arm")
        .split("_ = &mut reader_future, if !reader_done =>")
        .next()
        .expect("bounded streaming send_future arm");
    assert!(
        send_arm.contains("reader_peer_reset.load(Ordering::Acquire)"),
        "biased send_future readiness must honor an already-acquired request reset: {send_arm}"
    );
    assert!(
        send_arm.contains("peer_gone = true"),
        "a request reset observed on send() readiness must take the client-disconnect path: {send_arm}"
    );
    assert!(
        send_arm.contains("break None"),
        "a request reset must not classify send() as a backend outcome: {send_arm}"
    );
    assert!(
        !dispatch.contains("hold_client.close()"),
        "production dispatch must not depend on whole-client close"
    );
}

/// The vendored cancellation primitive must be `&self` + `'static` so a header
/// wait can observe STOP_SENDING without exclusive send-stream access (which
/// would conflict with a concurrent recv-half poll on an unsplit bidi stream).
#[test]
fn h3_quinn_vendored_send_stream_stopped_is_shared_and_static() {
    let quic = include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/quic.rs");
    let trait_src = quic
        .split("pub trait SendStreamStopped {")
        .nth(1)
        .expect("SendStreamStopped trait")
        .split("\npub trait SendStreamUnframed")
        .next()
        .expect("bounded SendStreamStopped");
    assert!(
        trait_src.contains("fn stopped(")
            && trait_src.contains("&self")
            && !trait_src.contains("fn stopped(&mut self)"),
        "stopped must take &self, not &mut self: {trait_src}"
    );
    assert!(
        trait_src.contains(
            "impl Future<Output = Result<Option<u64>, StreamErrorIncoming>> + Send + 'static",
        ) && !trait_src.contains("type Stopped"),
        "stopped must return a stable RPITIT 'static Send future, not an associated type: {trait_src}"
    );
    assert!(
        !trait_src.contains("Pin<Box") && !trait_src.contains("dyn Future"),
        "stopped must not return a boxed trait-object future: {trait_src}"
    );

    let h3_quinn = include_str!("../../../vendor/h3-quinn-0.0.12-ferrum-patched/src/lib.rs");
    let send = h3_quinn
        .split("impl<B> h3::quic::SendStreamStopped for SendStream<B>")
        .nth(1)
        .expect("h3-quinn SendStream Stopped impl")
        .split("\nfn convert_stopped_error(")
        .next()
        .expect("bounded h3-quinn SendStream Stopped impl");
    assert!(
        send.contains("self.stream.stopped()"),
        "the impl must forward to quinn::SendStream::stopped (&self, 'static): {send}"
    );
    assert!(
        send.contains(
            "impl Future<Output = Result<Option<u64>, h3::quic::StreamErrorIncoming>> + Send + 'static"
        ) && !send.contains("type Stopped")
            && !send.contains("Box::pin")
            && !send.contains("dyn Future"),
        "the impl must return a stable RPITIT future, not an associated type or boxed trait object: {send}"
    );
    assert!(
        h3_quinn.contains("impl<B> h3::quic::SendStreamStopped for BidiStream<B>"),
        "unsplit bidi streams must expose the same STOP_SENDING watch"
    );

    let util = include_str!("../../../src/http3/stream_util.rs");
    let watch = util
        .split("pub(crate) fn peer_response_cancelled<")
        .nth(1)
        .expect("peer_response_cancelled must exist")
        .split("\npub(crate) fn abort_response_stream<")
        .next()
        .expect("bounded peer_response_cancelled");
    assert!(
        watch.contains("impl Future<Output = ()> + Send + 'a")
            && watch.contains("F: Future<Output = bool> + Send + 'static,"),
        "peer_response_cancelled must take the already-built 'static stopped future and \
         return a statically dispatched future that never borrows the stream: {watch}"
    );
    assert!(
        !watch.contains("Box::pin") && !watch.contains("Pin<Box") && !watch.contains("dyn Future"),
        "peer_response_cancelled must not box a trait-object future: {watch}"
    );
    assert!(
        watch.contains("if stopped.await {")
            && watch.contains("stop_sending.store(true, std::sync::atomic::Ordering::Release);"),
        "the cancel watch must record a typed STOP_SENDING (issue #6772): {watch}"
    );
    let stopped = util
        .split("pub(crate) fn peer_response_stopped<")
        .nth(1)
        .expect("peer_response_stopped must exist")
        .split("pub(crate) fn peer_response_cancelled<")
        .next()
        .expect("bounded peer_response_stopped");
    assert!(stopped.contains("impl Future<Output = bool> + Send + 'static"));
    assert!(
        stopped.contains("Ok(Some(_)) => true,") && stopped.contains("Err(_) => false,"),
        "STOP_SENDING and connection loss must complete the watch, typed apart: {stopped}"
    );
    assert!(
        stopped.contains("Ok(None) => std::future::pending::<bool>().await"),
        "a local finish acknowledgement must not be treated as cancellation: {stopped}"
    );
}

/// Regression guard (issue #3284): both H3→gRPC dispatch paths must obtain
/// their HTTP/2 sender from the RESOLVED transport, never from
/// `state.grpc_pool` directly.
///
/// Passing the direct-dial pool would silently restore the unauthenticated
/// dial the mesh refusal existed to prevent — the failure mode is invisible
/// under PERMISSIVE PeerAuthentication (the RPC succeeds, just without
/// SVID-mTLS, identity pinning, and mesh authz identity), so it is worth
/// freezing structurally.
fn bounded_h3_grpc_transport_resolve_calls(region: &str) -> Vec<&str> {
    const RESOLVE_H3_GRPC_TRANSPORT: &str = "resolve_h3_grpc_transport(";
    region
        .match_indices(RESOLVE_H3_GRPC_TRANSPORT)
        .map(|(idx, _)| {
            let tail = &region[idx..];
            let close = tail
                .find(") {")
                .expect("each H3→gRPC transport resolution must close before its match arm");
            &tail[..close + 3]
        })
        .collect()
}

#[test]
fn h3_grpc_dispatch_paths_dial_through_the_resolved_mesh_transport() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");

    let buffered = source
        .split("async fn dispatch_grpc<S>(")
        .nth(1)
        .expect("buffered H3→gRPC dispatcher must remain present")
        .split("pub(crate) async fn dispatch_grpc_streaming(")
        .next()
        .expect("buffered H3→gRPC dispatcher must remain bounded");
    let buffered_resolves = bounded_h3_grpc_transport_resolve_calls(buffered);
    assert_eq!(
        buffered_resolves.len(),
        2,
        "the initial target and every rotated retry target must each be resolved"
    );
    for (i, call) in buffered_resolves.iter().enumerate() {
        assert!(
            call.contains("current_target.as_deref()"),
            "buffered transport resolution #{i} must pass the selected target"
        );
        assert!(
            call.contains("ctx.peer_spiffe_id.as_ref()"),
            "buffered transport resolution #{i} must preserve the authenticated frontend identity"
        );
    }
    assert!(
        buffered.contains("&initial_grpc_transport,"),
        "the initial attempt must dial through the resolved transport"
    );
    assert!(
        buffered.contains("&grpc_retry_transport,"),
        "a rotated retry target must dial through ITS OWN re-resolved transport"
    );
    assert_eq!(
        buffered
            .matches("transport_error.diagnostic().as_str()")
            .count(),
        2,
        "initial and retry-rotated transport refusals must both log the redacted diagnostic"
    );

    let streaming = source
        .split("pub(crate) async fn dispatch_grpc_streaming(")
        .nth(1)
        .expect("streaming H3→gRPC dispatcher must remain present")
        .split("\nasync fn apply_buffered_plain_plugin_reject")
        .next()
        .expect("streaming H3→gRPC dispatcher must remain bounded");
    let streaming_resolves = bounded_h3_grpc_transport_resolve_calls(streaming);
    assert_eq!(
        streaming_resolves.len(),
        1,
        "the streaming path must resolve a transport for its selected target"
    );
    let streaming_resolve = streaming_resolves[0];
    assert!(
        streaming_resolve.contains("current_target.as_deref()"),
        "the streaming path must pass the selected target into transport resolution"
    );
    assert!(
        streaming_resolve.contains("ctx.peer_spiffe_id.as_ref()"),
        "the streaming path must preserve the authenticated frontend identity when resolving transport"
    );
    assert!(
        streaming.contains("&grpc_transport,"),
        "the streaming dispatch must dial through the resolved transport"
    );

    for (path, body) in [("buffered", buffered), ("streaming", streaming)] {
        assert!(
            !body.contains("&state.grpc_pool"),
            "the {path} H3→gRPC path must not hand the direct-dial pool to a dispatch call — \
             that reintroduces the unauthenticated mesh bypass"
        );
        assert!(
            body.contains("write_grpc_error_for_request(")
                && body.contains("grpc_proxy::grpc_status::UNAVAILABLE"),
            "the {path} H3→gRPC path must still fail closed with gRPC UNAVAILABLE when no \
             dispatchable transport exists"
        );
        assert!(
            body.contains("transport_error.diagnostic().as_str()") && body.contains("diagnostic,"),
            "the {path} H3→gRPC refusal warning must expose the redacted field/contract \
             diagnostic category (issue #3284)"
        );
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Issue #3283 — full bidirectional gRPC streaming on native H3 backends.
//
// The native-H3 gRPC relay used to drain the client request stream and FIN the
// backend send side BEFORE reading response headers, so a bidi RPC whose server
// answers before the client half-closes could not progress. These pin the duplex
// structure that replaced it: both ends are `split()`, the request direction runs
// in its own cancellable pump, and the response relay owns the RPC outcome.
// ════════════════════════════════════════════════════════════════════════════

/// Bound the native-H3 gRPC relay's source region.
fn native_h3_grpc_relay_source() -> &'static str {
    let src = include_str!("../../../src/http3/server.rs");
    src.split("async fn dispatch_grpc_native_h3(")
        .nth(1)
        .expect("native H3 gRPC relay")
        .split("async fn log_h3_grpc_transaction(")
        .next()
        .expect("bounded native H3 gRPC relay")
}

#[test]
fn h3_native_grpc_relay_is_full_duplex_not_drain_then_read() {
    let relay = native_h3_grpc_relay_source();

    // The drain-then-read pool entry points FIN the backend send side before
    // `recv_response`, which is exactly what a bidi RPC cannot tolerate.
    for forbidden in [
        "request_streaming_body(",
        "request_with_target_streaming_body(",
        "request_streaming_body_under_authorization(",
        "request_with_target_streaming_body_under_authorization(",
    ] {
        assert!(
            !relay.contains(forbidden),
            "regression: the native H3 gRPC relay must NOT drain the request \
             before reading the response ({forbidden})"
        );
    }

    // Both ends are split so the two directions are independently drivable.
    assert!(
        relay.contains("stream.split()"),
        "the frontend QUIC stream must be split for concurrent upload + response"
    );
    assert!(
        relay.contains("open_bidi_backend_stream(")
            && relay.contains("open_bidi_backend_stream_with_target("),
        "the backend stream must be opened through the split (bidi) pool entry"
    );
    assert!(
        relay.contains("tokio::spawn(run_h3_grpc_upload_pump("),
        "the request direction must run in its own task"
    );

    // The response header wait must be concurrent with the upload, not after it.
    let spawn_at = relay
        .find("tokio::spawn(run_h3_grpc_upload_pump(")
        .expect("upload pump spawn");
    let header_at = relay
        .find("recv_h3_backend_response_head(")
        .expect("response header wait");
    assert!(
        spawn_at < header_at,
        "the upload pump must already be running when the relay waits on \
         response headers, or the RPC is still drain-then-read"
    );
}

/// Pump retirement must be true BY CONSTRUCTION, not by counting call sites.
///
/// Counting literal `retire(...)` calls cannot see the exits that matter most:
/// a structural early return (the `?` on the response builder, or a new one
/// added later) leaves no call to count, yet it is exactly the shape that would
/// detach the spawned task and drop the only shutdown notifier. So this asserts
/// the ownership invariant instead — the `JoinHandle` is moved into an RAII
/// guard at the spawn site and never lives as a bare local, and the guard's
/// `Drop` cancels and aborts it.
#[test]
fn h3_native_grpc_relay_retires_its_upload_pump_on_every_exit() {
    let relay = native_h3_grpc_relay_source();

    // The handle is never bound to a local: it is constructed inside the guard's
    // constructor, so there is no window in which an early return could drop it
    // unretired.
    assert!(
        relay.contains("H3GrpcUploadPumpGuard::new(")
            && relay.contains("tokio::spawn(run_h3_grpc_upload_pump("),
        "the pump handle must be handed to the RAII guard at the spawn site"
    );
    let guard_at = relay
        .find("H3GrpcUploadPumpGuard::new(")
        .expect("pump guard construction");
    let spawn_at = relay
        .find("tokio::spawn(run_h3_grpc_upload_pump(")
        .expect("pump spawn");
    assert!(
        guard_at < spawn_at,
        "the spawn must be an argument of the guard constructor, so the handle \
         is owned by the guard from the instant it exists"
    );
    assert!(
        !relay.contains("let pump = tokio::spawn("),
        "regression: a bare JoinHandle local can be leaked by a structural `?` \
         early return, detaching the pump and dropping its shutdown notifier"
    );

    // Ordinary exits still retire explicitly, so the ORDERING contract holds:
    // publish cancellation, join, and only then read the final byte count.
    // A floor, not an exact count — adding another explicitly-retired exit must
    // not require re-tuning this test.
    assert!(
        relay.matches("pump_guard.retire().await").count() >= 5,
        "the ordinary exits (header-wait failure, oversized response, \
         after_proxy reject, header-write failure, completion) must retire \
         explicitly so the join happens before the RPC's bookkeeping"
    );

    // And the backstop itself: Drop must both cancel and abort, or a structural
    // early return would leave the task running.
    let src = include_str!("../../../src/http3/server.rs");
    let guard_drop = src
        .split("impl Drop for H3GrpcUploadPumpGuard {")
        .nth(1)
        .expect("pump guard Drop impl")
        .split("\n}\n")
        .next()
        .expect("bounded pump guard Drop impl");
    assert!(
        guard_drop.contains("self.shutdown.notify_one()") && guard_drop.contains("pump.abort()"),
        "Drop must publish cancellation AND abort, so no exit can leave the \
         pump running: {guard_drop}"
    );
    let retire = src
        .split("async fn retire(mut self)")
        .nth(1)
        .expect("pump guard retire")
        .split("\n    }\n")
        .next()
        .expect("bounded pump guard retire");
    assert!(
        retire.contains("self.pump.take()"),
        "retire must take the handle so Drop cannot retire it a second time"
    );
}

/// The cross-protocol H3→H2 gRPC upload pump ends the same way as the native
/// one: `pump_shutdown` can cancel `recv_half.recv_data()` /
/// `recv_half.recv_trailers()` mid-poll (the ordinary shape of a bidi RPC whose
/// backend answers before the client half-closes), and the receive half must
/// then be closed with `STOP_SENDING(H3_NO_ERROR)` — NOT by dropping it, which
/// emits `STOP_SENDING(0)`, a code outside the HTTP/3 error space, and makes
/// clients log a spurious remote reset on a successful RPC.
///
/// Reaching the parked `quinn::RecvStream` for that call is what the vendored
/// `h3-quinn` patch provides; stock 0.0.10 would `unwrap` a `None` and abort the
/// process under `panic = "abort"`, and stock 0.0.12 defers the code to a
/// `poll_data` that never runs once the halted half is dropped. See
/// `docs/upstream-h3-quinn-patches/001-stop-sending-during-in-flight-read/`.
///
/// Cancellation is NOT weakened and the request body stays bounded: every await
/// still races `pump_shutdown`, and the backend upload is still reset through
/// `backend_upload_cancelled` rather than cleanly truncated.
#[test]
fn h3_cross_protocol_grpc_upload_pump_halts_the_frontend_receive_half_gracefully() {
    let src = include_str!("../../../src/http3/cross_protocol.rs");
    let pump = src
        .split("pub(crate) async fn dispatch_grpc_streaming")
        .nth(1)
        .expect("cross-protocol streaming gRPC dispatch")
        .split("let mut pump_shutdown_guard = H3RequestPumpShutdownGuard::new(")
        .next()
        .expect("bounded cross-protocol request-upload pump");

    assert!(
        pump.contains("halt_request_body(&mut recv_half)"),
        "the post-loop STOP_SENDING(H3_NO_ERROR) must be unconditional, \
         including after a receive cancelled mid-poll"
    );
    assert!(
        !pump.contains("halt_request_body_if_idle("),
        "regression: gating the halt on an idle receive half silently downgrades \
         the headline bidi exit to quinn's STOP_SENDING(0)"
    );

    // Cancellation itself is untouched: every await still races the shutdown
    // signal, and a cancelled upload still RSTs the backend request direction.
    // Six forwarding awaits plus the two content-length refusals (issue #7679),
    // which hand the malformed-body failure to the channel body.
    let cancellable = pump.matches("pump_shutdown_signal.notified()").count();
    assert_eq!(cancellable, 8, "every pump await must remain cancellable");
    for cancellable_await in ["recv_half.recv_data()", "recv_half.recv_trailers()"] {
        let Some(at) = pump.find(cancellable_await) else {
            panic!("cross-protocol pump must forward {cancellable_await}");
        };
        let Some(arm_start) = pump[..at].rfind("tokio::select! {") else {
            panic!("each frontend receive must sit in a shutdown select");
        };
        assert!(
            pump[arm_start..at].contains("pump_shutdown_signal.notified()"),
            "the select racing {cancellable_await} must carry the shutdown arm"
        );
    }
    assert!(
        pump.contains("pump_backend_cancelled.store(true, Ordering::Release)"),
        "a cancelled upload must still reset the backend request direction \
         instead of a clean END_STREAM"
    );
}

/// The vendored `h3-quinn` shape both request-upload pumps depend on.
///
/// Stock h3-quinn moves its `quinn::RecvStream` into a `ReusableBoxFuture` while
/// a read is pending. 0.0.10 then unwrapped the empty field in `stop_sending` (a
/// process abort); 0.0.12 records the code as `pending_stop` and applies it only
/// when a later `poll_data` resolves the read. The pumps cancel the read, halt,
/// and drop the stream without polling again, so the deferred code is lost and
/// `quinn::RecvStream::drop` sends `STOP_SENDING(0)`. Every graceful
/// `STOP_SENDING(H3_NO_ERROR)` after a cancelled frontend receive rests on the
/// vendored crate keeping the stream reachable, so pin the shape here.
#[test]
fn h3_quinn_vendored_recv_stream_can_stop_sending_during_an_in_flight_read() {
    let src = include_str!("../../../vendor/h3-quinn-0.0.12-ferrum-patched/src/lib.rs");
    let recv_stream = src
        .split("pub struct RecvStream {")
        .nth(1)
        .expect("vendored h3-quinn RecvStream")
        .split("\nfn convert_read_error_to_stream_error(")
        .next()
        .expect("bounded vendored h3-quinn RecvStream");

    let fields = recv_stream
        .split("\n}")
        .next()
        .expect("bounded vendored h3-quinn RecvStream fields");
    assert!(
        fields.starts_with("\n    stream: quinn::RecvStream,\n"),
        "the quinn::RecvStream must be owned INLINE, not behind an Option that \
         a pending read empties: {fields}"
    );
    assert!(
        // The per-poll stack-pinned local is also named `read_chunk_fut`, so
        // only a FIELD of that name is the parked-stream shape.
        !recv_stream.contains("ReusableBoxFuture") && !fields.contains("read_chunk_fut"),
        "regression: parking the stream inside a reusable boxed future is what \
         makes stop_sending unreachable mid-read"
    );
    assert!(
        !recv_stream.contains("pending_stop"),
        "regression: deferring the code until a later poll loses it when the \
         stream is dropped mid-read, which downgrades it to STOP_SENDING(0)"
    );
    let stop_sending = recv_stream
        .split("fn stop_sending(&mut self, error_code: u64) {")
        .nth(1)
        .expect("vendored h3-quinn stop_sending")
        .split("\n    }")
        .next()
        .expect("bounded vendored h3-quinn stop_sending");
    assert!(
        !stop_sending.contains("unwrap()"),
        "stop_sending must be total — no Option::unwrap that a pending read can \
         trip: {stop_sending}"
    );
    assert!(
        recv_stream.contains("self.stream.read_chunk(usize::MAX, true)")
            && recv_stream.contains("pin!("),
        "poll_data must build the (cancel-safe) read_chunk future per poll so \
         the stream stays borrowed rather than moved"
    );
}

/// Bound the native-H3 gRPC request-upload pump's source region.
fn native_h3_grpc_upload_pump_source() -> &'static str {
    let src = include_str!("../../../src/http3/server.rs");
    src.split("async fn run_h3_grpc_upload_pump(")
        .nth(1)
        .expect("native H3 gRPC upload pump")
        .split("\n/// Immutable per-request context")
        .next()
        .expect("bounded native H3 gRPC upload pump")
}

fn native_h3_grpc_upload_await_helper_source() -> &'static str {
    let src = include_str!("../../../src/http3/server.rs");
    // Match the helper by name, then take the item through the next type
    // boundary. The signature may be generic (`<F>(...)`) or not (`(...)`);
    // pinning `name(` would miss a generic declaration the way `name<` would
    // miss a non-generic one.
    let Some(name_at) = src.find("fn h3_grpc_upload_await_until_authorization") else {
        panic!("native H3 gRPC upload-pump authorization helper");
    };
    src[name_at..]
        .split("impl H3UploadPumpExit")
        .next()
        .expect("bounded native H3 gRPC upload-pump authorization helper")
}

#[test]
fn h3_native_grpc_upload_pump_awaits_are_all_cancellable() {
    let pump = native_h3_grpc_upload_pump_source();
    let helper = native_h3_grpc_upload_await_helper_source();

    // Every await the pump performs races shutdown and the admitted
    // authorization plan through the shared helper: frontend DATA, backend
    // DATA, frontend trailers, backend trailers, and the backend FIN.
    assert_eq!(
        pump.matches("h3_grpc_upload_await_until_authorization(")
            .count(),
        5,
        "each pump await must race shutdown and the authorization plan"
    );
    assert!(
        helper.contains("shutdown.notified()"),
        "the helper must remain cancellable through the pump shutdown signal"
    );
    assert!(
        helper.contains("biased;") && helper.contains("tokio::time::sleep_until(plan.at)"),
        "the helper must race authorization first so an exact-deadline tie fails closed"
    );
    assert!(
        helper.contains("if tokio::time::Instant::now() >= plan.at"),
        "an already-elapsed plan must never poll the inner receive or commit"
    );
    for awaited in [
        "frontend_recv.recv_data()",
        "backend_send.send_data(data)",
        "frontend_recv.recv_trailers()",
        "backend_send.send_trailers(trailers)",
        "backend_send.finish()",
    ] {
        assert!(pump.contains(awaited), "pump must forward {awaited}");
    }
    // Four of the five cancellation points record the exit; the fifth (the
    // backend FIN) has nothing after it, and leaving the upload incomplete is
    // precisely what makes teardown RESET the backend request direction.
    assert_eq!(
        pump.matches("H3UploadPumpExit::Cancelled").count(),
        4,
        "every cancellation point that is followed by more backend work must \
         record the Cancelled exit, so teardown never FINishes a backend whose \
         RPC is already over"
    );
    assert!(
        pump.contains("stop_stream(h3::error::Code::H3_REQUEST_CANCELLED)"),
        "an upload that never reached a clean FIN must RESET the backend \
         request direction rather than leave it half-open"
    );
    assert!(
        pump.contains("sanitize_backend_request_trailers(&mut trailers)"),
        "client trailing metadata must be sanitized before it reaches the backend"
    );
    assert!(
        pump.contains("max_request_body_size"),
        "the pump must enforce the effective gRPC receive ceiling incrementally"
    );
    assert!(
        pump.contains("H3GrpcUploadFault::AuthorizationExpired("),
        "authorization expiry must publish a typed fault rather than a clean backend FIN"
    );
}

/// The headline bidi exit — the relay retires a pump parked in `recv_data`
/// because the backend's terminal trailers arrived — must still close the
/// client's request direction with `STOP_SENDING(H3_NO_ERROR)`.
///
/// Dropping the receive half instead falls through to
/// `quinn::RecvStream::drop`, which emits `STOP_SENDING(0)`; `0x0` is not an
/// HTTP/3 error code (RFC 9114 §8.1 defines `H3_NO_ERROR = 0x0100`), so clients
/// log a spurious remote reset on an RPC that SUCCEEDED. Reaching the stream
/// mid-read is what the vendored `h3-quinn` patch provides — pinned by
/// `h3_quinn_vendored_recv_stream_can_stop_sending_during_an_in_flight_read`.
#[test]
fn h3_native_grpc_upload_pump_halts_the_frontend_receive_half_gracefully() {
    let pump = native_h3_grpc_upload_pump_source();
    assert!(
        pump.contains("halt_request_body(&mut frontend_recv)"),
        "the pump must always emit the graceful STOP_SENDING(H3_NO_ERROR)"
    );
    assert!(
        !pump.contains("halt_request_body_if_idle("),
        "regression: gating the halt on an idle receive half silently downgrades \
         the headline bidi exit to quinn's STOP_SENDING(0)"
    );
}

/// The pump publishes `blocked_on_backend` around BACKEND awaits only. Earlier
/// client progress is deliberately not shared into health attribution because
/// it is attacker-controlled and says nothing about whether request EOF is owed.
#[test]
fn h3_native_grpc_upload_pump_publishes_only_backend_blocked_state() {
    let pump = native_h3_grpc_upload_pump_source();

    assert!(
        !pump.contains("note_progress") && !pump.contains("progress_at_wait_start"),
        "client-controlled historical progress must not be promoted into shared \
         backend health state"
    );

    // `blocked_on_backend` must be set true only immediately before a backend
    // await, and cleared on every path out of it — including the cancellation
    // arm — so a stale `true` cannot blame the backend for a later expiry.
    let set_true = pump.matches("upload.set_blocked_on_backend(true)").count();
    let set_false = pump.matches("upload.set_blocked_on_backend(false)").count();
    assert_eq!(
        set_true, 3,
        "the backend send_data / send_trailers / finish awaits are the only \
         places the gateway is blocked on the backend"
    );
    let expected_clears = set_true + 1;
    assert_eq!(
        set_false, expected_clears,
        "every backend await must clear the flag afterwards, plus once inside \
         the send_data cancellation arm that breaks out of the loop"
    );
    for backend_await in [
        "backend_send.send_data(data)",
        "backend_send.send_trailers(trailers)",
        "backend_send.finish()",
    ] {
        let at = pump
            .find(backend_await)
            .unwrap_or_else(|| panic!("pump must forward {backend_await}"));
        let arm_start = pump[..at]
            .rfind("h3_grpc_upload_await_until_authorization(")
            .unwrap_or_else(|| panic!("{backend_await} must sit in the authorization helper"));
        let prefix = &pump[..arm_start];
        let last_true = prefix
            .rfind("upload.set_blocked_on_backend(true);")
            .unwrap_or_else(|| {
                panic!("{backend_await} must be preceded by the blocked-on-backend publish")
            });
        let last_false = prefix.rfind("upload.set_blocked_on_backend(false);");
        assert!(
            last_false.is_none_or(|false_at| false_at < last_true),
            "the most recent blocked-on-backend publish before {backend_await} \
             must be `true`, or an expiry while it is parked there would be \
             charged to the client"
        );
    }
}

#[test]
fn h3_native_grpc_upload_fault_arm_cannot_lose_to_backend_data() {
    let relay = native_h3_grpc_relay_source();
    let response_loop = relay
        .split("'outer: loop")
        .nth(1)
        .expect("native response loop");
    let select = response_loop
        .split("tokio::select! {")
        .nth(1)
        .expect("native response select");
    let deadline = select
        .find("_ = &mut grpc_deadline_sleep")
        .expect("absolute deadline arm");
    let fault = select
        .find("fault = &mut upload_fault_wait")
        .expect("terminating upload-fault arm");
    let data = select
        .find("backend_recv.recv_data()")
        .expect("backend DATA arm");
    assert!(select[..deadline].contains("biased;"));
    assert!(
        deadline < fault && fault < data,
        "a terminating upload fault must not lose a race to a \
         simultaneously-ready backend DATA frame"
    );
    // Same truncation rule as the deadline arm: never cap a partially-written
    // length-prefixed gRPC message with clean trailers.
    let fault_arm = &select[fault..data];
    assert!(fault_arm.contains("grpc_deadline_can_send_terminal_status("));
    assert!(fault_arm.contains("abort_response_stream(&mut send_half)"));
    assert!(
        fault_arm.contains("body_error_class = Some(crate::retry::ErrorClass::ClientDisconnect)"),
        "a client-caused upload fault must stay neutral for backend health"
    );
    assert!(
        !fault_arm.contains("grpc_trailer_status = Some("),
        "a gateway-authored fault status must never train the adaptive limiter \
         as if the backend had returned it"
    );
}

/// Reaching backend DATA EOS does not retire the concurrent request upload.
/// The terminal trailer wait must therefore keep racing the same terminating
/// upload-fault future; otherwise a malformed/oversized/aborted client upload
/// can pin the RPC behind a backend that never supplies trailers.
#[test]
fn h3_native_grpc_trailer_wait_stays_in_the_upload_cancellation_domain() {
    let relay = native_h3_grpc_relay_source();
    let trailer_phase = relay
        .split("let trailer_fut = async {")
        .nth(1)
        .expect("native gRPC trailer wait future")
        .split("let trailer_wait_result =")
        .next()
        .expect("bounded native gRPC trailer wait future");
    let fault = trailer_phase
        .find("fault = &mut upload_fault_wait")
        .expect("terminal trailer wait must observe terminating upload faults");
    let trailers = trailer_phase
        .find("backend_recv.recv_trailers()")
        .expect("terminal trailer wait must still read backend trailers");
    assert!(trailer_phase[..fault].contains("biased;"));
    assert!(
        fault < trailers,
        "a simultaneous client-upload fault must win over backend trailers"
    );

    let fault_arm = relay
        .split("let trailers_result = match trailer_wait_result {")
        .nth(1)
        .expect("terminal trailer wait outcome")
        .split("match trailers_result {")
        .next()
        .expect("bounded terminal trailer upload-fault arm");
    assert!(fault_arm.contains("fault.grpc_signal()"));
    assert!(fault_arm.contains("grpc_deadline_can_send_terminal_status("));
    assert!(fault_arm.contains("abort_response_stream(&mut send_half)"));
    assert!(
        fault_arm.contains("body_error_class = Some(crate::retry::ErrorClass::ClientDisconnect)")
    );
    assert!(
        !fault_arm.contains("grpc_trailer_status = Some("),
        "a gateway-authored upload-fault status must not train adaptive concurrency"
    );
}

/// Isolate the two non-authorization upload-fault terminal writers. A broad
/// trailer-phase substring for `downstream_write_bound.deadline()` is satisfied
/// by the neighboring authorization and backend-trailer FIN calls, so a
/// regression that rebinds either of these gateway-authored trailer/FIN writes
/// to the optional client `grpc_deadline_at` would otherwise stay green.
#[test]
fn h3_native_grpc_non_auth_upload_fault_terminals_use_the_composed_write_bound() {
    let relay = native_h3_grpc_relay_source();

    let response_loop = relay
        .split("'outer: loop")
        .nth(1)
        .expect("native response loop");
    let select = response_loop
        .split("tokio::select! {")
        .nth(1)
        .expect("native response select");
    let fault = select
        .find("fault = &mut upload_fault_wait")
        .expect("terminating upload-fault arm");
    let data = select
        .find("backend_recv.recv_data()")
        .expect("backend DATA arm");
    let mid_response_non_auth = select[fault..data]
        .split("let (fault_status, fault_message) = fault.grpc_signal();")
        .nth(1)
        .expect("mid-response non-authorization upload-fault branch");
    assert_non_auth_upload_fault_terminal_uses_composed_bound(
        mid_response_non_auth,
        "mid-response non-authorization upload-fault terminal",
    );

    let trailer_wait_non_auth = relay
        .split("let trailers_result = match trailer_wait_result {")
        .nth(1)
        .expect("terminal trailer wait outcome")
        .split("match trailers_result {")
        .next()
        .expect("bounded terminal trailer upload-fault arm")
        .split("Err(fault) => {")
        .nth(1)
        .expect("trailer-wait non-authorization upload-fault branch");
    assert_non_auth_upload_fault_terminal_uses_composed_bound(
        trailer_wait_non_auth,
        "trailer-wait non-authorization upload-fault terminal",
    );
}

fn assert_non_auth_upload_fault_terminal_uses_composed_bound(arm: &str, context: &str) {
    assert!(
        arm.contains("fault_status") && arm.contains("fault_message"),
        "{context} must be the gateway-authored non-authorization fault writer"
    );
    assert_eq!(
        arm.matches("send_h3_grpc_terminal_trailers(").count(),
        1,
        "{context} must have exactly one terminal trailer/FIN writer"
    );
    let call = arm
        .split("send_h3_grpc_terminal_trailers(")
        .nth(1)
        .expect("terminal trailer call")
        .split(".await")
        .next()
        .expect("awaited terminal trailer write");
    assert!(
        call.contains("downstream_write_bound.deadline()"),
        "{context} must bound send_trailers/finish by the composed downstream write bound"
    );
    assert!(
        !call.contains("grpc_deadline_at"),
        "{context} must not regress to the optional client grpc-timeout as the sole bound"
    );
}

/// Every native-H3 gRPC failure/reject path writes the client's response BEFORE
/// it tears anything down.
///
/// Pre-split (the backend stream never opened) the relay still owns the whole
/// bidirectional stream, and its receive half has provably never been polled —
/// the opener writes only request HEADERS — so the graceful
/// `STOP_SENDING(H3_NO_ERROR)` belongs there, after the error write, exactly as
/// the unsplit reject writers do it. Post-split the same ordering applies to
/// pump retirement: halting or resetting the client's request direction ahead of
/// the response lets a client observe the reset instead of the gRPC status.
#[test]
fn h3_native_grpc_failure_paths_write_the_response_before_tearing_down() {
    let relay = native_h3_grpc_relay_source();

    // Pre-split: response, then the graceful halt, then the bookkeeping.
    let pre_split = relay
        .split("let backend = match opened {")
        .nth(1)
        .expect("pre-split backend-open failure arm")
        .split("// ── Phase 2")
        .next()
        .expect("bounded pre-split failure arm");
    // Two pre-split arms reach a client-visible terminal: the authorization
    // terminal and the ordinary dispatch failure. Each is bounded by the
    // `return Ok(());` that closes it, so an arm's ordering is checked against
    // its OWN halt and record rather than against the first one in the block.
    for write in [
        "send_h3_grpc_authorization_expired_terminal(",
        "send_failed_h3_grpc_dispatch_error(&dispatch_env, &mut stream, error)",
    ] {
        let arm = pre_split
            .split_inclusive("return Ok(());")
            .find(|arm| arm.contains(write))
            .unwrap_or_else(|| panic!("pre-split arm writing `{write}` must remain present"));
        let send_at = arm
            .find(write)
            .expect("pre-split failure must write the trailers-only gRPC error");
        let halt_at = arm
            .find("halt_request_body(&mut stream)")
            .expect("pre-split failure must halt the unsplit receive half gracefully");
        let record_at = arm
            .find("record_failed_h3_grpc_dispatch(")
            .expect("pre-split failure must record the outcome");
        assert!(
            send_at < halt_at && halt_at < record_at,
            "pre-split ordering must be response -> STOP_SENDING(H3_NO_ERROR) -> record"
        );
    }

    // Post-split: each ordinary failure/reject arm writes, then retires. Arms
    // are bounded by the `return Ok(());` that closes the previous one, so a
    // retire belonging to an earlier arm cannot satisfy (or break) the check.
    let assert_writes_then_retires = |write: &str, what: &str| {
        let at = relay
            .find(write)
            .unwrap_or_else(|| panic!("{what} must write a client response"));
        let arm_start = relay[..at]
            .rfind("return Ok(());")
            .map_or(0, |i| i + "return Ok(());".len());
        assert!(
            !relay[arm_start..at].contains("pump_guard.retire().await"),
            "{what} must not retire the pump before writing the client response \
             — the client would see its request direction torn down first"
        );
        let tail = &relay[at..];
        let retire_at = tail
            .find("pump_guard.retire().await")
            .unwrap_or_else(|| panic!("{what} must retire the upload pump"));
        let return_at = tail
            .find("return Ok(());")
            .unwrap_or_else(|| panic!("{what} must return after recording"));
        assert!(
            retire_at < return_at,
            "{what} must retire the pump within its own arm, after the write"
        );
    };
    assert_writes_then_retires(
        "send_failed_h3_grpc_dispatch_error(&dispatch_env, &mut send_half, error)",
        "response-header wait failure",
    );
    assert_writes_then_retires(
        "\"Backend response exceeds maximum size\"",
        "oversized backend response",
    );
    assert_writes_then_retires("send_h3_grpc_reject_trailers_only(", "after_proxy reject");
}

#[test]
fn h3_native_grpc_terminal_writes_cannot_pin_the_upload_pump() {
    let source = include_str!("../../../src/http3/server.rs");
    let relay = native_h3_grpc_relay_source();
    let failure_writer = source
        .split("async fn send_failed_h3_grpc_dispatch_error<S>(")
        .nth(1)
        .expect("native H3 gRPC dispatch-failure writer")
        .split("async fn record_failed_h3_grpc_dispatch(")
        .next()
        .expect("bounded native H3 gRPC dispatch-failure writer");
    let grace_helper = source
        .split("async fn await_h3_grpc_terminal_write_with_grace<F, E>(")
        .nth(1)
        .expect("native H3 gRPC terminal-write grace helper")
        .split("async fn send_h3_grpc_terminal_trailers<S>(")
        .next()
        .expect("bounded native H3 gRPC terminal-write grace helper");

    assert!(failure_writer.contains("await_h3_grpc_terminal_write_with_grace("));
    assert!(failure_writer.contains("abort_response_stream(stream)"));
    assert_eq!(
        relay
            .matches("await_h3_grpc_terminal_write_with_grace(")
            .count(),
        3,
        "the oversized-response, after_proxy and authorization-expiry terminal writes must all \
         be bounded before pump retirement"
    );
    assert!(
        relay
            .matches("abort_response_stream(&mut send_half)")
            .count()
            >= 2,
        "a failed or expired bounded terminal write must reset the response half"
    );
    assert!(grace_helper.contains("await_post_deadline_terminal_response_write(write)"));
}

#[test]
fn h3_native_grpc_bidi_open_is_pre_wire_and_splits() {
    let client = include_str!("../../../src/http3/client.rs");
    let opener = client
        .split("async fn do_open_bidi_backend_stream(")
        .nth(1)
        .expect("bidi opener")
        .split("/// Pooled entry point")
        .next()
        .expect("bounded bidi opener");
    assert!(
        opener.contains("stream.split()"),
        "the backend stream must be handed back already split"
    );
    for forbidden in ["send_data(", "finish()", "recv_response("] {
        assert!(
            !opener.contains(forbidden),
            "opening must stay pre-wire — no body write and no response read ({forbidden})"
        );
    }
    assert!(
        opener.contains("build_h3_backend_request_preserving_te("),
        "the duplex opener must share the `te: trailers` header rule with the \
         drain-then-read streaming path"
    );
    assert!(
        opener.contains("grpc_deadline_at: Option<tokio::time::Instant>")
            && opener.contains("headers,\n            grpc_deadline_at,"),
        "the request head must receive the receipt-anchored deadline after connection acquisition"
    );
    let pooled_openers = client
        .split("pub(crate) async fn open_bidi_backend_stream<")
        .nth(1)
        .unwrap()
        .split("/// Execute an HTTP/3 request, streaming the request body from a hyper")
        .next()
        .unwrap();
    assert_eq!(
        pooled_openers.matches("grpc_deadline_at,").count(),
        4,
        "direct and target pools must pass the same deadline on cached and cold opens"
    );
}

#[test]
fn h3_native_grpc_upload_fault_signalling_matches_the_h2_bridge() {
    use ferrum_edge::_test_support::{
        H3GrpcUploadFaultKind, h3_grpc_upload_fault_signal_for_test,
        h3_grpc_upload_fault_terminates_rpc_for_test,
    };

    assert_eq!(
        h3_grpc_upload_fault_signal_for_test(H3GrpcUploadFaultKind::Oversize),
        Some((8, "Request body exceeds maximum size")),
        "an oversized client upload is RESOURCE_EXHAUSTED"
    );
    assert_eq!(
        h3_grpc_upload_fault_signal_for_test(H3GrpcUploadFaultKind::MalformedTrailers),
        Some((3, "Malformed request trailers")),
        "undecodable trailing metadata is INVALID_ARGUMENT, not a server outage"
    );
    assert_eq!(
        h3_grpc_upload_fault_signal_for_test(H3GrpcUploadFaultKind::RequestTrailersTooLarge),
        Some((8, "Request header fields too large")),
        "oversized client request trailers are RESOURCE_EXHAUSTED, not a server outage"
    );
    assert_eq!(
        h3_grpc_upload_fault_signal_for_test(H3GrpcUploadFaultKind::MalformedBody),
        Some((3, "Malformed request body")),
        "a request DATA read the gateway refused is INVALID_ARGUMENT, not a client abort"
    );
    // Issue #6772: a client that reset or lost its upload cancelled the RPC; it
    // is never reported as a service outage (UNAVAILABLE / 14).
    assert_eq!(
        h3_grpc_upload_fault_signal_for_test(H3GrpcUploadFaultKind::ClientAbort),
        Some((1, "Client disconnected")),
    );
    // A stream the gateway ended itself is never laundered into a client
    // cancellation: it is the gateway's own UNAVAILABLE.
    assert_eq!(
        h3_grpc_upload_fault_signal_for_test(H3GrpcUploadFaultKind::GatewayTerminated),
        Some((14, "Request stream closed by the gateway")),
    );
    assert_eq!(
        h3_grpc_upload_fault_signal_for_test(H3GrpcUploadFaultKind::AuthorizationExpired),
        Some((16, "credential expired")),
        "an expired upload-pump authorization lifetime is UNAUTHENTICATED"
    );

    for terminating in [
        H3GrpcUploadFaultKind::ClientAbort,
        H3GrpcUploadFaultKind::MalformedTrailers,
        H3GrpcUploadFaultKind::RequestTrailersTooLarge,
        H3GrpcUploadFaultKind::MalformedBody,
        H3GrpcUploadFaultKind::GatewayTerminated,
        H3GrpcUploadFaultKind::Oversize,
        H3GrpcUploadFaultKind::AuthorizationExpired,
    ] {
        assert!(
            h3_grpc_upload_fault_terminates_rpc_for_test(terminating),
            "{terminating:?} must end the RPC"
        );
    }
    assert!(
        !h3_grpc_upload_fault_terminates_rpc_for_test(H3GrpcUploadFaultKind::BackendUploadHalted),
        "a gRPC server that stops reading the request once it has everything it \
         needs must NOT terminate a still-streaming response"
    );
    // A non-terminating fault has no client-visible signalling AT ALL, and the
    // type system says so: only `terminating()` mints a value carrying one, so
    // there is no dead `BackendUploadHalted` arm for a reader to mistake for a
    // live signalling decision.
    assert_eq!(
        h3_grpc_upload_fault_signal_for_test(H3GrpcUploadFaultKind::BackendUploadHalted),
        None,
        "a fault the response direction survives must not carry a gRPC status"
    );
    let src = include_str!("../../../src/http3/server.rs");
    let terminating_impl = src
        .split("impl H3GrpcTerminatingUploadFault {")
        .nth(1)
        .expect("terminating-fault impl")
        .split("\n}\n")
        .next()
        .expect("bounded terminating-fault impl");
    assert!(
        !terminating_impl.contains("BackendUploadHalted"),
        "the terminating-fault mappings must have no arm for the \
         non-terminating fault: {terminating_impl}"
    );
    assert!(
        terminating_impl.contains("fn as_pool_error("),
        "the pre-headers H3PoolError equivalence belongs to the proven-terminating \
         type, so its every arm is reachable"
    );
}

#[test]
fn h3_native_grpc_upload_fault_latches_the_first_observation() {
    use ferrum_edge::_test_support::{
        H3GrpcUploadFaultKind, h3_grpc_upload_fault_latches_first_for_test,
    };
    assert_eq!(
        h3_grpc_upload_fault_latches_first_for_test(
            H3GrpcUploadFaultKind::Oversize,
            H3GrpcUploadFaultKind::ClientAbort,
        ),
        H3GrpcUploadFaultKind::Oversize,
        "the first fault explains the RPC; a follow-on failure is its consequence"
    );
}

#[tokio::test]
async fn h3_native_grpc_terminating_upload_fault_wakes_the_relay() {
    use ferrum_edge::_test_support::{
        H3GrpcUploadFaultKind, h3_grpc_upload_fault_wakes_relay_for_test,
    };

    // Published BEFORE the relay ever polls the wait: `notify_one` stores a
    // permit, so the wakeup cannot be lost.
    assert!(
        h3_grpc_upload_fault_wakes_relay_for_test(H3GrpcUploadFaultKind::Oversize, true).await,
        "a fault latched before the wait is polled must still wake the relay"
    );
    assert!(
        h3_grpc_upload_fault_wakes_relay_for_test(H3GrpcUploadFaultKind::ClientAbort, false).await,
        "a fault latched while the relay waits must wake it"
    );
    assert!(
        h3_grpc_upload_fault_wakes_relay_for_test(
            H3GrpcUploadFaultKind::RequestTrailersTooLarge,
            true
        )
        .await,
        "an oversized request-trailer upload fault must wake the response relay"
    );
    assert!(
        h3_grpc_upload_fault_wakes_relay_for_test(
            H3GrpcUploadFaultKind::AuthorizationExpired,
            true
        )
        .await,
        "an authorization-expired upload fault must wake the response relay"
    );
    assert!(
        !h3_grpc_upload_fault_wakes_relay_for_test(
            H3GrpcUploadFaultKind::BackendUploadHalted,
            true
        )
        .await,
        "a non-terminating fault must leave the response relay streaming"
    );
}

/// A response-header wait that expires must be attributed by WHO the gateway was
/// waiting on, not by whether the client upload happened to be complete.
///
/// On the duplex relay an incomplete request can be either a healthy
/// bidirectional RPC or a client-streaming RPC whose backend legitimately waits
/// for request EOF. Earlier client progress cannot distinguish those cases: an
/// untrusted client can send one frame and then stall, so using that progress to
/// indict the backend would let the client poison shared health state.
#[test]
fn h3_native_grpc_header_wait_expiry_blames_the_party_it_waited_on() {
    use ferrum_edge::_test_support::{
        H3GrpcHeaderWaitScenario, H3GrpcUploadFaultKind,
        h3_grpc_header_wait_expiry_blames_backend_for_test as blames_backend,
    };

    // The backend is not even draining the upload it asked for.
    assert!(
        blames_backend(H3GrpcHeaderWaitScenario {
            blocked_on_backend: true,
            ..Default::default()
        }),
        "a pump parked on a backend write is waiting on the BACKEND"
    );

    // The backend closed the request direction itself and then never answered.
    assert!(
        blames_backend(H3GrpcHeaderWaitScenario {
            fault: Some(H3GrpcUploadFaultKind::BackendUploadHalted),
            ..Default::default()
        }),
        "a backend that stopped accepting the upload and then never sent HEADERS \
         is a dead backend, not a stalled client"
    );

    // The pre-duplex case still holds.
    assert!(
        blames_backend(H3GrpcHeaderWaitScenario {
            upload_complete: true,
            ..Default::default()
        }),
        "a completed upload leaves only the backend to wait on"
    );

    // Incomplete upload while parked on the frontend receive stays neutral. This
    // covers both a valid zero-message/trailers-only client-streaming RPC and a
    // client that sent one or more frames and then stopped without half-closing.
    assert!(
        !blames_backend(H3GrpcHeaderWaitScenario::default()),
        "a wait in which the client produced nothing is neutral for backend health"
    );

    // A terminating fault is client-caused even when the deadline ties with it.
    for client_fault in [
        H3GrpcUploadFaultKind::ClientAbort,
        H3GrpcUploadFaultKind::MalformedTrailers,
        H3GrpcUploadFaultKind::RequestTrailersTooLarge,
        H3GrpcUploadFaultKind::Oversize,
        H3GrpcUploadFaultKind::AuthorizationExpired,
    ] {
        assert!(
            !blames_backend(H3GrpcHeaderWaitScenario {
                fault: Some(client_fault),
                ..Default::default()
            }),
            "{client_fault:?} is client-caused and must stay health-neutral"
        );
    }
}

/// Historical client progress must not be used to blame the backend for a
/// response-header timeout: it is attacker-controlled and cannot distinguish a
/// bidirectional RPC from a client-streaming RPC waiting for request EOF.
#[test]
fn h3_native_grpc_header_wait_does_not_trust_client_progress() {
    let relay = native_h3_grpc_relay_source();
    assert!(
        !relay.contains("upload_progress_before_wait") && !relay.contains("upload.progress()"),
        "client-controlled historical progress must not drive backend health attribution"
    );
    let expiry = relay
        .split("await_deadline_first(dispatch_deadline_at, header_fut)")
        .nth(1)
        .expect("header-wait expiry arm")
        .split("let h3_resp = match head_result")
        .next()
        .expect("bounded header-wait expiry arm");
    assert!(
        expiry.contains("classify_h3_grpc_header_wait_expiry(&upload)"),
        "the expiry must be attributed through the current pump-owner classifier"
    );
    assert!(
        !expiry.contains("upload.is_complete()"),
        "the dispatch arm must use the centralized classifier rather than \
         re-implementing upload ownership ad hoc"
    );
}

#[test]
fn h3_native_grpc_trailer_phase_composes_the_authorization_plan() {
    let relay = native_h3_grpc_relay_source();
    let trailer = relay
        .split("if stream_done {")
        .nth(1)
        .expect("native H3 gRPC trailer phase")
        .split("pump_guard.retire().await")
        .next()
        .expect("bounded native H3 gRPC trailer phase");
    assert!(
        trailer.contains(
            "let trailer_bound = crate::proxy::auth_lifetime::ComposedAuthBound::compose("
        ),
        "the trailer wait must compose the captured authorization plan"
    );
    assert!(
        trailer.contains("trailer_bound.expired_authorization()"),
        "a withheld trailer must be attributed from the captured composition"
    );
    assert!(
        trailer.contains("await_deadline_first(trailer_wait_at, trailer_fut)"),
        "the trailer wait must refuse an already-elapsed composed bound before polling"
    );
    assert!(
        !trailer.contains("timeout_at(at, trailer_fut)"),
        "timeout_at polls the trailer future first"
    );
    assert!(
        trailer.contains("downstream_write_bound.deadline()"),
        "trailer and FIN writes must race the composed downstream bound"
    );
    assert!(
        trailer.contains("H3GrpcResponseFinish::DeadlineExceeded"),
        "parked trailer/FIN writes must remain observable as DeadlineExceeded"
    );
}

#[tokio::test(start_paused = true)]
async fn a_parked_h3_grpc_upload_commit_is_dropped_at_the_authorization_deadline() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use ferrum_edge::_test_support::{
        H3GrpcUploadAwaitOutcomeForTest, h3_grpc_upload_await_until_authorization_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::{StreamAuthDeadline, StreamAuthTermination};

    async fn gated_commit(
        release: tokio::sync::oneshot::Receiver<()>,
        emitted: Arc<AtomicBool>,
    ) -> &'static [u8] {
        let _ = release.await;
        emitted.store(true, Ordering::SeqCst);
        b"late"
    }

    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let emitted = Arc::new(AtomicBool::new(false));
    let emitted_commit = Arc::clone(&emitted);
    let plan = StreamAuthDeadline {
        at: tokio::time::Instant::now() + Duration::from_millis(20),
        termination: StreamAuthTermination::CredentialExpired,
    };
    let shutdown = tokio::sync::Notify::new();
    let raced = tokio::spawn(async move {
        h3_grpc_upload_await_until_authorization_for_test(
            Some(plan),
            &shutdown,
            gated_commit(release_rx, emitted_commit),
        )
        .await
    });
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    let _ = release_tx.send(());
    assert_eq!(
        raced.await.expect("join"),
        H3GrpcUploadAwaitOutcomeForTest::AuthorizationExpired(
            StreamAuthTermination::CredentialExpired
        )
    );
    assert!(
        !emitted.load(Ordering::SeqCst),
        "a parked backend DATA/trailer/FIN commit must not run after expiry"
    );
}

#[tokio::test(start_paused = true)]
async fn an_already_elapsed_h3_grpc_upload_commit_never_polls() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use ferrum_edge::_test_support::{
        H3GrpcUploadAwaitOutcomeForTest, h3_grpc_upload_await_until_authorization_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::{StreamAuthDeadline, StreamAuthTermination};

    let plan = StreamAuthDeadline {
        at: tokio::time::Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(tokio::time::Instant::now),
        termination: StreamAuthTermination::CredentialExpired,
    };
    let polled = Arc::new(AtomicBool::new(false));
    let polled_commit = Arc::clone(&polled);
    let shutdown = tokio::sync::Notify::new();
    let outcome = h3_grpc_upload_await_until_authorization_for_test(
        Some(plan),
        &shutdown,
        std::future::poll_fn(move |_| {
            polled_commit.store(true, Ordering::SeqCst);
            std::task::Poll::Ready(b"late")
        }),
    )
    .await;
    assert_eq!(
        outcome,
        H3GrpcUploadAwaitOutcomeForTest::AuthorizationExpired(
            StreamAuthTermination::CredentialExpired
        )
    );
    assert!(
        !polled.load(Ordering::SeqCst),
        "an already-elapsed plan must not poll a ready backend commit"
    );
}

#[tokio::test(start_paused = true)]
async fn an_exact_tie_on_a_ready_h3_grpc_upload_commit_is_expiry_first() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use ferrum_edge::_test_support::{
        H3GrpcUploadAwaitOutcomeForTest, h3_grpc_upload_await_until_authorization_for_test,
    };
    use ferrum_edge::proxy::auth_lifetime::{StreamAuthDeadline, StreamAuthTermination};

    let plan = StreamAuthDeadline {
        at: tokio::time::Instant::now() + Duration::from_millis(0),
        termination: StreamAuthTermination::CredentialExpired,
    };
    let polled = Arc::new(AtomicBool::new(false));
    let polled_commit = Arc::clone(&polled);
    let shutdown = tokio::sync::Notify::new();
    let outcome = h3_grpc_upload_await_until_authorization_for_test(
        Some(plan),
        &shutdown,
        std::future::poll_fn(move |_| {
            polled_commit.store(true, Ordering::SeqCst);
            std::task::Poll::Ready(b"tie")
        }),
    )
    .await;
    assert_eq!(
        outcome,
        H3GrpcUploadAwaitOutcomeForTest::AuthorizationExpired(
            StreamAuthTermination::CredentialExpired
        )
    );
    assert!(
        !polled.load(Ordering::SeqCst),
        "an exact-deadline tie must not commit a simultaneously-ready backend byte"
    );
}

#[tokio::test(start_paused = true)]
async fn a_withheld_h3_grpc_trailer_beyond_authorization_is_attributed_to_auth() {
    use std::time::Duration;

    use ferrum_edge::proxy::auth_lifetime::{
        ComposedAuthBound, StreamAuthDeadline, StreamAuthTermination,
    };

    let plan = StreamAuthDeadline {
        at: tokio::time::Instant::now() + Duration::from_millis(20),
        termination: StreamAuthTermination::CredentialExpired,
    };
    let bound = ComposedAuthBound::compose(None, Some(plan));
    tokio::time::advance(Duration::from_millis(20)).await;
    assert_eq!(
        bound.expired_authorization(),
        Some(StreamAuthTermination::CredentialExpired),
        "a withheld trailer with no protocol bound belongs to authorization"
    );
}

#[tokio::test(start_paused = true)]
async fn a_parked_h3_grpc_trailer_write_expires_under_authorization() {
    use std::time::Duration;

    use ferrum_edge::proxy::auth_lifetime::{
        ComposedAuthBound, StreamAuthDeadline, StreamAuthTermination,
    };

    let plan = StreamAuthDeadline {
        at: tokio::time::Instant::now() + Duration::from_millis(20),
        termination: StreamAuthTermination::CredentialExpired,
    };
    let bound = ComposedAuthBound::compose(None, Some(plan));
    let deadline = bound
        .deadline()
        .expect("authorization supplies the write bound");
    let task = tokio::spawn(async move {
        ferrum_edge::_test_support::stalled_h3_response_write_expires_for_test(deadline).await
    });
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    assert!(
        task.await.expect("join"),
        "a parked trailer/FIN write must not commit after authorization expiry"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(
        bound.expired_authorization(),
        Some(StreamAuthTermination::CredentialExpired)
    );
}

#[test]
fn h3_native_grpc_zero_data_trailer_uses_the_message_safe_rule() {
    let util = include_str!("../../../src/http3/stream_util.rs");
    let helper = util
        .split("fn grpc_deadline_can_send_terminal_status")
        .nth(1)
        .expect("shared message-safe rule helper must remain present")
        .split("\npub(crate) async fn await_response_write_before_deadline")
        .next()
        .expect("bounded message-safe rule helper");
    assert!(
        helper.contains("bytes_offered == 0"),
        "zero-DATA vs post-DATA trailer termination stays on the shared message-safe rule"
    );
    let relay = native_h3_grpc_relay_source();
    let trailer = relay
        .split("if stream_done {")
        .nth(1)
        .expect("native H3 gRPC trailer phase");
    assert!(
        trailer.contains("grpc_deadline_can_send_terminal_status("),
        "authorization trailer expiry must keep the zero-DATA vs post-DATA message-safe split"
    );
}

// --- Buffered native-H3 request bodies write under an IDLE watermark (#4055) -

const H3_AUTHORIZED_UPLOAD_FIN: &str = concat!(
    "await_h3_write_under_authorization(auth,proxy.backend_write_timeout_ms,",
    "upload.stream.finish(),\"finish\").await?;"
);

const H3_BUFFERED_UPLOAD_FIN: &str = concat!(
    "await_h3_client_write_with_timeout(proxy.backend_write_timeout_ms,",
    "upload.stream.finish(),\"finish\").await?;"
);

const H3_STANDALONE_FIN: &str = concat!(
    "await_h3_client_write_with_timeout(proxy.backend_write_timeout_ms,",
    "stream.finish(),\"finish\").await.map_err(anyhow::Error::new)?;"
);

/// The end of a pooled upload: the FIN landed, so the upload is complete.
const H3_UPLOAD_COMPLETED: &str = "upload.completed=true;Ok::<(),H3PoolError>(())";

/// A pooled upload runs in one `uploaded` future and this settles its result: a
/// backend that stopped the upload early may have answered, every other failure
/// propagates. A request whose body the caller still holds may be replayed.
const H3_BUFFERED_UPLOAD_SETTLED: &str =
    "upload.settle(uploaded).map_err(H3PoolError::with_replayable_body)?;drop(upload);";

const H3_STREAMED_UPLOAD_SETTLED: &str = "upload.settle(uploaded)?;drop(upload);";

/// `(label, region start, region end, FIN, what follows the FIN, how the upload
/// future is settled)`. The standalone client has no upload future.
#[allow(clippy::type_complexity)]
const H3_REQUEST_FIN_ENTRY_POINTS: [(&str, &str, &str, &str, &str, Option<&str>); 5] = [
    (
        "pooled buffered request",
        "async fn do_request(",
        "fn construct_streaming_request<'a>(",
        H3_BUFFERED_UPLOAD_FIN,
        H3_UPLOAD_COMPLETED,
        Some(H3_BUFFERED_UPLOAD_SETTLED),
    ),
    (
        "pooled streaming-response request",
        "async fn do_request_streaming(",
        "async fn do_request_streaming_body(",
        H3_AUTHORIZED_UPLOAD_FIN,
        H3_UPLOAD_COMPLETED,
        Some(H3_BUFFERED_UPLOAD_SETTLED),
    ),
    (
        "standalone Http3Client::request",
        "/// Send an HTTP/3 request to the specified backend.\n    pub async fn request(",
        "\n}\n\n/// Create a shared QUIC endpoint",
        H3_STANDALONE_FIN,
        "letresponse=recv_h3_final_response(&mutstream).await?;",
        None,
    ),
    (
        "streaming request body",
        "async fn do_request_streaming_body(",
        "async fn do_open_bidi_backend_stream(",
        H3_AUTHORIZED_UPLOAD_FIN,
        H3_UPLOAD_COMPLETED,
        Some(concat!(
            "upload.settle(uploaded)?;drop(upload);",
            "upload_complete.store(true,Ordering::Release);"
        )),
    ),
    (
        "incoming request body",
        "async fn forward_incoming_body_and_read_response(",
        "pub(crate) async fn request_streaming_body_under_authorization<",
        H3_AUTHORIZED_UPLOAD_FIN,
        H3_UPLOAD_COMPLETED,
        Some(H3_STREAMED_UPLOAD_SETTLED),
    ),
];

fn h3_request_fin_is_awaited_before_completion(
    function: &str,
    fin: &str,
    completion: &str,
    settled: Option<&str>,
) -> bool {
    let compact = compact_code(function);
    let Some(open_at) = compact.find('{') else {
        return false;
    };
    let Some((body, _)) = source_group(&compact, open_at) else {
        return false;
    };
    let completed_fin = format!("{fin}{completion}");
    // Where the FIN is a direct statement: the upload future when the entry
    // point has one, which must then be awaited and settled as a direct
    // statement of the function itself.
    let upload_scope = match settled {
        Some(settled) => {
            let upload = "letuploaded=async";
            let Some(upload_at) = body.find(upload) else {
                return false;
            };
            let Some((scope, _)) = source_group(body, upload_at + upload.len()) else {
                return false;
            };
            let settled_upload = format!("{upload}{{{scope}}}.await;{settled}");
            if !scope.ends_with(&completed_fin) || !direct_source_statement(body, &settled_upload) {
                return false;
            }
            scope
        }
        None => body,
    };
    body.matches(".finish()").count() == 1
        && direct_source_statement(upload_scope, &completed_fin)
        && [
            "upload.completed=true;",
            "upload_complete.store(true,Ordering::Release);",
        ]
        .iter()
        .all(|&marker| {
            body.matches(marker).count()
                == completion.matches(marker).count()
                    + settled.map_or(0, |settled| settled.matches(marker).count())
        })
}

#[test]
fn every_buffered_h3_entry_point_writes_through_the_shared_chunked_sender() {
    let client = include_str!("../../../src/http3/client.rs");
    for (label, anchor) in [
        ("pooled buffered request", "async fn do_request("),
        (
            "pooled streaming-response request",
            "async fn do_request_streaming(",
        ),
        (
            "integration/diagnostic client",
            "/// Send an HTTP/3 request to the specified backend.\n    pub async fn request(",
        ),
    ] {
        let entry = source_region(client, anchor, "\n    }\n");
        let finish = entry
            .find(".finish(),")
            .unwrap_or_else(|| panic!("{label} request FIN"));
        let entry = &entry[..finish];
        let uses_chunked_sender = if label == "pooled streaming-response request" {
            entry.contains("send_h3_buffered_body_under_authorization(")
        } else if label == "pooled buffered request" {
            entry.contains("send_h3_buffered_request_body(upload.stream, body,")
        } else {
            entry.contains(
                "send_h3_buffered_request_body(&mut stream, body, proxy.backend_write_timeout_ms)",
            )
        };
        assert!(
            uses_chunked_sender,
            "{label} must send its buffered body through the shared chunked sender"
        );
        assert!(
            !entry.contains("stream.send_data("),
            "{label} must not write the whole buffered body as one send_data under one deadline"
        );
    }

    let sender = source_region(
        client,
        "async fn send_h3_buffered_request_body<S>(",
        "/// The bounded slices a buffered native-H3 request body",
    );
    assert!(
        sender.contains("for chunk in H3BufferedBodyChunks::new(body)")
            && sender.contains("await_h3_client_write_with_timeout(")
            && sender.contains("stream.send_data(chunk),"),
        "each bounded slice must get its own write-timeout wrapper call"
    );
    let authorized_sender = source_region(
        client,
        "async fn send_h3_buffered_body_under_authorization<S>(",
        "async fn recv_h3_response_under_authorization(",
    );
    assert!(
        authorized_sender.contains("for chunk in H3BufferedBodyChunks::new(body)")
            && authorized_sender.contains("await_h3_write_under_authorization(")
            && authorized_sender.contains("stream.send_data(chunk),"),
        "the authorized sender must preserve chunk boundaries and per-write idle watermarks"
    );
    assert!(
        client.contains("Some(self.remaining.split_to(take))"),
        "slicing must stay zero-copy — `split_to` hands out a refcounted view"
    );
}

#[test]
fn every_h3_request_fin_is_awaited_and_error_propagated_before_upload_completion() {
    let client = include_str!("../../../src/http3/client.rs");
    // All three buffered entrypoints plus both streaming-upload siblings.
    // Match a complete statement in each function's own body, including the
    // await/error chain and completion, so `let _` cannot drop either result.
    for (label, start, end, fin, completion, settled) in H3_REQUEST_FIN_ENTRY_POINTS {
        let function = source_region(client, start, end);
        assert!(
            h3_request_fin_is_awaited_before_completion(function, fin, completion, settled),
            "{label} must await its watermark/authorization-bound FIN, propagate failure, \
             and only then complete its upload"
        );
    }
}

#[test]
fn the_h3_fin_source_guard_rejects_watermark_await_and_completion_bypasses() {
    let client = include_str!("../../../src/http3/client.rs");
    for (label, start, end, fin, completion, settled) in H3_REQUEST_FIN_ENTRY_POINTS {
        let function = compact_code(source_region(client, start, end));
        assert!(h3_request_fin_is_awaited_before_completion(
            &function, fin, completion, settled
        ));
        let future = fin.split(".await").next().expect("FIN future");
        for (mutation, replacement) in [
            (
                "disabled FIN watermark",
                fin.replace("proxy.backend_write_timeout_ms", "0"),
            ),
            ("unpolled FIN future", format!("let_={future};")),
            ("ignored FIN result", format!("let_={future}.await;")),
            ("assigned FIN", format!("let_={fin}")),
            ("conditional FIN", format!("if false{{{fin}}}")),
        ] {
            let mutated = function.replacen(fin, &replacement, 1);
            assert_ne!(mutated, function, "mutation must change {mutation}");
            assert!(
                !h3_request_fin_is_awaited_before_completion(&mutated, fin, completion, settled),
                "{label}: the source guard must reject {mutation}"
            );
        }
        if fin == H3_AUTHORIZED_UPLOAD_FIN {
            let mutated =
                function.replacen(fin, &fin.replace("(auth,", "(H3Authorization::none(),"), 1);
            assert_ne!(mutated, function);
            assert!(!h3_request_fin_is_awaited_before_completion(
                &mutated, fin, completion, settled
            ));
        }
        let mutated = function.replacen(
            &format!("{fin}{completion}"),
            &format!("{completion}{fin}"),
            1,
        );
        assert_ne!(mutated, function);
        assert!(!h3_request_fin_is_awaited_before_completion(
            &mutated, fin, completion, settled
        ));
        if let Some(settled) = settled {
            // An upload that failed must not go on to the response read.
            let mutated = function.replacen(
                settled,
                &format!("let_=upload.settle(uploaded);{settled}"),
                1,
            );
            assert_ne!(mutated, function);
            assert!(!h3_request_fin_is_awaited_before_completion(
                &mutated,
                fin,
                completion,
                Some(settled)
            ));
        }
        if completion.contains("upload.completed=true;") {
            let mutated = function.replacen(fin, &format!("upload.completed=true;{fin}"), 1);
            assert!(!h3_request_fin_is_awaited_before_completion(
                &mutated, fin, completion, settled
            ));
        }
    }
}

#[test]
fn the_buffered_h3_sender_slices_are_bounded_complete_and_in_order() {
    use ferrum_edge::_test_support::{
        h3_buffered_body_chunk_sizes_for_test, h3_buffered_body_chunks_are_complete_for_test,
        h3_buffered_send_chunk_bytes,
    };

    let chunk = h3_buffered_send_chunk_bytes();
    assert_eq!(
        h3_buffered_body_chunk_sizes_for_test(0),
        Vec::<usize>::new(),
        "an empty buffered body must write nothing at all"
    );
    assert_eq!(h3_buffered_body_chunk_sizes_for_test(1), vec![1]);
    assert_eq!(h3_buffered_body_chunk_sizes_for_test(chunk), vec![chunk]);
    assert_eq!(
        h3_buffered_body_chunk_sizes_for_test(chunk * 2 + 9),
        vec![chunk, chunk, 9],
        "every slice but the last must be exactly the bounded chunk size"
    );
    for len in [0, 1, chunk - 1, chunk, chunk + 1, chunk * 3 + 17] {
        assert!(
            h3_buffered_body_chunks_are_complete_for_test(len),
            "the slices of a {len}-byte body must reassemble to it byte for byte, in order"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_but_progressing_buffered_h3_upload_is_not_falsely_timed_out() {
    use ferrum_edge::_test_support::{
        h3_buffered_body_send_for_test, h3_buffered_send_chunk_bytes,
    };

    let chunk = h3_buffered_send_chunk_bytes();
    let total = chunk * 4 + 5;

    // Each write takes 600ms against an 800ms watermark: the WHOLE body takes
    // far longer than one interval, but no single write stalls for one. Before
    // the repair this was a single `send_data` under one 800ms deadline.
    assert_eq!(
        h3_buffered_body_send_for_test(total, 800, 600).await,
        Ok(vec![chunk, chunk, chunk, chunk, 5]),
        "a slow-but-progressing upload must reset the idle window on every slice"
    );

    // A genuine stall on the very first write still expires it.
    match h3_buffered_body_send_for_test(total, 800, 5_000).await {
        Err(message) => assert!(
            message.contains("backend request body write timeout after 800ms"),
            "unexpected write-timeout text: {message}"
        ),
        Ok(written) => panic!("a stalled write must not succeed, wrote {written:?}"),
    }

    // `0` stays unbounded: no timer, however long each write takes.
    assert_eq!(
        h3_buffered_body_send_for_test(chunk + 1, 0, 60_000).await,
        Ok(vec![chunk, 1]),
        "backend_write_timeout_ms == 0 must remain the unbounded operator opt-out"
    );
}

/// #4074 (finding M3): the H3 -> plain-HTTP PREBUFFERED arm used to hand
/// reqwest a reusable `Vec<u8>` and bound only the response-header wait, so a
/// buffering-forcing route (a request-body plugin, a mesh-tagged target, or an
/// early authenticate-body phase) pointed at a backend that accepts and never
/// reads reproduced #4055 on the H3 path alone.
///
/// It must now install the SAME gateway-owned buffered upload pump the H1/H2
/// buffered dispatches use, race that pump's typed terminal against the header
/// wait, and — because pumping makes reqwest's carrier streaming and so
/// disables reqwest's own `ProtocolNacks` replay — carry the buffered
/// protocol-NACK replay too.
#[test]
fn the_h3_prebuffered_plain_arm_writes_under_the_backend_write_watermark() {
    let cross = include_str!("../../../src/http3/cross_protocol.rs");
    let dispatch = cross
        .split("async fn dispatch_plain<S>(")
        .nth(1)
        .expect("cross-protocol plain dispatcher")
        .split("async fn dispatch_grpc<S>(")
        .next()
        .expect("bounded cross-protocol plain dispatcher");

    let install = dispatch
        .find("install_buffered_upload_write_watermark(")
        .expect("the prebuffered arm must install the shared buffered upload pump");
    let replay = dispatch
        .find("replay_after_protocol_nack(")
        .expect("the prebuffered arm must advance through the shared replay state");
    assert!(
        install < replay,
        "the pump must exist before the attempt that races it"
    );
    assert!(
        !dispatch.contains(".body(buffered_body.clone())"),
        "the prebuffered arm must not hand reqwest an unwatermarked buffer"
    );
    assert!(
        dispatch.contains("BufferedUploadReplay::capture("),
        "pumping disables reqwest's own protocol-NACK replay, so Ferrum must \
         retain the buffer and reproduce it"
    );

    // Precedence: the raced future is polled FIRST, so an authorization /
    // client deadline, a peer-gone, and a completed exchange all still win over
    // the write watermark. The watermark terminal is the LAST arm added, and it
    // is the typed 504 backend-timeout terminal, never a generic 502.
    // The raced wait's `Err(())` is the write watermark. The prebuffered arm
    // classifies it before acting on it, so the attempt is recorded at one
    // point (issue #5875), then answers it with the arm that follows. The raw
    // wait result is scoped to the classification block.
    let classification = dispatch
        .split("let attempt_end: PlainAttemptEnd<_> = {")
        .nth(1)
        .expect("the prebuffered arm must classify each attempt end")
        .split("let header_bound = loop {")
        .nth(1)
        .expect("the raced wait must be scoped to the classification")
        .split("match header_bound {")
        .nth(1)
        .expect("the prebuffered arm must bound its response headers");
    assert!(
        classification.contains("Err(()) => PlainAttemptEnd::WriteWatermark,"),
        "the write-watermark expiry must stay classified as its own attempt end"
    );
    // Slice the whole write-watermark arm, not just the tail after the
    // watermark field: the arm halts the request half BEFORE it emits the
    // attributing `warn!`, so a window opened at the watermark marker would
    // exclude the very call this asserts.
    let arm = dispatch
        .split("let send_result = match attempt_end {")
        .nth(1)
        .expect("the prebuffered arm must answer each attempt end")
        .split("PlainAttemptEnd::WriteWatermark => {")
        .nth(1)
        .expect("the prebuffered write-watermark terminal")
        .split("PlainAttemptEnd::HeaderTimeout => {")
        .next()
        .expect("bounded prebuffered write-watermark terminal");
    assert!(
        arm.contains("watermark = \"backend_write_timeout_ms\","),
        "the prebuffered write stall must attribute its own watermark"
    );
    assert!(
        arm.contains("write_plain_backend_timeout_terminal("),
        "a prebuffered write stall must use the shared 504 backend-timeout terminal"
    );
    assert!(
        arm.contains("halt_request_body(stream)"),
        "the H3 request half must be halted rather than left dangling"
    );

    // ONE absolute response-header instant, so a replay cannot re-arm the
    // operator's bound once per attempt.
    assert!(
        dispatch.contains("absolute_response_header_read_bound("),
        "the prebuffered header bound must be captured as one absolute instant"
    );
}

/// Issue #4112. A COMMITTED native-H3 streaming response must present a
/// `RESET_STREAM` on every exit that did not land its own FIN.
///
/// `quinn::SendStream::drop` implicitly `finish()`es a send half that was
/// neither finished nor reset, so a relay branch that merely stops writing —
/// an authorization expiry, a downstream write failure, a future early
/// `break`, or a task cancelled while parked in `send_data` — would otherwise
/// hand a stalled client a well-formed end of response on an authorization
/// failure.
///
/// The guard is deliberately the INVERSE of
/// `committed_response_requires_reset`: it resets unless a `finish()` proved
/// it returned `Ok`, so it cannot be defeated by a branch that forgets to
/// latch an error class.
#[test]
fn committed_native_h3_streaming_responses_reset_unless_a_finish_landed() {
    let stream_util = include_str!("../../../src/http3/stream_util.rs");

    assert!(
        stream_util.contains("pub(crate) struct CommittedH3ResponseStream<S: SendStream<Bytes>>"),
        "the committed-response send half must carry its own fail-closed type"
    );
    // Drop is the backstop a post-relay statement cannot provide: a request
    // task dropped while parked in `send_data` never reaches one.
    let drop_impl = stream_util
        .split("impl<S: SendStream<Bytes>> Drop for CommittedH3ResponseStream<S> {")
        .nth(1)
        .expect("the committed-response send half must reset on drop");
    assert!(
        drop_impl
            .split("}")
            .next()
            .is_some_and(|body| body.contains("settle_committed_terminal()")),
        "dropping a committed response send half must apply the fail-closed terminal"
    );
    let settle = stream_util
        .split("pub(crate) fn settle_committed_terminal(&mut self) {")
        .nth(1)
        .expect("the fail-closed terminal must be applicable before the relay's awaits");
    let settle_body = settle.split("\n    }").next().expect("bounded settle body");
    assert!(
        settle_body.contains("if self.clean_finish && !self.force_reset {"),
        "the terminal must be skipped only for a proven clean authorized FIN"
    );
    assert!(
        !settle_body.contains("reset_applied"),
        "a no-op abort must not latch a skip that Drop would honor; Drop retries stop_stream"
    );
    assert!(
        settle_body.contains("abort_response_stream(&mut self.stream)"),
        "the fail-closed terminal must RESET the send half"
    );
    assert!(
        stream_util.contains("pub(crate) fn abort_committed(&mut self) {"),
        "non-clean exits must latch force_reset so a later finish Ok cannot disarm"
    );
    let record = stream_util
        .split("pub(crate) fn record_clean_finish(&mut self) {")
        .nth(1)
        .expect("only an actual clean FIN may disarm the reset");
    let record_body = record.split("\n    }").next().expect("bounded record body");
    assert!(
        record_body.contains("if self.force_reset {"),
        "record_clean_finish must ignore a finish Ok after abort_committed (authorization-first)"
    );

    let server = include_str!("../../../src/http3/server.rs");
    assert!(
        server.contains("CommittedH3ResponseStream::new(stream)"),
        "the inline native-H3 streaming relay must own its committed send half"
    );
    assert!(
        server.contains("stream.settle_committed_terminal();"),
        "the relay must apply the terminal before its termination hooks await"
    );
    // Inside the guarded relay the reset is disarmed at exactly the sites where
    // a downstream `finish()` returned `Ok` — one per clean-completion latch,
    // and nowhere else.
    let relay = server
        .split("CommittedH3ResponseStream::new(stream)")
        .nth(1)
        .expect("the guarded relay must start at the wrap")
        .split("stream.settle_committed_terminal();")
        .next()
        .expect("the guarded relay must end at its explicit settle");
    let disarms = relay.matches("stream.record_clean_finish();").count();
    assert_eq!(
        disarms, 3,
        "only the three FIN-success sites (including a bodyless response) may disarm the reset"
    );
    assert_eq!(
        relay.matches("body_completed = true;").count(),
        disarms,
        "every clean-completion latch in the guarded relay must disarm the reset with it"
    );
    assert!(
        !relay.contains("abort_response_stream(&mut *stream)"),
        "guarded native-H3 resets must go through abort_committed so force_reset latches"
    );
    assert!(
        relay.contains("stream.abort_committed();"),
        "every non-clean exit in the native relay must latch force_reset"
    );
}

/// Issue #4125. The same fail-closed terminal, for the H3 streaming relay that
/// only BORROWS its send half.
///
/// `stream_h3_open_response_to_client` receives
/// `h3_stream: &mut RequestStream<..>` from the H3 request handler, so it
/// cannot move it into the owning `CommittedH3ResponseStream` #4112 added. The
/// refined and buffered-request streaming paths both relay through it (issue
/// #7190). It gets `BorrowedCommittedH3ResponseStream` instead: same inverted
/// predicate (reset UNLESS a `finish()` proved it returned `Ok`), same `Drop`
/// backstop for a task dropped while parked in `send_data`, and the same
/// explicit settle after the relay loop.
///
/// The relay has three authorized FIN-success sites: ordinary completion via
/// `finish_h3_response_with_backend_trailers`, the bodyless response branch, and
/// a response that a stream inspector ended. Each must pair its successful
/// finish with a clean-completion latch; all failure, expiry and cancellation
/// exits retain the fail-closed reset.
#[test]
fn committed_borrowed_h3_streaming_responses_reset_unless_a_finish_landed() {
    let stream_util = include_str!("../../../src/http3/stream_util.rs");

    assert!(
        stream_util.contains(
            "pub(crate) struct BorrowedCommittedH3ResponseStream<'a, S: SendStream<Bytes>>"
        ),
        "the borrowing relays need a fail-closed committed-response send half too"
    );
    assert!(
        stream_util.contains("stream: &'a mut RequestStream<S, Bytes>,"),
        "the borrowing guard must hold the send half by mutable borrow, not by value"
    );
    // Drop is the backstop a post-loop statement cannot provide: a request task
    // dropped while parked in `send_data` never reaches one. It matters more
    // here than for the owning guard, because the borrow outlives nothing —
    // the caller's `&mut` becomes usable again only once the terminal landed.
    let drop_impl = stream_util
        .split("impl<S: SendStream<Bytes>> Drop for BorrowedCommittedH3ResponseStream<'_, S> {")
        .nth(1)
        .expect("the borrowed committed-response send half must reset on drop");
    assert!(
        drop_impl
            .split("\n}")
            .next()
            .is_some_and(|body| body.contains("settle_committed_terminal()")),
        "dropping a borrowed committed response send half must apply the fail-closed terminal"
    );

    // The owning and the borrowing guard must decide the terminal the SAME way.
    // Two copies of the predicate is the drift risk this pins shut.
    let settle_bodies: Vec<&str> = stream_util
        .split("pub(crate) fn settle_committed_terminal(&mut self) {")
        .skip(1)
        .filter_map(|rest| rest.split("\n    }").next())
        .collect();
    assert_eq!(
        settle_bodies.len(),
        2,
        "exactly two committed-response guards may exist: the owning and the borrowing one"
    );
    for body in &settle_bodies {
        assert!(
            body.contains("if self.clean_finish && !self.force_reset {"),
            "the terminal must be skipped only for a proven clean authorized FIN"
        );
        assert!(
            !body.contains("reset_applied"),
            "a no-op abort must not latch a skip that Drop would honor; Drop retries stop_stream"
        );
        assert!(
            body.contains("abort_response_stream("),
            "the fail-closed terminal must RESET the send half"
        );
    }
    assert!(
        stream_util
            .contains("impl<'a, S: SendStream<Bytes>> BorrowedCommittedH3ResponseStream<'a, S> {"),
        "the borrowing guard must expose the same disarm/settle surface"
    );

    let server = include_str!("../../../src/http3/server.rs");
    // The guard has to be armed BEFORE the HEADERS commit, not after it: the
    // commit's own `ClientWriteFailed` / expiry arms are inside the region a
    // partially written HEADERS frame can already have committed.
    let relay_fn = "async fn stream_h3_open_response_to_client(";
    let body = server
        .split(relay_fn)
        .nth(1)
        .expect("the borrowing H3 streaming relay must still exist");
    let pre_commit = body
        .split("commit_authorized_streaming_response_headers(")
        .next()
        .expect("the relay must still commit its streaming response headers");
    assert!(
        pre_commit.contains("BorrowedCommittedH3ResponseStream::new(h3_stream)"),
        "{relay_fn} must arm the fail-closed terminal before it commits response headers"
    );

    let guarded_relays: Vec<&str> = server
        .split("BorrowedCommittedH3ResponseStream::new(h3_stream)")
        .skip(1)
        .collect();
    assert_eq!(
        guarded_relays.len(),
        1,
        "exactly the one borrowing H3 streaming relay may guard a committed send half"
    );
    // The buffered-request streaming path keeps no relay copy (issue #7190).
    let buffered_request_streaming = server
        .split("async fn proxy_to_backend_h3_streaming(")
        .nth(1)
        .expect("buffered-request streaming function")
        .split("\n}\n")
        .next()
        .expect("bounded buffered-request streaming function");
    assert!(
        buffered_request_streaming.contains("stream_h3_open_response_to_client(")
            && !buffered_request_streaming.contains("BorrowedCommittedH3ResponseStream::new("),
        "the buffered-request streaming path must relay through the shared guarded relay"
    );
    for relay in guarded_relays {
        let guarded = relay
            .split("h3_stream.settle_committed_terminal();")
            .next()
            .expect("each guarded relay must end at its explicit settle");
        let disarms = guarded.matches("h3_stream.record_clean_finish();").count();
        assert_eq!(
            disarms, 3,
            "only the ordinary, bodyless and inspector FIN-success sites may disarm the reset"
        );
        assert_eq!(
            guarded.matches("body_completed = true;").count(),
            disarms,
            "every clean-completion latch in a borrowing relay must disarm the reset with it"
        );
        // A bare `h3_stream` pass would be a use of the guard's target that
        // bypasses the guard's own borrow — every write site must go through it.
        assert!(
            !guarded.contains("abort_response_stream(h3_stream)"),
            "guarded relay resets must reborrow through the committed-response guard"
        );
        assert!(
            !guarded.contains("abort_response_stream(&mut *h3_stream)"),
            "guarded relay resets must go through abort_committed so force_reset latches"
        );
        assert!(
            guarded.contains("h3_stream.abort_committed();"),
            "every non-clean exit in a borrowing relay must latch force_reset"
        );
    }
}

// ---------------------------------------------------------------------------
// Issue #4261 — HTTP/3 declared-frame-length accumulation bound
// ---------------------------------------------------------------------------

/// The advertised `SETTINGS_MAX_FIELD_SECTION_SIZE` follows the operator's
/// configured header policy, floored so the peer's own control-stream frames
/// still fit, and never exceeds the QUIC varint range it has to be encoded in.
#[test]
fn h3_advertised_field_section_size_tracks_configured_header_policy() {
    use ferrum_edge::http3::config::{
        H3_MIN_FIELD_SECTION_SIZE, QUIC_VARINT_MAX_U64, h3_max_field_section_size,
    };

    // Default `FERRUM_MAX_HEADER_SIZE_BYTES` is carried through verbatim, not
    // advertised as VarInt::MAX (the pre-#4261 behaviour).
    assert_eq!(h3_max_field_section_size(32_768), 32_768);
    assert_ne!(h3_max_field_section_size(32_768), QUIC_VARINT_MAX_U64);

    // A very small configured limit is floored: Ferrum's own 431 check still
    // enforces the configured value exactly.
    assert_eq!(
        h3_max_field_section_size(64),
        H3_MIN_FIELD_SECTION_SIZE as u64
    );

    // Clamping only ever narrows.
    assert!(h3_max_field_section_size(usize::MAX) <= QUIC_VARINT_MAX_U64);
}

/// The receive-side buffered-frame ceiling sits above the advertised policy so
/// a field section that merely overshoots still reaches the graceful 431, and
/// stays inside the QUIC varint range.
#[test]
fn h3_buffered_frame_ceiling_leaves_the_graceful_431_reachable() {
    use ferrum_edge::http3::config::{
        QUIC_VARINT_MAX_U64, h3_max_buffered_frame_len, h3_max_field_section_size,
    };

    for configured in [64usize, 16_384, 32_768, 1_048_576] {
        let advertised = h3_max_field_section_size(configured);
        let ceiling = h3_max_buffered_frame_len(configured);
        assert!(
            ceiling > advertised,
            "the buffered-frame ceiling must exceed the advertised field-section \
             policy so an overshooting request is answered 431 rather than aborted \
             (configured={configured})"
        );
        assert!(ceiling <= QUIC_VARINT_MAX_U64);
    }

    // Saturation must not wrap into a small (or unrepresentable) ceiling.
    assert!(h3_max_buffered_frame_len(usize::MAX) <= QUIC_VARINT_MAX_U64);
    assert!(h3_max_buffered_frame_len(usize::MAX) > 0);
}

/// Backend response QPACK decoding has finite headroom above the frontend
/// request policy rather than inheriting the vendored `VarInt::MAX` default.
#[test]
fn h3_backend_response_field_section_size_is_finite_and_distinct() {
    use ferrum_edge::http3::config::{
        H3_BACKEND_RESPONSE_FIELD_SECTION_SIZE_CAP, QUIC_VARINT_MAX_U64,
        h3_backend_response_max_field_section_size, h3_max_buffered_frame_len,
        h3_max_field_section_size,
    };

    let request_limit = h3_max_field_section_size(32_768);
    let response_limit = h3_backend_response_max_field_section_size(32_768);
    assert!(response_limit > request_limit);
    assert_eq!(response_limit, h3_max_buffered_frame_len(32_768));
    assert_ne!(response_limit, QUIC_VARINT_MAX_U64);
    assert_eq!(
        h3_backend_response_max_field_section_size(usize::MAX),
        H3_BACKEND_RESPONSE_FIELD_SECTION_SIZE_CAP
    );
    let max_fields = h3_backend_response_max_field_section_size(usize::MAX) / 32;
    assert!(max_fields <= ferrum_edge::http3::config::H3_HEADER_MAP_MAX_FIELDS);
}

/// A header policy whose derived H3 limits could not be represented as QUIC
/// varints is a configuration error, not something silently clamped into a
/// bound the operator never asked for.
#[test]
fn h3_field_section_limits_refuse_an_unrepresentable_header_policy() {
    use ferrum_edge::http3::config::{H3_FIELD_SECTION_SIZE_CAP, validate_h3_field_section_limits};

    assert!(validate_h3_field_section_limits(32_768).is_ok());
    assert!(validate_h3_field_section_limits(0).is_ok());

    let err = validate_h3_field_section_limits(usize::MAX)
        .expect_err("an unrepresentable header policy must fail configuration admission");
    assert!(
        err.contains("FERRUM_MAX_HEADER_SIZE_BYTES"),
        "the refusal must name the offending variable: {err}"
    );

    // The stated boundary is exact. Issue #4538 made the field-count bound the
    // tighter of the two, so the admitted maximum is the field-section cap and
    // no longer `QUIC_VARINT_MAX_U64 / 2`.
    let largest_ok = H3_FIELD_SECTION_SIZE_CAP as usize;
    assert!(validate_h3_field_section_limits(largest_ok).is_ok());
    assert!(validate_h3_field_section_limits(largest_ok + 1).is_err());
}

/// Configuration admission actually runs the H3 varint check, so an
/// unrepresentable header policy cannot reach a serving listener.
#[test]
fn env_config_validation_screens_h3_field_section_limits() {
    let src = include_str!("../../../src/config/env_config.rs");
    assert!(
        src.contains("crate::http3::config::validate_h3_field_section_limits("),
        "EnvConfig::validate must refuse a header policy the H3 frontend cannot \
         advertise (issue #4261)"
    );
}

/// The H3 listener builder derives BOTH the advertised field-section size and
/// the receive-side buffered-frame ceiling from the same configured header
/// policy the H1 and H2 frontends use, and keeps the post-decode 431 as
/// defence in depth.
#[test]
fn h3_listener_builder_binds_frame_bounds_to_the_header_policy() {
    let src = include_str!("../../../src/http3/server.rs");
    let builder = src
        .split("let mut h3_conn = h3::server::builder()")
        .nth(1)
        .expect("H3 frontend builder must remain present")
        .split(".await?;")
        .next()
        .expect("bounded H3 frontend builder");

    assert!(
        builder.contains(".max_field_section_size(h3_max_field_section_size)"),
        "the H3 listener must advertise the enforced policy, not VarInt::MAX: {builder}"
    );
    assert!(
        builder.contains(".max_buffered_frame_len(h3_max_buffered_frame_len)"),
        "the H3 listener must bound the buffered non-DATA frame payload: {builder}"
    );

    assert!(
        src.contains(
            "crate::http3::config::h3_max_field_section_size(state.max_header_size_bytes)"
        ) && src.contains(
            "crate::http3::config::h3_max_buffered_frame_len(state.max_header_size_bytes)"
        ),
        "both H3 receive bounds must come from FERRUM_MAX_HEADER_SIZE_BYTES"
    );
    assert!(
        src.contains("if total_header_size > state.max_header_size_bytes {"),
        "the post-decode 431 check must survive as defence in depth"
    );
}

/// Production pooled H3 backend constructors opt into the declared-frame
/// ceiling, so a hostile or compromised upstream cannot accumulate an
/// over-declared HEADERS, CONTROL, PUSH, or unknown frame.
///
/// The decoded backend response limit is deliberately wider than the request
/// policy, but remains finite so compact QPACK cannot overflow HeaderMap.
#[test]
fn h3_backend_client_builder_binds_frame_ceiling_without_response_policy_drift() {
    let src = include_str!("../../../src/http3/client.rs");
    let pool_impl = src
        .split("impl Http3ConnectionPool {")
        .nth(1)
        .expect("Http3ConnectionPool impl must remain present")
        .split("\npub struct Http3Client {")
        .next()
        .expect("pool impl must end before the standalone Http3Client");

    assert!(
        !pool_impl.contains("h3::client::new("),
        "no production pooled H3 backend constructor may use unbounded \
         h3::client::new: {pool_impl}"
    );
    assert_eq!(
        pool_impl.matches("h3::client::builder()").count(),
        2,
        "both production H3 backend constructors must use the bounded client \
         builder"
    );

    for fn_name in ["create_connection", "create_connection_to_target"] {
        let body = src
            .split(&format!("async fn {fn_name}("))
            .nth(1)
            .unwrap_or_else(|| panic!("{fn_name} must remain present"))
            .split("\n    async fn ")
            .next()
            .unwrap_or_else(|| panic!("{fn_name} body must remain present"));
        let collapsed: String = body.split_whitespace().collect::<Vec<_>>().join(" ");

        assert!(
            collapsed.contains("crate::http3::config::h3_max_buffered_frame_len(")
                && collapsed.contains("self.env_config.max_header_size_bytes"),
            "{fn_name} must bound the buffered non-DATA frame payload from \
             FERRUM_MAX_HEADER_SIZE_BYTES: {body}"
        );
        assert!(
            collapsed.contains("h3::client::builder()")
                && collapsed.contains(
                    ".max_field_section_size(h3_backend_response_max_field_section_size)"
                )
                && collapsed.contains(".max_buffered_frame_len(h3_max_buffered_frame_len)"),
            "{fn_name} must opt into the bounded client builder: {body}"
        );
        assert!(
            collapsed.contains("crate::http3::config::h3_backend_response_max_field_section_size("),
            "{fn_name} must use the distinct bounded response field-section policy: {body}"
        );
        assert!(
            collapsed.contains(".send_grease(false)"),
            "{fn_name} must disable per-request GREASE: every request clones the \
             pooled SendRequest, and an h3 >= 0.0.9 backend closes a connection \
             that sends more than 4096 ignored frames per second: {body}"
        );
        assert!(
            !collapsed.contains("h3::client::new("),
            "{fn_name} must not regress to unbounded h3::client::new: {body}"
        );
    }
}

/// The vendored refusal must fire on the DECLARED length, before any payload
/// byte is buffered and before an accumulation target is armed.
///
/// Stock h3 0.0.9 already refuses HEADERS/PUSH_PROMISE above 1 MiB and SETTINGS
/// above 64 KiB this way; vendored patch 005 narrows both to the operator's
/// header policy. QUIC flow control caps bytes in flight, not cumulative
/// accumulation, because every read re-grants credit.
#[test]
fn h3_vendored_frame_decoder_refuses_oversized_declared_non_data_length() {
    let proto = include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/proto/frame.rs");
    let decode = proto
        .split("pub fn decode_bounded<T: Buf>(")
        .nth(1)
        .expect("vendored bounded frame decoder must remain present")
        .split("\nimpl<B> Encode for Frame<B>")
        .next()
        .expect("bounded vendored frame decoder");

    // Both buffered field/settings frame families compare the RAW u64 varint
    // against the configured ceiling, alongside upstream's fixed limit.
    assert!(
        decode.contains("if len > MAX_ENCODED_FIELD_FRAME || len > max_buffered_frame_len {")
            && decode.contains("if len > MAX_RECEIVED_SETTINGS || len > max_buffered_frame_len {"),
        "HEADERS/PUSH_PROMISE and SETTINGS must be refused above the configured \
         ceiling as well as upstream's limit: {decode}"
    );
    let last_cap_check = decode
        .rfind("len > max_buffered_frame_len")
        .expect("the declared length must be compared against the ceiling");
    let usize_cast = decode
        .find("let len = len as usize;")
        .expect("the checked usize narrowing must remain present");
    let take = decode
        .find("buf.take(len)")
        .expect("the payload take must remain present");
    assert!(
        last_cap_check < usize_cast && usize_cast < take,
        "the u64 comparison must precede the usize conversion and any payload take"
    );
    assert!(
        decode.contains("return Err(FrameError::ExcessiveLoad);"),
        "the refusal must be upstream's excessive-load error"
    );

    // DATA frames stream to the caller and must NOT be capped by the header
    // ceiling: request bodies legitimately exceed it.
    assert!(
        decode.contains("FrameType::DATA => return Ok(Frame::Data(PayloadLen(len))),"),
        "DATA payload length must not be bounded by the buffered-frame ceiling: {decode}"
    );
    // Unknown frames are skipped without buffering, under h3's per-connection
    // ignored-frame budget, so the ceiling deliberately does not apply.
    assert!(
        decode.contains("_ => return Err(FrameError::UnknownFrame { ty: ty.0, len }),"),
        "unknown frames must keep upstream's streaming skip: {decode}"
    );

    let frame = include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/frame.rs");
    let decoder = frame
        .split("pub struct FrameDecoder {")
        .nth(1)
        .expect("vendored FrameDecoder must remain present")
        .split("\n#[derive(Debug)]")
        .next()
        .expect("bounded vendored FrameDecoder");
    assert!(
        decoder.contains("max_buffered_frame_len: u64,"),
        "the decoder must carry the receive-side ceiling: {decoder}"
    );
    assert!(
        decoder.contains("Frame::decode_bounded(&mut cur, self.max_buffered_frame_len)"),
        "the decoder must decode under its ceiling, not with the unbounded entry point"
    );
    // The refusal arm must not fall through to `self.expected = Some(min)`.
    let refusal = decoder
        .split("Err(frame::FrameError::ExcessiveLoad) => {")
        .nth(1)
        .expect("the decoder must map the over-ceiling refusal")
        .split("\n                }")
        .next()
        .expect("bounded refusal arm");
    assert!(
        refusal.contains("FrameProtocolError::ExcessiveLoad") && !refusal.contains("self.expected"),
        "the refusal must surface a protocol error without arming accumulation: {refusal}"
    );
}

/// The refusal is a connection error of type `H3_EXCESSIVE_LOAD`, and it is
/// wired through every decoder the gateway owns: server request streams,
/// client response streams, AND the peer's unidirectional control/push streams.
#[test]
fn h3_vendored_frame_ceiling_maps_to_excessive_load_on_every_decoder() {
    let internal =
        include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/error/internal_error.rs");
    let mapping = internal
        .split("FrameProtocolError::ExcessiveLoad => InternalConnectionError {")
        .nth(1)
        .expect("the over-ceiling refusal must map to a connection error")
        .split("\n            },")
        .next()
        .expect("bounded mapping");
    assert!(
        mapping.contains("code: Code::H3_EXCESSIVE_LOAD"),
        "an over-ceiling declared length is resource exhaustion, not a malformed \
         frame: {mapping}"
    );

    let builder = include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/server/builder.rs");
    assert!(
        builder.contains("pub fn max_buffered_frame_len(&mut self, value: u64) -> &mut Self {")
            && builder.contains("self.config.max_buffered_frame_len = value;"),
        "server::builder() must expose the receive-side ceiling setter"
    );

    let client_builder =
        include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/client/builder.rs");
    assert!(
        client_builder
            .contains("pub fn max_buffered_frame_len(&mut self, value: u64) -> &mut Self {")
            && client_builder.contains("self.config.max_buffered_frame_len = value;")
            && client_builder
                .contains("max_buffered_frame_len: self.config.max_buffered_frame_len,"),
        "client::builder() must expose the receive-side ceiling setter and hand it \
         to SendRequest so pooled backend connections fail closed too"
    );

    let config = include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/config.rs");
    assert!(
        config.contains("pub(crate) max_buffered_frame_len: u64,")
            && config.contains(
                "max_buffered_frame_len: crate::frame::FrameDecoder::UNBOUNDED_FRAME_LEN,"
            ),
        "the ceiling must live on Config and default to stock upstream behaviour"
    );

    // Server request streams.
    let server_conn =
        include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/server/connection.rs");
    let accept = server_conn
        .split("pub async fn accept(&mut self)")
        .nth(1)
        .expect("server accept() must remain present")
        .split("\n    fn create_resolver_internal(")
        .next()
        .expect("bounded server accept()");
    assert!(
        accept.contains("FrameStream::with_max_buffered_frame_len(")
            && accept.contains("self.inner.config.max_buffered_frame_len,")
            && !accept.contains("FrameStream::new("),
        "accepted request streams must decode under the connection's ceiling: {accept}"
    );

    // Client response streams.
    let client_conn =
        include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/client/connection.rs");
    assert!(
        client_conn
            .contains("frame_stream.set_max_buffered_frame_len(self.max_buffered_frame_len);"),
        "response streams opened by SendRequest must decode under the ceiling"
    );

    // Unidirectional control / push streams.
    let conn = include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/connection.rs");
    let collapsed_conn: String = conn.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        collapsed_conn
            .contains("AcceptRecvStream::new( stream, self.config.max_buffered_frame_len, )"),
        "unidirectional streams must inherit the connection's ceiling"
    );
    let stream = include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/stream.rs");
    let into_stream = stream
        .split("pub fn into_stream(self) -> AcceptedRecvStream<S, B> {")
        .nth(1)
        .expect("uni-stream resolution must remain present")
        .split("\n    }")
        .next()
        .expect("bounded uni-stream resolution");
    assert_eq!(
        into_stream
            .matches("FrameStream::with_max_buffered_frame_len(")
            .count(),
        2,
        "both frame-decoded uni-stream types (CONTROL, PUSH) must carry the \
         ceiling: {into_stream}"
    );
    assert!(
        !into_stream.contains("FrameStream::new("),
        "no frame-decoded uni-stream may fall back to the unbounded decoder"
    );
}

/// The vendored behavioural regressions that must survive retirement of the
/// vendor patch. Named here so removing them is a visible change to a
/// repository-owned contract, not a silent vendor-directory deletion.
#[test]
fn h3_vendored_frame_ceiling_behavioural_regressions_are_present() {
    let frame = include_str!("../../../vendor/h3-0.0.9-ferrum-patched/src/frame.rs");
    for name in [
        "fn ferrum_max_buffered_frame_len_refuses_declared_headers_before_buffering()",
        "fn ferrum_default_frame_decoder_keeps_upstream_limits_only()",
        "fn ferrum_max_buffered_frame_len_refuses_declared_settings_before_buffering()",
        "fn ferrum_max_buffered_frame_len_never_widens_the_upstream_limit()",
        "fn ferrum_headers_frame_at_the_max_buffered_frame_len_is_accepted()",
        "fn ferrum_headers_frame_one_byte_over_the_max_buffered_frame_len_is_refused()",
        "fn ferrum_data_frame_length_is_not_bounded_by_max_buffered_frame_len()",
        "fn ferrum_unknown_frame_is_skipped_not_bounded_by_max_buffered_frame_len()",
        "fn ferrum_frame_stream_refuses_declared_frame_above_the_ceiling()",
    ] {
        assert!(
            frame.contains(name),
            "vendored behavioural regression {name} must survive (issue #4261); \
             CI runs it via `cargo test --manifest-path \
             vendor/h3-0.0.9-ferrum-patched/Cargo.toml --lib frame`"
        );
    }
}
/// Issue #4363. Native PLAIN H3 streaming relays must fail closed on an
/// authorization / backend-EOS race: biased auth-first `select!`, a captured-plan
/// check before `finish()`, and the trailer read under the same plan.
///
/// Unbiased `select!` listed `recv_data` first. When backend EOS and the
/// captured deadline were both ready, `Ok(None)` won, `h3-quinn`'s synchronous
/// `poll_finish` FINned, and a stalled client observed `recv_data() == Ok(None)`
/// after the credential had already been counted as expired.
#[test]
fn native_plain_h3_streaming_relays_are_authorization_first_at_backend_eos() {
    let server = include_str!("../../../src/http3/server.rs");
    let stream_util = include_str!("../../../src/http3/stream_util.rs");

    assert!(
        stream_util.contains("pub(crate) fn captured_authorization_elapsed("),
        "backend EOS must consult the captured Instant, not re-derive a plan"
    );

    let trailer_helper = server
        .split("async fn finish_h3_response_with_backend_trailers<S>(")
        .nth(1)
        .expect("trailer/FIN helper")
        .split("/// Start the HTTP/3 listener")
        .next()
        .expect("bounded trailer helper");
    assert!(
        trailer_helper.contains("await_deadline_first("),
        "recv_trailers must race the captured authorization plan, not only backend_read_timeout_ms"
    );
    assert!(
        trailer_helper.contains("auth_deadline.map(|plan| plan.at)"),
        "the trailer-read bound must be the captured Instant"
    );

    let owning = server
        .split("CommittedH3ResponseStream::new(stream)")
        .nth(1)
        .expect("owning native relay")
        .split("stream.settle_committed_terminal();")
        .next()
        .expect("bounded owning relay");
    assert_plain_relay_authorization_first(owning, "h3_resp.recv_stream.recv_data()");

    let borrowed: Vec<&str> = server
        .split("BorrowedCommittedH3ResponseStream::new(h3_stream)")
        .skip(1)
        .map(|relay| {
            relay
                .split("h3_stream.settle_committed_terminal();")
                .next()
                .expect("bounded borrowing relay")
        })
        .collect();
    assert_eq!(
        borrowed.len(),
        1,
        "exactly the one borrowing H3 streaming relay may guard a committed send half"
    );
    assert_plain_relay_authorization_first(borrowed[0], "recv_stream.recv_data()");
}

fn assert_plain_relay_authorization_first(relay: &str, recv_data: &str) {
    let select = relay
        .split("tokio::select! {")
        .nth(1)
        .expect("plain streaming select");
    let auth = select
        .find("_ = &mut auth_deadline_sleep")
        .expect("authorization arm");
    let data = select
        .find(recv_data)
        .unwrap_or_else(|| panic!("backend DATA arm `{recv_data}`"));
    assert!(
        select[..auth].contains("biased;"),
        "plain native-H3 select must be biased so authorization wins an exact tie"
    );
    assert!(
        auth < data,
        "simultaneously-ready backend EOS must lose to the captured authorization deadline"
    );
    let eos = relay
        .find("captured_authorization_elapsed(auth_deadline_plan)")
        .expect("backend EOS must consult the captured plan before finish");
    let finish = relay
        .find("finish_h3_response_with_backend_trailers(")
        .expect("trailer/FIN helper call");
    assert!(
        eos < finish,
        "a spent captured plan must abort before finish_h3_response_with_backend_trailers"
    );
}

/// Stack-budget invariant for the one generic H3 request future.
///
/// `handle_h3_request` is what every HTTP/3 stream — Plain, gRPC, WebSocket,
/// CONNECT-UDP — is polled through. At `opt-level = 0` each future awaited
/// inline in it gets its own fixed frame slot with no sharing between
/// branches, so the frame is the SUM of those futures and is charged to every
/// request whether or not its branch runs. The largest dispatch relays must
/// therefore stay behind `#[inline(never)]` boxing factories, exactly as
/// `boxed_handle_h3_connect_udp`, `boxed_proxy_h3_plain_http_mesh_buffered`
/// and `cross_protocol::run` already do. Re-inlining one of them overflowed a
/// 2 MiB Tokio worker on the `functional_h3_plain_*` mesh-mTLS tests.
#[test]
fn h3_request_handler_boxes_its_largest_dispatch_relays() {
    let src = include_str!("../../../src/http3/server.rs");
    let handler = src
        .split("async fn handle_h3_request(")
        .nth(1)
        .expect("handle_h3_request must exist")
        .split("async fn run_h3_backend_path_plugins_or_send_reject(")
        .next()
        .expect("handle_h3_request must remain bounded");

    for name in [
        "boxed_dispatch_grpc_native_h3",
        "boxed_proxy_to_backend_h3_refined_response",
        "boxed_proxy_to_backend_h3_streaming",
        "boxed_run_authentication_phase_with_envelope",
    ] {
        let relay = name.strip_prefix("boxed_").expect("factory naming");
        let relay_call = format!("{relay}(");
        let factory_call = format!("{name}(");
        assert!(
            handler.contains(factory_call.as_str()),
            "{factory_call} must remain the call shape inside handle_h3_request"
        );
        // Every relay call inside the handler must be the tail of a factory
        // call; equal counts is exactly that statement.
        assert_eq!(
            handler.matches(relay_call.as_str()).count(),
            handler.matches(factory_call.as_str()).count(),
            "{relay_call} must not be awaited inline in handle_h3_request"
        );

        let attributed = format!("#[inline(never)]\nfn {name}<");
        assert!(
            src.contains(attributed.as_str()),
            "{name} must stay an out-of-line boxing factory"
        );

        // The factory boxes a thin `async move` trampoline, not the relay
        // future itself: `Box::pin(relay(..))` would still materialize the
        // relay as a stack temporary in the factory's own frame.
        let signature = format!("fn {name}<");
        let body = src
            .split(signature.as_str())
            .nth(1)
            .expect("boxing factory must exist")
            .split("\n}\n")
            .next()
            .expect("boxing factory must be bounded");
        assert!(
            body.contains("Box::pin(async move {"),
            "{name} must box an async trampoline, not a directly built relay future"
        );
    }

    // The streaming gRPC bridge is awaited from `handle_h3_request` as well;
    // its factory lives beside the bridge in `cross_protocol.rs`.
    let bridge = include_str!("../../../src/http3/cross_protocol.rs");
    assert!(
        handler.contains("cross_protocol::boxed_dispatch_grpc_streaming("),
        "the streaming gRPC bridge must be entered through its boxing factory"
    );
    assert!(
        !handler.contains("cross_protocol::dispatch_grpc_streaming("),
        "dispatch_grpc_streaming must not be awaited inline in handle_h3_request"
    );
    assert!(
        bridge.contains("#[inline(never)]\npub(crate) fn boxed_dispatch_grpc_streaming<"),
        "boxed_dispatch_grpc_streaming must stay an out-of-line boxing factory"
    );
    let streaming_factory = bridge
        .split("fn boxed_dispatch_grpc_streaming<")
        .nth(1)
        .expect("streaming gRPC boxing factory must exist")
        .split("\n}\n")
        .next()
        .expect("streaming gRPC boxing factory must be bounded");
    assert!(
        streaming_factory.contains("Box::pin(async move {"),
        "boxed_dispatch_grpc_streaming must box an async trampoline"
    );

    // The H3 WebSocket bridge is awaited from `handle_h3_request` as well; its
    // factory lives beside the handler in `websocket.rs`.
    let websocket = include_str!("../../../src/http3/websocket.rs");
    assert!(
        handler.contains("crate::http3::websocket::boxed_handle_h3_websocket("),
        "the H3 WebSocket bridge must be entered through its boxing factory"
    );
    assert!(
        !handler.contains("crate::http3::websocket::handle_h3_websocket("),
        "handle_h3_websocket must not be awaited inline in handle_h3_request"
    );
    assert!(
        websocket.contains("#[inline(never)]\npub(crate) fn boxed_handle_h3_websocket("),
        "boxed_handle_h3_websocket must stay an out-of-line boxing factory"
    );
    let websocket_factory = websocket
        .split("fn boxed_handle_h3_websocket(")
        .nth(1)
        .expect("H3 WebSocket boxing factory must exist")
        .split("\n}\n")
        .next()
        .expect("H3 WebSocket boxing factory must be bounded");
    assert!(
        websocket_factory.contains("Box::pin(async move {"),
        "boxed_handle_h3_websocket must box an async trampoline"
    );

    // The charged request-body phases (the normalizer chain and the transform
    // chain, each with its decode-charge handoff scope) are entered through
    // boxing factories from the handler and the bridge, never inline.
    const NORMALIZE: &str = "apply_buffered_request_body_normalization_before_before_proxy(";
    const TRANSFORM: &str = "apply_request_body_plugins_with_context(";
    for (relay, source) in [
        (NORMALIZE, handler),
        (TRANSFORM, handler),
        (TRANSFORM, bridge),
    ] {
        let factory_call = format!("boxed_{relay}");
        assert!(
            source.contains(factory_call.as_str()),
            "{relay} must be entered through its boxing factory"
        );
        assert_eq!(
            source.matches(relay).count(),
            source.matches(factory_call.as_str()).count(),
            "{relay} must not be awaited inline on an H3 request path"
        );
    }
    let proxy = include_str!("../../../src/proxy/mod.rs");
    for relay in [NORMALIZE, TRANSFORM] {
        let name = relay.trim_end_matches('(');
        let attributed = format!("#[inline(never)]\npub(crate) fn boxed_{name}<");
        assert!(
            proxy.contains(attributed.as_str()),
            "boxed_{name} must stay an out-of-line boxing factory"
        );
        let signature = format!("fn boxed_{name}<");
        let body = proxy
            .split(signature.as_str())
            .nth(1)
            .expect("request-body phase factory")
            .split("\n}\n")
            .next()
            .expect("bounded request-body phase factory");
        assert!(
            body.contains("Box::pin(async move {"),
            "boxed_{name} must box an async trampoline"
        );
    }

    // Every bridge upload refusal goes through its boxing factory, so no
    // bridge dispatcher carries the reject pipeline as a frame slot.
    assert!(
        !bridge.contains("Box::pin(write_bridge_upload_refusal("),
        "a call-site Box::pin still materializes the refusal on the caller's stack"
    );
    assert!(
        bridge.contains("#[inline(never)]\nfn boxed_write_bridge_upload_refusal<"),
        "boxed_write_bridge_upload_refusal must stay an out-of-line boxing factory"
    );
    let refusal_factory = bridge
        .split("fn boxed_write_bridge_upload_refusal<")
        .nth(1)
        .expect("bridge refusal boxing factory")
        .split("\n}\n")
        .next()
        .expect("bounded bridge refusal boxing factory");
    assert!(
        refusal_factory.contains("Box::pin(async move {"),
        "boxed_write_bridge_upload_refusal must box an async trampoline"
    );
}

/// Issue #5819: the HTTP/3 cross-protocol plain bridge counts gRPC request
/// messages on every request-body arm, in the upload's own framing, so a
/// pass-through gRPC-Web upload counts its decoded message frames and never its
/// trailer frame or its `grpc-web-text` base64. The native gRPC dispatch keeps
/// its native-framing counters.
#[test]
fn h3_plain_bridge_counts_request_messages_in_the_upload_framing() {
    let source = include_str!("../../../src/http3/cross_protocol.rs");
    let run_inner = source
        .split("async fn run_inner<S>(")
        .nth(1)
        .expect("cross-protocol entry")
        .split("\n}\n")
        .next()
        .expect("bounded cross-protocol entry");
    let plain_arm = run_inner
        .split("HttpFlavor::Plain => {")
        .nth(1)
        .expect("plain arm")
        .split("boxed_dispatch_plain(")
        .next()
        .expect("plain arm before dispatch");
    let unprepared = "if !request_body_prepared && let Some(body) = prebuffered_body.as_deref() {";
    assert!(
        plain_arm.contains(unprepared)
            && plain_arm.contains("record_request_grpc_message_count(ctx, body);"),
        "an unprepared prebuffered plain body is counted once, in its own framing"
    );

    let dispatch = source
        .split("async fn dispatch_plain<S>(")
        .nth(1)
        .expect("cross-protocol plain dispatcher")
        .split("async fn dispatch_grpc<S>(")
        .next()
        .expect("bounded cross-protocol plain dispatcher");
    let mesh_drain = dispatch
        .split("drain_h3_body(stream, upload, &mut mesh_upload_charge),")
        .nth(1)
        .expect("mesh-egress upload drain")
        .split("(Some(body), len)")
        .next()
        .expect("drained mesh-egress body");
    assert!(
        mesh_drain.contains("record_request_grpc_message_count(ctx, &body);"),
        "the drained mesh-egress body is counted in its own framing"
    );

    let compact: String = dispatch.chars().filter(|c| !c.is_whitespace()).collect();
    let tap =
        "letmutreader_grpc_tap=crate::plugins::grpc_web::request_stream_grpc_message_tap(ctx);";
    assert!(
        compact.contains(tap),
        "the streamed upload carries the framing-aware message tap"
    );
    let position = |needle: &str| {
        dispatch
            .find(needle)
            .unwrap_or_else(|| panic!("streamed upload reader: missing `{needle}`"))
    };
    let chunk = position("let body_bytes = chunk.copy_to_bytes(len);");
    let copy = position("reader_grpc_tap.as_ref().map(|_| body_bytes.clone())");
    let send = position("res = tx.send(Ok(body_bytes)) => res,");
    let count = position("tap.push(metric_data);");
    assert!(
        chunk < copy && copy < send && send < count,
        "a streamed chunk is counted only after it is handed to the backend body"
    );
    assert!(
        !dispatch.contains("GrpcLengthPrefixedScanner::default()")
            && !dispatch.contains("record_native_grpc_message_count("),
        "the plain bridge never reads a pass-through upload as native framing"
    );

    let grpc = source
        .split("async fn dispatch_grpc<S>(")
        .nth(1)
        .expect("cross-protocol gRPC dispatcher");
    assert!(
        grpc.contains("record_native_grpc_message_count("),
        "the native gRPC dispatch keeps its native-framing counter"
    );
}

#[test]
fn h3_plain_authorization_failure_write_is_bounded_before_guard_settlement() {
    let source = include_str!("../../../src/http3/server.rs");
    let writer = source
        .split("async fn send_h3_backend_failure_response(")
        .nth(1)
        .expect("plain failure writer")
        .split("/// Send an HTTP/3 rejection response with custom headers.")
        .next()
        .expect("bounded failure writer");
    assert!(writer.contains("authorization_termination_latch().observed().is_some()"));
    assert!(writer.contains("await_post_deadline_terminal_response_write(write)"));
    assert!(writer.contains("abort_response_stream(stream)"));
    assert!(writer.contains("halt_request_body(stream)"));
    let branch = source
        .split("// ===== STREAMING REQUEST + RESPONSE PATH =====")
        .nth(1)
        .expect("native streaming dispatch")
        .split("let backend_admission_response_elapsed =")
        .next()
        .expect("dispatch failure branch");
    let latch = branch
        .rfind("record_authorization_termination_once(")
        .expect("typed expiry latch");
    let write = branch
        .rfind("send_h3_backend_failure_response(")
        .expect("terminal write");
    let permits = branch
        .rfind("record_h3_backend_admission_outcome(")
        .expect("admission release");
    let connections = branch
        .rfind("drop(lb_connection_guard)")
        .expect("connection release");
    let summary = branch
        .rfind("let summary = TransactionSummary {")
        .expect("actual summary");
    assert!(latch < write && write < permits && permits < connections && connections < summary);
    assert!(branch.contains("body_completed: reject_sent"));
}

/// Issue #7157: the inline native-H3 streaming path's oversized-upload `413`
/// and oversized declared-response `502` exits emit a `TransactionSummary`
/// (access logs and log-sink plugins) and count once, after the log, like the
/// dispatch-failure arm beside them.
#[test]
fn h3_native_streaming_oversize_exits_log_a_transaction_summary() {
    let source = include_str!("../../../src/http3/server.rs");
    let streaming = source
        .split("// ===== STREAMING REQUEST + RESPONSE PATH =====")
        .nth(1)
        .expect("native streaming dispatch");

    let upload = streaming
        .split(
            "== Some(crate::http3::client::H3ClientRequestFault::BodyTooLarge)\n                {",
        )
        .nth(1)
        .expect("oversized upload arm")
        .split("return Ok(());")
        .next()
        .expect("bounded oversized upload arm");
    let write = upload
        .find("StatusCode::PAYLOAD_TOO_LARGE")
        .expect("413 write");
    let summary = upload
        .find("response_status_code: 413,")
        .expect("413 transaction summary");
    let log = upload
        .find("crate::plugins::log_with_mirror(")
        .expect("413 summary is logged");
    let count = upload
        .find("record_request(&state, 413);")
        .expect("413 is counted");
    assert!(write < summary && summary < log && log < count);
    assert_eq!(upload.matches("record_request(").count(), 1);

    let response = streaming
        .split("\"HTTP/3 backend response body exceeds configured size limit\"")
        .nth(1)
        .expect("oversized declared response arm")
        .split("return Ok(());")
        .next()
        .expect("bounded oversized declared response arm");
    let write = response
        .find("send_h3_response_too_large(")
        .expect("502 write");
    // The status written: the gateway's `502`, or the authorization terminal
    // the reject-path decorators selected (#7857).
    assert!(response.contains("size_reject.map_or(502, |status| status.as_u16())"));
    let summary = response
        .find("response_status_code: size_reject_status,")
        .expect("502 transaction summary");
    let log = response
        .find("crate::plugins::log_with_mirror(")
        .expect("502 summary is logged");
    let count = response
        .find("record_request(&state, size_reject_status);")
        .expect("502 is counted");
    assert!(write < summary && summary < log && log < count);
    assert!(response.contains("error_class: Some(crate::retry::ErrorClass::ResponseBodyTooLarge)"));
}

/// Issues #7156 / #7157: the H3 invalid-backend-path exit and the native-H3
/// "mesh transport dispatch required" `502` write a rejection log under their
/// own compiled-in phase (the same phase H1/H2 uses for the invalid path), with
/// the client's original path, before the request is counted.
#[test]
fn h3_internal_reject_exits_log_their_phase_before_counting() {
    let server = include_str!("../../../src/http3/server.rs");
    let handler = server
        .split("async fn handle_h3_request(")
        .nth(1)
        .expect("H3 request handler")
        .split("\nfn h3_grpc_intended_refusal_exempts(")
        .next()
        .expect("bounded H3 request handler");

    let invalid_path = handler
        .split("let backend_url = match build_h3_backend_url_for_flavor(")
        .nth(1)
        .expect("H3 backend URL build")
        .split("return Ok(());")
        .next()
        .expect("bounded invalid backend path arm");
    let mesh_dispatch = handler
        .split(
            "\"native H3 dispatch: refusing direct dial to a target requiring another transport\"",
        )
        .nth(1)
        .expect("native-H3 mesh dispatch refusal")
        .split("return Ok(());")
        .next()
        .expect("bounded mesh dispatch refusal");

    for (arm, phase) in [
        (
            invalid_path,
            "crate::diagnostic_ref::INVALID_BACKEND_PATH_PHASE",
        ),
        (
            mesh_dispatch,
            "crate::diagnostic_ref::MESH_TRANSPORT_DISPATCH_REQUIRED_PHASE",
        ),
    ] {
        let log = arm
            .find("crate::proxy::boxed_log_rejected_request_with_path(")
            .expect("the exit is logged out of line");
        let logged_phase = arm.find(phase).expect("the exit logs its own phase");
        let original_path = arm
            .find("Some(&original_request_path)")
            .expect("the exit logs the client's original path");
        let count = arm.find("record_request(").expect("the exit is counted");
        assert!(log < logged_phase && logged_phase < original_path && original_path < count);
        assert_eq!(arm.matches("record_request(").count(), 1);
    }
}

/// Issue #7158: once `handle_h3_request` rebases `path` for an Istio
/// `rewrite.uri` / `mesh_route_dispatch` override, every rejection and
/// transaction summary records the client's original path, as H1/H2 does. The
/// rejection-log funnel falls back to the rewritten `ctx.path` when no path is
/// passed, so no post-rewrite site may use the path-less entry points, and the
/// two shared reject helpers carry the original path into their log.
#[test]
fn h3_post_rewrite_rejections_log_the_original_request_path() {
    let server = include_str!("../../../src/http3/server.rs");
    let handler = server
        .split("async fn handle_h3_request(")
        .nth(1)
        .expect("H3 request handler")
        .split("\nfn h3_grpc_intended_refusal_exempts(")
        .next()
        .expect("bounded H3 request handler");
    let after_rewrite = handler
        .split("let original_request_path = path.clone();")
        .nth(1)
        .expect("the handler captures the original path before the rewrite");
    assert!(
        after_rewrite.contains("crate::proxy::rebase_route_override_path("),
        "the capture must precede the route-override rebase"
    );
    for path_less in [
        "log_rejected_request(",
        "log_pre_backend_rejected_request(",
        "request_path: path.clone()",
    ] {
        assert!(
            !after_rewrite.contains(path_less),
            "a post-rewrite H3 rejection must not record the rewritten path via `{path_less}`"
        );
    }
    assert_eq!(
        after_rewrite
            .matches("run_h3_backend_admission_or_send_reject(")
            .count(),
        after_rewrite
            .split("run_h3_backend_admission_or_send_reject(")
            .skip(1)
            .filter(|call| {
                call.split(".await?")
                    .next()
                    .is_some_and(|args| args.contains("Some(&original_request_path)"))
            })
            .count(),
        "every post-rewrite backend-admission reject must pass the original path"
    );
    assert_eq!(
        after_rewrite
            .matches("finalize_h3_upload_deadline_rejection(")
            .count(),
        after_rewrite
            .split("finalize_h3_upload_deadline_rejection(")
            .skip(1)
            .filter(|call| {
                call.split(".await?")
                    .next()
                    .is_some_and(|args| args.contains("Some(&original_request_path)"))
            })
            .count(),
        "every post-rewrite upload-deadline reject must pass the original path"
    );
    for helper in [
        "async fn run_h3_backend_admission_or_send_reject(",
        "async fn finalize_h3_upload_deadline_rejection(",
    ] {
        let body = server
            .split(helper)
            .nth(1)
            .expect("shared H3 reject helper")
            .split("\n}\n")
            .next()
            .expect("bounded helper");
        assert!(
            body.contains("original_request_path: Option<&str>,")
                && body.contains("log_rejected_request_with_path(")
                && !body.contains("log_rejected_request("),
            "{helper} must log the caller's original path"
        );
    }
}

/// Issue #7866: the stream-credit bound covers only the wait for QUIC to
/// grant a request stream. Once h3 holds the stream it is writing HEADERS,
/// and dropping it then would finish the stream after a truncated frame (a
/// connection error for every request on it), so the open runs to completion.
#[test]
fn h3_stream_credit_bound_never_cancels_an_opened_request_stream() {
    let client = include_str!("../../../src/http3/client.rs");
    let opener = compact_code(source_region(
        client,
        "async fn open_h3_backend_request_stream(",
        "\n}\n",
    ));
    let first = opener.find("ifcredit_first{").expect("credit-first branch");
    let first_wait = opener[first..]
        .find("await_h3_stream_credit(open.as_mut(),credit_deadline,stream_open_timeout_ms).await")
        .expect("the credit-first branch waits under the credit bound");
    let first_finish = opener[first..]
        .find("returnawait_h3_dispatch(auth,false,None,open).await;")
        .expect("an opened stream finishes under the lifetime bound");
    assert!(first_wait < first_finish);
    let lifetime = opener
        .find("await_h3_dispatch(auth,false,None,async{matchawait_h3_stream_credit(open.as_mut(),credit_deadline,stream_open_timeout_ms).await{Some(settled)=>settled,None=>open.await,}")
        .expect("the lifetime-first branch waits under both bounds and finishes an opened stream");
    assert!(first < lifetime);

    let credit = compact_code(source_region(
        client,
        "async fn await_h3_stream_credit<F>(",
        "\n}\n",
    ));
    let checked = credit
        .find("iftokio::time::Instant::now()>=deadline{returnstd::task::Poll::Ready(None);}")
        .expect("the deadline is checked before every poll");
    let polled = credit
        .find("std::future::Future::poll(open.as_mut(),cx)")
        .expect("the open is polled");
    assert!(
        checked < polled,
        "a late wake must not open a stream past the bound"
    );
    for settle in [
        "Some(Err(error))if!late=>Some(Err(error)),",
        "Some(Err(error))=>Some(ifh3_request_stream_opened(open.as_mut()){Err(error)}else{timed_out()}),",
        "Noneifh3_request_stream_opened(open.as_mut())=>None,",
        "None=>Some(timed_out()),",
    ] {
        assert!(credit.contains(settle), "missing settlement arm {settle}");
    }
    assert!(credit.contains("H3PoolError::read_timeout(H3StreamCreditTimeout{timeout_ms"));
    assert!(opener.contains("H3_REQUEST_STREAM_OPENED.scope(AtomicBool::new(false),"));

    let poll_open = compact_code(source_region(
        client,
        "impl h3::quic::OpenStreams<H3BackendData> for H3BackendOpenStreams {",
        "\n}\n",
    ));
    assert!(
        poll_open.contains("ifopened.is_ok(){")
            && poll_open.contains(
                "H3_REQUEST_STREAM_OPENED.try_with(|flag|flag.store(true,Ordering::Relaxed));"
            ),
        "the pooled opener must report each granted request stream"
    );
    assert_eq!(
        client
            .matches("builder.build(H3BackendQuicConnection::new(connection))")
            .count(),
        2,
        "both pooled constructors build sessions on the reporting connection"
    );
}

/// Issue #7866: a stream-credit timeout means the cached connection is healthy
/// and only at the backend's concurrent-stream limit. The streaming-body entry
/// points must keep it, or a `maxConnections`-capped destination loses its
/// only shard while the streams holding it stay open. They decide every cached
/// failure through `evict_after_cached_failure`, whose predicate treats a
/// credit timeout as request-scoped (pinned with the rest of that predicate in
/// `shared_invariant_parity_tests.rs`).
#[test]
fn h3_streaming_body_entry_points_keep_a_connection_after_a_credit_timeout() {
    let client = include_str!("../../../src/http3/client.rs");
    for entry in [
        "pub(crate) async fn request_streaming_body_under_authorization<TlsFut>(",
        "pub(crate) async fn request_streaming_incoming_body_under_authorization<TlsFut>(",
        "pub(crate) async fn request_with_target_streaming_body_under_authorization<TlsFut>(",
        "pub(crate) async fn request_with_target_streaming_incoming_body_under_authorization<TlsFut>(",
    ] {
        let body = compact_code(source_region(client, entry, "\n    }\n"));
        assert!(
            body.contains("self.evict_after_cached_failure(&key,&e,&pooled.connection);"),
            "{entry} must decide a cached failure through the connection-level predicate"
        );
        assert!(
            !body.contains("self.pool.invalidate("),
            "{entry} must not evict a cached connection unconditionally"
        );
    }
    let request_scoped = compact_code(source_region(
        client,
        "fn cached_h3_failure_is_request_scoped(",
        "\n}\n",
    ));
    assert!(
        request_scoped.contains("error.is_stream_credit_timeout()"),
        "a stream-credit timeout must keep the cached connection"
    );
}

/// Issue #7744: every H3 request-body `413` refused before dispatch (the
/// declared `Content-Length` fast path and the uploads buffered for
/// `authenticate`, `authorize` and `before_proxy`) commits through the shared
/// finalizer, which runs the reject-path decorators and the committed-response
/// hooks and writes the transaction log, under the phase HTTP/1.1 and HTTP/2
/// use. None writes an unlogged, undecorated `413`.
#[test]
fn h3_pre_dispatch_request_body_413s_are_logged_and_decorated() {
    let server = include_str!("../../../src/http3/server.rs");
    assert!(
        !server.contains("record_h3_flavor_aware_reject(&state, http_flavor, 413);"),
        "a pre-dispatch 413 must not bypass the transaction log"
    );
    let helper = server
        .split("fn boxed_finalize_h3_request_body_too_large_before_dispatch<'a>(")
        .nth(1)
        .expect("pre-dispatch 413 finalizer")
        .split("\n}\n")
        .next()
        .expect("bounded pre-dispatch 413 finalizer");
    assert!(helper.contains("&H3_REQUEST_BODY_TOO_LARGE_REFUSAL,"));
    assert!(helper.contains("phase,"));
    let refusal = server
        .split("fn boxed_finalize_h3_dispatch_body_refusal<'a>(")
        .nth(1)
        .expect("shared dispatch-body refusal")
        .split("\n}\n")
        .next()
        .expect("bounded shared dispatch-body refusal");
    assert!(refusal.contains("finalize_h3_terminal_body_rejection_with_headers("));
    assert!(refusal.contains("phase,"));

    let fast_path = server
        .split("// Enforce request body size limit via Content-Length fast path.")
        .nth(1)
        .expect("H3 Content-Length fast path")
        .split("// Finalize a body that can affect response streaming")
        .next()
        .expect("bounded H3 Content-Length fast path");
    assert!(fast_path.contains("boxed_finalize_h3_request_body_too_large_before_dispatch("));
    assert!(
        fast_path.contains("crate::diagnostic_ref::REQUEST_BODY_REFUSED_BEFORE_DISPATCH_PHASE")
    );
    assert!(!fast_path.contains("send_h3_error_flavor_aware_with_policy("));

    for (phase, expected) in [
        ("\"request_body_refused_before_authenticate\"", 1),
        ("\"request_body_refused_before_authorize\"", 2),
        ("\"request_body_refused_before_before_proxy\"", 3),
    ] {
        assert_eq!(
            server.matches(phase).count(),
            expected,
            "the buffered pre-plugin 413s log under {phase}"
        );
    }

    // A reused early body over a later phase's smaller limit releases the
    // body and its request-buffer charge before the awaited rejection hooks.
    for limit in [
        "ifbody_limit>0&&body_data.len()>body_limit{",
        "ifbefore_proxy_body_limit>0&&body_data.len()>before_proxy_body_limit{",
    ] {
        let compact: String = server.chars().filter(|c| !c.is_whitespace()).collect();
        let branch = compact
            .split(limit)
            .nth(1)
            .unwrap_or_else(|| panic!("missing reused-body limit {limit}"))
            .split("returnOk(());")
            .next()
            .expect("bounded reused-body refusal");
        let released = branch
            .find("drop(prebuffered_body_data.take());drop(retained_request_charge.take());")
            .expect("the reused body and its charge are released");
        let finalized = branch
            .find("boxed_finalize_h3_request_body_too_large_before_dispatch(")
            .expect("the reused-body refusal is committed");
        assert!(released < finalized, "{limit}");
    }
}

/// Issues #7743 and #7857: the gateway's own HTTP/3 dispatch-failure terminals
/// run the reject-path `after_proxy` decorators for every client flavor, before
/// the authoritative `X-Gateway-Error` token is written, as HTTP/1.1 and
/// HTTP/2 do. Functional coverage lives in
/// `functional_h3_drain_refusal_hooks_test.rs`.
#[test]
fn h3_gateway_dispatch_failure_terminals_run_reject_path_decorators() {
    let cross = include_str!("../../../src/http3/cross_protocol.rs");
    let server = include_str!("../../../src/http3/server.rs");

    // Plain bridge terminal: no gRPC-Web-only gate on the decorators.
    let terminal = cross
        .split("async fn write_plain_gateway_error_terminal<S>(")
        .nth(1)
        .expect("plain bridge gateway terminal")
        .split("\n}\n")
        .next()
        .expect("bounded plain bridge gateway terminal");
    let gate = terminal
        .find("if !plugins.is_empty() {")
        .expect("the decorators run whenever the route has plugins");
    let hooks = terminal
        .find("apply_after_proxy_hooks_to_gateway_error_terminal(")
        .expect("the terminal runs the reject-path decorators");
    let token = terminal
        .find("apply_authoritative_gateway_error_header_for_response(")
        .expect("the terminal writes the token");
    assert!(gate < hooks && hooks < token);
    assert!(
        !terminal[..hooks].contains("client_uses_grpc_web(ctx)"),
        "plain HTTP/3 clients must not be excluded from the decorators (#7743)"
    );

    // Plain bridge response-head timeout: written through the decorated
    // terminal, never the plugin-free writer.
    let timeout = cross
        .split("async fn write_plain_backend_timeout_terminal<S>(")
        .nth(1)
        .expect("plain bridge backend timeout terminal")
        .split("\n}\n")
        .next()
        .expect("bounded backend timeout terminal");
    assert!(timeout.contains("write_plain_gateway_error_terminal("));
    assert!(timeout.contains("args.plugins"));
    assert!(!timeout.contains("write_plain_gateway_error("));

    // Native HTTP/3 backend failure writer: decorators, then the token.
    let native = server
        .split("async fn send_h3_decorated_gateway_terminal(")
        .nth(1)
        .expect("native H3 decorated gateway terminal")
        .split("\n}\n")
        .next()
        .expect("bounded native H3 decorated gateway terminal");
    assert!(native.contains("plugins: &[Arc<dyn Plugin>],"));
    let hooks = native
        .find("apply_after_proxy_hooks_to_gateway_error_terminal(")
        .expect("the native writer runs the reject-path decorators (#7857)");
    let strip = native
        .find("strip_gateway_owned_diagnostic_response_headers(")
        .expect("decorator-authored gateway headers are stripped");
    let token = native
        .find("apply_authoritative_gateway_error_header_for_response(")
        .expect("the native writer writes the token");
    assert!(hooks < strip && strip < token);
    assert!(
        native.contains("elapsed_authorization()"),
        "a credential elapsed after the hooks gets the authorization terminal"
    );
    assert!(
        native.contains("await_deadline_first(deadline.at, write)"),
        "a decorated terminal's write is bounded deadline-first by the credential's lifetime"
    );
    // The thin failure writer and the oversized-response `502` share it.
    let failure = server
        .split("async fn send_h3_backend_failure_response(")
        .nth(1)
        .expect("native H3 backend failure writer")
        .split("\n}\n")
        .next()
        .expect("bounded native H3 backend failure writer");
    assert!(failure.contains("send_h3_decorated_gateway_terminal("));
    let too_large = server
        .split("async fn send_h3_response_too_large(")
        .nth(1)
        .expect("native H3 oversized-response writer")
        .split("\n}\n")
        .next()
        .expect("bounded native H3 oversized-response writer");
    assert!(too_large.contains("plugins: &[Arc<dyn Plugin>],"));
    assert!(too_large.contains("send_h3_decorated_gateway_terminal("));
    // Every caller hands over the route's plugins and logs the written status.
    assert_eq!(
        server.matches("send_h3_backend_failure_response(").count(),
        4,
        "one definition and three callers"
    );
}
