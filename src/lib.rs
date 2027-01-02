//! Ferrum Edge — A high-performance edge proxy built in Rust.
//!
//! This crate re-exports the public API surface used by integration tests,
//! functional tests, and custom plugins. The binary imports these shared modules
//! and owns its startup pipeline, so library consumers do not compile CLI startup.

#![deny(clippy::disallowed_methods)]

/// The Ferrum Edge binary/crate version (sourced from Cargo.toml at compile time).
pub const FERRUM_VERSION: &str = env!("CARGO_PKG_VERSION");

#[macro_use]
mod udp_profile_macros;
#[cfg(feature = "bench-udp-profile")]
pub mod udp_profile;

pub mod adaptive_buffer;
pub mod adaptive_concurrency;
pub mod admin;
pub mod backend_active_request_limit;
pub mod backend_conn_limit;
pub mod backend_pending_limit;
pub mod capture;
pub mod circuit_breaker;
pub mod cli;
pub mod cni;
pub mod config;
pub mod config_delta;
pub mod config_sources;
pub mod connection_pool;
pub mod consumer_index;
#[path = "../custom_plugins/mod.rs"]
pub mod custom_plugins;
pub mod data_path_metrics;
pub mod diagnostic_ref;
#[cfg(test)]
#[path = "../tests/support/diagnostic_interest.rs"]
mod diagnostic_test_interest;
#[cfg(test)]
#[path = "../tests/common/diagnostic_logs.rs"]
mod diagnostic_test_logs;
pub mod dns;
pub mod dp_config_freshness;
pub mod dtls;
pub mod ebpf;
pub mod fips;
#[cfg(feature = "fuzzing")]
pub mod fuzz_support;
pub mod grpc;
#[cfg(feature = "bench-h1-profile")]
pub mod h1_profile;
pub mod health_check;
pub mod http3;
pub mod identity;
pub mod k8s_controller;
pub mod lazy_timeout;
pub mod load_balancer;
pub mod logging;
pub mod metrics;
pub mod modes;
pub mod notifications;
pub mod observability_delivery;
pub mod overload;
pub mod plugin_cache;
pub mod plugins;
pub mod policy_path;
pub mod pool;
#[cfg(feature = "bench-pool-profile")]
pub mod pool_profile;
mod pool_profile_macros;
pub mod proxy;
pub mod request_epoch;
pub mod retry;
pub mod router_cache;
pub mod runtime_metrics;
pub mod runtime_metrics_tracing_layer;
pub mod secrets;
pub mod service_discovery;
pub mod socket_opts;
pub mod startup;
pub mod system_metrics;
pub mod time_compat;
pub mod tls;
pub mod udp_amplification;
pub mod util;
pub mod xds;

pub use admin::api_specs::ExtractedBundle;
pub use config::types::{BackendScheme, GatewayConfig, HttpFlavor, Proxy};
pub use consumer_index::ConsumerIndex;
pub use load_balancer::LoadBalancerCache;
pub use plugin_cache::{PluginCache, PluginCapabilities};
pub use router_cache::RouterCache;

/// Test-only re-exports of crate-private items.
///
/// External test crates (`tests/unit/`) access implementation-internal helpers
/// through this module rather than requiring those helpers to be fully `pub`.
/// The leading underscore signals that this module is not part of the public API.
#[doc(hidden)]
pub mod _test_support {
    /// The CRL part of a pooled mesh connection's deadline for a peer that
    /// presented `peer_chain` on a dial started at `dial_started_unix_secs`
    /// (issue #8054): `nextUpdate - 1` of the earliest CRL that could be
    /// enforced for that chain, `u64::MAX` when none could.
    pub fn mesh_pool_crl_not_after_for_test(
        crls: &crate::tls::CrlList,
        peer_chain: &[rustls::pki_types::CertificateDer<'static>],
        dial_started_unix_secs: u64,
    ) -> u64 {
        crate::proxy::hbone_pool::crl_deadline_index(crls)
            .not_after_for_peer_chain(peer_chain, dial_started_unix_secs)
    }

    /// Local Service ports that forward to a Sidecar `ingress[]` listener
    /// (issue #7813), as mesh preparation computes them.
    pub fn mesh_ingress_listener_service_port_aliases_for_test(
        services: &[crate::modes::mesh::config::MeshService],
        workloads: &[crate::modes::mesh::config::Workload],
        local_spiffe: Option<&str>,
        listener: &crate::modes::mesh::config::ResolvedIngressListener,
    ) -> Vec<u16> {
        crate::modes::mesh::mesh_ingress_listener_service_port_aliases(
            services,
            workloads,
            local_spiffe,
            listener,
        )
    }

    /// `(contention error is recognised, a plain datastore error is not)` for
    /// the namespace config admission lease (issue #7684): `GET /backup` keeps
    /// `503` for the first and may fall back to the cached config for the second.
    pub fn namespace_config_admission_lease_busy_classification_for_test() -> (bool, bool) {
        (
            crate::admin::crud::is_namespace_config_admission_lease_busy(
                &crate::admin::crud::namespace_config_admission_lease_busy_error("ferrum"),
            ),
            crate::admin::crud::is_namespace_config_admission_lease_busy(&anyhow::anyhow!(
                "pool timed out while waiting for an open connection"
            )),
        )
    }

    /// `ferrum-edge reload`'s `/proc` scan over a fake procfs tree
    /// (issue #7577).
    #[cfg(feature = "test-support")]
    pub fn reload_gateway_pids_from_procfs_for_test(
        proc_root: &std::path::Path,
    ) -> std::io::Result<Vec<u32>> {
        crate::cli::gateway_pids_from_procfs(proc_root)
    }

    /// Whether `ferrum-edge reload` treats a `ferrum-edge` process with this
    /// `/proc/<pid>/cmdline` read result as a possible gateway (issue #7577).
    #[cfg(feature = "test-support")]
    pub fn reload_cmdline_is_gateway_candidate_for_test(
        cmdline: &std::io::Result<Vec<u8>>,
    ) -> bool {
        crate::cli::procfs_cmdline_is_gateway_candidate(cmdline)
    }

    /// `ferrum-edge reload`'s reading of one `pgrep -x ferrum-edge` run
    /// (issue #7577).
    #[cfg(feature = "test-support")]
    pub fn reload_gateway_pids_from_pgrep_output_for_test(
        status: std::process::ExitStatus,
        stdout: &[u8],
    ) -> Result<Vec<u32>, String> {
        crate::cli::gateway_pids_from_pgrep_output(status, stdout)
    }

    /// Build a core SQL migration runner whose declarations are the shipped
    /// list followed by `migrations`. Tests drive an extra forward
    /// migration through the production runner with it; no fake migration ships.
    #[cfg(feature = "test-support")]
    pub fn migration_runner_with_test_migrations_for_test(
        pool: sqlx::AnyPool,
        db_type: &str,
        migrations: Vec<crate::config::migrations::SqlMigration>,
    ) -> crate::config::migrations::MigrationRunner {
        crate::config::migrations::MigrationRunner::new(pool, db_type.to_string())
            .with_test_only_migrations(migrations)
    }

    /// The exact report `FERRUM_MODE=migrate FERRUM_MIGRATE_ACTION=status`
    /// prints for a SQL database, rendered through `runner`.
    pub async fn sql_migrate_status_report_for_test(
        runner: &crate::config::migrations::MigrationRunner,
        plugin_migrations: &[(&str, Vec<crate::config::migrations::CustomPluginMigration>)],
    ) -> Result<String, anyhow::Error> {
        crate::modes::migrate::sql_status_report(runner, plugin_migrations).await
    }

    /// Apply pending migrations through `runner` and return the exact report
    /// `FERRUM_MODE=migrate FERRUM_MIGRATE_ACTION=up` prints for SQL.
    pub async fn sql_migrate_up_report_for_test(
        runner: &crate::config::migrations::MigrationRunner,
        plugin_migrations: &[(&str, Vec<crate::config::migrations::CustomPluginMigration>)],
    ) -> Result<String, anyhow::Error> {
        crate::modes::migrate::sql_up_report(runner, plugin_migrations).await
    }

    /// Apply an explicit MongoDB index plan through the production
    /// `run_migrations` path (lease, version check, retirements, creates,
    /// version record). Tests use it to exercise a later plan version.
    #[cfg(feature = "test-support")]
    pub async fn apply_mongo_index_plan_for_test(
        store: &crate::config::mongo_store::MongoStore,
        plan: &crate::config::mongo_index_plan::MongoIndexPlan,
    ) -> Result<(), anyhow::Error> {
        store.apply_index_plan(plan).await
    }

    /// Test helper exposing external-ref media-type allowlist validation
    /// without widening the public API surface of `api_specs::external_refs`.
    pub fn api_spec_external_ref_content_type_allowed_for_test(content_type: &str) -> bool {
        crate::admin::api_specs::external_refs::content_type_allowed_for_test(content_type)
    }

    /// Test helper exposing bounded API-spec format conversion.
    pub fn api_spec_convert_format_capped_for_test(
        body: &[u8],
        from: crate::config::types::SpecFormat,
        to: crate::config::types::SpecFormat,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        crate::admin::api_specs::handlers::convert_format_capped_for_test(body, from, to, max_bytes)
    }

    pub use crate::admin::ResponseBudgetWrapperAudit;

    /// Test helper exercising budgeted `GuardedAdminBody` 64 KiB chunking,
    /// mid-stream and queued-frame permit retention, early-drop release, and
    /// HEAD stripping.
    pub async fn exercise_admin_response_budget_wrapper_for_test(
        capacity_kib: u32,
        body_bytes: usize,
    ) -> Result<ResponseBudgetWrapperAudit, &'static str> {
        crate::admin::exercise_response_budget_wrapper_for_test(capacity_kib, body_bytes).await
    }

    /// Test helper exercising a real HTTP/2 server (`max_send_buf_size = 64 KiB`)
    /// and stalled client to verify response budget retention across `h2`
    /// backpressure and recovery after drain.
    pub async fn exercise_http2_stalled_response_budget_for_test() -> Result<(), &'static str> {
        crate::admin::exercise_http2_stalled_response_budget_for_test().await
    }

    /// Test helper verifying strict per-connection response budget enforcement
    /// without clamping oversized payloads, plus reservation shrink/grow
    /// adjustments.
    pub fn check_admin_response_budget_limits_for_test(
        capacity_kib: u32,
        oversized_bytes: usize,
        fitting_bytes: usize,
    ) -> (bool, bool, bool, bool) {
        crate::admin::check_response_budget_limits_for_test(
            capacity_kib,
            oversized_bytes,
            fitting_bytes,
        )
    }

    /// Test helper verifying that streaming gzip decompression and cross-format
    /// conversion classify mid-stream connection-budget exhaustion as `503`
    /// while preserving `500` when output exceeds `max_bytes`.
    pub fn check_api_spec_budgeted_decode_and_convert_for_test(
        raw_json: &[u8],
        max_bytes: usize,
        budget_capacity_kib: u32,
        already_held_bytes: usize,
    ) -> (Option<u16>, Option<u16>) {
        crate::admin::api_specs::handlers::check_budgeted_decode_and_convert_for_test(
            raw_json,
            max_bytes,
            budget_capacity_kib,
            already_held_bytes,
        )
    }

    /// Test helper verifying that `LimitedWriter` never allocates capacity
    /// beyond its reserved connection-budget permits across multiple writes.
    pub fn check_api_spec_limited_writer_capacity_for_test() -> Result<(), &'static str> {
        crate::admin::api_specs::handlers::check_limited_writer_capacity_for_test()
    }

    /// End-to-end test helper exercising `spec_content_response_async` with
    /// both `max_decompress_bytes` and per-connection budget active, including
    /// cross-format `If-None-Match: *`, multi-chunk YAML->JSON conversion, and
    /// `406` single-format `q=0` handling.
    pub async fn exercise_api_spec_content_response_limits_for_test() -> Result<(), &'static str> {
        crate::admin::api_specs::handlers::exercise_spec_content_response_limits_for_test().await
    }

    /// Test helper verifying API-spec read preflight reservation and
    /// `If-None-Match: *` conversion parity.
    pub fn check_api_spec_read_preflight_for_test(
        stored_format: crate::config::types::SpecFormat,
        uncompressed_size: u64,
        max_decompress_bytes: usize,
        accept: &str,
        if_none_match: Option<&str>,
        budget_capacity_kib: u32,
        already_held_bytes: usize,
    ) -> (Option<u16>, usize) {
        crate::admin::api_specs::handlers::check_spec_read_preflight_for_test(
            stored_format,
            uncompressed_size,
            max_decompress_bytes,
            accept,
            if_none_match,
            budget_capacity_kib,
            already_held_bytes,
        )
    }

    /// Construct an unregistered admin client-trust session handle for HTTP/2
    /// trust-withdrawal transport tests.
    pub fn new_admin_client_trust_session_for_test() -> crate::tls::ClientTrustSession {
        crate::tls::ClientTrustSession::new_unregistered_for_test(
            crate::tls::ClientTrustScope::AdminHttps,
        )
    }

    /// Drive one admin connection with an explicit `ClientTrustSession`
    /// so transport tests can verify HTTP/2 `HEAD` behavior when client trust
    /// is withdrawn.
    pub async fn serve_admin_io_with_client_trust_for_test<I>(
        io: I,
        state: crate::admin::AdminState,
        client_ip: std::net::IpAddr,
        client_trust: crate::tls::ClientTrustSession,
    ) where
        I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        crate::admin::serve_admin_io_with_client_trust_for_test(io, state, client_ip, client_trust)
            .await;
    }

    /// Signature schemes the mesh app-probe loopback HTTPS verifier
    /// advertises when its client is built from `provider` (issue #7075).
    pub fn mesh_app_probe_loopback_verifier_schemes_for_test(
        provider: &rustls::crypto::CryptoProvider,
    ) -> Vec<rustls::SignatureScheme> {
        use rustls::client::danger::ServerCertVerifier;
        crate::modes::mesh::app_probe::LoopbackNoVerifier::for_provider(provider)
            .supported_verify_schemes()
    }

    /// Attach a connection's authorization closer to a request context, as the
    /// H1/H2 accept loop does (issue #6768 client-abort scope tests).
    pub fn attach_authorization_connection_closer_for_test(
        ctx: &mut crate::plugins::RequestContext,
        closer: crate::proxy::auth_lifetime::AuthorizationConnectionCloser,
    ) {
        ctx.authorization_connection_closer = Some(closer);
    }

    /// Install a route's credential-header redaction set on a request
    /// context, as the H1/H2/H3 handlers do from the plugin cache view
    /// (`opa` obligation-destination conflict tests).
    pub fn set_request_headers_to_redact_for_test(
        ctx: &mut crate::plugins::RequestContext,
        headers: Vec<String>,
    ) {
        ctx.set_request_headers_to_redact(std::sync::Arc::new(headers));
    }

    /// Install a route's request-trailer strip list (credential locations plus
    /// owned claim destinations) on a request context, as the H1/H2/H3
    /// handlers do from `PluginCacheRequestView::request_trailer_strip_headers`.
    pub fn set_request_trailer_strip_headers_for_test(
        ctx: &mut crate::plugins::RequestContext,
        headers: Vec<String>,
    ) {
        let owned = std::sync::Arc::new(headers.clone());
        ctx.set_request_trailer_strip_headers(std::sync::Arc::new(headers), owned);
    }

    /// Install the request-trailer policy a plugin cache view carries, exactly
    /// as the H1/H2 and H3 handlers do at request setup.
    pub fn apply_request_view_trailer_policy_for_test(
        ctx: &mut crate::plugins::RequestContext,
        view: &crate::plugin_cache::PluginCacheRequestView,
    ) {
        ctx.set_request_headers_to_redact(view.request_headers_to_redact());
        ctx.set_request_trailer_strip_headers(
            view.request_trailer_strip_headers(),
            view.owned_request_assertion_headers(),
        );
    }

    /// Drop the pristine client field lines for the route's owned
    /// gateway-assertion headers, exactly as the H1/H2 ladder does after the
    /// final assertion pass and before any raw-line reconstruction boundary.
    pub fn strip_route_owned_assertion_field_lines_for_test(
        ctx: &crate::plugins::RequestContext,
        headers: &mut hyper::HeaderMap,
    ) {
        crate::proxy::strip_route_owned_assertion_field_lines(ctx, headers);
    }

    /// Drop the retained wire view's client lines for the route's owned
    /// assertion headers, as both ladders do after the final assertion pass.
    pub fn strip_route_owned_assertion_raw_lines_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) {
        ctx.strip_route_owned_assertion_raw_lines();
    }

    /// The retained wire view the secured-mesh retry replay and request
    /// mirroring rebuild from (`RequestContext::raw_headers_snapshot`).
    pub fn raw_headers_snapshot_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<hyper::HeaderMap> {
        ctx.raw_headers_snapshot().map(|raw| raw.as_ref().clone())
    }

    /// The gateway's `499` client-closed-request logging status (issue #6768
    /// client-abort scope tests).
    pub const CLIENT_CLOSED_REQUEST_STATUS: u16 =
        crate::proxy::client_abort::CLIENT_CLOSED_REQUEST_STATUS;

    /// Mark a request context as already counted by its handler, as every
    /// H1/H2 handler counting site does (issue #6768 client-abort scope tests).
    pub fn mark_terminal_status_counted_for_test(ctx: &crate::plugins::RequestContext) {
        ctx.terminal_record.mark_counted();
    }

    /// Bind a caller-owned shutdown broadcaster exactly as the serving modes do.
    pub fn shutdown_overload_for_test(
        shutdown: &crate::overload::ShutdownSender,
    ) -> std::sync::Arc<crate::overload::OverloadState> {
        let state = std::sync::Arc::new(crate::overload::OverloadState::new());
        state.attach_shutdown(shutdown);
        state
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum H3DrainOutcomeForTest {
        Drained,
        TimedOut,
        Escalated,
    }

    impl From<crate::http3::server::H3DrainOutcome> for H3DrainOutcomeForTest {
        fn from(outcome: crate::http3::server::H3DrainOutcome) -> Self {
            match outcome {
                crate::http3::server::H3DrainOutcome::Drained => Self::Drained,
                crate::http3::server::H3DrainOutcome::TimedOut => Self::TimedOut,
                crate::http3::server::H3DrainOutcome::Escalated => Self::Escalated,
            }
        }
    }

    pub async fn wait_for_h3_drain_for_test(
        state: &crate::overload::OverloadState,
        open_connections: impl Fn() -> usize,
        local_deadline: tokio::time::Instant,
        escalation: &tokio_util::sync::CancellationToken,
    ) -> H3DrainOutcomeForTest {
        crate::http3::server::wait_for_h3_drain(
            open_connections,
            &state.drain_complete,
            state,
            local_deadline,
            escalation,
        )
        .await
        .into()
    }

    pub async fn wait_for_h3_close_for_test(
        state: &crate::overload::OverloadState,
        local_deadline: tokio::time::Instant,
        escalation: &tokio_util::sync::CancellationToken,
        wait_idle: impl std::future::Future<Output = ()>,
    ) -> H3DrainOutcomeForTest {
        crate::http3::server::wait_for_h3_close(state, local_deadline, escalation, wait_idle)
            .await
            .into()
    }

    /// Run the real file/database listener supervisor with an isolated sender.
    pub async fn supervise_shutdown_listeners_for_test(
        handles: Vec<(String, tokio::task::JoinHandle<Result<(), anyhow::Error>>)>,
        shutdown: crate::overload::ShutdownSender,
    ) -> Result<(), anyhow::Error> {
        crate::modes::file::await_fallible_listener_handles(handles, move || shutdown.shutdown())
            .await
    }

    /// Bytes of backend-provided semantic text (task id, context id, task
    /// state) an `a2a_gateway` SSE inspector retains after ingesting `chunks`,
    /// before the stream ends.
    pub fn a2a_sse_retained_semantic_bytes_for_test(
        binding: &'static str,
        metadata_limit: usize,
        chunks: &[&[u8]],
    ) -> usize {
        crate::plugins::a2a_gateway::sse_inspector_retained_semantic_bytes(
            binding,
            metadata_limit,
            chunks,
        )
    }

    /// `body_validator`'s omitted-field gRPC decompression default resolved
    /// from a raw `FERRUM_MAX_REQUEST_BODY_SIZE_BYTES` value (clamped to the
    /// hard ceiling).
    pub fn inherited_grpc_max_decompressed_size_bytes_for_test(raw: Option<&str>) -> usize {
        crate::plugins::body_validator::inherited_grpc_max_decompressed_size_bytes(raw)
    }

    /// `body_validator`'s request-side gRPC protobuf validation of `body` for
    /// `grpc_path`, in the framing `content_type` names (native gRPC or
    /// gRPC-Web binary/text), with the aggregate decode budget bound to an
    /// ISOLATED semaphore so a test can observe admission, refusal, and
    /// release deterministically. Answers `"pass"`, `"invalid"`,
    /// `"capacity"`, or `"unconfigured"` (no descriptor for the method, or not
    /// a gRPC media type).
    pub fn body_validator_protobuf_request_outcome_in_budget_for_test(
        plugin: &crate::plugins::body_validator::BodyValidator,
        probe: &ResponseBufferBudgetProbe,
        grpc_path: &str,
        content_type: &str,
        body: &[u8],
    ) -> &'static str {
        plugin.protobuf_request_outcome_in(grpc_path, content_type, body, probe.0.handle())
    }

    /// Record the genuine origin/backend HTTP status exactly as
    /// `run_after_proxy_hooks` does before any response hook runs.
    pub fn record_origin_http_response_status_for_test(
        ctx: &mut crate::plugins::RequestContext,
        status: u16,
    ) {
        ctx.record_origin_http_response_status(status);
    }

    /// How many `body_validator` instances recorded an early `before_proxy`
    /// pass on this request (the typed digest the final hook compares against
    /// to skip re-validating byte-identical bytes).
    pub fn body_validator_early_pass_count_for_test(ctx: &crate::plugins::RequestContext) -> usize {
        ctx.plugin_state()
            .map_or(0, |state| state.body_validator_early_request_digests.len())
    }

    /// The plugin material registry as `(plugin, field path, class)`, where
    /// class is `tls`, `gateway_only`, `namespaced_key_prefix` or `open_map`.
    pub fn scoped_plugin_registry_for_test() -> Vec<(&'static str, &'static str, &'static str)> {
        use crate::admin::crud::scoped_references::{PLUGIN_SCOPED_FIELDS, ScopedReferenceClass};
        let mut rows = Vec::new();
        for entry in PLUGIN_SCOPED_FIELDS {
            for field in entry.fields {
                let class = match field.class {
                    ScopedReferenceClass::TlsMaterial(_) => "tls",
                    ScopedReferenceClass::GatewayOnly => "gateway_only",
                    ScopedReferenceClass::NamespacedKeyPrefix => "namespaced_key_prefix",
                };
                rows.push((entry.plugin, field.path, class));
            }
            for map in entry.open_maps {
                rows.push((entry.plugin, map.path, "open_map"));
            }
        }
        rows
    }

    /// The native-key refusals the shared publication validator applies to a
    /// snapshot's plugin configs, disabled rows included (issue #6539).
    pub fn kafka_snapshot_native_key_refusals_for_test(
        plugin_configs: &[crate::config::types::PluginConfig],
    ) -> Vec<String> {
        crate::plugins::kafka_logging::snapshot_native_key_refusals(plugin_configs)
    }

    /// `kafka_logging` `producer_config` keys refused without
    /// `FERRUM_KAFKA_ALLOW_NATIVE_CONFIG`, as `(key, effect)` (issue #6539).
    pub fn kafka_native_producer_keys_for_test() -> &'static [(&'static str, &'static str)] {
        crate::admin::crud::scoped_references::KAFKA_NATIVE_PRODUCER_KEYS
    }

    /// Reviewed path-shaped plugin fields that name no gateway material.
    pub fn reviewed_non_material_plugin_fields_for_test() -> &'static [(&'static str, &'static str)]
    {
        crate::admin::crud::scoped_references::REVIEWED_NON_MATERIAL_FIELDS
    }

    /// Concrete references the admission gate classifies in a plugin config,
    /// as `(field path, value, class)`.
    pub fn plugin_scoped_references_for_test(
        plugin: &str,
        config: &serde_json::Value,
    ) -> Vec<(String, String, &'static str)> {
        use crate::admin::crud::scoped_references::{
            ScopedReferenceClass, plugin_scoped_references,
        };
        plugin_scoped_references(plugin, config)
            .into_iter()
            .map(|(path, value, class)| {
                let class = match class {
                    ScopedReferenceClass::TlsMaterial(_) => "tls",
                    ScopedReferenceClass::GatewayOnly => "gateway_only",
                    ScopedReferenceClass::NamespacedKeyPrefix => "namespaced_key_prefix",
                };
                (path, value.to_string(), class)
            })
            .collect()
    }

    pub fn spawn_backend_material_reload_for_test(
        config: crate::tls::source::subscription::DynamicMaterialSetReloadConfig,
        shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> tokio::task::JoinHandle<()> {
        crate::tls::source::subscription::spawn_backend_material_set_reload_task(config, shutdown)
    }

    pub fn validate_tls_material_source_for_test(
        value: &str,
        kind: crate::tls::source::MaterialKind,
    ) -> Result<(), String> {
        crate::config::types::validate_tls_material_source_field("test-source", value, kind)
    }

    pub fn bind_tenant_tls_file_for_test(
        value: &str,
        kind: crate::tls::source::MaterialKind,
    ) -> Result<Option<String>, crate::tls::source::MaterialError> {
        crate::tls::source::bind_tenant_file_reference(value, kind)
    }

    pub fn load_tenant_tls_file_for_test(
        value: &str,
        kind: crate::tls::source::MaterialKind,
        roots: &[std::path::PathBuf],
        max_bytes: usize,
    ) -> Result<crate::tls::source::MaterializedMaterial, crate::tls::source::MaterialError> {
        crate::tls::source::load_material_blocking_with_tenant_roots(
            &crate::tls::source::CertSource::parse(value, kind),
            kind,
            max_bytes,
            Some(roots),
        )
    }

    pub fn open_resolved_tenant_tls_file_for_test(
        root: &std::path::Path,
        resolved: &std::path::Path,
    ) -> std::io::Result<std::fs::File> {
        crate::tls::source::open_resolved_tenant_file(root, resolved)
    }

    /// Label keys that keep same-identity workloads from matching a sidecar's
    /// configured labels (issue #7636), and whether any workload resolves as
    /// local under them.
    pub fn local_workload_label_gaps_for_test(
        workloads: &[crate::modes::mesh::config::Workload],
        local_spiffe: &str,
        sidecar_labels: &std::collections::BTreeMap<String, String>,
    ) -> (std::collections::BTreeSet<String>, usize) {
        let gaps = crate::modes::mesh::slice::local_workload_label_gaps(
            workloads,
            local_spiffe,
            sidecar_labels,
            None,
        );
        let resolved = crate::modes::mesh::slice::resolve_local_workloads(
            workloads,
            local_spiffe,
            sidecar_labels,
            false,
            &[],
            None,
        )
        .len();
        (gaps, resolved)
    }

    pub fn apply_destination_rules_with_tenant_roots_for_test(
        config: &mut crate::config::types::GatewayConfig,
        runtime: &crate::modes::mesh::MeshRuntimeConfig,
        slice: &crate::modes::mesh::slice::MeshSlice,
        roots: &[std::path::PathBuf],
    ) -> Result<(), anyhow::Error> {
        crate::modes::mesh::apply_destination_rules_with_tenant_file_roots(
            config, runtime, slice, roots,
        )
    }

    /// The cached rustls config a CRL-enforcing client outside the backend
    /// builder makes from the gateway TLS inputs (`tcp_logging`, `ws_logging`,
    /// `ldap_auth`, SMTP `email`, which always verifies, and the health probes).
    pub fn crl_enforcing_outbound_client_config_for_test(
        surface: &str,
        no_verify: bool,
        ca: Option<&str>,
        crls: &[rustls::pki_types::CertificateRevocationListDer<'static>],
    ) -> Result<rustls::ClientConfig, String> {
        use crate::notifications::channels::email;
        use crate::plugins::{ldap_auth, tcp_logging, ws_logging};

        let config = match surface {
            "tcp_logging" => {
                let connector = tcp_logging::build_tls_connector(no_verify, ca, crls, None)?;
                Arc::clone(connector.config())
            }
            "ws_logging" => Arc::new(ws_logging::build_tls_client_config(
                no_verify, ca, crls, None,
            )?),
            "ldap_auth" => ldap_auth::build_ldap_tls_config(no_verify, ca, crls, None)?,
            "email" if !no_verify => {
                let config =
                    email::build_client_config(ca.map(str::to_string), crls.to_vec(), None);
                config.map_err(|error| format!("{error:?}"))?
            }
            "health_probe" => {
                let build = crate::health_check::build_probe_rustls_config_for_test;
                Arc::new(build(no_verify, ca, crls)?)
            }
            other => return Err(format!("unsupported CRL-enforcing surface {other:?}")),
        };
        Ok((*config).clone())
    }

    /// The rustls config of a dedicated plugin HTTP client that trusts `ca_pem`
    /// with no gateway CRL to enforce. `verify_hostname: false` is the posture
    /// of a sink whose operator turned off only the hostname check.
    pub fn dedicated_plugin_client_config_for_test(
        ca_pem: &[u8],
        verify_hostname: bool,
    ) -> Result<rustls::ClientConfig, String> {
        crate::plugins::utils::http_client::dedicated_rustls_config_for_test(
            ca_pem,
            verify_hostname,
        )
    }

    /// When a chain accepted at `now` stops allowing session reuse, in Unix
    /// seconds (`tls::client_sessions`).
    pub fn outbound_chain_not_after_for_test(
        end_entity: &[u8],
        intermediates: &[&[u8]],
        now: u64,
    ) -> u64 {
        use rustls::pki_types::CertificateDer;

        let intermediates: Vec<_> = intermediates
            .iter()
            .map(|der| CertificateDer::from(*der))
            .collect();
        let end_entity = CertificateDer::from(end_entity);
        crate::tls::client_sessions::chain_not_after(&end_entity, &intermediates, now)
    }

    /// The control plane's filtered configuration for one mesh subscription:
    /// the input both the native `MeshSubscribe` stream and the xDS ADS
    /// stream project a slice from
    /// (`CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer`,
    /// cluster-wide scope, no bearer `ns` claim).
    pub fn cp_filter_config_to_mesh_request_for_test(
        config: &crate::config::types::GatewayConfig,
        request: &crate::modes::mesh::slice::MeshSliceRequest,
    ) -> crate::config::types::GatewayConfig {
        crate::grpc::cp_server::CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            config,
            request,
            &crate::grpc::cp_server::CpScope::All,
            None,
        )
    }

    /// Publish a configuration `prepare_gateway_config_from_mesh_slice`
    /// produced on a live `ProxyState`, trusting exactly the reserved mesh ids
    /// that preparation materialized: the mesh runtime's own publication
    /// path, without the slice apply's TLS / trust staging. The public
    /// `update_config` refuses those reserved ids by design.
    #[cfg(any(test, feature = "test-support"))]
    pub fn publish_prepared_mesh_config_for_test(
        state: &crate::proxy::ProxyState,
        config: crate::config::types::GatewayConfig,
    ) -> crate::proxy::ConfigApplyOutcome {
        state.update_prepared_mesh_config_for_test(config)
    }
    /// Whether two filtered configurations have the same xDS stream/snapshot
    /// cache fingerprint (`xds::server::config_fingerprint`): equal means an
    /// xDS stream would keep serving its cached snapshot.
    pub fn xds_config_fingerprints_equal_for_test(
        left: &crate::config::types::GatewayConfig,
        right: &crate::config::types::GatewayConfig,
    ) -> bool {
        crate::xds::server::config_fingerprint(left)
            == crate::xds::server::config_fingerprint(right)
    }

    /// How specifically DestinationRule `rule_host` (declared in `namespace`)
    /// names `candidate`: `None` for no match, `Some(None)` for an exact host
    /// or Service alias, `Some(Some(n))` for a wildcard with an `n`-byte suffix.
    pub fn destination_rule_host_specificity_for_test(
        rule_host: &str,
        namespace: &str,
        candidate: &str,
    ) -> Option<Option<usize>> {
        crate::modes::mesh::destination_rule_host_specificity(rule_host, namespace, candidate).map(
            |specificity| match specificity {
                crate::modes::mesh::DestinationRuleHostSpecificity::Exact => None,
                crate::modes::mesh::DestinationRuleHostSpecificity::Wildcard(suffix) => {
                    Some(suffix)
                }
            },
        )
    }

    /// The effective proxy dispatch builds for the LB-selected `target`
    /// (per-port TLS, timeouts and HTTP overlays projected onto the route),
    /// as an owned value.
    pub fn resolve_effective_proxy_for_target_for_test(
        proxy: &crate::config::types::Proxy,
        target: Option<&crate::config::types::UpstreamTarget>,
    ) -> crate::config::types::Proxy {
        crate::proxy::resolve_effective_proxy_for_target(proxy, target).into_owned()
    }

    /// The origin-form request target the direct HTTP/1.1 pool sends for an
    /// absolute backend URL (issue #5588), for parity checks against the `url`
    /// serialization reqwest used.
    pub fn direct_h1_origin_form_target_for_test(backend_url: &str) -> Option<String> {
        crate::proxy::direct_h1_origin_form_target_for_test(backend_url)
    }

    /// Build the inner HTTP/1.1 request body the Ambient HBONE dispatch
    /// constructs, so an external test can drive a real pooled inner exchange
    /// end to end (issue #5042 step 2).
    ///
    /// This is the `Replayable` arm of
    /// [`crate::proxy::hbone_inner_pool::HboneInnerH1RequestBody`], built with
    /// no backend write watermark — `write_timeout_ms = 0` is the documented
    /// allocation-, task-, and timer-free direct path — so the body a test
    /// sends is byte-identical in shape to a buffered dispatch's, with no pump
    /// for the test to own.
    pub fn hbone_inner_h1_request_body_for_test(
        data: bytes::Bytes,
    ) -> crate::proxy::hbone_inner_pool::HboneInnerH1RequestBody {
        let (body, _no_pump) =
            crate::proxy::body::ReplayableRequestBody::with_gateway_upload_pump(data, None, 0);
        http_body_util::Either::Right(body)
    }

    /// `ferrum-edge validate --backup` over `path` with the policy a
    /// control-plane-shaped test `AdminState` (no `ProxyState`, no cached
    /// mesh) gives `POST /restore` (issue #7532). `Ok(())` exactly when the
    /// offline check accepts the file.
    pub fn backup_export_check_for_test(
        path: &std::path::Path,
        namespace: &str,
        backend_allow_ips: crate::config::BackendEgressPolicy,
        max_spec_body_mib: usize,
        restore_max_body_mib: usize,
    ) -> Result<(), Vec<String>> {
        let policy = crate::admin::restore_admission::offline_policy_for_test(
            backend_allow_ips,
            max_spec_body_mib,
            restore_max_body_mib,
            false,
        );
        crate::admin::restore_admission::check_backup_file(
            path,
            namespace,
            restore_max_body_mib,
            &policy,
        )
        .map(|_| ())
    }

    /// The production `ferrum-edge validate --backup` entry point over `path`
    /// for an explicit `EnvConfig`: `serves_proxy` is `true` for database mode
    /// (the serving node's plugin client) and `false` for a control plane.
    pub fn backup_export_check_with_env_for_test(
        path: &std::path::Path,
        env_config: &crate::config::EnvConfig,
        serves_proxy: bool,
    ) -> Result<(), Vec<String>> {
        crate::admin::restore_admission::check_backup_export(path, env_config, serves_proxy)
            .map(|_| ())
    }

    /// Structural admission of a `POST /restore` envelope (issue #5538).
    ///
    /// Preserve the parser error so tests can distinguish object admission
    /// from a later required-field or value-shape rejection.
    pub fn restore_envelope_admission_for_test(body: &[u8]) -> Result<(), serde_json::Error> {
        crate::admin::restore_envelope_admission_for_test(body)
    }

    /// The `409` body an unconditional `POST /restore` returns on a store that
    /// cannot commit it atomically, or `None` when the restore may proceed.
    pub fn non_atomic_restore_refusal_body_for_test(
        atomic_supported: bool,
        query: Option<&str>,
    ) -> Option<serde_json::Value> {
        crate::admin::non_atomic_restore_refusal_body_for_test(atomic_supported, query)
    }

    /// The error text of that `409`.
    pub const NON_ATOMIC_RESTORE_REFUSAL_MESSAGE: &str =
        crate::admin::NON_ATOMIC_RESTORE_REFUSAL_MESSAGE;

    /// Database-independent `POST /restore` admission errors for `candidate`,
    /// in the order the restore response reports them. Runs on the calling
    /// thread (production runs it on the blocking pool) so a test can capture
    /// the logs validation emits.
    pub fn restore_candidate_validation_errors_for_test(
        candidate: &mut crate::config::types::GatewayConfig,
        cert_expiry_days: u64,
        backend_allow_ips: &crate::config::BackendEgressPolicy,
    ) -> Vec<String> {
        crate::admin::restore_candidate_validation_errors_for_test(
            candidate,
            cert_expiry_days,
            backend_allow_ips,
        )
    }

    /// Serde-accepted member names of the `POST /restore` envelope
    /// (issue #5542).
    ///
    /// Recovered from the derived `Deserialize` itself, so a new Rust member
    /// appears here without anyone updating a manifest. The OpenAPI contract
    /// test compares this inventory with `RestoreRequest.properties`.
    pub fn restore_envelope_field_names_for_test() -> Vec<String> {
        crate::admin::restore_envelope_field_names_for_test()
    }

    /// The statement that lists the proxies naming a subset of an upstream, with
    /// `?` placeholders.
    pub const PROXY_SUBSET_REFERENCES_SQL_FOR_TEST: &str =
        crate::config::db_loader::PROXY_SUBSET_REFERENCES_SQL;

    /// The statement the admin list revision runs on SQL for this many resource
    /// types, with `?` placeholders.
    pub fn newest_config_changes_sql_for_test(resource_types: usize) -> String {
        crate::config::db_loader::newest_config_changes_sql(resource_types)
    }

    /// The `500` body of a restore aborted by an undecodable stored resource,
    /// built by the function the restore handler answers with.
    pub fn restore_data_integrity_body_for_test(
        integrity_error: &crate::config::db_backend::SnapshotDataIntegrityError,
    ) -> serde_json::Value {
        crate::admin::restore_data_integrity_body_for_test(integrity_error)
    }

    /// The `500` body of a conditional backup stopped by an undecodable stored
    /// resource, built by the function the backup handler answers with.
    pub fn conditional_backup_data_integrity_body_for_test(
        integrity_error: &crate::config::db_backend::SnapshotDataIntegrityError,
    ) -> serde_json::Value {
        crate::admin::conditional_backup_data_integrity_body_for_test(integrity_error)
    }

    /// The `500` body of a deployment snapshot or conditional deployment
    /// mutation stopped by an undecodable stored resource, built by the
    /// function those handlers answer with.
    pub fn deployment_data_integrity_body_for_test(
        integrity_error: &crate::config::db_backend::SnapshotDataIntegrityError,
        durable: &str,
    ) -> serde_json::Value {
        crate::admin::deployment_data_integrity_body_for_test(integrity_error, durable)
    }

    /// Whether the closed `POST /batch` envelope admits `body` (issue #5565).
    ///
    /// Same object-only parse the batch handler maps to `400` with
    /// `{"error": "Invalid JSON body: …"}`.
    pub fn batch_envelope_admits_for_test(body: &[u8]) -> bool {
        crate::admin::batch_envelope_admits_for_test(body)
    }

    /// Serde-accepted member names of the `POST /batch` envelope
    /// (issue #5565).
    ///
    /// Recovered from the derived `Deserialize` itself, so a new Rust member
    /// appears here without anyone updating a manifest. The OpenAPI contract
    /// test compares this inventory with `BatchCreateRequest.properties`.
    pub fn batch_envelope_field_names_for_test() -> Vec<String> {
        crate::admin::batch_envelope_field_names_for_test()
    }

    /// Exercise the dispatch coordinate rebase and its cloned diagnostic context.
    pub fn rebase_backend_path_for_test(
        ctx: &mut crate::plugins::RequestContext,
        path: String,
        strip_len: &mut usize,
    ) -> (String, usize) {
        ctx.matched_path_strip_len = *strip_len;
        let path = crate::proxy::rebase_route_override_path(ctx, path, strip_len);
        let cloned_offset = ctx
            .clone_for_final_request_body_hooks()
            .matched_path_strip_len;
        (path, cloned_offset)
    }

    /// Exercise the WebSocket-handshake body-digest proof (issue #5000) without
    /// standing up a transport. `plugins` decides whether any configured policy
    /// asked for digests; `ctx` supplies the handshake's framing headers.
    pub fn publish_websocket_handshake_body_digests_for_test(
        plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        ctx: &mut crate::plugins::RequestContext,
    ) {
        crate::proxy::publish_websocket_handshake_body_digests(plugins, ctx);
    }

    /// Record the frontend request line exactly as the H1/H2 handler does at
    /// context creation (RFC 9421 `@method` / `@request-target` provenance).
    pub fn record_wire_request_line_for_hmac_for_test(
        ctx: &mut crate::plugins::RequestContext,
        wire_method: &str,
        version: http::Version,
        uri: &http::Uri,
    ) {
        ctx.record_wire_request_line_for_hmac(wire_method, version, uri);
    }

    /// Record buffered-body metadata exactly as the H1/H2/H3 body ladders do,
    /// so tests can pin which body digest snapshots are computed.
    pub fn store_request_body_metadata_for_test(
        ctx: &mut crate::plugins::RequestContext,
        body: &[u8],
        needs_body_text: bool,
        needs_body_bytes: bool,
        needs_body_digests: bool,
    ) {
        crate::proxy::store_request_body_metadata(
            ctx,
            body,
            needs_body_text,
            needs_body_bytes,
            needs_body_digests,
        );
    }

    /// Answer an inbound CONNECT relay-synthesis refusal exactly as the
    /// dispatcher's route-miss arm does (issue #5763), delivering the
    /// transaction line to `plugins` in place of the epoch's global chain.
    /// `reason` is the `mesh.relay.denial_reason` label synthesis produced and
    /// `destination` the CONNECT authority, when it carried a host and port.
    pub async fn reject_inbound_connect_relay_synthesis_for_test(
        state: &crate::proxy::ProxyState,
        plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        reason: &'static str,
        destination: Option<(&str, u16)>,
        is_udp_connect: bool,
    ) -> hyper::Response<crate::proxy::body::ProxyBody> {
        use crate::proxy::InboundConnectRelayRefusal;
        let refusal = match destination {
            Some((host, port)) => InboundConnectRelayRefusal::new(reason, host, port),
            None => InboundConnectRelayRefusal {
                reason,
                destination: None,
            },
        };
        crate::proxy::reject_inbound_connect_relay_synthesis_with_plugins(
            state,
            plugins,
            ctx,
            &refusal,
            is_udp_connect,
            std::time::Instant::now(),
            false,
            None,
        )
        .await
    }

    /// Run inbound CONNECT relay synthesis exactly as the dispatcher's
    /// route-miss arm does (issue #6110): the refusal's
    /// `mesh.relay.denial_reason`, or `None` when a relay proxy is synthesized.
    /// `authority` is the CONNECT `:authority` (`host:port`).
    pub fn inbound_connect_relay_synthesis_refusal_for_test(
        authority: &str,
        mesh: &crate::modes::mesh::config::MeshConfig,
        is_udp_connect: bool,
        accepted_local_ip: Option<std::net::IpAddr>,
    ) -> Option<&'static str> {
        crate::proxy::inbound_connect_relay_synthesis_refusal_for_test(
            authority,
            mesh,
            is_udp_connect,
            accepted_local_ip,
        )
    }

    pub fn websocket_backend_path_for_test(
        proxy: &crate::config::types::Proxy,
        path: &str,
        strip_len: usize,
    ) -> Result<String, crate::proxy::InvalidBackendPath> {
        crate::proxy::build_websocket_backend_url_with_target(
            proxy,
            path,
            "",
            &proxy.backend_host,
            proxy.backend_port,
            strip_len,
            None,
        )
    }

    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use futures_util::Sink;
    use hyper::StatusCode;
    use tokio_tungstenite::tungstenite::Error as WsError;
    use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Message};

    use crate::config::types::{AuthMode, BackendScheme};
    use crate::modes::mesh::startup_rollback_test_seams as mesh_startup_rollback_seams;
    use crate::modes::node_agent::startup_cleanup_test_seams as node_agent_cleanup_seams;
    use crate::plugins::Plugin;
    use crate::plugins::oidc_relying_party::discovery_test_seams as oidc_discovery_seams;
    use crate::plugins::oidc_relying_party::refresh_flight_test_seams as oidc_refresh_flight_seams;

    /// Parse-only URI authority and Host header a Unix WebSocket handshake uses.
    ///
    /// Returns `None` when the target-effective backend URL is malformed,
    /// authority-less, or unsafe. The URI authority is always that trusted
    /// backend URL; Host follows `preserve_host_header` only for a valid client
    /// authority, returned in validated form (surrounding whitespace stripped).
    pub fn unix_websocket_handshake_authorities_for_test(
        preserve_host_header: bool,
        client_host: Option<&str>,
        backend_url: &str,
    ) -> Option<(String, String)> {
        let url_authority = crate::proxy::unix_websocket_url_authority(backend_url)?;
        let host = crate::proxy::unix_websocket_backend_host(
            preserve_host_header,
            client_host,
            &url_authority,
        )
        .into_owned();
        Some((url_authority, host))
    }

    /// RFC 9113 §8.3.1 outbound `Host` / `:authority` pair the direct-H2
    /// pool emits for `backend_url` via `apply_outbound_h2_host`.
    ///
    /// Returns `None` when `backend_url` is not a URI or has no authority.
    /// `client_host` is the preserved inbound Host; ignored when
    /// `preserve_host_header` is false. A preserved Host that fails
    /// `split_request_authority` (userinfo, path, empty, unbracketed IPv6,
    /// opaque IP-literal) is ignored and both fields fall back to the
    /// backend URI authority.
    pub fn outbound_h2_host_and_authority_for_test(
        backend_url: &str,
        preserve_host_header: bool,
        client_host: Option<&str>,
    ) -> Option<(String, String)> {
        let mut uri: hyper::Uri = backend_url.parse().ok()?;
        let mut headers = hyper::HeaderMap::new();
        if let Some(host) = client_host {
            headers.insert(
                hyper::header::HOST,
                crate::util::http_headers::header_value_from_text(host).ok()?,
            );
        }
        crate::proxy::apply_outbound_h2_host(&mut headers, &mut uri, preserve_host_header);
        let host = headers.get(hyper::header::HOST)?.to_str().ok()?.to_string();
        let authority = uri.authority()?.as_str().to_string();
        Some((host, authority))
    }

    /// Outbound `Host` the reqwest (HTTP/1.1 + HTTP/2) and native-HTTP/3
    /// backend builders emit for a target selected as `host` + `port`.
    ///
    /// Thin wrapper over `proxy::outbound_host_header_value`, the shared
    /// helper those four builders call (issue #4539). `scheme` is the
    /// scheme the outbound URL was built with — `https` for every H3
    /// backend. An explicit default port (80 for `http`/`ws`, 443 for
    /// `https`/`wss`) is omitted; any other port is appended, with an
    /// unbracketed IPv6 literal bracketed first. `preserve_host_header`
    /// is not modelled here: when it is on, all four builders forward the
    /// client's Host verbatim and never reach this helper.
    pub fn outbound_host_header_for_target_for_test(
        host: &str,
        port: u16,
        scheme: Option<&str>,
    ) -> String {
        crate::proxy::outbound_host_header_value(host, port, scheme).into_owned()
    }

    /// Native-gRPC mesh-mTLS outbound `Host` / `:authority` after
    /// `mesh_mtls_dispatch_authority` plus Host-only sync.
    ///
    /// Mirrors `resolve_backend_uri` (MeshMtls) then
    /// `sync_outbound_h2_host_to_authority`: a pinned `mesh.mtls_authority_host`
    /// wins over `preserve_host_header`, and the mesh service port is kept
    /// on both fields. Used to prove a second preserve pass cannot clobber
    /// that authority.
    pub fn mesh_mtls_outbound_host_and_authority_for_test(
        preserve_host_header: bool,
        client_host: Option<&str>,
        mesh_authority_host: &str,
        mesh_authority_port: Option<u16>,
        dial_host: &str,
        dial_port: u16,
    ) -> Option<(String, String)> {
        let mut tags = HashMap::new();
        tags.insert(
            crate::proxy::mesh_mtls_pool::MESH_MTLS_AUTHORITY_HOST_TAG.to_string(),
            mesh_authority_host.to_string(),
        );
        if let Some(port) = mesh_authority_port {
            tags.insert(
                crate::proxy::mesh_mtls_pool::MESH_MTLS_AUTHORITY_PORT_TAG.to_string(),
                port.to_string(),
            );
        }
        let target = crate::config::types::UpstreamTarget {
            host: dial_host.to_string(),
            port: dial_port,
            service_port_policy_key: None,
            weight: 100,
            tags,
            locality: None,
            path: None,
        };
        let authority =
            crate::proxy::mesh_mtls_dispatch_authority(&target, preserve_host_header, client_host);
        let uri = hyper::Uri::builder()
            .scheme("https")
            .authority(authority.as_ref())
            .path_and_query("/")
            .build()
            .ok()?;
        let mut headers = hyper::HeaderMap::new();
        if let Some(host) = client_host {
            headers.insert(
                hyper::header::HOST,
                crate::util::http_headers::header_value_from_text(host).ok()?,
            );
        }
        crate::proxy::sync_outbound_h2_host_to_authority(&mut headers, &uri);
        let host = headers.get(hyper::header::HOST)?.to_str().ok()?.to_string();
        let uri_authority = uri.authority()?.as_str().to_string();
        Some((host, uri_authority))
    }

    /// The `:authority` Sidecar mesh-mTLS dispatch presents to the peer for
    /// `target` (`mesh_mtls_dispatch_authority`), so tests can prove the
    /// destination Sidecar can route what a selected target sends.
    pub fn mesh_mtls_dispatch_authority_for_test(
        target: &crate::config::types::UpstreamTarget,
        preserve_host_header: bool,
        client_host: Option<&str>,
    ) -> String {
        crate::proxy::mesh_mtls_dispatch_authority(target, preserve_host_header, client_host)
            .into_owned()
    }

    /// Acquire one destination-wide active-request permit
    /// (`connectionPool.http.http2MaxRequests`) for `proxy` exactly as backend
    /// admission does: the same cap resolution and the same destination scope.
    pub fn try_acquire_destination_active_request_for_test(
        limiter: &crate::backend_active_request_limit::BackendActiveRequestLimiter,
        proxy: &crate::config::types::Proxy,
        policy_port: u16,
    ) -> Result<
        Option<crate::backend_active_request_limit::BackendActiveRequestGuard>,
        crate::backend_active_request_limit::BackendActiveRequestLimitExceeded,
    > {
        let cap = crate::proxy::resolve_backend_http2_max_requests(proxy, policy_port);
        limiter.try_acquire(
            crate::proxy::destination_active_request_scope(proxy, policy_port),
            cap,
        )
    }

    /// The control plane's per-subscriber mesh filter (CP scope, bearer `ns`
    /// claim, destination visibility) that runs before every
    /// `MeshSlice::from_gateway_config`, so tests can prove what a scoped
    /// control plane projects (issue #7499 cross-namespace ceilings).
    pub fn filter_config_to_mesh_request_for_test(
        config: &crate::config::types::GatewayConfig,
        request: &crate::modes::mesh::slice::MeshSliceRequest,
        scope: &crate::grpc::cp_server::CpScope,
        bearer_namespaces: Option<&std::collections::HashSet<String>>,
    ) -> crate::config::types::GatewayConfig {
        crate::grpc::cp_server::CpGrpcServer::filter_config_to_mesh_request_for_scope_and_bearer(
            config,
            request,
            scope,
            bearer_namespaces,
        )
    }

    /// The production `mesh_route_dispatch` upstream-reference check the
    /// validation pipeline runs on every candidate config.
    pub fn validate_mesh_route_dispatch_upstream_references_for_test(
        config: &crate::config::types::GatewayConfig,
    ) -> Result<(), Vec<String>> {
        crate::proxy::validate_mesh_route_dispatch_upstream_references(config)
    }

    pub type TestSemaphorePermit = tokio::sync::OwnedSemaphorePermit;

    /// Hold the process-wide external CP-token read slot so tests can prove a
    /// concurrent reconnect waits without spawning another detached reader.
    pub async fn acquire_dp_cp_token_file_read_permit_for_test() -> TestSemaphorePermit {
        crate::grpc::dp_client::dp_cp_token_file_read_limit()
            .acquire_owned()
            .await
            .expect("process-wide CP token read semaphore is never closed")
    }

    /// Hold the trust-bundle reload reader slot so tests can prove a timed-out
    /// reload does not spawn another detached filesystem reader.
    pub async fn acquire_cp_dp_trust_bundle_read_permit_for_test() -> TestSemaphorePermit {
        crate::grpc::cp_trust::trust_bundle_reload_read_limit()
            .acquire_owned()
            .await
            .expect("process-wide CP trust-bundle read semaphore is never closed")
    }

    /// Exercise the bounded async trust-bundle reload boundary without
    /// exposing its failure taxonomy through the production API.
    pub async fn load_cp_dp_trust_bundle_for_reload_for_test(
        path: String,
        timeout: Duration,
    ) -> Result<(), &'static str> {
        crate::grpc::cp_trust::load_trust_bundle_reload_candidate_for_test(path, timeout).await
    }

    /// Hold the stock-xDS bearer-token reader slot to prove reconnects cannot
    /// accumulate detached readers after an async timeout.
    pub async fn acquire_stock_xds_token_file_read_permit_for_test() -> TestSemaphorePermit {
        crate::modes::mesh::config_consumer::stock_xds_credential::stock_xds_token_file_read_limit()
            .acquire_owned()
            .await
            .expect("stock xDS token read semaphore is never closed")
    }

    /// Hold the Kubernetes discovery SA-token reader slot so tests can prove a
    /// concurrent poll waits without spawning another detached reader.
    pub async fn acquire_k8s_sa_token_file_read_permit_for_test() -> TestSemaphorePermit {
        crate::service_discovery::kubernetes::k8s_sa_token_file_read_limit()
            .acquire_owned()
            .await
            .expect("process-wide Kubernetes SA token read semaphore is never closed")
    }

    /// Exercise the crate-private stock-xDS credential boundary while keeping
    /// its metadata representation out of the public production API.
    pub async fn read_stock_xds_bearer_token_for_test(path: &str) -> Result<String, anyhow::Error> {
        use crate::modes::mesh::config_consumer::stock_xds_credential::{
            StockCredentialLifetimePolicy, StockXdsCredentialSource,
        };
        let source = StockXdsCredentialSource::new(
            Some(path.to_string()),
            StockCredentialLifetimePolicy::default(),
        );
        let credential = source
            .materialize()
            .await
            .map_err(|reason| anyhow::anyhow!("{reason}"))?
            .ok_or_else(|| anyhow::anyhow!("no stock xDS bearer credential configured"))?;
        credential
            .token()
            .to_str()
            .map(str::to_string)
            .map_err(|_| anyhow::anyhow!("stock xDS bearer token is not valid text metadata"))
    }

    /// Create a sparse oversized credential fixture without exposing a
    /// production API solely for external regression tests.
    pub fn write_sparse_credential_fixture_for_test(
        path: &std::path::Path,
        prefix: &[u8],
        logical_len: u64,
    ) -> std::io::Result<()> {
        crate::secrets::credential_file::write_sparse_credential_fixture(path, prefix, logical_len)
    }

    /// Drive [`crate::config::stable_file::read_stable_file`] with a hook that
    /// runs after the first identity/content probe and before the inter-probe
    /// settle (issue #3881).
    ///
    /// Production `read_stable_file` is this same function with an empty
    /// closure, so a test through here exercises the production path rather
    /// than a parallel one. The hook observes the first-probe bytes so a
    /// successor generation can be published in the settle window without
    /// racing the scheduler.
    pub fn read_stable_file_with_between_probes_for_test(
        path: &std::path::Path,
        options: crate::config::stable_file::StableFileReadOptions<'_>,
        between_probes: impl FnMut(&[u8]),
    ) -> Result<String, crate::config::stable_file::StableFileError> {
        crate::config::stable_file::read_stable_file_with_between_probes(
            path,
            options,
            between_probes,
        )
    }

    /// Exercise DP's crate-private concurrent listener supervisor without
    /// expanding the production API solely for external regression tests.
    pub async fn await_dp_listener_handles(
        listener_handles: Vec<tokio::task::JoinHandle<()>>,
        shutdown_tx: crate::overload::ShutdownSender,
    ) -> Result<(), tokio::task::JoinError> {
        crate::modes::data_plane::await_dp_listener_handles(listener_handles, shutdown_tx).await
    }

    /// Test-only view of sticky-session `Set-Cookie` construction (#3278).
    ///
    /// `namespace` / `upstream_id` are the scope the emitted token is bound to;
    /// the value must equal
    /// [`crate::load_balancer::sticky_session_token`] over the same scope and
    /// target, which is what makes the cookie resolvable back to that exact
    /// backend by `LoadBalancer::select_sticky`.
    pub fn build_sticky_cookie_header_for_test(
        cookie_name: &str,
        namespace: &str,
        upstream_id: &str,
        target: &crate::config::types::UpstreamTarget,
        config: &crate::config::types::HashOnCookieConfig,
    ) -> String {
        crate::proxy::build_sticky_cookie_header(
            cookie_name,
            namespace,
            upstream_id,
            target,
            config,
        )
        .expect("test cryptographic provider must initialize the sticky-session key")
    }

    /// Test-only view of the SINGLE sticky-affinity `Set-Cookie` mint site every
    /// response path shares (#3278).
    ///
    /// H1/H2 plain, buffered AND fully-streaming native gRPC, WebSocket
    /// upgrades, and the HTTP/3 relays all reach the wire through this function,
    /// so a test here covers the streaming gRPC fast path — which returns before
    /// the buffered branch ever runs — as well as the append semantics that keep
    /// a co-present backend `Set-Cookie` intact.
    pub fn inject_sticky_affinity_cookie_for_test(
        proxy: &crate::config::types::Proxy,
        balancers: &crate::load_balancer::LoadBalancerCacheInner,
        served_target: Option<&crate::config::types::UpstreamTarget>,
        reissue_needed: bool,
        response_headers: &mut HashMap<String, String>,
    ) -> bool {
        crate::proxy::inject_sticky_affinity_cookie(
            proxy,
            balancers,
            served_target,
            reissue_needed,
            response_headers,
        )
    }

    /// Test-only view of the sticky-binding lookup used by
    /// `backend_dispatch::select_upstream_target`'s early return (#3278).
    ///
    /// This is the production resolver, so a test through it also covers the
    /// selected-port precedence guard: a token whose target lives in a per-port
    /// policy lane that no longer elects this cookie must fail closed to
    /// ordinary selection instead of being honored. `health: None` keeps the
    /// test focused on pool/lane scoping; health filtering is covered directly
    /// through `LoadBalancerCache::select_sticky_from`.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_sticky_binding_for_test(
        proxy: &crate::config::types::Proxy,
        balancers: &crate::load_balancer::LoadBalancerCacheInner,
        upstream_id: &str,
        presented_token: &str,
        presented_cookie_name: &str,
        selection_port_scope: Option<u16>,
        subset_name: Option<&str>,
    ) -> Option<Arc<crate::config::types::UpstreamTarget>> {
        crate::proxy::backend_dispatch::resolve_sticky_binding(
            proxy,
            balancers,
            upstream_id,
            presented_token,
            presented_cookie_name,
            selection_port_scope,
            subset_name,
            None,
        )
    }

    /// Test-only view of the per-request wildcard DIAL concretization every
    /// H1/H2 and H3 request path applies to the selected target (#3278).
    ///
    /// This is the production helper, so a test through it exercises the real
    /// clone whose `host` is the request authority — the target that is dialed,
    /// pooled, and resolved, and the one whose identity is deliberately NOT the
    /// upstream's configured sticky identity.
    pub fn concretize_wildcard_target_for_request_for_test(
        target: Option<Arc<crate::config::types::UpstreamTarget>>,
        request_host: Option<&str>,
    ) -> Option<Arc<crate::config::types::UpstreamTarget>> {
        use crate::proxy::backend_dispatch::concretize_wildcard_target_for_request;
        concretize_wildcard_target_for_request(target, request_host)
    }

    /// Test adapter for the request-derived retry-target inputs.
    pub struct RetryTargetRequestForTest<'a> {
        pub base_hash_key: &'a str,
        pub client_ip: &'a str,
        pub proxy_headers: &'a std::collections::HashMap<String, String>,
        pub request_authority: Option<&'a str>,
    }

    /// Test-only view of shared retry-target selection (#3278 / PR #3585).
    ///
    /// Returns a DIAL target: a concretized previous wildcard is excluded by its
    /// configured identity, and a selected wildcard is re-concretized with
    /// `request_authority` (or the helper returns `None` rather than dialing a
    /// literal `*.example.com`).
    pub fn select_next_retry_target_for_test(
        state: &crate::proxy::ProxyState,
        epoch: &crate::request_epoch::RequestEpoch,
        proxy: &crate::config::types::Proxy,
        prev_target: &crate::config::types::UpstreamTarget,
        request: RetryTargetRequestForTest<'_>,
    ) -> Option<Arc<crate::config::types::UpstreamTarget>> {
        crate::proxy::backend_dispatch::select_next_retry_target(
            state,
            epoch,
            proxy,
            prev_target,
            crate::proxy::backend_dispatch::RetryTargetRequest {
                base_hash_key: request.base_hash_key,
                client_ip: request.client_ip,
                proxy_headers: request.proxy_headers,
                request_authority: request.request_authority,
            },
        )
    }

    /// Test-only view of shared H3-eligible retry selection (issue #3620).
    ///
    /// Excludes the original failed identity and drops every Unix-ineligible
    /// pool entry inside the single load-balancer selection pass.
    pub fn select_next_h3_eligible_retry_target_for_test(
        state: &crate::proxy::ProxyState,
        epoch: &crate::request_epoch::RequestEpoch,
        proxy: &crate::config::types::Proxy,
        prev_target: &crate::config::types::UpstreamTarget,
        request: RetryTargetRequestForTest<'_>,
    ) -> Option<Arc<crate::config::types::UpstreamTarget>> {
        crate::proxy::backend_dispatch::select_next_h3_eligible_retry_target(
            state,
            epoch,
            proxy,
            prev_target,
            crate::proxy::backend_dispatch::RetryTargetRequest {
                base_hash_key: request.base_hash_key,
                client_ip: request.client_ip,
                proxy_headers: request.proxy_headers,
                request_authority: request.request_authority,
            },
        )
    }

    /// Test-only view of the shared retry-rotation reissue derivation every
    /// response path uses to decide whether — and for which backend — a
    /// sticky-session cookie must be minted (#3278).
    pub fn sticky_cookie_reissue_target_for_test<'a>(
        selection_needs_set: bool,
        selected_target: Option<&crate::config::types::UpstreamTarget>,
        served_target: Option<&'a crate::config::types::UpstreamTarget>,
    ) -> Option<&'a crate::config::types::UpstreamTarget> {
        crate::proxy::backend_dispatch::sticky_cookie_reissue_target(
            selection_needs_set,
            selected_target,
            served_target,
        )
    }

    /// Public mirror of the crate-private TCP accept-loop peer class.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TcpAcceptLoopClass {
        Primary,
        Extra { index: usize },
    }

    impl TcpAcceptLoopClass {
        fn into_production(self) -> crate::proxy::tcp_proxy::TcpAcceptLoopClass {
            match self {
                Self::Primary => crate::proxy::tcp_proxy::TcpAcceptLoopClass::Primary,
                Self::Extra { index } => {
                    crate::proxy::tcp_proxy::TcpAcceptLoopClass::Extra { index }
                }
            }
        }
    }

    /// Supervise TCP accept-loop peers the same way production does.
    pub async fn supervise_tcp_accept_loop_peers_for_test(
        peers: Vec<(
            TcpAcceptLoopClass,
            tokio::task::JoinHandle<Result<(), anyhow::Error>>,
        )>,
        cancel_siblings: impl FnOnce(),
    ) -> Result<(), anyhow::Error> {
        let peers = peers
            .into_iter()
            .map(|(class, handle)| (class.into_production(), handle))
            .collect();
        crate::proxy::tcp_proxy::supervise_tcp_accept_loop_peers(peers, cancel_siblings).await
    }

    /// Bind the production exclusive TCP proxy listener and duplicate it for
    /// `accept_threads` intra-process workers (issue #3924).
    pub fn bind_exclusive_proxy_accept_listeners_for_test(
        addr: std::net::SocketAddr,
        backlog: i32,
        accept_threads: usize,
    ) -> Result<Vec<tokio::net::TcpListener>, anyhow::Error> {
        crate::proxy::bind_exclusive_proxy_accept_listeners(
            addr,
            backlog,
            None,
            accept_threads,
            crate::proxy::ProxyListenerBind::default(),
        )
    }

    /// Independent TCP listen bind that sets `SO_REUSEADDR` and, on Unix,
    /// `SO_REUSEPORT` — the posture a second ferrum-edge process used before
    /// exclusive bind (issue #3924).
    pub fn try_foreign_reuseport_tcp_bind_for_test(
        addr: std::net::SocketAddr,
    ) -> std::io::Result<std::net::TcpListener> {
        let socket = socket2::Socket::new(
            if addr.is_ipv6() {
                socket2::Domain::IPV6
            } else {
                socket2::Domain::IPV4
            },
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_reuse_address(true)?;
        #[cfg(unix)]
        socket.set_reuse_port(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        socket.listen(128)?;
        Ok(socket.into())
    }

    /// Classify an unexpected DTLS recv-loop JoinHandle result the same way
    /// production does when the accept loop observes recv-task exit.
    pub fn classify_dtls_recv_loop_exit_for_test(
        join_result: Result<Result<(), anyhow::Error>, tokio::task::JoinError>,
    ) -> anyhow::Error {
        crate::proxy::udp_proxy::classify_dtls_recv_loop_exit(join_result)
    }

    /// Drive DTLS recv-loop vs shutdown supervision with synthetic tasks.
    pub async fn supervise_dtls_recv_loop_task_for_test(
        server_task: tokio::task::JoinHandle<Result<(), anyhow::Error>>,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
        global_shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
        started: std::sync::Arc<std::sync::atomic::AtomicBool>,
        on_shutdown: impl FnOnce(),
    ) -> Result<(), anyhow::Error> {
        crate::proxy::udp_proxy::supervise_dtls_recv_loop_task(
            server_task,
            shutdown_rx,
            global_shutdown_rx,
            started,
            on_shutdown,
        )
        .await
    }

    /// Run `plugin`'s query credential redaction discovery on `ctx` exactly
    /// as the authentication dispatcher does, recording its scans when it is
    /// a built-in plugin with a configured query location.
    #[cfg(feature = "test-support")]
    pub fn run_query_credential_discovery_for_test(
        ctx: &mut crate::plugins::RequestContext,
        plugin: &std::sync::Arc<dyn crate::plugins::Plugin>,
    ) {
        let records = ctx.raw_query_string().is_some()
            && plugin.has_query_credential_locations()
            && crate::plugins::is_builtin_plugin(plugin.as_ref());
        if records {
            ctx.set_query_credential_scan_recording(Some(plugin));
        }
        plugin.mark_query_credentials_for_redaction(ctx);
        if records {
            ctx.set_query_credential_scan_recording(None);
        }
    }

    /// How many query credential scans the context records.
    #[cfg(feature = "test-support")]
    pub fn recorded_query_credential_scan_count_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> usize {
        ctx.recorded_query_credential_scan_count()
    }

    /// Report private compression ownership without exposing it through public
    /// transaction metadata in production.
    pub fn compression_ownership_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> (Option<u64>, Option<u64>) {
        ctx.compression_ownership_for_test()
    }

    /// Confirm that private MCP routing identity was cleared without exposing
    /// the trusted rewrite through public request metadata.
    pub fn mcp_trusted_tool_name_rewrite_is_none_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.mcp_trusted_tool_name_rewrite.is_none()
    }

    /// Take the aggregate SSE listener lease staged by an `mcp_gateway` GET
    /// attach. Production code adopts it onto the normalized reject; tests take
    /// it to drive the live multiplex path without a full proxy.
    pub fn take_mcp_aggregate_sse_listener_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) -> Option<crate::plugins::mcp_aggregate_sse::AggregateSseListener> {
        ctx.mcp_aggregate_sse.take()
    }

    /// Whether a request context is still holding an aggregate SSE listener
    /// lease. Used to prove a replaced rejection released the session slot.
    pub fn mcp_aggregate_sse_listener_is_staged_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.mcp_aggregate_sse.is_some()
    }

    /// Whether this request is still holding an OPEN JSON-RPC request stream
    /// identity. Used to prove the request-side open happens before the slow
    /// aggregate work, and that a terminal delivery released it.
    pub fn mcp_sse_stream_is_open_for_test(ctx: &crate::plugins::RequestContext) -> bool {
        ctx.mcp_sse_stream.is_some()
    }

    /// The backend method a plugin selected for this request, as the H1/H2
    /// and native H3 dispatch ladders read it after `before_proxy`.
    pub fn backend_method_override_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<&'static str> {
        ctx.backend_method_override
    }

    /// Replace the plugin-selected backend method, standing in for a later
    /// plugin that tampers with a bridged call after admission.
    pub fn set_backend_method_override_for_test(
        ctx: &mut crate::plugins::RequestContext,
        method: Option<&'static str>,
    ) {
        ctx.backend_method_override = method;
    }

    /// Whether this request carries an `mcp_gateway` OpenAPI bridge claim.
    pub fn mcp_bridge_is_claimed_for_test(ctx: &crate::plugins::RequestContext) -> bool {
        ctx.mcp_bridge.is_some()
    }

    /// Run the proxy pipeline's POST-attached SSE retention boundary over a
    /// finalized response.
    ///
    /// Plugin-level tests drive `mcp_gateway` directly, without the proxy, so
    /// the reservation `deliver_deferred_response_on_post` stages on the request
    /// context would otherwise only ever be aborted and nothing would enter
    /// replay history. This is the SAME predicate and the SAME settle call
    /// `handle_proxy_request_inner` and the native-H3 writer use, so a test
    /// cannot assert replay behaviour the pipeline would not actually produce.
    /// Returns `true` when the response was accepted and retained.
    pub fn settle_mcp_sse_publication_for_test(
        ctx: &mut crate::plugins::RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
        response_body: &[u8],
    ) -> bool {
        let Some(publication) = ctx.mcp_sse_publication.take() else {
            return false;
        };
        let accepted = crate::proxy::mcp_sse_publication_matches_response(
            &publication,
            response_status,
            response_headers,
            response_body,
        );
        crate::proxy::settle_mcp_sse_publication(publication, accepted)
    }

    /// Whether a request context is still holding a staged POST-attached SSE
    /// publication. Used to prove an inline fallback released the reservation.
    pub fn mcp_sse_publication_is_staged_for_test(ctx: &crate::plugins::RequestContext) -> bool {
        ctx.mcp_sse_publication.is_some()
    }

    /// Settle a staged POST-attached SSE publication as UNDELIVERED, the way the
    /// native-H3 writer settles one whose body write did not complete.
    ///
    /// The commit predicate already matched; H3's extra term — every DATA byte
    /// accepted by the send stream before FIN — did not. A real partial QUIC
    /// write cannot be produced without a live H3 transport, so this drives the
    /// same shared settle call that writer reaches.
    pub fn settle_mcp_sse_publication_undelivered_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) -> bool {
        let Some(publication) = ctx.mcp_sse_publication.take() else {
            return false;
        };
        crate::proxy::settle_mcp_sse_publication(publication, false)
    }

    /// Mark a request context the way the proxy marks it for the duration of the
    /// SYNTHETIC short-circuit response-body hook phase.
    ///
    /// The proxy sets this for every synthetic writer — the H1/H2 `before_proxy`
    /// rejection writer and each native-H3 reject writer share one core — and
    /// restores it afterwards. A plugin-level test sets it to drive exactly the
    /// lifecycle those writers produce.
    pub fn mark_synthetic_short_circuit_for_test(ctx: &mut crate::plugins::RequestContext) {
        ctx.metadata.insert(
            crate::proxy::SYNTHETIC_SHORT_CIRCUIT_METADATA_KEY.to_string(),
            "true".to_string(),
        );
    }

    /// Run the proxy's LATE final-response policy re-close over a representation
    /// a legacy final-body hook selected.
    ///
    /// This is the production entry point (`handle_proxy_request_inner` and the
    /// native-H3 buffered writer both call it), so a test can prove what the
    /// authoritative final body and header phases actually decide about a
    /// re-framed representation rather than asserting a predicate in isolation.
    /// Returns `true` when a policy replaced the response.
    pub async fn enforce_late_final_response_policy_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut HashMap<String, String>,
        response_body: &mut bytes::Bytes,
    ) -> bool {
        let header_policy_plugins: Vec<Arc<dyn Plugin>> = plugins
            .iter()
            .filter(|plugin| plugin.is_initial_response_header_policy())
            .cloned()
            .collect();
        crate::proxy::enforce_late_buffered_final_response_policy(
            plugins,
            ctx,
            response_status,
            response_headers,
            response_body,
            &header_policy_plugins,
        )
        .await
    }

    /// Drop just the multiplexed stream lease, modelling a request that ended
    /// without producing a response — a backend failure, a replaced rejection,
    /// or a client transport disconnect. The identity must terminalize and its
    /// per-session capacity must come back exactly once.
    pub fn drop_mcp_sse_stream_for_test(ctx: &mut crate::plugins::RequestContext) {
        ctx.mcp_sse_stream = None;
    }

    /// Build the production H1/H2 wire parts and streaming body for a finalized
    /// aggregate SSE rejection. Proves the transport construction: the framing
    /// decision removes `Content-Length` and the body is fed by the broker's
    /// retained event ring rather than a copy of it.
    pub fn build_aggregate_sse_reject_for_test(
        headers: HashMap<String, String>,
        listener: crate::plugins::mcp_aggregate_sse::AggregateSseListener,
    ) -> (http::response::Parts, crate::proxy::body::ProxyBody) {
        let disposition = crate::proxy::headers::RejectBodyDisposition::for_request("GET", 200);
        let reject = crate::proxy::NormalizedRejectResponse {
            http_status: StatusCode::OK,
            headers,
            body: bytes::Bytes::new(),
            grpc_status: None,
            grpc_message: None,
            failed_websocket_handshake: false,
            body_disposition: disposition,
            grpc_trailers: HashMap::new(),
            aggregate_sse: Some(crate::proxy::AdoptedAggregateSse {
                listener,
                response_byte_ceiling: 0,
            }),
        };
        crate::proxy::build_response_from_normalized_reject(reject).into_parts()
    }

    /// Run a plugin rejection through the production H1/H2 reject lifecycle
    /// (`finalize_reject_response_with_after_proxy_hooks`: the shared synthetic
    /// finalizer, the reject-path hooks, and the aggregate SSE adoption gate)
    /// and build the client response exactly as the H1/H2 writer does.
    pub async fn finalize_and_build_plugin_reject_response_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        rejection: crate::plugins::PluginResult,
    ) -> (http::response::Parts, crate::proxy::body::ProxyBody) {
        let Some(parts) = crate::proxy::plugin_result_into_reject_parts(rejection) else {
            panic!("finalize_and_build_plugin_reject_response_for_test needs a rejection");
        };
        let status = StatusCode::from_u16(parts.status_code).unwrap_or(StatusCode::BAD_GATEWAY);
        let normalized = crate::proxy::finalize_reject_response_with_after_proxy_hooks(
            plugins,
            ctx,
            status,
            parts.body,
            parts.headers,
            false,
        )
        .await;
        crate::proxy::build_response_from_normalized_reject(normalized).into_parts()
    }

    /// Whether a finalized reject header map still selects the gateway-authored
    /// `text/event-stream` representation the SSE adoption gate requires.
    pub fn reject_headers_select_event_stream_for_test(headers: &HashMap<String, String>) -> bool {
        crate::proxy::response_headers_select_event_stream(headers)
    }

    /// Whether a routed `tools/call` pinned a private outputSchema validator.
    pub fn mcp_validate_tool_result_is_some_for_test(ctx: &crate::plugins::RequestContext) -> bool {
        ctx.mcp_validate_tool_result.is_some()
    }

    /// Whether two contexts hold the same pinned outputSchema validator Arc
    /// (pointer equality). Used to prove compatibility clones and in-flight
    /// requests keep the dispatch-time snapshot.
    pub fn mcp_validate_tool_result_ptr_eq_for_test(
        left: &crate::plugins::RequestContext,
        right: &crate::plugins::RequestContext,
    ) -> bool {
        match (
            left.mcp_validate_tool_result.as_ref(),
            right.mcp_validate_tool_result.as_ref(),
        ) {
            (Some(left), Some(right)) => std::sync::Arc::ptr_eq(left, right),
            (None, None) => true,
            _ => false,
        }
    }

    /// Read-only view of the private aggregate-batch upstream-dispatch guard.
    /// Intentionally has no setter: tests must prove the guard cannot be forged
    /// from public metadata, so nothing outside `mcp_gateway` may set it.
    pub fn mcp_batch_forbids_upstream_for_test(ctx: &crate::plugins::RequestContext) -> bool {
        ctx.mcp_batch_forbids_upstream
    }

    pub fn take_compression_response_buffer_permit_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        ctx.take_compression_response_buffer_permit()
    }

    /// Whether a compression instance reserved response-buffer admission for this
    /// request in `before_proxy` (the early bound on the buffered population).
    pub fn compression_response_admission_reserved_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.has_compression_response_admission_owner()
    }

    /// Whether `before_proxy` negotiated a compressible coding but could not
    /// obtain bounded response-buffer admission (so the response streams identity).
    pub fn compression_response_admission_declined_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.compression_response_admission_declined()
    }

    /// Build the request-body-hook compatibility context. Used to prove the
    /// reserved response-buffer permit stays on the donor (live) context rather
    /// than being moved into this short-lived clone.
    pub fn clone_for_final_request_body_hooks_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) -> crate::plugins::RequestContext {
        ctx.clone_for_final_request_body_hooks()
    }

    /// Run the initial dispatch-boundary gateway-assertion refresh the H1/H2
    /// ladder and the native HTTP/3 frontend share
    /// (`crate::proxy::refresh_initial_backend_gateway_assertion_headers`),
    /// so ownership tests can observe whether it materialized an owned copy
    /// of the request header map.
    pub fn refresh_initial_backend_gateway_assertion_headers_for_test(
        ctx: &mut crate::plugins::RequestContext,
        owned_proxy_headers: &mut Option<std::collections::HashMap<String, String>>,
    ) {
        crate::proxy::refresh_initial_backend_gateway_assertion_headers(ctx, owned_proxy_headers);
    }

    /// Model proxy core's typed backend-dispatch provenance for direct plugin
    /// lifecycle tests that never enter an HTTP dispatch path. `error_class:
    /// None` records an authoritative backend response; a class with
    /// `request_on_wire: false` records a pre-wire refusal, and with `true` an
    /// ambiguous post-wire failure.
    pub fn record_backend_dispatch_outcome_for_test(
        ctx: &mut crate::plugins::RequestContext,
        error_class: Option<crate::retry::ErrorClass>,
        request_on_wire: bool,
    ) {
        ctx.record_backend_dispatch_outcome(error_class, request_on_wire);
    }

    /// Model proxy core's typed marker for a route-rule total deadline that
    /// expired while a backend held the request (the gateway-authored route
    /// `504`), for direct plugin lifecycle tests.
    pub fn mark_route_request_timeout_in_dispatch_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) {
        ctx.mark_route_request_timeout_exceeded(crate::proxy::ROUTE_REQUEST_TIMEOUT_PHASE_DISPATCH);
    }

    /// Attach a gateway diagnostic-reference slot to a request context, as
    /// the HTTP frontends do when `FERRUM_DIAGNOSTIC_REFS` is enabled, so
    /// external tests can observe what the rejection and attempt recording
    /// sites write into it.
    pub fn set_diagnostic_slot_for_test(
        ctx: &mut crate::plugins::RequestContext,
        slot: Arc<crate::diagnostic_ref::DiagnosticSlot>,
    ) {
        ctx.set_diagnostic_slot(Some(slot));
    }

    /// Record one backend attempt through the request context, as the retry
    /// loops and final dispatch sites do.
    pub fn record_backend_attempt_for_test(
        ctx: &crate::plugins::RequestContext,
        error_class: Option<crate::retry::ErrorClass>,
        request_on_wire: bool,
        response_status: Option<u16>,
    ) {
        ctx.record_backend_attempt(error_class, request_on_wire, response_status);
    }

    /// Begin a backend attempt's `otel_tracing` CLIENT span (issue #5864) as
    /// the retry loops' dispatch sites do, drive `attempt` in the attempt's
    /// scope as they poll the dispatch, and return the header map the attempt
    /// dispatched with the attempt's output.
    pub async fn run_backend_attempt_for_test<F: std::future::Future>(
        ctx: &crate::plugins::RequestContext,
        backend_url: &str,
        headers: &HashMap<String, String>,
        attempt: F,
    ) -> (HashMap<String, String>, F::Output) {
        let span = ctx.begin_backend_attempt_span(backend_url, headers);
        let dispatched = span.headers(headers).clone();
        let attempt = std::pin::pin!(attempt);
        let output = span.scope(attempt).await;
        (dispatched, output)
    }

    /// [`run_backend_attempt_for_test`] for a dispatch whose backend headers
    /// are an ordered header list, as the WebSocket upgrades begin theirs
    /// (issue #5867).
    pub async fn run_backend_attempt_with_header_list_for_test<F: std::future::Future>(
        ctx: &crate::plugins::RequestContext,
        backend_url: &str,
        headers: &[(String, String)],
        attempt: F,
    ) -> (Vec<(String, String)>, F::Output) {
        let span = ctx.begin_backend_attempt_span_for_header_list(backend_url, headers);
        let dispatched = span.header_list(headers).to_vec();
        let attempt = std::pin::pin!(attempt);
        let output = span.scope(attempt).await;
        (dispatched, output)
    }

    /// Time a connection setup as the connection pools do (issues #5867 and
    /// #5875): read the setup clock, which only a traced attempt being polled
    /// arms, then report every setup phase from it. Returns whether the clock
    /// was read.
    pub fn note_backend_connection_setup_timed_for_test() -> bool {
        let started = crate::plugins::otel_tracing::backend_connection_setup_clock();
        crate::plugins::otel_tracing::note_backend_dns_resolution_since(started);
        crate::plugins::otel_tracing::note_backend_tcp_connect_since(started);
        crate::plugins::otel_tracing::note_backend_tls_handshake_since(started);
        crate::plugins::otel_tracing::note_backend_connection_established_since(started);
        started.is_some()
    }

    /// Begin a connection setup as the connection pools do (issue #5875) and
    /// abandon it, as a setup that fails does: the setup clock notes the
    /// setup in the same lookup that reads it. Returns whether the clock was
    /// read.
    pub fn note_backend_connection_setup_failed_for_test() -> bool {
        crate::plugins::otel_tracing::backend_connection_setup_clock().is_some()
    }

    /// Whether `ctx` records backend attempts: a diagnostic-reference slot or
    /// an `otel_tracing` attempt recorder is installed (issue #5875).
    pub fn records_backend_attempts_for_test(ctx: &crate::plugins::RequestContext) -> bool {
        ctx.records_backend_attempts()
    }

    /// How an HTTP/3 → HTTP/1.1/HTTP/2 bridge attempt ended, as the bridge
    /// classifies it before recording it (issue #5875).
    pub enum PlainBridgeAttemptEndForTest {
        /// The backend answered with this status.
        Response(u16),
        HeaderTimeout,
        /// A response-header bound that fired while the client had not
        /// finished its own streamed upload.
        ClientUploadStall,
        WriteWatermark,
        /// A gRPC-Web deadline that fired after the attempt was handed to the
        /// backend, or before.
        GrpcWebDeadline {
            handed_off: bool,
        },
        PeerGone,
        UploadTooLarge,
    }

    /// Record a bridge attempt that ended as `end` at the bridge's one record
    /// point (issue #5875).
    pub fn record_plain_bridge_attempt_for_test(
        ctx: &mut crate::plugins::RequestContext,
        end: PlainBridgeAttemptEndForTest,
    ) {
        use crate::http3::cross_protocol::{PlainAttemptEnd, PlainExchangeFailure};
        let client_upload_stalled = matches!(end, PlainBridgeAttemptEndForTest::ClientUploadStall);
        let end: PlainAttemptEnd<Result<reqwest::Response, PlainExchangeFailure>, ()> = match end {
            PlainBridgeAttemptEndForTest::Response(status) => {
                let mut response = http::Response::new(reqwest::Body::from(Vec::<u8>::new()));
                *response.status_mut() =
                    http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::OK);
                PlainAttemptEnd::Settled(Ok(reqwest::Response::from(response)))
            }
            PlainBridgeAttemptEndForTest::HeaderTimeout
            | PlainBridgeAttemptEndForTest::ClientUploadStall => PlainAttemptEnd::HeaderTimeout,
            PlainBridgeAttemptEndForTest::WriteWatermark => PlainAttemptEnd::WriteWatermark,
            PlainBridgeAttemptEndForTest::GrpcWebDeadline { handed_off } => {
                PlainAttemptEnd::GrpcWebDeadline { handed_off }
            }
            PlainBridgeAttemptEndForTest::PeerGone => PlainAttemptEnd::PeerGone,
            PlainBridgeAttemptEndForTest::UploadTooLarge => PlainAttemptEnd::UploadTooLarge(()),
        };
        end.record_after_header_bound(ctx, client_upload_stalled);
    }

    /// The gateway-local refusal of a direct WebSocket dial, as the WebSocket
    /// handshake loops screen it before an attempt begins (issue #5875):
    /// `Some` with the refusal's message, `None` when the dial may proceed.
    pub fn websocket_backend_dial_refusal_for_test(
        backend_url: &str,
        proxy: &crate::config::types::Proxy,
        env_config: &crate::config::EnvConfig,
    ) -> Option<String> {
        crate::proxy::websocket_backend_dial_refusal(backend_url, proxy, env_config)
            .map(|refusal| refusal.to_string())
    }

    /// A begun backend attempt's `otel_tracing` CLIENT span (issue #5864),
    /// held as a dispatch site holds it, so a test can drop it (and the
    /// request) before the attempt ends.
    pub struct BackendAttemptForTest(crate::plugins::otel_tracing::BackendAttemptSpan);

    impl BackendAttemptForTest {
        /// Begin the next backend attempt, as its dispatch site does.
        pub fn begin(
            ctx: &crate::plugins::RequestContext,
            backend_url: &str,
            headers: &HashMap<String, String>,
        ) -> Self {
            Self(ctx.begin_backend_attempt_span(backend_url, headers))
        }

        /// The dispatch reports its own handoff to the backend, as
        /// `proxy_to_backend` does: polling the attempt no longer hands it
        /// over, [`note_backend_attempt_handed_off_for_test`] does.
        pub fn handoff_reported_by_dispatch(&self) {
            self.0.handoff_reported_by_dispatch();
        }

        /// The header map this attempt dispatches.
        pub fn headers(&self, headers: &HashMap<String, String>) -> HashMap<String, String> {
            self.0.headers(headers).clone()
        }

        /// Drive `attempt` in this attempt's scope.
        pub async fn run<F: std::future::Future>(&self, attempt: F) -> F::Output {
            let attempt = std::pin::pin!(attempt);
            self.0.scope(attempt).await
        }
    }

    /// Report, as `proxy_to_backend` does at its handoff, that the backend
    /// attempt being polled was handed to the backend.
    pub fn note_backend_attempt_handed_off_for_test() {
        crate::plugins::otel_tracing::note_backend_attempt_handed_off();
    }

    /// Report, as the connection pools do, that the backend attempt being
    /// polled rides a pooled connection it did not open.
    pub fn note_backend_connection_reused_for_test() {
        crate::plugins::otel_tracing::note_backend_connection_reused();
    }

    /// Report, as the connection pools do, a connection the backend attempt
    /// being polled established, with the setup phases the pool timed.
    pub fn note_backend_connection_setup_for_test(
        setup: Duration,
        dns: Duration,
        tcp_connect: Duration,
        tls_handshake: Option<Duration>,
    ) {
        crate::plugins::otel_tracing::note_backend_connection_setup_started();
        crate::plugins::otel_tracing::note_backend_dns_resolution(dns);
        crate::plugins::otel_tracing::note_backend_tcp_connect(tcp_connect);
        if let Some(tls_handshake) = tls_handshake {
            crate::plugins::otel_tracing::note_backend_tls_handshake(tls_handshake);
        }
        crate::plugins::otel_tracing::note_backend_connection_established(setup);
    }

    /// Model the transport-owned empty-body proof for direct plugin lifecycle
    /// tests that do not enter through an HTTP proxy body-drain path.
    pub fn set_replay_request_body_empty_proven_for_test(
        ctx: &mut crate::plugins::RequestContext,
        proven: bool,
    ) {
        ctx.set_replay_request_body_empty_proven(proven);
    }

    pub fn gateway_response_compression_algorithm_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<&'static str> {
        ctx.gateway_response_compression_algorithm()
    }

    pub fn reconcile_aborted_gateway_response_encoding_for_test(
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut std::collections::HashMap<String, String>,
        response_body: &mut bytes::Bytes,
    ) -> bool {
        crate::plugins::compression::reconcile_aborted_gateway_response_encoding(
            ctx,
            response_status,
            response_headers,
            response_body,
        )
    }

    /// The exact effective-chain security-composition validator every plugin
    /// cache construction and every admin candidate admission runs. Exposed so
    /// tests can drive it with a synthetic capability plugin that no built-in
    /// can express.
    pub fn validate_plugin_security_composition_for_test(
        plugins: &[Arc<dyn Plugin>],
    ) -> Result<(), String> {
        crate::plugin_cache::validate_plugin_security_composition(plugins)
    }

    pub fn validate_correlation_id_composition_for_test(
        plugins: &[Arc<dyn Plugin>],
    ) -> Result<(), String> {
        crate::plugin_cache::validate_correlation_id_composition(plugins, None)
    }

    pub fn validate_correlation_id_composition_with_real_ip_header_for_test(
        plugins: &[Arc<dyn Plugin>],
        real_ip_header: Option<&str>,
    ) -> Result<(), String> {
        crate::plugin_cache::validate_correlation_id_composition(plugins, real_ip_header)
    }

    pub fn correlation_id_with_real_ip_header_for_test(
        config: &serde_json::Value,
        real_ip_header: Option<&str>,
    ) -> Result<crate::plugins::correlation_id::CorrelationId, String> {
        crate::plugins::correlation_id::CorrelationId::new_with_real_ip_header(
            config,
            real_ip_header,
        )
    }

    /// Whether private request provenance records `name`/`value` as a
    /// gateway-minted correlation header. Public metadata cannot set this.
    pub fn is_gateway_generated_correlation_header_for_test(
        ctx: &crate::plugins::RequestContext,
        name: &str,
        value: &str,
    ) -> bool {
        ctx.is_gateway_generated_correlation_header(name, value)
    }

    pub fn udp_dtls_disconnect_metadata_after_datagram_metadata_for_test(
        ctx: &mut crate::plugins::StreamConnectionContext,
        datagram_metadata: crate::plugins::MetadataMap,
    ) -> (HashMap<String, String>, HashMap<String, String>) {
        let (connect_metadata, correlation_ids) = ctx.take_metadata_with_correlation_ids();

        let udp_metadata = std::sync::Mutex::new(connect_metadata.clone());
        crate::plugins::UdpMetadataSink::new(&udp_metadata).update(|metadata| {
            metadata.extend(datagram_metadata.clone());
        });
        let udp_metadata = crate::proxy::udp_proxy::finalize_stream_summary_metadata(
            udp_metadata
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone(),
            &correlation_ids,
        );

        let mut dtls_metadata = connect_metadata;
        dtls_metadata.extend(datagram_metadata);
        let dtls_metadata = crate::proxy::udp_proxy::finalize_stream_summary_metadata(
            dtls_metadata,
            &correlation_ids,
        );

        (
            udp_metadata.into_iter().collect(),
            dtls_metadata.into_iter().collect(),
        )
    }

    /// Signal a UDP reply task to stop using the production flag+`notify_one`
    /// contract (permit-storing wake).
    pub fn signal_udp_reply_task_stop_for_test(
        stop_flag: &std::sync::atomic::AtomicBool,
        stop_notify: &tokio::sync::Notify,
    ) {
        crate::proxy::udp_proxy::signal_udp_reply_task_stop(stop_flag, stop_notify);
    }

    /// Race `recv` against the UDP reply-task stop signal with the production
    /// register-then-check ordering. `cancel` is an additional select arm
    /// (production passes listener/global shutdown; tests pass `pending()`).
    pub async fn udp_reply_recv_until_stop_for_test<F, C, T>(
        stop_flag: &std::sync::atomic::AtomicBool,
        stop_notify: &tokio::sync::Notify,
        recv: F,
        cancel: C,
    ) -> Option<T>
    where
        F: std::future::Future<Output = T>,
        C: std::future::Future<Output = ()>,
    {
        crate::proxy::udp_proxy::udp_reply_recv_until_stop(stop_flag, stop_notify, recv, cancel)
            .await
    }

    /// Send one UDP reply with the production race against the stop of its session,
    /// its listener, and the gateway.
    pub async fn udp_reply_send_unless_stopped_for_test<F>(
        stop_flag: &std::sync::atomic::AtomicBool,
        stop_notify: &tokio::sync::Notify,
        listener_shutdown: &mut tokio::sync::watch::Receiver<bool>,
        global_shutdown: &mut Option<tokio::sync::watch::Receiver<bool>>,
        send: F,
    ) -> Option<F::Output>
    where
        F: std::future::Future,
    {
        crate::proxy::udp_proxy::udp_reply_send_unless_stopped(
            stop_flag,
            stop_notify,
            listener_shutdown,
            global_shutdown,
            send,
        )
        .await
    }

    /// Resolve a live UDP `last_client` cache hit, clearing the entry when the
    /// cached session is expired (same seam the recv loop uses).
    pub fn take_udp_last_client_if_live_for_test<T>(
        last_client: &mut Option<(std::net::SocketAddr, std::sync::Arc<T>)>,
        client_addr: std::net::SocketAddr,
        is_expired: impl FnOnce(&T) -> bool,
    ) -> Option<std::sync::Arc<T>> {
        // The production cache is keyed by the full session identity (client
        // tuple + selected destination IP + exact namespaced route owner +
        // listener generation). This seam
        // keeps the historical client-tuple shape by projecting onto the
        // route-less key; `take_udp_last_client_if_live_keyed_for_test` covers
        // the destination-routed case.
        let mut keyed = last_client.take().map(|(addr, session)| {
            (
                crate::proxy::udp_proxy::UdpSessionKey::undestined(addr, 0),
                session,
            )
        });
        let result = crate::proxy::udp_proxy::take_udp_last_client_if_live(
            &mut keyed,
            &crate::proxy::udp_proxy::UdpSessionKey::undestined(client_addr, 0),
            is_expired,
        );
        *last_client = keyed.map(|(key, session)| (key.client, session));
        result
    }

    /// Same seam over the full production session key, so a test can prove that
    /// one client tuple addressing two same-port Service destinations — or the
    /// same destination under two namespaced owners — resolves to two
    /// independent cache entries (issue #3861).
    pub fn take_udp_last_client_if_live_keyed_for_test<T>(
        last_client: &mut Option<(crate::proxy::udp_proxy::UdpSessionKey, std::sync::Arc<T>)>,
        key: crate::proxy::udp_proxy::UdpSessionKey,
        is_expired: impl FnOnce(&T) -> bool,
    ) -> Option<std::sync::Arc<T>> {
        crate::proxy::udp_proxy::take_udp_last_client_if_live(last_client, &key, is_expired)
    }

    /// Session-setup UDP load-balancer hash key. Destination-routed listeners
    /// concatenate `client|dest` so one source socket addressing two same-port
    /// ClusterIPs cannot share a Round-Robin slot.
    pub fn udp_session_lb_hash_key_for_test(
        client: std::net::IpAddr,
        destination: Option<std::net::IpAddr>,
    ) -> String {
        crate::proxy::udp_proxy::udp_session_lb_hash_key(client, destination)
    }

    /// Whether a literal backend host is in the same IP family as the session
    /// destination. Hostnames are treated as matching (DNS filters later).
    pub fn udp_backend_host_matches_destination_family_for_test(
        host: &str,
        destination: std::net::IpAddr,
    ) -> bool {
        crate::proxy::udp_proxy::udp_backend_host_matches_destination_family(host, destination)
    }

    /// The per-port LB lane admission policy every stream path shares
    /// (`backend_dispatch::stream_port_lane`). A refusal renders as its variant
    /// name (`LeastLatency` / `NonIpHashKey`).
    pub fn stream_port_lane_for_test(
        proxy: &crate::config::types::Proxy,
        snapshot: &crate::load_balancer::LoadBalancerCacheInner,
        upstream_id: &str,
        health_port_scope: Option<u16>,
        selection_subset: Option<&str>,
    ) -> Result<Option<u16>, String> {
        crate::proxy::backend_dispatch::stream_port_lane(
            proxy,
            snapshot,
            upstream_id,
            health_port_scope,
            selection_subset,
        )
        .map_err(|refusal| format!("{refusal:?}"))
    }

    /// `backend_dispatch::stream_health_port_scope`: the per-port scope a stream
    /// path hands to [`stream_port_lane_for_test`].
    pub fn stream_health_port_scope_for_test(
        proxy: &crate::config::types::Proxy,
        snapshot: &crate::load_balancer::LoadBalancerCacheInner,
        upstream_id: &str,
        dispatch_port: u16,
    ) -> Option<u16> {
        crate::proxy::backend_dispatch::stream_health_port_scope(
            proxy,
            snapshot,
            upstream_id,
            dispatch_port,
        )
    }

    /// The shared hyper HTTP/2 client builder every `PoolConfig`-driven pool
    /// family uses (`pool::hyper_h2_client_builder`). hyper's builder has no
    /// getters, but its `Debug` rendering covers the full HTTP/2 config, and it
    /// can drive a real handshake over an in-memory transport.
    pub fn hyper_h2_client_builder_for_test(
        pool_config: &crate::config::PoolConfig,
    ) -> hyper::client::conn::http2::Builder<hyper_util::rt::TokioExecutor> {
        crate::pool::hyper_h2_client_builder(pool_config)
    }

    /// UDP backend selection with an optional session destination, so tests can
    /// prove destination-family eligibility stays inside load-balancer health,
    /// algorithm, and port-lane selection (hosted NodeWaypoint same-port demux).
    pub fn resolve_udp_backend_target_for_destination_for_test(
        proxy: &crate::config::types::Proxy,
        snapshot: &crate::load_balancer::LoadBalancerCacheInner,
        health_checker: &crate::health_check::HealthChecker,
        lb_hash_key: &str,
        destination: Option<std::net::IpAddr>,
    ) -> Result<(String, u16), String> {
        crate::proxy::udp_proxy::resolve_backend_target(
            proxy,
            snapshot,
            health_checker,
            lb_hash_key,
            destination,
        )
        .map_err(|err| err.to_string())
    }

    /// Every configured target of an upstream that a TCP, UDP or DTLS proxy of
    /// `config` uses, as `proxy -> host:port`, with the reason such a proxy
    /// refuses to dial it.
    pub fn stream_proxy_targets_for_test(
        config: &crate::config::types::GatewayConfig,
    ) -> Vec<(String, Option<&'static str>)> {
        let mut targets = Vec::new();
        for proxy in &config.proxies {
            let Some(upstream_id) = proxy.upstream_id.as_deref() else {
                continue;
            };
            if !proxy.effective_scheme().is_stream() {
                continue;
            }
            for upstream in &config.upstreams {
                if upstream.id != upstream_id || upstream.namespace != proxy.namespace {
                    continue;
                }
                targets.extend(upstream.targets.iter().map(|target| {
                    (
                        format!("{} -> {}:{}", proxy.id, target.host, target.port),
                        crate::proxy::backend_dispatch::direct_socket_transport_refusal(target),
                    )
                }));
            }
        }
        targets
    }

    /// Frontend-DTLS / UDP idle-expiry predicate on virtual monotonic timestamps.
    pub fn udp_idle_expired_for_test(
        now_mono_ms: u64,
        last_activity_ms: u64,
        idle_timeout_ms: u64,
    ) -> bool {
        crate::proxy::udp_proxy::udp_idle_expired(now_mono_ms, last_activity_ms, idle_timeout_ms)
    }

    /// Whether an application-datagram outcome should refresh the shared idle
    /// watermark (policy-admitted + successful forward/delivery).
    pub fn udp_idle_activity_should_refresh_for_test(
        policy_admitted: bool,
        forward_or_deliver_succeeded: bool,
    ) -> bool {
        crate::proxy::udp_proxy::udp_idle_activity_should_refresh(
            policy_admitted,
            forward_or_deliver_succeeded,
        )
    }

    /// Apply the production idle-watermark refresh decision against a virtual
    /// clock instant (used by frontend-DTLS relay regression coverage).
    pub fn maybe_touch_udp_idle_activity_for_test(
        activity_ms: &std::sync::atomic::AtomicU64,
        now_ms: u64,
        policy_admitted: bool,
        forward_or_deliver_succeeded: bool,
    ) {
        crate::proxy::udp_proxy::maybe_touch_udp_idle_activity(
            activity_ms,
            now_ms,
            policy_admitted,
            forward_or_deliver_succeeded,
        )
    }

    pub fn plugin_cache_with_real_ip_header_for_test(
        config: &crate::config::types::GatewayConfig,
        real_ip_header: Option<&str>,
    ) -> Result<crate::PluginCache, String> {
        let http_client = crate::plugins::PluginHttpClient::default()
            .with_real_ip_header(real_ip_header.map(str::to_string));
        crate::PluginCache::with_http_client(config, http_client)
    }

    /// Reapply cache-internal plugin finalizers to a chain for type-trust tests.
    pub fn install_plugin_finalizers_for_test(
        plugins: &mut Vec<std::sync::Arc<dyn crate::plugins::Plugin>>,
    ) -> Result<(), String> {
        crate::plugin_cache::install_cors_finalizer(plugins)?;
        crate::plugin_cache::install_mesh_route_dispatch_finalizer(plugins)
    }

    /// Merge one scoped instance over `globals` the way every plugin-chain
    /// build does, dropping the globals it shadows (issue #6022).
    pub fn shadow_global_plugins_for_test(
        globals: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        scoped: &std::sync::Arc<dyn crate::plugins::Plugin>,
    ) -> Vec<std::sync::Arc<dyn crate::plugins::Plugin>> {
        crate::plugin_cache::shadow_global_plugins_for_test(globals, scoped)
    }

    /// Drop the `globals` that a scoped `plugin_name` config which built no
    /// instance replaces, the way every plugin-chain build does (issue #6022).
    pub fn shadow_global_plugins_by_name_for_test(
        globals: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        plugin_name: &str,
    ) -> Vec<std::sync::Arc<dyn crate::plugins::Plugin>> {
        crate::plugin_cache::shadow_global_plugins_by_name_for_test(globals, plugin_name)
    }

    /// The at-most-one-effective-instance errors a proxy's merged chain raises.
    pub fn exclusive_effective_instance_errors_for_test(
        plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        proxy_id: &str,
    ) -> Vec<String> {
        crate::plugin_cache::exclusive_effective_instance_errors(plugins, proxy_id)
    }

    /// The topology-only stand-in candidate admission builds for a built-in
    /// config, or `None` when it builds none.
    pub fn composition_shape_plugin_for_test(
        config: &crate::config::types::PluginConfig,
    ) -> Option<std::sync::Arc<dyn crate::plugins::Plugin>> {
        crate::plugin_cache::composition_shape_plugin(config)
    }

    /// The NodeWaypoint destination-authz readiness `config` gets when its
    /// prebuilt global chain is `globals` (issue #6022).
    pub fn node_waypoint_destination_authz_ready_over_globals_for_test(
        config: &crate::config::types::GatewayConfig,
        globals: &[std::sync::Arc<dyn crate::plugins::Plugin>],
    ) -> bool {
        crate::plugin_cache::node_waypoint_destination_authz_ready_over_globals_for_test(
            config, globals,
        )
    }

    /// The global chain an adaptive-only rebuild keeps before it rebuilds the
    /// `adaptive_concurrency` instances (issue #6022).
    pub fn globals_without_adaptive_concurrency_for_test(
        globals: &[std::sync::Arc<dyn crate::plugins::Plugin>],
    ) -> Vec<std::sync::Arc<dyn crate::plugins::Plugin>> {
        crate::plugin_cache::globals_without_adaptive_concurrency(globals)
    }

    /// Whether a generation of `plugins` keeps the `/charges` projection
    /// published instead of publishing its absence (issue #6022).
    pub fn includes_api_chargeback_for_test(
        plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
    ) -> bool {
        crate::plugin_cache::includes_api_chargeback(plugins)
    }

    /// Whether the effective `proxy_alerts` instances differ between two
    /// chains of one proxy, which resets alert ownership (issue #6022).
    pub fn proxy_alerts_instances_changed_for_test(
        previous: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        next: &[std::sync::Arc<dyn crate::plugins::Plugin>],
    ) -> bool {
        crate::plugin_cache::proxy_alerts_instances_changed(previous, next)
    }

    /// Whether an incremental rebuild of `proxy_ids_to_rebuild` / globals would
    /// reconstruct an active `ai_response_guard` with a node-local descriptor.
    pub fn ai_response_guard_descriptor_preload_required_for_test(
        cache: &crate::PluginCache,
        config: &crate::config::types::GatewayConfig,
        proxy_ids_to_rebuild: &HashSet<crate::config::db_backend::NamespacedResourceId>,
        rebuild_globals: bool,
    ) -> bool {
        cache
            .plugin_file_preload_scope(config, proxy_ids_to_rebuild, rebuild_globals)
            .ai_response_guard_descriptor
    }

    /// Whether an incremental rebuild would reconstruct an active
    /// `body_validator` with a node-local descriptor (parity helper for tests).
    pub fn body_validator_descriptor_preload_required_for_test(
        cache: &crate::PluginCache,
        config: &crate::config::types::GatewayConfig,
        proxy_ids_to_rebuild: &HashSet<crate::config::db_backend::NamespacedResourceId>,
        rebuild_globals: bool,
    ) -> bool {
        cache
            .plugin_file_preload_scope(config, proxy_ids_to_rebuild, rebuild_globals)
            .body_validator_descriptor
    }

    /// The four file-preload decisions of an incremental rebuild, in the order
    /// country MMDB, `body_validator`, `ai_response_guard`,
    /// `ai_transcript_audit` (issue #8268).
    pub fn plugin_file_preload_scope_for_test(
        cache: &crate::PluginCache,
        config: &crate::config::types::GatewayConfig,
        proxy_ids_to_rebuild: &HashSet<crate::config::db_backend::NamespacedResourceId>,
        rebuild_globals: bool,
    ) -> [bool; 4] {
        let scope = cache.plugin_file_preload_scope(config, proxy_ids_to_rebuild, rebuild_globals);
        [
            scope.country_mmdb,
            scope.body_validator_descriptor,
            scope.ai_response_guard_descriptor,
            scope.ai_transcript_audit_descriptor,
        ]
    }

    /// Adaptive-concurrency route definitions computed on the calling thread
    /// so far (issue #8268).
    pub fn adaptive_route_definition_computations_for_test() -> u64 {
        crate::plugin_cache::adaptive_route_definition_computations_for_test()
    }

    /// Whether the composed gRPC-Web view built from `plugins` refuses the
    /// request because it drops a gRPC-only admission instance (issue #6110).
    /// The global gRPC-Web view is built from the global chain this way.
    pub fn grpc_web_view_omits_admission_policy_for_test(plugins: &[Arc<dyn Plugin>]) -> bool {
        crate::plugin_cache::grpc_web_view_omits_admission_policy_for_test(plugins)
    }

    /// Invoke the cache-build warning helper for custom request-phase plugins
    /// that omit gRPC and/or WebSocket support without gating admission (#7811).
    pub fn log_unprotected_custom_request_plugins_for_test(
        globals: &[Arc<dyn Plugin>],
        proxy_chains: &[&[Arc<dyn Plugin>]],
    ) {
        crate::plugin_cache::log_unprotected_custom_request_plugins_for_test(globals, proxy_chains);
    }

    /// The capability bits of the request view a dispatcher resolves for
    /// `(namespace, proxy_id, protocol)` — the same view the H1/H2 and H3
    /// entry paths read before any plugin runs (issue #6793).
    pub fn request_view_capabilities_for_test(
        cache: &crate::plugin_cache::PluginCache,
        namespace: &str,
        proxy_id: &str,
        protocol: crate::plugins::ProxyProtocol,
    ) -> crate::plugin_cache::PluginCapabilities {
        cache
            .request_view(namespace, proxy_id, protocol)
            .capabilities()
    }

    /// Give `ctx` non-default values for the request state detached terminal
    /// delivery stamps onto the summary (issue #6793): the WebSocket flavor,
    /// one plugin trigger decision and a selected response-transform size
    /// refusal.
    pub fn populate_terminal_delivery_state_for_test(ctx: &mut crate::plugins::RequestContext) {
        ctx.set_request_http_flavor(crate::config::types::HttpFlavor::WebSocket);
        ctx.record_plugin_trigger_decision(7, true);
        ctx.mark_response_transform_size_refusal_selected();
    }

    /// Mark `ctx` as the dispatcher marks a request whose plugin view defers
    /// the mesh label projection (issue #6793).
    pub fn defer_mesh_label_projection_for_test(ctx: &mut crate::plugins::RequestContext) {
        ctx.set_mesh_label_projection_deferred(true);
    }

    /// Run the gateway's real outbound mesh-dispatch overlay for a Sidecar
    /// mesh-mTLS target carrying `tags` (issue #6793).
    pub fn annotate_gateway_mesh_dispatch_for_test(
        ctx: &mut crate::plugins::RequestContext,
        tags: std::collections::HashMap<String, String>,
    ) {
        annotate_gateway_mesh_dispatch_with_peer_for_test(ctx, tags, None);
    }

    /// `annotate_gateway_mesh_dispatch_for_test` for an attempt carried
    /// by a connection whose handshake verified `verified_peer_spiffe_id`
    /// (issue #8094).
    pub fn annotate_gateway_mesh_dispatch_with_peer_for_test(
        ctx: &mut crate::plugins::RequestContext,
        tags: std::collections::HashMap<String, String>,
        verified_peer_spiffe_id: Option<Arc<str>>,
    ) {
        let target = crate::config::types::UpstreamTarget {
            host: "10.0.0.8".to_string(),
            port: 8443,
            service_port_policy_key: None,
            weight: 1,
            tags,
            locality: None,
            path: None,
        };
        let undeclared_principal = crate::proxy::hbone_pool::undeclared_destination_principal(
            &target,
            verified_peer_spiffe_id.as_ref(),
        );
        crate::proxy::stamp_gateway_mesh_metadata(
            ctx,
            Some(&target),
            "mtls",
            undeclared_principal.as_ref(),
        );
    }

    /// Whether the caller's sample names the peer of a mesh attempt whose request
    /// was handed to the connection and whose send then failed with `error`.
    pub fn failed_mesh_send_names_the_peer_for_test(error: &hyper::Error) -> bool {
        use crate::proxy::mesh_egress_observability::{MeshAttempt, annotate_mesh_attempt};

        let target = Arc::new(crate::config::types::UpstreamTarget {
            host: "10.0.0.8".to_string(),
            port: 8443,
            service_port_policy_key: None,
            weight: 1,
            tags: std::collections::HashMap::from([(
                crate::proxy::mesh_mtls_pool::MESH_MTLS_TARGET_TAG.to_string(),
                "true".to_string(),
            )]),
            locality: None,
            path: None,
        });
        let attempt = MeshAttempt::to(Some(&target));
        attempt.handed_over(None);
        attempt.send_failed(error);
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/".to_string(),
        );
        annotate_mesh_attempt(&mut ctx, &attempt);
        ctx.metadata.contains_key("mesh.connection_security_policy")
    }

    /// Prepend a plugin onto one proxy's resolved list for external tests.
    ///
    /// Used to inject a gated `on_stream_connect` admission seam into a live
    /// DTLS frontend listener without widening the production plugin catalog.
    /// Build the request epoch after calling this so the published snapshot
    /// includes the injected plugin.
    ///
    /// `namespace` is required: the plugin cache is keyed by the full
    /// `(namespace, proxy_id)` identity, so an injection under a bare id would
    /// never be resolved by the request path.
    pub fn prepend_proxy_plugin_for_test(
        cache: &crate::PluginCache,
        namespace: &str,
        proxy_id: &str,
        plugin: Arc<dyn Plugin>,
    ) -> Result<(), String> {
        cache.prepend_proxy_plugin_for_test(namespace, proxy_id, plugin)
    }

    /// Deterministic allocator helper for proxy lifecycle ownership generations.
    pub fn build_proxy_lifecycle_generations_for_test(
        previous: &HashMap<String, u64>,
        previous_high_water: u64,
        config: &crate::config::types::GatewayConfig,
    ) -> Result<(HashMap<String, u64>, u64), String> {
        crate::plugin_cache::build_proxy_lifecycle_generations(
            previous,
            previous_high_water,
            config,
        )
    }

    pub fn validate_plugin_composition_candidate_with_real_ip_header_for_test(
        config: &crate::config::types::GatewayConfig,
        real_ip_header: Option<&str>,
    ) -> Result<(), String> {
        let http_client = crate::plugins::PluginHttpClient::default()
            .with_real_ip_header(real_ip_header.map(str::to_string));
        crate::plugin_cache::validate_plugin_composition_candidate(config, &http_client)
    }

    /// Resolve the production final request-body dispatch requirements for a
    /// synthetic plugin chain. This exposes the mixed-chain decision boundary
    /// without widening the runtime helper's public API.
    pub fn final_request_body_requirements_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        ctx: &crate::plugins::RequestContext,
        request_may_need_buffering: bool,
        has_terminal_body_dispatch: bool,
        has_contextual_final_body_hook: bool,
        has_finalized_request_egress: bool,
    ) -> (bool, bool, bool) {
        crate::proxy::final_request_body_requirements(
            plugins,
            ctx,
            request_may_need_buffering,
            has_terminal_body_dispatch,
            has_contextual_final_body_hook,
            has_finalized_request_egress,
        )
    }

    /// Exercise the mesh RTDS generation reconciliation boundary without
    /// widening its runtime API beyond the crate.
    pub fn reconcile_runtime_overlay_plugin_generations_for_test(
        candidate: &mut crate::config::types::GatewayConfig,
        previous: &crate::config::types::GatewayConfig,
    ) {
        crate::modes::mesh::reconcile_runtime_overlay_plugin_generations(candidate, previous);
    }

    /// Bind transformer RTDS gates into a candidate config exactly as mesh slice
    /// preparation does, so external tests exercise the production binding
    /// rather than a reimplementation of it (GHSA-83rc-23c9-3g9x).
    pub fn materialize_transformer_runtime_overlay_for_test(
        config: &mut crate::config::types::GatewayConfig,
        overlay: &crate::modes::mesh::config::MeshRuntimeOverlay,
    ) {
        crate::modes::mesh::materialize_transformer_runtime_overlay(config, overlay);
    }

    /// Return the exact proxy targets used by incremental plugin-cache staging.
    pub fn incremental_plugin_rebuild_targets_for_test(
        current: &crate::config::types::GatewayConfig,
        candidate: &crate::config::types::GatewayConfig,
    ) -> HashSet<crate::config::db_backend::NamespacedResourceId> {
        let delta = crate::config_delta::ConfigDelta::compute(current, candidate);
        crate::proxy::plugin_rebuild_targets_for_incremental_stage(current, candidate, &delta)
    }

    /// Timestamp-neutral route-table change detection for HTTP-family proxies.
    pub fn projected_route_proxy_content_changed_for_test(
        old: &crate::config::types::GatewayConfig,
        new: &crate::config::types::GatewayConfig,
    ) -> bool {
        crate::proxy::ProxyState::projected_route_proxy_content_changed(old, new)
    }

    /// Timestamp-neutral load-balancer change detection for upstreams.
    pub fn projected_dr_dispatch_changed_upstreams_for_test(
        old: &crate::config::types::GatewayConfig,
        new: &crate::config::types::GatewayConfig,
    ) -> Vec<crate::config::types::Upstream> {
        crate::proxy::ProxyState::projected_dr_dispatch_changed_upstreams(old, new)
    }

    /// Whether the published plugin cache still holds a proxy plugin list for
    /// `(namespace, id)`.
    pub fn plugin_cache_contains_proxy_for_test(
        cache: &crate::PluginCache,
        namespace: &str,
        proxy_id: &str,
    ) -> bool {
        let key = crate::config::db_backend::namespaced_runtime_key(namespace, proxy_id);
        cache.load_inner().proxy_plugins.contains_key(&key)
    }

    /// Resolve a proxy's protocol-filtered plugin list the way the TCP/UDP/mesh
    /// stream paths do: through the namespace-composing `PluginCacheInner`
    /// accessor (thread-local key scratch, no per-lookup `String`).
    pub fn plugins_for_protocol_for_test(
        cache: &crate::PluginCache,
        namespace: &str,
        proxy_id: &str,
        protocol: crate::plugins::ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        cache
            .load_inner()
            .plugins_for_protocol(namespace, proxy_id, protocol)
    }

    /// Read the generation-level NodeWaypoint transparent-capture
    /// destination-authz readiness bit the plugin cache precomputed.
    ///
    /// This is the exact value `build_node_waypoint_capture_relay_entry` stamps
    /// onto a synthesized capture relay entry and the value the captured-
    /// connection handler re-checks before dialing the backend. Exposed so
    /// external coverage can pin managed-vs-operator / disabled / wrong-scope /
    /// wrong-name semantics without a config or plugin-chain scan.
    pub fn node_waypoint_destination_authz_ready_for_test(cache: &crate::PluginCache) -> bool {
        cache.load_inner().node_waypoint_destination_authz_ready()
    }

    /// Decide the same readiness bit straight from its three generation counts.
    ///
    /// Lets coverage pin the "managed reserved row is configured but its
    /// runtime policy never reached the prebuilt global TCP chain" arm, which
    /// cannot be produced by config alone.
    pub fn node_waypoint_destination_authz_ready_from_counts_for_test(
        managed_config_present: bool,
        enabled_global_mesh_authz_configs: usize,
        built_global_tcp_mesh_authz_plugins: usize,
    ) -> bool {
        crate::plugin_cache::node_waypoint_destination_authz_ready_from_counts(
            managed_config_present,
            enabled_global_mesh_authz_configs,
            built_global_tcp_mesh_authz_plugins,
        )
    }

    /// Resolve the same protocol plugin list with a BARE proxy ID — the
    /// spelling that misses every namespace-keyed protocol entry and silently
    /// falls back to the global chain (issue #3094). Exposed only so
    /// regression coverage can pin that difference; production stream paths
    /// must never look up by raw ID.
    pub fn plugins_for_protocol_by_bare_proxy_id_for_test(
        cache: &crate::PluginCache,
        proxy_id: &str,
        protocol: crate::plugins::ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        cache
            .load_inner()
            .get_plugins_for_protocol(proxy_id, protocol)
    }

    /// Resolve a proxy's initial-response-header policy chain the way the
    /// HTTP/3 request path does: through the namespace-composing
    /// `PluginCacheInner` accessor.
    pub fn initial_response_header_policy_plugins_for_test(
        cache: &crate::PluginCache,
        namespace: &str,
        proxy_id: &str,
        protocol: crate::plugins::ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        cache
            .load_inner()
            .initial_response_header_policy_plugins(namespace, proxy_id, protocol)
    }

    /// Resolve the same chain with a BARE proxy ID — the spelling that misses
    /// every namespace-keyed protocol entry and silently falls back to the
    /// global chain (issue #3094). Exposed only so regression coverage can pin
    /// that difference; production code must never look up by raw ID.
    pub fn initial_response_header_policy_plugins_by_bare_proxy_id_for_test(
        cache: &crate::PluginCache,
        proxy_id: &str,
        protocol: crate::plugins::ProxyProtocol,
    ) -> Arc<Vec<Arc<dyn Plugin>>> {
        cache
            .load_inner()
            .get_initial_response_header_policy_plugins(proxy_id, protocol)
    }

    /// Whether the service-discovery loop would prune `proxy`'s passive-health
    /// state for a discovery update on upstream `(upstream_namespace,
    /// upstream_id)`. Exposes the namespace-qualified proxy-selection predicate
    /// so regression coverage can prove a discovery update in one tenant never
    /// prunes a same-id upstream's proxy in another tenant (issue #3094).
    pub fn proxy_targets_discovered_upstream_for_test(
        proxy: &crate::config::types::Proxy,
        upstream_namespace: &str,
        upstream_id: &str,
    ) -> bool {
        crate::service_discovery::proxy_targets_discovered_upstream(
            proxy,
            upstream_namespace,
            upstream_id,
        )
    }

    /// Service-discovery task ownership key for a namespace-scoped upstream.
    pub fn service_discovery_task_key_for_test(namespace: &str, upstream_id: &str) -> String {
        crate::service_discovery::service_discovery_task_key(namespace, upstream_id)
    }

    /// Committed Consul blocking-query index (`0` = non-blocking).
    ///
    /// Observation seam for issue #3719 tests; production callers use the
    /// discoverer's URL builder which reads the same atomic slot.
    pub fn consul_blocking_query_index_for_test(
        discoverer: &crate::service_discovery::consul::ConsulDiscoverer,
    ) -> u64 {
        discoverer.blocking_query_index()
    }

    /// Bounded `X-Consul-Index` parser used by Consul discovery (issue #3719).
    ///
    /// External unit tests cover the private parser through this seam so the
    /// production module does not need an inline test module for these cases.
    pub fn parse_consul_index_header_for_test(headers: &reqwest::header::HeaderMap) -> Option<u64> {
        crate::service_discovery::consul::parse_consul_index_header(headers)
    }

    /// Admit one RFC 2782 SRV RR the way [`crate::dns::DnsCache::resolve_srv`]
    /// does (issue #4291): drop the root target and port 0.
    pub fn try_srv_answer_for_test(
        target: &str,
        port: u16,
        weight: u16,
        priority: u16,
    ) -> Option<crate::dns::SrvAnswer> {
        crate::dns::try_srv_answer(target, port, weight, priority)
    }

    /// Map SRV answers into DNS-SD upstream targets (issue #4291).
    ///
    /// `records` are `(host, port, weight, priority)` — the same field order
    /// `DnsCache::resolve_srv` used before it returned [`crate::dns::SrvAnswer`].
    pub fn dns_sd_targets_from_srv_records_for_test(
        records: Vec<(String, u16, u16, u16)>,
        default_weight: u32,
    ) -> Vec<crate::config::types::UpstreamTarget> {
        let answers =
            records
                .into_iter()
                .map(|(host, port, weight, priority)| crate::dns::SrvAnswer {
                    host,
                    port,
                    weight,
                    priority,
                });
        crate::service_discovery::dns_sd::targets_from_srv_records(answers, default_weight)
    }

    /// Reserved tag key carrying a discovered target's RFC 2782 SRV priority
    /// (issue #4291). The DNS-SD discoverer is its only writer and the load
    /// balancer's candidate filter its only reader.
    pub fn srv_priority_tag_for_test() -> &'static str {
        crate::service_discovery::SRV_PRIORITY_TAG
    }

    /// Reserved tag-key namespace owning [`srv_priority_tag_for_test`].
    pub fn reserved_srv_tag_prefix_for_test() -> &'static str {
        crate::service_discovery::RESERVED_SRV_TAG_PREFIX
    }

    /// Largest number of distinct RFC 2782 priority tiers DNS-SD publishes and
    /// the load balancer honors (issue #4291).
    pub fn max_srv_priority_tiers_for_test() -> usize {
        crate::service_discovery::MAX_SRV_PRIORITY_TIERS
    }

    /// Canonical-decimal parse for the reserved SRV priority tag value.
    pub fn parse_srv_priority_tag_for_test(value: &str) -> Option<u16> {
        crate::service_discovery::parse_srv_priority_tag(value)
    }

    /// Drop every reserved `ferrum.srv.*` key from a copied label map.
    pub fn strip_reserved_srv_tags_for_test(tags: &mut std::collections::HashMap<String, String>) {
        crate::service_discovery::strip_reserved_srv_tags(tags);
    }

    /// Mutable discovery-loop state used by the production apply pipeline.
    #[derive(Debug, Default)]
    pub struct DiscoveryLoopStateForTest {
        inner: crate::service_discovery::DiscoveryLoopState,
    }

    impl DiscoveryLoopStateForTest {
        pub fn new() -> Self {
            Self {
                inner: crate::service_discovery::DiscoveryLoopState::new(),
            }
        }

        pub fn snapshot_installed(&self) -> bool {
            self.inner.snapshot_installed()
        }

        pub fn last_discovered(&self) -> &[crate::config::types::UpstreamTarget] {
            self.inner.last_discovered()
        }
    }

    /// Whether the production apply pipeline should keep polling (`true`) or
    /// stop the task (`false`) after handling one snapshot.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DiscoveryApplyControlForTest {
        Continue,
        Stop,
    }

    /// Drive the exact production admission → publication → cursor-commit
    /// pipeline for one discovered snapshot (issue #3719).
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_service_discovery_snapshot_for_test(
        upstream_namespace: &str,
        upstream_id: &str,
        provider_name: &str,
        snapshot: crate::service_discovery::DiscoverySnapshot,
        state: &mut DiscoveryLoopStateForTest,
        lb_cache: &crate::load_balancer::LoadBalancerCache,
        request_epoch: &Option<std::sync::Arc<crate::request_epoch::RequestEpochStore>>,
        static_targets: &[crate::config::types::UpstreamTarget],
        algorithm: crate::config::types::LoadBalancerAlgorithm,
        hash_on: &Option<String>,
        cancel_rx: &tokio::sync::watch::Receiver<bool>,
        shutdown_rx: &Option<tokio::sync::watch::Receiver<bool>>,
        dns_cache: &crate::dns::DnsCache,
        health_checker: &crate::health_check::HealthChecker,
        circuit_breaker_cache: &crate::circuit_breaker::CircuitBreakerCache,
    ) -> DiscoveryApplyControlForTest {
        apply_service_discovery_snapshot_inner(
            upstream_namespace,
            upstream_id,
            provider_name,
            snapshot,
            state,
            lb_cache,
            request_epoch,
            static_targets,
            algorithm,
            hash_on,
            cancel_rx,
            shutdown_rx,
            dns_cache,
            health_checker,
            circuit_breaker_cache,
            // No supervised task generation behind this seam: external tests
            // drive the pipeline directly, so there is no lifecycle entry to
            // fence or to advance the staleness anchor on.
            None,
        )
        .await
    }

    /// Same production pipeline, but bound to a supervised generation's health
    /// registry entry so the publication fence is exercised. `lifecycle_key` /
    /// `generation` must already be registered
    /// (`service_discovery::health::register_task_for_test`).
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_service_discovery_snapshot_for_generation_for_test(
        upstream_namespace: &str,
        upstream_id: &str,
        provider_name: &str,
        snapshot: crate::service_discovery::DiscoverySnapshot,
        state: &mut DiscoveryLoopStateForTest,
        lb_cache: &crate::load_balancer::LoadBalancerCache,
        request_epoch: &Option<std::sync::Arc<crate::request_epoch::RequestEpochStore>>,
        static_targets: &[crate::config::types::UpstreamTarget],
        algorithm: crate::config::types::LoadBalancerAlgorithm,
        hash_on: &Option<String>,
        cancel_rx: &tokio::sync::watch::Receiver<bool>,
        shutdown_rx: &Option<tokio::sync::watch::Receiver<bool>>,
        dns_cache: &crate::dns::DnsCache,
        health_checker: &crate::health_check::HealthChecker,
        circuit_breaker_cache: &crate::circuit_breaker::CircuitBreakerCache,
        lifecycle_key: &str,
        generation: u64,
    ) -> DiscoveryApplyControlForTest {
        apply_service_discovery_snapshot_inner(
            upstream_namespace,
            upstream_id,
            provider_name,
            snapshot,
            state,
            lb_cache,
            request_epoch,
            static_targets,
            algorithm,
            hash_on,
            cancel_rx,
            shutdown_rx,
            dns_cache,
            health_checker,
            circuit_breaker_cache,
            Some(crate::service_discovery::DiscoveryLifecycle::new(
                lifecycle_key.to_string(),
                generation,
            )),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_service_discovery_snapshot_inner(
        upstream_namespace: &str,
        upstream_id: &str,
        provider_name: &str,
        snapshot: crate::service_discovery::DiscoverySnapshot,
        state: &mut DiscoveryLoopStateForTest,
        lb_cache: &crate::load_balancer::LoadBalancerCache,
        request_epoch: &Option<std::sync::Arc<crate::request_epoch::RequestEpochStore>>,
        static_targets: &[crate::config::types::UpstreamTarget],
        algorithm: crate::config::types::LoadBalancerAlgorithm,
        hash_on: &Option<String>,
        cancel_rx: &tokio::sync::watch::Receiver<bool>,
        shutdown_rx: &Option<tokio::sync::watch::Receiver<bool>>,
        dns_cache: &crate::dns::DnsCache,
        health_checker: &crate::health_check::HealthChecker,
        circuit_breaker_cache: &crate::circuit_breaker::CircuitBreakerCache,
        lifecycle: Option<crate::service_discovery::DiscoveryLifecycle>,
    ) -> DiscoveryApplyControlForTest {
        match crate::service_discovery::apply_discovered_snapshot(
            upstream_namespace,
            upstream_id,
            provider_name,
            snapshot,
            &mut state.inner,
            lb_cache,
            request_epoch,
            static_targets,
            algorithm,
            hash_on,
            cancel_rx,
            shutdown_rx,
            dns_cache,
            health_checker,
            circuit_breaker_cache,
            lifecycle.as_ref(),
            // No supervised task context behind this seam: staleness expiry
            // during publication preparation is covered against the live
            // supervisor in the lifecycle integration suite.
            None,
        )
        .await
        {
            crate::service_discovery::DiscoveryApplyControl::Continue => {
                DiscoveryApplyControlForTest::Continue
            }
            crate::service_discovery::DiscoveryApplyControl::Stop => {
                DiscoveryApplyControlForTest::Stop
            }
        }
    }

    /// Override discovery body ceilings for issue #3718/#3720 external tests.
    pub fn override_discovery_body_limits_for_test(
        limits: crate::config::env_config::DiscoveryBodyLimits,
    ) -> Result<(), String> {
        crate::service_discovery::http_body::override_discovery_body_limits_for_test(limits)
    }

    /// Clear a discovery body ceiling test override.
    pub fn clear_discovery_body_limits_override_for_test() {
        crate::service_discovery::http_body::clear_discovery_body_limits_override_for_test()
    }

    /// Bytes currently charged against the discovery body shared budget.
    pub fn discovery_body_budget_used_for_test() -> usize {
        crate::service_discovery::http_body::discovery_body_budget_used_for_test()
    }

    /// Configured discovery body shared budget ceiling.
    pub fn discovery_body_budget_max_for_test() -> usize {
        crate::service_discovery::http_body::discovery_body_budget_max_for_test()
    }

    /// Collect a discovery HTTP response through the production bounded collector.
    pub async fn collect_discovery_response_body_for_test(
        response: reqwest::Response,
        success: bool,
    ) -> Result<usize, &'static str> {
        use crate::service_discovery::http_body::{
            DiscoveryBodyError, DiscoveryBodyRole, collect_discovery_response_body,
        };
        let role = if success {
            DiscoveryBodyRole::Success
        } else {
            DiscoveryBodyRole::Error
        };
        match collect_discovery_response_body(response, role).await {
            Ok(body) => Ok(body.as_slice().len()),
            Err(DiscoveryBodyError::Oversized) => Err("response_oversized"),
            Err(DiscoveryBodyError::BudgetExhausted) => Err("body_budget_rejected"),
            Err(DiscoveryBodyError::ReadFailed) => Err("body_read_failed"),
            Err(DiscoveryBodyError::AmbiguousContentLength) => Err("ambiguous_content_length"),
        }
    }

    /// Rebuild a request-epoch store at a specific LB generation so publication
    /// overflow (and therefore publication failure) can be exercised.
    pub fn request_epoch_store_with_lb_generation_for_test(
        store: &crate::request_epoch::RequestEpochStore,
        lb_generation: u64,
    ) -> crate::request_epoch::RequestEpochStore {
        let current = store.load();
        crate::request_epoch::RequestEpochStore::new(crate::request_epoch::RequestEpoch {
            config: std::sync::Arc::clone(&current.config),
            proxy_index_by_key: std::sync::Arc::clone(&current.proxy_index_by_key),
            route_table: std::sync::Arc::clone(&current.route_table),
            plugin_cache: std::sync::Arc::clone(&current.plugin_cache),
            consumer_index: std::sync::Arc::clone(&current.consumer_index),
            load_balancer: std::sync::Arc::clone(&current.load_balancer),
            gateway_listener_admission: std::sync::Arc::clone(&current.gateway_listener_admission),
            gateway_trust: std::sync::Arc::clone(&current.gateway_trust),
            config_generation: current.config_generation,
            route_generation: current.route_generation,
            lb_generation,
        })
    }

    // ── plugins/grpc_deadline + proxy rejection finalization ────────────────
    pub fn grpc_deadline_duration_millis_ceil_saturating_for_test(
        duration: std::time::Duration,
    ) -> Option<u64> {
        crate::plugins::grpc_deadline::duration_millis_ceil_saturating(duration)
    }

    pub fn grpc_deadline_parse_grpc_timeout_for_test(value: &str) -> Option<std::time::Duration> {
        crate::plugins::grpc_deadline::parse_grpc_timeout(value)
    }

    pub fn grpc_proxy_parse_grpc_timeout_value_for_test(value: &str) -> Option<u64> {
        crate::proxy::grpc_proxy::parse_grpc_timeout_value(value)
    }

    pub fn apply_remaining_grpc_timeout_header_for_test(
        headers: &mut hyper::HeaderMap,
        deadline: tokio::time::Instant,
    ) {
        crate::proxy::grpc_proxy::apply_remaining_grpc_timeout_header(headers, deadline);
    }

    /// The shared owner rule for two racing bounds (issue #6976): `Some(true)`
    /// for the dispatch bound, `Some(false)` for the response-header bound,
    /// `None` while neither has elapsed.
    pub fn elapsed_owning_bound_for_test(
        dispatch_at: Option<tokio::time::Instant>,
        header_at: Option<tokio::time::Instant>,
        now: tokio::time::Instant,
    ) -> Option<bool> {
        crate::proxy::elapsed_owning_bound(dispatch_at, header_at, now)
            .map(|bound| bound == crate::proxy::OwningBound::Dispatch)
    }

    pub fn client_deadline_owns_failure_for_test(
        deadline: Option<tokio::time::Instant>,
        now: tokio::time::Instant,
    ) -> bool {
        crate::proxy::grpc_proxy::client_deadline_owns_failure(deadline, now)
    }

    pub fn direct_h2_send_request_error_response_for_class_for_test(
        error_class: crate::retry::ErrorClass,
        resolved_ip: Option<String>,
    ) -> crate::retry::BackendResponse {
        crate::proxy::direct_h2_send_request_error_response_for_class(error_class, resolved_ip)
    }

    pub fn normalize_pooled_h2_send_post_wire_class_for_test(
        error_class: crate::retry::ErrorClass,
    ) -> crate::retry::ErrorClass {
        crate::proxy::http2_pool::normalize_pooled_h2_send_post_wire_class(error_class)
    }

    pub fn eager_buffer_body_read_status_and_class_for_test(
        class: crate::retry::ErrorClass,
    ) -> (u16, crate::retry::ErrorClass) {
        crate::proxy::eager_buffer_body_read_status_and_class(class)
    }

    pub fn http_backend_dispatch_error_response_for_test(
        error_class: crate::retry::ErrorClass,
        resolved_ip: Option<String>,
    ) -> crate::retry::BackendResponse {
        crate::proxy::http_backend_dispatch_error_response(error_class, resolved_ip)
    }

    pub fn http_backend_failure_status_and_body_for_test(
        class: crate::retry::ErrorClass,
    ) -> (u16, &'static str) {
        crate::proxy::http_backend_failure_status_and_body(class)
    }

    pub fn internal_error_fallback_response_for_test(
        body: &'static str,
    ) -> hyper::Response<crate::proxy::ProxyBody> {
        crate::proxy::internal_error_fallback_response(body)
    }

    pub fn h3_pool_failure_backend_response_for_test(
        error_class: crate::retry::ErrorClass,
        connection_error: bool,
        request_on_wire: bool,
    ) -> crate::retry::BackendResponse {
        crate::proxy::h3_pool_failure_backend_response(
            error_class,
            connection_error,
            request_on_wire,
            None,
        )
    }

    pub fn websocket_backend_failure_status_and_body_for_test(
        class: crate::retry::ErrorClass,
    ) -> (hyper::StatusCode, &'static str) {
        crate::proxy::websocket_backend_failure_status_and_body(class)
    }

    /// The backend refusal (status, collected headers, relayed body) the H1/H2
    /// and H3 WebSocket bridges relay for a failed upgrade dial, or `None` when
    /// the failure is a gateway-side `502`/`504` (GHSA-7x2j-3389-2h35).
    pub fn websocket_backend_refusal_for_test(
        error: &(dyn std::error::Error + 'static),
    ) -> Option<(u16, HashMap<String, String>, bytes::Bytes)> {
        crate::proxy::websocket_backend_refusal(error)
            .map(|refusal| (refusal.status.as_u16(), refusal.headers, refusal.body))
    }

    /// The H1/H2 client response for a relayed WebSocket backend refusal, after
    /// the given initial response header policy plugins.
    pub fn websocket_backend_refusal_response_for_test(
        error: &(dyn std::error::Error + 'static),
        initial_response_header_policy_plugins: &[Arc<dyn crate::plugins::Plugin>],
    ) -> Option<hyper::Response<crate::proxy::ProxyBody>> {
        crate::proxy::websocket_backend_refusal(error).map(|refusal| {
            crate::proxy::build_websocket_backend_refusal_response(
                refusal,
                initial_response_header_policy_plugins,
            )
        })
    }

    /// The validated client Host a direct WebSocket dial sends under
    /// `preserve_host_header` (issue #7392), or `None` for the backend authority.
    pub fn websocket_preserved_backend_host_for_test(
        preserve_host_header: bool,
        client_host: Option<&str>,
    ) -> Option<String> {
        crate::proxy::websocket_preserved_backend_host(preserve_host_header, client_host)
            .map(str::to_owned)
    }

    /// Backend response trailers as the buffered native gRPC path collects them.
    pub fn collect_buffered_grpc_trailers_for_test(
        source: &http::HeaderMap,
    ) -> HashMap<String, String> {
        let mut collected = HashMap::new();
        crate::proxy::grpc_proxy::collect_buffered_grpc_trailers(source, &mut collected);
        collected
    }

    pub fn grpc_bridge_failure_health_for_test(
        err: &crate::proxy::grpc_proxy::GrpcProxyError,
        error_class: crate::retry::ErrorClass,
    ) -> (u16, crate::retry::ErrorClass) {
        crate::http3::cross_protocol::grpc_bridge_failure_health(err, error_class)
    }

    pub fn admin_builder_failure_response_for_test()
    -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
        crate::admin::admin_builder_failure_response()
    }

    /// Collect an admin response through the connection body wrapper exactly
    /// as the admin listener does (`/charges` delivery acknowledgement tests).
    pub async fn collect_guarded_admin_response_for_test(
        response: hyper::Response<http_body_util::Full<bytes::Bytes>>,
    ) -> bytes::Bytes {
        crate::admin::collect_guarded_admin_response_for_test(response).await
    }

    /// The `/metrics` document as the admin dispatcher renders it from
    /// `registry`, without proxy or mesh state.
    pub async fn render_metrics_off_worker_for_test(
        registry: std::sync::Arc<crate::plugins::prometheus_metrics::MetricsRegistry>,
    ) -> Result<String, tokio::task::JoinError> {
        crate::admin::render_metrics_off_worker(registry, None, None, None).await
    }

    /// `GET /charges` exactly as the admin dispatcher answers it for
    /// `authorization` (collector-scope decision included), rendered from
    /// `registry` instead of the process-global one. `None` when the token
    /// does not verify.
    pub async fn charges_response_for_test(
        jwt_manager: &crate::admin::jwt_auth::JwtManager,
        authorization: &str,
        registry: std::sync::Arc<crate::plugins::api_chargeback::ChargebackRegistry>,
        query: Option<&str>,
    ) -> Option<hyper::Response<http_body_util::Full<bytes::Bytes>>> {
        crate::admin::charges_response_for_test(jwt_manager, authorization, registry, query).await
    }

    /// Wrap an admin response as the admin listener does, then drop it
    /// without writing its body (`/charges` delivery acknowledgement tests).
    pub fn drop_guarded_admin_response_unpolled_for_test(
        response: hyper::Response<http_body_util::Full<bytes::Bytes>>,
    ) {
        crate::admin::drop_guarded_admin_response_unpolled_for_test(response)
    }

    pub fn x_gateway_error_for_backend_failure_for_test(
        connection_error: bool,
        status: u16,
    ) -> Option<&'static str> {
        crate::proxy::x_gateway_error_for_backend_failure(connection_error, status)
    }

    pub fn response_policy_observability_for_test(
        ctx: &crate::plugins::RequestContext,
        status: u16,
    ) -> (Option<crate::retry::ErrorClass>, Option<&'static str>) {
        (
            ctx.response_policy_error_class(None),
            crate::proxy::x_gateway_error_for_response(ctx, false, status),
        )
    }

    pub fn apply_authoritative_backend_gateway_error_header_for_test(
        response_headers: &mut HashMap<String, String>,
        connection_error: bool,
        status: u16,
    ) -> bool {
        crate::proxy::apply_authoritative_backend_gateway_error_header(
            response_headers,
            connection_error,
            status,
        )
    }

    /// The single gateway-owned diagnostic response-header list every
    /// dispatch path strips from backend responses (#5759).
    pub fn gateway_owned_diagnostic_response_headers_for_test() -> &'static [&'static str] {
        &crate::proxy::headers::GATEWAY_OWNED_DIAGNOSTIC_RESPONSE_HEADERS
    }

    /// Backend response headers as the H1/H2 reqwest and direct-hyper
    /// (H2 pool, native gRPC) dispatch paths collect them.
    pub fn collect_backend_response_headers_for_test(
        source: &http::HeaderMap,
    ) -> HashMap<String, String> {
        let mut target = HashMap::new();
        crate::proxy::collect_hyper_response_headers(source, &mut target);
        target
    }

    /// Backend response headers as the native HTTP/3 pool collects them.
    pub fn collect_h3_backend_response_headers_for_test(
        source: &http::HeaderMap,
    ) -> HashMap<String, String> {
        crate::http3::client::collect_h3_response_headers(source)
    }

    /// Backend response headers as the HTTP/3 -> HTTP/1.1/HTTP/2 bridge
    /// collects them from its reqwest response.
    pub fn collect_h3_bridge_backend_response_headers_for_test(
        response: &reqwest::Response,
    ) -> HashMap<String, String> {
        crate::http3::cross_protocol::collect_reqwest_response_headers(response)
    }

    /// The HTTP/3 routing-header seal every native-H3 and H3-bridge relay runs
    /// before committing response headers.
    pub fn finalize_h3_response_routing_headers_for_test(
        is_fallback: bool,
        headers: &mut HashMap<String, String>,
    ) {
        crate::http3::server::finalize_h3_response_routing_headers(is_fallback, None, headers);
    }

    /// The HTTP/3 response-header seal every native-H3 and H3-bridge response
    /// that carries a backend outcome runs: routing headers plus the
    /// gateway-owned `X-Gateway-Error` token for `(connection_error, status)`.
    /// Returns whether the seal claimed `X-Gateway-Error` as gateway-owned for
    /// trailer reconciliation.
    pub fn finalize_h3_response_gateway_headers_for_test(
        connection_error: bool,
        status: u16,
        headers: &mut HashMap<String, String>,
    ) -> bool {
        let ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        let owned = crate::http3::server::finalize_h3_response_gateway_headers(
            &ctx,
            None,
            headers,
            connection_error,
            status,
        );
        owned.owns(crate::proxy::X_GATEWAY_ERROR_HEADER)
    }

    /// Headers of the `502` the HTTP/3 plain bridge answers when its reqwest
    /// client could not be built.
    pub fn h3_bridge_pool_client_failure_headers_for_test() -> HashMap<String, String> {
        let ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        crate::http3::cross_protocol::plain_pool_client_failure_headers(&ctx)
    }

    /// Classified cross-protocol `BackendResponse` for a reqwest failure class
    /// on the HTTP/3 -> HTTP/1.1+2 plain bridge.
    pub fn h3_cross_protocol_classified_error_response_for_test(
        error_class: crate::retry::ErrorClass,
        resolved_ip: Option<String>,
    ) -> crate::retry::BackendResponse {
        crate::http3::cross_protocol::cross_protocol_classified_error_response(
            error_class,
            resolved_ip,
        )
    }

    /// Record a failed plain-bridge attempt (`PlainAttemptRecord::failed`) on a
    /// fresh context and return the `X-Gateway-Error` token resolved for
    /// `status` with `connection_error = !request_reached_wire(class)`.
    pub fn h3_plain_attempt_failed_x_gateway_error_for_test(
        class: crate::retry::ErrorClass,
        status: u16,
    ) -> Option<&'static str> {
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        crate::http3::cross_protocol::PlainAttemptRecord::failed(class).record(&mut ctx);
        crate::proxy::x_gateway_error_for_response(
            &ctx,
            !crate::retry::request_reached_wire(class),
            status,
        )
    }

    /// Headers of `write_plain_gateway_error` for a fresh (or pre-dial
    /// `DispatchPolicyRejected`) context.
    pub fn h3_plain_gateway_error_headers_for_test(
        record_pre_dial_dispatch_policy: bool,
        status: u16,
        extra_header: Option<(&'static str, &'static str)>,
    ) -> HashMap<String, String> {
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        if record_pre_dial_dispatch_policy {
            ctx.record_backend_dispatch_outcome(
                Some(crate::retry::ErrorClass::DispatchPolicyRejected),
                false,
            );
        }
        crate::http3::cross_protocol::plain_gateway_error_headers(
            &ctx,
            hyper::StatusCode::from_u16(status).expect("valid status"),
            extra_header,
        )
    }

    /// Headers of the pre-dial HTTP/3 literal-IP / `dns_override` egress-policy
    /// refusal for Plain (`websocket == false`) or WebSocket (`websocket == true`).
    pub fn h3_egress_policy_refusal_headers_for_test(websocket: bool) -> HashMap<String, String> {
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        ctx.record_backend_dispatch_outcome(
            Some(crate::retry::ErrorClass::DispatchPolicyRejected),
            false,
        );
        let flavor = if websocket {
            crate::config::types::HttpFlavor::WebSocket
        } else {
            crate::config::types::HttpFlavor::Plain
        };
        crate::http3::server::finalize_h3_egress_policy_refusal_headers(&ctx, flavor, &[])
    }

    /// A plugin pre-writes `route_request_timeout` metadata (`plugin_value`),
    /// then the HTTP/3 route-deadline code records `phase` ("dispatch",
    /// "before_dispatch", or "retry_backoff") only if none was recorded yet.
    /// Returns `(total deadline already recorded before the mark, logged phase,
    /// X-Gateway-Error for a 504)`.
    pub fn h3_route_deadline_mark_after_plugin_metadata_for_test(
        plugin_value: &str,
        phase: &str,
    ) -> (bool, Option<String>, Option<&'static str>) {
        use crate::proxy::{
            ROUTE_REQUEST_TIMEOUT_PHASE_BEFORE_DISPATCH, ROUTE_REQUEST_TIMEOUT_PHASE_DISPATCH,
            ROUTE_REQUEST_TIMEOUT_PHASE_RETRY_BACKOFF,
        };
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        ctx.metadata.insert(
            crate::plugins::ROUTE_REQUEST_TIMEOUT_METADATA_KEY.to_string(),
            plugin_value.to_string(),
        );
        let route = crate::http3::route_deadline::H3RouteDeadlines::new(
            Some(tokio::time::Instant::now()),
            None,
        );
        let recorded_before = crate::http3::route_deadline::total_expiry_recorded(route, &ctx);
        let phase = match phase {
            "dispatch" => ROUTE_REQUEST_TIMEOUT_PHASE_DISPATCH,
            "before_dispatch" => ROUTE_REQUEST_TIMEOUT_PHASE_BEFORE_DISPATCH,
            _ => ROUTE_REQUEST_TIMEOUT_PHASE_RETRY_BACKOFF,
        };
        crate::http3::route_deadline::mark_phase_once(&mut ctx, phase);
        let logged = ctx
            .metadata
            .get(crate::plugins::ROUTE_REQUEST_TIMEOUT_METADATA_KEY)
            .cloned();
        let token = crate::proxy::x_gateway_error_for_response(&ctx, false, 504);
        (recorded_before, logged, token)
    }

    /// The final client-facing `X-Gateway-Error` token for a response whose
    /// transaction recorded route-deadline `phase` (`None`: no route deadline
    /// expired), through the same context-aware classifier every HTTP-family
    /// builder uses: `(classifier token, value the header writer left on a
    /// map pre-seeded with a stale backend_timeout)`.
    pub fn x_gateway_error_after_route_timeout_for_test(
        phase: Option<&str>,
        connection_error: bool,
        status: u16,
    ) -> (Option<&'static str>, Option<String>) {
        use crate::proxy::{
            ROUTE_REQUEST_TIMEOUT_PHASE_BEFORE_DISPATCH, ROUTE_REQUEST_TIMEOUT_PHASE_DISPATCH,
            ROUTE_REQUEST_TIMEOUT_PHASE_RETRY_BACKOFF,
        };
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        if let Some(phase) = phase {
            ctx.mark_route_request_timeout_exceeded(match phase {
                "dispatch" => ROUTE_REQUEST_TIMEOUT_PHASE_DISPATCH,
                "before_dispatch" => ROUTE_REQUEST_TIMEOUT_PHASE_BEFORE_DISPATCH,
                _ => ROUTE_REQUEST_TIMEOUT_PHASE_RETRY_BACKOFF,
            });
        }
        let mut headers =
            HashMap::from([("X-Gateway-Error".to_string(), "backend_timeout".to_string())]);
        crate::proxy::apply_authoritative_gateway_error_header_for_response(
            &mut headers,
            &ctx,
            connection_error,
            status,
        );
        let token = crate::proxy::x_gateway_error_for_response(&ctx, connection_error, status);
        (token, headers.remove(crate::proxy::X_GATEWAY_ERROR_HEADER))
    }

    /// The pre-wire response for a reqwest connection-pool client that could
    /// not be built, shared by the first attempt and the retry path.
    pub fn connection_pool_client_error_response_for_test(
        resolved_ip: Option<String>,
    ) -> crate::retry::BackendResponse {
        crate::proxy::connection_pool_client_error_response(resolved_ip)
    }

    /// One reqwest retry attempt (`proxy_to_backend_retry`) for a plain `GET`
    /// with no body, upstream target, or plugins.
    pub async fn proxy_to_backend_retry_for_test(
        state: &crate::proxy::ProxyState,
        proxy: &crate::config::types::Proxy,
        backend_url: &str,
    ) -> crate::retry::BackendResponse {
        let ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        crate::proxy::proxy_to_backend_retry(
            state,
            proxy,
            backend_url,
            "GET",
            crate::proxy::request_headers::RequestHeaders::Materialized(&HashMap::new()),
            None,
            None,
            true,
            &[],
            &ctx,
            "127.0.0.1",
            "127.0.0.1",
            false,
            hyper::Version::HTTP_11,
        )
        .await
    }

    /// One native-H3 retry attempt (`proxy_to_backend_http3_retry`) for a
    /// plain `GET` with no body, upstream target, or plugins.
    pub async fn proxy_to_backend_http3_retry_for_test(
        state: &crate::proxy::ProxyState,
        proxy: &crate::config::types::Proxy,
        backend_url: &str,
    ) -> crate::retry::BackendResponse {
        let ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        crate::proxy::proxy_to_backend_http3_retry(
            state,
            proxy,
            backend_url,
            "GET",
            &HashMap::new(),
            None,
            None,
            false,
            &[],
            &ctx,
            "127.0.0.1",
            "127.0.0.1",
            true,
            hyper::Version::HTTP_3,
        )
        .await
    }

    /// The `backend_resolved_ip` a transaction summary logs for the target
    /// that served the request (`boxed_resolve_summary_backend_ip`, issue
    /// #7159), with no RPC deadline.
    pub async fn resolve_summary_backend_ip_for_test(
        state: &crate::proxy::ProxyState,
        proxy: &crate::config::types::Proxy,
        target: Option<&crate::config::types::UpstreamTarget>,
    ) -> Option<String> {
        crate::proxy::boxed_resolve_summary_backend_ip(state, proxy, target, None).await
    }

    pub fn request_method_is_allowed_for_test(allowed: &[String], method: &str) -> bool {
        crate::proxy::request_method_is_allowed(allowed, method)
    }

    pub fn allow_header_from_allowed_methods_for_test(methods: &[String]) -> String {
        crate::proxy::allow_header_from_allowed_methods(methods)
    }

    pub const PROTOCOL_LEVEL_405_ALLOW_FOR_TEST: &str = crate::proxy::PROTOCOL_LEVEL_405_ALLOW;

    pub fn set_grpc_deadline_budget_for_test(
        ctx: &mut crate::plugins::RequestContext,
        budget_ms: Option<u64>,
    ) {
        ctx.set_grpc_deadline_budget(budget_ms);
    }

    pub async fn await_request_plugin_deadline_for_test<F>(
        deadline: Option<tokio::time::Instant>,
        future: F,
    ) -> crate::plugins::PluginResult
    where
        F: std::future::Future<Output = crate::plugins::PluginResult>,
    {
        match crate::plugins::await_request_plugin_deadline_with_provenance(deadline, future).await
        {
            crate::plugins::RequestPluginDeadlineResult::Completed(result) => result,
            crate::plugins::RequestPluginDeadlineResult::DeadlineExceeded => {
                crate::plugins::grpc_deadline_exceeded_plugin_result()
            }
        }
    }

    pub async fn finalize_plugin_rejection_parts_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        status_code: u16,
        body: impl Into<bytes::Bytes>,
        headers: HashMap<String, String>,
    ) -> (u16, bytes::Bytes, HashMap<String, String>) {
        let mut response_status = status_code;
        let mut response_headers = headers.clone();
        let response_body = crate::proxy::apply_plugin_rejection_response(
            plugins,
            ctx,
            &mut response_status,
            &mut response_headers,
            crate::proxy::RejectedResponseParts {
                status_code,
                body: body.into(),
                headers,
            },
        )
        .await;
        (response_status, response_body, response_headers)
    }

    pub fn gateway_deadline_response_selected_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.gateway_deadline_response_selected()
    }

    pub fn mark_gateway_deadline_response_selected_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) {
        ctx.mark_gateway_deadline_response_selected();
    }

    pub fn gateway_capacity_response_selected_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.gateway_capacity_response_selected()
    }

    pub fn mark_buffered_response_capacity_refusal_pending_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) {
        ctx.mark_buffered_response_capacity_refusal_pending();
    }

    pub fn take_buffered_response_capacity_refusal_pending_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) -> bool {
        ctx.take_buffered_response_capacity_refusal_pending()
    }

    /// Install a pending capacity refusal exactly as every `on_response_body`
    /// loop does when an inspector marks the one-shot signal.
    pub fn install_pending_buffered_response_capacity_refusal_for_test(
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut std::collections::HashMap<String, String>,
        response_body: &mut bytes::Bytes,
    ) -> bool {
        crate::proxy::install_pending_buffered_response_capacity_refusal(
            ctx,
            response_status,
            response_headers,
            response_body,
            crate::proxy::InitialResponseHeaderPolicySource::Prefiltered(&[]),
        )
    }

    /// Run the buffered request-body stage the way the proxy does: every
    /// `transform_request_body` hook first, then every `on_final_request_body`
    /// hook, over one shared `RequestContext`.
    ///
    /// This is the ordering that makes `ai_prompt_compressor`'s staged
    /// marker-sanitization rejection (staged in the transform, enforced in the
    /// final hook at 4055) fire ahead of `ai_semantic_cache` lookup (4057).
    /// `plugins` must already be sorted by effective priority.
    pub async fn run_request_body_stage_with_context_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> (Vec<u8>, crate::plugins::PluginResult) {
        let deadline = ctx.grpc_deadline_at();
        let transformed = crate::proxy::apply_request_body_plugins_with_context(
            plugins,
            Some(&mut *ctx),
            deadline,
            headers,
            body.to_vec(),
            None,
        )
        .await;
        let transformed = uncharged_request_body_transform(transformed);
        let result = crate::proxy::run_final_request_body_hooks_with_provenance(
            plugins,
            Some(&mut *ctx),
            deadline,
            headers,
            &transformed,
        )
        .await
        .into_plugin_result(ctx);
        (transformed, result)
    }

    /// The same production stage, with the aggregate request-decode budget bound
    /// to an ISOLATED semaphore.
    ///
    /// This is how a test observes the CHARGE LIFETIME of a governed request
    /// decode end to end: the gate charges while staging the plaintext, the
    /// claiming hooks read it, and the stage releases it on its way out — the
    /// native-H3 shape, where the hooks receive the real `RequestContext` rather
    /// than a throwaway clone.
    pub async fn run_request_body_stage_with_context_in_budget_for_test(
        probe: &ResponseBufferBudgetProbe,
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> (Vec<u8>, crate::plugins::PluginResult) {
        let deadline = ctx.grpc_deadline_at();
        let transformed = crate::proxy::apply_request_body_plugins_with_context(
            plugins,
            Some(&mut *ctx),
            deadline,
            headers,
            body.to_vec(),
            None,
        )
        .await;
        let transformed = uncharged_request_body_transform(transformed);
        let result = crate::proxy::run_final_request_body_hooks_with_provenance_in(
            plugins,
            Some(&mut *ctx),
            deadline,
            headers,
            &transformed,
            probe.0.handle(),
        )
        .await
        .into_plugin_result(ctx);
        (transformed, result)
    }

    /// Whether the gateway selected the fixed request-representation terminal
    /// (`400`) for this request — the typed provenance that keeps the synthetic
    /// response-body policy pipeline from re-deciding the gateway's own error
    /// payload.
    pub fn gateway_representation_response_selected_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.gateway_representation_response_selected()
    }

    /// Whether the final request-body hook stage left a decoded plaintext view
    /// staged on this context. Production clears it as the stage returns, so an
    /// assertion here is an assertion about the charge's lifetime.
    pub fn final_request_body_plaintext_staged_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.final_request_body_was_decoded()
    }

    /// Run the shared final backend-header-policy pass exactly as every dispatch
    /// ladder does: after all `before_proxy` header transforms, over the
    /// finalized backend-visible header map (`GHSA-xhp5-hqj8-3mwg`).
    ///
    /// `plugins` must already be sorted by effective priority.
    pub fn run_final_backend_header_policy_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &crate::plugins::RequestContext,
        headers: &mut HashMap<String, String>,
    ) {
        crate::proxy::run_final_backend_header_policy_hooks(plugins, ctx, headers);
    }

    pub async fn run_context_free_final_request_body_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> crate::plugins::PluginResult {
        let deadline = ctx.grpc_deadline_at();
        let transformed = crate::proxy::apply_request_body_plugins_with_context(
            plugins,
            None,
            deadline,
            headers,
            body.to_vec(),
            None,
        )
        .await;
        let transformed = uncharged_request_body_transform(transformed);
        crate::proxy::run_final_request_body_hooks_with_provenance(
            plugins,
            None,
            deadline,
            headers,
            &transformed,
        )
        .await
        .into_plugin_result(ctx)
    }

    pub struct GrpcWebPluginViewForTest {
        pub plugins: Vec<String>,
        pub grpc_deadline_plugins: Vec<String>,
        pub backend_path_plugins: Vec<String>,
    }

    pub fn grpc_web_request_view_for_test(
        cache: &crate::PluginCache,
        proxy_id: &str,
    ) -> GrpcWebPluginViewForTest {
        let inner = cache.load_inner();
        let view = inner.grpc_web_request_view("ferrum", proxy_id);
        GrpcWebPluginViewForTest {
            plugins: view
                .plugins()
                .iter()
                .map(|plugin| plugin.name().to_string())
                .collect(),
            grpc_deadline_plugins: view
                .grpc_deadline_plugins()
                .iter()
                .map(|plugin| plugin.name().to_string())
                .collect(),
            backend_path_plugins: view
                .backend_path_plugins()
                .iter()
                .map(|plugin| plugin.name().to_string())
                .collect(),
        }
    }

    pub fn bind_authorized_backend_path_for_test(
        ctx: &mut crate::plugins::RequestContext,
        path: &str,
    ) {
        ctx.bind_authorized_backend_path(path.to_string());
    }

    // ── adaptive_concurrency lifecycle ──────────────────────────────────────

    /// The timing correction shared by intermediate retry settlement and the
    /// final response/stream settlement. Explicit durations keep tests independent
    /// of wall-clock delays and scheduler timing.
    pub fn backend_admission_attempt_elapsed_for_test(
        attempt_started_at: std::time::Instant,
        elapsed: Duration,
        client_upload_gate: (std::time::Instant, Duration),
    ) -> Duration {
        crate::proxy::backend_admission_attempt_elapsed(
            attempt_started_at,
            elapsed,
            client_upload_gate,
        )
    }

    /// Settle a replaced retry attempt through the production timing/ownership
    /// funnel, with explicit elapsed time for deterministic external tests.
    pub fn record_backend_admission_retry_outcome_for_test(
        permits: &mut Option<crate::plugins::BackendAdmissionPermitSet>,
        outcome: crate::plugins::BackendAdmissionOutcome,
        attempt_started_at: std::time::Instant,
        client_upload_gate: (std::time::Instant, Duration),
    ) {
        crate::proxy::record_backend_admission_retry_outcome(
            permits,
            outcome,
            attempt_started_at,
            client_upload_gate,
        );
    }

    pub struct AdaptiveConcurrencyDecreaseHarness {
        limit: AtomicU64,
        config: crate::adaptive_concurrency::AdaptiveConcurrencyConfig,
    }

    impl AdaptiveConcurrencyDecreaseHarness {
        pub fn new(
            initial_limit: u64,
            min_limit: u64,
            max_limit: u64,
            decrease_ratio: f64,
        ) -> Self {
            Self {
                limit: AtomicU64::new(initial_limit),
                config: crate::adaptive_concurrency::AdaptiveConcurrencyConfig {
                    key_by: crate::adaptive_concurrency::AdaptiveConcurrencyKeyBy::Proxy,
                    max_tracked_keys: 1,
                    min_limit,
                    initial_limit,
                    max_limit,
                    min_samples: 1,
                    baseline_window_samples: 1000,
                    target_latency_multiplier: 1.5,
                    decrease_ratio,
                    increase_step: 1,
                    shadow_mode: false,
                    expose_headers: false,
                },
            }
        }

        pub fn limit(&self) -> u64 {
            self.limit.load(Ordering::Acquire)
        }

        pub fn decrease_from_observed_limit(&self, observed_limit: u64) {
            crate::adaptive_concurrency::decrease_limit(&self.limit, &self.config, observed_limit);
        }
    }

    /// Drives the latency-baseline windows step by step, so a test can pause a
    /// rotation between closing its window and publishing it.
    pub struct AdaptiveConcurrencyBaselineHarness {
        windows: crate::adaptive_concurrency::AdaptiveConcurrencyBaselineWindows,
    }

    /// A closed window that has not been published yet (`None` when the closed
    /// window was empty).
    pub struct AdaptiveConcurrencyClosedBaselineWindowToken {
        closed: Option<crate::adaptive_concurrency::AdaptiveConcurrencyClosedBaselineWindow>,
    }

    impl AdaptiveConcurrencyClosedBaselineWindowToken {
        pub fn is_empty(&self) -> bool {
            self.closed.is_none()
        }
    }

    impl AdaptiveConcurrencyBaselineHarness {
        pub fn new() -> Self {
            Self {
                windows: crate::adaptive_concurrency::AdaptiveConcurrencyBaselineWindows::new(),
            }
        }

        pub fn observe(&self, latency_us: u64) {
            self.windows.observe(latency_us);
        }

        pub fn close_window(&self) -> AdaptiveConcurrencyClosedBaselineWindowToken {
            AdaptiveConcurrencyClosedBaselineWindowToken {
                closed: self.windows.close_window(),
            }
        }

        pub fn publish_closed_window(&self, token: AdaptiveConcurrencyClosedBaselineWindowToken) {
            if let Some(closed) = token.closed {
                self.windows.publish_closed_window(closed);
            }
        }

        pub fn rotate(&self) {
            self.windows.rotate();
        }

        pub fn effective_us(&self) -> u64 {
            self.windows.effective_us()
        }
    }

    impl Default for AdaptiveConcurrencyBaselineHarness {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Every target the live adaptive-concurrency policies track, read through
    /// the proxy state's plugin cache, so an in-process test can check what a
    /// real request settled.
    pub fn adaptive_concurrency_snapshots_for_test(
        state: &crate::proxy::ProxyState,
    ) -> Vec<crate::adaptive_concurrency::AdaptiveConcurrencySnapshot> {
        state.plugin_cache.adaptive_concurrency_snapshots()
    }

    pub struct AdaptiveConcurrencyTransitionHarness {
        transition: crate::adaptive_concurrency::AdaptiveConcurrencyPolicyTransition,
    }

    #[derive(Clone, Copy)]
    pub struct AdaptiveConcurrencyResetToken {
        reset: crate::adaptive_concurrency::AdaptiveConcurrencyResetEpoch,
    }

    impl AdaptiveConcurrencyTransitionHarness {
        pub fn new() -> Self {
            Self {
                transition: crate::adaptive_concurrency::AdaptiveConcurrencyPolicyTransition::new(),
            }
        }

        pub fn begin_structural_reset(&self) -> AdaptiveConcurrencyResetToken {
            AdaptiveConcurrencyResetToken {
                reset: self.transition.begin_structural_reset(),
            }
        }

        pub fn try_begin_structural_reset(&self) -> Option<AdaptiveConcurrencyResetToken> {
            self.transition
                .try_begin_structural_reset()
                .map(|reset| AdaptiveConcurrencyResetToken { reset })
        }

        pub fn finish_reset(&self, reset: AdaptiveConcurrencyResetToken) -> bool {
            self.transition.finish_reset(reset.reset)
        }

        pub fn is_active(&self) -> bool {
            self.transition.is_active()
        }
    }

    impl Default for AdaptiveConcurrencyTransitionHarness {
        fn default() -> Self {
            Self::new()
        }
    }

    #[allow(dead_code)] // owning the guard is the behavior exercised by cancellation tests
    pub struct JwksDiscoveryCandidateForTest(
        crate::plugins::utils::jwks_cache::DiscoveryStoreCandidate,
    );

    pub fn jwks_discovery_candidate_for_test(
        jwks_uri: &str,
        http_client: crate::plugins::PluginHttpClient,
        refresh_interval: Duration,
    ) -> JwksDiscoveryCandidateForTest {
        JwksDiscoveryCandidateForTest(
            crate::plugins::utils::jwks_cache::DiscoveryStoreCandidate::acquire(
                jwks_uri,
                &http_client,
                crate::plugins::utils::jwks_cache::JwksRefreshRequirement::new(
                    refresh_interval,
                    Duration::from_secs(
                        crate::plugins::utils::jwks_store::DEFAULT_JWKS_MAX_STALE_SECONDS,
                    ),
                ),
            ),
        )
    }

    /// Arm a one-shot rejection after JWKS background startup during the next
    /// staged PluginCache build. Used to prove unpublished max-stale policy is
    /// rolled back to the still-published generation.
    pub fn request_plugin_cache_reject_after_jwks_startup_for_test() {
        crate::plugin_cache::request_reject_after_jwks_startup_for_test();
    }

    /// `ai_federation` streaming route plans resolved on the calling thread so
    /// far; a cache build resolves each attached config's plan once
    /// (issue #7018).
    pub fn ai_federation_route_plan_resolutions_for_test() -> u64 {
        crate::plugin_cache::ai_federation_route_plan_resolutions_for_test()
    }

    pub fn clear_jwks_cache_for_test() {
        crate::plugins::utils::jwks_cache::clear_jwks_cache();
    }

    pub fn cached_jwks_requirement_for_test(
        jwks_uri: &str,
    ) -> Option<crate::plugins::utils::jwks_cache::JwksRefreshRequirement> {
        crate::plugins::utils::jwks_cache::cached_requirement(jwks_uri)
    }

    pub fn cached_jwks_refresh_generation_for_test(jwks_uri: &str) -> Option<u64> {
        crate::plugins::utils::jwks_cache::cached_refresh_state(jwks_uri)
            .map(|(_, generation)| generation)
    }

    pub fn oidc_sealed_refresh_session_cookie_for_test(
        plugin: &crate::plugins::oidc_relying_party::OidcRelyingParty,
        claims: serde_json::Value,
        refresh_token: Option<String>,
        refresh_due: bool,
        rolling_due: bool,
    ) -> Result<String, String> {
        plugin.sealed_refresh_session_cookie_for_tests(
            claims,
            refresh_token,
            refresh_due,
            rolling_due,
        )
    }

    pub fn oidc_open_session_cookie_for_test(
        plugin: &crate::plugins::oidc_relying_party::OidcRelyingParty,
        cookie: &str,
    ) -> Option<serde_json::Value> {
        plugin.open_session_cookie_for_tests(cookie)
    }

    #[derive(Debug, PartialEq, Eq)]
    pub struct OidcSessionStateForTest {
        pub access_token: String,
        pub refresh_token: Option<String>,
        pub refresh_after_unix: i64,
    }

    pub fn oidc_sealed_session_cookie_for_test(
        plugin: &crate::plugins::oidc_relying_party::OidcRelyingParty,
        claims: serde_json::Value,
        require_rolling_update: bool,
    ) -> Result<String, String> {
        plugin.sealed_session_cookie_for_tests(claims, require_rolling_update)
    }

    pub fn oidc_sealed_due_refresh_session_cookie_for_test(
        plugin: &crate::plugins::oidc_relying_party::OidcRelyingParty,
        claims: serde_json::Value,
        refresh_token: &str,
    ) -> Result<String, String> {
        plugin.sealed_due_refresh_session_cookie_for_tests(claims, refresh_token)
    }

    pub fn oidc_session_state_from_set_cookie_for_test(
        plugin: &crate::plugins::oidc_relying_party::OidcRelyingParty,
        set_cookie: &str,
    ) -> Option<OidcSessionStateForTest> {
        let (access_token, refresh_token, refresh_after_unix) =
            plugin.session_state_from_set_cookie_for_tests(set_cookie)?;
        Some(OidcSessionStateForTest {
            access_token,
            refresh_token,
            refresh_after_unix,
        })
    }

    // ── OIDC discovery endpoint overrides (issue #4761) ────────────────────

    /// Resolve a live discovery document with optional operator-supplied
    /// `userinfo_endpoint` / `end_session_endpoint` overrides, returning the
    /// effective optional endpoints as `(userinfo, end_session)`. The
    /// document's `issuer` must equal `expected_issuer`.
    pub async fn oidc_resolve_discovery_for_test(
        http_client: &crate::plugins::PluginHttpClient,
        discovery_url: &str,
        expected_issuer: &str,
        explicit_userinfo_endpoint: Option<String>,
        explicit_end_session_endpoint: Option<String>,
    ) -> Result<(Option<String>, Option<String>), String> {
        let resolved = oidc_discovery_seams::resolve_discovery_for_test(
            http_client,
            discovery_url,
            expected_issuer,
            explicit_userinfo_endpoint,
            explicit_end_session_endpoint,
        )
        .await?;
        Ok((resolved.userinfo_endpoint, resolved.end_session_endpoint))
    }

    /// Whether an `oidc_relying_party` instance's discovery task published a
    /// document within `wait` (a refused document is retried, never published).
    pub async fn oidc_discovery_published_within_for_test(
        plugin: &crate::plugins::oidc_relying_party::OidcRelyingParty,
        wait: std::time::Duration,
    ) -> bool {
        plugin.discovery_published_within_for_tests(wait).await
    }

    /// Await a plugin's background discovery task and return the resolved
    /// optional endpoints as `(userinfo, end_session)`. Consumes the plugin so
    /// the discovery task can be awaited to completion.
    pub async fn oidc_resolved_discovery_endpoints_for_test(
        plugin: crate::plugins::oidc_relying_party::OidcRelyingParty,
    ) -> Option<(Option<String>, Option<String>)> {
        plugin.resolved_discovery_endpoints_for_tests().await
    }

    // ── OIDC refresh single-flight seams (issue #4640) ──────────────────────

    /// A refresh single-flight registry with caller-chosen retention and cap,
    /// so eviction, expiry, and follower outcomes are reachable in unit tests.
    pub struct OidcRefreshFlightsForTest {
        harness: oidc_refresh_flight_seams::RefreshFlightHarness,
    }

    pub enum OidcRefreshFlightJoinForTest<'a> {
        Leader(OidcRefreshFlightLeaderForTest<'a>),
        Follower(OidcRefreshFlightFollowerForTest),
        Completed,
    }

    /// Owns a leader's slot exactly as the request path does: dropping it
    /// without publishing is a cancelled leader.
    pub struct OidcRefreshFlightLeaderForTest<'a> {
        leader: oidc_refresh_flight_seams::RefreshFlightLeader<'a>,
    }

    pub struct OidcRefreshFlightFollowerForTest {
        follower: oidc_refresh_flight_seams::RefreshFlightFollower,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OidcRefreshFlightWaitForTest {
        Published,
        LeaderGone,
        TimedOut,
    }

    impl OidcRefreshFlightsForTest {
        pub fn new(retention: Duration, max_retained: usize) -> Self {
            Self {
                harness: oidc_refresh_flight_seams::RefreshFlightHarness::new(
                    retention,
                    max_retained,
                ),
            }
        }

        pub fn join(&self, key: [u8; 32]) -> OidcRefreshFlightJoinForTest<'_> {
            match self.harness.join(key) {
                oidc_refresh_flight_seams::RefreshFlightJoin::Leader(leader) => {
                    OidcRefreshFlightJoinForTest::Leader(OidcRefreshFlightLeaderForTest { leader })
                }
                oidc_refresh_flight_seams::RefreshFlightJoin::Follower(follower) => {
                    OidcRefreshFlightJoinForTest::Follower(OidcRefreshFlightFollowerForTest {
                        follower,
                    })
                }
                oidc_refresh_flight_seams::RefreshFlightJoin::Completed => {
                    OidcRefreshFlightJoinForTest::Completed
                }
            }
        }

        /// Run the cap-reached eviction pass directly. Returns how many
        /// completed records it examined.
        pub fn evict_completed(&self) -> usize {
            self.harness.evict_completed()
        }

        /// Run `body` while the completion index is locked. `body` may join only
        /// keys with an unexpired flight; anything else needs the lock itself.
        pub fn with_completion_index_held<R>(&self, body: impl FnOnce() -> R) -> R {
            self.harness.with_completion_index_held(body)
        }

        /// Whether the completion index holds exactly the completed slots.
        pub fn completion_index_matches(&self) -> bool {
            self.harness.completion_index_matches()
        }

        pub fn flight_count(&self) -> usize {
            self.harness.flight_count()
        }

        pub fn contains(&self, key: &[u8; 32]) -> bool {
            self.harness.contains(key)
        }
    }

    impl OidcRefreshFlightLeaderForTest<'_> {
        /// Publish a deferred outcome completed `age` ago and retain the slot.
        pub fn publish_completed_ago(self, age: Duration) -> Result<(), String> {
            self.leader.publish_completed_ago(age)
        }

        /// Publish a deferred outcome completed at `completed_at` and retain
        /// the slot.
        pub fn publish_completed_at(self, completed_at: std::time::Instant) {
            self.leader.publish_completed_at(completed_at);
        }

        /// Drop the leader after the provider accepted its grant.
        pub fn cancel_after_grant(self) {
            self.leader.cancel_after_grant();
        }
    }

    impl OidcRefreshFlightFollowerForTest {
        /// Await the leader's outcome with the production follower wait bound.
        pub async fn wait(&mut self) -> OidcRefreshFlightWaitForTest {
            use oidc_refresh_flight_seams::RefreshFlightWaitOutcome as Outcome;
            match self.follower.wait().await {
                Outcome::Published => OidcRefreshFlightWaitForTest::Published,
                Outcome::LeaderGone => OidcRefreshFlightWaitForTest::LeaderGone,
                Outcome::TimedOut => OidcRefreshFlightWaitForTest::TimedOut,
            }
        }
    }

    /// `From<String>` classification of a refresh failure: `Some(error)` when
    /// it is a deferrable `Other`, `None` when it is a spent credential.
    pub fn oidc_refresh_failure_from_string_for_test(error: String) -> Option<String> {
        oidc_refresh_flight_seams::refresh_failure_from_string(error)
    }

    pub fn prepare_basic_auth_credential_for_test(
        credential: &mut serde_json::Value,
    ) -> Result<(), StatusCode> {
        crate::admin::hash_credential_if_needed("basicauth", credential)
            .map_err(|response| response.status())
    }

    pub fn basic_auth_server_configuration_status_for_test(
        secret: Option<&str>,
    ) -> Option<StatusCode> {
        crate::config::types::hash_basic_auth_password_with_secret("test-password", secret)
            .err()
            .map(|error| crate::admin::basic_auth_credential_error_status(&error))
    }

    pub fn basic_auth_verify_with_test_material_for_test(
        dummy_password_hash: String,
        verification_rounds: usize,
        username: &str,
        password: &str,
        consumer_index: &crate::ConsumerIndex,
    ) -> (crate::plugins::utils::auth_flow::VerifyOutcome, usize) {
        crate::plugins::basic_auth::BasicAuth::verify_with_test_material(
            dummy_password_hash,
            verification_rounds,
            username,
            password,
            consumer_index,
        )
    }

    pub fn basic_auth_bounded_verification_rounds_for_test(configured_limit: usize) -> usize {
        crate::plugins::basic_auth::bounded_verification_rounds(configured_limit)
    }

    pub fn basic_auth_construction_with_secret_for_test(
        config: &serde_json::Value,
        secret: Option<&str>,
    ) -> Result<(), String> {
        crate::plugins::basic_auth::BasicAuth::new_with_hmac_secret(config, secret).map(|_| ())
    }

    /// Build `basic_auth` with an explicit HMAC secret, so a test never has to
    /// publish `FERRUM_BASIC_AUTH_HMAC_SECRET` into the shared process
    /// environment that env-isolated tests clear concurrently (issue #5705).
    pub fn basic_auth_with_secret_for_test(
        config: &serde_json::Value,
        secret: &str,
    ) -> Result<crate::plugins::basic_auth::BasicAuth, String> {
        crate::plugins::basic_auth::BasicAuth::new_with_hmac_secret(config, Some(secret))
    }

    pub fn validate_admin_plugin_config_for_test(
        plugin_config: &crate::config::types::PluginConfig,
    ) -> Result<(), String> {
        crate::admin::validate_plugin_config_definition(
            plugin_config,
            crate::plugins::PluginHttpClient::default(),
        )
    }

    pub fn validate_transaction_log_schema_graph_for_test(
        config: &crate::config::types::GatewayConfig,
    ) -> Result<(), Vec<String>> {
        crate::plugins::transaction_log_schema::validate_config_graph(
            config,
            &crate::plugins::PluginHttpClient::default(),
            |_| true,
        )
    }

    pub fn intervening_clear_recovery_candidate_for_test(
        snapshot: crate::config::types::GatewayConfig,
        current: crate::config::types::GatewayConfig,
    ) -> crate::config::types::GatewayConfig {
        crate::admin::intervening_clear_recovery_candidate_for_test(snapshot, current)
    }

    pub fn replayed_routes_already_claimed_for_test(
        missing: &[crate::config::types::Proxy],
        current: &[crate::config::types::Proxy],
    ) -> usize {
        crate::admin::replayed_routes_already_claimed_for_test(missing, current)
    }

    /// Returns `(replayed api_spec ids, skipped spec count, cleared ownership
    /// tag count, replayed proxy id → surviving api_spec_id)`.
    #[allow(clippy::type_complexity)]
    pub fn plan_additive_rollback_api_specs_for_test(
        snapshot: crate::config::types::GatewayConfig,
        snapshot_specs: Vec<crate::config::types::ApiSpec>,
        current: crate::config::types::GatewayConfig,
        current_spec_ids: Vec<String>,
    ) -> (Vec<String>, usize, usize, Vec<(String, Option<String>)>) {
        crate::admin::plan_additive_rollback_api_specs_for_test(
            snapshot,
            snapshot_specs,
            current,
            current_spec_ids,
        )
    }

    pub fn collect_rejecting_runtime_config_errors_for_test(
        config: &crate::config::types::GatewayConfig,
    ) -> Vec<String> {
        crate::config::validation_pipeline::collect_rejecting_runtime_config_errors(config)
    }

    /// Quarantine every enabled OptionalFailOpen plugin config the shared
    /// construction gate refuses, returning the operator-facing rejection
    /// messages (issue #4526).
    pub fn quarantine_unconstructible_plugin_configs_for_test(
        config: &mut crate::config::types::GatewayConfig,
    ) -> Vec<String> {
        crate::config::validation_pipeline::quarantine_unconstructible_plugin_configs(config)
    }

    pub async fn lock_namespace_config_admission_for_test(
        namespace: &str,
    ) -> tokio::sync::MutexGuard<'static, ()> {
        crate::admin::crud::lock_local_namespace_config_admission(namespace).await
    }

    /// Hold the admin audit local-fallback in-process mutex without waiting.
    ///
    /// Used by external tests to prove a stuck holder fails closed after the
    /// bounded wait deadline (issue #3573).
    pub fn hold_audit_local_fallback_process_lock_for_test()
    -> Result<std::sync::MutexGuard<'static, ()>, String> {
        crate::admin::audit::hold_local_fallback_process_lock_for_test()
            .map_err(|error| error.to_string())
    }

    /// Whether the audit spool claimer may take the owner lock of `instance`
    /// on a host that creates instance trees in place (`creates_in_place`,
    /// the non-Unix startup path) or by a locked rename (Unix). Exposes the
    /// non-Unix startup claim-race rule (issue #7200) to Linux CI.
    pub fn audit_spool_instance_lock_is_claimable_for_test(
        instance: &std::path::Path,
        creates_in_place: bool,
    ) -> bool {
        crate::admin::audit_spool::instance_lock_is_claimable(instance, creates_in_place)
    }

    /// Drive the cancellation-safe pre-mutation audit prepare with two blocking
    /// barriers around the durable write. External tests abort the enclosing
    /// request scope between them, then prove the detached prepare finalizes the
    /// newly durable intent instead of stranding it in a live generation.
    pub async fn prepare_audit_intent_with_barriers_for_test(
        pipeline: std::sync::Arc<crate::admin::audit::AuditPipeline>,
        slot: std::sync::Arc<crate::admin::audit::AuditRequestSlot>,
        event: crate::admin::audit::AuditEvent,
        started: std::sync::Arc<std::sync::Barrier>,
        release: std::sync::Arc<std::sync::Barrier>,
    ) -> Result<String, crate::admin::audit::AuditUnavailableReason> {
        let action = event.action.clone();
        let resource_id = event.resource_id.clone();
        let prepare_pipeline = std::sync::Arc::clone(&pipeline);
        crate::admin::audit::prepare_request_intent_cancellation_safe(
            pipeline,
            slot,
            action,
            resource_id,
            move || {
                started.wait();
                release.wait();
                prepare_pipeline.prepare_intent(event)
            },
        )
        .await
    }

    /// Lease backend a renewal test supplies to
    /// [`run_namespace_config_admission_renewal_for_test`].
    pub type TestLeaseBackend =
        std::sync::Arc<dyn crate::config::db_backend::NamespaceConfigAdmissionLeaseBackend>;

    /// Scaled timing envelope for
    /// [`run_namespace_config_admission_renewal_for_test`].
    ///
    /// Production runs a 120s lease renewed every 30s with a 1s retry gap.
    /// Tests keep the same ratios in milliseconds so the stall and expiry
    /// boundaries can be crossed without waiting minutes.
    #[derive(Clone, Copy, Debug)]
    pub struct TestLeaseRenewalTiming {
        pub lease_duration_ms: u64,
        pub renew_interval_ms: u64,
        pub retry_interval_ms: u64,
    }

    /// Terminal state of the renewer under test.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TestLeaseRenewalOutcome {
        /// Stopped by the guard while the lease was still held.
        Stopped,
        /// Ownership provably changed hands.
        Lost,
        /// The window closed without a provable renewal; failed closed.
        Expired,
    }

    /// What the renewer did, plus the guard-visible verdict at the end.
    #[derive(Clone, Copy, Debug)]
    pub struct TestLeaseRenewalObservation {
        pub outcome: TestLeaseRenewalOutcome,
        pub renewals: u32,
        pub retries: u32,
        pub still_held: bool,
    }

    /// Drive the production namespace config admission renewer against a
    /// caller-supplied lease backend (issue #4146).
    ///
    /// Every bound the renewer applies — the per-attempt budget, the retry
    /// gap, and the hard window close — is derived from `timing`, so a scaled
    /// envelope exercises the identical arithmetic production runs.
    pub async fn run_namespace_config_admission_renewal_for_test(
        backend: TestLeaseBackend,
        namespace: &str,
        owner: &str,
        generation: u64,
        timing: TestLeaseRenewalTiming,
        run_for: std::time::Duration,
    ) -> TestLeaseRenewalObservation {
        let timing = crate::admin::crud::LeaseRenewalTiming {
            lease_duration: std::time::Duration::from_millis(timing.lease_duration_ms),
            renew_interval: std::time::Duration::from_millis(timing.renew_interval_ms),
            retry_interval: std::time::Duration::from_millis(timing.retry_interval_ms),
        };
        let (report, still_held) =
            crate::admin::crud::run_namespace_config_admission_renewal_for_test(
                backend, namespace, owner, generation, timing, run_for,
            )
            .await;
        let outcome = match report.outcome {
            crate::admin::crud::LeaseRenewalOutcome::Stopped => TestLeaseRenewalOutcome::Stopped,
            crate::admin::crud::LeaseRenewalOutcome::Lost => TestLeaseRenewalOutcome::Lost,
            crate::admin::crud::LeaseRenewalOutcome::Expired => TestLeaseRenewalOutcome::Expired,
        };
        TestLeaseRenewalObservation {
            outcome,
            renewals: report.counters.renewals,
            retries: report.counters.retries,
            still_held,
        }
    }

    /// Acquire the durable namespace config admission lease (same primitive as
    /// admin mutations and api_specs-emitting backups) for external tests.
    pub async fn lock_namespace_config_admission_db_for_test(
        db: std::sync::Arc<dyn crate::config::db_backend::DatabaseBackend>,
        namespace: &str,
    ) -> Result<TestNamespaceConfigAdmissionGuard, String> {
        crate::admin::crud::lock_namespace_config_admission(db, namespace)
            .await
            .map(TestNamespaceConfigAdmissionGuard)
            .map_err(|_error| "namespace config admission unavailable".to_string())
    }

    /// Replace how long an admin write waits for the config admission lease of
    /// `namespace` while another writer holds it, so external tests can reach
    /// the contention refusal without holding a lease for its full duration.
    #[cfg(feature = "test-support")]
    pub fn set_namespace_config_admission_max_wait_for_test(
        namespace: &str,
        max_wait: std::time::Duration,
    ) {
        crate::admin::crud::set_config_admission_lease_acquire_max_wait_for_test(
            namespace, max_wait,
        );
    }

    /// Opaque handle around the production admission guard for external tests.
    pub struct TestNamespaceConfigAdmissionGuard(crate::admin::crud::NamespaceConfigAdmissionGuard);

    impl TestNamespaceConfigAdmissionGuard {
        /// Exercise the production keeper-to-transaction handoff.
        pub async fn hand_off_to_restore_transaction(&mut self) -> Result<(), String> {
            self.0
                .hand_off_to_restore_transaction()
                .await
                .map_err(|_| "namespace config admission handoff refused".to_string())
        }

        pub fn lease_ref(&self) -> crate::config::db_backend::NamespaceConfigAdmissionLeaseRef<'_> {
            self.0.lease_ref()
        }

        /// Force the lease into the lost state without waiting for TTL/renewal.
        pub fn force_lose(&self) {
            self.0.force_lose_for_test();
        }

        /// Run work under the same held-lease observer backup/mutations use.
        pub async fn run_to_completion_while_held<F, T>(
            &self,
            future: F,
        ) -> Result<TestNamespaceConfigAdmissionCompletion<T>, String>
        where
            F: std::future::Future<Output = T>,
        {
            match self.0.run_to_completion_while_held(future).await {
                Ok(crate::admin::crud::NamespaceConfigAdmissionCompletion::Held(result)) => {
                    Ok(TestNamespaceConfigAdmissionCompletion::Held(result))
                }
                Ok(crate::admin::crud::NamespaceConfigAdmissionCompletion::Lost {
                    result,
                    error: _,
                }) => Ok(TestNamespaceConfigAdmissionCompletion::Lost(result)),
                Err(_error) => Err("namespace config admission unavailable".to_string()),
            }
        }
    }

    #[derive(Debug)]
    pub enum TestNamespaceConfigAdmissionCompletion<T> {
        Held(T),
        Lost(T),
    }

    /// Acquire the namespace REGISTRY admission leases — the global registry
    /// key plus one per affected name, in the same total order the admin
    /// handlers use — so external tests can drive backend registry mutations
    /// with real, verifiable lease identities (issue #3955).
    pub async fn lock_namespace_registry_admission_for_test(
        db: std::sync::Arc<dyn crate::config::db_backend::DatabaseBackend>,
        names: &[&str],
    ) -> Result<TestNamespaceRegistryAdmission, String> {
        crate::admin::crud::lock_namespace_registry_admission(db, names)
            .await
            .map(TestNamespaceRegistryAdmission)
            .map_err(|_error| "namespace registry admission unavailable".to_string())
    }

    /// Opaque handle around the production registry admission guards.
    pub struct TestNamespaceRegistryAdmission(crate::admin::crud::NamespaceRegistryAdmission);

    impl TestNamespaceRegistryAdmission {
        /// The exact lease identities a backend re-verifies at its commit
        /// boundary.
        pub fn holds(&self) -> Vec<crate::config::db_backend::NamespaceAdmissionLeaseHold<'_>> {
            self.0.holds()
        }
    }

    pub fn validate_plugin_configs_fatal_for_test(
        config: &mut crate::config::types::GatewayConfig,
        backend_allow_ips: &crate::config::BackendEgressPolicy,
    ) -> Result<(), String> {
        crate::config::validation_pipeline::ValidationPipeline::new(config)
            .validate_plugin_configs(
                backend_allow_ips,
                crate::config::validation_pipeline::ValidationAction::FatalCount(
                    "Validation failed with {} errors",
                ),
            )
            .run()
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    pub fn collect_plugin_config_errors_for_test(
        config: &mut crate::config::types::GatewayConfig,
        backend_allow_ips: &crate::config::BackendEgressPolicy,
    ) -> Result<Vec<String>, String> {
        crate::config::validation_pipeline::ValidationPipeline::new(config)
            .validate_plugin_configs(
                backend_allow_ips,
                crate::config::validation_pipeline::ValidationAction::Collect,
            )
            .run()
            .map_err(|error| error.to_string())
    }

    // ── plugins/utils/http_client ────────────────────────────────────────────
    /// Process-wide number of plugin `reqwest::Client` constructions so far.
    ///
    /// Config-load validation sweeps must build a bounded number of clients
    /// per sweep regardless of how many plugin configs they screen (issue
    /// #4116); tests take a before/after delta around one full load.
    pub fn plugin_http_client_builds_for_test() -> u64 {
        crate::plugins::utils::http_client::plugin_http_client_builds()
    }

    // ── plugins/request_mirror ───────────────────────────────────────────────
    pub fn request_mirror_should_mirror_for_test(
        plugin: &crate::plugins::request_mirror::RequestMirror,
    ) -> bool {
        plugin.should_mirror_for_test()
    }

    pub fn request_mirror_sample_threshold_for_test(
        plugin: &crate::plugins::request_mirror::RequestMirror,
    ) -> u64 {
        plugin.sample_threshold_for_test()
    }

    pub fn request_mirror_sample_phase_for_test(
        plugin: &crate::plugins::request_mirror::RequestMirror,
    ) -> u64 {
        plugin.sample_phase_for_test()
    }

    pub fn request_mirror_append_shadow_host_suffix_for_test(authority: &str) -> String {
        crate::plugins::request_mirror::append_shadow_host_suffix(authority)
    }

    pub fn request_mirror_resolve_timeout_ms_for_test(
        configured_mirror_timeout_ms: Option<u64>,
        backend_read_timeout_ms: Option<u64>,
    ) -> u64 {
        crate::plugins::request_mirror::resolve_mirror_timeout_ms(
            configured_mirror_timeout_ms,
            backend_read_timeout_ms,
        )
    }

    /// Providers `jwks_auth` would verify `token` against, in order.
    pub fn jwks_auth_candidate_providers_for_test(
        plugin: &crate::plugins::jwks_auth::JwksAuth,
        token: &str,
    ) -> Vec<usize> {
        plugin.candidate_provider_indices_for_test(token)
    }

    pub fn request_mirror_retained_request_body_bytes_for_test(
        plugin: &crate::plugins::request_mirror::RequestMirror,
    ) -> u64 {
        plugin.retained_request_body_bytes_for_test()
    }

    pub fn request_mirror_max_retained_request_body_bytes_for_test(
        plugin: &crate::plugins::request_mirror::RequestMirror,
    ) -> u64 {
        plugin.max_retained_request_body_bytes_for_test()
    }

    pub fn request_mirror_max_mirrored_request_body_bytes_for_test(
        plugin: &crate::plugins::request_mirror::RequestMirror,
    ) -> u64 {
        plugin.max_mirrored_request_body_bytes_for_test()
    }

    pub fn request_mirror_metrics_snapshot_for_test(
        plugin: &crate::plugins::request_mirror::RequestMirror,
    ) -> crate::plugins::request_mirror::MirrorMetricsSnapshot {
        plugin.mirror_metrics_snapshot_for_test()
    }

    // ── plugins/ai_stream_router ─────────────────────────────────────────────
    /// Whether an `ai_stream_router` instance successfully claimed this request.
    ///
    /// Exposes only the EXISTENCE of the private claim, never its owner, model,
    /// destination, TLS, DNS decision, query, or credential
    /// (`GHSA-xhp5-hqj8-3mwg`). Tests use it to distinguish a real claim from
    /// the public observability marker.
    pub fn request_has_ai_stream_router_claim_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.has_ai_stream_router_claim()
    }

    // ── plugins/api_chargeback_sink ──────────────────────────────────────────
    pub fn api_chargeback_sink_snapshot_accumulator_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<Arc<crate::plugins::api_chargeback_sink::SnapshotAccumulator>> {
        plugin.snapshot_accumulator_for_tests()
    }

    pub async fn api_chargeback_sink_finalize_snapshot_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<bool> {
        plugin.finalize_snapshot_for_tests().await
    }

    pub async fn api_chargeback_sink_finalize_with_held_admission_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
        timeout: std::time::Duration,
    ) -> Option<bool> {
        plugin
            .finalize_snapshot_with_held_admission_for_tests(timeout)
            .await
    }

    pub fn api_chargeback_sink_snapshot_finalized_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<bool> {
        plugin.snapshot_finalized_for_tests()
    }

    pub fn api_chargeback_sink_snapshot_generation_registered_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<bool> {
        plugin.snapshot_generation_registered_for_tests()
    }

    pub fn api_chargeback_sink_force_compact_snapshot_finalization_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> bool {
        plugin.force_compact_snapshot_finalization_for_tests()
    }

    pub fn api_chargeback_sink_snapshot_compact_recovery_registered_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<bool> {
        plugin.snapshot_compact_recovery_registered_for_tests()
    }

    pub fn api_chargeback_sink_emit_snapshot_tick_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<Result<usize, String>> {
        plugin.emit_snapshot_tick_for_tests()
    }

    pub fn api_chargeback_sink_spool_snapshot_overflow_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
        event: crate::plugins::api_chargeback_sink::ChargeEvent,
    ) -> bool {
        plugin.spool_snapshot_overflow_for_tests(event)
    }

    pub fn api_chargeback_sink_abort_spool_delivery_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> bool {
        plugin.abort_spool_delivery_for_tests()
    }

    pub fn api_chargeback_sink_snapshot_overflow_counters_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<(u64, u64, u64)> {
        plugin.snapshot_overflow_counters_for_tests()
    }

    pub fn api_chargeback_sink_compact_refuses_while_overflow_delivery_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<(bool, bool)> {
        plugin.compact_refuses_while_overflow_delivery_then_succeeds_for_tests()
    }

    pub fn api_chargeback_sink_compact_refuses_while_admitted_then_succeeds_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<(bool, bool)> {
        plugin.compact_refuses_while_admitted_then_succeeds_for_tests()
    }

    pub fn api_chargeback_sink_compact_projection_shortfall_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
    ) -> Option<(bool, usize, bool)> {
        plugin.compact_projection_shortfall_for_tests()
    }

    /// Hold a snapshot generation's emission lock while a worker thread runs the
    /// whole Full→Compact sequence. Returns
    /// `(blocked_while_emission_held, compacted_after_release)`.
    pub fn api_chargeback_sink_compact_excluded_by_emission_lock_for_test(
        plugin: &crate::plugins::api_chargeback_sink::ApiChargebackSink,
        hold: std::time::Duration,
    ) -> Option<(bool, bool)> {
        plugin.compact_excluded_by_emission_lock_for_tests(hold)
    }

    // ── plugins/load_testing ─────────────────────────────────────────────────
    /// Construct through the identity-aware production path so a test can
    /// simulate a plugin-cache reload generation for one stable policy
    /// identity (`namespace` + plugin-config id).
    pub fn load_testing_with_policy_identity_for_test(
        config: &serde_json::Value,
        http_client: crate::plugins::PluginHttpClient,
        namespace: &str,
        config_id: &str,
    ) -> Result<crate::plugins::load_testing::LoadTesting, String> {
        crate::plugins::load_testing::LoadTesting::new_with_instance_id(
            config,
            http_client,
            namespace,
            config_id,
        )
    }

    // ── plugins/request_deduplication ─────────────────────────────────────────
    pub fn request_deduplication_with_instance_id_for_test(
        config: &serde_json::Value,
        http_client: crate::plugins::PluginHttpClient,
        instance_id: &str,
    ) -> Result<crate::plugins::request_deduplication::RequestDeduplication, String> {
        crate::plugins::request_deduplication::RequestDeduplication::new_with_instance_id(
            config,
            http_client,
            instance_id,
        )
    }

    /// Construct through the identity-aware production path so a test can
    /// simulate a plugin-cache reload generation for one stable policy
    /// identity (`namespace` + plugin-config id).
    pub fn request_deduplication_with_policy_identity_for_test(
        config: &serde_json::Value,
        http_client: crate::plugins::PluginHttpClient,
        namespace: &str,
        config_id: &str,
    ) -> Result<crate::plugins::request_deduplication::RequestDeduplication, String> {
        crate::plugins::request_deduplication::RequestDeduplication::new_with_policy_identity(
            config,
            http_client,
            namespace,
            config_id,
        )
    }

    pub fn request_deduplication_backdate_inflight_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
        age: std::time::Duration,
    ) {
        plugin.backdate_inflight_entries_for_tests(age);
    }

    pub fn request_deduplication_logical_keys_from_context_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> Vec<String> {
        crate::plugins::request_deduplication::logical_keys_from_request_context_for_test(ctx)
    }

    pub async fn finalize_plugin_rejection_without_committed_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        rejection: crate::plugins::PluginResult,
    ) -> crate::plugins::PluginResult {
        let Some(parts) = crate::proxy::plugin_result_into_reject_parts(rejection) else {
            return crate::plugins::PluginResult::Continue;
        };
        let mut status = parts.status_code;
        let mut headers = parts.headers;
        let mut body = parts.body;
        crate::proxy::apply_reject_after_proxy_and_synthetic_body_hooks(
            plugins,
            ctx,
            &mut status,
            &mut headers,
            &mut body,
            false,
            false,
        )
        .await;
        crate::plugins::PluginResult::RejectBinary {
            status_code: status,
            body,
            headers,
        }
    }
    pub async fn finalize_plugin_rejection_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        rejection: crate::plugins::PluginResult,
    ) -> crate::plugins::PluginResult {
        let Some(parts) = crate::proxy::plugin_result_into_reject_parts(rejection) else {
            return crate::plugins::PluginResult::Continue;
        };
        let mut status = parts.status_code;
        let mut headers = parts.headers;
        let mut body = parts.body;
        crate::proxy::apply_reject_after_proxy_and_synthetic_body_hooks(
            plugins,
            ctx,
            &mut status,
            &mut headers,
            &mut body,
            false,
            true,
        )
        .await;
        crate::plugins::PluginResult::RejectBinary {
            status_code: status,
            body,
            headers,
        }
    }

    pub fn request_deduplication_redis_cached_response_payload_is_valid(data: &[u8]) -> bool {
        crate::plugins::request_deduplication::redis_cached_response_payload_is_valid_for_test(data)
    }

    pub fn request_deduplication_redis_record_payload_is_valid(data: &[u8]) -> bool {
        crate::plugins::request_deduplication::redis_record_payload_is_valid_for_test(data)
    }

    pub fn request_deduplication_completed_redis_record_for_test(
        fingerprint: &str,
        payload: Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        crate::plugins::request_deduplication::completed_redis_record_for_test(fingerprint, payload)
    }

    pub async fn request_deduplication_redis_record_state_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
        key: &str,
    ) -> &'static str {
        plugin.redis_record_state_for_test(key).await
    }

    pub fn request_deduplication_completed_size_snapshot_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) -> (usize, usize) {
        plugin.completed_size_snapshot_for_tests()
    }

    pub fn request_deduplication_inflight_count_snapshot_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) -> usize {
        plugin.inflight_count_snapshot_for_tests()
    }

    /// Record a present credential query parameter exactly as an
    /// authentication plugin's `mark_query_credentials_for_redaction` hook does
    /// (`jwt_auth` `token_lookup: query:<name>`, `key_auth` query keys). The
    /// value is read from `ctx.query_params`.
    pub fn mark_query_credential_for_test(ctx: &mut crate::plugins::RequestContext, name: &str) {
        crate::plugins::utils::token_extract::mark_query_credential_metadata(ctx, name);
    }

    /// Exact live in-flight marker count (execution barriers excluded): the
    /// `max_inflight_entries` admission counter.
    pub fn request_deduplication_live_inflight_count_snapshot_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) -> usize {
        plugin.live_inflight_count_snapshot_for_tests()
    }

    /// Whether a constructed `request_deduplication` instance's Redis client
    /// requires the no-eviction retention screen (`None` in local mode).
    pub fn request_deduplication_redis_requires_no_eviction_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) -> Option<bool> {
        plugin.redis_requires_no_eviction_for_tests()
    }

    pub fn request_deduplication_request_identity_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
        ctx: &crate::plugins::RequestContext,
    ) -> Option<(String, String)> {
        plugin.request_identity_for_tests(ctx)
    }

    pub fn request_deduplication_set_request_state_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
        ctx: &mut crate::plugins::RequestContext,
        key: &str,
        fingerprint: &str,
        local_inflight_owner_token: &str,
        redis_lock_token: Option<&str>,
    ) {
        crate::plugins::request_deduplication::set_request_state_for_test(
            plugin,
            ctx,
            key,
            fingerprint,
            local_inflight_owner_token,
            redis_lock_token,
        );
    }

    /// Whether the expiry index of the local cache names exactly the entries
    /// the cache holds, with their current deadlines.
    pub fn request_deduplication_expiry_index_matches_cache_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) -> bool {
        plugin.expiry_index_matches_cache_for_tests()
    }

    /// Takeovers of an expired local entry that reached the accounting lock.
    #[cfg(feature = "test-support")]
    pub fn request_deduplication_takeover_attempts_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) -> usize {
        plugin.takeover_attempts_for_tests()
    }

    /// Local entries expiry cleanup has looked up since construction.
    #[cfg(feature = "test-support")]
    pub fn request_deduplication_cleanup_visits_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) -> usize {
        plugin.cleanup_visits_for_tests()
    }

    /// Run `hook` once in the next cleanup, after it copied its first batch of
    /// expired keys and before it removes them.
    #[cfg(feature = "test-support")]
    pub fn request_deduplication_set_cleanup_hook_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
        hook: Box<dyn FnOnce() + Send>,
    ) {
        plugin.set_cleanup_hook_for_tests(hook);
    }

    /// `(liveness checks, identities still held)` of a fresh local-state registry:
    /// see `shared_state_registry_work_for_test`.
    #[cfg(feature = "test-support")]
    pub fn request_deduplication_registry_work_for_test(policies: usize) -> (usize, usize) {
        crate::plugins::request_deduplication::shared_state_registry_work_for_test(policies)
    }

    pub fn request_deduplication_expire_completed_entries_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) {
        plugin.expire_completed_entries_for_tests();
    }

    pub fn request_deduplication_backdate_pending_publication_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
        age: std::time::Duration,
    ) {
        plugin.backdate_pending_publication_completions_for_tests(age);
    }

    pub fn request_deduplication_expire_inflight_entries_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) {
        plugin.expire_inflight_entries_for_tests();
    }

    pub fn request_deduplication_expire_execution_barriers_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
    ) {
        plugin.expire_execution_barriers_for_tests();
    }

    pub fn request_deduplication_redis_payload_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
        status_code: u16,
        headers: HashMap<String, String>,
        body: &[u8],
        presentation_digest: Option<[u8; 32]>,
    ) -> Option<Vec<u8>> {
        plugin.redis_payload_for_tests(status_code, headers, body, presentation_digest)
    }

    pub fn request_deduplication_replay_stored_response_for_test(
        plugin: &crate::plugins::request_deduplication::RequestDeduplication,
        ctx: &mut crate::plugins::RequestContext,
        status_code: u16,
        headers: HashMap<String, String>,
        body: &[u8],
    ) -> crate::plugins::PluginResult {
        plugin.replay_stored_response_for_tests(ctx, status_code, headers, body)
    }

    // ── plugins/kafka_logging ───────────────────────────────────────────────
    /// Pure producer-configuration / CRL admission boundary. External unit
    /// tests use this so TLS-policy coverage does not require constructing a
    /// librdkafka producer (OpenSSL may be unavailable in CI builds).
    pub fn kafka_logging_validate_producer_admission_for_test(
        config: &serde_json::Value,
        http_client: &crate::plugins::PluginHttpClient,
    ) -> Result<(), String> {
        crate::plugins::kafka_logging::validate_producer_admission(config, http_client)
    }

    /// Deterministic probe: terminal broker failures and immediate librdkafka
    /// rejections must reach the process-cumulative per-plugin loss family.
    ///
    /// Returns `(sink_error_delta, queue_full_delta, delivery_failed,
    /// queue_rejected)`. The two deltas read process-wide counters a concurrent
    /// test can only increase, so assert on them as lower bounds.
    pub fn kafka_logging_probe_terminal_loss_accounting_for_test(
        record_count: usize,
        queue_max_messages: Option<u32>,
    ) -> Result<(u64, u64, u64, u64), String> {
        crate::plugins::kafka_logging::probe_terminal_loss_accounting_for_test(
            record_count,
            queue_max_messages,
        )
    }

    /// The exact SASL credential bytes the constructor would hand librdkafka,
    /// so the verbatim-credential contract can be asserted directly.
    pub fn kafka_logging_parsed_sasl_credentials_for_test(
        config: &serde_json::Value,
        http_client: &crate::plugins::PluginHttpClient,
    ) -> Result<(Option<String>, Option<String>), String> {
        crate::plugins::kafka_logging::parsed_sasl_credentials_for_test(config, http_client)
    }

    pub fn kafka_logging_serialize_http_with_config_for_test(
        config: &serde_json::Value,
        summary: &crate::plugins::TransactionSummary,
    ) -> Result<serde_json::Value, String> {
        crate::plugins::kafka_logging::serialize_http_with_config_for_test(config, summary)
    }

    pub fn kafka_logging_serialize_stream_with_config_for_test(
        config: &serde_json::Value,
        summary: &crate::plugins::StreamTransactionSummary,
    ) -> Result<serde_json::Value, String> {
        crate::plugins::kafka_logging::serialize_stream_with_config_for_test(config, summary)
    }

    /// Deterministic probe: channel reservation must precede serialization so
    /// an oversized summary rejected by a full Ferrum channel never increments
    /// the oversize counter.
    pub async fn kafka_logging_probe_reserve_before_serialize_for_test(
        oversized: &crate::plugins::TransactionSummary,
    ) -> (u64, u64) {
        crate::plugins::kafka_logging::probe_reserve_before_serialize_for_test(oversized).await
    }

    /// Deterministic probe: aggregate byte-budget reservation must precede
    /// serialization so budget denial cannot allocate an attacker-sized entry.
    pub async fn kafka_logging_probe_byte_budget_before_serialize_for_test(
        oversized: &crate::plugins::TransactionSummary,
    ) -> (u64, u64) {
        crate::plugins::kafka_logging::probe_byte_budget_before_serialize_for_test(oversized).await
    }

    /// Deterministic probe: the retained-byte lease must be transferred into
    /// librdkafka's delivery-opaque state, so it is still held while librdkafka
    /// retains its copy of a record it cannot deliver, and released exactly once
    /// when producer destruction purges the queue.
    ///
    /// Returns `(instance_used_after_send, ceiling_used_after_send,
    /// instance_used_after_destroy, ceiling_used_after_destroy)`, or a fixed,
    /// secret-free diagnostic. librdkafka is an unconditional dependency and the
    /// probe's broker is a local unreachable port, so a failure here is a defect
    /// rather than an absent environment capability — callers must assert on it.
    pub fn kafka_logging_probe_downstream_lease_ownership_for_test(
        ceiling: &'static crate::plugins::utils::byte_budget::RetainedByteCeiling,
        record_count: usize,
    ) -> Result<(usize, usize, usize, usize), String> {
        crate::plugins::kafka_logging::probe_downstream_lease_ownership_for_test(
            ceiling,
            record_count,
        )
    }

    // ── plugins/ws_logging ──────────────────────────────────────────────────
    /// Construct WebSocket logging against a test-owned retained-byte ceiling,
    /// covering both record admission and the persistent connection's codec
    /// output charge.
    pub fn ws_logging_with_ceiling_for_test(
        config: &serde_json::Value,
        http_client: crate::plugins::PluginHttpClient,
        ceiling: &'static crate::plugins::utils::byte_budget::RetainedByteCeiling,
    ) -> Result<crate::plugins::ws_logging::WsLogging, String> {
        crate::plugins::ws_logging::WsLogging::new_with_ceiling(config, http_client, ceiling)
    }

    /// Deterministic probe: an immediate librdkafka `QueueFull` waits for
    /// queue space within `budget` instead of dropping the record at once, and
    /// a saturated producer stops waiting until an enqueue succeeds.
    pub async fn kafka_logging_probe_queue_full_backoff_for_test(
        free_queue_after: Option<std::time::Duration>,
        budget: std::time::Duration,
    ) -> Result<crate::plugins::kafka_logging::KafkaQueueFullProbeOutcome, String> {
        crate::plugins::kafka_logging::probe_queue_full_backoff_for_test(free_queue_after, budget)
            .await
    }

    /// Deterministic probe: the production flush-worker configuration hands
    /// librdkafka many records per worker turn. Returns
    /// `(flushes, records_flushed)`.
    pub async fn kafka_logging_probe_worker_batching_for_test(
        records: usize,
    ) -> Result<(usize, usize), String> {
        crate::plugins::kafka_logging::probe_worker_batching_for_test(records).await
    }

    /// The partition key `kafka_logging` derives for an HTTP summary.
    pub fn kafka_logging_http_record_key_for_test(
        config: &serde_json::Value,
        summary: &crate::plugins::TransactionSummary,
    ) -> Result<Option<String>, String> {
        crate::plugins::kafka_logging::http_record_key_for_test(config, summary)
    }

    /// The partition key `kafka_logging` derives for a stream summary.
    pub fn kafka_logging_stream_record_key_for_test(
        config: &serde_json::Value,
        summary: &crate::plugins::StreamTransactionSummary,
    ) -> Result<Option<String>, String> {
        crate::plugins::kafka_logging::stream_record_key_for_test(config, summary)
    }

    // ── plugins/loki_logging ────────────────────────────────────────────────
    /// Construct Loki logging against a test-owned retained-byte ceiling.
    ///
    /// This keeps ownership assertions isolated from concurrently running
    /// observability tests that reserve against the process-global ceiling.
    pub fn loki_logging_with_ceiling_for_test(
        config: &serde_json::Value,
        http_client: crate::plugins::PluginHttpClient,
        ceiling: &'static crate::plugins::utils::byte_budget::RetainedByteCeiling,
    ) -> Result<crate::plugins::loki_logging::LokiLogging, String> {
        crate::plugins::loki_logging::LokiLogging::new_with_ceiling(config, http_client, ceiling)
    }

    /// Deterministic probe: a provisional `max_entry_bytes` reservation must
    /// precede serialization and label construction. When `hold_bytes` fills
    /// the isolated budget/ceiling so the provisional reservation is refused,
    /// neither path may run. On success the lease shrinks to the exact retained
    /// size and releases fully on drop. Returns
    /// `(admitted, serialize_called, labels_called, charged_after_admit,
    /// budget_used_after_admit, ceiling_used_after_admit, budget_used_after_drop,
    /// ceiling_used_after_drop)`.
    #[allow(clippy::type_complexity)]
    pub fn loki_logging_probe_provisional_admission_for_test(
        ceiling: &'static crate::plugins::utils::byte_budget::RetainedByteCeiling,
        buffer_max_bytes: usize,
        max_entry_bytes: usize,
        hold_bytes: Option<usize>,
    ) -> (bool, bool, bool, Option<usize>, usize, usize, usize, usize) {
        let probe = crate::plugins::loki_logging::probe_loki_provisional_admission_for_test(
            ceiling,
            buffer_max_bytes,
            max_entry_bytes,
            hold_bytes,
        );
        (
            probe.admitted,
            probe.serialize_called,
            probe.labels_called,
            probe.charged_after_admit,
            probe.budget_used_after_admit,
            probe.ceiling_used_after_admit,
            probe.budget_used_after_drop,
            probe.ceiling_used_after_drop,
        )
    }

    /// Deterministic probe: a Loki batch's serialized (and optionally gzipped)
    /// wire body must be reserved against the retained-byte ceiling before it is
    /// materialized, stay charged alongside the queued entries, and release on
    /// drop. `distinct_label_sets` is the attacker-controlled grouping
    /// dimension. Returns `(queued_bytes, peak_bytes, after_body_dropped_bytes,
    /// after_release_bytes, refused, rejections, content_encoding,
    /// grouping_bytes)`.
    #[allow(clippy::type_complexity)]
    pub fn loki_logging_probe_batch_materialization_for_test(
        ceiling: &'static crate::plugins::utils::byte_budget::RetainedByteCeiling,
        entry_count: usize,
        line_bytes: usize,
        gzip: bool,
        distinct_label_sets: usize,
    ) -> Option<(
        usize,
        usize,
        usize,
        usize,
        bool,
        u64,
        Option<&'static str>,
        usize,
    )> {
        crate::plugins::loki_logging::probe_loki_batch_materialization_for_test(
            ceiling,
            entry_count,
            line_bytes,
            gzip,
            distinct_label_sets,
        )
        .map(|probe| {
            (
                probe.queued_bytes,
                probe.peak_bytes,
                probe.after_body_dropped_bytes,
                probe.after_release_bytes,
                probe.refused,
                probe.rejections,
                probe.content_encoding,
                probe.grouping_bytes,
            )
        })
    }

    /// Exact Loki wire JSON for `entry_count` entries spread over
    /// `distinct_label_sets` label sets, so grouping semantics, per-stream entry
    /// order, and timestamp monotonicity can be pinned without a live server.
    pub fn loki_logging_probe_payload_json_for_test(
        entry_count: usize,
        distinct_label_sets: usize,
    ) -> Option<String> {
        crate::plugins::loki_logging::probe_loki_payload_json_for_test(
            entry_count,
            distinct_label_sets,
        )
    }

    // ── plugins/otel_tracing ────────────────────────────────────────────────
    /// Deterministic probe: a trace exporter batch's intermediate `Value` tree
    /// and serialized request body must be reserved against the retained-byte
    /// ceiling before they are materialized, and released on every terminal
    /// path. Returns `(queued_bytes, peak_bytes, after_body_dropped_bytes,
    /// after_release_bytes, refused, rejections)`.
    #[allow(clippy::type_complexity)]
    pub fn otel_tracing_probe_batch_materialization_for_test(
        ceiling: &'static crate::plugins::utils::byte_budget::RetainedByteCeiling,
        span_count: usize,
        attribute_bytes: usize,
    ) -> Option<(usize, usize, usize, usize, bool, u64)> {
        crate::plugins::otel_tracing::probe_trace_batch_materialization_for_test(
            ceiling,
            span_count,
            attribute_bytes,
        )
        .map(|probe| {
            (
                probe.queued_bytes,
                probe.peak_bytes,
                probe.after_body_dropped_bytes,
                probe.after_release_bytes,
                probe.refused,
                probe.rejections,
            )
        })
    }

    /// Whether the trace exporter retries `status` for the named payload kind
    /// (`"otlp"`, `"zipkin"`, `"datadog"`). `None` for an unknown kind.
    pub fn otel_tracing_status_is_retryable_for_test(provider: &str, status: u16) -> Option<bool> {
        crate::plugins::otel_tracing::trace_status_is_retryable_for_test(provider, status)
    }

    /// Parse a collector `Retry-After` value against a fixed clock, in
    /// milliseconds. `None` when the value is absent or unparseable.
    pub fn otel_tracing_parse_retry_after_for_test(value: &str, now_unix_secs: u64) -> Option<u64> {
        crate::plugins::otel_tracing::parse_retry_after_for_test(value, now_unix_secs)
    }

    /// The exporter's delay in milliseconds before the retry following
    /// `attempt` (`1` = the first retry), for fixed jitter entropy.
    pub fn otel_tracing_retry_delay_ms_for_test(
        base_ms: u64,
        attempt: u32,
        retry_after_ms: Option<u64>,
        entropy: u64,
    ) -> u64 {
        crate::plugins::otel_tracing::trace_retry_delay_ms_for_test(
            base_ms,
            attempt,
            retry_after_ms,
            entropy,
        )
    }

    // ── plugins/soap_ws_security ────────────────────────────────────────────
    pub fn soap_count_wsu_id_occurrences_for_test(xml: &str, id: &str) -> Result<usize, String> {
        crate::plugins::soap_ws_security::count_wsu_id_occurrences(xml, id)
    }

    pub fn soap_exclusive_canonicalize_with_budget_for_test(
        xml: &str,
        local_name: &str,
        budget_bytes: usize,
    ) -> (Result<String, String>, usize) {
        crate::plugins::soap_ws_security::exclusive_canonicalize_with_budget_for_test(
            xml,
            local_name,
            budget_bytes,
        )
    }

    pub fn soap_canonicalization_source_len_for_test(xml: &str, local_name: &str) -> Option<usize> {
        crate::plugins::soap_ws_security::canonicalization_source_len_for_test(xml, local_name)
    }

    pub fn soap_exclusive_canonicalize_element_for_test(
        xml: &str,
        local_name: &str,
        prefix_list: &str,
    ) -> Result<String, String> {
        crate::plugins::soap_ws_security::exclusive_canonicalize_element_for_test(
            xml,
            local_name,
            prefix_list,
        )
    }

    pub fn soap_decode_xml_body_for_test(
        bytes: &[u8],
        content_type: &str,
    ) -> Result<String, String> {
        crate::plugins::soap_ws_security::decode_soap_xml_body_for_test(bytes, content_type)
    }

    /// Frame an MTOM/XOP `multipart/related` package with the strict MIME
    /// parser and return the selected root part as `(body, content_type)`, or
    /// the fail-closed decode class.
    pub fn soap_extract_mtom_root_part_for_test(
        bytes: &[u8],
        boundary: &str,
        start: Option<&str>,
    ) -> Result<(Vec<u8>, String), &'static str> {
        crate::plugins::soap_ws_security::extract_mtom_root_part_for_test(bytes, boundary, start)
    }

    /// Media-type classification for a built plugin, as a stable string:
    /// `"xml"` / `"xop"` / `"mtom"` for a governed representation,
    /// `"pass_through"`, or `"reject:<status>:<class>"`.
    pub fn soap_classify_request_for_test(
        config: &serde_json::Value,
        content_type: Option<&str>,
    ) -> Result<String, String> {
        let plugin = crate::plugins::soap_ws_security::SoapWsSecurity::new(config)?;
        Ok(plugin.classify_request_for_tests(content_type))
    }

    /// Exact replay-state observation for deterministic external tests.
    ///
    /// `retained_key_bytes` counts each nonce string once. `shared_key_entries`
    /// counts age-index entries whose `Arc<str>` points at the exact allocation
    /// used by the lookup map, so tests can pin the no-duplicate-key contract.
    pub struct SoapNonceReplaySnapshotForTest {
        pub entry_count: usize,
        pub age_index_entry_count: usize,
        pub retained_key_bytes: usize,
        pub recomputed_key_bytes: usize,
        pub shared_key_entries: usize,
        pub last_expired_removals: usize,
        pub max_maintenance_entries: usize,
        /// The fixed claim-retention horizon in seconds that entries are
        /// expired against. Not configurable and not per-generation: it is the
        /// widest acceptance window the schema admits, so no later reload can
        /// outlive a claim.
        pub retention_seconds: u64,
    }

    /// Controllable-time harness for the PasswordDigest nonce replay state.
    ///
    /// The production plugin remains the implementation under test; this seam
    /// only supplies explicit `Instant` values and atomic observations.
    pub struct SoapNonceReplayHarness {
        plugin: crate::plugins::soap_ws_security::SoapWsSecurity,
        epoch: std::time::Instant,
    }

    impl SoapNonceReplayHarness {
        pub fn new(config: &serde_json::Value) -> Result<Self, String> {
            Ok(Self {
                plugin: crate::plugins::soap_ws_security::SoapWsSecurity::new(config)?,
                epoch: std::time::Instant::now(),
            })
        }

        /// A harness bound to a registered process replay scope, sharing an
        /// explicit epoch so two generations of the same scope can be driven
        /// against one deterministic timeline.
        pub fn with_scope(
            config: &serde_json::Value,
            plugin_config_id: &str,
            epoch: std::time::Instant,
        ) -> Result<Self, String> {
            use crate::plugins::soap_ws_security::SoapWsSecurity;
            let plugin = SoapWsSecurity::new_with_http_client_and_config_id(
                config,
                crate::plugins::PluginHttpClient::default(),
                Some(plugin_config_id),
            )?;
            Ok(Self { plugin, epoch })
        }

        pub fn claim(&self, nonce: &str) -> Result<(), String> {
            self.plugin.check_nonce_replay(nonce)
        }

        pub fn claim_for_principal(&self, nonce: &str, principal: &str) -> Result<(), String> {
            self.plugin
                .check_nonce_replay_for_principal_for_tests(nonce, principal)
        }

        pub fn claim_at(&self, nonce: &str, elapsed: std::time::Duration) -> Result<(), String> {
            let now = self
                .epoch
                .checked_add(elapsed)
                .ok_or_else(|| "soap nonce test clock overflow".to_string())?;
            self.plugin.check_nonce_replay_at_for_tests(nonce, now)
        }

        pub fn claim_for_principal_at(
            &self,
            nonce: &str,
            principal: &str,
            elapsed: std::time::Duration,
        ) -> Result<(), String> {
            let now = self
                .epoch
                .checked_add(elapsed)
                .ok_or_else(|| "soap nonce test clock overflow".to_string())?;
            self.plugin
                .check_nonce_replay_for_principal_at_for_tests(nonce, principal, now)
        }

        /// Retained claims charged to `principal`, expired ones included until
        /// maintenance reclaims them.
        pub fn principal_entries(&self, principal: &str) -> Result<usize, String> {
            self.plugin.nonce_principal_entries_for_tests(principal)
        }

        /// Exhaust the age-key sequence so the next claim cannot allocate one.
        pub fn exhaust_age_sequence(&self) -> Result<(), String> {
            self.plugin.exhaust_nonce_age_sequence_for_tests()
        }

        pub fn snapshot(&self) -> Result<SoapNonceReplaySnapshotForTest, String> {
            let snapshot = self.plugin.nonce_replay_observation_for_tests()?;
            Ok(SoapNonceReplaySnapshotForTest {
                entry_count: snapshot.entry_count,
                age_index_entry_count: snapshot.age_index_entry_count,
                retained_key_bytes: snapshot.retained_key_bytes,
                recomputed_key_bytes: snapshot.recomputed_key_bytes,
                shared_key_entries: snapshot.shared_key_entries,
                last_expired_removals: snapshot.last_expired_removals,
                max_maintenance_entries: snapshot.max_maintenance_entries,
                retention_seconds: snapshot.retention_seconds,
            })
        }
    }

    /// The UsernameToken `Created` admission decision at an explicit instant.
    /// The outer `Result` is construction, the inner one is the decision.
    pub fn soap_username_token_created_outcome_for_test(
        config: &serde_json::Value,
        security_block: &str,
        created: &str,
        now: crate::time_compat::UtcTimestamp,
    ) -> Result<Result<(), String>, String> {
        let plugin = crate::plugins::soap_ws_security::SoapWsSecurity::new(config)?;
        Ok(plugin.username_token_created_outcome_for_tests(security_block, created, now))
    }

    /// The TTL a `replay_scope: shared` claim writes with its atomic
    /// `SET NX EX`, observed without a live Redis server.
    pub fn soap_shared_claim_retention_seconds_for_test(
        config: &serde_json::Value,
    ) -> Result<u64, String> {
        crate::plugins::soap_ws_security::SoapWsSecurity::new(config)?
            .shared_claim_retention_seconds_for_tests()
    }

    /// Whether a constructed `soap_ws_security` instance's shared replay client
    /// demands the no-eviction retention screen (`None` in process scope).
    pub fn soap_shared_replay_requires_no_eviction_for_test(
        config: &serde_json::Value,
    ) -> Result<Option<bool>, String> {
        Ok(
            crate::plugins::soap_ws_security::SoapWsSecurity::new(config)?
                .shared_replay_requires_no_eviction_for_tests(),
        )
    }

    /// One SAML assertion single-use claim against `plugin`'s configured replay
    /// backend (process or shared), without minting a signed assertion.
    pub async fn soap_claim_saml_assertion_for_test(
        plugin: &crate::plugins::soap_ws_security::SoapWsSecurity,
        issuer: &str,
        assertion_id: &str,
    ) -> Result<(), String> {
        plugin
            .claim_saml_assertion_for_tests(issuer, assertion_id)
            .await
    }

    /// One-shot proof that map/index drift cannot be recovered as a fresh
    /// admission. The inconsistent plugin never escapes this helper.
    pub fn soap_nonce_inconsistent_state_outcome_for_test(
        config: &serde_json::Value,
    ) -> Result<String, String> {
        let plugin = crate::plugins::soap_ws_security::SoapWsSecurity::new(config)?;
        plugin.check_nonce_replay("nonce-consistency-seed")?;
        plugin.corrupt_nonce_age_index_for_tests()?;
        match plugin.check_nonce_replay("nonce-consistency-probe") {
            Ok(()) => Err("soap nonce inconsistent state admitted a probe".to_string()),
            Err(error) => Ok(error),
        }
    }

    pub const MAX_NONCE_REPLAY_SCOPES_FOR_TESTS: usize =
        crate::plugins::soap_ws_security::MAX_NONCE_REPLAY_SCOPES_FOR_TESTS;
    pub const NONCE_CLAIM_RETENTION_SECONDS_FOR_TESTS: u64 =
        crate::plugins::soap_ws_security::NONCE_CLAIM_RETENTION_SECONDS_FOR_TESTS;

    pub fn soap_nonce_replay_registry_contains_for_test(scope_key: &str) -> Result<bool, String> {
        crate::plugins::soap_ws_security::nonce_replay_registry_contains_for_tests(scope_key)
    }

    /// Process-global registry key for `plugin_config_id` under the default
    /// namespace used by `PluginHttpClient::default()`.
    pub fn soap_nonce_replay_scope_key_for_test(plugin_config_id: &str) -> String {
        format!(
            "{}|{plugin_config_id}",
            crate::config::types::DEFAULT_NAMESPACE
        )
    }

    /// Forcibly remove a process replay scope from the shared registry.
    ///
    /// External-test isolation only: production prune never removes poisoned or
    /// structurally inconsistent state. After a unit test has proved that
    /// fail-closed contract, call this (or drop a
    /// [`SoapNonceReplayScopeLease`]) so the slot cannot starve parallel
    /// siblings against the process-global 1024-scope cap.
    pub fn soap_remove_nonce_replay_scope_for_test(scope_key: &str) -> Result<bool, String> {
        crate::plugins::soap_ws_security::remove_nonce_replay_scope_for_tests(scope_key)
    }

    /// RAII lease that force-removes tracked process replay scopes on drop.
    ///
    /// Use around tests that deliberately leave non-reclaimable (poisoned /
    /// inconsistent / live-claim) registry entries, or that temporarily fill
    /// the shared registry toward [`MAX_NONCE_REPLAY_SCOPES_FOR_TESTS`].
    pub struct SoapNonceReplayScopeLease {
        scope_keys: Vec<String>,
    }

    impl SoapNonceReplayScopeLease {
        pub fn empty() -> Self {
            Self {
                scope_keys: Vec::new(),
            }
        }

        pub fn for_plugin_config_ids(plugin_config_ids: &[&str]) -> Self {
            let mut lease = Self::empty();
            for plugin_config_id in plugin_config_ids {
                lease.track_plugin_config_id(plugin_config_id);
            }
            lease
        }

        pub fn track_plugin_config_id(&mut self, plugin_config_id: &str) {
            let key = soap_nonce_replay_scope_key_for_test(plugin_config_id);
            if !self.scope_keys.iter().any(|existing| existing == &key) {
                self.scope_keys.push(key);
            }
        }
    }

    impl Drop for SoapNonceReplayScopeLease {
        fn drop(&mut self) {
            for scope_key in self.scope_keys.drain(..) {
                let _ = soap_remove_nonce_replay_scope_for_test(&scope_key);
            }
        }
    }

    /// Build a scoped process-replay plugin and poison its registry mutex.
    pub fn soap_poison_process_replay_scope_for_test(
        config: &serde_json::Value,
        plugin_config_id: &str,
    ) -> Result<(), String> {
        let plugin =
            crate::plugins::soap_ws_security::SoapWsSecurity::new_with_http_client_and_config_id(
                config,
                crate::plugins::PluginHttpClient::default(),
                Some(plugin_config_id),
            )?;
        plugin.poison_nonce_replay_state_for_tests()?;
        // Drop the plugin so the registry is the sole strong owner; prune must
        // still refuse to replace poisoned state.
        drop(plugin);
        Ok(())
    }

    /// Build a scoped process-replay plugin, seed one claim, then corrupt the
    /// age index and drop the holder so the registry is the sole owner.
    pub fn soap_retire_inconsistent_process_replay_scope_for_test(
        config: &serde_json::Value,
        plugin_config_id: &str,
    ) -> Result<(), String> {
        let plugin =
            crate::plugins::soap_ws_security::SoapWsSecurity::new_with_http_client_and_config_id(
                config,
                crate::plugins::PluginHttpClient::default(),
                Some(plugin_config_id),
            )?;
        plugin.check_nonce_replay("inconsistent-retired-seed")?;
        plugin.corrupt_nonce_age_index_for_tests()?;
        drop(plugin);
        Ok(())
    }

    /// Retire a replay scope whose cache and age index retain equal cardinality
    /// but no longer describe the same claim.
    pub fn soap_retire_same_cardinality_drift_scope_for_test(
        config: &serde_json::Value,
        plugin_config_id: &str,
    ) -> Result<(), String> {
        let plugin =
            crate::plugins::soap_ws_security::SoapWsSecurity::new_with_http_client_and_config_id(
                config,
                crate::plugins::PluginHttpClient::default(),
                Some(plugin_config_id),
            )?;
        plugin.check_nonce_replay("same-cardinality-retired-seed")?;
        plugin.corrupt_nonce_age_index_value_for_tests()?;
        drop(plugin);
        Ok(())
    }

    /// Schema type-cache stats for an openapi_validator instance: `(cached nodes,
    /// request-time fallback computes)`. Cached nodes are filled once per
    /// registered schema during ConversionPlan compile (#3024).
    pub fn openapi_validator_schema_type_cache_stats_for_test(
        plugin: &crate::plugins::openapi_validator::OpenapiValidator,
    ) -> (usize, usize) {
        plugin.schema_type_cache_stats_for_test()
    }

    // ── plugins/trigger ──────────────────────────────────────────────────────
    /// Project a stream connection's memoized execution-trigger decisions onto
    /// a disconnect summary, exactly as every production TCP/UDP/DTLS
    /// disconnect path does.
    ///
    /// The carrier is deliberately not constructible with real content outside
    /// this crate — that is what stops a plugin forging another instance's
    /// admission decision — so external tests reach the production projection
    /// through here rather than through a new runtime API.
    pub fn attach_stream_trigger_decisions_for_test(
        summary: &mut crate::plugins::StreamTransactionSummary,
        ctx: &crate::plugins::StreamConnectionContext,
    ) {
        summary.plugin_trigger_decisions = ctx.plugin_trigger_decisions();
    }

    /// Project a request's memoized execution-trigger decisions onto a terminal
    /// transaction summary, exactly as `plugins::log_with_mirror` does for every
    /// production HTTP-family terminal path.
    ///
    /// Same rationale as the stream variant: the carrier is not constructible
    /// with real content outside this crate, so external tests reach the
    /// production projection through here.
    pub fn attach_transaction_trigger_decisions_for_test(
        summary: &mut crate::plugins::TransactionSummary,
        ctx: &crate::plugins::RequestContext,
    ) {
        summary.plugin_trigger_decisions = ctx.plugin_trigger_decisions();
    }

    /// Bind a UDP/DTLS flow's datagram-hook list to the decisions an
    /// `on_stream_connect` chain memoized, exactly as first-datagram admission
    /// does on both the plain-UDP and DTLS paths.
    pub fn admitted_datagram_plugins_for_test(
        datagram_plugins: &Arc<[Arc<dyn crate::plugins::Plugin>]>,
        ctx: &crate::plugins::StreamConnectionContext,
    ) -> Arc<[Arc<dyn crate::plugins::Plugin>]> {
        let decisions = ctx.plugin_trigger_decisions();
        crate::plugins::admitted_datagram_plugins(datagram_plugins, &decisions)
    }

    /// Snapshot the unlabeled trigger-carrier counters.
    pub fn plugin_trigger_carrier_counters_for_test()
    -> crate::plugins::trigger::PluginTriggerCarrierCounters {
        crate::plugins::trigger::carrier_counters()
    }

    // ── proxy/tcp_proxy ──────────────────────────────────────────────────────
    pub fn classify_stream_error(error: &anyhow::Error) -> crate::retry::ErrorClass {
        crate::proxy::tcp_proxy::classify_stream_error(error)
    }

    /// The pre-copy (setup-phase) stream classifier the TCP accept loop uses
    /// for DNS / dial / handshake / plugin-reject failures (issue #4536).
    pub fn classify_stream_setup_error(error: &anyhow::Error) -> crate::retry::ErrorClass {
        crate::proxy::tcp_proxy::classify_stream_setup_error(error)
    }

    /// Production typed emit for an opaque-TLS SNI peek refusal (issue #4407).
    pub fn sni_admission_refused_error_for_test(
        port: u16,
        reason: crate::proxy::sni::SniRefusal,
    ) -> anyhow::Error {
        crate::proxy::tcp_proxy::sni_admission_refused_error(port, reason)
    }

    /// Production typed emit for unmatched SNI with no catch-all (issue #4407).
    pub fn no_matching_sni_route_error_for_test(port: u16) -> anyhow::Error {
        crate::proxy::tcp_proxy::no_matching_sni_route_error(port)
    }

    /// Production typed emits for the two L4 `stream_match` refusals and the
    /// failed inspected-prefix forward (issue #7185).
    pub fn no_matching_l4_route_error_for_test(port: u16) -> anyhow::Error {
        crate::proxy::tcp_proxy::no_matching_l4_route_error(port)
    }

    pub fn l4_stream_match_denied_error_for_test(
        proxy_namespace: &str,
        proxy_id: &str,
        port: u16,
    ) -> anyhow::Error {
        crate::proxy::tcp_proxy::l4_stream_match_denied_error(proxy_namespace, proxy_id, port)
    }

    pub fn backend_first_bytes_forward_error_for_test(error: std::io::Error) -> anyhow::Error {
        crate::proxy::tcp_proxy::backend_first_bytes_forward_error(error)
    }

    pub fn pre_copy_disconnect_cause_for_test(
        error: &anyhow::Error,
        class: &crate::retry::ErrorClass,
    ) -> crate::plugins::DisconnectCause {
        crate::proxy::tcp_proxy::pre_copy_disconnect_cause(error, class)
    }

    pub fn pre_copy_disconnect_direction_for_test(
        error: &anyhow::Error,
        class: &crate::retry::ErrorClass,
    ) -> crate::plugins::Direction {
        crate::proxy::tcp_proxy::pre_copy_disconnect_direction(error, class)
    }

    pub fn apply_circuit_breaker_outcome_for_test(
        cb: &crate::circuit_breaker::CircuitBreaker,
        response_status: u16,
        connection_error: bool,
        error_class: Option<crate::retry::ErrorClass>,
        ticket: crate::circuit_breaker::ProbeTicket,
    ) {
        crate::proxy::backend_dispatch::apply_circuit_breaker_outcome(
            cb,
            response_status,
            connection_error,
            error_class,
            ticket,
        )
    }

    /// Settle `cb` the way every dispatcher settles a failed attempt that a
    /// retry supersedes or that produced no response head.
    pub fn settle_circuit_breaker_attempt_failure_for_test(
        cb: &crate::circuit_breaker::CircuitBreaker,
        response_status: u16,
        connection_error: bool,
        error_class: Option<crate::retry::ErrorClass>,
        ticket: crate::circuit_breaker::ProbeTicket,
    ) {
        crate::proxy::backend_dispatch::settle_circuit_breaker_attempt_failure(
            cb,
            response_status,
            connection_error,
            error_class,
            ticket,
        )
    }

    /// Whose failure a plain HTTP/1.1 request that ended with `error` is.
    /// `dial_started` is when its connection was dialled on a transport that
    /// records the HTTP/1.1 answers it sees (the direct pool, HBONE), and `None`
    /// for reqwest.
    pub fn attribute_http1_dispatch_failure_for_test(
        registry: &crate::proxy::backend_capabilities::BackendCapabilityRegistry,
        proxy: &crate::config::types::Proxy,
        target: Option<&crate::config::types::UpstreamTarget>,
        dial_started: Option<std::time::Instant>,
        error: &(dyn std::error::Error + 'static),
        transport_class: crate::retry::ErrorClass,
    ) -> crate::retry::ErrorClass {
        use crate::proxy::backend_dispatch::Http1Exchange;
        crate::proxy::backend_dispatch::attribute_http1_dispatch_failure(
            registry,
            proxy,
            target,
            if dial_started.is_some() {
                Http1Exchange::Request
            } else {
                Http1Exchange::Unrecorded
            },
            dial_started,
            error,
            transport_class,
        )
    }

    /// Whose failure a WebSocket upgrade that ended with `error` is.
    pub fn attribute_websocket_dial_failure_for_test(
        registry: &crate::proxy::backend_capabilities::BackendCapabilityRegistry,
        proxy: &crate::config::types::Proxy,
        target: Option<&crate::config::types::UpstreamTarget>,
        dial_started: std::time::Instant,
        error: &(dyn std::error::Error + 'static),
        transport_class: crate::retry::ErrorClass,
    ) -> crate::retry::ErrorClass {
        crate::proxy::backend_dispatch::attribute_websocket_dial_failure(
            registry,
            proxy,
            target,
            dial_started,
            error,
            transport_class,
        )
    }

    /// The response every reqwest HTTP/1.1 dispatch failure is reported with.
    pub fn http1_dispatch_error_response_for_test(
        transport_class: crate::retry::ErrorClass,
        error_class: crate::retry::ErrorClass,
    ) -> crate::retry::BackendResponse {
        crate::proxy::http1_dispatch_error_response(transport_class, error_class, None)
    }

    /// Drive the shared ordinary-completion recorder
    /// (`record_backend_outcome_no_conn_end`) for an attempt admitted under
    /// `proxy` — the request's captured snapshot, whose breaker config may be
    /// older than the live one — and owned by `cb_probe` (issue #6799). No
    /// balancer or upstream target is attributed, so only the circuit-breaker
    /// arm runs.
    pub fn record_backend_completion_for_test(
        state: &crate::proxy::ProxyState,
        proxy: &crate::config::types::Proxy,
        final_cb_target_key: Option<&str>,
        response_status: u16,
        connection_error: bool,
        error_class: Option<crate::retry::ErrorClass>,
        cb_probe: &crate::proxy::HalfOpenProbeGuard,
    ) {
        let epoch = state.request_epoch.load();
        crate::proxy::backend_dispatch::record_backend_outcome_no_conn_end(
            state,
            proxy,
            &epoch.load_balancer,
            None,
            None,
            final_cb_target_key,
            response_status,
            connection_error,
            error_class,
            cb_probe.settle(),
            false,
            std::time::Duration::ZERO,
        );
    }

    /// Drive the production synchronous record for a deferred streaming
    /// outcome whose body an `after_proxy` reject replaced (H1/H2
    /// `StreamingH2`/`StreamingH3` and buffered-request native gRPC), for an
    /// attempt owned by `cb_probe` and admitted at `admission_open_epoch`.
    pub fn record_replaced_streaming_outcome_for_test(
        state: &crate::proxy::ProxyState,
        proxy: &crate::config::types::Proxy,
        final_cb_target_key: Option<&str>,
        response_status: u16,
        cb_probe: &crate::proxy::HalfOpenProbeGuard,
        skip_circuit_breaker_record: bool,
        admission_open_epoch: u64,
    ) {
        let epoch = state.request_epoch.load();
        crate::proxy::backend_dispatch::record_replaced_streaming_outcome(
            state,
            proxy,
            &epoch.load_balancer,
            None,
            None,
            final_cb_target_key,
            response_status,
            false,
            None,
            cb_probe,
            skip_circuit_breaker_record,
            admission_open_epoch,
            std::time::Duration::ZERO,
        );
    }

    /// Drive the production retry-attempt circuit-breaker admission every
    /// HTTP/3 native and cross-protocol retry loop runs before dialing the next
    /// (possibly rotated, possibly not yet cached) target (issue #6799).
    pub fn admit_retry_attempt_for_test(
        state: &crate::proxy::ProxyState,
        proxy: &crate::config::types::Proxy,
        target_key: Option<&str>,
        cb_probe: &crate::proxy::HalfOpenProbeGuard,
    ) -> bool {
        crate::proxy::admit_retry_attempt(state, proxy, target_key, cb_probe)
    }

    /// Drive the production UDP setup-failure ownership + emit path.
    ///
    /// This is the same `UdpSetupProgress` value `spawn_new_session_datagram`
    /// threads through `process_new_session_datagram` / `create_session`: it
    /// records publication at the session-map insert and carries the exact
    /// epoch the attempt was admitted under. Tests drive it rather than
    /// reproducing the summary construction, so the ownership rule and the
    /// generation/trigger binding under test are the production ones.
    pub struct UdpSetupProgressForTest(crate::proxy::udp_proxy::UdpSetupProgress);

    impl Default for UdpSetupProgressForTest {
        fn default() -> Self {
            Self::new()
        }
    }

    impl UdpSetupProgressForTest {
        pub fn new() -> Self {
            Self(crate::proxy::udp_proxy::UdpSetupProgress::default())
        }

        /// Mirror the route resolution of `process_new_session_datagram`.
        pub fn record_proxy(&mut self, namespace: &str, proxy_id: &str) {
            self.0.record_proxy(namespace, proxy_id);
        }

        /// Mirror `admit_plain_udp_stream`'s single snapshot point: the
        /// admitted plugin slice plus everything the `on_stream_connect` chain
        /// memoized on the context.
        pub fn record_stream_admission(
            &mut self,
            plugins: Vec<Arc<dyn Plugin>>,
            proxy: &crate::config::types::Proxy,
            ctx: &crate::plugins::StreamConnectionContext,
        ) {
            self.0.record_stream_admission(
                Arc::new(plugins),
                proxy.name.as_deref(),
                proxy.effective_scheme(),
                format!("{}:{}", proxy.backend_host, proxy.backend_port),
                ctx,
            );
        }

        /// Mirror the load-balancer / mesh target selection in `create_session`.
        pub fn record_backend_selection(&mut self, host: &str, port: u16) {
            self.0.record_backend_selection(host, port);
        }

        /// Mirror the post-connect resolved-address record in `create_session`.
        pub fn record_backend_resolved_ip(&mut self, ip: std::net::IpAddr) {
            self.0.record_backend_resolved_ip(ip);
        }

        /// Mirror the `sessions.insert` publication boundary.
        pub fn mark_published(&mut self) {
            self.0.mark_published();
        }

        pub fn owns_setup_failure(&self) -> bool {
            self.0.owns_setup_failure()
        }

        /// Run the exact tail of `spawn_new_session_datagram`. Returns whether
        /// a setup-failure summary was emitted.
        pub async fn emit_setup_failure_if_owner(
            &self,
            namespace: &str,
            proxy_id: &str,
            client_ip: &str,
            listen_port: u16,
            error: &anyhow::Error,
        ) -> bool {
            let failure = crate::proxy::udp_proxy::UdpSetupFailureContext {
                namespace,
                proxy_id,
                client_ip,
                listen_port,
                connected_wall_at: crate::time_compat::UtcTimestamp::now(),
                duration_ms: 0.0,
                error,
            };
            self.0.emit_setup_failure_if_owner(failure).await
        }
    }

    /// Drive the production frontend-DTLS plugin-rejection summary path: the
    /// same attribution snapshot and emission the DTLS accept handler runs
    /// when its `on_stream_connect` chain rejects. Returns whether a summary
    /// was emitted.
    pub async fn emit_dtls_plugin_rejection_summary_for_test(
        plugins: Vec<Arc<dyn Plugin>>,
        proxy: &crate::config::types::Proxy,
        ctx: &crate::plugins::StreamConnectionContext,
        client_ip: &str,
        listen_port: u16,
    ) -> bool {
        let progress = crate::proxy::udp_proxy::dtls_plugin_rejection_progress(
            Arc::new(plugins),
            proxy.name.as_deref(),
            proxy.effective_scheme(),
            format!("{}:{}", proxy.backend_host, proxy.backend_port),
            ctx,
        );
        crate::proxy::udp_proxy::emit_dtls_plugin_rejection_summary(
            progress,
            crate::proxy::udp_proxy::DtlsPluginRejection {
                namespace: &proxy.namespace,
                proxy_id: &proxy.id,
                client_ip,
                listen_port,
                connected_wall_at: crate::time_compat::UtcTimestamp::now(),
                duration_ms: 0.0,
            },
        )
        .await
    }

    /// The production wrapper that decides whether a stream-setup DNS resolve
    /// failure becomes a typed `StreamSetupKind::DnsLookup` or stays an
    /// untyped gateway-side egress-policy denial.
    pub fn stream_dns_setup_error_for_test(host: &str, source: anyhow::Error) -> anyhow::Error {
        crate::proxy::stream_error::stream_dns_setup_error(host, source)
    }

    pub fn tcp_listener_proxy_for_test(
        config: &crate::config::types::GatewayConfig,
        proxy_namespace: &str,
        proxy_id: &str,
    ) -> Option<crate::config::types::Proxy> {
        crate::proxy::tcp_proxy::find_listener_proxy(config, proxy_namespace, proxy_id).cloned()
    }

    /// The TCP accept loop's disconnect-summary clock fields
    /// (`tcp_proxy::stream_disconnect_clocks`) as `(duration_ms,
    /// timestamp_connected, timestamp_disconnected)`. Used by the issue #2624
    /// parity regression tests (WebSocket/UDP/DTLS must match this split).
    pub fn tcp_stream_disconnect_clocks_for_test(
        connected_mono: std::time::Instant,
        connected_wall_at: crate::time_compat::UtcTimestamp,
        disconnected_wall_at: crate::time_compat::UtcTimestamp,
    ) -> (f64, String, String) {
        let clocks = crate::proxy::tcp_proxy::stream_disconnect_clocks(
            connected_mono,
            connected_wall_at,
            disconnected_wall_at,
        );
        (
            clocks.duration_ms,
            clocks.timestamp_connected,
            clocks.timestamp_disconnected,
        )
    }

    /// Resolve the DestinationRule `connectionPool.tcp.maxConnections` cap a
    /// backend dial to `dispatch_port` would enforce. Exposes the
    /// `pub(crate)` hot-path helper the WebSocket dispatch path reads so
    /// integration tests can assert the DR → `dispatch_port_overrides`
    /// projection that feeds `ProxyState.backend_conn_limit`.
    pub fn resolve_backend_max_connections(
        proxy: &crate::config::types::Proxy,
        dispatch_port: u16,
    ) -> Option<u32> {
        crate::proxy::resolve_backend_max_connections(proxy, dispatch_port)
    }

    /// Project the DestinationRule port-level policy (connect timeout, backend
    /// TLS, pool knobs) of `upstream_target` onto `proxy`, exactly as the H1/H2
    /// and H3 WebSocket dial loops do before each backend attempt (issue #2416).
    ///
    /// Returns a `Cow` so tests can also assert the zero-alloc contract: the
    /// borrowed variant means no per-target override applied and the dial sees
    /// the base proxy byte-for-byte.
    pub fn resolve_backend_connection_proxy_for_target<'a>(
        proxy: &'a crate::config::types::Proxy,
        upstream_target: Option<&crate::config::types::UpstreamTarget>,
    ) -> std::borrow::Cow<'a, crate::config::types::Proxy> {
        crate::proxy::resolve_backend_connection_proxy_for_target(proxy, upstream_target)
    }

    /// Whether a WebSocket backend dial configured from `proxy` must fail closed
    /// because the resolved backend TLS carries an SNI override the WebSocket
    /// transport cannot apply (issue #2416). Exposes the exact predicate
    /// `connect_websocket_backend` gates its pre-dial refusal on.
    pub fn websocket_backend_tls_sni_unsupported(proxy: &crate::config::types::Proxy) -> bool {
        crate::proxy::websocket_backend_tls_sni_unsupported(proxy)
    }

    /// Drive the Unix backend pool's HTTP/1.1 check-in with a hook that runs
    /// BETWEEN the two halves of its withdrawal fence (issue #3731).
    ///
    /// `between_fence_reads` runs after the pre-insert generation read and
    /// before the insert, which is the one interleaving that defeats a
    /// single-shot fence: a check-in that observed a live generation, then a
    /// publication that bumps the generation and completes its retirement pass,
    /// then the insert. Production `checkin_h1` is this same function with an
    /// empty closure, so a test through here exercises the production path
    /// rather than a parallel one.
    #[cfg(unix)]
    pub fn checkin_unix_h1_with_publication_between(
        pool: &crate::proxy::unix_backend_pool::UnixBackendConnectionPool,
        checkout: crate::proxy::unix_backend_pool::UnixH1Checkout,
        between_fence_reads: impl FnOnce(),
    ) {
        pool.checkin_h1_fenced(checkout, between_fence_reads, || {});
    }

    /// Drive the same production check-in with a hook that runs AFTER the
    /// insert and after its shard guard is released, but BEFORE the fence's
    /// post-insert cleanup (issue #3764).
    ///
    /// That is the visibility window a two-read fence cannot close on its own:
    /// the entry is in the idle map, still stamped with the superseded
    /// generation, and a concurrent checkout could otherwise pop it and adopt
    /// it under the caller's own generation.
    #[cfg(unix)]
    pub fn checkin_unix_h1_with_checkout_after_insert(
        pool: &crate::proxy::unix_backend_pool::UnixBackendConnectionPool,
        checkout: crate::proxy::unix_backend_pool::UnixH1Checkout,
        between_fence_reads: impl FnOnce(),
        after_insert: impl FnOnce(),
    ) {
        pool.checkin_h1_fenced(checkout, between_fence_reads, after_insert);
    }

    /// Drive the production h2c checkout with hooks around the point where the
    /// shared carrier enters the map: `before_publish` runs after the live-set
    /// read and before the insert (the h2c twin of `checkin_h1_fenced`'s
    /// `between_fence_reads`, so a publication can land in the one window that
    /// still lets a superseded carrier reach the shared map), and
    /// `after_publish` observes the resulting window in which that carrier is
    /// visible but must not be handed out — the h2c half of the H1 fence
    /// regression (issue #3764).
    #[cfg(unix)]
    pub async fn checkout_unix_h2c_with_publication_hooks(
        pool: &crate::proxy::unix_backend_pool::UnixBackendConnectionPool,
        proxy: &crate::config::types::Proxy,
        socket_path: &str,
        connect_timeout_ms: u64,
        allowed_roots: &[String],
        allowed_uids: &[u32],
        publish_seams: (impl FnOnce(), impl FnOnce()),
    ) -> Result<
        crate::proxy::mesh_mtls_pool::MeshMtlsSender,
        crate::proxy::unix_backend::UnixBackendError,
    > {
        pool.checkout_h2c_fenced(
            proxy,
            socket_path,
            connect_timeout_ms,
            allowed_roots,
            allowed_uids,
            publish_seams,
        )
        .await
    }

    /// Drive the production direct HTTP/1.1 checkout with a hook run AFTER it
    /// has sampled the lane map's drain epoch and read the SVID generation its
    /// lane key carries, and BEFORE it looks its lane up.
    ///
    /// That is the one interleaving the lane map's drain fence exists for: a
    /// checkout that read a generation, or found no lane, just before a drain
    /// and would open a lane just after it. The stretch is synchronous, so
    /// only this hook can place a drain there. Production `checkout_h1` is
    /// this same function with a hook that does nothing.
    pub async fn checkout_direct_h1_with_lane_lookup_seam<F>(
        pool: &crate::proxy::http2_pool::Http2ConnectionPool,
        proxy: &crate::config::types::Proxy,
        tls: bool,
        connect_timeout: std::time::Duration,
        fresh: bool,
        before_lane_lookup: F,
    ) -> Result<crate::proxy::http2_pool::Http1Checkout, crate::proxy::http2_pool::Http2PoolError>
    where
        F: FnOnce(),
    {
        pool.checkout_h1_seamed(proxy, tls, connect_timeout, fresh, before_lane_lookup)
            .await
    }

    /// Drive the production HTTP/1.1 checkout with a hook awaited AFTER the
    /// client handshake and BEFORE the connection's driver is registered with
    /// the pool's shutdown tracker (issue #3764).
    ///
    /// That is the one interleaving the shutdown boundary must survive: a
    /// checkout that passed the pool's closed-latch gate while the pool was
    /// still open, and reaches registration after a concurrent
    /// `shutdown_drain` latched it. Production `checkout_h1` is this same
    /// function with a ready future.
    #[cfg(unix)]
    pub async fn checkout_unix_h1_with_registration_seam<F, Fut>(
        pool: &crate::proxy::unix_backend_pool::UnixBackendConnectionPool,
        proxy: &crate::config::types::Proxy,
        socket_path: &str,
        connect_timeout_ms: u64,
        allowed_roots: &[String],
        allowed_uids: &[u32],
        before_register: F,
    ) -> Result<
        crate::proxy::unix_backend_pool::UnixH1Checkout,
        crate::proxy::unix_backend::UnixBackendError,
    >
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        pool.checkout_h1_seamed(
            proxy,
            socket_path,
            connect_timeout_ms,
            allowed_roots,
            allowed_uids,
            before_register,
        )
        .await
    }

    /// The h2c half of [`checkout_unix_h1_with_registration_seam`]: the same
    /// pre-registration hook on the shared-carrier cold path, so both wire
    /// protocols prove the shutdown latch/registration race rather than one
    /// standing in for the other.
    #[cfg(unix)]
    pub async fn checkout_unix_h2c_with_registration_seam<F, Fut>(
        pool: &crate::proxy::unix_backend_pool::UnixBackendConnectionPool,
        proxy: &crate::config::types::Proxy,
        socket_path: &str,
        connect_timeout_ms: u64,
        allowed_roots: &[String],
        allowed_uids: &[u32],
        before_register: F,
    ) -> Result<
        crate::proxy::mesh_mtls_pool::MeshMtlsSender,
        crate::proxy::unix_backend::UnixBackendError,
    >
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        pool.checkout_h2c_with_registration_seam(
            proxy,
            socket_path,
            connect_timeout_ms,
            allowed_roots,
            allowed_uids,
            before_register,
        )
        .await
    }

    /// Drive the production Unix-pool shutdown drain with a hook awaited AFTER
    /// both shutdown latches are set — the driver tracker's registration latch
    /// and the pool's checkout/check-in latch — and BEFORE any pooled carrier
    /// is retired or any driver is drained (issue #3764).
    ///
    /// That interval is the one a racing establishment used to be able to
    /// register inside. Production `shutdown_drain` is this same function with a
    /// ready future.
    #[cfg(unix)]
    pub async fn shutdown_unix_pool_with_latch_seam<F, Fut>(
        pool: &crate::proxy::unix_backend_pool::UnixBackendConnectionPool,
        driver_budget: std::time::Duration,
        reap_budget: std::time::Duration,
        after_latch: F,
    ) where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        pool.shutdown_drain_seamed(
            driver_budget,
            reap_budget,
            || std::future::ready(()),
            after_latch,
        )
        .await;
    }

    /// Drive the same production shutdown drain with a hook awaited BETWEEN the
    /// two shutdown latches: after the driver tracker's registration latch is
    /// closed under its map lock, and BEFORE the pool's `shutting_down` store is
    /// published (issue #3764).
    ///
    /// This is the only point that can distinguish the required ordering from
    /// its reverse. Inside this hook a registration must already be refused
    /// while `shutdown_latch_published()` still reads false; under a pool-first
    /// order the same point would find the pool latched and the tracker still
    /// adopting drivers. Production `shutdown_drain` passes a ready future here.
    #[cfg(unix)]
    pub async fn shutdown_unix_pool_with_inter_latch_seam<B, BFut>(
        pool: &crate::proxy::unix_backend_pool::UnixBackendConnectionPool,
        driver_budget: std::time::Duration,
        reap_budget: std::time::Duration,
        between_latches: B,
    ) where
        B: FnOnce() -> BFut,
        BFut: std::future::Future<Output = ()>,
    {
        pool.shutdown_drain_seamed(driver_budget, reap_budget, between_latches, || {
            std::future::ready(())
        })
        .await;
    }

    /// Ask the PRODUCTION shared-h2c selector whether it would hand a pooled
    /// carrier to a request for this identity right now. Read-only; never
    /// dials.
    #[cfg(unix)]
    pub fn unix_pool_shared_h2c_selector_yields_carrier(
        pool: &crate::proxy::unix_backend_pool::UnixBackendConnectionPool,
        proxy: &crate::config::types::Proxy,
        socket_path: &str,
        allowed_roots: &[String],
        allowed_uids: &[u32],
    ) -> bool {
        pool.shared_h2c_selector_yields_carrier(proxy, socket_path, allowed_roots, allowed_uids)
    }

    pub use crate::proxy::tcp_proxy::{
        RelayEndReason, STREAM_RELAY_AUTHORIZATION_EXPIRED_MESSAGE,
        STREAM_RELAY_HALF_CLOSE_CAP_MESSAGE, STREAM_RELAY_IDLE_TIMEOUT_MESSAGE, StreamCopyResult,
        StreamIoSide, relay_failure_is_client_facing, relay_failure_is_half_close_cap,
        relay_failure_is_idle_expiry,
    };

    /// Reach into `tcp_proxy` to exercise the `Direction` + IO-side →
    /// `DisconnectCause` mapping that the TCP accept loop uses when
    /// populating stream disconnect metrics.
    pub fn disconnect_cause_for_failure(
        direction: crate::plugins::Direction,
        class: &crate::retry::ErrorClass,
        side: Option<StreamIoSide>,
    ) -> crate::plugins::DisconnectCause {
        crate::proxy::tcp_proxy::disconnect_cause_for_failure(direction, class, side)
    }

    /// Invoke the internal `bidirectional_copy` for unit tests. Generic over
    /// any streams implementing `AsyncRead + AsyncWrite + Unpin`.
    pub async fn bidirectional_copy_for_test<C, B>(
        client: C,
        backend: B,
        idle_timeout: Option<std::time::Duration>,
        half_close_cap: Option<std::time::Duration>,
        buf_size: usize,
    ) -> StreamCopyResult
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        crate::proxy::tcp_proxy::bidirectional_copy_for_test(
            client,
            backend,
            idle_timeout,
            half_close_cap,
            buf_size,
        )
        .await
    }

    /// Test-only entry point that exposes `backend_read_timeout` and
    /// `backend_write_timeout` so per-direction timeout enforcement can be
    /// exercised directly.
    #[allow(clippy::too_many_arguments)]
    pub async fn bidirectional_copy_for_test_with_timeouts<C, B>(
        client: C,
        backend: B,
        idle_timeout: Option<std::time::Duration>,
        half_close_cap: Option<std::time::Duration>,
        backend_read_timeout: Option<std::time::Duration>,
        backend_write_timeout: Option<std::time::Duration>,
        buf_size: usize,
    ) -> StreamCopyResult
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        crate::proxy::tcp_proxy::bidirectional_copy_for_test_with_timeouts(
            client,
            backend,
            idle_timeout,
            half_close_cap,
            backend_read_timeout,
            backend_write_timeout,
            buf_size,
        )
        .await
    }

    /// The production relay entry point the HTTP/2 CONNECT byte tunnel runs
    /// (`bidirectional_copy_for_fenced_relay`), so tests can exercise the
    /// HBONE/mesh sibling of the shared copy loop together with the mesh
    /// admission fence's revocation bound.
    #[allow(clippy::too_many_arguments)]
    pub async fn bidirectional_copy_for_fenced_relay_for_test<C, B>(
        client: C,
        backend: B,
        idle_timeout: Option<std::time::Duration>,
        half_close_cap: Option<std::time::Duration>,
        backend_read_timeout: Option<std::time::Duration>,
        backend_write_timeout: Option<std::time::Duration>,
        buf_size: usize,
        revocation: Option<tokio_util::sync::CancellationToken>,
    ) -> StreamCopyResult
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        crate::proxy::tcp_proxy::bidirectional_copy_for_fenced_relay(
            client,
            backend,
            idle_timeout,
            half_close_cap,
            backend_read_timeout,
            backend_write_timeout,
            buf_size,
            revocation.map(|token| {
                crate::proxy::tcp_proxy::RelayRevocation::new(
                    token,
                    crate::proxy::hbone_admission_fence::HBONE_ADMISSION_REVOKED_MESSAGE,
                )
            }),
        )
        .await
    }

    /// The production WebSocket tunnel-mode residual forward
    /// (`proxy::forward_ws_tunnel_residual`): the backend bytes recovered at
    /// the frame-codec boundary are written to the client and flushed before
    /// the raw relay starts. `offset` reports how many bytes the writer
    /// accepted.
    pub async fn forward_ws_tunnel_residual_for_test<W>(
        writer: &mut W,
        residual: &[u8],
        offset: &mut usize,
    ) -> std::io::Result<()>
    where
        W: tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        crate::proxy::forward_ws_tunnel_residual(writer, residual, offset).await
    }

    /// Backend TLS config source for the WebSocket test dialers: a default
    /// pool with no TLS policy and no CRLs, like the dialers' own defaults.
    fn websocket_backend_tls_configs_for_test(
        env_config: &crate::config::EnvConfig,
    ) -> crate::connection_pool::ConnectionPool {
        crate::connection_pool::ConnectionPool::new(
            crate::config::PoolConfig::default(),
            env_config.clone(),
            crate::dns::DnsCache::new(crate::dns::DnsConfig::default()),
            None,
            Arc::new(Vec::new()),
        )
    }

    /// Connect to a WebSocket backend using production dialer settings that
    /// are relevant to unit tests.
    pub async fn connect_websocket_backend_for_test(
        backend_url: &str,
        proxy: &crate::config::types::Proxy,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<crate::proxy::WsActivityIo<tokio::net::TcpStream>>,
        >,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let env_config = crate::config::EnvConfig::default();
        let tls_configs = websocket_backend_tls_configs_for_test(&env_config);
        let handshake = crate::proxy::connect_websocket_backend(
            backend_url,
            proxy,
            &env_config,
            &[],
            &tls_configs,
            65_536,
            262_144,
            4_096,
            None,
            None,
            None,
        )
        .await?;
        Ok(handshake.stream)
    }

    /// Dial a direct WebSocket backend through the production
    /// `connect_websocket_backend`, sending `preserved_host` as `Host` exactly
    /// as the bridges do under `preserve_host_header` (issue #7392). Returns
    /// the backend's collected handshake response headers (issue #7391), or
    /// the dial error unchanged so a test can classify a backend refusal.
    pub async fn connect_websocket_backend_headers_for_test(
        backend_url: &str,
        proxy: &crate::config::types::Proxy,
        preserved_host: Option<&str>,
    ) -> Result<HashMap<String, String>, Box<dyn std::error::Error + Send + Sync>> {
        let env_config = crate::config::EnvConfig::default();
        let tls_configs = websocket_backend_tls_configs_for_test(&env_config);
        let handshake = crate::proxy::connect_websocket_backend(
            backend_url,
            proxy,
            &env_config,
            &[],
            &tls_configs,
            65_536,
            262_144,
            4_096,
            None,
            None,
            preserved_host,
        )
        .await?;
        let mut handshake = crate::proxy::WsBackendHandshake::Direct(Box::new(handshake));
        Ok(handshake.take_backend_response_headers())
    }

    /// Exercise the production bounded WebSocket close/queued-echo path.
    pub async fn send_bounded_ws_close_for_test<S>(sink: &mut S, close: Option<CloseFrame>)
    where
        S: Sink<Message, Error = WsError> + Unpin,
    {
        crate::proxy::send_bounded_ws_close(sink, close).await;
    }

    /// Exercise synchronous policy-close publication and cancellation.
    pub fn publish_ws_policy_close_for_test(
        policy_close: &std::sync::OnceLock<CloseFrame>,
        cancel: &tokio_util::sync::CancellationToken,
        close: Option<CloseFrame>,
    ) -> Option<CloseFrame> {
        crate::proxy::publish_ws_policy_close(policy_close, cancel, close)
    }

    /// Bounded global capacity-overflow Close (RFC 6455 1009).
    pub fn ws_global_capacity_close_frame_for_test() -> CloseFrame {
        crate::proxy::ws_global_capacity_close_frame()
    }

    /// Defined idle-timeout policy Close (RFC 6455 1001).
    pub fn ws_idle_timeout_policy_close_frame_for_test() -> CloseFrame {
        crate::proxy::ws_idle_timeout_policy_close_frame()
    }

    /// Defined relay-failure policy Close mapping `ErrorClass` to 1002/1011/1001.
    pub fn ws_relay_failure_close_frame_for_test(
        error_class: crate::retry::ErrorClass,
        draining: bool,
    ) -> CloseFrame {
        crate::proxy::ws_relay_failure_close_frame(error_class, draining)
    }

    /// Class for a WebSocket capacity overflow used when the relay maps
    /// `Capacity` errors onto `ErrorClass`.
    pub fn ws_capacity_error_class_for_test(
        size: usize,
        client_to_backend: bool,
    ) -> crate::retry::ErrorClass {
        crate::proxy::ws_capacity_error_class(size, client_to_backend)
    }

    /// Effective parser ceilings `(max_frame_bytes, max_message_bytes)` the
    /// relay installs in the framer reading frames that travel in `direction`.
    pub fn effective_ws_size_limits_for_test(
        global_frame_bytes: usize,
        plugins: &[Arc<dyn Plugin>],
        direction: crate::plugins::WebSocketFrameDirection,
    ) -> (usize, usize) {
        let limits = crate::proxy::EffectiveWsSizeLimits::from_plugins(
            global_frame_bytes,
            plugins,
            direction,
        );
        (limits.max_frame_bytes, limits.max_message_bytes)
    }

    /// Plugin-attributed 1009 Close the relay publishes for a parser capacity
    /// error read in `direction`; `None` when no plugin rule binds.
    pub fn ws_plugin_capacity_close_for_test(
        global_frame_bytes: usize,
        plugins: &[Arc<dyn Plugin>],
        direction: crate::plugins::WebSocketFrameDirection,
        error: &WsError,
    ) -> Option<CloseFrame> {
        crate::proxy::EffectiveWsSizeLimits::from_plugins(global_frame_bytes, plugins, direction)
            .plugin_close_for_error(error)
            .map(|(close, _, _, _)| close)
    }

    /// Close the relay publishes for a terminated `permessage-deflate` read
    /// fault in `direction`, and whether a size-policy plugin rule bound it.
    pub fn ws_permessage_deflate_fault_close_for_test(
        global_frame_bytes: usize,
        plugins: &[Arc<dyn Plugin>],
        direction: crate::plugins::WebSocketFrameDirection,
        fault: crate::proxy::ws_permessage_deflate::PermessageDeflateFault,
    ) -> (CloseFrame, bool) {
        crate::proxy::EffectiveWsSizeLimits::from_plugins(global_frame_bytes, plugins, direction)
            .permessage_deflate_fault_close(fault)
    }

    /// Global capacity-overflow Close selection used when no plugin rule binds.
    pub fn global_ws_capacity_close_for_error_for_test(
        error: &WsError,
    ) -> Option<(CloseFrame, &'static str, usize, usize)> {
        crate::proxy::EffectiveWsSizeLimits::global_capacity_close_for_error(error)
    }

    /// Policy-Close selection for the parser's incomplete-message bounds.
    pub fn ws_fragment_policy_close_for_error_for_test(
        error: &WsError,
    ) -> Option<(CloseFrame, &'static str)> {
        crate::proxy::ws_fragment_policy_close_for_error(error)
    }

    /// Exercise the shared H1/H2/H3 reassembly-fragment charging path.
    pub async fn apply_ws_fragment_plugins_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        proxy_id: &str,
        connection_id: u64,
        direction: crate::plugins::WebSocketFrameDirection,
        fragment_frames: u64,
    ) -> Option<Option<CloseFrame>> {
        crate::proxy::apply_ws_fragment_plugins(
            plugins,
            proxy_id,
            connection_id,
            direction,
            fragment_frames,
        )
        .await
    }

    /// Exercise the shared H1/H2/H3 WebSocket frame-plugin composition path.
    pub async fn apply_ws_frame_plugins_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        proxy_id: &str,
        connection_id: u64,
        direction: crate::plugins::WebSocketFrameDirection,
        raw: Message,
    ) -> Message {
        crate::proxy::apply_ws_frame_plugins(plugins, proxy_id, connection_id, direction, raw).await
    }

    /// Prepare deferred delivery observations for the final post-plugin message.
    pub fn prepare_ws_frame_deliveries_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        connection_id: u64,
        direction: crate::plugins::WebSocketFrameDirection,
        message: &Message,
    ) -> Vec<(usize, crate::plugins::WsFrameDeliveryObservation)> {
        match crate::proxy::prepare_ws_frame_deliveries(plugins, connection_id, direction, message)
        {
            crate::proxy::WsFrameDeliveryBatch::None => Vec::new(),
            crate::proxy::WsFrameDeliveryBatch::One(index, observation) => {
                vec![(index, observation)]
            }
            crate::proxy::WsFrameDeliveryBatch::Many(entries) => entries,
        }
    }

    /// Emit previously prepared delivery observations after a successful sink accept.
    pub fn emit_ws_frame_deliveries_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        proxy_id: &str,
        connection_id: u64,
        direction: crate::plugins::WebSocketFrameDirection,
        prepared: Vec<(usize, crate::plugins::WsFrameDeliveryObservation)>,
    ) {
        let prepared = match prepared.len() {
            0 => crate::proxy::WsFrameDeliveryBatch::None,
            1 => {
                let mut prepared = prepared;
                if let Some((index, observation)) = prepared.pop() {
                    crate::proxy::WsFrameDeliveryBatch::One(index, observation)
                } else {
                    crate::proxy::WsFrameDeliveryBatch::None
                }
            }
            _ => crate::proxy::WsFrameDeliveryBatch::Many(prepared),
        };
        crate::proxy::emit_ws_frame_deliveries(
            plugins,
            proxy_id,
            connection_id,
            direction,
            prepared,
        )
    }

    /// Simulate the shared relay's post-plugin success boundary: run plugins,
    /// apply the control guard, prepare delivery observations from the final
    /// message, then emit them (as if the destination sink accepted the write).
    pub async fn apply_ws_frame_plugins_and_emit_delivery_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        proxy_id: &str,
        connection_id: u64,
        direction: crate::plugins::WebSocketFrameDirection,
        raw: Message,
    ) -> Message {
        let outgoing =
            crate::proxy::apply_ws_frame_plugins(plugins, proxy_id, connection_id, direction, raw)
                .await;
        if matches!(&outgoing, Message::Close(_)) {
            // Policy Close is already reported to decision observers
            // (`on_ws_policy_close`) by the applicator after the full pass; the
            // production relay does not also emit a delivered observation for
            // that rejection path.
            return outgoing;
        }
        let prepared =
            crate::proxy::prepare_ws_frame_deliveries(plugins, connection_id, direction, &outgoing);
        crate::proxy::emit_ws_frame_deliveries(
            plugins,
            proxy_id,
            connection_id,
            direction,
            prepared,
        );
        outgoing
    }

    /// Open the production H2 byte transport over an in-memory test connection.
    pub async fn open_h2_byte_tunnel_for_test(
        sender: h2::client::SendRequest<bytes::Bytes>,
    ) -> Result<crate::proxy::hbone_pool::H2ConnectTunnel, crate::proxy::hbone_pool::HbonePoolError>
    {
        crate::proxy::hbone_pool::open_h2_connect_stream(
            crate::proxy::hbone_pool::MeshH2Transport {
                sender,
                gate: crate::proxy::mesh_trust_registry::MeshTransportGate::new(),
                load: crate::proxy::hbone_pool::HboneConnectionLoad::default(),
                credential_not_after: u64::MAX,
            },
            "backend.test",
            80,
            None,
            None,
        )
        .await
    }

    /// Drive the production framed WebSocket relay (`run_websocket_session`,
    /// shared by H1 Upgrade and H2/H3 Extended CONNECT) end to end over
    /// caller-owned transports.
    ///
    /// `client_io` is the gateway's client-side byte transport (the relay runs
    /// a server-role framer over it, so client frames must be masked);
    /// `backend_ws_stream` is the gateway's client-role framer toward the
    /// backend. `plugins` goes through the production per-session collection
    /// (execution-trigger admission and `bind_ws_session` substitution) to
    /// build the parser-policy, frame-hook, and disconnect lists. Tunnel mode,
    /// the idle timeout, the session deadline, drain, client trust, and
    /// `permessage-deflate` are all off, so the session ends only through peer
    /// Close, transport EOF/error, or a policy Close. `client_transport_settle`
    /// is the H3 bridge verdict seam ([`crate::proxy::WsClientTransportSettle`]).
    pub async fn run_framed_websocket_relay_for_test<C, B>(
        client_io: C,
        backend_ws_stream: tokio_tungstenite::WebSocketStream<B>,
        proxy_id: &str,
        connection_id: u64,
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        session_meta: crate::proxy::WsSessionMeta,
        client_transport_settle: Option<crate::proxy::WsClientTransportSettle<'_>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let env_config = crate::config::EnvConfig::default();
        let mut upgrade_ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/ws".to_string(),
        );
        let (ws_framing_plugins, ws_frame_plugins) =
            crate::proxy::collect_websocket_relay_plugins(plugins, true, &mut upgrade_ctx);
        let ws_disconnect_plugins =
            crate::proxy::collect_websocket_disconnect_plugins(plugins, &mut upgrade_ctx);
        let adaptive_buffer = crate::adaptive_buffer::AdaptiveBufferTracker::new(
            false, false, 300, 8_192, 65_536, 65_536, 64,
        );
        let session_deadline = crate::proxy::WsSessionDeadline {
            at: tokio::time::Instant::now() + Duration::from_secs(3_600),
            reason: crate::proxy::WsTerminationReason::MaxLifetime,
        };
        crate::proxy::run_websocket_session(
            client_io,
            backend_ws_stream,
            proxy_id,
            connection_id,
            ws_framing_plugins,
            ws_frame_plugins,
            ws_disconnect_plugins,
            session_meta,
            None,
            env_config.max_websocket_frame_size_bytes,
            env_config.websocket_write_buffer_size,
            false,
            Duration::from_secs(30),
            None,
            session_deadline,
            None,
            Arc::new(crate::overload::OverloadState::new()),
            crate::proxy::WsFragmentPolicy::from_env(&env_config),
            &adaptive_buffer,
            None,
            None,
            client_transport_settle,
        )
        .await
    }

    /// Drive the raw WebSocket tunnel ([`crate::proxy::run_websocket_session`]
    /// with tunnel mode on) without plugins, a session deadline worth waiting
    /// for, or an idle timeout. The caller's `adaptive_buffer` picks the copy
    /// buffer.
    pub async fn run_websocket_tunnel_for_test<C, B>(
        client_io: C,
        backend_ws_stream: tokio_tungstenite::WebSocketStream<B>,
        proxy_id: &str,
        session_meta: crate::proxy::WsSessionMeta,
        adaptive_buffer: &crate::adaptive_buffer::AdaptiveBufferTracker,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let env_config = crate::config::EnvConfig::default();
        let session_deadline = crate::proxy::WsSessionDeadline {
            at: tokio::time::Instant::now() + Duration::from_secs(3_600),
            reason: crate::proxy::WsTerminationReason::MaxLifetime,
        };
        crate::proxy::run_websocket_session(
            client_io,
            backend_ws_stream,
            proxy_id,
            0,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            session_meta,
            None,
            env_config.max_websocket_frame_size_bytes,
            env_config.websocket_write_buffer_size,
            true,
            Duration::from_secs(30),
            None,
            session_deadline,
            None,
            Arc::new(crate::overload::OverloadState::new()),
            crate::proxy::WsFragmentPolicy::from_env(&env_config),
            adaptive_buffer,
            None,
            None,
            None,
        )
        .await
    }

    /// Run the production per-session plugin-collection step, including
    /// `Plugin::bind_ws_session` substitution, and return the parser-policy and
    /// post-reassembly hook lists a real upgrade would relay with.
    pub type WebSocketRelayPluginListsForTest = (
        Vec<Arc<dyn crate::plugins::Plugin>>,
        Vec<Arc<dyn crate::plugins::Plugin>>,
    );

    /// Compatibility seam for callers that hold an immutable upgrade context.
    /// The production step memoizes per-instance trigger decisions on the
    /// context, so this variant decides against a throwaway clone; use
    /// `collect_websocket_relay_plugins_decided_for_test` when the memoized
    /// decisions must be observable afterwards.
    pub fn collect_websocket_relay_plugins_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        requires_websocket_framing: bool,
        upgrade_ctx: &crate::plugins::RequestContext,
    ) -> WebSocketRelayPluginListsForTest {
        let mut upgrade_ctx = upgrade_ctx.clone();
        crate::proxy::collect_websocket_relay_plugins(
            plugins,
            requires_websocket_framing,
            &mut upgrade_ctx,
        )
    }

    pub fn collect_websocket_relay_plugins_decided_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        requires_websocket_framing: bool,
        upgrade_ctx: &mut crate::plugins::RequestContext,
    ) -> WebSocketRelayPluginListsForTest {
        crate::proxy::collect_websocket_relay_plugins(
            plugins,
            requires_websocket_framing,
            upgrade_ctx,
        )
    }

    /// Run the production per-session parser-ceiling collection step, which is
    /// where WebSocket admission is first decided (before the backend
    /// handshake, which is the earliest point a ceiling is consumed).
    pub fn collect_websocket_size_limit_plugins_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        upgrade_ctx: &mut crate::plugins::RequestContext,
    ) -> Vec<Arc<dyn crate::plugins::Plugin>> {
        crate::proxy::collect_websocket_size_limit_plugins(plugins, upgrade_ctx)
    }

    /// Run the production per-session disconnect-hook collection step, under the
    /// same per-instance execution-trigger admission as the frame path.
    pub fn collect_websocket_disconnect_plugins_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        upgrade_ctx: &mut crate::plugins::RequestContext,
    ) -> Vec<Arc<dyn crate::plugins::Plugin>> {
        crate::proxy::collect_websocket_disconnect_plugins(plugins, upgrade_ctx)
    }

    /// Report the production parser-policy and post-reassembly hook lists.
    pub fn websocket_relay_plugin_names_for_test(
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        requires_websocket_framing: bool,
        upgrade_ctx: &crate::plugins::RequestContext,
    ) -> (Vec<String>, Vec<String>) {
        let mut upgrade_ctx = upgrade_ctx.clone();
        let (framing_plugins, frame_plugins) = crate::proxy::collect_websocket_relay_plugins(
            plugins,
            requires_websocket_framing,
            &mut upgrade_ctx,
        );
        (
            framing_plugins
                .iter()
                .map(|plugin| plugin.name().to_string())
                .collect(),
            frame_plugins
                .iter()
                .map(|plugin| plugin.name().to_string())
                .collect(),
        )
    }

    /// Variant of `connect_websocket_backend_for_test` that returns the
    /// negotiated `Sec-WebSocket-Protocol` value alongside the stream so
    /// tests can assert that the backend's chosen subprotocol survives the
    /// gateway-side handshake.
    pub async fn connect_websocket_backend_with_subprotocol_for_test(
        backend_url: &str,
        proxy: &crate::config::types::Proxy,
        client_subprotocols: &[&str],
    ) -> Result<
        (
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<
                    crate::proxy::WsActivityIo<tokio::net::TcpStream>,
                >,
            >,
            Option<String>,
        ),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let env_config = crate::config::EnvConfig::default();
        let tls_configs = websocket_backend_tls_configs_for_test(&env_config);
        let client_headers: Vec<(String, String)> = if client_subprotocols.is_empty() {
            Vec::new()
        } else {
            vec![(
                "sec-websocket-protocol".to_string(),
                client_subprotocols.join(", "),
            )]
        };
        let handshake = crate::proxy::connect_websocket_backend(
            backend_url,
            proxy,
            &env_config,
            &client_headers,
            &tls_configs,
            65_536,
            262_144,
            4_096,
            None,
            None,
            None,
        )
        .await?;
        let proto = handshake
            .negotiated_subprotocol
            .as_ref()
            .and_then(|hv| hv.to_str().ok())
            .map(|s| s.to_string());
        Ok((handshake.stream, proto))
    }

    /// Dial a direct WebSocket backend through the production
    /// `connect_websocket_backend`, forwarding `client_headers` exactly as the
    /// H1/H2/H3 bridges hand them over (one entry per client field line, so a
    /// repeated `Sec-WebSocket-Protocol` stays repeated). Returns the backend's
    /// negotiated subprotocol, or the dial error unchanged.
    pub async fn connect_websocket_backend_with_client_headers_for_test(
        backend_url: &str,
        proxy: &crate::config::types::Proxy,
        client_headers: &[(&str, &str)],
    ) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
        let env_config = crate::config::EnvConfig::default();
        let tls_configs = websocket_backend_tls_configs_for_test(&env_config);
        let client_headers: Vec<(String, String)> = client_headers
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect();
        let handshake = crate::proxy::connect_websocket_backend(
            backend_url,
            proxy,
            &env_config,
            &client_headers,
            &tls_configs,
            65_536,
            262_144,
            4_096,
            None,
            None,
            None,
        )
        .await?;
        Ok(handshake
            .negotiated_subprotocol
            .as_ref()
            .and_then(|hv| hv.to_str().ok())
            .map(|s| s.to_string()))
    }

    /// Invoke the internal `bidirectional_splice` (Linux zero-copy relay) for
    /// unit tests. Only available on Linux — on other platforms there is no
    /// splice path to exercise.
    #[cfg(target_os = "linux")]
    pub async fn bidirectional_splice_for_test(
        client: tokio::net::TcpStream,
        backend: tokio::net::TcpStream,
        idle_timeout: Option<std::time::Duration>,
        half_close_cap: Option<std::time::Duration>,
        pipe_size: usize,
    ) -> StreamCopyResult {
        crate::proxy::tcp_proxy::bidirectional_splice_for_test(
            client,
            backend,
            idle_timeout,
            half_close_cap,
            pipe_size,
        )
        .await
    }

    /// Invoke the internal `bidirectional_splice` with backend directional
    /// timeouts exposed. Only available on Linux.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub async fn bidirectional_splice_for_test_with_timeouts(
        client: tokio::net::TcpStream,
        backend: tokio::net::TcpStream,
        idle_timeout: Option<std::time::Duration>,
        half_close_cap: Option<std::time::Duration>,
        backend_read_timeout: Option<std::time::Duration>,
        backend_write_timeout: Option<std::time::Duration>,
        pipe_size: usize,
    ) -> StreamCopyResult {
        crate::proxy::tcp_proxy::bidirectional_splice_for_test_with_timeouts(
            client,
            backend,
            idle_timeout,
            half_close_cap,
            backend_read_timeout,
            backend_write_timeout,
            pipe_size,
        )
        .await
    }

    /// Invoke the internal `bidirectional_splice_io_uring` with backend
    /// directional timeouts exposed. Only available on Linux.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub async fn bidirectional_splice_io_uring_for_test_with_timeouts(
        client: tokio::net::TcpStream,
        backend: tokio::net::TcpStream,
        idle_timeout: Option<std::time::Duration>,
        half_close_cap: Option<std::time::Duration>,
        backend_read_timeout: Option<std::time::Duration>,
        backend_write_timeout: Option<std::time::Duration>,
        pipe_size: usize,
    ) -> StreamCopyResult {
        crate::proxy::tcp_proxy::bidirectional_splice_io_uring_for_test_with_timeouts(
            client,
            backend,
            idle_timeout,
            half_close_cap,
            backend_read_timeout,
            backend_write_timeout,
            pipe_size,
        )
        .await
    }

    // ── plugins/ai_semantic_cache ────────────────────────────────────────────
    pub async fn rebuild_ai_semantic_cache_vector_index(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> usize {
        plugin.rebuild_vector_index_for_tests().await
    }

    pub fn ai_semantic_cache_size_accounting_snapshot_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> (usize, usize) {
        plugin.size_accounting_snapshot_for_tests()
    }

    pub fn ai_semantic_cache_vector_snapshot_accounted_bytes_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> usize {
        plugin.vector_snapshot_accounted_bytes_for_tests()
    }

    pub fn ai_semantic_cache_cache_budget_used_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> usize {
        plugin.cache_budget_used_for_tests()
    }

    pub async fn ai_semantic_cache_force_vector_rebuild_budget_failure_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> bool {
        plugin.force_vector_rebuild_budget_failure_for_tests().await
    }

    pub fn ai_semantic_cache_vector_index_dirty_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> bool {
        plugin.vector_index_dirty_for_tests()
    }

    pub fn ai_semantic_cache_clear_vector_index_dirty_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) {
        plugin.clear_vector_index_dirty_for_tests();
    }

    pub fn ai_semantic_cache_set_vector_index_rebuild_blocked_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        blocked: bool,
    ) {
        plugin.set_vector_index_rebuild_blocked_for_tests(blocked);
    }

    pub fn ai_semantic_cache_expire_all_entries_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) {
        plugin.expire_all_entries_for_tests();
    }

    /// `(servable copies, their charged bytes, entries not yet reclaimed)`.
    pub fn ai_semantic_cache_peer_copies_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> Option<(u64, u64, u64)> {
        plugin.peer_copies_for_tests()
    }

    /// The in-memory copy under `cache_key`, alive until its memory is freed.
    pub fn ai_semantic_cache_peer_copy_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
    ) -> Option<std::sync::Weak<dyn std::any::Any + Send + Sync>> {
        plugin.peer_copy_for_tests(cache_key)
    }

    pub fn ai_semantic_cache_shift_peer_copies_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        seconds: i64,
        elapsed: std::time::Duration,
    ) {
        plugin.shift_peer_copies_for_tests(seconds, elapsed);
    }

    pub fn ai_semantic_cache_keep_peer_copy_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
        body: &'static [u8],
        remaining: std::time::Duration,
        after_insert: impl FnOnce(),
    ) {
        plugin.keep_peer_copy_for_tests(cache_key, body, remaining, after_insert);
    }

    pub fn ai_semantic_cache_lookup_in_memory_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
        after_expiry_check: impl FnOnce(),
    ) -> Option<bytes::Bytes> {
        plugin.lookup_in_memory_for_tests(cache_key, after_expiry_check)
    }

    pub fn ai_semantic_cache_sweep_peer_copies_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        after_expiry_check: impl Fn(),
    ) {
        plugin.sweep_peer_copies_for_tests(after_expiry_check);
    }

    pub fn ai_semantic_cache_redis_value_sealed_ago_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        redis_key: &str,
        headers: &std::collections::HashMap<String, String>,
        body: &[u8],
        sealed_seconds_ago: u64,
    ) -> Option<Vec<u8>> {
        plugin.redis_value_sealed_ago_for_tests(redis_key, headers, body, sealed_seconds_ago)
    }

    pub fn ai_semantic_cache_force_cleanup_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) {
        plugin.force_cleanup_for_tests();
    }

    pub fn ai_semantic_cache_maintenance_staged_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> bool {
        plugin.maintenance_staged_for_tests()
    }

    pub fn ai_semantic_cache_maintenance_committed_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> bool {
        plugin.maintenance_committed_for_tests()
    }

    pub fn ai_semantic_cache_maintenance_handle_count_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> usize {
        plugin.maintenance_handle_count_for_tests()
    }

    pub fn ai_semantic_cache_notify_cleanup_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) {
        plugin.notify_cleanup_for_tests();
    }

    pub fn ai_semantic_cache_set_singleflight_wait_override_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        wait: Option<std::time::Duration>,
    ) {
        plugin.set_singleflight_wait_override_for_tests(wait);
    }

    pub fn ai_semantic_cache_set_store_post_admit_hook_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        hook: Option<std::sync::Arc<dyn Fn() + Send + Sync + 'static>>,
    ) {
        plugin.set_store_post_admit_hook_for_tests(hook);
    }

    pub fn ai_semantic_cache_admit_sealed_redis_hit_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        redis_key: &str,
        status_code: u16,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Option<(u16, HashMap<String, String>)> {
        plugin.admit_sealed_redis_hit_for_tests(redis_key, status_code, headers, body)
    }

    /// Seal an authenticated envelope as a writer whose wall clock is
    /// `seal_offset_seconds` ahead of (positive) or behind (negative) this
    /// replica and classify it as a Redis lookup would: `"admit"`, `"miss"`
    /// (authentic but not fresh, never quarantined), or `"quarantine"`.
    pub fn ai_semantic_cache_redis_hit_verdict_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        redis_key: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
        seal_offset_seconds: i64,
    ) -> &'static str {
        plugin.redis_hit_verdict_for_tests(redis_key, headers, body, seal_offset_seconds)
    }

    pub fn ai_semantic_cache_instance_id_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> u64 {
        plugin.instance_id_for_tests()
    }

    pub fn ai_semantic_cache_staging_metadata_key_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        suffix: &str,
    ) -> String {
        plugin.staging_metadata_key_for_tests(suffix)
    }

    pub fn ai_semantic_cache_apply_redis_quarantine_delete_outcome_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
        fingerprint: [u8; 32],
        delete_ok: bool,
    ) {
        plugin.apply_redis_quarantine_delete_outcome_for_tests(cache_key, fingerprint, delete_ok);
    }

    pub fn ai_semantic_cache_redis_quarantine_suppressed_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
    ) -> bool {
        plugin.redis_quarantine_suppressed_for_tests(cache_key)
    }

    pub fn ai_semantic_cache_expire_redis_quarantine_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
    ) {
        plugin.expire_redis_quarantine_for_tests(cache_key);
    }

    pub fn ai_semantic_cache_redis_quarantine_len_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> usize {
        plugin.redis_quarantine_len_for_tests()
    }

    pub fn ai_semantic_cache_redis_quarantine_delete_failures_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> u64 {
        plugin.redis_quarantine_delete_failures_for_tests()
    }

    pub fn ai_semantic_cache_redis_quarantine_suppressions_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> u64 {
        plugin.redis_quarantine_suppressions_for_tests()
    }

    pub fn ai_semantic_cache_redis_quarantine_cap_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> usize {
        plugin.redis_quarantine_cap_for_tests()
    }

    pub fn ai_semantic_cache_redis_quarantine_ttl_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> std::time::Duration {
        plugin.redis_quarantine_ttl_for_tests()
    }

    pub fn ai_semantic_cache_redis_quarantine_is_suppressed_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
    ) -> bool {
        plugin.redis_quarantine_is_suppressed_for_tests(cache_key)
    }

    pub fn ai_semantic_cache_redis_quarantine_matches_active_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
        fingerprint: &[u8; 32],
    ) -> bool {
        plugin.redis_quarantine_matches_active_for_tests(cache_key, fingerprint)
    }

    pub fn ai_semantic_cache_redis_quarantine_fingerprint_content_for_test(
        data: &[u8],
    ) -> [u8; 32] {
        crate::plugins::ai_semantic_cache::AiSemanticCache::redis_quarantine_fingerprint_content_for_tests(
            data,
        )
    }

    pub fn ai_semantic_cache_redis_quarantine_fingerprint_oversized_for_test(
        length: usize,
    ) -> [u8; 32] {
        crate::plugins::ai_semantic_cache::AiSemanticCache::redis_quarantine_fingerprint_oversized_for_tests(
            length,
        )
    }

    pub fn ai_semantic_cache_redis_quarantine_fingerprint_empty_for_test() -> [u8; 32] {
        crate::plugins::ai_semantic_cache::AiSemanticCache::redis_quarantine_fingerprint_empty_for_tests(
        )
    }

    pub fn ai_semantic_cache_clear_redis_quarantine_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
    ) {
        plugin.clear_redis_quarantine_for_tests(cache_key);
    }

    pub fn ai_semantic_cache_redis_quarantine_try_claim_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        cache_key: &str,
        fingerprint: [u8; 32],
    ) -> bool {
        plugin.redis_quarantine_try_claim_for_tests(cache_key, fingerprint)
    }

    pub fn ai_semantic_cache_redis_quarantine_dial_permits_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> usize {
        plugin.redis_quarantine_dial_permits_for_tests()
    }

    pub fn ai_semantic_cache_redis_quarantine_hold_all_dials_for_test<'a>(
        plugin: &'a crate::plugins::ai_semantic_cache::AiSemanticCache,
    ) -> Vec<tokio::sync::SemaphorePermit<'a>> {
        plugin.redis_quarantine_hold_all_dials_for_tests()
    }

    pub async fn ai_semantic_cache_quarantine_invalid_redis_entry_for_test(
        plugin: &crate::plugins::ai_semantic_cache::AiSemanticCache,
        redis: &RedisRateLimitClient,
        redis_key: &str,
        cache_key: &str,
        fingerprint: [u8; 32],
        observed_value: &[u8],
    ) {
        plugin
            .quarantine_invalid_redis_entry_for_tests(
                redis,
                redis_key,
                cache_key,
                fingerprint,
                observed_value,
            )
            .await;
    }

    // ── plugins/response_caching ─────────────────────────────────────────────
    /// Parse an HTTP-date the way `response_caching` does for conditional
    /// requests. Exposes the crate-private helper so tests can assert all
    /// three RFC 9110 §5.6.7 date formats are accepted.
    pub fn response_caching_parse_http_date(
        value: &str,
    ) -> Option<crate::time_compat::UtcTimestamp> {
        crate::plugins::response_caching::parse_http_date(value)
    }

    pub fn advance_response_caching_clock_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
        duration: std::time::Duration,
    ) {
        plugin.advance_clock_for_tests(duration);
    }

    pub fn response_caching_staging_metadata_key_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
        suffix: &str,
    ) -> String {
        plugin.staging_metadata_key_for_tests(suffix)
    }

    pub fn response_caching_instance_id_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
    ) -> u64 {
        plugin.instance_id_for_tests()
    }

    pub fn response_cache_hit_for_test(ctx: &crate::plugins::RequestContext) -> bool {
        ctx.response_cache_hit()
    }

    pub fn finalized_response_replay_for_test(ctx: &crate::plugins::RequestContext) -> bool {
        ctx.finalized_response_replay
    }

    /// Stand in for a provider claim that states `ClearInherited` DNS intent,
    /// which only crate-internal route dispatchers may set.
    pub fn set_route_override_dns_policy_clear_inherited_for_test(
        ctx: &mut crate::plugins::RequestContext,
    ) {
        ctx.route_override_dns_policy = crate::plugins::RouteOverrideDnsPolicy::ClearInherited;
    }

    /// Stand in for the protocol entry paths, which copy this digest from the
    /// request's plugin-cache view before any plugin runs.
    pub fn set_response_presentation_policy_digest_for_test(
        ctx: &mut crate::plugins::RequestContext,
        digest: Option<[u8; 32]>,
    ) {
        ctx.set_response_presentation_policy_digest(digest);
    }

    pub fn response_caching_current_total_size_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
    ) -> usize {
        plugin.current_total_size_for_tests()
    }

    /// Effective DashMap shard count the plugin's hot-path maps
    /// (`cache`, `vary_index`, uncacheable predictor) were constructed with.
    pub fn response_caching_shard_amount_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
    ) -> usize {
        plugin.shard_amount_for_tests()
    }

    pub fn response_caching_size_accounting_snapshot_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
    ) -> (usize, usize) {
        plugin.size_accounting_snapshot_for_tests()
    }

    /// The entry count `response_caching` checks capacity against, then the
    /// entries its cache actually holds.
    pub fn response_caching_entry_count_snapshot_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
    ) -> (usize, usize) {
        plugin.entry_count_snapshot_for_tests()
    }

    pub fn response_caching_vary_index_snapshot_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
    ) -> Vec<(String, Vec<String>)> {
        plugin.vary_index_snapshot_for_tests()
    }

    pub fn response_caching_cache_keys_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
    ) -> Vec<String> {
        plugin.cache_keys_for_tests()
    }

    /// Add `add` to, then subtract `sub` from, `response_caching`'s running
    /// cache-size accountant through its production helpers, so tests can prove
    /// a drift larger than the current total saturates at `0` instead of
    /// wrapping to `usize::MAX`.
    pub fn response_caching_adjust_total_size_for_test(
        plugin: &crate::plugins::response_caching::ResponseCaching,
        add: usize,
        sub: usize,
    ) {
        plugin.adjust_total_size_for_tests(add, sub);
    }

    // ── plugins/rate-limit cleanup wrappers (#2316) ──────────────────────────
    /// Controllable-time harness for consumer cleanup wrappers. External tests
    /// exercise sampled/cooldown routing through these hooks rather than calling
    /// `LocalLimiter::prune_stale_at` directly.
    pub struct RateLimitCleanupHarness {
        udp: crate::plugins::udp_rate_limiting::UdpRateLimiting,
        rate_limiting: crate::plugins::rate_limiting::RateLimiting,
        ai: crate::plugins::ai_rate_limiter::AiRateLimiter,
        graphql: crate::plugins::graphql::GraphqlPlugin,
        grpc: crate::plugins::grpc_method_router::GrpcMethodRouter,
        ws: crate::plugins::ws_rate_limiting::WsRateLimiting,
    }

    impl Default for RateLimitCleanupHarness {
        fn default() -> Self {
            Self::new()
        }
    }

    impl RateLimitCleanupHarness {
        pub fn new() -> Self {
            use crate::plugins::PluginHttpClient;
            use serde_json::json;

            let http = PluginHttpClient::default();
            Self {
                udp: crate::plugins::udp_rate_limiting::UdpRateLimiting::new_with_http_client(
                    &json!({"datagrams_per_second": 1_000, "window_seconds": 1}),
                    http.clone(),
                )
                .expect("udp_rate_limiting"),
                rate_limiting: crate::plugins::rate_limiting::RateLimiting::new(
                    &json!({
                        "limits": [{"scope": "default", "requests_per_second": 100}]
                    }),
                    http.clone(),
                )
                .expect("rate_limiting"),
                ai: crate::plugins::ai_rate_limiter::AiRateLimiter::new(
                    &json!({"token_limit": 1_000, "window_seconds": 1}),
                    http.clone(),
                )
                .expect("ai_rate_limiter"),
                graphql: crate::plugins::graphql::GraphqlPlugin::new(
                    &json!({
                        "type_rate_limits": {
                            "query": {"max_requests": 100, "window_seconds": 1}
                        }
                    }),
                    http.clone(),
                )
                .expect("graphql"),
                grpc: crate::plugins::grpc_method_router::GrpcMethodRouter::new(
                    &json!({
                        "method_rate_limits": {
                            "/pkg.Svc/Method": {"max_requests": 100, "window_seconds": 1}
                        }
                    }),
                    http.clone(),
                )
                .expect("grpc_method_router"),
                ws: crate::plugins::ws_rate_limiting::WsRateLimiting::new(
                    &json!({"frames_per_second": 100, "burst_size": 100}),
                    http,
                )
                .expect("ws_rate_limiting"),
            }
        }

        pub fn udp_epoch_base(&self) -> std::time::Instant {
            self.udp.epoch_base_for_test()
        }

        pub fn seed_udp(&self, ip: &str, now: std::time::Instant) {
            self.udp.seed_client_at_for_test(ip, 1, now);
        }

        pub fn seed_udp_with_cap(
            &self,
            ip: &str,
            now: std::time::Instant,
            max_entries: usize,
        ) -> bool {
            self.udp
                .seed_client_at_with_cap_for_test(ip, 1, now, max_entries)
        }

        pub fn arm_udp_periodic(&self) {
            self.udp.arm_periodic_eviction_for_test();
        }

        pub fn block_udp_cooldown_at(&self, now: std::time::Instant) {
            self.udp.block_eviction_cooldown_at_for_test(now);
        }

        pub fn maybe_evict_udp_at(&self, now: std::time::Instant) -> bool {
            self.udp.maybe_evict_at_for_test(now)
        }

        pub fn udp_contains(&self, ip: &str) -> bool {
            self.udp.contains_client_for_test(ip)
        }

        pub fn udp_tracked(&self) -> Option<usize> {
            use crate::plugins::Plugin;
            self.udp.tracked_keys_count()
        }

        pub fn maybe_evict_udp_at_with_cap(
            &self,
            now: std::time::Instant,
            max_entries: usize,
        ) -> bool {
            self.udp.maybe_evict_at_with_cap_for_test(now, max_entries)
        }

        pub fn udp_all_shard_len_calls(&self) -> usize {
            self.udp.all_shard_len_calls_for_test()
        }

        pub fn udp_map_len(&self) -> usize {
            self.udp.map_len_for_test()
        }

        pub fn seed_rate_limiting(&self, key: &str, now: std::time::Instant) {
            self.rate_limiting
                .seed_key_at_for_test(key.to_string(), now);
        }

        pub fn seed_rate_limiting_with_cap(
            &self,
            key: &str,
            now: std::time::Instant,
            max_entries: usize,
        ) -> bool {
            self.rate_limiting
                .seed_key_at_with_cap_for_test(key.to_string(), now, max_entries)
        }

        pub fn arm_rate_limiting_periodic(&self) {
            self.rate_limiting.arm_periodic_eviction_for_test();
        }

        pub fn block_rate_limiting_cooldown_at(&self, now: std::time::Instant) {
            self.rate_limiting.block_periodic_cooldown_at_for_test(now);
        }

        pub fn maybe_evict_rate_limiting_at(&self, now: std::time::Instant) {
            self.rate_limiting
                .maybe_evict_stale_entries_at_for_test(now);
        }

        pub fn rate_limiting_contains(&self, key: &str) -> bool {
            self.rate_limiting.contains_key_for_test(key)
        }

        pub fn rate_limiting_tracked(&self) -> Option<usize> {
            use crate::plugins::Plugin;
            self.rate_limiting.tracked_keys_count()
        }

        pub fn rate_limiting_prune_stale(&self, now: std::time::Instant) {
            self.rate_limiting.prune_stale_for_test(now);
        }

        pub fn seed_ai(&self, key: &str, now: std::time::Instant) {
            self.ai.seed_key_at_for_test(key.to_string(), now);
        }

        pub fn seed_ai_with_cap(
            &self,
            key: &str,
            now: std::time::Instant,
            max_entries: usize,
        ) -> bool {
            self.ai
                .seed_key_at_with_cap_for_test(key.to_string(), now, max_entries)
        }

        pub fn arm_ai_periodic(&self) {
            self.ai.arm_periodic_eviction_for_test();
        }

        pub fn maybe_evict_ai_at(&self, now: std::time::Instant) {
            self.ai.evict_stale_entries_at_for_test(now);
        }

        pub fn ai_contains(&self, key: &str) -> bool {
            self.ai.contains_key_for_test(key)
        }

        pub fn ai_tracked(&self) -> Option<usize> {
            use crate::plugins::Plugin;
            self.ai.tracked_keys_count()
        }

        pub fn ai_prune_stale(&self, now: std::time::Instant) {
            self.ai.prune_stale_for_test(now);
        }

        pub fn seed_graphql(&self, key: &str, now: std::time::Instant) {
            self.graphql.seed_key_at_for_test(key.to_string(), now);
        }

        pub fn seed_graphql_with_cap(
            &self,
            key: &str,
            now: std::time::Instant,
            max_entries: usize,
        ) -> bool {
            self.graphql
                .seed_key_at_with_cap_for_test(key.to_string(), now, max_entries)
        }

        pub fn arm_graphql_periodic(&self) {
            self.graphql.arm_periodic_eviction_for_test();
        }

        pub fn maybe_evict_graphql_at(&self, now: std::time::Instant) {
            self.graphql.evict_stale_entries_at_for_test(now);
        }

        pub fn graphql_contains(&self, key: &str) -> bool {
            self.graphql.contains_key_for_test(key)
        }

        pub fn graphql_tracked(&self) -> Option<usize> {
            use crate::plugins::Plugin;
            self.graphql.tracked_keys_count()
        }

        pub fn graphql_prune_stale(&self, now: std::time::Instant) {
            self.graphql.prune_stale_for_test(now);
        }

        pub fn seed_grpc(&self, key: &str, now: std::time::Instant) {
            self.grpc.seed_key_at_for_test(key.to_string(), now);
        }

        pub fn seed_grpc_with_cap(
            &self,
            key: &str,
            now: std::time::Instant,
            max_entries: usize,
        ) -> bool {
            self.grpc
                .seed_key_at_with_cap_for_test(key.to_string(), now, max_entries)
        }

        pub fn arm_grpc_periodic(&self) {
            self.grpc.arm_periodic_eviction_for_test();
        }

        pub fn maybe_evict_grpc_at(&self, now: std::time::Instant) {
            self.grpc.evict_stale_entries_at_for_test(now);
        }

        pub fn grpc_contains(&self, key: &str) -> bool {
            self.grpc.contains_key_for_test(key)
        }

        pub fn grpc_tracked(&self) -> Option<usize> {
            use crate::plugins::Plugin;
            self.grpc.tracked_keys_count()
        }

        pub fn grpc_prune_stale(&self, now: std::time::Instant) {
            self.grpc.prune_stale_for_test(now);
        }

        pub fn seed_ws(&self, connection_id: u64, now: std::time::Instant) {
            self.ws.seed_connection_at_for_test(connection_id, now);
        }

        pub fn seed_ws_with_cap(
            &self,
            connection_id: u64,
            now: std::time::Instant,
            max_entries: usize,
        ) -> bool {
            self.ws
                .seed_connection_at_with_cap_for_test(connection_id, now, max_entries)
        }

        pub fn arm_ws_periodic(&self) {
            self.ws.arm_periodic_eviction_for_test();
        }

        pub fn block_ws_cooldown_at(&self, now: std::time::Instant) {
            self.ws.block_periodic_cooldown_at_for_test(now);
        }

        pub fn maybe_evict_ws_at(&self, now: std::time::Instant) -> bool {
            self.ws.maybe_evict_at_for_test(now)
        }

        pub fn ws_contains(&self, connection_id: u64) -> bool {
            self.ws.contains_connection_for_test(connection_id)
        }

        pub fn ws_tracked(&self) -> Option<usize> {
            use crate::plugins::Plugin;
            self.ws.tracked_keys_count()
        }

        pub fn ws_prune_stale(&self, now: std::time::Instant) {
            self.ws.prune_stale_for_test(now);
        }
    }

    /// Build `udp_rate_limiting` with an explicit pool-shard override for
    /// hot-path shard-scaling regressions (#2314).
    pub fn udp_rate_limiting_with_shards_for_test(
        config: &serde_json::Value,
        pool_shard_amount: usize,
    ) -> crate::plugins::udp_rate_limiting::UdpRateLimiting {
        use crate::config::PoolConfig;
        use crate::dns::{DnsCache, DnsConfig};
        use crate::plugins::PluginHttpClient;

        let http = PluginHttpClient::new(
            &PoolConfig::default(),
            DnsCache::new(DnsConfig::default()),
            1000,
            0,
            100,
            false,
            None,
            std::sync::Arc::new(Vec::new()),
            "ferrum",
            crate::config::BackendEgressPolicy::unrestricted(),
            std::sync::Arc::new(Vec::new()),
            pool_shard_amount,
        );
        crate::plugins::udp_rate_limiting::UdpRateLimiting::new_with_http_client(config, http)
            .expect("udp_rate_limiting constructs")
    }

    pub fn udp_rate_limiting_all_shard_len_calls_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
    ) -> usize {
        plugin.all_shard_len_calls_for_test()
    }

    pub fn udp_rate_limiting_map_len_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
    ) -> usize {
        plugin.map_len_for_test()
    }

    pub fn udp_rate_limiting_seed_client_at_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
        client_ip: &str,
        datagram_size: u64,
        now: std::time::Instant,
    ) {
        plugin.seed_client_at_for_test(client_ip, datagram_size, now);
    }

    /// Seed one client through the production atomic capacity gate with an
    /// explicit cap. False for a previously unseen client at that cap.
    pub fn udp_rate_limiting_seed_client_at_with_cap_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
        client_ip: &str,
        now: std::time::Instant,
        max_entries: usize,
    ) -> bool {
        plugin.seed_client_at_with_cap_for_test(client_ip, 1, now, max_entries)
    }

    /// Run the production sampled/cooldown/at-cap cleanup path with an
    /// explicit cap, WITHOUT arming the periodic sample.
    pub fn udp_rate_limiting_maybe_evict_at_with_cap_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
        now: std::time::Instant,
        max_entries: usize,
    ) -> bool {
        plugin.maybe_evict_at_with_cap_for_test(now, max_entries)
    }

    pub fn udp_rate_limiting_contains_client_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
        client_ip: &str,
    ) -> bool {
        plugin.contains_client_for_test(client_ip)
    }

    /// Exclusive `DashMap::entry` acquisitions on the local/fallback map
    /// (always 0 without `debug_assertions`).
    pub fn udp_rate_limiting_exclusive_entry_calls_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
    ) -> usize {
        plugin.exclusive_entry_calls_for_test()
    }

    /// Opaque handle over the datagram-hook policy fence an established
    /// UDP/DTLS session carries.
    pub struct UdpDatagramPolicyFenceForTest(crate::proxy::udp_proxy::UdpDatagramPolicyFence);

    impl UdpDatagramPolicyFenceForTest {
        /// Whether a session admitted when this fence was built may keep
        /// running its admitted datagram hooks.
        pub fn is_current(&self) -> bool {
            self.0.is_current()
        }
    }

    /// Build the fence a UDP/DTLS session admitted NOW on
    /// `(namespace, proxy_id)` would carry: the store's current epoch and that
    /// proxy's current UDP plugin list.
    pub fn udp_datagram_policy_fence_for_test(
        store: &std::sync::Arc<crate::request_epoch::RequestEpochStore>,
        namespace: &str,
        proxy_id: &str,
    ) -> UdpDatagramPolicyFenceForTest {
        let epoch = store.load();
        let plugins = epoch.plugin_cache.plugins_for_protocol(
            namespace,
            proxy_id,
            crate::plugins::ProxyProtocol::Udp,
        );
        UdpDatagramPolicyFenceForTest(crate::proxy::udp_proxy::UdpDatagramPolicyFence::new(
            std::sync::Arc::clone(store),
            &epoch,
            namespace,
            proxy_id,
            plugins,
        ))
    }

    pub fn udp_rate_limiting_maybe_evict_at_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
        now: std::time::Instant,
    ) -> bool {
        plugin.maybe_evict_at_for_test(now)
    }

    pub fn udp_rate_limiting_epoch_base_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
    ) -> std::time::Instant {
        plugin.epoch_base_for_test()
    }

    /// Tuple view of a UDP rejection diagnostic decision for external regressions.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UdpRejectionWarnDecisionForTest {
        pub emitted: bool,
        pub instance_suppressed: Option<u64>,
        pub global_suppressed: Option<u64>,
    }

    pub fn udp_rate_limiting_record_rejection_warn_detail_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
        global: &crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
        limit_kind: &'static str,
        proxy_id: &str,
        now_ms: u64,
    ) -> UdpRejectionWarnDecisionForTest {
        let detail = plugin
            .record_rate_limit_rejection_warn_detail_for_test(global, limit_kind, proxy_id, now_ms);
        UdpRejectionWarnDecisionForTest {
            emitted: detail.emitted,
            instance_suppressed: detail.instance_suppressed,
            global_suppressed: detail.global_suppressed,
        }
    }

    pub fn udp_rate_limiting_rejection_warn_suppressed_count_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
    ) -> u64 {
        plugin.rejection_warn_suppressed_count_for_test()
    }

    pub fn udp_rate_limiting_reset_rejection_warn_for_test(
        plugin: &crate::plugins::udp_rate_limiting::UdpRateLimiting,
    ) {
        plugin.reset_rate_limit_rejection_warn_for_test();
    }

    // ── plugins/mesh/outbound_registry ───────────────────────────────────────
    /// Reset the process-wide HTTP REGISTRY_ONLY denial-log limiter so a
    /// capture test can observe the next denial line.
    pub fn mesh_outbound_registry_reset_http_deny_warn_for_test() {
        crate::plugins::mesh::outbound_registry::reset_http_deny_warn_for_test();
    }

    /// Emit the HTTP REGISTRY_ONLY denial warning against a caller-owned
    /// limiter and clock (deterministic log-capture coverage).
    pub fn mesh_outbound_registry_warn_http_deny_with_for_test(
        limiter: &crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
        now_ms: u64,
        host: Option<&str>,
        port: Option<u16>,
        listen_port: Option<u16>,
        client_ip: &str,
    ) {
        crate::plugins::mesh::outbound_registry::warn_http_registry_deny_with(
            limiter,
            now_ms,
            host,
            port,
            listen_port,
            client_ip,
            crate::plugins::mesh::outbound_registry::DENY_SOURCE_PLUGIN,
        );
    }

    /// Request-authority split used by `mesh_outbound_registry`.
    pub fn mesh_outbound_registry_split_host_header_for_test(value: &str) -> (&str, Option<u16>) {
        crate::plugins::mesh::outbound_registry::split_host_header(value)
    }

    // ── util/atomic_log_rate_limiter ─────────────────────────────────────────
    pub fn atomic_log_rate_limiter_with_window_for_test(
        window_ms: u64,
    ) -> crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter {
        crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter::with_window_ms(window_ms)
    }

    pub fn atomic_log_rate_limiter_on_event_for_test(
        limiter: &crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
        now_ms: u64,
    ) -> Option<u64> {
        limiter.on_event(now_ms)
    }

    pub fn atomic_log_rate_limiter_suppressed_count_for_test(
        limiter: &crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
    ) -> u64 {
        limiter.suppressed_count_for_test()
    }

    pub fn atomic_log_rate_limiter_reset_for_test(
        limiter: &crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
    ) {
        limiter.reset_for_test();
    }

    pub fn atomic_log_rate_limiter_seed_for_test(
        limiter: &crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
        last_emit_ms: u64,
        suppressed: u64,
    ) {
        limiter.seed_for_test(last_emit_ms, suppressed);
    }

    pub fn atomic_log_rate_limiter_dual_gate_emit_for_test(
        instance: &crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
        global: &crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter,
        now_ms: u64,
    ) -> Option<(u64, u64)> {
        crate::util::atomic_log_rate_limiter::AtomicLogRateLimiter::dual_gate_emit(
            instance, global, now_ms,
        )
    }

    // ── util/json_dup_keys ───────────────────────────────────────────────────
    pub fn json_scan_memo_entry_count_for_test(
        memo: &crate::util::json_dup_keys::JsonScanMemo,
    ) -> usize {
        memo.entry_count_for_test()
    }

    // ── plugins/ws_rate_limiting ─────────────────────────────────────────────
    /// Create a fresh `WsRateLimiting` instance and return its Redis scope key.
    /// Each call returns a key from a new instance (unique UUID prefix), so two
    /// consecutive calls with the same arguments will return different keys.
    pub fn ws_rate_limiter_scope_key(proxy_id: &str, connection_id: u64) -> String {
        use crate::plugins::utils::http_client::PluginHttpClient;
        use crate::plugins::ws_rate_limiting::WsRateLimiting;
        WsRateLimiting::new(&serde_json::json!({}), PluginHttpClient::default())
            .expect("WsRateLimiting::new with empty config must succeed")
            .redis_connection_scope_key(proxy_id, connection_id)
    }

    // ── rate-limit policy isolation (GHSA-gr3x-g777-hm78) ────────────────────
    /// Construct a gRPC method router with an isolated metrics registry.
    pub fn grpc_method_router_with_metrics_registry_for_test(
        config: &serde_json::Value,
        registry: std::sync::Arc<crate::plugins::prometheus_metrics::MetricsRegistry>,
    ) -> Result<crate::plugins::grpc_method_router::GrpcMethodRouter, String> {
        crate::plugins::grpc_method_router::GrpcMethodRouter::new(
            config,
            crate::plugins::PluginHttpClient::default(),
        )
        .map(|plugin| plugin.with_metrics_registry_for_test(registry))
    }

    /// Construct an AI rate limiter with an isolated metrics registry.
    pub fn ai_rate_limiter_with_metrics_registry_for_test(
        config: &serde_json::Value,
        registry: std::sync::Arc<crate::plugins::prometheus_metrics::MetricsRegistry>,
    ) -> Result<crate::plugins::ai_rate_limiter::AiRateLimiter, String> {
        crate::plugins::ai_rate_limiter::AiRateLimiter::new(
            config,
            crate::plugins::PluginHttpClient::default(),
        )
        .map(|plugin| plugin.with_metrics_registry_for_test(registry))
    }

    /// Construct a GraphQL plugin with an isolated metrics registry.
    pub fn graphql_with_metrics_registry_for_test(
        config: &serde_json::Value,
        registry: std::sync::Arc<crate::plugins::prometheus_metrics::MetricsRegistry>,
    ) -> Result<crate::plugins::graphql::GraphqlPlugin, String> {
        crate::plugins::graphql::GraphqlPlugin::new(
            config,
            crate::plugins::PluginHttpClient::default(),
        )
        .map(|plugin| plugin.with_metrics_registry_for_test(registry))
    }

    /// Effective default Redis key prefix for one rate-limit plugin config.
    ///
    /// Returns `None` for local-only configs. Used to prove that two
    /// independent plugin configs of the same type in one namespace do not
    /// share a default Redis key space, and that two replicas of the *same*
    /// config still do.
    pub fn rate_limit_redis_key_prefix(
        plugin_name: &str,
        config: &serde_json::Value,
        config_id: &str,
    ) -> Result<Option<String>, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::graphql::GraphqlPlugin;
        use crate::plugins::grpc_method_router::GrpcMethodRouter;
        use crate::plugins::rate_limiting::RateLimiting;
        use crate::plugins::udp_rate_limiting::UdpRateLimiting;

        let http = PluginHttpClient::default();
        match plugin_name {
            "rate_limiting" => {
                let plugin = RateLimiting::new_with_config_id(config, http, config_id)?;
                Ok(plugin.redis_key_prefix_for_test())
            }
            "graphql" => {
                let plugin = GraphqlPlugin::new_with_config_id(config, http, config_id)?;
                Ok(plugin.redis_key_prefix_for_test())
            }
            "grpc_method_router" => {
                let plugin = GrpcMethodRouter::new_with_config_id(config, http, config_id)?;
                Ok(plugin.redis_key_prefix_for_test())
            }
            "udp_rate_limiting" => {
                let plugin = UdpRateLimiting::new_with_config_id(config, http, config_id)?;
                Ok(plugin.redis_key_prefix_for_test())
            }
            other => Err(format!("unsupported rate-limit plugin: {other}")),
        }
    }

    // ── Redis failure policy (GHSA-87rq-v4hx-8rcq) ───────────────────────────
    /// Effective `redis_failure_policy` for one rate-limit plugin config.
    ///
    /// `None` for local-only configs. Proves the default is fail-closed and
    /// that per-process fallback is only reached by explicit opt-in.
    pub fn rate_limit_redis_failure_policy(
        plugin_name: &str,
        config: &serde_json::Value,
    ) -> Result<Option<RedisFailurePolicy>, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::ai_rate_limiter::AiRateLimiter;
        use crate::plugins::graphql::GraphqlPlugin;
        use crate::plugins::grpc_method_router::GrpcMethodRouter;
        use crate::plugins::rate_limiting::RateLimiting;
        use crate::plugins::udp_rate_limiting::UdpRateLimiting;
        use crate::plugins::ws_rate_limiting::WsRateLimiting;

        let http = PluginHttpClient::default();
        match plugin_name {
            "rate_limiting" => Ok(RateLimiting::new(config, http)?.redis_failure_policy_for_test()),
            "graphql" => Ok(GraphqlPlugin::new(config, http)?.redis_failure_policy_for_test()),
            "grpc_method_router" => {
                Ok(GrpcMethodRouter::new(config, http)?.redis_failure_policy_for_test())
            }
            "udp_rate_limiting" => Ok(UdpRateLimiting::new_with_http_client(config, http)?
                .redis_failure_policy_for_test()),
            "ai_rate_limiter" => {
                Ok(AiRateLimiter::new(config, http)?.redis_failure_policy_for_test())
            }
            "ws_rate_limiting" => {
                Ok(WsRateLimiting::new(config, http)?.redis_failure_policy_for_test())
            }
            other => Err(format!("unsupported rate-limit plugin: {other}")),
        }
    }

    // ── Redis server-clock requirement (`+time`) ─────────────────────────────
    /// Whether one rate-limit plugin's centralized client demands the Redis
    /// server clock, and therefore whether its deployment's ACL must grant
    /// `+time`.
    ///
    /// `None` for a local-only config. Only the three request-quota roots
    /// charge the shared sub-bucket ladder; the token, frame, and datagram
    /// budgets index their windows locally and must not be taken out of service
    /// by an endpoint that withholds `TIME`.
    pub fn rate_limit_redis_requires_server_clock(
        plugin_name: &str,
        config: &serde_json::Value,
    ) -> Result<Option<bool>, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::ai_rate_limiter::AiRateLimiter;
        use crate::plugins::graphql::GraphqlPlugin;
        use crate::plugins::grpc_method_router::GrpcMethodRouter;
        use crate::plugins::rate_limiting::RateLimiting;
        use crate::plugins::udp_rate_limiting::UdpRateLimiting;
        use crate::plugins::ws_rate_limiting::WsRateLimiting;

        let http = PluginHttpClient::default();
        match plugin_name {
            "rate_limiting" => {
                Ok(RateLimiting::new(config, http)?.redis_requires_server_clock_for_test())
            }
            "graphql" => {
                Ok(GraphqlPlugin::new(config, http)?.redis_requires_server_clock_for_test())
            }
            "grpc_method_router" => {
                Ok(GrpcMethodRouter::new(config, http)?.redis_requires_server_clock_for_test())
            }
            "ai_rate_limiter" => {
                Ok(AiRateLimiter::new(config, http)?.redis_requires_server_clock_for_test())
            }
            "ws_rate_limiting" => {
                Ok(WsRateLimiting::new(config, http)?.redis_requires_server_clock_for_test())
            }
            "udp_rate_limiting" => Ok(UdpRateLimiting::new_with_http_client(config, http)?
                .redis_requires_server_clock_for_test()),
            other => Err(format!("unsupported rate-limit plugin: {other}")),
        }
    }

    /// Mark a constructed `rate_limiting` policy's centralized store
    /// unavailable so its next enforcement decision fails closed. `false` when
    /// the policy is local-only and has no client to mark.
    pub fn rate_limiting_mark_redis_unavailable_for_test(
        plugin: &crate::plugins::rate_limiting::RateLimiting,
    ) -> bool {
        plugin.mark_redis_unavailable_for_test()
    }

    /// Refusal a `rate_limiting` policy emits while the centralized store is
    /// unavailable: `Some((status, body))`, or `None` when it degraded to
    /// per-process admission instead of refusing.
    pub async fn rate_limiting_refusal_under_redis_outage(
        config: &serde_json::Value,
        key: &str,
    ) -> Result<Option<(u16, String)>, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::rate_limiting::RateLimiting;

        let plugin = RateLimiting::new(config, PluginHttpClient::default())?;
        Ok(plugin.refusal_under_redis_outage_for_test(key).await)
    }

    /// Construct a rate-limit plugin through the production factory with an
    /// explicit plugin-config id, returning only the admission result.
    ///
    /// Proves the factory actually threads the configured resource id into each
    /// plugin: a blank id must fail closed rather than collapsing sibling
    /// policies onto one shared default Redis key space.
    pub fn create_rate_limit_plugin_with_config_id(
        plugin_name: &str,
        config: &serde_json::Value,
        config_id: Option<&str>,
    ) -> Result<(), String> {
        use crate::plugins::PluginHttpClient;

        crate::plugins::create_plugin_with_http_client_and_config_id(
            plugin_name,
            config,
            PluginHttpClient::default(),
            config_id,
        )
        .map(|_| ())
    }

    // ── plugins/utils/redis_rate_limiter ─────────────────────────────────────
    pub use crate::plugins::utils::redis_rate_limiter::MAX_REDIS_POOL_SIZE;
    pub use crate::plugins::utils::redis_rate_limiter::RedisConfig;
    pub use crate::plugins::utils::redis_rate_limiter::RedisRateLimitClient;
    pub use crate::plugins::utils::redis_rate_limiter::RedisSubBucket;
    pub use crate::plugins::utils::redis_rate_limiter::RedisWindowProgress;
    pub use crate::plugins::utils::redis_rate_limiter::{
        MemoryPolicyScreen, ReplaySetNxReplyError, classify_memory_info,
        classify_replay_set_nx_reply, is_cluster_topology_code, is_cluster_topology_error,
        parse_cluster_enabled,
    };

    // ── plugins/utils/rate_limit (stable local-state lifecycle, issue #4268) ──

    /// Number of live local-state generations retained for one rate-limit
    /// policy identity, or `None` for a plugin that owns no local limiter.
    ///
    /// Dead generations are pruned first, so this doubles as the reclaimability
    /// probe: once every instance for an identity is dropped the count is zero.
    pub fn shared_local_rate_limit_generations_for_test(
        plugin_name: &str,
        namespace: &str,
        config_id: &str,
    ) -> Option<usize> {
        use crate::plugins::utils::rate_limit::{
            AiTokenRateAlgorithm, DynamicHttpRateLimitAlgorithm, UdpRateLimitAlgorithm,
            WsFrameRateAlgorithm, shared_local_limiter_generations_for_test,
        };
        let count =
            match plugin_name {
                "rate_limiting" | "graphql" | "grpc_method_router" => {
                    shared_local_limiter_generations_for_test::<DynamicHttpRateLimitAlgorithm>(
                        namespace,
                        plugin_name,
                        config_id,
                    )
                }
                "ai_rate_limiter" => shared_local_limiter_generations_for_test::<
                    AiTokenRateAlgorithm,
                >(namespace, plugin_name, config_id),
                "ws_rate_limiting" => shared_local_limiter_generations_for_test::<
                    WsFrameRateAlgorithm,
                >(namespace, plugin_name, config_id),
                "udp_rate_limiting" => shared_local_limiter_generations_for_test::<
                    UdpRateLimitAlgorithm,
                >(namespace, plugin_name, config_id),
                _ => return None,
            };
        Some(count)
    }

    /// Build two `rate_limiting` instances on the given policy identities and
    /// report whether they enforce on the same live local state.
    pub fn rate_limiting_shares_local_state_for_test(
        left: (&str, &str, &serde_json::Value),
        right: (&str, &str, &serde_json::Value),
    ) -> Result<bool, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::rate_limiting::RateLimiting;

        let first = RateLimiting::new_with_policy_identity(
            left.2,
            PluginHttpClient::default(),
            left.0,
            left.1,
        )?;
        let second = RateLimiting::new_with_policy_identity(
            right.2,
            PluginHttpClient::default(),
            right.0,
            right.1,
        )?;
        Ok(first.shares_local_state_with(&second))
    }

    /// Whether one Redis-backed policy identity shares local fallback state
    /// when constructed through HTTP clients carrying different namespaces.
    pub fn rate_limiting_shares_across_client_namespaces_for_test(
        config: &serde_json::Value,
        policy_namespace: &str,
        config_id: &str,
        first_client_namespace: &str,
        second_client_namespace: &str,
    ) -> Result<bool, String> {
        use crate::config::PoolConfig;
        use crate::dns::{DnsCache, DnsConfig};
        use crate::plugins::PluginHttpClient;
        use crate::plugins::rate_limiting::RateLimiting;

        let client = |namespace: &str| {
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
                0,
            )
        };
        let first = RateLimiting::new_with_policy_identity(
            config,
            client(first_client_namespace),
            policy_namespace,
            config_id,
        )?;
        let second = RateLimiting::new_with_policy_identity(
            config,
            client(second_client_namespace),
            policy_namespace,
            config_id,
        )?;
        Ok(first.shares_local_state_with(&second))
    }

    /// Whether two identityless standalone `rate_limiting` instances share
    /// local state. They must not: production
    /// [`crate::plugin_cache::PluginCache`] paths always attach a validated
    /// stable identity, and identityless instances cannot share or mutate a live
    /// production policy's counters.
    pub fn standalone_rate_limiting_shares_state_for_test(
        config: &serde_json::Value,
    ) -> Result<bool, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::rate_limiting::RateLimiting;

        let first = RateLimiting::new(config, PluginHttpClient::default())?;
        let second = RateLimiting::new(config, PluginHttpClient::default())?;
        Ok(first.shares_local_state_with(&second))
    }

    /// [`rate_limiting_shares_local_state_for_test`] for `graphql`.
    pub fn graphql_shares_local_state_for_test(
        left: (&str, &str, &serde_json::Value),
        right: (&str, &str, &serde_json::Value),
    ) -> Result<bool, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::graphql::GraphqlPlugin;

        let first = GraphqlPlugin::new_with_policy_identity(
            left.2,
            PluginHttpClient::default(),
            left.0,
            left.1,
        )?;
        let second = GraphqlPlugin::new_with_policy_identity(
            right.2,
            PluginHttpClient::default(),
            right.0,
            right.1,
        )?;
        Ok(first.shares_local_state_with(&second))
    }

    /// [`rate_limiting_shares_local_state_for_test`] for `grpc_method_router`.
    pub fn grpc_method_router_shares_local_state_for_test(
        left: (&str, &str, &serde_json::Value),
        right: (&str, &str, &serde_json::Value),
    ) -> Result<bool, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::grpc_method_router::GrpcMethodRouter;

        let first = GrpcMethodRouter::new_with_policy_identity(
            left.2,
            PluginHttpClient::default(),
            left.0,
            left.1,
        )?;
        let second = GrpcMethodRouter::new_with_policy_identity(
            right.2,
            PluginHttpClient::default(),
            right.0,
            right.1,
        )?;
        Ok(first.shares_local_state_with(&second))
    }

    /// [`rate_limiting_shares_local_state_for_test`] for `ai_rate_limiter`.
    pub fn ai_rate_limiter_shares_local_state_for_test(
        left: (&str, &str, &serde_json::Value),
        right: (&str, &str, &serde_json::Value),
    ) -> Result<bool, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::ai_rate_limiter::AiRateLimiter;

        let first = AiRateLimiter::new_with_policy_identity(
            left.2,
            PluginHttpClient::default(),
            left.0,
            left.1,
        )?;
        let second = AiRateLimiter::new_with_policy_identity(
            right.2,
            PluginHttpClient::default(),
            right.0,
            right.1,
        )?;
        Ok(first.shares_local_state_with(&second))
    }

    /// [`rate_limiting_shares_local_state_for_test`] for `udp_rate_limiting`.
    pub fn udp_rate_limiting_shares_local_state_for_test(
        left: (&str, &str, &serde_json::Value),
        right: (&str, &str, &serde_json::Value),
    ) -> Result<bool, String> {
        use crate::plugins::PluginHttpClient;
        use crate::plugins::udp_rate_limiting::UdpRateLimiting;

        let first = UdpRateLimiting::new_with_policy_identity(
            left.2,
            PluginHttpClient::default(),
            left.0,
            left.1,
        )?;
        let second = UdpRateLimiting::new_with_policy_identity(
            right.2,
            PluginHttpClient::default(),
            right.0,
            right.1,
        )?;
        Ok(first.shares_local_state_with(&second))
    }

    /// Build a `ws_rate_limiting` instance bound to a stable policy identity.
    pub fn ws_rate_limiting_with_policy_identity_for_test(
        config: &serde_json::Value,
        namespace: &str,
        config_id: &str,
    ) -> Result<crate::plugins::ws_rate_limiting::WsRateLimiting, String> {
        use crate::plugins::PluginHttpClient;

        crate::plugins::ws_rate_limiting::WsRateLimiting::new_with_policy_identity(
            config,
            PluginHttpClient::default(),
            namespace,
            config_id,
        )
    }

    /// Charge one frame at `now` and report whether the local bucket admitted it.
    pub fn ws_rate_limiting_charge_frame_for_test(
        plugin: &crate::plugins::ws_rate_limiting::WsRateLimiting,
        connection_id: u64,
        now: std::time::Instant,
    ) -> bool {
        plugin.charge_frame_locally_at_for_test(connection_id, now)
    }

    /// Whether `connection_id` still has retained local frame state.
    pub fn ws_rate_limiting_contains_connection_for_test(
        plugin: &crate::plugins::ws_rate_limiting::WsRateLimiting,
        connection_id: u64,
    ) -> bool {
        plugin.contains_connection_for_test(connection_id)
    }

    /// `ws_rate_limiting`'s production hard cap on resident local/fallback keys.
    pub fn ws_rate_limiting_max_state_entries_for_test() -> usize {
        crate::plugins::ws_rate_limiting::WsRateLimiting::max_state_entries_for_test()
    }

    /// Seed one connection's local frame state at `now`, bypassing the cap.
    pub fn ws_rate_limiting_seed_connection_for_test(
        plugin: &crate::plugins::ws_rate_limiting::WsRateLimiting,
        connection_id: u64,
        now: std::time::Instant,
    ) {
        plugin.seed_connection_at_for_test(connection_id, now);
    }

    /// Whether the production capacity gate admits `connection_id` at `now`.
    /// Returns false only for a previously unseen key while the map is full.
    pub fn ws_rate_limiting_admits_at_production_cap_for_test(
        plugin: &crate::plugins::ws_rate_limiting::WsRateLimiting,
        connection_id: u64,
        now: std::time::Instant,
    ) -> bool {
        plugin.seed_connection_at_with_cap_for_test(
            connection_id,
            now,
            crate::plugins::ws_rate_limiting::WsRateLimiting::max_state_entries_for_test(),
        )
    }

    /// Run the production capacity/periodic eviction gate at `now`, as every
    /// frame does before admission.
    pub fn ws_rate_limiting_maybe_evict_at_for_test(
        plugin: &crate::plugins::ws_rate_limiting::WsRateLimiting,
        now: std::time::Instant,
    ) -> bool {
        plugin.maybe_evict_at_for_test(now)
    }

    /// Whether two `ws_rate_limiting` instances enforce on the same live state.
    pub fn ws_rate_limiting_shares_local_state_for_test(
        left: &crate::plugins::ws_rate_limiting::WsRateLimiting,
        right: &crate::plugins::ws_rate_limiting::WsRateLimiting,
    ) -> bool {
        left.shares_local_state_with(right)
    }

    /// Run the production full-reload plugin-cache path: build a candidate
    /// generation against the currently published one, then publish it
    /// atomically. Mirrors `ProxyState::update_config`.
    pub fn plugin_cache_full_reload_for_test(
        cache: &crate::plugin_cache::PluginCache,
        config: &crate::config::types::GatewayConfig,
    ) -> Result<(), String> {
        let inner = cache.build_inner_with_existing_client(config)?;
        cache.store_inner(inner);
        Ok(())
    }

    // ── plugins/utils/rate_limit (Redis failure policy) ──────────────────────
    pub use crate::plugins::utils::rate_limit::{RedisFailurePolicy, parse_redis_failure_policy};

    /// Redis key a rate-limit window bucket would use, for hash-tag coverage.
    pub fn redis_slot_key(config: RedisConfig, rate_key: &str, suffix: &[&str]) -> String {
        RedisRateLimitClient::new(config, None, false, None)
            .expect("construction without a CA path must succeed")
            .make_slot_key(rate_key, suffix)
    }

    pub fn redis_config_url_with_ip(config: &RedisConfig, ip: std::net::IpAddr) -> String {
        config.url_with_resolved_ip(ip)
    }

    /// Username/password observed on the [`redis::Client`] built from `config + url`.
    ///
    /// Returns `(username, password)` as parsed/injected by `build_client`. Tests
    /// use this to assert that explicit `username`/`password` fields override the
    /// userinfo encoded in `RedisConfig::url`, and that URL-embedded creds flow
    /// through when the explicit fields are `None`.
    pub fn redis_client_credentials(
        config: RedisConfig,
        url: &str,
    ) -> Result<(Option<String>, Option<String>), String> {
        let client = RedisRateLimitClient::new(config, None, false, None)
            .expect("construction without a CA path must succeed");
        let redis_client = client.build_client(url).map_err(|e| e.to_string())?;
        let info = redis_client.get_connection_info();
        Ok((
            info.redis_settings().username().map(|s| s.to_string()),
            info.redis_settings().password().map(|s| s.to_string()),
        ))
    }

    /// Whether the built Redis TLS address has `insecure = true`.
    ///
    /// Used to assert that a caller-supplied `#insecure` fragment cannot disable
    /// verification unless `tls_no_verify` (`FERRUM_TLS_NO_VERIFY`) is set.
    pub fn redis_client_tls_insecure(
        config: RedisConfig,
        url: &str,
        tls_no_verify: bool,
    ) -> Result<bool, String> {
        let client = RedisRateLimitClient::new(config, None, tls_no_verify, None)?;
        let redis_client = client.build_client(url).map_err(|e| e.to_string())?;
        match redis_client.get_connection_info().addr() {
            redis::ConnectionAddr::TcpTls { insecure, .. } => Ok(*insecure),
            other => Err(format!("expected Redis TcpTls address, got {other:?}")),
        }
    }

    /// Whether the client built from `config + url` sets `TCP_NODELAY`.
    pub fn redis_client_tcp_nodelay(
        config: RedisConfig,
        url: &str,
        tls_no_verify: bool,
    ) -> Result<bool, String> {
        let client = RedisRateLimitClient::new(config, None, tls_no_verify, None)?;
        let redis_client = client.build_client(url).map_err(|e| e.to_string())?;
        Ok(redis_client.get_connection_info().tcp_settings().nodelay())
    }

    /// A request-quota client: the kind that screens `TIME` on every connection
    /// and charges the shared sub-bucket ladder.
    pub fn redis_rate_limit_client_for_test(config: RedisConfig) -> RedisRateLimitClient {
        RedisRateLimitClient::for_request_quota(config, None, false, None)
            .expect("construction without a CA path must succeed")
    }

    /// A client for a consumer that reads no server clock (caches, `SET NX EX`
    /// markers, token/frame/datagram budgets): no `TIME` probe, and the quota
    /// ladder refuses on it.
    pub fn redis_client_without_server_clock_for_test(config: RedisConfig) -> RedisRateLimitClient {
        RedisRateLimitClient::new(config, None, false, None)
            .expect("construction without a CA path must succeed")
    }

    /// Build a redis-rs client from an already-constructed Ferrum wrapper.
    pub fn redis_build_client(client: &RedisRateLimitClient, url: &str) -> Result<(), String> {
        client
            .build_client(url)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Deterministic Redis sliding-window index + elapsed fraction for tests.
    pub fn redis_window_progress_at(
        now: std::time::Duration,
        window_seconds: u64,
    ) -> RedisWindowProgress {
        RedisRateLimitClient::window_progress_at(now, window_seconds)
    }

    /// Live-clock Redis sliding-window progress (single timestamp sample).
    pub fn redis_window_progress(window_seconds: u64) -> RedisWindowProgress {
        RedisRateLimitClient::window_progress(window_seconds)
    }

    /// Deterministic Redis request-quota sub-bucket for a captured epoch offset.
    ///
    /// Wall-clock functional coverage places its requests with THIS derivation
    /// rather than a hand-rolled epoch division, so a scenario cannot claim a
    /// placement the limiter does not actually use.
    pub fn redis_sub_bucket_at(now: std::time::Duration, window_seconds: u64) -> RedisSubBucket {
        RedisRateLimitClient::sub_bucket_at(now, window_seconds)
    }

    // ── config/db_loader ─────────────────────────────────────────────────────
    pub use crate::config::db_loader::{
        DbPoolConfig, SqlReconnectTopology, SqlReconnectTransitionTestHooks,
    };
    pub use crate::config::db_tls_snapshot::SqlTlsSnapshot;

    /// Install (or clear) SQL reconnect transition test hooks on one store.
    pub fn database_store_set_reconnect_transition_hooks_for_test(
        store: &crate::config::db_loader::DatabaseStore,
        hooks: Option<SqlReconnectTransitionTestHooks>,
    ) {
        store.set_reconnect_transition_hooks_for_test(hooks);
    }

    /// Drive a failover-topology reconnect without the primary-first probe in
    /// `try_failover_reconnect` (issue #3001 transition serialization tests).
    pub async fn database_store_reconnect_as_failover_for_test(
        store: &crate::config::db_loader::DatabaseStore,
        db_url: &str,
    ) -> Result<(), anyhow::Error> {
        store.reconnect_as_failover(db_url).await
    }

    /// Re-arm `DatabaseStore`'s offline-bootstrap deferred-migration flag so
    /// reconnect tests can make a failback's deferred migrations run (and
    /// fail) against the staged primary pool (issue #7033).
    pub fn database_store_set_migrations_pending_for_test(
        store: &crate::config::db_loader::DatabaseStore,
        pending: bool,
    ) {
        store.set_migrations_pending_for_test(pending);
    }

    /// Fail `DatabaseStore::latest_change_sequence` so live-apply tests can
    /// prove `sequence_unavailable` after a durable commit (issue #3926).
    pub fn database_store_set_latest_change_sequence_fault_for_test(
        store: &crate::config::db_loader::DatabaseStore,
        fail: bool,
    ) {
        store.set_latest_change_sequence_fault_for_test(fail);
    }

    /// Run the database-mode full-reload helper. Proves the reload still
    /// publishes when the `config_changes` watermark read fails, so the repair
    /// path is not gated on the same corrupt field (issue #4530). Returns the
    /// loaded config and the cursor sequence the reload committed.
    pub async fn database_mode_load_full_config_with_sequence_for_test(
        db: &std::sync::Arc<dyn crate::config::db_backend::DatabaseBackend>,
        namespace: &str,
    ) -> Result<(crate::config::types::GatewayConfig, u64), anyhow::Error> {
        let (config, cursor) =
            crate::modes::database::load_full_config_with_sequence(db, namespace).await?;
        Ok((config, cursor.sequence))
    }

    // ── config/mongo_store: Admin write-topology / publication test seams ────
    pub use crate::config::mongo_store::{
        AdmissionFence as MongoAdmissionFence, AdmissionFenceProbe as MongoAdmissionFenceProbe,
        AdmissionFenceReason as MongoAdmissionFenceReason, MongoReconnectTopology,
        MongoReconnectTransitionTestHooks,
    };

    // External test crates only: mirror production `config_changes` shapes without
    // widening `ferrum_edge::config::mongo_store` public API.
    /// Canonical `config_changes.operation` values for external unit tests.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MongoConfigChangeOp {
        Upsert,
        Delete,
    }

    /// Typed `config_changes` row decoded by incremental polling.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MongoConfigChangeRecord {
        pub sequence: u64,
        pub resource_type: String,
        pub resource_id: String,
        pub operation: MongoConfigChangeOp,
    }

    /// Decode one `config_changes` document using the production decoder.
    pub fn decode_mongo_config_change_record(
        doc: &mongodb::bson::Document,
    ) -> Result<MongoConfigChangeRecord, anyhow::Error> {
        let change = crate::config::mongo_store::decode_mongo_config_change_record(doc)?;
        Ok(MongoConfigChangeRecord {
            sequence: change.sequence,
            resource_type: change.resource_type,
            resource_id: change.resource_id,
            operation: match change.operation {
                crate::config::mongo_store::MongoConfigChangeOp::Upsert => {
                    MongoConfigChangeOp::Upsert
                }
                crate::config::mongo_store::MongoConfigChangeOp::Delete => {
                    MongoConfigChangeOp::Delete
                }
            },
        })
    }

    /// Convert an `anyhow::Error` back into `mongodb::error::Error`,
    /// preserving any underlying driver error and its transaction retry labels.
    pub fn mongo_anyhow_to_error(error: anyhow::Error) -> mongodb::error::Error {
        crate::config::mongo_store::anyhow_to_mongo_error(error)
    }

    /// Variant preserving typed application errors inside `anyhow::Error` when
    /// no underlying `mongodb::error::Error` is in the chain.
    pub fn mongo_anyhow_to_error_preserving_anyhow(error: anyhow::Error) -> mongodb::error::Error {
        crate::config::mongo_store::anyhow_to_mongo_error_preserving_anyhow(error)
    }

    /// Test wrapper for `MongoChangeLogCompactionGate` per-namespace stride throttling.
    #[derive(Default)]
    pub struct MongoChangeLogCompactionGateForTest(
        crate::config::mongo_store::MongoChangeLogCompactionGate,
    );

    impl MongoChangeLogCompactionGateForTest {
        pub fn record_writes(&mut self, count: u64) {
            self.0.record_writes(count);
        }

        pub fn should_check(&self, stride: u64) -> bool {
            self.0.should_check(stride)
        }

        pub fn mark_checked(&mut self) {
            self.0.mark_checked();
        }
    }

    /// Lazy Mongo store (no live MongoDB) for topology publication tests.
    pub fn mongo_store_new_unconnected_for_test(
        failover_urls: Vec<String>,
    ) -> Result<crate::config::mongo_store::MongoStore, anyhow::Error> {
        crate::config::mongo_store::MongoStore::new_unconnected_for_test(failover_urls)
    }

    /// Publish through Mongo's production Admin+admission fail-fast gates.
    pub async fn mongo_store_try_publish_reconnected_bundle_for_test(
        store: &crate::config::mongo_store::MongoStore,
        database_name: &str,
        topology: MongoReconnectTopology,
        url_redacted: &str,
    ) -> Result<(), anyhow::Error> {
        store
            .try_publish_reconnected_bundle_for_test(database_name, topology, url_redacted)
            .await
    }

    /// Install (or clear) Mongo reconnect publication test hooks.
    pub fn mongo_store_set_reconnect_transition_hooks_for_test(
        store: &crate::config::mongo_store::MongoStore,
        hooks: Option<MongoReconnectTransitionTestHooks>,
    ) {
        store.set_reconnect_transition_hooks_for_test(hooks);
    }

    /// Simulate an in-flight admission generation pin without talking to Mongo.
    pub async fn mongo_store_acquire_connection_generation_pin_for_test(
        store: &crate::config::mongo_store::MongoStore,
    ) -> tokio::sync::OwnedRwLockReadGuard<()> {
        store.acquire_connection_generation_pin_for_test().await
    }

    /// Retain an mTLS DNS admission fence exactly as an uncertain single-call
    /// guard's Drop does, handing over a real generation read pin (#7031).
    pub async fn mongo_store_retain_mtls_dns_admission_fence_for_test(
        store: &crate::config::mongo_store::MongoStore,
        namespace: &str,
        owner: &str,
    ) {
        store
            .retain_mtls_dns_admission_fence_for_test(namespace, owner)
            .await;
    }

    /// Register a live multi-step persistent admission pin (holding the
    /// generation read pin); `uncertain` marks an unknown borrowed outcome
    /// (#7031).
    pub async fn mongo_store_insert_persistent_admission_pin_for_test(
        store: &crate::config::mongo_store::MongoStore,
        namespace: &str,
        guard_owner: &str,
        uncertain: bool,
    ) {
        store
            .insert_persistent_admission_pin_for_test(namespace, guard_owner, uncertain)
            .await;
    }

    /// Explicit per-namespace mTLS DNS admission fence state (no I/O).
    pub fn mongo_store_mtls_dns_admission_fence(
        store: &crate::config::mongo_store::MongoStore,
        namespace: &str,
    ) -> crate::config::mongo_store::AdmissionFence {
        store.mtls_dns_admission_fence(namespace)
    }

    /// The fail-closed fence gate admission runs under its generation pin.
    pub fn mongo_store_ensure_mtls_dns_admission_unfenced_for_test(
        store: &crate::config::mongo_store::MongoStore,
        namespace: &str,
    ) -> Result<(), anyhow::Error> {
        store.ensure_mtls_dns_admission_unfenced_for_test(namespace)
    }

    /// Apply one exit-probe outcome to every retained fence on `namespace`
    /// through the production decision; returns how many were cleared.
    pub fn mongo_store_apply_mtls_dns_admission_fence_probe_for_test(
        store: &crate::config::mongo_store::MongoStore,
        namespace: &str,
        probe: crate::config::mongo_store::AdmissionFenceProbe,
    ) -> usize {
        store.apply_mtls_dns_admission_fence_probe_for_test(namespace, probe)
    }

    /// Active published Mongo database name (white-box accessor).
    pub fn mongo_store_published_database_name_for_test(
        store: &crate::config::mongo_store::MongoStore,
    ) -> String {
        store.published_database_name_for_test()
    }

    // ── config/batch_atomicity ───────────────────────────────────────────────
    pub use crate::config::batch_atomicity::{AtomicBatchFault, AtomicBatchPhase};

    /// Install (or clear, with `None`) a deterministic failure point inside the
    /// atomic `POST /batch` graph write for one namespace.
    ///
    /// Fault injection is how the all-or-nothing claim is actually exercised:
    /// a duplicate key can only fail where the duplicate is, while these faults
    /// reach every dependency phase and every chunk boundary. Keyed per
    /// namespace so tests sharing a process cannot perturb each other. Always
    /// clear the fault when the test finishes.
    pub fn set_atomic_batch_fault_for_test(namespace: &str, fault: Option<AtomicBatchFault>) {
        crate::config::batch_atomicity::set_atomic_batch_fault(namespace, fault);
    }

    /// Install (or clear, with `None`) a deterministic `POST /batch`
    /// reference-check failure for one namespace. The injected detail is
    /// treated as a raw persistence error so tests can prove it is redacted
    /// to the shared 503 `db_error_response` body. Always clear the fault when
    /// the test finishes.
    pub fn set_batch_reference_check_fault_for_test(namespace: &str, detail: Option<&str>) {
        crate::admin::set_batch_reference_check_fault(namespace, detail);
    }

    pub use crate::config::namespace_registry::NamespaceRegistryPhase;

    /// Install (or clear) one deterministic namespace-registry transaction
    /// abort. The production module keeps this installer crate-private; only
    /// external tests reach it through this explicitly test-only seam.
    pub fn set_namespace_registry_fault_for_test(
        namespace: &str,
        phase: Option<NamespaceRegistryPhase>,
    ) {
        crate::config::namespace_registry::set_namespace_registry_fault(namespace, phase);
    }

    /// Lower the incremental poll's change-row cap for one namespace so a
    /// small fixture can saturate it and exercise the full-reload fallback.
    /// `None` restores the default. Always clear it when the test finishes.
    pub fn set_change_log_max_rows_for_test(namespace: &str, max_rows: Option<usize>) {
        crate::config::db_backend::set_change_log_max_rows(namespace, max_rows);
    }

    /// Shrink the per-chunk write size for one namespace so a small fixture can
    /// still cross a chunk boundary. `None` restores the backend default.
    pub fn set_atomic_batch_chunk_size_for_test(namespace: &str, chunk_size: Option<usize>) {
        crate::config::batch_atomicity::set_atomic_batch_chunk_size(namespace, chunk_size);
    }

    pub async fn await_pool_connect_with_timeout<F, T>(
        timeout_seconds: u64,
        connect: F,
    ) -> Result<T, sqlx::Error>
    where
        F: std::future::Future<Output = Result<T, sqlx::Error>>,
    {
        crate::config::db_loader::await_pool_connect_with_timeout(timeout_seconds, connect).await
    }

    pub fn effective_pool_connect_timeout_seconds(db_type: &str, configured_seconds: u64) -> u64 {
        crate::config::db_loader::effective_pool_connect_timeout_seconds(
            db_type,
            configured_seconds,
        )
    }

    pub fn db_code_is_transient(code: &str, is_sqlite: bool) -> bool {
        crate::config::db_loader::is_transient_database_code(code, is_sqlite)
    }

    pub fn db_mongo_error_is_transient(error: &mongodb::error::Error) -> bool {
        crate::config::db_loader::is_transient_mongo_load_error(error)
    }

    pub fn db_mysql_error_number_is_transient(number: u16) -> bool {
        crate::config::db_loader::is_transient_mysql_error_number(number)
    }

    /// Build the exact error shape `mysql_transaction_isolation` returns when
    /// both the `@@transaction_isolation` and `@@tx_isolation` reads fail, so a
    /// test can pin that a transient MySQL disconnect during that read stays
    /// backup-eligible. `mysql_transaction_isolation` itself needs a live
    /// transaction, so this reuses the production wrapper to avoid drift.
    pub fn db_wrap_mysql_isolation_read_error(
        primary_error: &sqlx::Error,
        fallback_error: sqlx::Error,
    ) -> anyhow::Error {
        crate::config::db_loader::wrap_mysql_isolation_read_error(primary_error, fallback_error)
    }

    pub fn parse_scheme(s: &str) -> Result<BackendScheme, String> {
        crate::config::db_loader::parse_scheme(s)
    }

    pub fn parse_auth_mode(s: &str) -> Result<AuthMode, String> {
        crate::config::db_loader::parse_auth_mode(s)
    }

    pub fn parse_plugin_scope(s: &str) -> Result<crate::config::types::PluginScope, String> {
        crate::config::db_loader::parse_plugin_scope(s)
    }

    pub const MYSQL_STRICT_MODE_SQL: &str = crate::config::db_loader::MYSQL_STRICT_MODE_SQL;

    pub fn lock_wait_timeout_sql(timeout_seconds: u64, is_mysql: bool) -> Option<String> {
        crate::config::db_loader::lock_wait_timeout_sql(timeout_seconds, is_mysql)
    }

    pub fn statement_timeout_sql(
        timeout_seconds: u64,
        is_postgres: bool,
        is_mysql: bool,
    ) -> Option<String> {
        crate::config::db_loader::statement_timeout_sql(timeout_seconds, is_postgres, is_mysql)
    }

    pub fn is_config_validation_rejection(error: &anyhow::Error) -> bool {
        crate::config::validation_pipeline::is_config_validation_rejection(error)
    }

    pub fn is_row_decode_rejection(error: &anyhow::Error) -> bool {
        crate::config::db_loader::is_row_decode_rejection(error)
    }

    pub fn row_decode_rejection_error(
        resource_type: &'static str,
        resource_id: Option<&str>,
        message: &str,
    ) -> anyhow::Error {
        anyhow::Error::new(crate::config::db_loader::RowDecodeRejection {
            stored_as: crate::config::db_loader::SQL_ROW,
            resource_type,
            resource_id: resource_id.map(str::to_string),
            reason: message.to_string(),
        })
    }

    pub fn is_poll_validation_rejection(error: &anyhow::Error) -> bool {
        crate::modes::is_poll_validation_rejection(error)
    }

    pub async fn record_config_validation_rejection(
        db: &std::sync::Arc<dyn crate::config::db_backend::DatabaseBackend>,
        db_available: &std::sync::atomic::AtomicBool,
        config_rejected: &std::sync::atomic::AtomicBool,
        err: &anyhow::Error,
        context: &str,
    ) {
        crate::modes::record_config_validation_rejection(
            db,
            db_available,
            config_rejected,
            err,
            context,
        )
        .await
    }

    // ── config/mongo_store: classic (DocumentDB) migration-lease builders ─────
    // The `$$NOW` aggregation pipeline is the primary skew-immune lease mode for
    // real MongoDB; DocumentDB does not support pipeline-form updates, so the
    // lease falls back to these classic client-time operator updates. These
    // re-exports pin the pure builder shapes without a live backend. Millis are
    // taken as `i64` so tests stay deterministic (no `DateTime::now()`).
    pub fn mongo_migration_lease_duration_millis() -> i64 {
        crate::config::mongo_store::MongoStore::migration_lease_duration_millis()
    }

    pub fn mongo_migration_lease_acquire_filter_classic(
        owner: &str,
        client_now_millis: i64,
    ) -> mongodb::bson::Document {
        crate::config::mongo_store::MongoStore::migration_lease_acquire_filter_classic(
            owner,
            mongodb::bson::DateTime::from_millis(client_now_millis),
        )
    }

    pub fn mongo_migration_lease_acquire_update_classic(
        owner: &str,
        client_now_millis: i64,
    ) -> mongodb::bson::Document {
        crate::config::mongo_store::MongoStore::migration_lease_acquire_update_classic(
            owner,
            mongodb::bson::DateTime::from_millis(client_now_millis),
        )
    }

    pub fn mongo_migration_lease_renew_update_classic(
        client_now_millis: i64,
    ) -> mongodb::bson::Document {
        crate::config::mongo_store::MongoStore::migration_lease_renew_update_classic(
            mongodb::bson::DateTime::from_millis(client_now_millis),
        )
    }

    pub fn mongo_mtls_dns_admission_lock_filter(
        namespace: &str,
        owner: &str,
    ) -> mongodb::bson::Document {
        crate::config::mongo_store::MongoStore::mtls_dns_admission_lock_filter(namespace, owner)
    }

    pub fn mongo_mtls_dns_admission_lock_update(
        owner: &str,
        client_now_millis: i64,
    ) -> mongodb::bson::Document {
        crate::config::mongo_store::MongoStore::mtls_dns_admission_lock_update(
            owner,
            mongodb::bson::DateTime::from_millis(client_now_millis),
        )
    }

    pub fn mongo_mtls_dns_admission_drop_must_retain(
        mutation_started: bool,
        outcome_settled: bool,
    ) -> bool {
        crate::config::mongo_store::MongoStore::mtls_dns_admission_drop_must_retain_for_test(
            mutation_started,
            outcome_settled,
        )
    }

    pub fn admin_mtls_dns_admission_drop_should_release(
        mutation_started: bool,
        outcome_settled: bool,
    ) -> bool {
        crate::admin::mtls_dns_admission_drop_should_release_for_test(
            mutation_started,
            outcome_settled,
        )
    }

    /// Drives the shared admin mTLS DNS admission hold state (single-mutation
    /// state plus the multi-phase restore phase) the way the restore flow
    /// does, so external tests can assert when guard Drop releases the
    /// durable fence (issue #7032).
    pub struct AdminMtlsDnsAdmissionHoldProbe(
        std::sync::Arc<crate::admin::MtlsDnsAdmissionHoldState>,
    );

    impl Default for AdminMtlsDnsAdmissionHoldProbe {
        fn default() -> Self {
            Self(std::sync::Arc::new(
                crate::admin::MtlsDnsAdmissionHoldState::new(),
            ))
        }
    }

    impl AdminMtlsDnsAdmissionHoldProbe {
        pub fn new() -> Self {
            Self::default()
        }

        pub async fn run_mutation<T, F>(&self, mutation: F) -> T
        where
            F: std::future::Future<Output = T>,
        {
            self.0.run_mutation(mutation).await
        }

        pub async fn run_restore_clear<T, E, F>(&self, clear: F) -> Result<T, E>
        where
            F: std::future::Future<Output = Result<T, E>>,
        {
            self.0.run_restore_clear(clear).await
        }

        pub async fn run_restore_import<T, F>(
            &self,
            import: F,
            succeeded: impl FnOnce(&T) -> bool,
        ) -> T
        where
            F: std::future::Future<Output = T>,
        {
            self.0.run_restore_import(import, succeeded).await
        }

        pub async fn run_restore_rollback<T, E, F>(&self, rollback: F) -> Result<T, E>
        where
            F: std::future::Future<Output = Result<T, E>>,
        {
            self.0.run_restore_rollback(rollback).await
        }

        /// Mirror the restore flow's explicit `Cleared` transitions (ambiguous
        /// atomic clear, or a lost lease during a clear that may have removed
        /// rows).
        pub fn mark_restore_cleared(&self) {
            self.0.mark_restore_cleared_for_test();
        }

        /// Mirror the restore flow's explicit failed-import transition (lease
        /// lost during import; the same guard carries the rollback).
        pub fn mark_restore_import_failed(&self) {
            self.0.mark_restore_import_failed_for_test();
        }

        /// Whether `MtlsDnsAdmissionGuardLifecycle::drop` would release the
        /// durable fence in the current state.
        pub fn drop_releases(&self) -> bool {
            self.0.release_on_drop()
        }
    }

    /// Abandon a restore's lost-lease recovery while its namespace lease
    /// reacquisition is pending (issue #7062). Returns the abandoned restore
    /// guard owner. See `admin::abandon_restore_lost_lease_recovery_for_test`.
    pub async fn admin_abandon_restore_lost_lease_recovery_for_test(
        db: std::sync::Arc<dyn crate::config::db_backend::DatabaseBackend>,
        namespace: &str,
        after_import: bool,
    ) -> Result<String, anyhow::Error> {
        crate::admin::abandon_restore_lost_lease_recovery_for_test(db, namespace, after_import)
            .await
    }

    pub fn admin_mtls_dns_admission_contention_response(
        raw_backend_detail: &str,
    ) -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
        let error = crate::config::db_backend::mark_mtls_dns_admission_unavailable(
            anyhow::anyhow!(raw_backend_detail.to_string()),
        );
        crate::admin::crud::consumer_persist_error_response(&error)
    }

    pub fn admin_consumer_persistence_response_for_test(
        raw_backend_detail: &str,
    ) -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
        let error = anyhow::anyhow!(raw_backend_detail.to_string());
        crate::admin::crud::consumer_persist_error_response(&error)
    }

    pub fn admin_batch_persistence_message_for_test(raw_backend_detail: &str) -> String {
        let error = anyhow::anyhow!(raw_backend_detail.to_string());
        crate::admin::payload_persist_error_message(&error)
    }

    pub fn admin_recovery_persistence_message_for_test(raw_backend_detail: &str) -> String {
        let error = anyhow::anyhow!(raw_backend_detail.to_string());
        crate::admin::redacted_recovery_error_message(
            "external_recovery_regression",
            "failed to clear existing config",
            &error,
        )
    }

    pub fn admin_database_error_body_for_test(raw_backend_detail: &str) -> serde_json::Value {
        crate::admin::db_error_response(&raw_backend_detail)
    }

    pub fn admin_wrapped_mtls_conflict_message_for_test(raw_backend_detail: &str) -> String {
        let conflict = crate::config::db_backend::MtlsDnsIdentityConflict::new(vec![
            "consumers edge-a and edge-b share mTLS DNS identity svc.internal".to_string(),
        ]);
        let error = anyhow::Error::new(conflict).context(raw_backend_detail.to_string());
        crate::admin::payload_persist_error_message(&error)
    }

    pub fn admin_wrapped_mtls_conflict_response_for_test(
        raw_backend_detail: &str,
    ) -> hyper::Response<http_body_util::Full<bytes::Bytes>> {
        let conflict = crate::config::db_backend::MtlsDnsIdentityConflict::new(vec![
            "consumers edge-a and edge-b share mTLS DNS identity svc.internal".to_string(),
        ]);
        let error = anyhow::Error::new(conflict).context(raw_backend_detail.to_string());
        crate::admin::crud::consumer_persist_error_response(&error)
    }

    pub fn admin_throttle_conflict_message_for_test(raw_backend_detail: &str) -> String {
        let conflict =
            crate::config::db_backend::TcpConnectionThrottleAttachmentConflict::new(vec![
                "PluginConfig 'throttle-a' cannot attach to UDP proxy 'edge-a'".to_string(),
            ]);
        let error = anyhow::Error::new(conflict).context(raw_backend_detail.to_string());
        crate::admin::payload_persist_error_message(&error)
    }

    pub fn admin_proxy_route_conflict_message_for_test(raw_backend_detail: &str) -> String {
        let error = anyhow::anyhow!(
            "{}: {}",
            crate::config::db_backend::PROXY_ROUTE_CONFLICT_ERROR,
            raw_backend_detail
        );
        crate::admin::payload_persist_error_message(&error)
    }

    pub fn mysql_mtls_dns_admission_lock_insert_sql() -> &'static str {
        crate::config::db_loader::MYSQL_MTLS_DNS_ADMISSION_LOCK_INSERT_SQL
    }

    pub fn mysql_config_change_lock_insert_sql() -> &'static str {
        crate::config::db_loader::MYSQL_CONFIG_CHANGE_LOCK_INSERT_SQL
    }

    pub fn mysql_proxy_route_lock_insert_sql() -> &'static str {
        crate::config::db_loader::MYSQL_PROXY_ROUTE_LOCK_INSERT_SQL
    }

    pub fn mtls_dns_policy_requires_consumer_load(
        config: &crate::config::types::GatewayConfig,
    ) -> bool {
        config.has_effective_mtls_dns_identity_policy()
    }

    pub fn validate_tcp_connection_throttle_attachments(
        config: &crate::config::types::GatewayConfig,
    ) -> Result<(), Vec<String>> {
        crate::plugin_cache::validate_tcp_connection_throttle_attachments(config)
    }

    pub fn mongo_pipeline_update_unsupported(error: &mongodb::error::Error) -> bool {
        crate::config::mongo_store::MongoStore::pipeline_update_unsupported_for_test(error)
    }

    /// MongoDB timeout precedence (issue #2988): URI-parsed
    /// `serverSelectionTimeoutMS`/`connectTimeoutMS` survive when the env
    /// override is `None`, and are replaced only when explicitly set.
    pub fn apply_mongo_timeout_overrides(
        client_options: &mut mongodb::options::ClientOptions,
        server_selection_timeout_secs: Option<u64>,
        connect_timeout_secs: Option<u64>,
    ) {
        crate::config::mongo_store::apply_mongo_timeout_overrides(
            client_options,
            server_selection_timeout_secs,
            connect_timeout_secs,
        )
    }

    /// Consumer-identity ordered-insert prefix attribution (issue #2987): only
    /// the prefix before the E11000 write-error index was inserted by this
    /// attempt; `None` means attribution is unknown (retain everything).
    pub fn ordered_insert_newly_inserted_prefix<T>(
        values: &[T],
        first_error_index: Option<usize>,
    ) -> &[T] {
        crate::config::mongo_store::ordered_insert_newly_inserted_prefix(values, first_error_index)
    }

    /// Consumer-identity adoption-failure release set (issue #2987): the
    /// verifiable ordered-insert prefix plus vacant reservations this adoption
    /// attempt inserted before failing — never pre-existing same-owner docs.
    pub fn consumer_identity_adoption_failure_release_values(
        ordered_values: &[String],
        ordered_first_error_index: Option<usize>,
        adoption_newly_inserted: &[String],
    ) -> Vec<String> {
        crate::config::mongo_store::consumer_identity_adoption_failure_release_values(
            ordered_values,
            ordered_first_error_index,
            adoption_newly_inserted,
        )
    }

    // ── plugins/grpc_web ─────────────────────────────────────────────────────
    pub const GRPC_FRAME_DATA: u8 = crate::plugins::grpc_web::GRPC_FRAME_DATA;
    pub const GRPC_FRAME_TRAILER: u8 = crate::plugins::grpc_web::GRPC_FRAME_TRAILER;

    pub fn is_grpc_web_content_type(ct: &str) -> bool {
        crate::plugins::grpc_web::is_grpc_web_content_type(ct)
    }

    pub fn is_grpc_web_text(ct: &str) -> bool {
        crate::plugins::grpc_web::is_grpc_web_text(ct)
    }

    pub fn build_trailer_frame(response_headers: &HashMap<String, String>) -> Vec<u8> {
        crate::plugins::grpc_web::build_trailer_frame(response_headers, None)
    }

    pub fn build_trailer_frame_with_http_status(
        response_headers: &HashMap<String, String>,
        http_status: Option<u16>,
    ) -> Vec<u8> {
        crate::plugins::grpc_web::build_trailer_frame(response_headers, http_status)
    }

    /// The status a buffered translated gRPC-Web response records once its
    /// body trailer frame was synced from `reconciled_trailers` (#7811).
    pub fn translated_trailer_frame_grpc_status(
        reconciled_trailers: &HashMap<String, String>,
        http_status: Option<u16>,
    ) -> u32 {
        translated_trailer_frame_terminal(reconciled_trailers, http_status).0
    }

    /// The status and message a buffered translated gRPC-Web response records
    /// once its body trailer frame was synced from `reconciled_trailers`
    /// (#8099).
    pub fn translated_trailer_frame_terminal(
        reconciled_trailers: &HashMap<String, String>,
        http_status: Option<u16>,
    ) -> (u32, Option<String>) {
        let emitted = crate::plugins::grpc_web::translated_trailer_frame_terminal(
            reconciled_trailers,
            http_status,
        );
        (emitted.status, emitted.message)
    }

    /// Directly exercise [`crate::proxy::record_final_rejection_grpc_status`]
    /// on a caller-supplied metadata map, headers, and rejection body (#8099).
    pub fn record_final_rejection_grpc_status_for_test<MS: std::hash::BuildHasher>(
        metadata: &mut HashMap<String, String, MS>,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) {
        crate::proxy::record_final_rejection_grpc_status(metadata, response_headers, body);
    }

    pub fn sync_translated_body_trailer_frame_from_trailers(
        body: &mut Vec<u8>,
        content_type: Option<&str>,
        reconciled_trailers: &HashMap<String, String>,
        http_status: Option<u16>,
    ) -> bool {
        crate::plugins::grpc_web::sync_translated_body_trailer_frame_from_trailers(
            body,
            content_type,
            reconciled_trailers,
            http_status,
        )
    }

    /// The mesh-mTLS translated gRPC-Web buffered reconcile: syncs the body
    /// trailer frame from the bridged backend trailers and records its
    /// `grpc-status` (#8060). Returns `true` when a capacity terminal replaced
    /// the body.
    pub fn reconcile_mesh_translated_grpc_web_body_for_test(
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_body: &mut bytes::Bytes,
        response_headers: &mut HashMap<String, String>,
        split: crate::plugins::grpc_web::BridgedTrailerSplit,
    ) -> bool {
        crate::proxy::reconcile_mesh_translated_grpc_web_body(
            ctx,
            response_status,
            response_body,
            response_headers,
            split,
            &[],
        )
    }

    /// Ceiling-bounded final trailer reconciliation (GHSA-pwcm-6rh8-f2gh).
    ///
    /// `Ok(None)` means the existing body already matched. `Ok(Some(bytes))` is a
    /// sink-built replacement. `Err(false)` is malformed/non-grpc-web.
    /// `Err(true)` is a retained-ceiling / frame-length overflow.
    pub fn sync_translated_body_trailer_frame_into_for_test(
        body: &[u8],
        content_type: Option<&str>,
        reconciled_trailers: &HashMap<String, String>,
        http_status: Option<u16>,
        ceiling: usize,
        admit_replacement: bool,
    ) -> Result<Option<Vec<u8>>, bool> {
        use crate::plugins::grpc_web::SyncTranslatedTrailerOutcome;
        match crate::plugins::grpc_web::sync_translated_body_trailer_frame_into(
            body,
            content_type,
            reconciled_trailers,
            http_status,
            ceiling,
            move || admit_replacement,
        ) {
            SyncTranslatedTrailerOutcome::Unchanged => Ok(None),
            SyncTranslatedTrailerOutcome::Replaced(bytes) => Ok(Some(bytes)),
            SyncTranslatedTrailerOutcome::NoRewrite => Err(false),
            SyncTranslatedTrailerOutcome::Overflow => Err(true),
        }
    }

    /// Production final-reconciliation publisher: keeps the charged original
    /// alive, builds any replacement through the covering window's sink, and
    /// installs the neutral gRPC capacity terminal on refusal.
    #[allow(clippy::too_many_arguments)] // mirrors the protocol helper's terminal/provenance args
    pub fn store_charged_grpc_web_reframed_body_for_test(
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_body: &mut bytes::Bytes,
        response_headers: &mut HashMap<String, String>,
        retained_ceiling: usize,
        content_type: Option<&str>,
        reconciled_trailers: &HashMap<String, String>,
        http_status: Option<u16>,
    ) -> Option<(usize, bool)> {
        crate::proxy::store_charged_grpc_web_reframed_body(
            ctx,
            response_status,
            response_body,
            response_headers,
            retained_ceiling,
            content_type,
            reconciled_trailers,
            http_status,
            &[],
        )
    }

    pub fn truncate_trailing_trailer_frames_for_test(data: &mut Vec<u8>) -> bool {
        crate::plugins::grpc_web::truncate_trailing_trailer_frames(data)
    }

    pub fn begin_buffered_initial_response_header_policy_for_test(
        ctx: &mut crate::plugins::RequestContext,
        header_names: std::sync::Arc<Vec<String>>,
        initial_headers: &HashMap<String, String>,
        merged_headers: &HashMap<String, String>,
    ) {
        ctx.begin_buffered_initial_response_header_policy(
            header_names,
            initial_headers,
            merged_headers,
        );
    }

    /// Run the buffered-path backend-trailer / response-header-policy
    /// reconciliation over plain data.
    ///
    /// `pre_policy_headers` are the backend's headers as the buffered path saw
    /// them before any response-header phase ran; `final_headers` are the
    /// headers about to go on the wire. Returns the surviving trailer field
    /// lines in iteration-stable `(name, value)` form.
    pub fn reconcile_backend_trailers_with_response_policy_for_test(
        trailers: &[(&str, &str)],
        pre_policy_headers: &HashMap<String, String>,
        final_headers: &HashMap<String, String>,
        policy_names: &[String],
        unbounded_policy: bool,
    ) -> Vec<(String, String)> {
        reconcile_backend_trailers_governed_for_test(
            trailers,
            pre_policy_headers,
            final_headers,
            policy_names,
            &[],
            &[],
            unbounded_policy,
        )
    }

    /// Like [`reconcile_backend_trailers_with_response_policy_for_test`], but
    /// also applies config-time policy prefixes and per-response gateway-owned
    /// builder names.
    pub fn reconcile_backend_trailers_governed_for_test(
        trailers: &[(&str, &str)],
        pre_policy_headers: &HashMap<String, String>,
        final_headers: &HashMap<String, String>,
        policy_names: &[String],
        policy_prefixes: &[String],
        gateway_owned_names: &[String],
        unbounded_policy: bool,
    ) -> Vec<(String, String)> {
        let mut map = backend_trailer_map_for_test(trailers);
        let witness =
            crate::proxy::headers::ResponseTrailerPolicyWitness::capture(&map, pre_policy_headers);
        crate::proxy::headers::reconcile_backend_trailers_with_response_policy(
            &mut map,
            final_headers,
            &witness,
            policy_names,
            policy_prefixes,
            crate::proxy::headers::GatewayOwnedResponseHeaders::from_names(gateway_owned_names),
            crate::proxy::headers::TrailerSectionKind::PlainResponse,
            unbounded_policy,
        );
        surviving_trailer_lines_for_test(&map)
    }

    /// Run the STREAMING-relay backend-trailer / response-header-policy
    /// reconciliation over plain data.
    ///
    /// A streaming relay commits its initial HEADERS frame before the backend's
    /// trailers exist, so it retains the pre-policy header map instead of
    /// per-trailer values and derives the witness at the trailer frame. This
    /// exercises that capture decision too: `header_phases_can_mutate` is false
    /// when no response-header phase can run for the response, and the
    /// unbounded arm retains no evidence at all.
    pub fn reconcile_streaming_backend_trailers_for_test(
        trailers: &[(&str, &str)],
        pre_policy_headers: &HashMap<String, String>,
        final_headers: &HashMap<String, String>,
        policy_names: &[String],
        unbounded_policy: bool,
        header_phases_can_mutate: bool,
    ) -> Vec<(String, String)> {
        reconcile_streaming_backend_trailers_governed_for_test(
            trailers,
            pre_policy_headers,
            final_headers,
            policy_names,
            &[],
            &[],
            unbounded_policy,
            header_phases_can_mutate,
        )
    }

    /// Like [`reconcile_streaming_backend_trailers_for_test`], with explicit
    /// policy prefixes and gateway-owned builder names.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_streaming_backend_trailers_governed_for_test(
        trailers: &[(&str, &str)],
        pre_policy_headers: &HashMap<String, String>,
        final_headers: &HashMap<String, String>,
        policy_names: &[String],
        policy_prefixes: &[String],
        gateway_owned_names: &[String],
        unbounded_policy: bool,
        header_phases_can_mutate: bool,
    ) -> Vec<(String, String)> {
        let mut map = backend_trailer_map_for_test(trailers);
        let governance = crate::proxy::headers::ResponseTrailerGovernance {
            policy_names,
            policy_prefixes,
            unbounded: unbounded_policy,
        };
        let pre_policy = crate::proxy::headers::PrePolicyResponseHeaders::capture_for_streaming(
            pre_policy_headers,
            governance,
            header_phases_can_mutate,
        );
        crate::proxy::headers::reconcile_streaming_backend_trailers(
            &mut map,
            final_headers,
            &pre_policy,
            governance,
            crate::proxy::headers::GatewayOwnedResponseHeaders::from_names(gateway_owned_names),
            crate::proxy::headers::TrailerSectionKind::PlainResponse,
        );
        surviving_trailer_lines_for_test(&map)
    }

    /// Like [`reconcile_streaming_backend_trailers_for_test`], but for a NATIVE
    /// gRPC terminal trailer section (`dispatch_grpc_native_h3` and the
    /// H3-to-H2 cross-protocol gRPC bridge).
    ///
    /// Same governance, one structural difference: the three reserved terminal
    /// fields (`grpc-status` / `grpc-message` / `grpc-status-details-bin`)
    /// survive so generic response-header rules cannot corrupt protocol status.
    /// Every other field stays application metadata and is fully governed.
    pub fn reconcile_streaming_native_grpc_trailers_for_test(
        trailers: &[(&str, &str)],
        pre_policy_headers: &HashMap<String, String>,
        final_headers: &HashMap<String, String>,
        policy_names: &[String],
        unbounded_policy: bool,
        header_phases_can_mutate: bool,
    ) -> Vec<(String, String)> {
        let mut map = backend_trailer_map_for_test(trailers);
        let governance = crate::proxy::headers::ResponseTrailerGovernance {
            policy_names,
            policy_prefixes: &[],
            unbounded: unbounded_policy,
        };
        let pre_policy = crate::proxy::headers::PrePolicyResponseHeaders::capture_for_streaming(
            pre_policy_headers,
            governance,
            header_phases_can_mutate,
        );
        crate::proxy::headers::reconcile_streaming_backend_trailers(
            &mut map,
            final_headers,
            &pre_policy,
            governance,
            crate::proxy::headers::GatewayOwnedResponseHeaders::default(),
            crate::proxy::headers::TrailerSectionKind::NativeGrpcTerminal,
        );
        surviving_trailer_lines_for_test(&map)
    }

    /// Run the streaming HTTP/2 relay's OWNED trailer boundary over plain data.
    ///
    /// The native-H3 relays reconcile inline and can borrow the handler's
    /// locals; a streaming HTTP/2 response instead hands its body to hyper and
    /// returns, so the boundary travels with the body as a
    /// `StreamingResponseTrailerGovernor`. This shim exercises exactly what the
    /// `StripHopByHopTrailers` wrapper does on a backend TRAILERS frame:
    /// hop-by-hop strip first, then the shared reconciliation through the owned
    /// governor.
    pub fn govern_streaming_h2_backend_trailers_for_test(
        trailers: &[(&str, &str)],
        pre_policy_headers: &HashMap<String, String>,
        final_headers: &HashMap<String, String>,
        policy_names: &[String],
        unbounded_policy: bool,
        header_phases_can_mutate: bool,
    ) -> Vec<(String, String)> {
        govern_streaming_h2_backend_trailers_governed_for_test(
            trailers,
            pre_policy_headers,
            final_headers,
            policy_names,
            &[],
            &[],
            unbounded_policy,
            header_phases_can_mutate,
        )
    }

    /// Like [`govern_streaming_h2_backend_trailers_for_test`], with explicit
    /// policy prefixes and per-response gateway-owned builder names.
    #[allow(clippy::too_many_arguments)]
    pub fn govern_streaming_h2_backend_trailers_governed_for_test(
        trailers: &[(&str, &str)],
        pre_policy_headers: &HashMap<String, String>,
        final_headers: &HashMap<String, String>,
        policy_names: &[String],
        policy_prefixes: &[String],
        gateway_owned_names: &[String],
        unbounded_policy: bool,
        header_phases_can_mutate: bool,
    ) -> Vec<(String, String)> {
        let mut map = backend_trailer_map_for_test(trailers);
        let pre_policy = crate::proxy::headers::PrePolicyResponseHeaders::capture_for_streaming(
            pre_policy_headers,
            crate::proxy::headers::ResponseTrailerGovernance {
                policy_names,
                policy_prefixes,
                unbounded: unbounded_policy,
            },
            header_phases_can_mutate,
        );
        let governor = crate::proxy::headers::StreamingResponseTrailerGovernor::new(
            final_headers.clone(),
            pre_policy,
            std::sync::Arc::new(policy_names.to_vec()),
            std::sync::Arc::new(policy_prefixes.to_vec()),
            crate::proxy::headers::GatewayOwnedResponseHeaders::from_names(gateway_owned_names),
            crate::proxy::headers::TrailerSectionKind::PlainResponse,
            unbounded_policy,
        );
        crate::proxy::headers::strip_response_hop_by_hop_trailers(&mut map);
        governor.reconcile(&mut map);
        surviving_trailer_lines_for_test(&map)
    }

    /// Like [`govern_streaming_h2_backend_trailers_for_test`], but for the
    /// NATIVE gRPC terminal trailer section carried by the direct-H2 gRPC pool
    /// relay and the mesh-mTLS `StreamingH2` relay.
    pub fn govern_streaming_h2_native_grpc_trailers_for_test(
        trailers: &[(&str, &str)],
        pre_policy_headers: &HashMap<String, String>,
        final_headers: &HashMap<String, String>,
        policy_names: &[String],
        unbounded_policy: bool,
        header_phases_can_mutate: bool,
    ) -> Vec<(String, String)> {
        let mut map = backend_trailer_map_for_test(trailers);
        let pre_policy = crate::proxy::headers::PrePolicyResponseHeaders::capture_for_streaming(
            pre_policy_headers,
            crate::proxy::headers::ResponseTrailerGovernance {
                policy_names,
                policy_prefixes: &[],
                unbounded: unbounded_policy,
            },
            header_phases_can_mutate,
        );
        let governor = crate::proxy::headers::StreamingResponseTrailerGovernor::new(
            final_headers.clone(),
            pre_policy,
            std::sync::Arc::new(policy_names.to_vec()),
            std::sync::Arc::new(Vec::new()),
            crate::proxy::headers::GatewayOwnedResponseHeaders::default(),
            crate::proxy::headers::TrailerSectionKind::NativeGrpcTerminal,
            unbounded_policy,
        );
        crate::proxy::headers::strip_response_hop_by_hop_trailers(&mut map);
        governor.reconcile(&mut map);
        surviving_trailer_lines_for_test(&map)
    }

    /// Run a translated gRPC-Web streaming response's TERMINAL step end to end:
    /// hop-by-hop strip, the native-gRPC-terminal reconciliation, the buffered
    /// trailer collection, and the gRPC-Web terminal frame build.
    ///
    /// This is the exact sequence both translated-gRPC-Web relays perform on a
    /// non-empty streaming response — the H3-to-H2 bridge inline in
    /// `handle_h3_grpc_streaming_response`, and the HTTP/2 relays through the
    /// owned governor inside `StripHopByHopTrailers`, which
    /// `proxy::body::GrpcWebStreamingBody` wraps from the OUTSIDE so the trailer
    /// frame is already reconciled by the time it is encoded. Governed
    /// application metadata must therefore never reach the returned frame, while
    /// the reserved status fields must (GHSA-r78v-rc86-6r86).
    ///
    /// Returns `(wire bytes, decoded trailer frame, latched grpc status)`. In
    /// binary mode the first two are identical; in text mode the first is the
    /// base64 of the second, so one assertion set covers both encodings.
    #[allow(clippy::too_many_arguments)]
    pub fn govern_streaming_grpc_web_terminal_frame_for_test(
        trailers: &[(&str, &str)],
        pre_policy_headers: &HashMap<String, String>,
        final_headers: &HashMap<String, String>,
        policy_names: &[String],
        unbounded_policy: bool,
        header_phases_can_mutate: bool,
        http_status: u16,
        text_mode: bool,
    ) -> (Vec<u8>, Vec<u8>, u32) {
        let mut map = backend_trailer_map_for_test(trailers);
        // Latched from the PRISTINE trailer block, before governance runs. Only
        // a valid numeric status latches; anything else keeps deriving from the
        // built frame, exactly as the relays do.
        let pristine_status = map
            .get("grpc-status")
            .and_then(|value| value.to_str().ok())
            .and_then(crate::plugins::grpc_web::first_emittable_grpc_status);
        let governance = crate::proxy::headers::ResponseTrailerGovernance {
            policy_names,
            policy_prefixes: &[],
            unbounded: unbounded_policy,
        };
        let pre_policy = crate::proxy::headers::PrePolicyResponseHeaders::capture_for_streaming(
            pre_policy_headers,
            governance,
            header_phases_can_mutate,
        );
        crate::proxy::headers::strip_response_hop_by_hop_trailers(&mut map);
        crate::proxy::headers::reconcile_streaming_backend_trailers(
            &mut map,
            final_headers,
            &pre_policy,
            governance,
            crate::proxy::headers::GatewayOwnedResponseHeaders::default(),
            crate::proxy::headers::TrailerSectionKind::NativeGrpcTerminal,
        );
        let mut collected = HashMap::new();
        crate::proxy::grpc_proxy::collect_buffered_grpc_trailers(&map, &mut collected);
        use crate::plugins::grpc_web::build_streaming_trailer_data as build_frame;
        let (wire, frame_status) = build_frame(&collected, http_status, text_mode);
        let (binary, _) = build_frame(&collected, http_status, false);
        (
            wire.to_vec(),
            binary.to_vec(),
            pristine_status.unwrap_or(frame_status),
        )
    }

    fn backend_trailer_map_for_test(trailers: &[(&str, &str)]) -> http::HeaderMap {
        let mut map = http::HeaderMap::new();
        for (name, value) in trailers {
            let name = http::HeaderName::from_bytes(name.as_bytes()).expect("trailer name");
            let value =
                crate::util::http_headers::header_value_from_text(value).expect("trailer value");
            map.append(name, value);
        }
        map
    }

    fn surviving_trailer_lines_for_test(map: &http::HeaderMap) -> Vec<(String, String)> {
        let mut surviving = Vec::new();
        for (name, value) in map {
            surviving.push((
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            ));
        }
        surviving
    }

    /// A reqwest backend response carrying `chunks` as DATA frames followed by
    /// `trailers` as its trailer section (none when empty).
    fn reqwest_response_with_trailers_for_test(
        chunks: &[&'static [u8]],
        trailers: &[(&str, &str)],
    ) -> reqwest::Response {
        type TestFrame = Result<http_body::Frame<bytes::Bytes>, std::io::Error>;
        let mut frames: Vec<TestFrame> = Vec::with_capacity(chunks.len() + 1);
        for chunk in chunks.iter().copied() {
            let data = bytes::Bytes::from_static(chunk);
            frames.push(Ok(http_body::Frame::data(data)));
        }
        if !trailers.is_empty() {
            let map = backend_trailer_map_for_test(trailers);
            frames.push(Ok(http_body::Frame::trailers(map)));
        }
        let stream = futures_util::stream::iter(frames);
        let body = reqwest::Body::wrap(http_body_util::StreamBody::new(stream));
        reqwest::Response::from(http::Response::new(body))
    }

    /// Relay a reqwest backend response through the production streaming
    /// adapter named by `adapter` (`"direct"`, `"coalescing"`, or
    /// `"size_limited"`) and collect what the client receives (issue #5760).
    ///
    /// `relay_trailers = false` is the shape used when the client cannot
    /// receive a trailer section. A non-empty `policy_names` installs the
    /// response-trailer governor the handler builds for a chain declaring
    /// those names.
    pub async fn relay_reqwest_streaming_response_for_test(
        adapter: &str,
        chunks: &[&'static [u8]],
        trailers: &[(&str, &str)],
        relay_trailers: bool,
        policy_names: &[String],
    ) -> (Vec<u8>, Option<Vec<(String, String)>>) {
        use crate::proxy::body::{
            ReqwestResponseTrailers, coalescing_body, direct_streaming_body,
            size_limited_streaming_body,
        };
        use http_body_util::BodyExt;

        let response = reqwest_response_with_trailers_for_test(chunks, trailers);
        let trailer_mode = if relay_trailers {
            let governor = (!policy_names.is_empty()).then(|| {
                crate::proxy::headers::StreamingResponseTrailerGovernor::new(
                    HashMap::new(),
                    crate::proxy::headers::PrePolicyResponseHeaders::NoHeaderPolicyPhase,
                    std::sync::Arc::new(policy_names.to_vec()),
                    std::sync::Arc::new(Vec::new()),
                    crate::proxy::headers::GatewayOwnedResponseHeaders::default(),
                    crate::proxy::headers::TrailerSectionKind::PlainResponse,
                    false,
                )
            });
            ReqwestResponseTrailers::relay(governor)
        } else {
            ReqwestResponseTrailers::drop_all()
        };
        let body = match adapter {
            "direct" => direct_streaming_body(response, None, 0, trailer_mode),
            "coalescing" => coalescing_body(response, None, 0, None, trailer_mode),
            "size_limited" => size_limited_streaming_body(response, 1 << 20, None, 0, trailer_mode),
            other => panic!("unknown reqwest streaming adapter {other:?}"),
        };
        let collected = body.collect().await.expect("relayed body");
        let trailers = collected.trailers().map(surviving_trailer_lines_for_test);
        (collected.to_bytes().to_vec(), trailers)
    }

    /// Whether the reqwest relay treats a backend response with `version` and
    /// `headers` as able to carry a trailer section (issue #5760). When it
    /// cannot, the handler captures no response-policy evidence and builds no
    /// trailer governor for it.
    pub fn reqwest_response_can_carry_trailers_for_test(
        version: http::Version,
        headers: &[(&str, &str)],
    ) -> bool {
        let mut response = http::Response::new(reqwest::Body::from(Vec::<u8>::new()));
        *response.version_mut() = version;
        *response.headers_mut() = backend_trailer_map_for_test(headers);
        let response = reqwest::Response::from(response);
        crate::proxy::reqwest_response_can_carry_trailers_for_test(&response)
    }

    /// Collect a reqwest backend response through the production buffered
    /// collector (`eager = false`, used by `response_body_mode: buffer`) or
    /// the eager small-body collector (`eager = true`) and report the
    /// retained body and trailer section (issue #5760).
    pub async fn collect_reqwest_buffered_response_for_test(
        chunks: &[&'static [u8]],
        trailers: &[(&str, &str)],
        eager: bool,
    ) -> (Vec<u8>, Option<Vec<(String, String)>>) {
        use crate::proxy::collect_reqwest_buffered_response_for_test as collect;

        let response = reqwest_response_with_trailers_for_test(chunks, trailers);
        let (body, trailers) = collect(response, eager).await.expect("collect");
        let trailers = trailers.as_ref().map(surviving_trailer_lines_for_test);
        (body.to_vec(), trailers)
    }

    /// Frames of the body the H1/H2 handler builds for a buffered backend
    /// response that arrived with a trailer section (issue #5760), through the
    /// handler's own relay decisions: the client can receive trailers
    /// (`client_http2`), the request is native gRPC (`grpc`) or translated
    /// gRPC-Web (`grpc_web`), a late gateway terminal replaced the body
    /// (`gateway_selected`: `"deadline"`, `"capacity"`, `"representation"`),
    /// and the response is `HEAD` or has a status that forbids content. A
    /// non-empty `policy_names` installs the response-trailer governor the
    /// handler builds for a chain declaring those names.
    #[allow(clippy::too_many_arguments)]
    pub async fn handler_buffered_body_frames_for_test(
        client_http2: bool,
        grpc: bool,
        grpc_web: bool,
        gateway_selected: Option<&str>,
        is_head: bool,
        status: u16,
        trailers: &[(&str, &str)],
        policy_names: &[String],
    ) -> (Vec<u8>, Option<Vec<(String, String)>>) {
        use http_body_util::BodyExt;

        let governor = (!policy_names.is_empty()).then(|| {
            crate::proxy::headers::StreamingResponseTrailerGovernor::new(
                HashMap::new(),
                crate::proxy::headers::PrePolicyResponseHeaders::NoHeaderPolicyPhase,
                std::sync::Arc::new(policy_names.to_vec()),
                std::sync::Arc::new(Vec::new()),
                crate::proxy::headers::GatewayOwnedResponseHeaders::default(),
                crate::proxy::headers::TrailerSectionKind::PlainResponse,
                false,
            )
        });
        let body = crate::proxy::buffered_response_body_for_test(
            client_http2,
            grpc,
            grpc_web,
            gateway_selected,
            is_head,
            status,
            bytes::Bytes::from_static(b"buffered body"),
            backend_trailer_map_for_test(trailers),
            governor,
        );
        let collected = body.collect().await.expect("buffered body");
        let trailers = collected.trailers().map(surviving_trailer_lines_for_test);
        (collected.to_bytes().to_vec(), trailers)
    }

    /// Frames of the buffered body the response builder emits for a buffered
    /// backend response that carried a trailer section (issue #5760).
    pub async fn buffered_body_with_trailers_frames_for_test(
        data: &'static [u8],
        trailers: &[(&str, &str)],
    ) -> (Vec<u8>, Option<Vec<(String, String)>>) {
        use http_body_util::BodyExt;

        let map = backend_trailer_map_for_test(trailers);
        let body = crate::proxy::body::ProxyBody::buffered_with_trailers(
            bytes::Bytes::from_static(data),
            map,
        );
        let collected = body.collect().await.expect("buffered body");
        let trailers = collected.trailers().map(surviving_trailer_lines_for_test);
        (collected.to_bytes().to_vec(), trailers)
    }

    pub fn record_buffered_initial_response_header_plugin_for_test(
        ctx: &mut crate::plugins::RequestContext,
        plugin: &dyn crate::plugins::Plugin,
        response_headers: &mut HashMap<String, String>,
    ) {
        ctx.record_buffered_initial_response_header_plugin(plugin, response_headers);
    }

    pub fn http_response_status_to_grpc_status(http_status: u16) -> u32 {
        crate::plugins::grpc_web::http_response_status_to_grpc_status(http_status)
    }

    pub fn parse_grpc_frames(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
        crate::plugins::grpc_web::parse_grpc_frames(data)
    }

    pub const GRPC_FRAME_TRAILER_COMPRESSED: u8 =
        crate::plugins::grpc_web::GRPC_FRAME_TRAILER_COMPRESSED;
    pub const MAX_GRPC_WEB_REQUEST_TRAILER_BLOCK_BYTES: usize =
        crate::plugins::grpc_web::MAX_REQUEST_TRAILER_BLOCK_BYTES;
    pub const MAX_GRPC_WEB_REQUEST_TRAILER_ENTRIES: usize =
        crate::plugins::grpc_web::MAX_REQUEST_TRAILER_ENTRIES;

    /// Wire-level view of the request-side gRPC-Web trailer-frame split.
    ///
    /// Returns `Ok(None)` when the body carries no trailer frame, the
    /// `(data_end, trailers)` split when it carries a valid one, and the
    /// field-specific diagnostic when the frame is invalid.
    #[allow(clippy::type_complexity)]
    pub fn split_grpc_web_request_trailer_frame(
        data: &[u8],
    ) -> Result<Option<(usize, Vec<(String, String)>)>, &'static str> {
        crate::plugins::grpc_web::split_request_trailer_frame(data)
            .map(|split| split.map(|frame| (frame.data_end, frame.trailers)))
    }

    /// The request trailers a gRPC dispatch would send, read back from the
    /// owner's typed request staging exactly as the dispatch paths read them.
    ///
    /// Sorted by name so assertions do not depend on `HeaderMap`'s hash order;
    /// the sort is stable, so repeated values of one name keep wire order.
    pub fn staged_grpc_web_request_trailers(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<Vec<(String, String)>> {
        crate::plugins::grpc_web::staged_request_trailers(&ctx.grpc_web_request_trailers).map(
            |map| {
                let mut entries: Vec<(String, String)> = map
                    .iter()
                    .map(|(name, value)| {
                        (
                            name.as_str().to_string(),
                            String::from_utf8_lossy(value.as_bytes()).into_owned(),
                        )
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                entries
            },
        )
    }

    pub fn response_content_type(original_ct: &str) -> String {
        crate::plugins::grpc_web::response_content_type(original_ct)
    }

    pub fn negotiate_grpc_web_response_media_type(
        request_content_type: &str,
        accept: Option<&str>,
    ) -> Result<String, crate::plugins::grpc_web::GrpcWebAcceptError> {
        crate::plugins::grpc_web::negotiate_response_media_type(request_content_type, accept)
    }

    pub fn finalize_grpc_web_error_response_headers(
        response: &mut crate::plugins::grpc_web::GrpcWebErrorResponse,
        initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
        finalized_reject_headers: Option<&HashMap<String, String>>,
    ) {
        crate::proxy::finalize_grpc_web_error_response_headers(
            response,
            initial_response_header_policy_plugins,
            finalized_reject_headers,
        );
    }

    pub fn strip_websocket_transport_managed_response_headers(
        headers: &mut HashMap<String, String>,
    ) {
        crate::proxy::strip_websocket_transport_managed_response_header_map(headers);
    }

    pub async fn run_h3_reject_response_committed_hooks(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        flavor: crate::config::types::HttpFlavor,
        grpc_web_response_content_type: Option<&str>,
        http_status: StatusCode,
        body: bytes::Bytes,
        headers: &HashMap<String, String>,
    ) -> bool {
        // No provenance seeding here: the production delegate seeds it, so this
        // shim stays a pure pass-through and tests observe the real behavior of
        // direct H3 reject callers rather than a test-only head start.
        crate::http3::server::run_h3_reject_response_committed_hooks(
            plugins,
            ctx,
            flavor,
            grpc_web_response_content_type,
            http_status,
            body,
            headers,
        )
        .await
    }

    // ── proxy/mod ────────────────────────────────────────────────────────────
    pub fn apply_effective_backend_scheme_headers_for_test(
        headers: &mut HashMap<String, String>,
        client_ip: &str,
        peer_ip: &str,
        trusted_proxies: &crate::proxy::client_ip::TrustedProxies,
        request_is_secure: bool,
        add_forwarded_header: bool,
    ) {
        crate::proxy::apply_effective_backend_scheme_headers(
            headers,
            client_ip,
            peer_ip,
            trusted_proxies,
            request_is_secure,
            add_forwarded_header,
        );
    }

    pub fn build_xff_value_for_test(
        existing_xff: Option<&str>,
        client_ip: &str,
        peer_ip: &str,
        trusted_proxies: &crate::proxy::client_ip::TrustedProxies,
    ) -> String {
        crate::proxy::build_xff_value(existing_xff, client_ip, peer_ip, trusted_proxies)
    }

    /// Canonical backend-visible query (transformer outbound + auth strips).
    pub fn effective_backend_query_string_for_test(ctx: &crate::plugins::RequestContext) -> String {
        crate::proxy::effective_backend_query_string(ctx).into_owned()
    }

    /// The caller-held-raw-query variant the H1/H2 (`proxy/mod.rs`) and native
    /// HTTP/3 (`http3/server.rs`) ladders actually capture once per request and
    /// reuse for every retry attempt. Exposed so composition tests can assert
    /// both funnels agree, including the provider-claim re-assertion
    /// (`GHSA-xhp5-hqj8-3mwg`).
    pub fn effective_backend_query_string_with_raw_for_test(
        ctx: &crate::plugins::RequestContext,
        raw_query: &str,
    ) -> String {
        crate::proxy::effective_backend_query_string_with_raw(ctx, raw_query).into_owned()
    }

    pub fn collect_forwardable_websocket_headers_for_test(
        raw_headers: &hyper::HeaderMap,
        proxy_headers: &HashMap<String, String>,
    ) -> Vec<(String, String)> {
        crate::proxy::collect_forwardable_websocket_headers(raw_headers, proxy_headers)
    }

    /// The H3 frontend's backend WebSocket handshake header collector
    /// (`http3::websocket::collect_forwardable_h3_headers`).
    pub fn collect_forwardable_h3_websocket_headers_for_test(
        headers: &HashMap<String, String>,
        is_early_data: bool,
    ) -> Vec<(String, String)> {
        crate::http3::websocket::collect_forwardable_h3_headers(headers, is_early_data)
    }

    /// The native HTTP/3 backend request headers
    /// (`http3::server::build_h3_backend_headers`) for `headers` on a proxy
    /// without an upstream, from an untrusted client `203.0.113.1` over TLS,
    /// as `(lowercase name, value)` pairs.
    pub fn h3_native_backend_headers_for_test(
        state: &crate::proxy::ProxyState,
        proxy: &crate::config::types::Proxy,
        headers: &HashMap<String, String>,
        is_early_data: bool,
    ) -> Vec<(String, String)> {
        crate::http3::server::build_h3_backend_headers(
            proxy,
            None,
            headers,
            "203.0.113.1",
            "203.0.113.1",
            state,
            /* request_is_secure = */ true,
            is_early_data,
        )
        .into_iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
    }

    /// The HTTP/3-to-gRPC bridge's backend request headers
    /// (`http3::cross_protocol::build_h3_grpc_backend_headers`) for `headers`
    /// from an untrusted client `203.0.113.1` over TLS, as
    /// `(lowercase name, value)` pairs.
    pub fn h3_grpc_bridge_backend_headers_for_test(
        state: &crate::proxy::ProxyState,
        headers: &HashMap<String, String>,
        is_early_data: bool,
    ) -> Vec<(String, String)> {
        crate::http3::cross_protocol::build_h3_grpc_backend_headers(
            state,
            headers,
            "203.0.113.1",
            "203.0.113.1",
            /* request_is_secure = */ true,
            is_early_data,
        )
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
    }

    /// Forward a `permessage-deflate` offer the way a passthrough proxy does;
    /// returns whether an offer was forwarded (issue #5769).
    pub fn push_permessage_deflate_offer_for_test(
        client_headers: &mut Vec<(String, String)>,
        proxy_headers: &HashMap<String, String>,
    ) -> bool {
        crate::proxy::push_permessage_deflate_offer(client_headers, proxy_headers)
    }

    /// The runtime passthrough gate both WebSocket upgrade paths use; returns
    /// whether an offer was forwarded (issue #5769).
    pub fn forward_permessage_deflate_offer_for_test(
        mode: crate::config::types::WebSocketPermessageDeflate,
        requires_websocket_framing: bool,
        client_headers: &mut Vec<(String, String)>,
        proxy_headers: &HashMap<String, String>,
    ) -> bool {
        crate::proxy::forward_permessage_deflate_offer(
            mode,
            requires_websocket_framing,
            client_headers,
            proxy_headers,
        )
    }

    /// The backend `permessage-deflate` answer a passthrough proxy forwards.
    pub fn permessage_deflate_answer_for_test(
        headers: &hyper::HeaderMap,
    ) -> Option<hyper::header::HeaderValue> {
        crate::proxy::backend_extensions_answer(headers)
            .as_ref()
            .and_then(crate::proxy::permessage_deflate_answer_from)
    }

    /// Finish a `websocket_permessage_deflate: terminate` negotiation against
    /// a backend's handshake response headers, as the H1/H2/H3 paths do.
    pub fn finish_permessage_deflate_termination_for_test(
        handshake: crate::proxy::ws_permessage_deflate::TerminationHandshake,
        headers: &hyper::HeaderMap,
        max_decompressed_message_bytes: usize,
    ) -> Result<crate::proxy::ws_permessage_deflate::NegotiatedTermination, &'static str> {
        crate::proxy::finish_permessage_deflate_termination(
            handshake,
            crate::proxy::backend_extensions_answer(headers).as_ref(),
            max_decompressed_message_bytes,
        )
    }

    /// Refusals for `websocket_permessage_deflate: passthrough` proxies whose
    /// effective plugin chain requires the parsed WebSocket relay.
    pub fn websocket_permessage_deflate_passthrough_errors_for_test(
        config: &crate::config::types::GatewayConfig,
    ) -> Vec<String> {
        crate::plugin_cache::websocket_permessage_deflate_passthrough_errors(
            config,
            &crate::plugins::PluginHttpClient::default(),
        )
    }

    pub struct NormalizedRejectResponse {
        pub http_status: StatusCode,
        pub headers: HashMap<String, String>,
        pub body: bytes::Bytes,
        pub grpc_status: Option<u32>,
        pub grpc_message: Option<String>,
        pub failed_websocket_handshake: bool,
        pub grpc_trailers: HashMap<String, String>,
    }

    pub struct DeadlineBackendResponse {
        pub status_code: u16,
        pub headers: HashMap<String, String>,
        pub body: Vec<u8>,
        pub connection_error: bool,
        pub error_class: Option<crate::retry::ErrorClass>,
    }

    pub struct PreacquiredBackendAdmissionForTest {
        inner: crate::proxy::PreacquiredBackendAdmission,
    }

    impl PreacquiredBackendAdmissionForTest {
        pub fn acquired(permits: Option<crate::plugins::BackendAdmissionPermitSet>) -> Self {
            Self {
                inner: crate::proxy::PreacquiredBackendAdmission::acquired(permits),
            }
        }

        pub fn take_if_acquired(
            &mut self,
        ) -> Option<Option<crate::plugins::BackendAdmissionPermitSet>> {
            self.inner.take_if_acquired()
        }
    }

    /// The production buffered-H3 sticky-affinity injector: writes the cookie
    /// and, on injection, records `set-cookie` as gRPC-deadline gateway-owned.
    /// This is the exact function the buffered H3 call sites invoke, so a test
    /// through it covers the inject-then-record ordering itself rather than
    /// re-implementing it.
    pub fn h3_inject_sticky_cookie_for_test(
        ctx: &mut crate::plugins::RequestContext,
        epoch: &crate::request_epoch::RequestEpoch,
        proxy: &crate::config::types::Proxy,
        upstream_target: Option<&crate::config::types::UpstreamTarget>,
        sticky_cookie_needed: bool,
        response_headers: &mut HashMap<String, String>,
    ) -> bool {
        crate::http3::server::inject_sticky_cookie_with_deadline_provenance(
            ctx,
            epoch,
            proxy,
            upstream_target,
            sticky_cookie_needed,
            response_headers,
        )
    }

    pub fn h3_buffered_grpc_deadline_replacement_for_test(
        grpc_web_response_content_type: Option<&str>,
    ) -> NormalizedRejectResponse {
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/test.Service/Call".to_string(),
        );
        ctx.set_grpc_deadline_budget(Some(1_000));
        let mut headers = HashMap::from([
            ("content-type".to_string(), "application/json".to_string()),
            ("tracestate".to_string(), "backend=spoof".to_string()),
            ("x-backend-secret".to_string(), "secret".to_string()),
            ("set-cookie".to_string(), "session=secret".to_string()),
            ("vary".to_string(), "Accept-Encoding, Origin".to_string()),
        ]);
        ctx.begin_buffered_deadline_response_header_provenance(&headers);
        headers.insert("x-correlation-id".to_string(), "request-123".to_string());
        ctx.record_deadline_response_header_mutations(&headers);
        let mut body = bytes::Bytes::from_static(b"backend response");
        let http_status = crate::http3::server::replace_buffered_h3_response_with_grpc_deadline(
            &mut ctx,
            grpc_web_response_content_type,
            &mut headers,
            &mut body,
            &[],
        );
        NormalizedRejectResponse {
            http_status,
            headers,
            body,
            grpc_status: ctx
                .metadata
                .get("grpc_status")
                .and_then(|value| value.parse().ok()),
            grpc_message: ctx.metadata.get("grpc_message").cloned(),
            failed_websocket_handshake: false,
            grpc_trailers: HashMap::new(),
        }
    }

    pub fn buffered_grpc_deadline_replacement_for_test(
        grpc_web_response_content_type: Option<&str>,
        mut backend_headers: HashMap<String, String>,
        gateway_headers: HashMap<String, String>,
        body: impl Into<bytes::Bytes>,
    ) -> NormalizedRejectResponse {
        let mut body = body.into();
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/test.Service/Call".to_string(),
        );
        ctx.set_grpc_deadline_budget(Some(1_000));
        ctx.begin_buffered_deadline_response_header_provenance(&backend_headers);
        backend_headers.extend(gateway_headers);
        ctx.record_deadline_response_header_mutations(&backend_headers);
        let http_status = crate::proxy::replace_buffered_grpc_response_with_deadline(
            &mut ctx,
            grpc_web_response_content_type,
            &mut backend_headers,
            &mut body,
            &[],
        );
        NormalizedRejectResponse {
            http_status,
            headers: backend_headers,
            body,
            grpc_status: ctx
                .metadata
                .get("grpc_status")
                .and_then(|value| value.parse().ok()),
            grpc_message: ctx.metadata.get("grpc_message").cloned(),
            failed_websocket_handshake: false,
            grpc_trailers: HashMap::new(),
        }
    }

    pub async fn run_deadline_bounded_response_committed_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut HashMap<String, String>,
        response_body: &mut bytes::Bytes,
    ) -> bool {
        crate::proxy::run_deadline_bounded_response_committed_hooks(
            plugins,
            ctx,
            response_status,
            response_headers,
            response_body,
            &[],
        )
        .await
    }

    /// End a gRPC attempt as proxy core does after charging its budget expiry
    /// to the backend, marking the charged `Backend deadline exceeded`
    /// terminal (#5744).
    pub fn end_charged_grpc_route_attempt_for_test(ctx: &mut crate::plugins::RequestContext) {
        ctx.end_charged_grpc_route_attempt();
    }

    /// Whether the context holds proxy core's charged backend deadline
    /// terminal (#5744).
    pub fn charged_backend_deadline_terminal_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        ctx.charged_backend_deadline_terminal()
    }

    /// Like [`transform_buffered_response_body_with_deadline_for_test`] but
    /// returns the full `(response_replaced, representation_rewritten)` pair,
    /// so a test can distinguish "the gate rejected and replaced the response"
    /// from "the gate decoded or a transform rewrote the body" from "nothing
    /// happened".
    ///
    /// `response_body_rejected` is the production flag every buffered path
    /// maintains: `false` while the bytes are still the backend's, `true` once an
    /// `on_response_body` hook replaced them with a gateway-authored rejection.
    pub async fn transform_buffered_response_body_with_deadline_full_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut HashMap<String, String>,
        response_body: &mut bytes::Bytes,
        grpc_web_response_content_type: Option<&str>,
        response_body_rejected: bool,
    ) -> (bool, bool) {
        crate::proxy::transform_buffered_response_body_with_deadline(
            plugins,
            ctx,
            crate::proxy::buffered_response_representation_origin(response_body_rejected),
            response_status,
            response_headers,
            response_body,
            grpc_web_response_content_type,
            &[],
        )
        .await
    }

    /// Take the pre-`after_proxy` snapshot of a backend response exactly as the
    /// H1/H2, native H3, and H3 bridge paths do before running response hooks.
    ///
    /// Tests that drive the buffered body phase need this because the shared
    /// representation gate treats an unstamped backend response as unprovable
    /// (and therefore rejects it): the snapshot *is* the production precondition,
    /// so exercising the gate without it would test a state the proxy never
    /// produces.
    pub fn stamp_original_response_metadata_for_test(
        ctx: &mut crate::plugins::RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
    ) {
        crate::proxy::stamp_original_response_metadata(ctx, response_status, response_headers);
    }

    /// Stamp the immutable inbound request flavor used by buffered rejection
    /// normalization. Tests use the production classification seam rather than
    /// inferring native gRPC from a mutable response Content-Type.
    pub fn mark_native_grpc_request_for_test(ctx: &mut crate::plugins::RequestContext) {
        ctx.set_request_http_flavor(crate::config::types::HttpFlavor::Grpc);
    }

    /// Force the representation gate's pristine origin-encoding marker so a
    /// defensive identity-only decoder branch can be exercised independently of
    /// the production snapshotter, which intentionally stamps only non-identity
    /// codings.
    pub fn set_original_response_content_encoding_for_test(
        ctx: &mut crate::plugins::RequestContext,
        content_encoding: &str,
    ) {
        ctx.metadata.insert(
            crate::proxy::ORIGIN_ENCODED_RESPONSE_METADATA_KEY.to_string(),
            content_encoding.to_string(),
        );
    }

    /// Run the proxy's real request-init stamp over a context whose raw wire
    /// headers are already set, exactly as the H1/H2 and H3 handlers do
    /// immediately after `set_raw_headers` and before any `before_proxy` hook.
    ///
    /// Tests drive the production snapshotter rather than a setter so the
    /// pristine `Accept-Encoding` a test asserts on is the one the gateway would
    /// actually have captured.
    pub fn stamp_original_request_metadata_for_test(ctx: &mut crate::plugins::RequestContext) {
        crate::proxy::stamp_original_request_metadata(ctx);
    }

    /// Stamp the retained gRPC-Web client representation the way
    /// `on_request_received` does, so tests can build a request whose live
    /// `content-type` has already been rewritten to `application/grpc` while
    /// the client is still a gRPC-Web browser.
    pub fn retain_grpc_web_client_content_type_for_test(
        ctx: &mut crate::plugins::RequestContext,
        content_type: &str,
    ) {
        crate::plugins::grpc_web::retain_client_content_type_for_errors(ctx, content_type);
    }

    /// Drive the governed synthetic short-circuit body phase — the publication
    /// path for gateway-generated bytes (plugin short-circuit, mock,
    /// semantic-cache hit, serverless terminate, dedup replay).
    ///
    /// This is the only way to exercise the shared representation gate under
    /// `RepresentationOrigin::GatewayGenerated`. Those bytes have no
    /// pre-`after_proxy` snapshot, so the gate reads live headers instead, and
    /// its provenance rules there are not reachable through
    /// [`transform_buffered_response_body_with_deadline_full_for_test`].
    pub async fn apply_synthetic_response_body_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut HashMap<String, String>,
        response_body: &mut bytes::Bytes,
    ) {
        // The returned policy witness only matters to the shared finalizer,
        // which re-decides body policy after its deliberately-late reject-path
        // `after_proxy` chain; drive `finalize_synthetic_response_for_test` to
        // exercise that.
        let _ = crate::proxy::apply_synthetic_response_body_hooks(
            plugins,
            ctx,
            response_status,
            response_headers,
            response_body,
        )
        .await;
    }

    /// Drive the complete shared H1/H2/H3 synthetic-response finalizer,
    /// including the empty-body scheduling gate and rejection replacement.
    pub async fn finalize_synthetic_response_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut HashMap<String, String>,
        response_body: &mut bytes::Bytes,
    ) {
        crate::proxy::apply_reject_after_proxy_and_synthetic_body_hooks(
            plugins,
            ctx,
            response_status,
            response_headers,
            response_body,
            false,
            false,
        )
        .await
    }

    /// The stamped `Content-Length` a LATER buffered body transform will read
    /// for this response.
    ///
    /// This is `mcp_gateway`'s own precheck expression, character for character
    /// (`get(ORIGINAL_RESPONSE_CONTENT_LENGTH_METADATA_KEY).and_then(parse)`), so
    /// a test asserting on it is asserting on what the MCP reverse-mapping
    /// transform actually sees. The key is deliberately stripped from transaction
    /// metadata, so `clone_log_metadata` cannot answer this.
    pub fn stamped_response_content_length_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<usize> {
        ctx.metadata
            .get(crate::proxy::ORIGINAL_RESPONSE_CONTENT_LENGTH_METADATA_KEY)
            .and_then(|value| value.parse::<usize>().ok())
    }

    /// The low-cardinality reason the shared representation gate rejected this
    /// response, or `None` when it was never rejected.
    pub fn representation_rejection_reason_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<&str> {
        ctx.metadata
            .get(crate::proxy::REPRESENTATION_REJECTED_METADATA_KEY)
            .map(String::as_str)
    }

    /// Exercise the buffered gRPC trailer-disposition boundary used after a
    /// client-visible body rewrite.
    pub fn discard_grpc_application_trailers_after_body_rewrite_for_test(
        response_headers: &mut HashMap<String, String>,
        response_trailers: &mut HashMap<String, String>,
        header_shadowed_trailer_keys: &[&str],
    ) {
        let header_shadowed_trailer_keys: std::collections::HashSet<String> =
            header_shadowed_trailer_keys
                .iter()
                .map(|name| (*name).to_string())
                .collect();
        crate::proxy::grpc_proxy::discard_grpc_application_trailers_after_body_rewrite(
            response_headers,
            response_trailers,
            &header_shadowed_trailer_keys,
        );
    }

    /// Model the H3 bridge transition from a non-empty backend response to a
    /// synthesized Trailers-Only gateway response, including split-response
    /// finalization.
    pub fn finalize_selected_buffered_grpc_terminal_response_for_test(
        mut response_headers: HashMap<String, String>,
        mut stale_backend_trailers: HashMap<String, String>,
    ) -> (HashMap<String, String>, HashMap<String, String>) {
        let mut authoritative_terminal_metadata = None;
        crate::proxy::grpc_proxy::select_buffered_grpc_terminal_response(
            &response_headers,
            &mut stale_backend_trailers,
            &mut authoritative_terminal_metadata,
        );
        crate::proxy::grpc_proxy::finalize_buffered_grpc_split_response(
            &mut response_headers,
            &mut stale_backend_trailers,
            &std::collections::HashSet::new(),
            None,
            authoritative_terminal_metadata.as_ref(),
            None,
        );
        (response_headers, stale_backend_trailers)
    }

    /// Drive the transaction-metadata status refresh the buffered gRPC paths run
    /// after trailer reconciliation, including the body-framed gRPC-Web case
    /// where the terminal status is deliberately absent from both maps.
    pub fn refresh_grpc_status_metadata_for_test<MS: std::hash::BuildHasher>(
        metadata: &mut std::collections::HashMap<String, String, MS>,
        trailers: &HashMap<String, String>,
        headers: &HashMap<String, String>,
        terminal_metadata_is_body_framed: bool,
    ) {
        crate::proxy::grpc_proxy::refresh_grpc_status_metadata_with_body_framed_terminal(
            metadata,
            trailers,
            headers,
            terminal_metadata_is_body_framed,
        );
    }

    /// Run reject-path `after_proxy` hooks (including chain-level response
    /// route-header finalization) over an already-built rejection map.
    pub async fn apply_replaceable_after_proxy_hooks_to_rejection_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        status_code: &mut u16,
        response_body: &mut bytes::Bytes,
        response_headers: &mut HashMap<String, String>,
    ) {
        crate::proxy::apply_replaceable_after_proxy_hooks_to_rejection(
            plugins,
            ctx,
            status_code,
            response_body,
            response_headers,
        )
        .await;
    }

    /// Run reject-path `after_proxy` hooks over a charged backend deadline
    /// terminal (#5744): bounded as over the gateway deadline terminal, with
    /// the rejection's own wording kept.
    pub async fn apply_after_proxy_hooks_to_charged_deadline_rejection_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        status_code: &mut u16,
        response_body: &mut bytes::Bytes,
        response_headers: &mut HashMap<String, String>,
    ) {
        crate::proxy::apply_after_proxy_hooks_to_charged_deadline_rejection(
            plugins,
            ctx,
            status_code,
            response_body,
            response_headers,
        )
        .await;
    }

    /// Run reject-path `after_proxy` hooks over a gateway-generated gRPC-Web
    /// error terminal (#5747): bounded as over the charged terminal, with the
    /// terminal's own wording kept.
    pub async fn apply_after_proxy_hooks_to_gateway_error_terminal_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        status_code: &mut u16,
        response_body: &mut bytes::Bytes,
        response_headers: &mut HashMap<String, String>,
    ) {
        crate::proxy::apply_after_proxy_hooks_to_gateway_error_terminal(
            plugins,
            ctx,
            status_code,
            response_body,
            response_headers,
        )
        .await;
    }

    /// Build the gRPC-Web error terminal proxy core's native gRPC branch
    /// returns for a gateway-generated backend error (#5747), through the same
    /// out-of-line builder both of that arm's gRPC-Web call sites use.
    pub async fn grpc_web_gateway_error_response_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_content_type: &str,
        grpc_status: u32,
        message: &str,
        initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    ) -> http::Response<crate::proxy::ProxyBody> {
        crate::proxy::boxed_grpc_web_gateway_error_response(
            plugins,
            ctx,
            response_content_type,
            grpc_status,
            message,
            initial_response_header_policy_plugins,
        )
        .await
    }

    /// The HTTP/3 plain bridge's header map for a gRPC-Web gateway error
    /// terminal selected after `after_proxy` decorated `head_headers` (#5747),
    /// here a response found too large while its body is collected.
    pub fn h3_grpc_web_gateway_error_after_head_headers_for_test(
        ctx: &mut crate::plugins::RequestContext,
        head_headers: &HashMap<String, String>,
        terminal_headers: HashMap<String, String>,
    ) -> HashMap<String, String> {
        crate::http3::cross_protocol::plain_grpc_web_gateway_error_after_head_headers(
            ctx,
            head_headers,
            terminal_headers,
        )
    }

    /// The HTTP/3 plain bridge's charged gRPC-Web terminal for a budget expiry
    /// after `after_proxy` added `gateway_headers` to the backend's response
    /// head (#5744): its status and header map.
    pub fn h3_charged_grpc_web_terminal_after_head_for_test(
        mut backend_headers: HashMap<String, String>,
        gateway_headers: HashMap<String, String>,
    ) -> Option<(u16, HashMap<String, String>)> {
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/test.Service/Call".to_string(),
        );
        ctx.set_grpc_deadline_budget(Some(1_000));
        ctx.begin_buffered_deadline_response_header_provenance(&backend_headers);
        backend_headers.extend(gateway_headers);
        ctx.record_deadline_response_header_mutations(&backend_headers);
        match crate::http3::cross_protocol::plain_grpc_web_backend_deadline_after_head(
            &mut ctx,
            &backend_headers,
        ) {
            crate::plugins::PluginResult::Reject {
                status_code,
                headers,
                ..
            } => Some((status_code, headers)),
            _ => None,
        }
    }

    /// Run the HTTP/3 bridge's reject-path `response_committed` observers over
    /// a native gRPC rejection built from `headers`. Returns whether they
    /// replaced it with the gateway deadline terminal, and its final
    /// `grpc-message`.
    pub async fn h3_run_reject_committed_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        headers: &HashMap<String, String>,
        charged_backend_deadline: bool,
    ) -> (bool, Option<String>) {
        use crate::http3::cross_protocol as bridge;
        let status = http::StatusCode::OK;
        let (mut normalized, mut translated) =
            bridge::normalize_reject_for_client(ctx, status, bytes::Bytes::new(), headers, true);
        let replaced = bridge::run_cross_protocol_reject_committed_hooks(
            plugins,
            ctx,
            true,
            charged_backend_deadline,
            &mut normalized,
            &mut translated,
        )
        .await;
        (replaced, normalized.grpc_message)
    }

    /// Run the HTTP/3 plain bridge's buffered response-body plugin pipeline,
    /// which its reqwest and mesh-egress arms share, over a buffered response.
    pub async fn h3_run_plain_buffered_response_plugin_pipeline_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut HashMap<String, String>,
        response_body: &mut bytes::Bytes,
    ) {
        crate::http3::cross_protocol::run_plain_buffered_response_plugin_pipeline(
            plugins,
            ctx,
            response_status,
            response_headers,
            response_body,
            &[],
            &[],
        )
        .await;
    }

    pub fn plugin_capabilities_for_plugins_for_test(
        plugins: &[Arc<dyn Plugin>],
    ) -> crate::PluginCapabilities {
        crate::plugin_cache::plugin_capabilities_for_plugins_for_test(plugins)
    }

    pub async fn run_after_proxy_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> bool {
        crate::proxy::run_after_proxy_hooks(plugins, ctx, response_status, response_headers)
            .await
            .is_some()
    }

    /// Run the production `before_proxy` chain including the chain-level
    /// request route-header finalization phase (GHSA-3xxr-xhhj-9962).
    pub async fn run_before_proxy_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> crate::plugins::PluginResult {
        crate::proxy::run_before_proxy_hooks_for_backend_path_policy(
            plugins,
            ctx,
            headers,
            false,
            crate::proxy::BackendPathBeforeProxyPass::Initial,
        )
        .await
    }

    /// The production successful-WebSocket-handshake response header pass,
    /// including the matched route response-header list.
    pub fn finalize_successful_websocket_response_headers_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &crate::plugins::RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) {
        crate::proxy::finalize_successful_websocket_response_headers(
            plugins,
            ctx,
            response_status,
            response_headers,
        );
    }

    /// Like [`run_after_proxy_hooks_for_test`] but surfaces the terminal
    /// rejection parts (status, body, headers) when an `after_proxy` hook
    /// rejects or exhausts the RPC deadline, so tests can assert which gateway
    /// decorations survive onto the synthesized DEADLINE_EXCEEDED response.
    pub async fn run_after_proxy_hooks_reject_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) -> Option<(u16, bytes::Bytes, HashMap<String, String>)> {
        crate::proxy::run_after_proxy_hooks(plugins, ctx, response_status, response_headers)
            .await
            .map(|reject| (reject.status_code, reject.body, reject.headers))
    }

    /// Declare response-header keys a trusted hook wrote as a WHOLE-VALUE
    /// REPLACEMENT (a `response_transformer` `update`/`rename` destination, or
    /// an `add` into a slot a `remove` cleared), mirroring the declaration
    /// `response_transformer` makes. Lets tests exercise the
    /// owned-replacement-then-deadline path without a full proxy request.
    ///
    /// This is NOT the sticky-affinity cookie path — that is an APPEND and uses
    /// [`record_deadline_response_header_mutations_for_test`].
    pub fn record_deadline_owned_response_headers_for_test(
        ctx: &mut crate::plugins::RequestContext,
        owned_header_names: &[&str],
        response_headers: &HashMap<String, String>,
    ) {
        ctx.record_deadline_owned_response_headers(owned_header_names, response_headers);
    }

    /// Record a gateway-authored response-header APPEND into deadline
    /// provenance without claiming ownership, mirroring what proxy core does
    /// after injecting the sticky-session affinity `Set-Cookie` outside any
    /// plugin mutation. Lets tests exercise the sticky-cookie-then-deadline
    /// path without a full proxy request.
    pub fn record_deadline_response_header_mutations_for_test(
        ctx: &mut crate::plugins::RequestContext,
        response_headers: &HashMap<String, String>,
    ) {
        ctx.record_deadline_response_header_mutations(response_headers);
    }

    pub async fn transform_buffered_response_body_with_deadline_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut HashMap<String, String>,
        response_body: &mut bytes::Bytes,
        grpc_web_response_content_type: Option<&str>,
    ) -> bool {
        transform_buffered_response_body_with_deadline_and_policy_for_test(
            plugins,
            ctx,
            response_status,
            response_headers,
            response_body,
            grpc_web_response_content_type,
            &[],
        )
        .await
    }

    pub async fn transform_buffered_response_body_with_deadline_and_policy_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut HashMap<String, String>,
        response_body: &mut bytes::Bytes,
        grpc_web_response_content_type: Option<&str>,
        initial_response_header_policy_plugins: &[Arc<dyn Plugin>],
    ) -> bool {
        crate::proxy::transform_buffered_response_body_with_deadline(
            plugins,
            ctx,
            // These helpers publish a real backend response, matching every
            // production caller that has not seen an `on_response_body` reject.
            crate::proxy::buffered_response_representation_origin(false),
            response_status,
            response_headers,
            response_body,
            grpc_web_response_content_type,
            initial_response_header_policy_plugins,
        )
        .await
        .0
    }

    /// The final per-frontend repair point for a gateway-replaced `401`
    /// (issue #6774), run where every frontend runs it: after the buffered
    /// transform and policy stages, before committed observers and the wire.
    pub fn ensure_replaced_response_challenge_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &crate::plugins::RequestContext,
        response_status: u16,
        response_headers: &mut HashMap<String, String>,
    ) {
        crate::proxy::ensure_replaced_response_challenge(
            plugins,
            ctx,
            response_status,
            response_headers,
        );
    }

    pub fn strip_content_length_for_streaming_grpc_deadline_for_test(
        response_headers: &mut HashMap<String, String>,
        deadline_enabled: bool,
    ) {
        let deadline = deadline_enabled.then(tokio::time::Instant::now);
        crate::proxy::strip_content_length_for_streaming_grpc_deadline(response_headers, deadline);
    }

    /// Terminal request-upload faults the full-duplex native-H3 gRPC relay can
    /// observe (issue #3283). Mirrors `http3::server::H3GrpcUploadFault` so unit
    /// tests can pin the signalling / RPC-termination contract without widening
    /// the runtime API.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum H3GrpcUploadFaultKind {
        ClientAbort,
        MalformedTrailers,
        RequestTrailersTooLarge,
        MalformedBody,
        GatewayTerminated,
        Oversize,
        BackendUploadHalted,
        AuthorizationExpired,
    }

    fn h3_grpc_upload_fault_for_test(
        kind: H3GrpcUploadFaultKind,
    ) -> crate::http3::server::H3GrpcUploadFault {
        match kind {
            H3GrpcUploadFaultKind::ClientAbort => {
                crate::http3::server::H3GrpcUploadFault::ClientAbort
            }
            H3GrpcUploadFaultKind::MalformedTrailers => {
                crate::http3::server::H3GrpcUploadFault::MalformedTrailers
            }
            H3GrpcUploadFaultKind::RequestTrailersTooLarge => {
                crate::http3::server::H3GrpcUploadFault::RequestTrailersTooLarge
            }
            H3GrpcUploadFaultKind::MalformedBody => {
                crate::http3::server::H3GrpcUploadFault::MalformedBody
            }
            H3GrpcUploadFaultKind::GatewayTerminated => {
                crate::http3::server::H3GrpcUploadFault::GatewayTerminated
            }
            H3GrpcUploadFaultKind::Oversize => crate::http3::server::H3GrpcUploadFault::Oversize,
            H3GrpcUploadFaultKind::BackendUploadHalted => {
                crate::http3::server::H3GrpcUploadFault::BackendUploadHalted
            }
            H3GrpcUploadFaultKind::AuthorizationExpired => {
                crate::http3::server::H3GrpcUploadFault::AuthorizationExpired(
                    crate::proxy::auth_lifetime::StreamAuthTermination::CredentialExpired,
                )
            }
        }
    }

    /// Client-visible `(grpc-status, grpc-message)` for a native-H3 gRPC
    /// request-upload fault, or `None` when the fault does not end the RPC and
    /// therefore has no client-visible signalling at all — the type system
    /// enforces that: only `H3GrpcUploadFault::terminating()` mints the value
    /// that carries a signal.
    pub fn h3_grpc_upload_fault_signal_for_test(
        kind: H3GrpcUploadFaultKind,
    ) -> Option<(u32, &'static str)> {
        h3_grpc_upload_fault_for_test(kind)
            .terminating()
            .map(|fault| fault.grpc_signal())
    }

    /// Whether observing this upload fault must END the RPC. A backend that
    /// stops accepting request DATA after it has everything it needs must NOT.
    pub fn h3_grpc_upload_fault_terminates_rpc_for_test(kind: H3GrpcUploadFaultKind) -> bool {
        h3_grpc_upload_fault_for_test(kind).terminating().is_some()
    }

    /// Return true when publishing `kind` on the shared upload state wakes the
    /// response relay's terminating-fault wait, and false when the wait stays
    /// parked (a non-terminating fault). Times out rather than hanging.
    pub async fn h3_grpc_upload_fault_wakes_relay_for_test(
        kind: H3GrpcUploadFaultKind,
        publish_before_wait: bool,
    ) -> bool {
        let state = std::sync::Arc::new(crate::http3::server::H3GrpcUploadState::new());
        let fault = h3_grpc_upload_fault_for_test(kind);
        if publish_before_wait {
            state.publish_fault(fault);
        } else {
            let publisher = std::sync::Arc::clone(&state);
            tokio::spawn(async move {
                tokio::task::yield_now().await;
                publisher.publish_fault(fault);
            });
        }
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            crate::http3::server::h3_grpc_terminating_upload_fault(&state),
        )
        .await
        .is_ok()
    }

    /// The first fault latches: a later one never rewrites the RPC's outcome.
    pub fn h3_grpc_upload_fault_latches_first_for_test(
        first: H3GrpcUploadFaultKind,
        second: H3GrpcUploadFaultKind,
    ) -> H3GrpcUploadFaultKind {
        let state = crate::http3::server::H3GrpcUploadState::new();
        state.publish_fault(h3_grpc_upload_fault_for_test(first));
        state.publish_fault(h3_grpc_upload_fault_for_test(second));
        match state.fault() {
            Some(crate::http3::server::H3GrpcUploadFault::ClientAbort) => {
                H3GrpcUploadFaultKind::ClientAbort
            }
            Some(crate::http3::server::H3GrpcUploadFault::MalformedTrailers) => {
                H3GrpcUploadFaultKind::MalformedTrailers
            }
            Some(crate::http3::server::H3GrpcUploadFault::RequestTrailersTooLarge) => {
                H3GrpcUploadFaultKind::RequestTrailersTooLarge
            }
            Some(crate::http3::server::H3GrpcUploadFault::MalformedBody) => {
                H3GrpcUploadFaultKind::MalformedBody
            }
            Some(crate::http3::server::H3GrpcUploadFault::GatewayTerminated) => {
                H3GrpcUploadFaultKind::GatewayTerminated
            }
            Some(crate::http3::server::H3GrpcUploadFault::Oversize) => {
                H3GrpcUploadFaultKind::Oversize
            }
            Some(crate::http3::server::H3GrpcUploadFault::BackendUploadHalted) => {
                H3GrpcUploadFaultKind::BackendUploadHalted
            }
            Some(crate::http3::server::H3GrpcUploadFault::AuthorizationExpired(_)) => {
                H3GrpcUploadFaultKind::AuthorizationExpired
            }
            None => unreachable!("a published fault must latch"),
        }
    }

    /// The fault a native-H3 gRPC upload state latches when `kind` is published
    /// while the client's connection is `peer` (issue #6772): a
    /// gateway-terminated read on a connection the client closed latches as
    /// the client's abort.
    pub fn h3_grpc_upload_fault_latched_with_peer_for_test(
        kind: H3GrpcUploadFaultKind,
        peer: Option<crate::plugins::PeerConnectionSignal>,
    ) -> H3GrpcUploadFaultKind {
        let state = crate::http3::server::H3GrpcUploadState::new().with_peer_connection(peer);
        state.publish_fault(h3_grpc_upload_fault_for_test(kind));
        match state.fault() {
            Some(crate::http3::server::H3GrpcUploadFault::ClientAbort) => {
                H3GrpcUploadFaultKind::ClientAbort
            }
            Some(crate::http3::server::H3GrpcUploadFault::MalformedTrailers) => {
                H3GrpcUploadFaultKind::MalformedTrailers
            }
            Some(crate::http3::server::H3GrpcUploadFault::RequestTrailersTooLarge) => {
                H3GrpcUploadFaultKind::RequestTrailersTooLarge
            }
            Some(crate::http3::server::H3GrpcUploadFault::MalformedBody) => {
                H3GrpcUploadFaultKind::MalformedBody
            }
            Some(crate::http3::server::H3GrpcUploadFault::GatewayTerminated) => {
                H3GrpcUploadFaultKind::GatewayTerminated
            }
            Some(crate::http3::server::H3GrpcUploadFault::Oversize) => {
                H3GrpcUploadFaultKind::Oversize
            }
            Some(crate::http3::server::H3GrpcUploadFault::BackendUploadHalted) => {
                H3GrpcUploadFaultKind::BackendUploadHalted
            }
            Some(crate::http3::server::H3GrpcUploadFault::AuthorizationExpired(_)) => {
                H3GrpcUploadFaultKind::AuthorizationExpired
            }
            None => unreachable!("a published fault must latch"),
        }
    }

    /// Replay a sequence of QUIC close reasons through the HTTP/3 peer watch's
    /// write-once close latch, classifying each with the watch's own
    /// predicate, and return the latched verdict: `None` while every
    /// observation saw an open connection, `Some(true)` when the first
    /// observed close was the client's (issue #6772). Models a request task
    /// settling its terminal after the h3 teardown's `LocallyClosed`
    /// overwrote a client's close.
    pub fn quic_close_latch_verdict_for_test(
        observed: Vec<Option<quinn::ConnectionError>>,
    ) -> Option<bool> {
        let latch = crate::proxy::client_abort::ConnectionCloseLatch::new();
        let mut verdict = None;
        for reason in observed {
            verdict = latch.observe(
                reason
                    .as_ref()
                    .map(crate::http3::server::quinn_close_reason_is_peer),
            );
        }
        verdict
    }

    /// The positive classification of a failed HTTP/3 request-stream read
    /// (issue #6772).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum H3RequestReadFailureKind {
        ClientAbort,
        Malformed,
        GatewayTerminated,
    }

    /// Classify the QUIC connection error h3 surfaced for a request-stream
    /// read, exactly as `classify_h3_request_read_error` does for a remote
    /// connection error.
    pub fn h3_connection_error_incoming_failure_for_test(
        incoming: &h3::quic::ConnectionErrorIncoming,
    ) -> H3RequestReadFailureKind {
        match crate::http3::stream_util::classify_connection_error_incoming(incoming) {
            crate::http3::stream_util::H3RequestReadFailure::ClientAbort => {
                H3RequestReadFailureKind::ClientAbort
            }
            crate::http3::stream_util::H3RequestReadFailure::Malformed => {
                H3RequestReadFailureKind::Malformed
            }
            crate::http3::stream_util::H3RequestReadFailure::GatewayTerminated => {
                H3RequestReadFailureKind::GatewayTerminated
            }
        }
    }

    /// Shape of the native-H3 gRPC request upload at the instant the
    /// response-header wait expires (issue #3283).
    ///
    /// Mirrors what the relay can observe on the shared upload state so unit
    /// tests can pin the attribution contract without a live QUIC backend.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct H3GrpcHeaderWaitScenario {
        /// The upload reached a clean FIN before the wait expired.
        pub upload_complete: bool,
        /// The pump is parked on a backend write / FIN, not on the client.
        pub blocked_on_backend: bool,
        /// A latched fault, if any.
        pub fault: Option<H3GrpcUploadFaultKind>,
    }

    /// Whether a native-H3 gRPC response-header wait expiry with this shape is
    /// charged to the BACKEND (a real read timeout that must reach CB / passive
    /// health / adaptive concurrency / fallback) rather than to a stalled client.
    pub fn h3_grpc_header_wait_expiry_blames_backend_for_test(
        scenario: H3GrpcHeaderWaitScenario,
    ) -> bool {
        let state = crate::http3::server::H3GrpcUploadState::new();
        if scenario.upload_complete {
            state.mark_complete();
        }
        state.set_blocked_on_backend(scenario.blocked_on_backend);
        if let Some(kind) = scenario.fault {
            state.publish_fault(h3_grpc_upload_fault_for_test(kind));
        }
        matches!(
            crate::http3::server::classify_h3_grpc_header_wait_expiry(&state),
            crate::http3::server::H3GrpcHeaderWaitExpiry::BackendStalled
        )
    }

    /// Return true when an indefinitely stalled downstream H3 write is
    /// cancelled by the supplied absolute deadline.
    pub async fn stalled_h3_response_write_expires_for_test(
        deadline: tokio::time::Instant,
    ) -> bool {
        let write = std::future::pending::<Result<(), ()>>();
        matches!(
            crate::http3::stream_util::await_response_write_before_deadline(Some(deadline), write,)
                .await,
            Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded)
        )
    }

    /// Whether a captured authorization plan has already elapsed — the exact
    /// Instant check native plain-H3 relays use at backend EOS before `finish()`
    /// (issue #4363).
    pub fn captured_authorization_elapsed_for_test(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        crate::http3::stream_util::captured_authorization_elapsed(plan)
    }

    /// Outcome of racing one native-H3 gRPC upload-pump await against shutdown
    /// and the admitted authorization plan.
    #[derive(Debug, PartialEq, Eq)]
    pub enum H3GrpcUploadAwaitOutcomeForTest<T> {
        Ready(T),
        Cancelled,
        AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    }

    /// Race one native-H3 gRPC upload-pump receive or commit against the
    /// admitted authorization plan — the exact seam `run_h3_grpc_upload_pump`
    /// uses for frontend DATA, backend DATA, trailers, and FIN.
    pub async fn h3_grpc_upload_await_until_authorization_for_test<F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        shutdown: &tokio::sync::Notify,
        fut: F,
    ) -> H3GrpcUploadAwaitOutcomeForTest<F::Output>
    where
        F: std::future::Future,
    {
        match crate::http3::server::h3_grpc_upload_await_until_authorization(plan, shutdown, fut)
            .await
        {
            crate::http3::server::H3GrpcUploadAwaitOutcome::Ready(value) => {
                H3GrpcUploadAwaitOutcomeForTest::Ready(value)
            }
            crate::http3::server::H3GrpcUploadAwaitOutcome::Cancelled => {
                H3GrpcUploadAwaitOutcomeForTest::Cancelled
            }
            crate::http3::server::H3GrpcUploadAwaitOutcome::AuthorizationExpired(termination) => {
                H3GrpcUploadAwaitOutcomeForTest::AuthorizationExpired(termination)
            }
        }
    }

    /// Return true when a terminal H3 status that is immediately writable can
    /// still complete after the timer selected the zero-DATA deadline path.
    pub async fn ready_h3_terminal_write_wins_expired_deadline_for_test(
        deadline: tokio::time::Instant,
    ) -> bool {
        matches!(
            crate::http3::stream_util::await_terminal_response_write_before_deadline(
                Some(deadline),
                std::future::ready(Ok::<(), ()>(())),
            )
            .await,
            Ok(())
        )
    }

    /// Return true when an immediately-ready post-deadline terminal rejection
    /// write completes under the shared gateway grace.
    pub async fn ready_h3_post_deadline_terminal_write_completes_for_test() -> bool {
        matches!(
            crate::http3::stream_util::await_post_deadline_terminal_response_write(
                std::future::ready(Ok::<(), ()>(())),
            )
            .await,
            Ok(())
        )
    }

    /// Spawn a stalled post-deadline terminal rejection write under the shared
    /// gateway grace. Callers in paused-time tests must advance simulated time
    /// by [`h3_post_deadline_terminal_write_grace_for_test`] before awaiting the
    /// handle — this helper intentionally never calls Tokio `test-util` APIs.
    pub fn spawn_stalled_h3_post_deadline_terminal_write_for_test() -> tokio::task::JoinHandle<bool>
    {
        let write = std::future::pending::<Result<(), ()>>();
        tokio::spawn(async move {
            matches!(
                crate::http3::stream_util::await_post_deadline_terminal_response_write(write).await,
                Err(crate::http3::stream_util::H3ResponseWriteError::DeadlineExceeded)
            )
        })
    }

    /// The backend request the HTTP/3 plain bridge builds for one attempt,
    /// for `proxy_headers` under the RPC deadline in force (#5734).
    ///
    /// The attempt's selected target is the proxy's own `backend_host` /
    /// `backend_port`, as on a proxy without an upstream.
    pub fn h3_plain_bridge_backend_request_for_test(
        state: &crate::proxy::ProxyState,
        proxy: &crate::config::types::Proxy,
        proxy_headers: &HashMap<String, String>,
        backend_url: &str,
        grpc_deadline_at: Option<tokio::time::Instant>,
    ) -> Result<reqwest::Request, reqwest::Error> {
        h3_plain_bridge_backend_request_with_early_data_for_test(
            state,
            proxy,
            proxy_headers,
            backend_url,
            grpc_deadline_at,
            false,
        )
    }

    /// [`h3_plain_bridge_backend_request_for_test`] for a request that did
    /// (`is_early_data == true`) or did not arrive in TLS 1.3 0-RTT.
    pub fn h3_plain_bridge_backend_request_with_early_data_for_test(
        state: &crate::proxy::ProxyState,
        proxy: &crate::config::types::Proxy,
        proxy_headers: &HashMap<String, String>,
        backend_url: &str,
        grpc_deadline_at: Option<tokio::time::Instant>,
        is_early_data: bool,
    ) -> Result<reqwest::Request, reqwest::Error> {
        let client = reqwest::Client::new();
        crate::http3::cross_protocol::build_plain_request_builder(
            &client,
            state,
            proxy,
            reqwest::Method::POST,
            proxy_headers,
            backend_url,
            &proxy.backend_host,
            proxy.backend_port,
            "203.0.113.1",
            "203.0.113.1",
            /* request_is_secure = */ true,
            is_early_data,
            grpc_deadline_at,
        )
        .build()
    }

    pub fn h3_post_deadline_terminal_write_grace_for_test() -> std::time::Duration {
        crate::http3::stream_util::H3_POST_DEADLINE_TERMINAL_WRITE_GRACE
    }

    pub fn h3_normalize_reject_for_client_for_test(
        ctx: &mut crate::plugins::RequestContext,
        status: http::StatusCode,
        body: bytes::Bytes,
        headers: &std::collections::HashMap<String, String>,
        native_grpc: bool,
    ) -> (
        NormalizedRejectResponse,
        Option<crate::plugins::grpc_web::GrpcWebErrorResponse>,
    ) {
        let (normalized, grpc_web_error) =
            crate::http3::cross_protocol::normalize_reject_for_client(
                ctx,
                status,
                body,
                headers,
                native_grpc,
            );
        (
            NormalizedRejectResponse {
                http_status: normalized.http_status,
                headers: normalized.headers,
                body: normalized.body,
                grpc_status: normalized.grpc_status,
                grpc_message: normalized.grpc_message,
                failed_websocket_handshake: normalized.failed_websocket_handshake,
                grpc_trailers: normalized.grpc_trailers,
            },
            grpc_web_error,
        )
    }

    pub fn grpc_deadline_can_send_terminal_status_for_test(bytes_offered: u64) -> bool {
        crate::http3::stream_util::grpc_deadline_can_send_terminal_status(bytes_offered)
    }

    pub fn client_grpc_deadline_response_for_request_for_test(
        content_type: &str,
    ) -> DeadlineBackendResponse {
        let ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/test.Service/Call".to_string(),
        );
        let request_headers =
            HashMap::from([("content-type".to_string(), content_type.to_string())]);
        let response = crate::proxy::client_grpc_deadline_exceeded_response_for_request(
            &ctx,
            &request_headers,
            None,
        );
        let body = match response.body {
            crate::retry::ResponseBody::Buffered(body) => body.to_vec(),
            crate::retry::ResponseBody::Streaming { .. }
            | crate::retry::ResponseBody::StreamingH2(_)
            | crate::retry::ResponseBody::StreamingH3(_) => Vec::new(),
        };
        DeadlineBackendResponse {
            status_code: response.status_code,
            headers: response.headers,
            body,
            connection_error: response.connection_error,
            error_class: response.error_class,
        }
    }

    pub fn response_header_deadline_for_test(
        client_deadline_after_ms: Option<u64>,
        backend_read_timeout_ms: u64,
    ) -> Option<(bool, u128)> {
        let read_started_at = tokio::time::Instant::now();
        let client_deadline = client_deadline_after_ms.and_then(|millis| {
            read_started_at.checked_add(std::time::Duration::from_millis(millis))
        });
        crate::proxy::response_header_deadline(
            client_deadline,
            backend_read_timeout_ms,
            read_started_at,
        )
        .map(|(deadline, source)| {
            (
                matches!(source, crate::proxy::ResponseHeaderDeadlineSource::Client),
                deadline
                    .saturating_duration_since(read_started_at)
                    .as_millis(),
            )
        })
    }

    pub fn can_use_direct_http2_pool(
        enable_http2: bool,
        retain_request_body: bool,
        requires_request_body_buffering: bool,
    ) -> bool {
        crate::proxy::can_use_direct_http2_pool(
            enable_http2,
            retain_request_body,
            requires_request_body_buffering,
        )
    }

    /// Issue #3942: ordinary unlimited direct-H2 must not wrap
    /// `SizeLimitedIncoming` (the adapter treats `max_bytes = 0` as deny-all
    /// and a `usize::MAX` wrap still costs a per-frame atomic + limit compare).
    /// The Passthrough arm keeps the early-return cancel oneshot.
    pub fn direct_h2_uses_limit_adapter(
        max_request_body_bytes: usize,
        needs_upload_completion_gate: bool,
        observes_grpc_messages: bool,
    ) -> bool {
        crate::proxy::body::direct_h2_uses_limit_adapter(
            max_request_body_bytes,
            needs_upload_completion_gate,
            observes_grpc_messages,
        )
    }

    pub fn new_direct_h2_bytes_latch_for_test()
    -> std::sync::Arc<crate::proxy::body::DirectH2BytesLatch> {
        std::sync::Arc::new(crate::proxy::body::DirectH2BytesLatch::new())
    }

    pub fn finish_direct_h2_passthrough_bytes_for_test(
        observed: &std::sync::atomic::AtomicU64,
        seen: u64,
        published: &mut bool,
        latch: &crate::proxy::body::DirectH2BytesLatch,
    ) {
        crate::proxy::body::publish_passthrough_request_bytes(observed, seen, published, latch);
    }

    pub fn request_may_have_body(method: &str, headers: &HashMap<String, String>) -> bool {
        crate::proxy::request_may_have_body(method, headers)
    }

    /// Whether the HTTP/1.1 dispatchers add explicit `Transfer-Encoding:
    /// chunked` for this method and outbound body.
    pub fn h1_request_requires_explicit_chunked_framing<B>(method: &str, body: &B) -> bool
    where
        B: http_body::Body + ?Sized,
    {
        crate::proxy::h1_request_requires_explicit_chunked_framing(method, body)
    }

    /// Proxy core's pre-body final-header boundary: provisional media-type
    /// skip recording and clone-on-write stale request-digest retirement.
    pub fn finalize_request_transformer_headers(
        ctx: &mut crate::plugins::RequestContext,
        owned_proxy_headers: &mut Option<HashMap<String, String>>,
    ) {
        crate::proxy::finalize_request_transformer_headers(ctx, owned_proxy_headers)
    }

    /// Native HTTP/3 deferred-pass variant of the final-header boundary.
    pub fn finalize_request_transformer_headers_in_map(
        ctx: &mut crate::plugins::RequestContext,
        headers: &mut HashMap<String, String>,
    ) {
        crate::proxy::finalize_request_transformer_headers_in_map(ctx, headers)
    }

    pub fn apply_finalized_request_egress_header_overlay(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        owned_proxy_headers: &mut Option<HashMap<String, String>>,
        overlay: HashMap<String, String>,
        strip_baggage_keys: &[String],
    ) {
        crate::proxy::apply_finalized_request_egress_header_overlay(
            plugins,
            ctx,
            owned_proxy_headers,
            overlay,
            strip_baggage_keys,
        );
    }

    pub fn apply_finalized_request_egress_header_overlay_in_map(
        plugins: &[Arc<dyn Plugin>],
        ctx: &crate::plugins::RequestContext,
        headers: &mut HashMap<String, String>,
        overlay: HashMap<String, String>,
        strip_baggage_keys: &[String],
    ) {
        crate::proxy::apply_finalized_request_egress_header_overlay_in_map(
            plugins,
            ctx,
            headers,
            overlay,
            strip_baggage_keys,
        );
    }

    pub async fn apply_request_body_plugins(
        plugins: &[Arc<dyn Plugin>],
        headers: &HashMap<String, String>,
        body_bytes: Vec<u8>,
    ) -> Vec<u8> {
        let transformed = crate::proxy::apply_request_body_plugins_with_context(
            plugins, None, None, headers, body_bytes, None,
        )
        .await;
        uncharged_request_body_transform(transformed)
    }

    /// The transform chain with no request-buffer charge has nothing to
    /// refuse, so its capacity error is unreachable.
    fn uncharged_request_body_transform(
        transformed: Result<Vec<u8>, crate::proxy::RequestBodyCapacityExceeded>,
    ) -> Vec<u8> {
        match transformed {
            Ok(body) => body,
            Err(crate::proxy::RequestBodyCapacityExceeded) => {
                unreachable!("an uncharged body is never refused for capacity")
            }
        }
    }

    /// Run the PRODUCTION request-body transform chain with a request-buffer
    /// charge, so a test can observe that every replacement is charged before
    /// the next transform runs. `None` is the capacity refusal: the uncovered
    /// replacement and the body were dropped and the charge released.
    pub async fn apply_request_body_plugins_with_charge_for_test(
        plugins: &[Arc<dyn Plugin>],
        headers: &HashMap<String, String>,
        body: Vec<u8>,
        charge: &mut RequestBufferPermitProbe,
    ) -> Option<Vec<u8>> {
        crate::proxy::apply_request_body_plugins_with_context(
            plugins,
            None,
            None,
            headers,
            body,
            Some(&mut charge.0),
        )
        .await
        .ok()
    }

    /// Model the H1/H2 buffered request-body hook round trip: clone the live
    /// context into the compatibility hook context, run the transform chain and
    /// the final request-body chain on that clone, then hand state back to the
    /// live context exactly as the dispatcher does (typed terminals and staged
    /// state first, then the metadata swap). Returns the backend-bound body and
    /// the final chain's verdict.
    pub async fn run_buffered_request_body_hook_round_trip_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        headers: &HashMap<String, String>,
        body: Vec<u8>,
    ) -> (Vec<u8>, crate::plugins::PluginResult) {
        let mut hook_ctx = ctx.clone_for_final_request_body_hooks();
        let transformed = crate::proxy::apply_request_body_plugins_with_context(
            plugins,
            Some(&mut hook_ctx),
            None,
            headers,
            body,
            None,
        )
        .await;
        let transformed = uncharged_request_body_transform(transformed);
        let result = crate::proxy::run_final_request_body_hooks(
            plugins,
            Some(&mut hook_ctx),
            None,
            headers,
            &transformed,
        )
        .await;
        ctx.adopt_final_request_body_hook_context(hook_ctx);
        (transformed, result)
    }

    /// The listen port a WebSocket session's disconnect metadata reports
    /// (issue #7164).
    pub fn websocket_session_listen_port_for_test(
        ctx: &crate::plugins::RequestContext,
        is_tls: bool,
        env_config: &crate::config::EnvConfig,
    ) -> u16 {
        crate::proxy::websocket_session_listen_port(ctx, is_tls, env_config)
    }

    /// Whether a WebSocket session's tunnel gets the smaller TLS copy buffer.
    pub fn websocket_tunnel_is_tls_on_both_sides_for_test(
        is_tls: bool,
        is_h2_websocket: bool,
        backend_scheme: Option<crate::config::types::BackendScheme>,
    ) -> bool {
        crate::proxy::websocket_tunnel_is_tls_on_both_sides(is_tls, is_h2_websocket, backend_scheme)
    }

    /// Stage a typed AI usage snapshot on `ctx`, as a built-in AI plugin
    /// does, so hook hand-back tests can observe which context's value wins.
    pub fn stage_ai_usage_export_for_test(
        ctx: &mut crate::plugins::RequestContext,
        export: crate::plugins::AiUsageExport,
    ) {
        ctx.stage_ai_usage_export(export);
    }

    pub async fn apply_buffered_request_body_normalization_before_before_proxy_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        headers: &mut HashMap<String, String>,
        body: &mut Vec<u8>,
    ) -> crate::plugins::PluginResult {
        apply_buffered_request_body_normalization_with_requirements_for_test(
            plugins, ctx, headers, body, true, true,
        )
        .await
    }

    pub async fn apply_buffered_request_body_normalization_with_requirements_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        headers: &mut HashMap<String, String>,
        body: &mut Vec<u8>,
        needs_body_text: bool,
        needs_body_bytes: bool,
    ) -> crate::plugins::PluginResult {
        // With no request-buffer charge there is nothing for the budget to
        // refuse, so the phase always yields a plugin result.
        match crate::proxy::apply_buffered_request_body_normalization_before_before_proxy(
            plugins,
            ctx,
            headers,
            body,
            None,
            needs_body_text,
            needs_body_bytes,
        )
        .await
        {
            Ok(result) => result,
            Err(crate::proxy::RequestBodyCapacityExceeded) => {
                unreachable!("an uncharged body is never refused for capacity")
            }
        }
    }

    /// Outcome of the PRODUCTION pre-`before_proxy` normalization phase run
    /// with a request-buffer charge.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ChargedNormalizationOutcomeForTest {
        Continue,
        Rejected,
        BufferCapacityExceeded,
    }

    /// Run the PRODUCTION pre-`before_proxy` normalization phase with the
    /// collected body's request-buffer charge, exactly as both protocol
    /// handlers do, so a test can observe that a normalized (for example
    /// decompressed) body is charged before any later phase keeps it.
    pub async fn apply_buffered_request_body_normalization_with_charge_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        headers: &mut HashMap<String, String>,
        body: &mut Vec<u8>,
        charge: &mut RequestBufferPermitProbe,
    ) -> ChargedNormalizationOutcomeForTest {
        match crate::proxy::apply_buffered_request_body_normalization_before_before_proxy(
            plugins,
            ctx,
            headers,
            body,
            Some(&mut charge.0),
            true,
            true,
        )
        .await
        {
            Ok(crate::plugins::PluginResult::Continue) => {
                ChargedNormalizationOutcomeForTest::Continue
            }
            Ok(_) => ChargedNormalizationOutcomeForTest::Rejected,
            Err(crate::proxy::RequestBodyCapacityExceeded) => {
                ChargedNormalizationOutcomeForTest::BufferCapacityExceeded
            }
        }
    }

    /// Drive the client-request-contract phase exactly as both protocol
    /// handlers do, so external tests can compose it with real transformers
    /// instead of re-deriving the ordering.
    pub async fn apply_client_request_contract_validation_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        body: &[u8],
    ) -> crate::plugins::PluginResult {
        crate::proxy::apply_client_request_contract_validation(plugins, ctx, body).await
    }

    /// `true` when the pre-`before_proxy` requirements this request computes
    /// include a client-contract decision.
    pub fn client_request_contract_phase_selected_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        crate::proxy::request_body_requirements_before_before_proxy(plugins, ctx)
            .validates_client_contract
    }

    pub fn extract_grpc_reject_message(body: &[u8]) -> Option<String> {
        crate::proxy::extract_grpc_reject_message(body)
    }

    pub fn map_http_reject_status_to_grpc_status(status: StatusCode) -> u32 {
        crate::proxy::map_http_reject_status_to_grpc_status(status)
    }

    pub fn normalize_reject_response(
        status: StatusCode,
        body: &[u8],
        headers: &HashMap<String, String>,
        is_grpc_request: bool,
    ) -> NormalizedRejectResponse {
        let normalized = crate::proxy::normalize_reject_response(
            status,
            bytes::Bytes::copy_from_slice(body),
            headers,
            is_grpc_request,
        );
        NormalizedRejectResponse {
            http_status: normalized.http_status,
            headers: normalized.headers,
            body: normalized.body,
            grpc_status: normalized.grpc_status,
            grpc_message: normalized.grpc_message,
            failed_websocket_handshake: normalized.failed_websocket_handshake,
            grpc_trailers: normalized.grpc_trailers,
        }
    }

    /// Build the wire response parts for a normalized reject through the
    /// production H1/H2 builder. Used to prove that ExactBody length repair
    /// publishes an authoritative `Content-Length` on both ordinary HTTP rejects
    /// and failed WebSocket handshakes, and that the failed handshake stays a
    /// valid HTTP/1.1-or-newer non-upgrade response.
    pub fn build_normalized_reject_wire_parts_for_test(
        status: StatusCode,
        body: &[u8],
        headers: HashMap<String, String>,
        failed_websocket_handshake: bool,
    ) -> http::response::Parts {
        build_normalized_reject_wire_parts_with_method_for_test(
            "GET",
            status,
            body,
            headers,
            failed_websocket_handshake,
        )
    }

    /// Same builder, with the trusted request method that drives the
    /// [`crate::proxy::headers::RejectBodyDisposition`] signal. `HEAD` keeps the
    /// representation length established by the synthetic-response preparation
    /// contract; every other method makes the final body slice authoritative.
    pub fn build_normalized_reject_wire_parts_with_method_for_test(
        method: &str,
        status: StatusCode,
        body: &[u8],
        headers: HashMap<String, String>,
        failed_websocket_handshake: bool,
    ) -> http::response::Parts {
        let reject = crate::proxy::NormalizedRejectResponse {
            http_status: status,
            headers,
            body: bytes::Bytes::copy_from_slice(body),
            grpc_status: None,
            grpc_message: None,
            failed_websocket_handshake,
            body_disposition: crate::proxy::headers::RejectBodyDisposition::for_request(
                method,
                status.as_u16(),
            ),
            grpc_trailers: HashMap::new(),
            aggregate_sse: None,
        };
        crate::proxy::build_response_from_normalized_reject(reject)
            .into_parts()
            .0
    }

    /// Normalize a reject for a native gRPC request and build the wire parts
    /// through the production H1/H2 builder, so the trailers-only branch is the
    /// one under test (not the plain-HTTP branch).
    pub fn build_grpc_trailers_only_reject_wire_parts_for_test(
        status: StatusCode,
        body: &[u8],
        headers: &HashMap<String, String>,
    ) -> http::response::Parts {
        let reject = crate::proxy::normalize_reject_response(
            status,
            bytes::Bytes::copy_from_slice(body),
            headers,
            true,
        );
        crate::proxy::build_response_from_normalized_reject(reject)
            .into_parts()
            .0
    }

    /// Drive the production reject wire path with an already-shared `Bytes`
    /// payload, returning the wire parts alongside the body pointer the
    /// normalizer produced. Lets a test pin the two guarantees that meet on a
    /// cached synthetic reject: the retained allocation is handed onward without
    /// a per-hit copy, *and* the gateway still derives an authoritative
    /// `Content-Length` instead of trusting a plugin-authored one.
    pub fn build_reject_wire_parts_from_shared_bytes_for_test(
        method: &str,
        status: StatusCode,
        body: bytes::Bytes,
        headers: &HashMap<String, String>,
    ) -> (http::response::Parts, usize) {
        let mut normalized = crate::proxy::normalize_reject_response(status, body, headers, false);
        normalized.body_disposition =
            crate::proxy::headers::RejectBodyDisposition::for_request(method, status.as_u16());
        let observed_body_ptr = normalized.body.as_ptr() as usize;
        (
            crate::proxy::build_response_from_normalized_reject(normalized)
                .into_parts()
                .0,
            observed_body_ptr,
        )
    }

    /// Run the shared synthetic-response wire preparation contract exactly as
    /// the reject finalizer does, then build the wire parts. Proves the two
    /// halves agree: preparation establishes the `HEAD` representation length
    /// and empties the body; the builder preserves only that length.
    pub fn prepare_and_build_normalized_reject_wire_parts_for_test(
        method: &str,
        status: StatusCode,
        body: &[u8],
        mut headers: HashMap<String, String>,
    ) -> http::response::Parts {
        let mut body = body.to_vec();
        if crate::plugins::utils::synthetic_response::prepare_synthetic_response_wire(
            method,
            status.as_u16(),
            &mut headers,
            body.len(),
        ) {
            body = Vec::new();
        }
        build_normalized_reject_wire_parts_with_method_for_test(
            method, status, &body, headers, false,
        )
    }

    /// Stamp the request-scoped provenance that `serverless_function` sets when
    /// a validated native-gRPC terminate contract produced `frame` plus
    /// `trailers`.
    ///
    /// The authored HTTP status is 200, exactly as the production plugin stamps
    /// it — authorization is checked against that status as well as the bytes.
    ///
    /// An empty `frame` is the status-only contract shape, which production
    /// stamps too: it can never authorize DATA, but it records the authored
    /// status and terminal metadata so an invalidated status-only reply fails
    /// closed instead of falling back to the mutable reject header map.
    pub fn set_serverless_grpc_terminate_frame_for_test(
        ctx: &mut crate::plugins::RequestContext,
        frame: &[u8],
        trailers: HashMap<String, String>,
    ) {
        let authored = crate::plugins::ServerlessGrpcTerminateFrame {
            http_status: 200,
            frame: bytes::Bytes::copy_from_slice(frame),
            trailers,
        };
        ctx.serverless_grpc_terminate_frame = Some(Arc::new(authored));
    }

    /// Mark the request as carrying a `serverless_function` terminate response,
    /// the same flag the plugin sets before returning its `RejectBinary`.
    pub fn set_serverless_terminate_response_for_test(
        ctx: &mut crate::plugins::RequestContext,
        value: bool,
    ) {
        ctx.serverless_terminate_response = value;
    }

    /// Note `plugin` as the plugin whose hook rejected the request, exactly as
    /// the rejection funnel does (origin provenance included, issue #6774).
    pub fn note_rejecting_plugin_for_test(
        ctx: &crate::plugins::RequestContext,
        plugin: &dyn crate::plugins::Plugin,
    ) {
        crate::diagnostic_ref::note_rejecting_plugin(ctx, plugin);
    }

    /// The production gate that decides whether a plugin short-circuit runs the
    /// shared response-body policy lifecycle (`on_response_body`,
    /// representation admission, transforms, `on_final_response_body`).
    ///
    /// Exposed so the native-gRPC terminate carve-out is asserted against the
    /// real predicate rather than a test-local restatement of it.
    pub fn synthetic_response_body_hooks_apply_for_test(
        status_code: u16,
        is_grpc_request: bool,
        response_body: &[u8],
        plugins: &[Arc<dyn crate::plugins::Plugin>],
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        crate::proxy::should_apply_synthetic_response_body_hooks(
            status_code,
            is_grpc_request,
            response_body,
            plugins,
            ctx,
        )
    }

    /// Read back the request-scoped framed native-gRPC terminate provenance:
    /// `(frame, terminal trailers)`, or `None` when nothing authorized this
    /// request to keep a body on a gRPC stream.
    pub fn serverless_grpc_terminate_frame_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<(bytes::Bytes, HashMap<String, String>)> {
        ctx.serverless_grpc_terminate_frame
            .as_deref()
            .map(|authored| (authored.frame.clone(), authored.trailers.clone()))
    }

    /// Normalize a rejection under the request's real framed-unary provenance —
    /// the same authorization the H1/H2 finalizer, the direct-H3 writer, and the
    /// H3 cross-protocol writer read.
    pub fn normalize_reject_response_with_context(
        ctx: &crate::plugins::RequestContext,
        status: StatusCode,
        body: &[u8],
        headers: &HashMap<String, String>,
        is_grpc_request: bool,
    ) -> NormalizedRejectResponse {
        normalize_reject_response_bytes_with_context(
            ctx,
            status,
            bytes::Bytes::copy_from_slice(body),
            headers,
            is_grpc_request,
        )
    }

    /// Owned-`Bytes` form of [`normalize_reject_response_with_context`], so a
    /// test can assert that an authorized framed terminate reject carries the
    /// caller's buffer through to the wire representation rather than a copy.
    pub fn normalize_reject_response_bytes_with_context(
        ctx: &crate::plugins::RequestContext,
        status: StatusCode,
        body: bytes::Bytes,
        headers: &HashMap<String, String>,
        is_grpc_request: bool,
    ) -> NormalizedRejectResponse {
        let normalized = crate::proxy::normalize_reject_response_with_provenance(
            status,
            body,
            headers,
            is_grpc_request,
            crate::proxy::FramedGrpcUnaryProvenance::from_context(ctx),
        );
        NormalizedRejectResponse {
            http_status: normalized.http_status,
            headers: normalized.headers,
            body: normalized.body,
            grpc_status: normalized.grpc_status,
            grpc_message: normalized.grpc_message,
            failed_websocket_handshake: normalized.failed_websocket_handshake,
            grpc_trailers: normalized.grpc_trailers,
        }
    }

    /// Owned `(grpc-status, optional grpc-message, additional terminal metadata)`
    /// tuple returned by [`status_only_grpc_terminate_signal_for_test`].
    pub type StatusOnlyGrpcTerminateSignal = (u32, Option<String>, Vec<(String, String)>);

    /// The shared emitter-facing terminate result for a trailers-only reply:
    /// `(grpc-status, optional grpc-message, remaining authored terminal
    /// metadata sorted by name)`, or `None` when this response is not an intact
    /// status-only terminate contract.
    ///
    /// This is the exact value the H1/H2 normalizer and the direct-H3 writer
    /// both consume, so asserting against it pins their parity at the one place
    /// they share rather than at two restatements of it.
    pub fn status_only_grpc_terminate_signal_for_test(
        ctx: &crate::plugins::RequestContext,
        status: StatusCode,
        body: &[u8],
    ) -> Option<StatusOnlyGrpcTerminateSignal> {
        let authored = crate::proxy::status_only_grpc_signal(
            crate::proxy::FramedGrpcUnaryProvenance::from_context(ctx),
            status,
            body,
        )?;
        let additional = authored
            .additional
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect();
        Some((authored.grpc_status, authored.grpc_message, additional))
    }

    /// Run the production H3 reject logging normalization and return the
    /// resulting HTTP log status plus gRPC status/message metadata.
    pub fn h3_reject_log_signal_for_test(
        ctx: &mut crate::plugins::RequestContext,
        status: StatusCode,
        body: &[u8],
        headers: &HashMap<String, String>,
    ) -> (u16, Option<String>, Option<String>) {
        let log_status = crate::http3::server::h3_reject_log_status_and_metadata(
            ctx,
            crate::config::types::HttpFlavor::Grpc,
            status,
            body,
            headers,
        );
        (
            log_status,
            ctx.metadata.get("grpc_status").cloned(),
            ctx.metadata.get("grpc_message").cloned(),
        )
    }

    /// Build the production HTTP/3 framed-unary initial response and expose its
    /// headers for protocol-boundary regression coverage.
    pub fn h3_framed_unary_response_headers_for_test(
        headers: &HashMap<String, String>,
    ) -> Result<http::HeaderMap, http::Error> {
        crate::http3::server::h3_framed_unary_initial_response(headers)
            .map(|response| response.headers().clone())
    }

    /// The emitter-side decision every gRPC reject writer shares: `Some` means
    /// "write DATA and then these terminal trailers", `None` means
    /// "trailers-only". Exercises the production predicate, so a writer that
    /// diverges from it cannot pass this boundary.
    pub fn framed_unary_reject_trailers(
        normalized: &NormalizedRejectResponse,
    ) -> Option<HashMap<String, String>> {
        let production = crate::proxy::NormalizedRejectResponse {
            http_status: normalized.http_status,
            headers: normalized.headers.clone(),
            body: normalized.body.clone(),
            grpc_status: normalized.grpc_status,
            grpc_message: normalized.grpc_message.clone(),
            failed_websocket_handshake: normalized.failed_websocket_handshake,
            body_disposition: crate::proxy::headers::RejectBodyDisposition::default(),
            grpc_trailers: normalized.grpc_trailers.clone(),
            aggregate_sse: None,
        };
        crate::proxy::framed_unary_reject_parts(&production).map(|(_, t)| t.clone())
    }

    pub fn set_websocket_response_boundary_for_test(
        ctx: &mut crate::plugins::RequestContext,
        enabled: bool,
    ) {
        ctx.set_websocket_response_boundary(enabled);
    }

    pub fn set_request_http_flavor_for_test(
        ctx: &mut crate::plugins::RequestContext,
        flavor: crate::config::types::HttpFlavor,
    ) {
        ctx.set_request_http_flavor(flavor);
    }

    /// Record the transport's request end-of-stream evidence exactly as the
    /// H1/H2 (`!Incoming::is_end_stream()`) and H3 (always `Some(true)`)
    /// frontends do, so body-governance decisions can be exercised for a head
    /// that omits `Content-Length` / `Content-Type`.
    pub fn set_inbound_request_body_may_follow_for_test(
        ctx: &mut crate::plugins::RequestContext,
        may_follow: Option<bool>,
    ) {
        ctx.inbound_request_body_may_follow = may_follow;
    }

    /// Stamp the authoritative client-visible wire transport a frontend would
    /// record, so trigger `protocol:` predicates can be exercised without
    /// standing up an H1/H2/H3 listener.
    pub fn set_request_wire_protocol_for_test(
        ctx: &mut crate::plugins::RequestContext,
        transport: crate::config::types::HttpWireTransport,
        is_grpc_web: bool,
    ) {
        ctx.set_request_wire_protocol(transport, is_grpc_web);
    }

    pub async fn wait_for_tcp_peer_reset_for_test(stream: &tokio::net::TcpStream) {
        crate::proxy::tcp_proxy::wait_for_tcp_peer_reset(stream).await;
    }

    pub fn tcp_fault_admission_retry_delays_for_test(polls: usize) -> Vec<Duration> {
        let mut backoff = crate::proxy::tcp_proxy::TcpFaultAdmissionRetryBackoff::new();
        (0..polls).map(|_| backoff.next_delay()).collect()
    }

    pub fn tcp_fault_admission_should_cancel_for_test(
        readiness: std::io::Result<tokio::io::Ready>,
        socket_error: std::io::Result<Option<std::io::Error>>,
    ) -> bool {
        crate::proxy::tcp_proxy::tcp_fault_admission_should_cancel(&readiness, &socket_error)
    }

    pub fn insert_grpc_error_metadata<MS: std::hash::BuildHasher>(
        metadata: &mut std::collections::HashMap<String, String, MS>,
        grpc_status: u32,
        grpc_message: &str,
    ) {
        crate::proxy::insert_grpc_error_metadata(metadata, grpc_status, grpc_message)
    }

    /// Record that the gateway answered this gRPC request itself, in gRPC, as
    /// every gateway-authored gRPC terminal does.
    pub fn note_gateway_grpc_terminal_for_test(ctx: &mut crate::plugins::RequestContext) {
        ctx.note_gateway_grpc_terminal();
    }

    pub fn clone_log_metadata(ctx: &crate::plugins::RequestContext) -> HashMap<String, String> {
        crate::proxy::clone_log_metadata(ctx).into_iter().collect()
    }

    /// The streaming terminal logger's projection: moves `ctx.metadata` out
    /// instead of cloning it (issue #6793).
    pub fn take_log_metadata(ctx: &mut crate::plugins::RequestContext) -> HashMap<String, String> {
        crate::proxy::take_log_metadata(ctx).into_iter().collect()
    }

    /// Latch a credential-expiry termination on the request's shared
    /// authorization latch, as a body adapter does when the lifetime elapses.
    pub fn latch_credential_expired_termination_for_test(ctx: &crate::plugins::RequestContext) {
        ctx.authorization_termination_latch().record_once(
            crate::proxy::auth_lifetime::StreamAuthTermination::CredentialExpired,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
        );
    }

    /// Whether this request has materialized the boxed per-plugin working state
    /// (issue #5537).
    ///
    /// The plugin-free hot path must answer `false` for the whole lifetime of
    /// the context: that box is precisely what a request with no configured
    /// plugin family exists not to allocate. Exposed for external unit tests so
    /// the property can be asserted without widening the field.
    pub fn request_context_has_plugin_state(ctx: &crate::plugins::RequestContext) -> bool {
        ctx.plugin_state().is_some()
    }

    /// Stage one WAF-owned metadata field exactly as a `waf` instance would.
    ///
    /// The setter is `pub(crate)` so only the plugin can claim ownership of a
    /// `waf.*` field; this wrapper lets external tests assert the staging
    /// lifecycle (and its log projection) without widening that boundary.
    pub fn set_waf_metadata_for_test(
        ctx: &mut crate::plugins::RequestContext,
        key: &str,
        value: &str,
    ) {
        ctx.set_waf_metadata(key, value);
    }

    pub fn ai_prompt_compressor_marker_scan_work_for_test(
        body: &[u8],
        tag: &str,
    ) -> Option<(Vec<u8>, usize, usize)> {
        let tags = (format!("<{tag}>"), format!("</{tag}>"));
        crate::plugins::ai_prompt_compressor::preserve_marker_sanitizer_work_for_test(body, &tags)
    }

    // ── plugins/ai_semantic_cache staging fields ─────────────────────────────
    //
    // `RequestContext::ai_semantic_cache_embeddings` / `..._scope_keys` are
    // `pub(crate)` so the high-dimensional embedding vector and scope key cannot
    // leak into transaction logs. The accessors below let external unit tests
    // assert per-instance staging (including `exact_only` multimodal skips)
    // without widening the maps to `pub`.
    pub fn ai_semantic_cache_embedding(
        ctx: &crate::plugins::RequestContext,
        instance_id: u64,
    ) -> Option<&Vec<f32>> {
        ctx.plugin_state()?
            .ai_semantic_cache_embeddings
            .get(&instance_id)
    }

    pub fn ai_semantic_cache_scope_key(
        ctx: &crate::plugins::RequestContext,
        instance_id: u64,
    ) -> Option<&str> {
        ctx.plugin_state()?
            .ai_semantic_cache_scope_keys
            .get(&instance_id)
            .map(String::as_str)
    }

    pub fn set_ai_semantic_cache_embedding(
        ctx: &mut crate::plugins::RequestContext,
        instance_id: u64,
        embedding: Option<Vec<f32>>,
    ) {
        match embedding {
            Some(values) => {
                ctx.plugin_state_mut()
                    .ai_semantic_cache_embeddings
                    .insert(instance_id, values);
            }
            None => {
                if let Some(state) = ctx.plugin_state_opt_mut() {
                    state.ai_semantic_cache_embeddings.remove(&instance_id);
                }
            }
        }
    }

    pub fn set_ai_semantic_cache_scope_key(
        ctx: &mut crate::plugins::RequestContext,
        instance_id: u64,
        scope_key: Option<String>,
    ) {
        match scope_key {
            Some(key) => {
                ctx.plugin_state_mut()
                    .ai_semantic_cache_scope_keys
                    .insert(instance_id, key);
            }
            None => {
                if let Some(state) = ctx.plugin_state_opt_mut() {
                    state.ai_semantic_cache_scope_keys.remove(&instance_id);
                }
            }
        }
    }

    // ── WebSocket tunnel-mode disconnect hook ────────────────────────────────
    //
    // Tunnel mode bypasses WebSocket frame parsing and does raw TCP bidirectional
    // copy. The test-support helpers below expose the internal `WsSessionMeta`
    // constructor and the `fire_ws_tunnel_disconnect_hooks` entry point so unit
    // tests can verify that `on_ws_disconnect` still fires in tunnel mode (the
    // disconnect-observability contract used by ws_frame_logging and
    // prometheus_metrics).
    #[allow(clippy::too_many_arguments)]
    pub fn make_ws_session_meta(
        namespace: String,
        proxy_name: Option<String>,
        client_ip: String,
        backend_target: String,
        listen_port: u16,
        consumer_username: Option<String>,
        metadata: crate::plugins::MetadataMap,
        session_start: crate::time_compat::UtcTimestamp,
    ) -> crate::proxy::WsSessionMeta {
        crate::proxy::WsSessionMeta {
            namespace,
            proxy_name,
            client_ip,
            backend_target,
            http_method: "GET".to_string(),
            request_path: "/".to_string(),
            handshake_status_code: 101,
            listen_port,
            tls_on_both_sides: false,
            connection_id: 0,
            // Test sessions model a mapped Consumer.
            principal_origin: consumer_username
                .as_ref()
                .map(|_| crate::plugins::utils::principal::PrincipalOrigin::Consumer),
            consumer_username,
            auth_method: None,
            metadata,
            proxy_lifecycle_generation: None,
            session_start,
            // Duration is Instant-based; wall `session_start` is rendering-only.
            session_start_mono: std::time::Instant::now(),
        }
    }

    /// Test helper that pins both wall and monotonic WebSocket session starts.
    #[allow(clippy::too_many_arguments)]
    pub fn make_ws_session_meta_with_mono(
        namespace: String,
        proxy_name: Option<String>,
        client_ip: String,
        backend_target: String,
        listen_port: u16,
        consumer_username: Option<String>,
        metadata: crate::plugins::MetadataMap,
        session_start: crate::time_compat::UtcTimestamp,
        session_start_mono: std::time::Instant,
    ) -> crate::proxy::WsSessionMeta {
        crate::proxy::WsSessionMeta {
            namespace,
            proxy_name,
            client_ip,
            backend_target,
            http_method: "GET".to_string(),
            request_path: "/".to_string(),
            handshake_status_code: 101,
            listen_port,
            tls_on_both_sides: false,
            connection_id: 0,
            // Test sessions model a mapped Consumer.
            principal_origin: consumer_username
                .as_ref()
                .map(|_| crate::plugins::utils::principal::PrincipalOrigin::Consumer),
            consumer_username,
            auth_method: None,
            metadata,
            proxy_lifecycle_generation: None,
            session_start,
            session_start_mono,
        }
    }

    pub async fn fire_ws_tunnel_disconnect_hooks(
        ws_disconnect_plugins: &[Arc<dyn Plugin>],
        proxy_id: &str,
        session_meta: &crate::proxy::WsSessionMeta,
        bytes_client_to_backend: u64,
        bytes_backend_to_client: u64,
        failure: Option<(
            crate::plugins::Direction,
            crate::retry::ErrorClass,
            Option<StreamIoSide>,
        )>,
    ) {
        crate::proxy::fire_ws_tunnel_disconnect_hooks(
            ws_disconnect_plugins,
            proxy_id,
            session_meta,
            bytes_client_to_backend,
            bytes_backend_to_client,
            failure,
        )
        .await
    }

    /// Framed (parsed) WebSocket disconnect entry point — mirrors production
    /// teardown in `run_websocket_proxy` so unit tests can assert Instant-based
    /// `duration_ms` with non-zero frame counters.
    #[allow(clippy::too_many_arguments)]
    pub async fn fire_ws_framed_disconnect_hooks(
        ws_disconnect_plugins: &[Arc<dyn Plugin>],
        proxy_id: &str,
        session_meta: crate::proxy::WsSessionMeta,
        frames_client_to_backend: u64,
        frames_backend_to_client: u64,
        bytes_client_to_backend: u64,
        bytes_backend_to_client: u64,
        failure: Option<(
            crate::plugins::Direction,
            crate::retry::ErrorClass,
            Option<StreamIoSide>,
        )>,
    ) {
        let termination_reason = if failure.is_some() {
            crate::proxy::WsTerminationReason::RelayError
        } else {
            crate::proxy::WsTerminationReason::NormalPeerClose
        };
        crate::proxy::fire_ws_framed_disconnect_hooks_with_reason(
            ws_disconnect_plugins,
            proxy_id,
            session_meta,
            frames_client_to_backend,
            frames_backend_to_client,
            bytes_client_to_backend,
            bytes_backend_to_client,
            failure,
            termination_reason,
        )
        .await
    }

    /// Return the shared WebSocket deadline plan used by H1 Upgrade, H2
    /// Extended CONNECT, and H3 Extended CONNECT. Offsets are monotonic and
    /// contain no credential material.
    pub fn websocket_deadline_plan(
        max_lifetime: std::time::Duration,
        credential_lifetime: Option<std::time::Duration>,
    ) -> (std::time::Duration, &'static str) {
        let now = tokio::time::Instant::now();
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/ws".to_string(),
        );
        ctx.grpc_deadline_received_at = now;
        ctx.credential_deadline_at = credential_lifetime.and_then(|ttl| now.checked_add(ttl));
        let plan = crate::proxy::effective_websocket_session_deadline(&ctx, max_lifetime.as_secs());
        (plan.at.saturating_duration_since(now), plan.reason.as_str())
    }

    /// Await the same absolute-deadline/drain arbiter used by every WebSocket
    /// relay. The inputs are fixed test controls and carry no credential data.
    pub async fn websocket_stop_reason_for_test(
        deadline_after: std::time::Duration,
        credential_deadline: bool,
        shutdown: bool,
        draining: bool,
    ) -> &'static str {
        use std::sync::atomic::Ordering;

        let overload = crate::overload::OverloadState::new();
        overload.draining.store(draining, Ordering::Release);
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(shutdown);
        let reason = if credential_deadline {
            crate::proxy::WsTerminationReason::CredentialExpired
        } else {
            crate::proxy::WsTerminationReason::MaxLifetime
        };
        let deadline = crate::proxy::WsSessionDeadline {
            at: tokio::time::Instant::now()
                .checked_add(deadline_after)
                .unwrap_or_else(tokio::time::Instant::now),
            reason,
        };
        crate::proxy::wait_for_websocket_session_stop(deadline, Some(shutdown_rx), &overload, None)
            .await
            .as_str()
    }

    /// Await the WebSocket stop arbiter against caller-owned overload state so
    /// external tests can start the waiter before invoking `begin_drain`.
    pub async fn websocket_stop_reason_with_overload_for_test(
        deadline_after: std::time::Duration,
        overload: std::sync::Arc<crate::overload::OverloadState>,
    ) -> &'static str {
        let (shutdown_tx, shutdown_rx) =
            crate::overload::ShutdownSender::channel(std::time::Duration::from_secs(30));
        let deadline = crate::proxy::WsSessionDeadline {
            at: tokio::time::Instant::now()
                .checked_add(deadline_after)
                .unwrap_or_else(tokio::time::Instant::now),
            reason: crate::proxy::WsTerminationReason::MaxLifetime,
        };
        let reason = crate::proxy::wait_for_websocket_session_stop(
            deadline,
            Some(shutdown_rx),
            overload.as_ref(),
            None,
        )
        .await;
        drop(shutdown_tx);
        reason.as_str()
    }

    pub fn request_credential_deadline_remaining(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<std::time::Duration> {
        ctx.credential_deadline_at
            .map(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()))
    }

    /// Whether `ctx` carries, or would admit, a verified peer SPIFFE identity
    /// — the HBONE refusal paths' peerless classifier. Exposed so external
    /// tests can pin its agreement with `spiffe_identity` admission after a
    /// captured deadline elapses.
    pub fn has_verified_peer_spiffe_identity_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        crate::plugins::mesh::spiffe_identity::has_verified_peer_spiffe_identity(ctx)
    }

    /// The accepted request credential's monotonic deadline Instant, if any.
    /// Used to prove cache hits return the identical captured Instant rather
    /// than a freshly converted later value (issue #3816).
    pub fn request_credential_deadline_at(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<tokio::time::Instant> {
        ctx.credential_deadline_at
    }

    /// Fallible Unix-to-monotonic conversion with injected clocks, so external
    /// tests can prove a wall-clock rollback would extend a *fresh* conversion,
    /// that an unusable interval fails closed, and that an expiry beyond the
    /// representable monotonic range admits with no bound (issue #5396).
    pub fn try_credential_deadline_from_unix_seconds_at_for_test(
        expires_at_unix: i64,
        leeway_seconds: u64,
        now_unix: u64,
        now_mono: tokio::time::Instant,
    ) -> crate::plugins::utils::auth_flow::CredentialDeadline {
        crate::plugins::utils::auth_flow::try_credential_deadline_from_unix_seconds_at(
            expires_at_unix,
            leeway_seconds,
            now_unix,
            now_mono,
        )
    }

    /// Infallible Unix-to-monotonic conversion with injected clocks, the one
    /// the JSON `exp` callers use (issue #5420). `None` is the admitted
    /// far-future case — an expiry this platform's monotonic clock cannot
    /// express — while an unusable interval still converts to the injected
    /// `now_mono`, i.e. a deadline already elapsed.
    pub fn credential_deadline_from_unix_seconds_at_for_test(
        expires_at_unix: i64,
        leeway_seconds: u64,
        now_unix: u64,
        now_mono: tokio::time::Instant,
    ) -> Option<tokio::time::Instant> {
        crate::plugins::utils::auth_flow::credential_deadline_from_unix_seconds_at(
            expires_at_unix,
            leeway_seconds,
            now_unix,
            now_mono,
        )
    }

    /// The use-time re-check a CACHED `oauth2_introspection` authorization goes
    /// through on every hit (issue #5523). `None` means the window admits the
    /// credential; `Some(status)` is the HTTP status of the rejection. Takes an
    /// explicit `now_unix` so the boundary cases are deterministic.
    pub fn introspection_cached_window_status_for_test(
        expires_at_unix: Option<i64>,
        not_before_unix: Option<i64>,
        now_unix: i64,
    ) -> Option<u16> {
        crate::plugins::oauth2_introspection::cached_window_status(
            expires_at_unix,
            not_before_unix,
            now_unix,
        )
    }

    /// The shared RFC 7519 §2 NumericDate normalization (issue #5521), so the
    /// conservative truncation direction is covered directly: an upper bound
    /// (`exp`) rounds toward the past, a lower bound (`nbf`/`iat`) toward the
    /// future, and neither widens the window the claim states. Both names are
    /// crate-private — Ferrum normalizes only `exp` today — so this re-export
    /// is the single mechanism external tests use to reach them.
    pub use crate::plugins::utils::auth_flow::numeric_date::{
        NumericDateBound, numeric_date_seconds,
    };

    /// The same conversion driven from already-validated claims, so the `exp`
    /// extraction `jwt_auth` and `jwks_auth` authenticate through is covered at
    /// an injected clock (issue #5420).
    pub fn credential_deadline_from_claims_at_for_test(
        claims: &serde_json::Value,
        leeway_seconds: u64,
        now_unix: u64,
        now_mono: tokio::time::Instant,
    ) -> Option<tokio::time::Instant> {
        crate::plugins::utils::auth_flow::credential_deadline_from_claims_at(
            claims,
            leeway_seconds,
            now_unix,
            now_mono,
        )
    }

    /// Production inclusive mTLS leaf-validity predicate at an explicit Unix
    /// instant (issue #4359). `None` is the fail-closed inverted-interval case.
    /// Does not sample the wall clock and carries no certificate material.
    pub fn mtls_client_cert_is_valid_at_unix_for_test(
        not_before_unix: i64,
        not_after_unix: i64,
        now_unix: i64,
    ) -> Option<bool> {
        crate::plugins::mtls_auth::cert_is_valid_at_unix(not_before_unix, not_after_unix, now_unix)
    }

    /// Parse a client-certificate DER into the Unix `notBefore`/`notAfter`
    /// bounds retained beside a cached mTLS identity. Used to prove the
    /// inclusive predicate against the timestamps the authentication path
    /// actually stores, without consulting live wall-clock time.
    pub fn mtls_cert_validity_unix_bounds_from_der_for_test(der: &[u8]) -> Option<(i64, i64)> {
        crate::plugins::mtls_auth::cert_validity_unix_bounds_from_der(der)
    }

    /// Set a request's credential deadline directly so external tests can drive
    /// the protocol-neutral authorization-lifetime arbiter without minting a
    /// real token. Carries no credential material.
    pub fn set_request_credential_deadline_for_test(
        ctx: &mut crate::plugins::RequestContext,
        deadline: Option<tokio::time::Instant>,
    ) {
        ctx.credential_deadline_at = deadline;
    }

    /// Monotonic instant the request was received. The authenticated-stream
    /// maximum is anchored here, not at response-build time.
    pub fn request_received_at_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> tokio::time::Instant {
        ctx.grpc_deadline_received_at
    }

    /// Construct a streaming `ProxyBody` for use in unit/integration tests.
    /// Delegates to the crate-private `ProxyBody::streaming` constructor,
    /// keeping that constructor internal while still letting tests exercise
    /// the streaming-variant `Drop` / `poll_frame` paths.
    pub fn proxy_body_streaming_for_test(
        body: std::pin::Pin<
            Box<
                dyn http_body::Body<Data = bytes::Bytes, Error = crate::proxy::body::ProxyBodyError>
                    + Send
                    + 'static,
            >,
        >,
    ) -> crate::proxy::ProxyBody {
        crate::proxy::body::ProxyBody::streaming(body)
    }

    /// Apply the protocol-neutral authorization-lifetime bound to a
    /// `ProxyBody`, exactly as the H1/H2 and native-gRPC response funnels do.
    /// Inputs are fixed test controls and carry no credential material.
    pub fn proxy_body_with_authorization_deadline_for_test(
        body: crate::proxy::ProxyBody,
        deadline: crate::proxy::auth_lifetime::StreamAuthDeadline,
        grpc_web_response_content_type: Option<&str>,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        auth_latch: Option<crate::proxy::auth_lifetime::StreamAuthTerminationLatch>,
    ) -> crate::proxy::ProxyBody {
        body.with_authorization_deadline(
            deadline,
            grpc_web_response_content_type,
            family,
            auth_latch,
            None,
        )
    }

    /// [`proxy_body_with_authorization_deadline_for_test`] WITH the
    /// transport-level close signal the connection handlers install, so an
    /// external test can prove the gateway-owned watchdog releases the upstream
    /// and then closes a downstream that never polls the body (issue #3815).
    pub fn proxy_body_with_authorization_deadline_and_closer_for_test(
        body: crate::proxy::ProxyBody,
        deadline: crate::proxy::auth_lifetime::StreamAuthDeadline,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        auth_latch: Option<crate::proxy::auth_lifetime::StreamAuthTerminationLatch>,
        closer: crate::proxy::auth_lifetime::AuthorizationConnectionCloser,
    ) -> crate::proxy::ProxyBody {
        body.with_authorization_deadline(deadline, None, family, auth_latch, Some(closer))
    }

    /// The bounded grace the response watchdog waits after the authorization
    /// deadline before asking the connection task to close the client
    /// connection.
    #[must_use]
    pub fn authorization_transport_close_grace() -> std::time::Duration {
        crate::proxy::response_watchdog::TRANSPORT_CLOSE_GRACE
    }

    /// Move one body into the gateway-owned response pump, as
    /// `ProxyBody::with_authorization_deadline` does, so an external test can
    /// observe the upstream release without going through `ProxyBody`
    /// (issue #3815).
    pub fn authorization_cancellable_body_for_test(
        inner: crate::proxy::ProxyBody,
        deadline: crate::proxy::auth_lifetime::StreamAuthDeadline,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        latch: crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        fired: std::sync::Arc<std::sync::atomic::AtomicBool>,
        closer: Option<crate::proxy::auth_lifetime::AuthorizationConnectionCloser>,
    ) -> crate::proxy::response_watchdog::AuthorizationCancellableBody {
        crate::proxy::response_watchdog::AuthorizationCancellableBody::new(
            inner, deadline, family, latch, fired, closer,
        )
    }

    /// The client RPC deadline's pump guard, held by the client-facing body
    /// in production. Opaque: a test only keeps it alive or drops it.
    pub struct RpcDeadlinePumpGuardForTest(
        #[allow(dead_code)] crate::proxy::response_watchdog::ResponsePumpGuard,
    );

    /// Move one body into the client RPC deadline's response pump, as
    /// `ProxyBody::with_client_grpc_deadline` does on an H1/H2 frontend, and
    /// return the pump's intermediate reader separately from its guard, so a
    /// test can drive that reader's own expiry acknowledgement while the
    /// client-facing guard stays alive.
    pub fn rpc_deadline_cancellable_body_for_test(
        inner: crate::proxy::ProxyBody,
        deadline_at: tokio::time::Instant,
        fired: std::sync::Arc<std::sync::atomic::AtomicBool>,
        closer: crate::proxy::auth_lifetime::AuthorizationConnectionCloser,
    ) -> (
        crate::proxy::response_watchdog::AuthorizationCancellableBody,
        RpcDeadlinePumpGuardForTest,
    ) {
        let (body, guard) =
            crate::proxy::response_watchdog::AuthorizationCancellableBody::for_client_rpc_deadline(
                inner,
                deadline_at,
                fired,
                Some(closer),
            );
        (body, RpcDeadlinePumpGuardForTest(guard))
    }

    /// Which owner settled one authenticated streaming response (issue #3815).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AuthorizationTerminalOwnershipForTest {
        Open,
        InnerCompletion,
        AuthorizationExpiry,
    }

    fn ownership_for_test(
        ownership: crate::proxy::response_watchdog::AuthorizationTerminalOwnership,
    ) -> AuthorizationTerminalOwnershipForTest {
        use crate::proxy::response_watchdog::AuthorizationTerminalOwnership as Inner;
        match ownership {
            Inner::Open => AuthorizationTerminalOwnershipForTest::Open,
            Inner::InnerCompletion => AuthorizationTerminalOwnershipForTest::InnerCompletion,
            Inner::AuthorizationExpiry => {
                AuthorizationTerminalOwnershipForTest::AuthorizationExpiry
            }
        }
    }

    /// The ONE terminal owner the gateway-owned response pump and the protocol
    /// adapter that wraps it both settle (issue #3815), so a test can drive the
    /// interleaving directly instead of racing two scheduled tasks.
    #[derive(Clone, Debug)]
    pub struct AuthorizationTerminalOwnerForTest(
        crate::proxy::response_watchdog::AuthorizationTerminalOwner,
    );

    impl AuthorizationTerminalOwnerForTest {
        #[must_use]
        pub fn new(deadline_at: tokio::time::Instant) -> Self {
            use crate::proxy::response_watchdog::AuthorizationTerminalOwner;
            Self(AuthorizationTerminalOwner::new(deadline_at))
        }

        /// The hot-path gate every response poll takes: claims the bound itself
        /// when this call lands at/after the deadline.
        #[must_use]
        pub fn observe(&self) -> AuthorizationTerminalOwnershipForTest {
            ownership_for_test(self.0.observe())
        }

        /// Whether the bound has ALREADY been claimed, without consulting the
        /// clock — the re-check a poll takes after its inner body returns.
        #[must_use]
        pub fn expiry_claimed(&self) -> bool {
            self.0.expiry_claimed()
        }

        /// The pump claiming the upstream's OWN terminal. `false` when refused.
        pub fn claim_inner_completion(&self) -> bool {
            self.0.claim_inner_completion()
        }

        /// The pump's deadline arm claiming the authorization bound.
        pub fn claim_authorization_expiry(&self) -> AuthorizationTerminalOwnershipForTest {
            ownership_for_test(self.0.claim_authorization_expiry())
        }
    }

    /// Which bound ended a buffered response-body collection, as
    /// [`collect_response_under_authorization_for_test`] reports it.
    #[derive(Debug, PartialEq, Eq)]
    pub enum ResponseCollectBoundForTest {
        Completed,
        RpcDeadline,
        AuthorizationExpired,
    }

    /// Await `future` under an optional absolute deadline using the shared
    /// expiry-first primitive every composed authorization wait now goes
    /// through. Ambient HBONE WebSocket establishment (issue #3620) uses
    /// the same race: an already-elapsed deadline and an exact timer/result
    /// tie expire rather than accepting a ready success. `Err(())` means
    /// the bound fired without polling a ready future; `Ok` is completion.
    /// Ownership is not decided here.
    // This test-only facade intentionally preserves the unit error contract of
    // the shared expiry-first primitive so external tests exercise it directly.
    #[allow(clippy::result_unit_err)]
    pub async fn await_deadline_first_for_test<F, T>(
        deadline: Option<tokio::time::Instant>,
        future: F,
    ) -> Result<T, ()>
    where
        F: std::future::Future<Output = T>,
    {
        crate::plugins::await_deadline_first(deadline, future).await
    }

    /// Outcome of one pre-commitment response-phase wait, as
    /// [`await_precommit_response_phase_for_test`] reports it.
    #[derive(Debug, PartialEq, Eq)]
    pub enum PrecommitPhaseOutcomeForTest<T> {
        Completed(T),
        ExpiredAuthorization(crate::proxy::auth_lifetime::StreamAuthTermination),
        ExpiredProtocol,
    }

    /// Await one pre-commitment response phase under an already-composed bound,
    /// so a test can prove an elapsed bound never polls protected work.
    pub async fn await_precommit_response_phase_for_test<F, T>(
        bound: PrecommitResponsePhaseBoundForTest,
        future: F,
    ) -> PrecommitPhaseOutcomeForTest<T>
    where
        F: std::future::Future<Output = T>,
    {
        match crate::plugins::await_precommit_response_phase(bound.0, future).await {
            crate::plugins::PrecommitPhaseResult::Completed(value) => {
                PrecommitPhaseOutcomeForTest::Completed(value)
            }
            crate::plugins::PrecommitPhaseResult::Expired(Some(termination)) => {
                PrecommitPhaseOutcomeForTest::ExpiredAuthorization(termination)
            }
            crate::plugins::PrecommitPhaseResult::Expired(None) => {
                PrecommitPhaseOutcomeForTest::ExpiredProtocol
            }
        }
    }

    /// Race a backend wait against an optional absolute deadline the same way
    /// the H3→plain header wait does, without a peer-cancel signal, so a test
    /// can prove an elapsed composed bound never polls a ready backend.
    pub async fn await_h3_backend_or_peer_for_test<F, T>(
        deadline: Option<tokio::time::Instant>,
        future: F,
    ) -> H3BackendOrPeerForTest<T>
    where
        F: std::future::Future<Output = T>,
    {
        match crate::http3::cross_protocol::await_h3_backend_or_peer(
            deadline,
            None,
            std::future::pending::<()>(),
            future,
        )
        .await
        {
            crate::http3::cross_protocol::H3BackendOrPeer::Ready(value) => {
                H3BackendOrPeerForTest::Ready(value)
            }
            crate::http3::cross_protocol::H3BackendOrPeer::Deadline => {
                H3BackendOrPeerForTest::Deadline
            }
            crate::http3::cross_protocol::H3BackendOrPeer::PeerGone => {
                H3BackendOrPeerForTest::PeerGone
            }
        }
    }

    /// Outcome of [`await_h3_backend_or_peer_for_test`].
    #[derive(Debug, PartialEq, Eq)]
    pub enum H3BackendOrPeerForTest<T> {
        Ready(T),
        Deadline,
        PeerGone,
    }

    /// Collect a buffered RESPONSE body under the composed bound every buffered
    /// dispatch arm now installs — the earliest of the client RPC deadline and
    /// the admitted stream's authorization deadline (issue #3815).
    pub async fn collect_response_under_authorization_for_test<F>(
        collect: F,
        grpc_deadline_at: Option<tokio::time::Instant>,
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
    ) -> ResponseCollectBoundForTest
    where
        F: std::future::Future,
    {
        // An infallible collect: only the bound itself can end it.
        let collect = async move { Ok::<_, std::convert::Infallible>(collect.await) };
        response_collect_bound_for_test(
            crate::proxy::collect_response_under_authorization(grpc_deadline_at, auth, collect)
                .await,
        )
    }

    /// [`collect_response_under_authorization_for_test`] for a collect that can
    /// FAIL, so a test can drive the late-failure cutoff (issue #6022).
    pub async fn fallible_collect_response_under_authorization_for_test<F>(
        collect: F,
        grpc_deadline_at: Option<tokio::time::Instant>,
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
    ) -> ResponseCollectBoundForTest
    where
        F: std::future::Future<Output = Result<(), ()>>,
    {
        response_collect_bound_for_test(
            crate::proxy::collect_response_under_authorization(grpc_deadline_at, auth, collect)
                .await,
        )
    }

    fn response_collect_bound_for_test<T>(
        outcome: Result<T, crate::proxy::ResponseCollectBound>,
    ) -> ResponseCollectBoundForTest {
        match outcome {
            Ok(_) => ResponseCollectBoundForTest::Completed,
            Err(crate::proxy::ResponseCollectBound::RpcDeadline) => {
                ResponseCollectBoundForTest::RpcDeadline
            }
            Err(crate::proxy::ResponseCollectBound::AuthorizationExpired) => {
                ResponseCollectBoundForTest::AuthorizationExpired
            }
        }
    }

    /// The absolute bound every awaited PRE-COMMITMENT response phase runs
    /// under (`after_proxy`, the buffered body hooks, the final client-visible
    /// body/header policies, and the response-committed hook).
    pub fn precommit_response_phase_deadline_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<tokio::time::Instant> {
        ctx.precommit_response_phase_bound().deadline()
    }

    /// A composed PRE-COMMITMENT response-phase bound, carried from composition
    /// time to attribution time so a test can put arbitrary scheduling delay
    /// between the two (issue #3815).
    #[derive(Clone, Copy, Debug)]
    pub struct PrecommitResponsePhaseBoundForTest(crate::plugins::PrecommitResponsePhaseBound);

    impl PrecommitResponsePhaseBoundForTest {
        /// The instant the awaited phase runs under: the earliest of the two.
        #[must_use]
        pub fn deadline(&self) -> Option<tokio::time::Instant> {
            self.0.deadline()
        }

        /// The admitted credential's own absolute authorization deadline,
        /// whether or not it is the winning bound.
        #[must_use]
        pub fn authorization_deadline_at(&self) -> Option<tokio::time::Instant> {
            self.0.authorization_deadline_at()
        }

        /// Attribute an already-fired bound from the CAPTURED composition.
        #[must_use]
        pub fn expired_authorization(
            &self,
        ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
            self.0.expired_authorization()
        }
    }

    /// Compose one pre-commitment response-phase bound from the two absolute
    /// instants, exactly as `RequestContext::precommit_response_phase_bound`
    /// does (issue #3815).
    #[must_use]
    pub fn compose_precommit_response_phase_bound_for_test(
        protocol_deadline_at: Option<tokio::time::Instant>,
        authorization: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    ) -> PrecommitResponsePhaseBoundForTest {
        PrecommitResponsePhaseBoundForTest(crate::plugins::PrecommitResponsePhaseBound::compose(
            protocol_deadline_at,
            authorization,
        ))
    }

    /// The absolute authorization bound a DETACHED committed-response cleanup
    /// inherits from one request's composed pre-commitment bound (issue #3815).
    ///
    /// This is `Some` even when the client's own earlier RPC deadline owns the
    /// phase, which is exactly the case the detached lifecycle must still be
    /// bounded by.
    #[must_use]
    pub fn detached_response_committed_authorization_bound_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> Option<tokio::time::Instant> {
        ctx.precommit_response_phase_bound()
            .authorization_deadline_at()
    }

    /// Detach one committed-response observer chain exactly as the reject and
    /// client-deadline lifecycles do, with a caller-owned pending hook so an
    /// external test can observe WHEN the detached work is dropped
    /// (issue #3815).
    ///
    /// `authorization_at` is the admitted credential's absolute authorization
    /// deadline; `None` reproduces an unauthenticated request, whose cleanup
    /// keeps only the fixed post-response timeout.
    pub fn spawn_detached_response_committed_hook_for_test(
        pending_hook: std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::plugins::RequestContext> + Send + 'static>,
        >,
        authorization_at: Option<tokio::time::Instant>,
    ) {
        crate::proxy::spawn_detached_response_committed_hooks(
            pending_hook,
            Vec::new(),
            200,
            std::sync::Arc::new(HashMap::new()),
            bytes::Bytes::new(),
            crate::proxy::DetachedResponseCommittedBound { authorization_at },
        );
    }

    /// The fixed post-response cleanup timeout a detached committed-response
    /// chain falls back to when no authorization bound is earlier.
    #[must_use]
    pub fn detached_response_committed_cleanup_timeout() -> std::time::Duration {
        crate::proxy::DETACHED_REJECTION_CLEANUP_TIMEOUT
    }

    /// Publish the validated authenticated-stream maximum directly, so a test
    /// can control the process-wide value
    /// [`precommit_response_phase_deadline_for_test`] reads.
    ///
    /// Callers MUST hold the shared test lock (`unit::env_lock`) and restore
    /// the previous value: this scalar is process-wide, and the unit-test
    /// binary runs in parallel.
    pub fn publish_authenticated_stream_max_lifetime_seconds_for_test(seconds: u64) {
        crate::proxy::auth_lifetime::publish_authenticated_stream_max_lifetime_seconds(seconds);
    }

    /// Read the published process-wide authenticated-stream maximum.
    #[must_use]
    pub fn authenticated_stream_max_lifetime_seconds_for_test() -> u64 {
        crate::proxy::auth_lifetime::authenticated_stream_max_lifetime_seconds()
    }

    /// Publish the process-wide stream settings from an ACCEPTED startup
    /// configuration — the exact seam `main.rs` calls once after
    /// `EnvConfig::from_env()` succeeds and before any listener binds.
    ///
    /// `EnvConfig::validate` deliberately does NOT do this, so a candidate
    /// configuration rejected by a later check cannot mutate the live scalar.
    pub fn publish_accepted_startup_env_config_for_test(env_config: &crate::config::EnvConfig) {
        env_config.publish_process_wide_stream_settings();
    }

    /// Run one post-admission TCP setup stage under the admitted stream's
    /// absolute authorization deadline, exactly as `handle_tcp_connection_inner`
    /// bounds DNS resolution, the backend dial/handshake, and the inspected
    /// first-bytes forward (issue #3816).
    pub async fn within_stream_auth_deadline_for_test<F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        stage: F,
    ) -> Result<F::Output, crate::proxy::auth_lifetime::StreamAuthTermination>
    where
        F: std::future::Future,
    {
        crate::proxy::tcp_proxy::within_stream_auth_deadline(plan, stage).await
    }

    /// Why a post-admission TCP setup stage was interrupted (issues #3816 and
    /// #3857), mirrored for external tests.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum StreamSetupInterruptForTest {
        /// The admitted credential's authorization lifetime elapsed.
        AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
        /// The frontend client-certificate trust decision was withdrawn.
        TrustWithdrawn,
    }

    fn map_stream_setup_interrupt_for_test(
        interrupt: crate::proxy::tcp_proxy::StreamSetupInterrupt,
    ) -> StreamSetupInterruptForTest {
        match interrupt {
            crate::proxy::tcp_proxy::StreamSetupInterrupt::AuthorizationExpired(termination) => {
                StreamSetupInterruptForTest::AuthorizationExpired(termination)
            }
            crate::proxy::tcp_proxy::StreamSetupInterrupt::TrustWithdrawn => {
                StreamSetupInterruptForTest::TrustWithdrawn
            }
        }
    }

    /// Run one post-admission TCP setup stage under BOTH post-admission bounds
    /// — the admitted credential's authorization deadline and the established
    /// transport's client-trust retirement — exactly as
    /// `handle_tcp_connection_inner` bounds DNS resolution and the backend
    /// dial/handshake (issues #3816, #3857).
    pub async fn tcp_setup_stage_within_bounds_for_test<F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        client_trust: Option<&crate::tls::ClientTrustSession>,
        stage: F,
    ) -> Result<F::Output, StreamSetupInterruptForTest>
    where
        F: std::future::Future,
    {
        crate::proxy::tcp_proxy::within_stream_setup_bounds(plan, client_trust, stage)
            .await
            .map_err(map_stream_setup_interrupt_for_test)
    }

    /// Wait out one connect-retry backoff under both post-admission bounds,
    /// exactly as the TCP setup loop does.
    pub async fn tcp_retry_backoff_within_bounds_for_test(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        client_trust: Option<&crate::tls::ClientTrustSession>,
        delay: std::time::Duration,
    ) -> Result<(), StreamSetupInterruptForTest> {
        use crate::proxy::tcp_proxy::retry_backoff_within_stream_setup_bounds;

        retry_backoff_within_stream_setup_bounds(plan, client_trust, delay)
            .await
            .map_err(map_stream_setup_interrupt_for_test)
    }

    /// Why the inspected decrypted prefix was not forwarded to the backend.
    #[derive(Debug)]
    pub enum PrefixForwardRejectForTest {
        /// The frontend client-certificate trust decision was withdrawn.
        TrustWithdrawn,
        /// The backend leg failed — genuine backend evidence.
        Io(std::io::Error),
    }

    /// Forward the decrypted inspection prefix behind the established
    /// transport's trust fence, exactly as the TCP+TLS setup path does before
    /// the relay starts (issue #3857).
    pub async fn tcp_forward_prefix_under_trust_fence_for_test<W>(
        writer: &mut W,
        prefix: &[u8],
        client_trust: Option<&crate::tls::ClientTrustSession>,
    ) -> Result<(), PrefixForwardRejectForTest>
    where
        W: tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        crate::proxy::tcp_proxy::forward_inspected_prefix_under_trust_fence(
            writer,
            prefix,
            client_trust,
        )
        .await
        .map_err(|reject| match reject {
            crate::proxy::tcp_proxy::PrefixForwardReject::TrustWithdrawn => {
                PrefixForwardRejectForTest::TrustWithdrawn
            }
            crate::proxy::tcp_proxy::PrefixForwardReject::Io(error) => {
                PrefixForwardRejectForTest::Io(error)
            }
        })
    }

    /// Forward the decrypted inspection prefix exactly as the production TCP
    /// setup path does: under BOTH post-admission bounds, with the
    /// per-write-poll trust fence inside them (issues #3816, #3857).
    ///
    /// The outer `Err` is the bound that ended the await — trust-first on a
    /// tie. The inner `Err` distinguishes a fence that fired mid-write from
    /// genuine backend evidence.
    #[allow(clippy::type_complexity)]
    pub async fn tcp_forward_prefix_within_setup_bounds_for_test<W>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        client_trust: Option<&crate::tls::ClientTrustSession>,
        writer: &mut W,
        prefix: &[u8],
    ) -> Result<Result<(), PrefixForwardRejectForTest>, StreamSetupInterruptForTest>
    where
        W: tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        crate::proxy::tcp_proxy::forward_inspected_prefix_within_stream_setup_bounds(
            plan,
            client_trust,
            writer,
            prefix,
        )
        .await
        .map(|forwarded| {
            forwarded.map_err(|reject| match reject {
                crate::proxy::tcp_proxy::PrefixForwardReject::TrustWithdrawn => {
                    PrefixForwardRejectForTest::TrustWithdrawn
                }
                crate::proxy::tcp_proxy::PrefixForwardReject::Io(error) => {
                    PrefixForwardRejectForTest::Io(error)
                }
            })
        })
        .map_err(map_stream_setup_interrupt_for_test)
    }

    /// Settle a client-trust withdrawal observed during TCP setup, exactly as
    /// every admission and setup fence does: the fixed-cardinality fence
    /// counter is recorded once per connection through the shared latch, and
    /// the returned error carries the typed client-side setup kind.
    pub fn tcp_settle_stream_trust_withdrawal_for_test(
        client_trust: Option<&crate::tls::ClientTrustSession>,
        settled: &std::sync::atomic::AtomicBool,
    ) -> anyhow::Error {
        crate::proxy::tcp_proxy::settle_stream_trust_withdrawal(client_trust, settled)
    }

    /// Run the production `on_stream_connect` chain for a TCP+TLS connection
    /// under the established transport's client-trust fence (issue #3857).
    ///
    /// This is the real chain the TCP+TLS admission path runs: the same hook
    /// loop, the same fault-injection peer-reset race, the same admission
    /// permit release, the same mesh opened/closed finalizer, and the same
    /// typed refusals. Only the log-label arguments are supplied here — a
    /// blocked hook, its cancellation, and the lifecycle it settles are not
    /// reachable from outside the crate any other way.
    pub async fn tcp_stream_connect_chain_under_trust_fence_for_test(
        plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        stream_ctx: &mut crate::plugins::StreamConnectionContext,
        client_stream: &tokio::net::TcpStream,
        client_trust: Option<&crate::tls::ClientTrustSession>,
        settled: &std::sync::atomic::AtomicBool,
    ) -> Result<(), anyhow::Error> {
        crate::proxy::tcp_proxy::run_tcp_stream_connect_plugins(
            plugins,
            stream_ctx,
            client_stream,
            "trust-fence-test",
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "TCP/TLS",
            "(TCP/TLS)",
            client_trust.map(|session| {
                crate::proxy::tcp_proxy::StreamConnectTrustFence::new(session, settled)
            }),
        )
        .await
    }

    /// Install one stream admission permit whose release increments `released`.
    ///
    /// `StreamConnectionContext::add_admission_permit` and
    /// `StreamAdmissionPermit::new` are crate-private, so an external test
    /// cannot otherwise put the chain in the state a plugin that took a permit
    /// leaves it in — which is exactly the state a fence must not leak.
    pub fn stream_ctx_hold_admission_permit_for_test(
        stream_ctx: &mut crate::plugins::StreamConnectionContext,
        released: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let permit = crate::plugins::StreamAdmissionPermit::new(move || {
            released.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        stream_ctx.add_admission_permit(permit);
    }

    /// Kernel splice/IORING is legal only for an unauthenticated plain TCP
    /// session. An admitted principal always takes the userspace deadline-aware
    /// relay (issue #3816).
    pub fn tcp_plain_splice_eligible_for_test(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    ) -> bool {
        crate::proxy::tcp_proxy::tcp_plain_splice_eligible(plan)
    }

    /// Observable fail-closed result for the defensive authenticated-kTLS relay
    /// path (issue #3816). Only available on Linux.
    #[cfg(target_os = "linux")]
    pub fn authenticated_ktls_relay_fail_closed_for_test()
    -> crate::proxy::tcp_proxy::StreamCopyResult {
        crate::proxy::tcp_proxy::authenticated_ktls_relay_fail_closed()
    }

    /// Observable settlement of a DTLS authorization expiry (issue #3816),
    /// captured from the production helpers so a test never restates them.
    #[derive(Debug, Clone)]
    pub struct DtlsAuthorizationExpiryForTest {
        /// How many times the caller-supplied HALF_OPEN circuit-breaker probe
        /// release ran. The production call sites pass a NEUTRAL release, so a
        /// gateway security decision records no backend success or failure.
        pub probe_releases: usize,
        /// The session metadata map `handle_dtls_client` drains into
        /// `DtlsHandlerResult::metadata`, which the accept loop merges into the
        /// `StreamTransactionSummary` and delivers to `on_stream_disconnect`.
        pub metadata: crate::plugins::MetadataMap,
        /// `Display` of the returned typed error.
        pub error: String,
        /// The typed setup kind, when the error carries one.
        pub setup_kind: Option<crate::proxy::stream_error::StreamSetupKind>,
        /// The class / cause / direction the DTLS disconnect summary derives.
        pub error_class: crate::retry::ErrorClass,
        pub disconnect_cause: crate::plugins::DisconnectCause,
        pub disconnect_direction: crate::plugins::Direction,
    }

    fn classify_dtls_session_failure_for_test(
        error: &anyhow::Error,
        probe_releases: usize,
        metadata: crate::plugins::MetadataMap,
    ) -> DtlsAuthorizationExpiryForTest {
        let error_class = crate::proxy::udp_proxy::dtls_error_class(error);
        DtlsAuthorizationExpiryForTest {
            probe_releases,
            metadata,
            error: error.to_string(),
            setup_kind: crate::proxy::stream_error::find_stream_setup_error(error)
                .map(|setup| setup.kind),
            disconnect_cause: crate::proxy::udp_proxy::dtls_disconnect_cause(error, &error_class),
            disconnect_direction: crate::proxy::udp_proxy::dtls_disconnect_direction(
                error,
                &error_class,
            ),
            error_class,
        }
    }

    /// Run one awaitable post-admission DTLS setup stage (DNS resolution,
    /// backend UDP/DTLS connect and handshake) under the admitted session's
    /// absolute authorization deadline, exactly as `handle_dtls_client_inner`
    /// bounds them for an ANONYMOUS session (issue #3816).
    ///
    /// The fence is unarmed here, which is the real anonymous / static DTLS
    /// path. A client-certificate session's combined bound is
    /// [`dtls_setup_stage_under_bounds_for_test`] (issue #3857).
    pub async fn dtls_setup_stage_under_authorization_for_test<S, F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        stage: S,
    ) -> Result<F::Output, DtlsAuthorizationExpiryForTest>
    where
        S: FnOnce() -> F,
        F: std::future::Future,
    {
        let latch = crate::proxy::auth_lifetime::StreamAuthTerminationLatch::default();
        let metadata = std::sync::Mutex::new(crate::plugins::MetadataMap::default());
        let releases = std::sync::atomic::AtomicUsize::new(0);
        let unarmed = crate::proxy::udp_proxy::DtlsClientTrustFence::unarmed();
        let outcome = crate::proxy::udp_proxy::dtls_setup_stage_under_bounds(
            plan,
            &latch,
            &metadata,
            &unarmed,
            || {
                releases.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            },
            stage,
        )
        .await;
        match outcome {
            Ok(output) => Ok(output),
            Err(error) => Err(classify_dtls_session_failure_for_test(
                &error,
                releases.load(std::sync::atomic::Ordering::Relaxed),
                metadata
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            )),
        }
    }

    // ── Accepted-DTLS client-trust retirement (issue #3857) ────────────

    /// The accepted DTLS session's frontend client-trust fence, as the
    /// `udp_proxy` handler and both relay directions carry it.
    ///
    /// The production type is crate-private, so external coverage builds it
    /// through this wrapper from a really-registered session — there is no way
    /// to fabricate one, and an unarmed fence is the real anonymous/static DTLS
    /// path rather than a stub.
    pub struct DtlsTrustFenceForTest(crate::proxy::udp_proxy::DtlsClientTrustFence);

    impl DtlsTrustFenceForTest {
        /// Arm the fence from a registered session, or leave it unarmed
        /// (`None`) exactly as an anonymous / static DTLS session does.
        #[must_use]
        pub fn new(session: Option<&crate::tls::ClientTrustSession>) -> Self {
            Self(crate::proxy::udp_proxy::DtlsClientTrustFence::from_session(
                session.cloned(),
            ))
        }

        /// Whether this session carries a withdrawable trust decision at all.
        #[must_use]
        pub fn is_armed(&self) -> bool {
            self.0.is_armed()
        }

        /// Whether the trust decision has already been withdrawn.
        #[must_use]
        pub fn is_retired(&self) -> bool {
            self.0.is_retired()
        }

        /// Record the connection's fixed-cardinality fence counter through the
        /// shared once-only latch — the exact call every production fence
        /// makes, so a test can prove repeat observations stay at one.
        pub fn record_fenced_once(&self) {
            self.0.record_fenced_once();
        }

        /// Record the fence once and return the typed, client-side,
        /// health-neutral refusal, classified the way the DTLS disconnect
        /// summary classifies it.
        #[must_use]
        pub fn settle_withdrawal(&self) -> DtlsAuthorizationExpiryForTest {
            let error = self.0.settle_withdrawal();
            classify_dtls_session_failure_for_test(
                &error,
                0,
                crate::plugins::MetadataMap::default(),
            )
        }
    }

    /// How the accepted-DTLS `on_stream_connect` chain ended.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DtlsStreamConnectOutcomeForTest {
        Admitted,
        Rejected,
        TrustWithdrawn,
    }

    /// Run the production accepted-DTLS `on_stream_connect` chain under the
    /// established session's client-trust fence (issue #3857).
    ///
    /// This is the real chain the DTLS accept handler runs — the same hook
    /// loop, the same withdrawal-first prechecks, the same mid-poll drop of a
    /// blocked hook — so a blocked hook and its cancellation are not reachable
    /// from outside the crate any other way.
    pub async fn dtls_stream_connect_chain_under_trust_fence_for_test(
        plugins: &[Arc<dyn Plugin>],
        stream_ctx: &mut crate::plugins::StreamConnectionContext,
        trust: &DtlsTrustFenceForTest,
    ) -> DtlsStreamConnectOutcomeForTest {
        match crate::proxy::udp_proxy::run_dtls_stream_connect_plugins(
            plugins, stream_ctx, &trust.0,
        )
        .await
        {
            crate::proxy::udp_proxy::DtlsStreamConnectOutcome::Admitted => {
                DtlsStreamConnectOutcomeForTest::Admitted
            }
            crate::proxy::udp_proxy::DtlsStreamConnectOutcome::Rejected => {
                DtlsStreamConnectOutcomeForTest::Rejected
            }
            crate::proxy::udp_proxy::DtlsStreamConnectOutcome::TrustWithdrawn => {
                DtlsStreamConnectOutcomeForTest::TrustWithdrawn
            }
        }
    }

    /// Run one awaitable post-admission DTLS backend-setup stage (DNS
    /// resolution, the backend UDP connect, the backend DTLS handshake) under
    /// BOTH post-admission bounds, exactly as `handle_dtls_client_inner` bounds
    /// them (issues #3816, #3857).
    ///
    /// The returned settlement carries the HALF_OPEN probe-release count, so a
    /// test can prove the claimed slot is handed back NEUTRALLY rather than
    /// scored against the backend.
    pub async fn dtls_setup_stage_under_bounds_for_test<S, F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        trust: &DtlsTrustFenceForTest,
        stage: S,
    ) -> Result<F::Output, DtlsAuthorizationExpiryForTest>
    where
        S: FnOnce() -> F,
        F: std::future::Future,
    {
        let latch = crate::proxy::auth_lifetime::StreamAuthTerminationLatch::default();
        let metadata = std::sync::Mutex::new(crate::plugins::MetadataMap::default());
        let releases = std::sync::atomic::AtomicUsize::new(0);
        let outcome = crate::proxy::udp_proxy::dtls_setup_stage_under_bounds(
            plan,
            &latch,
            &metadata,
            &trust.0,
            || {
                releases.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            },
            stage,
        )
        .await;
        match outcome {
            Ok(output) => Ok(output),
            Err(error) => Err(classify_dtls_session_failure_for_test(
                &error,
                releases.load(std::sync::atomic::Ordering::Relaxed),
                metadata
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            )),
        }
    }

    /// Why one relayed DTLS datagram stage was interrupted.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DtlsRelayInterruptForTest {
        AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
        TrustWithdrawn,
    }

    /// Race one DTLS client→backend stage — receive, an awaited per-datagram
    /// hook, or the backend application-datagram commit — against BOTH
    /// post-admission bounds, the exact seam the relay uses.
    pub async fn dtls_c2b_under_bounds_for_test<F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        trust: &DtlsTrustFenceForTest,
        stage: F,
    ) -> Result<F::Output, DtlsRelayInterruptForTest>
    where
        F: std::future::Future,
    {
        let metadata = std::sync::Mutex::new(crate::plugins::MetadataMap::default());
        crate::proxy::udp_proxy::dtls_c2b_under_bounds(plan, latch, &metadata, &trust.0, stage)
            .await
            .map_err(|interrupt| match interrupt {
                crate::proxy::udp_proxy::DtlsRelayInterrupt::AuthorizationExpired(termination) => {
                    DtlsRelayInterruptForTest::AuthorizationExpired(termination)
                }
                crate::proxy::udp_proxy::DtlsRelayInterrupt::TrustWithdrawn => {
                    DtlsRelayInterruptForTest::TrustWithdrawn
                }
            })
    }

    /// Outcome of one accepted-DTLS backend→client datagram after its hook
    /// chain is raced against both post-admission bounds.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DtlsReplyDatagramCommitForTest {
        Commit,
        Drop,
        AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
        TrustWithdrawn,
    }

    /// Run the production accepted-DTLS backend→client hook chain under both
    /// post-admission bounds. A still-pending hook is dropped when either bound
    /// wins.
    pub async fn dtls_reply_commit_after_backend_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        payload: &[u8],
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        trust: &DtlsTrustFenceForTest,
    ) -> DtlsReplyDatagramCommitForTest {
        let ctx = crate::plugins::UdpDatagramContext {
            client_ip: Arc::from("127.0.0.1"),
            client_ip_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            proxy_id: Arc::from("dtls-proxy"),
            proxy_name: None,
            listen_port: 5301,
            datagram_size: payload.len(),
            direction: crate::plugins::UdpDatagramDirection::BackendToClient,
            payload,
            payload_kind: crate::plugins::StreamBytesKind::DecryptedApp,
            metadata_sink: None,
            admission_datagram: false,
        };
        match crate::proxy::udp_proxy::dtls_reply_commit_after_backend_hooks(
            plugins, &ctx, plan, &trust.0,
        )
        .await
        {
            crate::proxy::udp_proxy::DtlsReplyDatagramCommit::Commit => {
                DtlsReplyDatagramCommitForTest::Commit
            }
            crate::proxy::udp_proxy::DtlsReplyDatagramCommit::Drop => {
                DtlsReplyDatagramCommitForTest::Drop
            }
            crate::proxy::udp_proxy::DtlsReplyDatagramCommit::AuthorizationExpired(termination) => {
                DtlsReplyDatagramCommitForTest::AuthorizationExpired(termination)
            }
            crate::proxy::udp_proxy::DtlsReplyDatagramCommit::TrustWithdrawn => {
                DtlsReplyDatagramCommitForTest::TrustWithdrawn
            }
        }
    }

    /// Classify a DTLS-frontend session that ended because its backend leg
    /// failed, exactly as the reply task wraps the backend receive error and
    /// the accept loop derives the disconnect summary (issue #7186).
    pub fn dtls_backend_relay_failure_for_test(
        cause: anyhow::Error,
    ) -> DtlsAuthorizationExpiryForTest {
        let error: anyhow::Error = crate::proxy::udp_proxy::DtlsBackendRelayFailure(cause).into();
        classify_dtls_session_failure_for_test(&error, 0, crate::plugins::MetadataMap::default())
    }

    /// Settle a RELAY-phase DTLS authorization expiry exactly as the session
    /// relay's deadline arm does: record the bounded class once through the
    /// session's shared latch, stamp it into the session metadata that reaches
    /// the transaction summary, and return the typed health-neutral error
    /// (issue #3816). Pass the same latch twice to prove once-only accounting.
    pub fn settle_dtls_relay_authorization_expiry_for_test(
        termination: crate::proxy::auth_lifetime::StreamAuthTermination,
        latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        session_metadata: &std::sync::Mutex<crate::plugins::MetadataMap>,
    ) -> DtlsAuthorizationExpiryForTest {
        crate::proxy::udp_proxy::settle_dtls_auth_expiry(termination, latch, session_metadata);
        let error: anyhow::Error = crate::proxy::udp_proxy::DtlsAuthorizationExpired.into();
        classify_dtls_session_failure_for_test(
            &error,
            0,
            session_metadata
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone(),
        )
    }

    /// Whether an admitted DTLS session may still be handed to its relay tasks,
    /// re-checked after the synchronous setup work the deadline arms cannot
    /// observe (issue #3816).
    pub fn dtls_authorization_expired_before_relay_for_test(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        now: tokio::time::Instant,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        crate::proxy::udp_proxy::dtls_authorization_expired_before_relay(plan, now)
    }

    // ── Plain-UDP authorization lifetime (issue #3816) ──────────────────

    /// Whether an admitted plain-UDP session may still be COMMITTED — inserted
    /// into the session map, counted as a backend success, given a reply task,
    /// and handed its first backend send (issue #3816).
    #[must_use]
    pub fn udp_authorization_expired_before_commit_for_test(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        now: tokio::time::Instant,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        crate::proxy::udp_proxy::udp_authorization_expired_before_commit(plan, now)
    }

    /// Run one awaitable post-admission PLAIN-UDP setup stage (first-datagram
    /// policy hooks, DNS resolution, backend connect) under the admitted
    /// session's absolute authorization deadline, exactly as
    /// `process_new_session_datagram` / `create_session` bound them.
    pub async fn udp_setup_stage_under_authorization_for_test<S, F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        stage: S,
    ) -> Result<F::Output, DtlsAuthorizationExpiryForTest>
    where
        S: FnOnce() -> F,
        F: std::future::Future,
    {
        let latch = crate::proxy::auth_lifetime::StreamAuthTerminationLatch::default();
        let metadata = std::sync::Mutex::new(crate::plugins::MetadataMap::default());
        let releases = std::sync::atomic::AtomicUsize::new(0);
        let outcome = crate::proxy::udp_proxy::stream_udp_setup_stage_under_authorization(
            plan,
            &latch,
            &metadata,
            crate::proxy::udp_proxy::UDP_SESSION_SETUP_CONTEXT,
            || {
                releases.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            },
            stage,
        )
        .await;
        match outcome {
            Ok(output) => Ok(output),
            Err(error) => Err(classify_dtls_session_failure_for_test(
                &error,
                releases.load(std::sync::atomic::Ordering::Relaxed),
                metadata
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            )),
        }
    }

    /// Fixed disconnect attribution for a plain-UDP session the authorization
    /// contract terminated: `(connection_error, error_class, cause, direction)`.
    #[must_use]
    pub fn udp_authorization_disconnect_classification_for_test() -> (
        String,
        crate::retry::ErrorClass,
        crate::plugins::DisconnectCause,
        crate::plugins::Direction,
    ) {
        crate::proxy::udp_proxy::udp_authorization_disconnect_classification()
    }

    /// Outcome of one authorization-bounded backend-reply receive.
    #[derive(Debug, PartialEq, Eq)]
    pub enum UdpReplyRecvOutcomeForTest<T> {
        Received(T),
        Stopped,
        AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    }

    /// Race a backend-reply receive against the session's absolute
    /// authorization deadline, the per-session stop signal, and shutdown —
    /// the exact seam the plain-UDP reply task uses.
    pub async fn udp_reply_recv_until_stop_or_expiry_for_test<F, C, T>(
        stop_flag: &std::sync::atomic::AtomicBool,
        stop_notify: &tokio::sync::Notify,
        authorization: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        recv: F,
        cancel: C,
    ) -> UdpReplyRecvOutcomeForTest<T>
    where
        F: std::future::Future<Output = T>,
        C: std::future::Future<Output = ()>,
    {
        // Armed once by the production caller outside its receive loop; the
        // instant is irrelevant when `authorization` is `None`.
        let mut deadline = Box::pin(tokio::time::sleep_until(
            authorization.map_or_else(tokio::time::Instant::now, |plan| plan.at),
        ));
        match crate::proxy::udp_proxy::udp_reply_recv_until_stop_or_expiry(
            stop_flag,
            stop_notify,
            authorization,
            &mut deadline,
            recv,
            cancel,
        )
        .await
        {
            crate::proxy::udp_proxy::UdpReplyRecvOutcome::Received(value) => {
                UdpReplyRecvOutcomeForTest::Received(value)
            }
            crate::proxy::udp_proxy::UdpReplyRecvOutcome::Stopped => {
                UdpReplyRecvOutcomeForTest::Stopped
            }
            crate::proxy::udp_proxy::UdpReplyRecvOutcome::AuthorizationExpired(termination) => {
                UdpReplyRecvOutcomeForTest::AuthorizationExpired(termination)
            }
        }
    }

    /// Recheck the admitted absolute authorization plan at a backend→client
    /// post-receive commitment boundary — the exact predicate the reply task
    /// uses after recv, after hooks, at the top of `try_recv` drain, and
    /// immediately before GSO/sendmmsg flush. Asynchronous client sends are
    /// owned by [`udp_frontend_send_until_expiry_for_test`] instead.
    #[must_use]
    pub fn udp_reply_expired_at_commit_for_test(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        crate::proxy::udp_proxy::udp_reply_expired_at_commit(plan)
    }

    /// Outcome of racing a client-facing UDP/DTLS frontend send or writable
    /// wait against the admitted absolute authorization plan.
    #[derive(Debug, PartialEq, Eq)]
    pub enum UdpFrontendSendOutcomeForTest<T> {
        Sent(T),
        AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    }

    fn map_udp_frontend_send_outcome_for_test<T>(
        outcome: crate::proxy::udp_proxy::UdpFrontendSendOutcome<T>,
    ) -> UdpFrontendSendOutcomeForTest<T> {
        match outcome {
            crate::proxy::udp_proxy::UdpFrontendSendOutcome::Sent(value) => {
                UdpFrontendSendOutcomeForTest::Sent(value)
            }
            crate::proxy::udp_proxy::UdpFrontendSendOutcome::AuthorizationExpired(termination) => {
                UdpFrontendSendOutcomeForTest::AuthorizationExpired(termination)
            }
        }
    }

    /// Race a client-facing send against the admitted absolute plan — the
    /// exact seam the non-batched `send_to` path and the DTLS frontend send
    /// use. Unauthenticated `None` awaits `send` with no timer.
    pub async fn udp_frontend_send_until_expiry_for_test<F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        send: F,
    ) -> UdpFrontendSendOutcomeForTest<F::Output>
    where
        F: std::future::Future,
    {
        map_udp_frontend_send_outcome_for_test(
            crate::proxy::udp_proxy::udp_frontend_send_until_expiry(plan, send).await,
        )
    }

    /// Race one DTLS client→backend stage against the admitted absolute plan
    /// — the exact seam `handle_dtls_client_inner` uses around receive, each
    /// awaited hook, and the backend application-datagram commit.
    pub async fn dtls_c2b_until_expiry_for_test<F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        stage: F,
    ) -> Result<F::Output, crate::proxy::auth_lifetime::StreamAuthTermination>
    where
        F: std::future::Future,
    {
        let metadata = std::sync::Mutex::new(crate::plugins::MetadataMap::default());
        crate::proxy::udp_proxy::dtls_c2b_until_expiry(plan, latch, &metadata, stage).await
    }

    /// Race a client-facing `writable()` wait against the same plan, then
    /// re-read the plan after readiness before the caller may issue the
    /// send syscall — the exact seam the Linux pktinfo retry loop uses.
    pub async fn udp_frontend_writable_until_expiry_for_test<W>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        writable: W,
    ) -> UdpFrontendSendOutcomeForTest<W::Output>
    where
        W: std::future::Future,
    {
        map_udp_frontend_send_outcome_for_test(
            crate::proxy::udp_proxy::udp_frontend_writable_until_expiry(plan, writable).await,
        )
    }

    /// Outcome of one backend→client datagram after the awaitable hook chain
    /// raced against the admitted absolute authorization plan.
    #[derive(Debug, PartialEq, Eq)]
    pub enum UdpReplyDatagramCommitForTest {
        Commit,
        Drop,
        AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    }

    /// Run the production backend→client hook chain raced against the absolute
    /// authorization plan. A still-pending hook is dropped when expiry wins.
    pub async fn udp_reply_commit_after_backend_hooks_for_test(
        plugins: &[Arc<dyn Plugin>],
        payload: &[u8],
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    ) -> UdpReplyDatagramCommitForTest {
        let ctx = crate::plugins::UdpDatagramContext {
            client_ip: Arc::from("127.0.0.1"),
            client_ip_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            proxy_id: Arc::from("udp-proxy"),
            proxy_name: None,
            listen_port: 5300,
            datagram_size: payload.len(),
            direction: crate::plugins::UdpDatagramDirection::BackendToClient,
            payload,
            payload_kind: crate::plugins::StreamBytesKind::PlaintextWire,
            metadata_sink: None,
            admission_datagram: false,
        };
        match crate::proxy::udp_proxy::udp_reply_commit_after_backend_hooks(plugins, &ctx, plan)
            .await
        {
            crate::proxy::udp_proxy::UdpReplyDatagramCommit::Commit => {
                UdpReplyDatagramCommitForTest::Commit
            }
            crate::proxy::udp_proxy::UdpReplyDatagramCommit::Drop => {
                UdpReplyDatagramCommitForTest::Drop
            }
            crate::proxy::udp_proxy::UdpReplyDatagramCommit::AuthorizationExpired(termination) => {
                UdpReplyDatagramCommitForTest::AuthorizationExpired(termination)
            }
        }
    }

    /// A real plain-UDP session (real backend socket, real overload guard, real
    /// hook-ingress channel) that external coverage drives through the
    /// production datagram paths.
    pub use crate::proxy::udp_proxy::UdpAuthorizationSessionProbe;

    /// A real plain-UDP session driven through the production non-blocking
    /// client→backend admission and its bounded per-session backend-send writer
    /// (issue #5045), with only the backend send itself injectable so a parked
    /// send needs no sleep.
    pub use crate::proxy::udp_proxy::{UdpEgressAdmissionForTest, UdpEgressWriterProbe};

    /// The fixed PRE-COMMITMENT terminal the H1/H2 dispatch funnel substitutes
    /// when a request-upload authorization expiry cancelled the backend
    /// dispatch before any response head reached the client (issue #3815).
    /// Returns `(status, headers, body_bytes)`.
    pub fn authorization_expired_pre_commitment_response_for_test(
        ctx: &crate::plugins::RequestContext,
        termination: crate::proxy::auth_lifetime::StreamAuthTermination,
        request_is_native_grpc: bool,
    ) -> (u16, std::collections::HashMap<String, String>, Vec<u8>) {
        let (status, headers, body) = crate::proxy::authorization_expired_pre_commitment_response(
            ctx,
            termination,
            request_is_native_grpc,
        );
        let bytes = match body {
            crate::retry::ResponseBody::Buffered(bytes) => bytes.to_vec(),
            _ => panic!("the pre-commitment terminal is always a buffered body"),
        };
        (status, headers, bytes)
    }

    /// Post-gate state the ONE buffered terminal transaction summary is built
    /// from (issue #3815).
    pub struct PrecommitAuthorizationGateForTest {
        /// The bounded termination class, when the gate fired. `None` when the
        /// request has no authorization plan, or its plan has not elapsed.
        pub termination: Option<crate::proxy::auth_lifetime::StreamAuthTermination>,
        /// The status the client will see and the summary will record.
        pub status: u16,
        /// The client-visible response headers after the gate.
        pub headers: HashMap<String, String>,
        /// The client-visible buffered response body after the gate.
        pub body: Vec<u8>,
        /// Exactly what `TransactionSummary::metadata` receives, including the
        /// bounded `authorization.termination_reason` the gate latched.
        pub log_metadata: crate::plugins::MetadataMap,
    }

    /// Apply the AUTHORITATIVE pre-commitment authorization gate the buffered
    /// H1/H2 terminal path runs immediately before it builds its ONE terminal
    /// transaction summary (issue #3815).
    ///
    /// This is the production gate, applied to a caller-owned context, reporting
    /// the state the summary is then built from. It exists so an external test
    /// can prove that the summary describes the TERMINAL response — not the
    /// protected one the backend produced — and that it carries the bounded
    /// termination class before any logging plugin can observe it.
    pub fn precommit_authorization_gate_for_test(
        ctx: &mut crate::plugins::RequestContext,
        max_lifetime_seconds: u64,
        request_uses_grpc_content_type: bool,
        protected_status: u16,
        protected_body: &[u8],
    ) -> PrecommitAuthorizationGateForTest {
        precommit_authorization_gate_with_policy_for_test(
            ctx,
            max_lifetime_seconds,
            request_uses_grpc_content_type,
            protected_status,
            HashMap::new(),
            protected_body,
            &[],
        )
    }

    /// The same production gate, starting from an already-decorated protected
    /// response and given the route's precomputed initial-response header
    /// policy slice, as the H1/H2 funnel passes it.
    pub fn precommit_authorization_gate_with_policy_for_test(
        ctx: &mut crate::plugins::RequestContext,
        max_lifetime_seconds: u64,
        request_uses_grpc_content_type: bool,
        protected_status: u16,
        protected_headers: HashMap<String, String>,
        protected_body: &[u8],
        initial_response_header_policy_plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
    ) -> PrecommitAuthorizationGateForTest {
        let mut status = protected_status;
        let mut headers = protected_headers;
        let mut body = crate::retry::ResponseBody::buffered(protected_body.to_vec());
        let termination = crate::proxy::apply_precommit_authorization_terminal(
            ctx,
            max_lifetime_seconds,
            request_uses_grpc_content_type,
            &mut status,
            &mut headers,
            &mut body,
            initial_response_header_policy_plugins,
        );
        let body = match body {
            crate::retry::ResponseBody::Buffered(bytes) => bytes.to_vec(),
            _ => Vec::new(),
        };
        PrecommitAuthorizationGateForTest {
            termination,
            status,
            headers,
            body,
            log_metadata: crate::proxy::clone_log_metadata(ctx),
        }
    }

    /// The buffered-response authorization terminal builder on a plain HTTP
    /// request (no gRPC-Web content type), given an already-decorated
    /// protected header map and the route's initial-response header policy.
    /// Returns `(status, headers, body_bytes)`.
    pub fn buffered_authorization_terminal_for_test(
        ctx: &mut crate::plugins::RequestContext,
        termination: crate::proxy::auth_lifetime::StreamAuthTermination,
        protected_headers: HashMap<String, String>,
        initial_response_header_policy_plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
    ) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut headers = protected_headers;
        let mut body = bytes::Bytes::from_static(b"protected");
        let status = crate::proxy::replace_buffered_response_with_authorization_terminal(
            ctx,
            termination,
            None,
            &mut headers,
            &mut body,
            initial_response_header_policy_plugins,
        );
        (status, headers, body.to_vec())
    }

    /// The authorization-lifetime plan and bounded protocol family every H1/H2
    /// streaming request-upload adapter installs (issue #3815), plus the shared
    /// once-only termination latch it records through. `None` for an
    /// unauthenticated request, which this contract does not bound.
    pub fn request_upload_auth_deadline_for_test(
        ctx: &crate::plugins::RequestContext,
        max_lifetime_seconds: u64,
    ) -> Option<(
        crate::proxy::auth_lifetime::StreamAuthDeadline,
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    )> {
        crate::proxy::request_upload_auth_deadline(Some(ctx), max_lifetime_seconds)
    }

    /// Which bound ended a BUFFERED client request-body collect (issue #3815).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BufferedUploadWaitOutcomeForTest {
        Collected,
        ClientError,
        TimedOut,
        DeadlineExceeded,
        AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    }

    /// Run one buffered client request-body collect under the earliest of the
    /// client RPC deadline, the operator whole-upload stall timeout, and the
    /// admitted stream's authorization lifetime, exactly as every post-admission
    /// buffered upload arm does (issue #3815).
    pub async fn collect_buffered_upload_under_authorization_for_test<F>(
        collect: F,
        deadline: Option<tokio::time::Instant>,
        request_body_read_timeout_ms: u64,
        auth: Option<(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
    ) -> BufferedUploadWaitOutcomeForTest
    where
        F: std::future::Future<Output = Result<(), ()>>,
    {
        match crate::proxy::collect_request_body_under_authorization(
            collect,
            deadline,
            request_body_read_timeout_ms,
            auth.as_ref(),
        )
        .await
        {
            Ok(Ok(())) => BufferedUploadWaitOutcomeForTest::Collected,
            Ok(Err(())) => BufferedUploadWaitOutcomeForTest::ClientError,
            Err(crate::proxy::AuthorizedUploadWaitError::Wait(
                crate::proxy::RequestBodyWaitError::TimedOut,
            )) => BufferedUploadWaitOutcomeForTest::TimedOut,
            Err(crate::proxy::AuthorizedUploadWaitError::Wait(
                crate::proxy::RequestBodyWaitError::DeadlineExceeded,
            )) => BufferedUploadWaitOutcomeForTest::DeadlineExceeded,
            Err(crate::proxy::AuthorizedUploadWaitError::AuthorizationExpired(termination)) => {
                BufferedUploadWaitOutcomeForTest::AuthorizationExpired(termination)
            }
        }
    }

    /// A composed early-upload protocol bound (client RPC deadline vs operator
    /// whole-upload stall timeout), carried from composition time to wait time
    /// so a test can put arbitrary scheduling delay between the two and prove
    /// the buffered collect never recomposes it (issue #3815).
    #[derive(Clone, Copy, Debug)]
    pub struct ComposedEarlyUploadBoundForTest(
        Option<(tokio::time::Instant, crate::proxy::EarlyUploadBoundKind)>,
    );

    impl ComposedEarlyUploadBoundForTest {
        /// The absolute instant composition settled on, if any.
        pub fn at(&self) -> Option<tokio::time::Instant> {
            self.0.map(|(at, _)| at)
        }

        /// Which ceiling won composition.
        pub fn kind(&self) -> Option<EarlyUploadBoundKind> {
            self.0.map(|(_, kind)| match kind {
                crate::proxy::EarlyUploadBoundKind::OperatorTimeout => {
                    EarlyUploadBoundKind::OperatorTimeout
                }
                crate::proxy::EarlyUploadBoundKind::RpcDeadline => {
                    EarlyUploadBoundKind::RpcDeadline
                }
            })
        }
    }

    /// Compose the early-upload protocol bound exactly once, the way an
    /// authorized buffered collect does (issue #3815).
    pub fn compose_buffered_upload_bound_for_test(
        deadline: Option<tokio::time::Instant>,
        request_body_read_timeout_ms: u64,
    ) -> ComposedEarlyUploadBoundForTest {
        ComposedEarlyUploadBoundForTest(crate::proxy::compose_early_upload_bound(
            deadline,
            request_body_read_timeout_ms,
        ))
    }

    /// Run one buffered client request-body collect against an ALREADY-COMPOSED
    /// protocol bound (issue #3815).
    ///
    /// This is the seam the production entry point delegates to, so a test can
    /// compose, advance time, and then observe that arm selection and the wait
    /// itself agree on the SAME instant — no second, rebased operator window.
    pub async fn collect_buffered_upload_under_composed_bound_for_test<F>(
        collect: F,
        bound: ComposedEarlyUploadBoundForTest,
        request_body_read_timeout_ms: u64,
        auth: Option<(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
    ) -> BufferedUploadWaitOutcomeForTest
    where
        F: std::future::Future<Output = Result<(), ()>>,
    {
        match crate::proxy::collect_request_body_under_authorization_with_bound(
            collect,
            bound.0,
            request_body_read_timeout_ms,
            auth.as_ref(),
        )
        .await
        {
            Ok(Ok(())) => BufferedUploadWaitOutcomeForTest::Collected,
            Ok(Err(())) => BufferedUploadWaitOutcomeForTest::ClientError,
            Err(crate::proxy::AuthorizedUploadWaitError::Wait(
                crate::proxy::RequestBodyWaitError::TimedOut,
            )) => BufferedUploadWaitOutcomeForTest::TimedOut,
            Err(crate::proxy::AuthorizedUploadWaitError::Wait(
                crate::proxy::RequestBodyWaitError::DeadlineExceeded,
            )) => BufferedUploadWaitOutcomeForTest::DeadlineExceeded,
            Err(crate::proxy::AuthorizedUploadWaitError::AuthorizationExpired(termination)) => {
                BufferedUploadWaitOutcomeForTest::AuthorizationExpired(termination)
            }
        }
    }

    /// A composed dispatch-phase wait bound, carried from composition time to
    /// attribution time so a test can put arbitrary scheduling delay between
    /// the two (issue #3815).
    #[derive(Clone, Copy, Debug)]
    pub struct ComposedDispatchPhaseBoundForTest(crate::proxy::DispatchPhaseBound);

    impl ComposedDispatchPhaseBoundForTest {
        /// Whether the admitted stream's authorization deadline is the bound
        /// that won composition.
        pub fn authorization_wins(&self) -> bool {
            self.0.authorization_wins
        }

        /// Whether composition produced any bound at all.
        pub fn is_bounded(&self) -> bool {
            self.0.at.is_some()
        }
    }

    /// Compose a dispatch-phase wait bound with the admitted stream's
    /// authorization lifetime (issue #3815).
    ///
    /// `phase_bound_after_ms` is the phase's own client/operator absolute
    /// bound, relative to now; `None` means it established none.
    pub fn compose_dispatch_phase_bound_for_test(
        phase_bound_after_ms: Option<u64>,
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
    ) -> ComposedDispatchPhaseBoundForTest {
        let phase_bound = phase_bound_after_ms.and_then(|millis| {
            tokio::time::Instant::now().checked_add(std::time::Duration::from_millis(millis))
        });
        ComposedDispatchPhaseBoundForTest(crate::proxy::compose_dispatch_phase_auth_bound(
            phase_bound,
            auth,
        ))
    }

    /// Attribute an already-composed dispatch-phase bound (issue #3815).
    pub fn attribute_dispatch_phase_bound_for_test(
        bound: &ComposedDispatchPhaseBoundForTest,
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        crate::proxy::dispatch_phase_authorization_expiry(bound.0, auth)
    }

    /// Which bound a backend connection checkout or request handoff is held to
    /// (GHSA-xcg4-wj3x-gjj2).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BackendHandoffBoundSourceForTest {
        /// The direct HTTP/1.1 response-header read bound.
        ResponseHeader,
        /// The protocol side of the composed dispatch-phase bound.
        PhaseProtocol,
        /// The admitted request's authorization lifetime.
        Authorization,
    }

    fn backend_handoff_source_for_test(
        source: crate::proxy::BackendHandoffBoundSource,
    ) -> BackendHandoffBoundSourceForTest {
        match source {
            crate::proxy::BackendHandoffBoundSource::ResponseHeader => {
                BackendHandoffBoundSourceForTest::ResponseHeader
            }
            crate::proxy::BackendHandoffBoundSource::PhaseProtocol => {
                BackendHandoffBoundSourceForTest::PhaseProtocol
            }
            crate::proxy::BackendHandoffBoundSource::Authorization => {
                BackendHandoffBoundSourceForTest::Authorization
            }
        }
    }

    /// A composed backend checkout/handoff bound (GHSA-xcg4-wj3x-gjj2).
    #[derive(Clone, Copy, Debug)]
    pub struct ComposedBackendHandoffBoundForTest(crate::proxy::BackendHandoffBound);

    impl ComposedBackendHandoffBoundForTest {
        /// The absolute instant every checkout and handoff is held to.
        pub fn at(&self) -> Option<tokio::time::Instant> {
            self.0.at
        }

        /// The bound `at` came from.
        pub fn source(&self) -> BackendHandoffBoundSourceForTest {
            backend_handoff_source_for_test(self.0.source)
        }
    }

    /// Compose the production checkout/handoff bound from an absolute
    /// response-header read bound and a composed dispatch-phase bound
    /// (GHSA-xcg4-wj3x-gjj2).
    pub fn compose_backend_handoff_bound_for_test(
        response_header_at: Option<tokio::time::Instant>,
        dispatch: &ComposedDispatchPhaseBoundForTest,
    ) -> ComposedBackendHandoffBoundForTest {
        ComposedBackendHandoffBoundForTest(crate::proxy::compose_backend_handoff_bound(
            response_header_at,
            dispatch.0,
        ))
    }

    /// Await a controlled connection checkout under the production
    /// checkout bound (GHSA-xcg4-wj3x-gjj2). `Err` names the bound that ended
    /// it; the checkout future has then been dropped.
    pub async fn await_backend_checkout_bound_for_test<F>(
        bound: &ComposedBackendHandoffBoundForTest,
        checkout: F,
    ) -> Result<F::Output, BackendHandoffBoundSourceForTest>
    where
        F: std::future::Future,
    {
        crate::proxy::await_backend_handoff_bound(bound.0, checkout)
            .await
            .map_err(backend_handoff_source_for_test)
    }

    /// Outcome of the production handoff gate (GHSA-xcg4-wj3x-gjj2).
    #[derive(Debug, PartialEq, Eq)]
    pub enum BackendHandoffGateOutcomeForTest<R> {
        /// The bound had time left: the request was handed to `enqueue`.
        Enqueued(R),
        /// The bound had elapsed: `enqueue` was never called.
        Refused(BackendHandoffBoundSourceForTest),
    }

    /// Run the production fail-closed handoff gate
    /// (`proxy::gate_backend_handoff`) in front of a fake send adapter
    /// (GHSA-xcg4-wj3x-gjj2). `enqueue` stands in for hyper's synchronous
    /// `try_send_request` / `send_request` and is called only when the composed
    /// bound still has time left; otherwise the untouched `lease` goes to
    /// `release`.
    pub fn backend_handoff_gate_for_test<L, R>(
        bound: &ComposedBackendHandoffBoundForTest,
        lease: L,
        release: impl FnOnce(L),
        enqueue: impl FnOnce(L) -> R,
    ) -> BackendHandoffGateOutcomeForTest<R> {
        match crate::proxy::gate_backend_handoff(bound.0, lease, release) {
            Ok(lease) => BackendHandoffGateOutcomeForTest::Enqueued(enqueue(lease)),
            Err(source) => {
                BackendHandoffGateOutcomeForTest::Refused(backend_handoff_source_for_test(source))
            }
        }
    }

    /// The production direct HTTP/1.1 handoff gate over a real pool checkout
    /// (GHSA-xcg4-wj3x-gjj2): a refused, untouched connection is checked back
    /// in to the idle set.
    pub fn direct_h1_handoff_gate_for_test(
        bound: &ComposedBackendHandoffBoundForTest,
        checkout: crate::proxy::http2_pool::Http1Checkout,
    ) -> Result<crate::proxy::http2_pool::Http1Checkout, BackendHandoffBoundSourceForTest> {
        crate::proxy::direct_h1_handoff_gate(bound.0, checkout)
            .map_err(backend_handoff_source_for_test)
    }

    /// A Unix-socket HTTP/1.1 pool lease.
    #[cfg(unix)]
    pub type UnixH1LeaseForTest = crate::proxy::unix_backend_pool::UnixH1Checkout;

    /// The production Unix-socket HTTP/1.1 handoff gate over a real pool lease
    /// (GHSA-xcg4-wj3x-gjj2): a refused, untouched lease is checked back in.
    #[cfg(unix)]
    pub fn unix_h1_handoff_gate_for_test(
        pool: &crate::proxy::unix_backend_pool::UnixBackendConnectionPool,
        bound: &ComposedBackendHandoffBoundForTest,
        checkout: UnixH1LeaseForTest,
    ) -> Result<UnixH1LeaseForTest, BackendHandoffBoundSourceForTest> {
        crate::proxy::unix_h1_handoff_gate(pool, bound.0, checkout)
            .map_err(backend_handoff_source_for_test)
    }

    /// The production direct-H2 handoff gate and its settle helper
    /// (GHSA-xcg4-wj3x-gjj2). `None` lets the request through to
    /// `send_request`; `Some` is the refusal's source, HTTP status, and
    /// `grpc-status`, after the authorization latch (if any) was recorded.
    pub fn direct_h2_handoff_gate_for_test(
        grpc_deadline_at: Option<tokio::time::Instant>,
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
    ) -> Option<(BackendHandoffBoundSourceForTest, u16, Option<String>)> {
        let (source, dispatch) = crate::proxy::direct_h2_handoff_refusal(grpc_deadline_at, auth)?;
        let response = crate::proxy::direct_h2_handoff_bound_expired(
            None,
            &std::collections::HashMap::new(),
            source,
            dispatch,
            auth,
            None,
        );
        Some((
            backend_handoff_source_for_test(source),
            response.status_code,
            response.headers.get("grpc-status").cloned(),
        ))
    }

    /// The bounds one native gRPC dispatch attempt is held to before its
    /// request is handed to the connection (GHSA-xcg4-wj3x-gjj2).
    #[derive(Clone, Copy, Debug)]
    pub struct NativeGrpcDispatchBoundsForTest(crate::proxy::grpc_proxy::GrpcDispatchBounds);

    /// Compose the production native gRPC dispatch bounds from a client RPC
    /// deadline `client_deadline_after_ms` from now (`None`: no `grpc-timeout`)
    /// and the admitted request's authorization plan (GHSA-xcg4-wj3x-gjj2).
    pub fn compose_native_grpc_dispatch_bounds_for_test(
        client_deadline_after_ms: Option<u64>,
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
    ) -> NativeGrpcDispatchBoundsForTest {
        let client_deadline_at = client_deadline_after_ms.and_then(|millis| {
            tokio::time::Instant::now().checked_add(std::time::Duration::from_millis(millis))
        });
        NativeGrpcDispatchBoundsForTest(crate::proxy::grpc_proxy::GrpcDispatchBounds::compose(
            client_deadline_at,
            auth,
        ))
    }

    /// Await a controlled sender acquisition under the production native gRPC
    /// acquisition bound (GHSA-xcg4-wj3x-gjj2). `Err` is the production
    /// dispatch error, and the acquisition future has then been dropped.
    pub async fn await_native_grpc_acquisition_for_test<F>(
        bounds: &NativeGrpcDispatchBoundsForTest,
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
        acquisition: F,
    ) -> Result<F::Output, crate::proxy::grpc_proxy::GrpcProxyError>
    where
        F: std::future::Future,
    {
        bounds
            .0
            .acquire(auth, async {
                Ok::<_, std::convert::Infallible>(acquisition.await)
            })
            .await
            .map(|result| match result {
                Ok(value) => value,
                Err(never) => match never {},
            })
    }

    /// Result-bearing acquisition through the same production cold-error gate.
    pub async fn await_native_grpc_acquisition_result_for_test<F, T>(
        bounds: &NativeGrpcDispatchBoundsForTest,
        auth: Option<&RequestAuthLifetimePlanForTest>,
        acquisition: F,
    ) -> Result<T, crate::proxy::grpc_proxy::GrpcProxyError>
    where
        F: std::future::Future<Output = Result<T, crate::proxy::grpc_proxy::GrpcProxyError>>,
    {
        bounds.0.acquire(auth, acquisition).await?
    }

    /// The admitted plan used by dispatch and transport guards.
    pub type RequestAuthLifetimePlanForTest = (
        crate::proxy::auth_lifetime::StreamAuthDeadline,
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    );

    /// Compose before first poll and observe the adapter's actual handoff flag.
    pub fn native_grpc_header_wait_with_handoff_for_test<F, T>(
        protocol_at: Option<tokio::time::Instant>,
        auth: Option<&RequestAuthLifetimePlanForTest>,
        handed_to_backend: &std::sync::atomic::AtomicBool,
        wait: F,
    ) -> impl std::future::Future<Output = Result<T, crate::proxy::grpc_proxy::GrpcProxyError>>
    where
        F: std::future::Future<Output = Result<T, crate::proxy::grpc_proxy::GrpcProxyError>>,
    {
        let bound =
            crate::proxy::grpc_proxy::grpc_header_wait_authorization_bound(auth, protocol_at);
        crate::proxy::grpc_proxy::grpc_header_wait_under_authorization(
            bound,
            auth,
            handed_to_backend,
            wait,
        )
    }

    /// Drive the sidecar's result-bearing checkout/readiness combinator.
    pub async fn await_backend_checkout_result_for_test<F, T, E>(
        bound: &ComposedBackendHandoffBoundForTest,
        checkout: F,
    ) -> Result<Result<T, E>, BackendHandoffBoundSourceForTest>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        crate::proxy::await_backend_handoff_result(bound.0, checkout)
            .await
            .map_err(backend_handoff_source_for_test)
    }

    /// A native H3 lifetime failure's termination, wire state, and client flag.
    pub type H3LifetimeErrorForTest = (
        Option<crate::proxy::auth_lifetime::StreamAuthTermination>,
        bool,
        bool,
    );

    /// Native H3 acquisition: termination, wire state, and client-deadline flag.
    pub async fn await_native_h3_checkout_for_test<F, T>(
        client_at: Option<tokio::time::Instant>,
        auth: Option<&RequestAuthLifetimePlanForTest>,
        checkout: F,
    ) -> Result<T, H3LifetimeErrorForTest>
    where
        F: std::future::Future<Output = Result<T, anyhow::Error>>,
    {
        crate::http3::client::await_h3_checkout(
            crate::http3::client::H3Authorization::new(client_at, auth),
            checkout,
        )
        .await
        .map_err(|error| {
            (
                error.authorization_expiry(),
                error.request_on_wire(),
                error.client_deadline_expired(),
            )
        })
    }

    /// Native H3 stream-open/upload/header wait, including the per-poll gate.
    pub async fn await_native_h3_dispatch_for_test<F, T>(
        protocol_at: Option<tokio::time::Instant>,
        auth: Option<&RequestAuthLifetimePlanForTest>,
        handed_to_backend: bool,
        wait: F,
    ) -> Result<T, H3LifetimeErrorForTest>
    where
        F: std::future::Future<Output = Result<T, crate::http3::client::H3PoolError>>,
    {
        crate::http3::client::await_h3_dispatch(
            crate::http3::client::H3Authorization::new(None, auth),
            handed_to_backend,
            protocol_at,
            wait,
        )
        .await
        .map_err(|error| {
            (
                error.authorization_expiry(),
                error.request_on_wire(),
                error.client_deadline_expired(),
            )
        })
    }

    /// How a streamed upload to a native-H3 backend ended under its bounds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NativeH3UploadEndForTest {
        /// Every frame was read and relayed.
        Relayed,
        /// The bound expired while the gateway waited for the client.
        ClientStalled,
        /// The bound expired while a frame was still being relayed.
        BackendTimeout,
        ClientDeadline,
        AuthorizationLifetime,
        Other,
    }

    fn native_h3_upload_end(
        relayed: crate::http3::client::H3PoolResult<()>,
    ) -> NativeH3UploadEndForTest {
        match relayed {
            Ok(()) => NativeH3UploadEndForTest::Relayed,
            Err(error) if error.authorization_expiry().is_some() => {
                NativeH3UploadEndForTest::AuthorizationLifetime
            }
            Err(error) if error.client_deadline_expired() => {
                NativeH3UploadEndForTest::ClientDeadline
            }
            Err(error)
                if error.client_request_fault()
                    == Some(crate::http3::client::H3ClientRequestFault::UploadStalled) =>
            {
                NativeH3UploadEndForTest::ClientStalled
            }
            Err(error) if error.is_read_timeout() => NativeH3UploadEndForTest::BackendTimeout,
            Err(_) => NativeH3UploadEndForTest::Other,
        }
    }

    /// Drive the production bounds of one upload batch while `write` sends it.
    pub async fn await_native_h3_upload_write_for_test<F>(
        client_at: Option<tokio::time::Instant>,
        auth: Option<&RequestAuthLifetimePlanForTest>,
        upload_timeout_ms: u64,
        write_timeout_ms: u64,
        sending: crate::http3::upload_batch::H3SendingBatch<'_>,
        write: F,
    ) -> NativeH3UploadEndForTest
    where
        F: std::future::Future<Output = std::io::Result<()>>,
    {
        native_h3_upload_end(
            crate::http3::client::await_h3_upload_write_under_authorization(
                crate::http3::client::H3Authorization::new(client_at, auth)
                    .bounding_upload(upload_timeout_ms),
                write_timeout_ms,
                sending,
                write,
            )
            .await,
        )
    }

    /// Drive the production bounds of the native-H3 upload relay loops: each
    /// `(client_gap, backend_gap)` frame takes that long to arrive and then
    /// that long to relay. Returns how the upload ended and whether it armed
    /// the upload's one timer.
    pub async fn drive_native_h3_upload_for_test(
        client_at: Option<tokio::time::Instant>,
        auth: Option<&RequestAuthLifetimePlanForTest>,
        upload_timeout_ms: u64,
        write_timeout_ms: u64,
        frames: &[(std::time::Duration, std::time::Duration)],
    ) -> (NativeH3UploadEndForTest, bool) {
        async fn pause(gap: std::time::Duration) {
            if !gap.is_zero() {
                tokio::time::sleep(gap).await;
            }
        }
        let auth = crate::http3::client::H3Authorization::new(client_at, auth)
            .bounding_upload(upload_timeout_ms);
        let bytes = std::sync::atomic::AtomicU64::new(0);
        let mut account = crate::http3::upload_batch::H3UploadAccount::new(&bytes, None);
        let timer: Option<tokio::time::Sleep> = None;
        tokio::pin!(timer);
        let relayed: crate::http3::client::H3PoolResult<()> = async {
            for &(client_gap, backend_gap) in frames {
                crate::http3::client::await_h3_client_upload(
                    auth,
                    timer.as_mut(),
                    pause(client_gap),
                )
                .await?;
                let frame = crate::http3::upload_batch::H3UploadBatch::new(
                    bytes::Bytes::from_static(b"frame"),
                );
                let (_, sending) = account.begin(frame);
                crate::http3::client::await_h3_upload_write_under_authorization(
                    auth,
                    write_timeout_ms,
                    sending,
                    async {
                        pause(backend_gap).await;
                        Ok::<(), std::io::Error>(())
                    },
                )
                .await?;
            }
            Ok(())
        }
        .await;
        let end = native_h3_upload_end(relayed);
        (end, timer.is_some())
    }

    /// Exercise the production native-H3 pool with a captured plan and a
    /// controlled TLS-config checkout, including the explicit-target path.
    /// Supply finalized backend headers, including Host: the pool uses a
    /// path-only URI, just as it does for production dispatch.
    #[allow(clippy::too_many_arguments)]
    pub async fn native_h3_pooled_dispatch_for_test<F>(
        pool: &crate::http3::client::Http3ConnectionPool,
        proxy: &crate::config::types::Proxy,
        url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        auth: &RequestAuthLifetimePlanForTest,
        explicit_target: bool,
        tls_config: F,
    ) -> Result<crate::http3::client::H3StreamingResponse, H3LifetimeErrorForTest>
    where
        F: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let bound = crate::http3::client::H3Authorization::new(None, Some(auth));
        let result = if explicit_target {
            pool.request_with_target_streaming_under_authorization(
                proxy,
                &proxy.backend_host,
                proxy.backend_port,
                proxy.backend_port,
                "POST",
                url,
                headers,
                body,
                bound,
                || tls_config,
            )
            .await
        } else {
            pool.request_streaming_under_authorization(
                proxy,
                "POST",
                url,
                headers,
                body,
                bound,
                || tls_config,
            )
            .await
        };
        result.map_err(|error| {
            (
                error.authorization_expiry(),
                error.request_on_wire(),
                error.client_deadline_expired(),
            )
        })
    }

    /// The native-H3 pool's buffered dispatch, on the proxy's own backend or
    /// an explicit `(host, port, policy_port)` target. No authorization
    /// lifetime bounds it: the pool's shard and admission tests use it, while
    /// production buffers through the authorized streaming entry points
    /// (issue #6022).
    #[allow(clippy::too_many_arguments)]
    pub async fn h3_pool_buffered_request_for_test<F>(
        pool: &crate::http3::client::Http3ConnectionPool,
        proxy: &crate::config::types::Proxy,
        target: Option<(&str, u16, u16)>,
        method: &str,
        url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        tls_config: F,
    ) -> crate::http3::client::H3PoolResult<crate::http3::client::H3BufferedResponse>
    where
        F: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        match target {
            Some((host, port, policy_port)) => {
                pool.request_with_target(
                    proxy,
                    host,
                    port,
                    policy_port,
                    method,
                    url,
                    headers,
                    body,
                    || tls_config,
                )
                .await
            }
            None => {
                pool.request(proxy, method, url, headers, body, || tls_config)
                    .await
            }
        }
    }

    /// The native-H3 pool's authorized streaming dispatch to an explicit
    /// `(host, port, policy_port)` target with no lifetime bound, the
    /// production entry point an unbounded request takes.
    #[allow(clippy::too_many_arguments)]
    pub async fn h3_pool_streaming_request_with_target_for_test<F>(
        pool: &crate::http3::client::Http3ConnectionPool,
        proxy: &crate::config::types::Proxy,
        (host, port, policy_port): (&str, u16, u16),
        method: &str,
        url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: bytes::Bytes,
        tls_config: F,
    ) -> crate::http3::client::H3PoolResult<crate::http3::client::H3StreamingResponse>
    where
        F: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        pool.request_with_target_streaming_under_authorization(
            proxy,
            host,
            port,
            policy_port,
            method,
            url,
            headers,
            body,
            crate::http3::client::H3Authorization::new(None, None),
            || tls_config,
        )
        .await
    }

    /// The native-H3 pool's streaming dispatch of an HTTP/1.1 or HTTP/2
    /// client's `Incoming` upload, on the proxy's own backend or an explicit
    /// `(host, port, policy_port)` target, with no lifetime bound: the
    /// production entry points the H1/H2 frontend takes for a streamed upload
    /// to a native-H3 backend.
    #[allow(clippy::too_many_arguments)]
    pub async fn h3_pool_streaming_incoming_body_request_for_test<F>(
        pool: &crate::http3::client::Http3ConnectionPool,
        proxy: &crate::config::types::Proxy,
        target: Option<(&str, u16, u16)>,
        method: &str,
        url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        body: hyper::body::Incoming,
        max_request_body_size: usize,
        tls_config: F,
    ) -> crate::http3::client::H3PoolResult<crate::http3::client::H3StreamingResponse>
    where
        F: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        let bytes_seen = Arc::new(AtomicU64::new(0));
        let auth = crate::http3::client::H3Authorization::new(None, None);
        match target {
            Some((host, port, policy_port)) => {
                pool.request_with_target_streaming_incoming_body_under_authorization(
                    proxy,
                    host,
                    port,
                    policy_port,
                    method,
                    url,
                    headers,
                    body,
                    false,
                    max_request_body_size,
                    bytes_seen,
                    None,
                    auth,
                    || tls_config,
                )
                .await
            }
            None => {
                pool.request_streaming_incoming_body_under_authorization(
                    proxy,
                    method,
                    url,
                    headers,
                    body,
                    false,
                    max_request_body_size,
                    bytes_seen,
                    None,
                    auth,
                    || tls_config,
                )
                .await
            }
        }
    }

    /// Open the production native-H3 backend's independently driven halves.
    /// The fixture owns protocol/authorization bounds for this unbounded call.
    #[allow(clippy::too_many_arguments)]
    pub async fn h3_pool_open_bidi_with_target_for_test<F>(
        pool: &crate::http3::client::Http3ConnectionPool,
        proxy: &crate::config::types::Proxy,
        (host, port, policy_port): (&str, u16, u16),
        method: &str,
        url: &str,
        headers: &[(http::header::HeaderName, http::header::HeaderValue)],
        tls_config: F,
    ) -> crate::http3::client::H3PoolResult<crate::http3::client::H3BidiBackendStream>
    where
        F: std::future::Future<Output = Result<Arc<rustls::ClientConfig>, anyhow::Error>>,
    {
        pool.open_bidi_backend_stream_with_target(
            proxy,
            host,
            port,
            policy_port,
            method,
            url,
            headers,
            None,
            crate::http3::client::H3Authorization::new(None, None),
            || tls_config,
        )
        .await
    }

    /// The sidecar readiness terminal chosen from the captured connect winner.
    pub fn sidecar_readiness_connect_terminal_for_test() -> (u16, Option<String>, bool) {
        let response = crate::proxy::sidecar_readiness_connect_timeout_response(true, None);
        (
            response.status_code,
            response.headers.get("grpc-status").cloned(),
            response.request_on_wire,
        )
    }

    /// Health classification stays neutral at both authorization boundaries;
    /// dispatch diagnostics retain the explicit request handoff state.
    pub fn authorization_dispatch_provenance_for_test(
        request_on_wire: bool,
    ) -> (bool, bool, Option<crate::retry::ErrorClass>, &'static str) {
        let response =
            crate::proxy::authorization_expired_dispatch_placeholder(None, request_on_wire);
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/".to_string(),
        );
        ctx.record_backend_dispatch_outcome(response.error_class, response.request_on_wire);
        let state = match ctx.backend_dispatch_state() {
            crate::plugins::BackendDispatchState::PreWireFailure => "pre_wire",
            crate::plugins::BackendDispatchState::AmbiguousFailure => "ambiguous",
            _ => "unexpected",
        };
        (
            response.connection_error,
            response.request_on_wire,
            response.error_class,
            state,
        )
    }

    /// Run the production fail-closed native gRPC handoff gate in front of a
    /// fake send adapter (GHSA-xcg4-wj3x-gjj2). `enqueue` stands in for the
    /// first poll of the dispatch send future, where hyper enqueues the
    /// request, and is called only when the gate admits the handoff.
    pub fn native_grpc_handoff_gate_for_test<R>(
        bounds: &NativeGrpcDispatchBoundsForTest,
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
        enqueue: impl FnOnce() -> R,
    ) -> Result<R, crate::proxy::grpc_proxy::GrpcProxyError> {
        bounds.0.admit_handoff(auth)?;
        Ok(enqueue())
    }

    /// Run the production handoff gate that the fully-streamed native gRPC
    /// dispatch runs before it moves its unreplayable frontend upload into the
    /// outbound request (#6022). `Ok` hands the admitted upload back; a
    /// refusal returns it through `held_frontend_upload`.
    pub fn native_grpc_upload_handoff_gate_for_test(
        bounds: &NativeGrpcDispatchBoundsForTest,
        auth: Option<&RequestAuthLifetimePlanForTest>,
        upload: crate::proxy::grpc_proxy::GrpcBody,
        held_frontend_upload: &mut Option<crate::proxy::grpc_proxy::GrpcBody>,
    ) -> Result<crate::proxy::grpc_proxy::GrpcBody, crate::proxy::grpc_proxy::GrpcProxyError> {
        bounds
            .0
            .admit_upload_handoff(auth, upload, held_frontend_upload)
    }

    /// Await a controlled native gRPC response-header wait under the
    /// production authorization bound (GHSA-xcg4-wj3x-gjj2).
    /// `phase_bound_after_ms` is the wait's own client/operator bound,
    /// relative to now; `wait` models that protocol shape itself.
    pub async fn await_native_grpc_header_wait_for_test<F, T>(
        phase_bound_after_ms: Option<u64>,
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
        wait: F,
    ) -> Result<T, crate::proxy::grpc_proxy::GrpcProxyError>
    where
        F: std::future::Future<Output = Result<T, crate::proxy::grpc_proxy::GrpcProxyError>>,
    {
        let phase_at = phase_bound_after_ms.and_then(|millis| {
            tokio::time::Instant::now().checked_add(std::time::Duration::from_millis(millis))
        });
        let bound = crate::proxy::grpc_proxy::grpc_header_wait_authorization_bound(auth, phase_at);
        let handed_to_backend = std::sync::atomic::AtomicBool::new(true);
        crate::proxy::grpc_proxy::grpc_header_wait_under_authorization(
            bound,
            auth,
            &handed_to_backend,
            wait,
        )
        .await
    }

    /// Attribute an ALREADY-COMPOSED dispatch-phase bound whose winning source
    /// is the admitted stream's authorization lifetime (issue #3815). This is
    /// the shape the typed composers (`authorization_bounded_header_deadline`,
    /// `direct_h2_upload_join_bound`) hand to the shared helper.
    pub fn dispatch_phase_authorization_expiry_for_test(
        auth: Option<&(
            crate::proxy::auth_lifetime::StreamAuthDeadline,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
            crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        )>,
    ) -> Option<crate::proxy::auth_lifetime::StreamAuthTermination> {
        let bound = match auth {
            Some((plan, _, _)) => crate::proxy::DispatchPhaseBound::authorization(plan.at),
            None => crate::proxy::compose_dispatch_phase_auth_bound(None, None),
        };
        crate::proxy::dispatch_phase_authorization_expiry(bound, auth)
    }

    /// A fixed authorization-lifetime plan for a dispatch-phase test. The class
    /// and family are incidental to the composition being proven.
    fn header_wait_authorization_plan_for_test(
        at: tokio::time::Instant,
    ) -> (
        crate::proxy::auth_lifetime::StreamAuthDeadline,
        crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
    ) {
        use crate::proxy::auth_lifetime::{
            StreamAuthDeadline, StreamAuthProtocolFamily, StreamAuthTermination,
            StreamAuthTerminationLatch,
        };
        (
            StreamAuthDeadline {
                at,
                termination: StreamAuthTermination::CredentialExpired,
            },
            StreamAuthProtocolFamily::Http,
            StreamAuthTerminationLatch::default(),
        )
    }

    /// What one poll of the transport side of an upload pump observed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ProbeTransportPoll {
        Pending,
        Data(usize),
        Ended,
        Errored(String),
    }

    /// Terminal state of a probed upload pump.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProbePumpOutcome {
        Completed,
        SourceError,
        Cancelled,
        AuthorizationExpired,
        ConsumerGone,
        WriteTimeout,
        /// The join point resolved without an outcome (task aborted).
        Aborted,
    }

    /// A client request body that yields only what the test feeds it and stays
    /// `Pending` otherwise, recording the instant the gateway drops it.
    pub struct ProbeClientBody {
        receiver: tokio::sync::mpsc::UnboundedReceiver<bytes::Bytes>,
        released: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for ProbeClientBody {
        fn drop(&mut self) {
            self.released
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    impl http_body::Body for ProbeClientBody {
        type Data = bytes::Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, Self::Error>>> {
            match self.receiver.poll_recv(cx) {
                std::task::Poll::Ready(Some(data)) => {
                    std::task::Poll::Ready(Some(Ok(http_body::Frame::data(data))))
                }
                // The feed channel stays open until the probe ends the client
                // body or is itself gone.
                std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }

        /// At its end once the probe closed the feed and nothing fed is left,
        /// like an H2 `Incoming` whose END_STREAM rode its last DATA frame.
        fn is_end_stream(&self) -> bool {
            self.receiver.is_closed() && self.receiver.is_empty()
        }
    }

    /// One gateway-owned upload pump under test, with its transport side held
    /// and DELIBERATELY NOT POLLED — the shape of a hyper HTTP/2 pipe parked on
    /// backend send capacity, which is exactly the state a body-adapter-only
    /// bound cannot escape (issue #3815).
    pub struct UploadPumpProbe {
        feed: Option<tokio::sync::mpsc::UnboundedSender<bytes::Bytes>>,
        source: Option<crate::proxy::upload_pump::UploadPumpSource>,
        join: Option<crate::proxy::upload_pump::UploadPumpJoin>,
        released: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl UploadPumpProbe {
        /// Start a pump over a stalled client body under `plan`.
        pub fn start(
            plan: &(
                crate::proxy::auth_lifetime::StreamAuthDeadline,
                crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
                crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
            ),
        ) -> Self {
            let (feed, receiver) = tokio::sync::mpsc::unbounded_channel();
            let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let body = ProbeClientBody {
                receiver,
                released: std::sync::Arc::clone(&released),
            };
            let (source, join) =
                crate::proxy::upload_pump::spawn_upload_pump(body, Some(plan), 0, false);
            Self {
                feed: Some(feed),
                source: Some(source),
                join: Some(join),
                released,
            }
        }

        /// Start a pump over a stalled client body with NO authorization
        /// plan, only `backend_write_timeout_ms`: the shape that is driven
        /// inline by the dispatcher's header race (issue #5505).
        pub fn start_watermark_only(write_timeout_ms: u64) -> Self {
            let (feed, receiver) = tokio::sync::mpsc::unbounded_channel();
            let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let body = ProbeClientBody {
                receiver,
                released: std::sync::Arc::clone(&released),
            };
            let (source, join) =
                crate::proxy::upload_pump::spawn_upload_pump(body, None, write_timeout_ms, false);
            Self {
                feed: Some(feed),
                source: Some(source),
                join: Some(join),
                released,
            }
        }

        /// Whether the pump has dropped the inbound client body.
        pub fn client_body_released(&self) -> bool {
            self.released.load(std::sync::atomic::Ordering::Acquire)
        }

        /// Which task drives the pump (issue #5505): `Some(true)` on one of
        /// its own, `Some(false)` inline on the dispatcher's, `None` once it
        /// has finished or was never installed.
        pub fn pump_runs_on_its_own_task(&self) -> Option<bool> {
            self.join.as_ref().and_then(|join| join.runs_on_own_task())
        }

        /// Hand the client body one DATA frame.
        pub fn feed(&self, data: &'static str) -> bool {
            self.feed.as_ref().is_some_and(|feed| {
                feed.send(bytes::Bytes::from_static(data.as_bytes()))
                    .is_ok()
            })
        }

        /// End the client body: the feed closes and the body reports end of
        /// stream once everything fed so far has been taken.
        pub fn end_client_body(&mut self) {
            self.feed = None;
        }

        /// The bounded bridge's in-flight frame budget.
        pub fn channel_capacity() -> usize {
            crate::proxy::upload_pump::upload_pump_channel_capacity()
        }

        /// Poll the transport side exactly once with a no-op waker, after one
        /// poll of the dispatcher's header race (a no-op for a pump that has
        /// a task of its own).
        pub fn poll_transport_once(&mut self) -> ProbeTransportPoll {
            poll_upload_pump_race_once(self.join.as_mut());
            let Some(source) = self.source.as_mut() else {
                return ProbeTransportPoll::Ended;
            };
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match source.poll_frame(&mut cx) {
                std::task::Poll::Pending => ProbeTransportPoll::Pending,
                std::task::Poll::Ready(None) => ProbeTransportPoll::Ended,
                std::task::Poll::Ready(Some(Ok(frame))) => {
                    ProbeTransportPoll::Data(frame.data_ref().map_or(0, bytes::Bytes::len))
                }
                std::task::Poll::Ready(Some(Err(e))) => ProbeTransportPoll::Errored(e.to_string()),
            }
        }

        /// Observe the write watermark for `observation` while the dispatcher's
        /// header race is live. `true` means it stayed dormant.
        pub async fn write_watermark_stays_dormant(&mut self, observation: Duration) -> bool {
            let Some(join) = self.join.as_mut() else {
                return true;
            };
            tokio::select! {
                biased;
                () = tokio::time::sleep(observation) => true,
                () = join.backend_write_watermark_expired() => false,
            }
        }

        /// Race the dispatcher's response-header wait against the relay's
        /// backend write watermark, exactly as `proxy_to_backend` does.
        ///
        /// The mirror of [`BufferedUploadPumpProbe::write_watermark_wins_header_wait`]
        /// for a STREAMING client body: `true` means the watermark won, which
        /// is what makes the request end as 504 / `ReadWriteTimeout` at
        /// `backend_write_timeout_ms` rather than running on to
        /// `backend_read_timeout_ms`.
        pub async fn write_watermark_wins_header_wait(&mut self, header_wait: Duration) -> bool {
            let Some(join) = self.join.as_mut() else {
                return false;
            };
            tokio::select! {
                biased;
                () = tokio::time::sleep(header_wait) => false,
                () = join.backend_write_watermark_expired() => true,
            }
        }

        /// Wait for the pump to finish on its own — no cancellation — which is
        /// what an authorization expiry must produce even though the transport
        /// side is never polled.
        pub async fn join(&mut self) -> ProbePumpOutcome {
            map_probe_outcome(match self.join.take() {
                Some(join) => join.join().await,
                None => None,
            })
        }

        /// Cancel the pump and wait for it to finish.
        pub async fn cancel_and_join(&mut self) -> ProbePumpOutcome {
            map_probe_outcome(match self.join.take() {
                Some(join) => join.cancel_and_join().await,
                None => None,
            })
        }

        /// Drop the transport side, modelling hyper releasing the request body.
        pub fn drop_transport(&mut self) {
            self.source = None;
        }

        /// The transport side's `is_end_stream()`: what an HTTP/2 transport
        /// reads to set END_STREAM on the DATA frame it just took.
        pub fn transport_is_end_stream(&self) -> bool {
            self.source
                .as_ref()
                .is_some_and(crate::proxy::upload_pump::UploadPumpSource::is_end_stream)
        }
    }

    /// One observation of the post-EOS backend send-queue drain rule
    /// (issue #4411), as [`crate::proxy::backend_send_queue`] classifies it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SendQueueProbeVerdict {
        /// The peer's kernel accepted everything; `backend_read_timeout_ms`
        /// governs from here.
        Drained,
        /// Strictly decreasing, or the watermark has not elapsed yet.
        Progressing,
        /// Non-zero and not strictly decreasing for the whole watermark.
        Stalled,
    }

    /// The progress rule behind the post-EOS `backend_write_timeout_ms` drain
    /// bound, driven directly so the "oscillating depth is a stall" invariant
    /// can be proven without a socket or a clock (issue #4411).
    pub struct SendQueueProgressProbe {
        inner: crate::proxy::backend_send_queue::SendQueueProgress,
    }

    impl SendQueueProgressProbe {
        pub fn new(now_ms: u64, write_timeout_ms: u64) -> Self {
            Self {
                inner: crate::proxy::backend_send_queue::SendQueueProgress::new(
                    now_ms,
                    write_timeout_ms,
                ),
            }
        }

        pub fn observe(&mut self, depth: u64, now_ms: u64) -> SendQueueProbeVerdict {
            use crate::proxy::backend_send_queue::SendQueueVerdict;
            match self.inner.observe(depth, now_ms) {
                SendQueueVerdict::Drained => SendQueueProbeVerdict::Drained,
                SendQueueVerdict::Progressing => SendQueueProbeVerdict::Progressing,
                SendQueueVerdict::Stalled => SendQueueProbeVerdict::Stalled,
            }
        }
    }

    /// Sampling cadence the drain watch uses: `min(100ms, write_timeout / 4)`.
    pub fn send_queue_sample_interval_ms(write_timeout_ms: u64) -> u64 {
        crate::proxy::backend_send_queue::sample_interval(write_timeout_ms).as_millis() as u64
    }

    /// Whether this build target can answer a send-queue query at all.
    pub fn send_queue_probe_supported() -> bool {
        crate::socket_opts::send_queue_probe_supported()
    }

    /// Debug-build counters for every link of the bundled HTTP client's
    /// socket handoff and the upload pump's post-EOS drain judgment (issue
    /// #4411), so an acceptance test that misses the drain bound can report
    /// which link never happened. Empty in release builds.
    pub fn post_eos_drain_diagnostics() -> Vec<(&'static str, u64)> {
        crate::proxy::backend_send_queue::diagnostics::snapshot()
    }

    /// Send-queue depth of a raw descriptor, through the same handle the
    /// bundled HTTP client's dispatch path builds from vendored reqwest patch
    /// 004's `established` callback (issue #4411).
    #[cfg(unix)]
    pub fn raw_fd_send_queue_bytes(fd: std::os::fd::RawFd) -> Option<u64> {
        crate::proxy::backend_send_queue::BackendSocketHandle::duplicate_from_raw_fd(fd)?
            .send_queue_bytes()
    }

    /// The direct HTTP/1.1 pool's observed transport IO and the send-queue
    /// handle it publishes (issue #5963).
    pub fn observed_tcp_stream_for_test(
        stream: tokio::net::TcpStream,
    ) -> (
        crate::proxy::backend_send_queue::ObservedTcpStream,
        Option<std::sync::Arc<crate::proxy::backend_send_queue::BackendSocketHandle>>,
    ) {
        crate::proxy::backend_send_queue::ObservedTcpStream::new(stream)
    }

    /// Watch a live socket's send queue exactly as the upload pump does after a
    /// clean EOS. `true` means the drain stalled for the whole watermark.
    pub async fn await_backend_send_queue_stall(
        stream: &tokio::net::TcpStream,
        write_timeout_ms: u64,
    ) -> Option<bool> {
        let handle = crate::proxy::backend_send_queue::BackendSocketHandle::duplicate_from(stream)?;
        Some(
            crate::proxy::backend_send_queue::await_send_queue_stall(&handle, write_timeout_ms)
                .await,
        )
    }

    /// One poll of the dispatcher's header race, with a no-op waker.
    ///
    /// A watermark-only pump is driven INLINE by `backend_write_watermark_expired`
    /// — the arm every dispatcher races against its response-header wait —
    /// rather than by a task of its own (issue #5505). The probes below model
    /// a transport polling the body while that race is live, so each
    /// transport poll is preceded by one poll of the race. Anything the pump
    /// does here it would have done on the dispatcher's task; a real-waker
    /// poll (`write_watermark_wins_header_wait`, `join`) re-registers every
    /// waker on its own.
    fn poll_upload_pump_race_once(join: Option<&mut crate::proxy::upload_pump::UploadPumpJoin>) {
        let Some(join) = join else {
            return;
        };
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let race = join.backend_write_watermark_expired();
        let mut race = std::pin::pin!(race);
        // `Ready` means the watermark fired; the join point remembers that
        // and reports it on the next real poll, so the result is not needed.
        let _ = std::future::Future::poll(race.as_mut(), &mut cx);
    }

    /// One gateway-owned BUFFERED upload pump under test (issue #4055).
    ///
    /// The buffered reqwest dispatch has no body adapter to hang a deadline
    /// on, so `backend_write_timeout_ms` is enforceable only if the collected
    /// buffer is handed to a pump. As with [`UploadPumpProbe`], the transport
    /// side is held and DELIBERATELY NOT DRAINED — the shape of a reqwest
    /// connection task parked on socket writability against a backend that
    /// accepts and never reads.
    ///
    /// This pump carries no authorization plan, so it is driven inline by the
    /// dispatcher's race (issue #5505); [`Self::poll_transport_once`] polls
    /// that race once before each transport poll.
    pub struct BufferedUploadPumpProbe {
        body: Option<crate::proxy::upload_pump::PumpedUploadBody>,
        join: Option<crate::proxy::upload_pump::UploadPumpJoin>,
    }

    impl BufferedUploadPumpProbe {
        /// Start a buffered pump over `len` bytes under `write_timeout_ms`.
        ///
        /// `None` means the dispatcher keeps the reusable `Bytes` path — the
        /// `0` opt-out, or an empty upload — and installs no task, channel, or
        /// timer at all.
        pub fn start(len: usize, write_timeout_ms: u64) -> Option<Self> {
            let body = bytes::Bytes::from(vec![b'x'; len]);
            crate::proxy::upload_pump::spawn_buffered_upload_pump(body, write_timeout_ms)
                .ok()
                .map(|(body, join)| Self {
                    body: Some(body),
                    join: Some(join),
                })
        }

        /// The bounded frame size the buffered source is sliced into.
        pub fn frame_size() -> usize {
            crate::proxy::upload_pump::buffered_upload_frame_bytes()
        }

        /// What hyper would derive `Content-Length` from.
        pub fn declared_content_length(&self) -> Option<u64> {
            self.body
                .as_ref()
                .and_then(|body| http_body::Body::size_hint(body).exact())
        }

        /// Which task drives the pump (issue #5505): `Some(true)` on one of
        /// its own, `Some(false)` inline on the dispatcher's, `None` once it
        /// has finished or was never installed.
        pub fn pump_runs_on_its_own_task(&self) -> Option<bool> {
            self.join.as_ref().and_then(|join| join.runs_on_own_task())
        }

        /// Run the PRODUCTION header race with a dispatch future that is
        /// already resolved — a backend that answered before consuming the
        /// upload — and report whether the race handed the still-live pump to
        /// a task of its own on the way out (issue #5505).
        pub async fn header_arrives_while_still_uploading(&mut self) -> Option<bool> {
            let raced = crate::proxy::await_upload_write_watermark_first(
                std::future::ready(()),
                self.join.as_mut(),
            )
            .await;
            assert!(
                raced.is_ok(),
                "a resolved dispatch future must win the race"
            );
            self.pump_runs_on_its_own_task()
        }

        /// Drop the join point with cancel-on-drop armed, the way a
        /// handler-scoped dispatcher's early return releases its upload.
        pub fn drop_join_cancelling(&mut self) {
            if let Some(join) = self.join.take() {
                drop(join.cancel_on_drop());
            }
        }

        /// Poll the transport side exactly once with a no-op waker, after one
        /// poll of the dispatcher's live header race.
        pub fn poll_transport_once(&mut self) -> ProbeTransportPoll {
            poll_upload_pump_race_once(self.join.as_mut());
            self.poll_transport_only()
        }

        /// Whether the transport body is at its end of stream — what an
        /// HTTP/2 transport consults to flag `END_STREAM` on the DATA frame it
        /// has just taken instead of sending an empty one after it.
        pub fn transport_sees_end_stream(&self) -> bool {
            self.body
                .as_ref()
                .is_some_and(http_body::Body::is_end_stream)
        }

        /// Poll the transport side exactly once with a no-op waker and WITHOUT
        /// polling the dispatcher's race first: what hyper does when it takes
        /// frames inside the same poll that produces the response head
        /// (issue #5505).
        pub fn poll_transport_only(&mut self) -> ProbeTransportPoll {
            let Some(body) = self.body.as_mut() else {
                return ProbeTransportPoll::Ended;
            };
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match http_body::Body::poll_frame(std::pin::Pin::new(body), &mut cx) {
                std::task::Poll::Pending => ProbeTransportPoll::Pending,
                std::task::Poll::Ready(None) => ProbeTransportPoll::Ended,
                std::task::Poll::Ready(Some(Ok(frame))) => {
                    ProbeTransportPoll::Data(frame.data_ref().map_or(0, bytes::Bytes::len))
                }
                std::task::Poll::Ready(Some(Err(e))) => ProbeTransportPoll::Errored(e.to_string()),
            }
        }

        /// Race the dispatcher's response-header wait against the pump's
        /// backend write watermark, exactly as `proxy_to_backend` does.
        ///
        /// `true` means the watermark won, which is what makes the request end
        /// as 504 / `ReadWriteTimeout` at `backend_write_timeout_ms` instead of
        /// running on to `backend_read_timeout_ms`.
        pub async fn write_watermark_wins_header_wait(&mut self, header_wait: Duration) -> bool {
            let Some(join) = self.join.as_mut() else {
                return false;
            };
            tokio::select! {
                biased;
                () = tokio::time::sleep(header_wait) => false,
                () = join.backend_write_watermark_expired() => true,
            }
        }

        /// Observe the watermark WITHOUT the transport ever polling the body.
        ///
        /// This is the connect phase: reqwest has not resolved DNS, opened a
        /// socket, or written the request head, so it has not polled this body
        /// once. `true` means the watermark correctly stayed dormant for the
        /// whole window; `false` proves connection acquisition was charged to a
        /// per-direction write policy (issue #4074).
        pub async fn write_watermark_stays_dormant(&mut self, observation: Duration) -> bool {
            let Some(join) = self.join.as_mut() else {
                return true;
            };
            tokio::select! {
                biased;
                () = tokio::time::sleep(observation) => true,
                () = join.backend_write_watermark_expired() => false,
            }
        }

        /// Wait for the pump to finish on its own — no cancellation.
        pub async fn join(&mut self) -> ProbePumpOutcome {
            map_probe_outcome(match self.join.take() {
                Some(join) => join.join().await,
                None => None,
            })
        }

        /// Drop the transport side, modelling reqwest releasing the body.
        pub fn drop_transport(&mut self) {
            self.body = None;
        }
    }

    /// Drive [`crate::proxy::send_buffered_upload_with_protocol_nack_replay`]
    /// against a scripted attempt sequence (issue #4074).
    ///
    /// Uses the PRODUCTION replay loop, the production buffered-pump installer,
    /// and the production `BufferedUploadReplay` capture, so a pass proves the
    /// shipped contract rather than a re-implementation of it. No socket is
    /// opened: the attempt closure discards the builder it is handed and
    /// returns a canned verdict, and `nacking_attempts` is how many leading
    /// attempts report an HTTP/2 protocol NACK.
    ///
    /// Returns the TOTAL number of attempts the loop made.
    pub async fn buffered_upload_protocol_nack_replay_attempts_for_test(
        nacking_attempts: usize,
        write_timeout_ms: u64,
    ) -> usize {
        let client = reqwest::Client::new();
        // Never dialled — the attempt closure below drops the builder.
        let builder = client.post("http://127.0.0.1:9/upload-replay-probe");
        let body = bytes::Bytes::from(vec![b'x'; 256 * 1024]);
        let (upload_body, mut pump) =
            crate::proxy::install_buffered_upload_write_watermark(body.clone(), write_timeout_ms);
        let replay = if pump.is_some() {
            crate::proxy::BufferedUploadReplay::capture(&builder, &body, write_timeout_ms)
        } else {
            None
        };
        let attempts = std::cell::Cell::new(0usize);
        let _ = crate::proxy::send_buffered_upload_with_protocol_nack_replay(
            builder.body(upload_body),
            replay,
            &mut pump,
            |builder| {
                drop(builder);
                attempts.set(attempts.get() + 1);
                std::future::ready(attempts.get())
            },
            |attempt: &usize| *attempt <= nacking_attempts,
        )
        .await;
        if let Some(pump) = pump.take() {
            pump.cancel_and_join().await;
        }
        attempts.get()
    }

    /// The replay budget the buffered-upload dispatch reproduces from reqwest's
    /// own default policy (issue #4074).
    pub fn buffered_upload_protocol_nack_replays() -> usize {
        crate::proxy::BUFFERED_UPLOAD_PROTOCOL_NACK_REPLAYS as usize
    }

    /// One transport-side frame observed from a probed REPLAYABLE upload.
    ///
    /// Separate from [`ProbeTransportPoll`] because the replayable bodies are
    /// the only pumped source that can carry a validated terminal TRAILERS
    /// frame, and preserving it — after the last DATA slice — is part of the
    /// contract.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ProbeReplayFrame {
        Pending,
        Data(usize),
        Trailers(Vec<(String, String)>),
        Ended,
        Errored(String),
    }

    /// One gateway-owned REPLAYABLE upload pump under test (issue #4055).
    ///
    /// The buffered/body-policy/retry-replay bodies dispatched by the
    /// specialized HBONE, sidecar-mTLS, and Unix HTTP transports have no body
    /// adapter to hang a deadline on, and their transports park OUTSIDE a body
    /// poll (H2 send capacity, H1 socket writability) exactly when a backend
    /// accepts and stops reading. As with [`BufferedUploadPumpProbe`], the
    /// transport side is held and DELIBERATELY NOT DRAINED.
    pub struct ReplayableUploadPumpProbe {
        body: Option<crate::proxy::body::ReplayableRequestBody>,
        join: Option<crate::proxy::upload_pump::UploadPumpJoin>,
    }

    impl ReplayableUploadPumpProbe {
        /// Build the replayable body exactly as the specialized dispatches do.
        ///
        /// `trailers` is the gRPC-Web plugin's validated staging shape.
        pub fn start(len: usize, trailers: &[(&str, &str)], write_timeout_ms: u64) -> Self {
            let data = bytes::Bytes::from(vec![b'x'; len]);
            let trailers = if trailers.is_empty() {
                None
            } else {
                let mut map = http::HeaderMap::new();
                for (name, value) in trailers {
                    let name = http::header::HeaderName::from_bytes(name.as_bytes())
                        .expect("test trailer name is a valid header name");
                    let value = crate::util::http_headers::header_value_from_text(value)
                        .expect("test trailer value is a valid header value");
                    map.append(name, value);
                }
                Some(map)
            };
            let (body, join) = crate::proxy::body::ReplayableRequestBody::with_gateway_upload_pump(
                data,
                trailers,
                write_timeout_ms,
            );
            Self {
                body: Some(body),
                join,
            }
        }

        /// Whether a pump was installed at all.
        ///
        /// `false` is the allocation-, task-, and timer-free direct path: the
        /// `backend_write_timeout_ms == 0` operator opt-out, or an upload with
        /// neither DATA nor trailers to write.
        pub fn pumped(&self) -> bool {
            self.join.is_some()
        }

        /// The bounded frame size the buffered source is sliced into.
        pub fn frame_size() -> usize {
            crate::proxy::upload_pump::buffered_upload_frame_bytes()
        }

        /// What hyper would derive `Content-Length` from.
        pub fn declared_content_length(&self) -> Option<u64> {
            self.body
                .as_ref()
                .and_then(|body| http_body::Body::size_hint(body).exact())
        }

        /// Whether the transport would frame this request as end-of-stream at
        /// headers.
        pub fn is_end_stream(&self) -> bool {
            match self.body.as_ref() {
                Some(body) => http_body::Body::is_end_stream(body),
                None => true,
            }
        }

        /// Poll the transport side exactly once with a no-op waker, after one
        /// poll of the dispatcher's live header race.
        pub fn poll_transport_once(&mut self) -> ProbeReplayFrame {
            poll_upload_pump_race_once(self.join.as_mut());
            let Some(body) = self.body.as_mut() else {
                return ProbeReplayFrame::Ended;
            };
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match http_body::Body::poll_frame(std::pin::Pin::new(body), &mut cx) {
                std::task::Poll::Pending => ProbeReplayFrame::Pending,
                std::task::Poll::Ready(None) => ProbeReplayFrame::Ended,
                std::task::Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => ProbeReplayFrame::Data(data.len()),
                    Err(frame) => match frame.into_trailers() {
                        Ok(trailers) => ProbeReplayFrame::Trailers(
                            trailers
                                .iter()
                                .map(|(name, value)| {
                                    (
                                        name.as_str().to_string(),
                                        String::from_utf8_lossy(value.as_bytes()).into_owned(),
                                    )
                                })
                                .collect(),
                        ),
                        Err(_) => ProbeReplayFrame::Ended,
                    },
                },
                std::task::Poll::Ready(Some(Err(e))) => ProbeReplayFrame::Errored(e.to_string()),
            }
        }

        /// Drain the transport side until it blocks, ends, or errors, yielding
        /// to the runtime between polls as a connection task would.
        ///
        /// Returns every frame observed, in order.
        pub async fn drain_transport(&mut self, max_polls: usize) -> Vec<ProbeReplayFrame> {
            let mut frames = Vec::new();
            for _ in 0..max_polls {
                match self.poll_transport_once() {
                    ProbeReplayFrame::Pending => tokio::task::yield_now().await,
                    ProbeReplayFrame::Ended => {
                        frames.push(ProbeReplayFrame::Ended);
                        break;
                    }
                    frame => {
                        let errored = matches!(frame, ProbeReplayFrame::Errored(_));
                        frames.push(frame);
                        if errored {
                            break;
                        }
                    }
                }
            }
            frames
        }

        /// Observe the watermark WITHOUT the transport ever polling the body.
        ///
        /// The pooled HBONE / mesh-mTLS / Unix dispatchers build this body
        /// BEFORE they check out a sender, so this window is connection
        /// acquisition. `true` means the watermark correctly stayed dormant
        /// (issue #4074).
        pub async fn write_watermark_stays_dormant(&mut self, observation: Duration) -> bool {
            let Some(join) = self.join.as_mut() else {
                return true;
            };
            tokio::select! {
                biased;
                () = tokio::time::sleep(observation) => true,
                () = join.backend_write_watermark_expired() => false,
            }
        }

        /// Race the dispatcher's response-header wait against the pump's
        /// backend write watermark, exactly as the specialized dispatches do.
        ///
        /// `true` means the watermark won, which is what makes the request end
        /// as 504 / `ReadWriteTimeout` at `backend_write_timeout_ms` instead of
        /// running on to `backend_read_timeout_ms`.
        pub async fn write_watermark_wins_header_wait(&mut self, header_wait: Duration) -> bool {
            let Some(join) = self.join.as_mut() else {
                return false;
            };
            tokio::select! {
                biased;
                () = tokio::time::sleep(header_wait) => false,
                () = join.backend_write_watermark_expired() => true,
            }
        }

        /// Wait for the pump to finish on its own — no cancellation.
        pub async fn join(&mut self) -> ProbePumpOutcome {
            map_probe_outcome(match self.join.take() {
                Some(join) => join.join().await,
                None => None,
            })
        }

        /// Cancel the pump and wait for it to finish.
        pub async fn cancel_and_join(&mut self) -> ProbePumpOutcome {
            map_probe_outcome(match self.join.take() {
                Some(join) => join.cancel_and_join().await,
                None => None,
            })
        }

        /// Drop the transport side, modelling hyper releasing the request body.
        pub fn drop_transport(&mut self) {
            self.body = None;
        }
    }

    /// One BUFFERED native-gRPC request body under test (issue #4055).
    ///
    /// `proxy_grpc_request_core` used to hand hyper one potentially
    /// multi-megabyte DATA frame (plus, for gRPC-Web, one terminal TRAILERS
    /// frame) and race only the response/read deadlines, so an HTTP/2 backend
    /// that accepted the stream and stopped reading parked hyper's pipe in
    /// `poll_capacity` and bypassed `backend_write_timeout_ms` entirely. This
    /// probe drives the SHIPPED body selection, and — as with the other pump
    /// probes — the transport side is held and DELIBERATELY NOT DRAINED.
    pub struct GrpcBufferedUploadPumpProbe {
        body: Option<crate::proxy::grpc_proxy::GrpcBody>,
        join: Option<crate::proxy::upload_pump::UploadPumpJoin>,
    }

    impl GrpcBufferedUploadPumpProbe {
        /// Build the buffered gRPC request body exactly as
        /// `proxy_grpc_request_core` does.
        ///
        /// `trailers` is the gRPC-Web plugin's validated staging shape.
        pub fn start(len: usize, trailers: &[(&str, &str)], write_timeout_ms: u64) -> Self {
            let data = bytes::Bytes::from(vec![b'x'; len]);
            let trailers = if trailers.is_empty() {
                None
            } else {
                let mut map = http::HeaderMap::new();
                for (name, value) in trailers {
                    let name = http::header::HeaderName::from_bytes(name.as_bytes())
                        .expect("test trailer name is a valid header name");
                    let value = crate::util::http_headers::header_value_from_text(value)
                        .expect("test trailer value is a valid header value");
                    map.append(name, value);
                }
                Some(map)
            };
            let (body, join) =
                crate::proxy::grpc_proxy::buffered_grpc_request_body_with_write_watermark(
                    data,
                    trailers,
                    write_timeout_ms,
                );
            Self {
                body: Some(body),
                join,
            }
        }

        /// Whether a pump was installed at all.
        ///
        /// `false` is the allocation-, task-, and timer-free direct path: the
        /// `backend_write_timeout_ms == 0` operator opt-out, or an upload with
        /// neither DATA nor trailers to write.
        pub fn pumped(&self) -> bool {
            self.join.is_some()
        }

        /// The bounded frame size the buffered source is sliced into.
        pub fn frame_size() -> usize {
            crate::proxy::upload_pump::buffered_upload_frame_bytes()
        }

        /// What hyper would derive `Content-Length` from.
        pub fn declared_content_length(&self) -> Option<u64> {
            self.body
                .as_ref()
                .and_then(|body| http_body::Body::size_hint(body).exact())
        }

        /// Whether hyper would frame this request as end-of-stream at headers.
        pub fn is_end_stream(&self) -> bool {
            match self.body.as_ref() {
                Some(body) => http_body::Body::is_end_stream(body),
                None => true,
            }
        }

        /// Poll the transport side exactly once with a no-op waker, after one
        /// poll of the dispatcher's live header race.
        pub fn poll_transport_once(&mut self) -> ProbeReplayFrame {
            poll_upload_pump_race_once(self.join.as_mut());
            let Some(body) = self.body.as_mut() else {
                return ProbeReplayFrame::Ended;
            };
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match http_body::Body::poll_frame(std::pin::Pin::new(body), &mut cx) {
                std::task::Poll::Pending => ProbeReplayFrame::Pending,
                std::task::Poll::Ready(None) => ProbeReplayFrame::Ended,
                std::task::Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => ProbeReplayFrame::Data(data.len()),
                    Err(frame) => match frame.into_trailers() {
                        Ok(trailers) => ProbeReplayFrame::Trailers(
                            trailers
                                .iter()
                                .map(|(name, value)| {
                                    (
                                        name.as_str().to_string(),
                                        String::from_utf8_lossy(value.as_bytes()).into_owned(),
                                    )
                                })
                                .collect(),
                        ),
                        Err(_) => ProbeReplayFrame::Ended,
                    },
                },
                std::task::Poll::Ready(Some(Err(e))) => ProbeReplayFrame::Errored(e.to_string()),
            }
        }

        /// Drain the transport side until it blocks, ends, or errors, yielding
        /// to the runtime between polls as a connection task would.
        pub async fn drain_transport(&mut self, max_polls: usize) -> Vec<ProbeReplayFrame> {
            let mut frames = Vec::new();
            for _ in 0..max_polls {
                match self.poll_transport_once() {
                    ProbeReplayFrame::Pending => tokio::task::yield_now().await,
                    ProbeReplayFrame::Ended => {
                        frames.push(ProbeReplayFrame::Ended);
                        break;
                    }
                    frame => {
                        let errored = matches!(frame, ProbeReplayFrame::Errored(_));
                        frames.push(frame);
                        if errored {
                            break;
                        }
                    }
                }
            }
            frames
        }

        /// Race the dispatcher's response-header wait against the pump's
        /// backend write watermark, exactly as `proxy_grpc_request_core` does.
        ///
        /// `true` means the watermark won, which is what makes the RPC end as a
        /// `ReadWriteTimeout`-classified backend timeout at
        /// `backend_write_timeout_ms` instead of running on to the client
        /// deadline or `backend_read_timeout_ms`.
        pub async fn write_watermark_wins_header_wait(&mut self, header_wait: Duration) -> bool {
            let Some(join) = self.join.as_mut() else {
                return false;
            };
            join.arm_write_watermark();
            tokio::select! {
                biased;
                () = tokio::time::sleep(header_wait) => false,
                () = join.backend_write_watermark_expired() => true,
            }
        }

        /// Observe a deferred native-gRPC write watermark without arming it.
        ///
        /// `true` means the observation window elapsed while the watermark
        /// correctly stayed dormant during the simulated pool-acquisition
        /// phase. A fired watermark returns `false` and proves connection time
        /// was incorrectly counted as backend-body write inactivity.
        pub async fn write_watermark_stays_dormant(&mut self, observation: Duration) -> bool {
            let Some(join) = self.join.as_mut() else {
                return true;
            };
            tokio::select! {
                biased;
                () = tokio::time::sleep(observation) => true,
                () = join.backend_write_watermark_expired() => false,
            }
        }

        /// Wait for the pump to finish on its own — no cancellation.
        pub async fn join(&mut self) -> ProbePumpOutcome {
            map_probe_outcome(match self.join.take() {
                Some(join) => join.join().await,
                None => None,
            })
        }

        /// Cancel the pump and wait for it to finish, as the dispatcher does
        /// once the write watermark wins the header wait.
        pub async fn cancel_and_join(&mut self) -> ProbePumpOutcome {
            map_probe_outcome(match self.join.take() {
                Some(join) => join.cancel_and_join().await,
                None => None,
            })
        }

        /// Drop the transport side, modelling hyper releasing the request body.
        pub fn drop_transport(&mut self) {
            self.body = None;
        }
    }

    /// The error class of a native-H3 request whose stream the backend ended
    /// with `code` before the response head, and whether that class is evidence
    /// against the backend's cached HTTP/3 capability.
    pub fn h3_stream_termination_for_test(code: u64) -> (crate::retry::ErrorClass, bool) {
        let class =
            crate::http3::client::h3_stream_termination_error_class(h3::error::Code::from(code));
        (class, crate::proxy::is_h3_transport_error_class(class))
    }

    /// The slice size each buffered native-H3 `send_data` write is bounded at
    /// (issue #4055).
    pub fn h3_buffered_send_chunk_bytes() -> usize {
        crate::http3::client::h3_buffered_send_chunk_bytes()
    }

    /// The bounded slice sizes a buffered native-H3 request body of `len` bytes
    /// is written in, in order.
    pub fn h3_buffered_body_chunk_sizes_for_test(len: usize) -> Vec<usize> {
        crate::http3::client::h3_buffered_body_chunks_for_test(bytes::Bytes::from(vec![0u8; len]))
            .iter()
            .map(bytes::Bytes::len)
            .collect()
    }

    /// Whether the bounded slices reassemble to the original body, byte for
    /// byte and in order — a slicing bug that reordered or dropped bytes would
    /// corrupt every buffered H3 upload.
    pub fn h3_buffered_body_chunks_are_complete_for_test(len: usize) -> bool {
        let body: Vec<u8> = (0..len).map(|index| (index % 251) as u8).collect();
        let source = bytes::Bytes::from(body.clone());
        let mut rebuilt = Vec::with_capacity(len);
        for chunk in crate::http3::client::h3_buffered_body_chunks_for_test(source) {
            rebuilt.extend_from_slice(&chunk);
        }
        rebuilt == body
    }

    /// Drive the shipped buffered native-H3 send loop against a scripted sink.
    ///
    /// `Ok(sizes)` lists the slices that completed; `Err(message)` is the
    /// redacted error text the dispatch site would surface. A body whose TOTAL
    /// write time far exceeds `backend_write_timeout_ms` must still succeed as
    /// long as no SINGLE write stalls for that long — that is the difference
    /// between an idle watermark and a per-body ceiling.
    pub async fn h3_buffered_body_send_for_test(
        len: usize,
        backend_write_timeout_ms: u64,
        per_chunk_delay_ms: u64,
    ) -> Result<Vec<usize>, String> {
        crate::http3::client::drive_h3_buffered_body_send_for_test(
            bytes::Bytes::from(vec![0u8; len]),
            backend_write_timeout_ms,
            per_chunk_delay_ms,
        )
        .await
    }

    fn map_probe_outcome(
        outcome: Option<crate::proxy::upload_pump::UploadPumpOutcome>,
    ) -> ProbePumpOutcome {
        use crate::proxy::upload_pump::UploadPumpOutcome;
        match outcome {
            Some(UploadPumpOutcome::Completed) => ProbePumpOutcome::Completed,
            Some(UploadPumpOutcome::SourceError) => ProbePumpOutcome::SourceError,
            Some(UploadPumpOutcome::Cancelled) => ProbePumpOutcome::Cancelled,
            Some(UploadPumpOutcome::AuthorizationExpired) => ProbePumpOutcome::AuthorizationExpired,
            Some(UploadPumpOutcome::ConsumerGone) => ProbePumpOutcome::ConsumerGone,
            Some(UploadPumpOutcome::WriteTimeout) => ProbePumpOutcome::WriteTimeout,
            None => ProbePumpOutcome::Aborted,
        }
    }

    /// Which bound wins the direct-H2 response-header wait once the admitted
    /// stream's authorization lifetime composes over the client/operator bounds
    /// (issue #3815). Returns `(millis_from_now, source_label)`.
    pub fn authorization_bounded_header_deadline_for_test(
        client_deadline_after_ms: Option<u64>,
        backend_read_timeout_ms: u64,
        authorization_after_ms: Option<u64>,
    ) -> Option<(u128, &'static str)> {
        let read_started_at = tokio::time::Instant::now();
        let client_deadline = client_deadline_after_ms.and_then(|millis| {
            read_started_at.checked_add(std::time::Duration::from_millis(millis))
        });
        let authorization = authorization_after_ms.and_then(|millis| {
            read_started_at
                .checked_add(std::time::Duration::from_millis(millis))
                .map(header_wait_authorization_plan_for_test)
        });
        crate::proxy::authorization_bounded_header_deadline(
            crate::proxy::response_header_deadline(
                client_deadline,
                backend_read_timeout_ms,
                read_started_at,
            ),
            authorization.as_ref(),
        )
        .map(|(deadline, source)| {
            let label = match source {
                crate::proxy::ResponseHeaderDeadlineSource::Client => "client",
                crate::proxy::ResponseHeaderDeadlineSource::Operator => "operator",
                crate::proxy::ResponseHeaderDeadlineSource::Authorization => "authorization",
            };
            (
                deadline
                    .saturating_duration_since(read_started_at)
                    .as_millis(),
                label,
            )
        })
    }

    /// Which bound wins the direct-H2 early-response upload join once the
    /// admitted stream's authorization lifetime composes over the client RPC
    /// deadline and the operator whole-upload stall timeout (issue #3815).
    /// Returns `(millis_from_now, source_label)`.
    pub fn direct_h2_upload_join_bound_for_test(
        rpc_deadline_after_ms: Option<u64>,
        operator_timeout_ms: u64,
        authorization_after_ms: Option<u64>,
    ) -> Option<(u128, &'static str)> {
        let now = tokio::time::Instant::now();
        let rpc_deadline = rpc_deadline_after_ms
            .and_then(|millis| now.checked_add(std::time::Duration::from_millis(millis)));
        let authorization = authorization_after_ms
            .and_then(|millis| now.checked_add(std::time::Duration::from_millis(millis)));
        crate::proxy::direct_h2_upload_join_bound(
            crate::proxy::compose_early_upload_bound(rpc_deadline, operator_timeout_ms),
            authorization,
        )
        .map(|(deadline, bound)| {
            let label = match bound {
                crate::proxy::DirectH2UploadJoinBound::Authorization => "authorization",
                crate::proxy::DirectH2UploadJoinBound::Protocol(
                    crate::proxy::EarlyUploadBoundKind::RpcDeadline,
                ) => "rpc_deadline",
                crate::proxy::DirectH2UploadJoinBound::Protocol(
                    crate::proxy::EarlyUploadBoundKind::OperatorTimeout,
                ) => "operator_timeout",
            };
            (deadline.saturating_duration_since(now).as_millis(), label)
        })
    }

    /// The health-neutral dispatch outcome every H1/H2 dispatch phase returns
    /// when the admitted stream's authorization lifetime cancelled it
    /// (issue #3815). Returns
    /// `(status, body_bytes, connection_error, error_class_label)`.
    pub fn authorization_expired_dispatch_placeholder_for_test()
    -> (u16, Vec<u8>, bool, Option<&'static str>) {
        let response = crate::proxy::authorization_expired_dispatch_placeholder(
            Some("10.0.0.9".to_string()),
            true,
        );
        let bytes = match &response.body {
            crate::retry::ResponseBody::Buffered(bytes) => bytes.to_vec(),
            _ => panic!("the authorization placeholder is always a buffered body"),
        };
        (
            response.status_code,
            bytes,
            response.connection_error,
            response.error_class.map(crate::retry::error_class_log_kind),
        )
    }

    /// Whether a TLS-terminating TCP listener may hand its socket to kernel
    /// TLS, exactly as `handle_tcp_connection_inner` decides it before the
    /// frontend handshake. Exposed so external tests can prove that a listener
    /// carrying a stream-authenticating plugin (`mtls_auth`) stays on the
    /// buffered userspace path where the authorization deadline can be
    /// enforced (issue #3816).
    pub fn ktls_handoff_eligible_for_test(
        ktls_enabled: bool,
        is_backend_tls: bool,
        scan_first_bytes_decrypted: bool,
        plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
    ) -> bool {
        crate::proxy::tcp_proxy::ktls_handoff_eligible(
            ktls_enabled,
            is_backend_tls,
            scan_first_bytes_decrypted,
            plugins,
        )
    }

    /// Wrap a frontend stream leg with the authorization-lifetime bound the
    /// TCP/TLS relay installs, so external tests can prove that the deadline
    /// terminates BOTH directions under continuous traffic without refreshing
    /// on relayed bytes.
    pub fn authorization_deadline_stream_for_test<S>(
        inner: S,
        deadline_at: tokio::time::Instant,
        expired: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> crate::proxy::tcp_proxy::AuthorizationDeadlineStream<S> {
        crate::proxy::tcp_proxy::AuthorizationDeadlineStream::new(inner, deadline_at, expired)
    }

    /// Production TCP/TLS userspace relay under an authorization deadline with
    /// every ordinary relay timeout disabled, so tests can prove a stalled
    /// opposite endpoint cannot starve the bound (issue #3816).
    pub async fn bidirectional_copy_with_authorization_for_test<C, B>(
        client: C,
        backend: B,
        deadline_at: tokio::time::Instant,
        expired: std::sync::Arc<std::sync::atomic::AtomicBool>,
        buf_size: usize,
    ) -> crate::proxy::tcp_proxy::StreamCopyResult
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        crate::proxy::tcp_proxy::bidirectional_copy_with_authorization_for_test(
            client,
            backend,
            deadline_at,
            expired,
            buf_size,
        )
        .await
    }

    /// RFC 9114 §4.1.2 request `content-length` accounting shared by every
    /// native-H3 request-body reader (issue #7679).
    pub use crate::http3::stream_util::{H3ContentLengthMismatch, H3RequestBodyLength};

    /// Race one H3 streaming response HEADERS write against a composed
    /// authorization bound, matching the native-H3 streaming relays.
    pub use crate::http3::stream_util::H3AuthorizedHeadersWrite;

    pub async fn await_authorized_headers_write_for_test<F, T, E>(
        bound: crate::proxy::auth_lifetime::ComposedAuthBound,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        write: F,
    ) -> H3AuthorizedHeadersWrite
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        crate::http3::stream_util::await_authorized_headers_write(bound, family, latch, write).await
    }

    /// [`await_authorized_headers_write_for_test`], also returning whether the
    /// write was offered to the send half first, as the aggregate SSE writer
    /// races its protected head (#5745).
    pub async fn await_offered_authorized_headers_write_for_test<F, T, E>(
        bound: crate::proxy::auth_lifetime::ComposedAuthBound,
        family: crate::proxy::auth_lifetime::StreamAuthProtocolFamily,
        latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        write: F,
    ) -> (H3AuthorizedHeadersWrite, bool)
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        use crate::http3::stream_util as seam;
        seam::await_offered_authorized_headers_write(bound, family, latch, write).await
    }

    /// Drive `write` through the in-flight tracker a relay wraps each response
    /// write in (#5745).
    pub async fn track_response_write_in_flight_for_test<F, T, E>(
        in_flight: &mut bool,
        write: F,
    ) -> Result<T, E>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        crate::http3::stream_util::track_response_write_in_flight(in_flight, write).await
    }

    /// Compose the aggregate MCP SSE listener lifetime with a captured
    /// authorization plan, matching the native-H3 aggregate SSE writer.
    pub fn compose_aggregate_sse_bound_for_test(
        listener_deadline: tokio::time::Instant,
        auth_plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
    ) -> crate::proxy::auth_lifetime::ComposedAuthBound {
        crate::http3::stream_util::compose_aggregate_sse_bound(listener_deadline, auth_plan)
    }

    /// Wait out one connect-retry backoff exactly as the TCP setup loop does,
    /// so an external test can prove the backoff is bounded by the admitted
    /// stream's authorization deadline (issue #3816). Returns the bounded
    /// termination class on expiry.
    pub async fn tcp_retry_backoff_under_authorization_for_test(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        delay: std::time::Duration,
    ) -> Result<(), crate::proxy::auth_lifetime::StreamAuthTermination> {
        crate::proxy::tcp_proxy::retry_backoff_within_stream_auth_deadline(plan, delay).await
    }

    pub fn proxy_body_with_client_grpc_deadline_for_test(
        body: crate::proxy::ProxyBody,
        deadline: tokio::time::Instant,
        grpc_web_response_content_type: Option<&str>,
    ) -> crate::proxy::ProxyBody {
        body.with_client_grpc_deadline(deadline, grpc_web_response_content_type, None)
    }

    /// [`proxy_body_with_client_grpc_deadline_for_test`] on a hyper-driven
    /// HTTP/1.1 / HTTP/2 frontend connection: the upstream moves into the
    /// gateway-owned response pump, so the client RPC deadline releases the
    /// backend and, after the bounded grace, requests `closer` even while
    /// nothing polls the client-visible body.
    pub fn proxy_body_with_client_grpc_deadline_and_closer_for_test(
        body: crate::proxy::ProxyBody,
        deadline: tokio::time::Instant,
        grpc_web_response_content_type: Option<&str>,
        closer: crate::proxy::auth_lifetime::AuthorizationConnectionCloser,
    ) -> crate::proxy::ProxyBody {
        body.with_client_grpc_deadline(deadline, grpc_web_response_content_type, Some(closer))
    }

    /// Whether `body` holds a frame-relaying client RPC deadline response pump
    /// (issue #6904): a response whose terminal was read ahead at construction
    /// holds none.
    pub fn proxy_body_holds_client_grpc_deadline_pump_for_test(
        body: &crate::proxy::ProxyBody,
    ) -> bool {
        body.holds_client_grpc_deadline_pump()
    }

    /// Whether `body` holds any client RPC deadline guard: a pump, or the
    /// close-only watchdog of a response settled from memory.
    pub fn proxy_body_holds_client_grpc_deadline_guard_for_test(
        body: &crate::proxy::ProxyBody,
    ) -> bool {
        body.holds_client_grpc_deadline_guard()
    }

    /// Poll a native-gRPC streaming upload (`GrpcBody::Streaming`, the body
    /// hyper's HTTP/2 request pipe reads) whose client never ends the upload,
    /// under an optional client RPC deadline, and report its first item.
    /// `Some(Err(message))` means the deadline ended the upload in an error,
    /// which hyper turns into RST_STREAM on the backend stream.
    pub async fn grpc_streaming_upload_first_item_under_rpc_deadline_for_test(
        deadline: Option<tokio::time::Instant>,
    ) -> Option<Result<(), String>> {
        let client = http_body_util::StreamBody::new(futures_util::stream::pending::<
            Result<http_body::Frame<bytes::Bytes>, std::io::Error>,
        >());
        let (source, join) = crate::proxy::upload_pump::spawn_upload_pump(client, None, 0, false);
        let mut body = Box::pin(crate::proxy::grpc_proxy::GrpcBody::Streaming {
            require_end_stream: false,
            incoming: crate::proxy::body::UploadSource::Pumped(source),
            native_prefix: None,
            auth_deadline: None,
            rpc_deadline: crate::proxy::grpc_proxy::streaming_upload_rpc_deadline(deadline),
            bytes_seen: 0,
            max_bytes: 0,
            exceeded: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            request_bytes: None,
            upload_observer: None,
            grpc_messages: None,
            grpc_scanner: None,
            // A pump carries this upload and keeps the stall evidence itself.
            client_wait: None,
            trailer_credential_header_names: None,
        });
        let first = std::future::poll_fn(|cx| http_body::Body::poll_frame(body.as_mut(), cx)).await;
        drop(join);
        first.map(|item| item.map(|_| ()).map_err(|error| error.to_string()))
    }

    /// Parse a Gateway API Duration (GEP-2257) exactly as the HTTPRoute
    /// `timeouts` admission does.
    pub fn parse_gateway_api_duration_ms_for_test(value: &str) -> Option<u64> {
        crate::config_sources::k8s::parse_gateway_api_duration_ms(value)
    }

    /// Apply a route rule's total request deadline to a NON-gRPC response
    /// body, exactly as the H1/H2 response funnel does.
    pub fn proxy_body_with_route_request_deadline_for_test(
        body: crate::proxy::ProxyBody,
        deadline: tokio::time::Instant,
    ) -> crate::proxy::ProxyBody {
        body.with_route_request_deadline(deadline)
    }

    /// Drive one backend attempt through the route request deadline wrapper
    /// exactly as proxy core does. `Err` names how the deadline ended it:
    /// `"not_started"` (refused without polling the attempt) or `"in_flight"`
    /// (the attempt was polled and then cancelled).
    pub async fn await_route_request_deadline_for_test<F: std::future::Future>(
        deadline: Option<tokio::time::Instant>,
        attempt: F,
    ) -> Result<F::Output, &'static str> {
        crate::proxy::await_backend_attempt_route_deadline(deadline, None, None, attempt)
            .await
            .map_err(route_deadline_expiry_label)
    }

    /// Drive one backend attempt through the route deadline wrapper with a
    /// per-attempt budget (`attempt_timeout_ms`), exactly as proxy core does.
    /// `handed_to_backend` is the attempt's dispatch marker: `None` starts the
    /// budget on the first poll (a retry attempt), `Some` once the marker is
    /// set (an initial attempt). Returns the outcome — `Err` additionally
    /// names `"attempt_budget"` — and the instant the budget expires at, once
    /// it started, which proxy core also applies to the committed body.
    pub async fn await_route_attempt_budget_for_test<F: std::future::Future>(
        deadline: Option<tokio::time::Instant>,
        attempt_timeout: std::time::Duration,
        handed_to_backend: Option<&std::sync::atomic::AtomicBool>,
        attempt: F,
    ) -> (
        Result<F::Output, &'static str>,
        Option<tokio::time::Instant>,
    ) {
        let mut armed_deadline = None;
        let budget = match handed_to_backend {
            Some(marker) => crate::proxy::RouteAttemptBudget::from_handoff(
                Some(attempt_timeout),
                marker,
                &mut armed_deadline,
            ),
            None => crate::proxy::RouteAttemptBudget::from_start(
                Some(attempt_timeout),
                &mut armed_deadline,
            ),
        };
        let outcome =
            crate::proxy::await_backend_attempt_route_deadline(deadline, budget, None, attempt)
                .await
                .map_err(route_deadline_expiry_label);
        (outcome, armed_deadline)
    }

    fn route_deadline_expiry_label(expiry: crate::proxy::RouteDeadlineExpiry) -> &'static str {
        match expiry {
            crate::proxy::RouteDeadlineExpiry::BeforeDispatch => "not_started",
            crate::proxy::RouteDeadlineExpiry::InFlight => "in_flight",
            crate::proxy::RouteDeadlineExpiry::AttemptBudget => "attempt_budget",
        }
    }

    /// The response proxy core builds for an attempt a route deadline
    /// cancelled, and the transaction-log phase it records (`None` for a
    /// per-attempt budget expiry, which is an ordinary retryable backend
    /// timeout rather than a spent transaction). `expiry` is one of
    /// `"not_started"`, `"in_flight"`, or `"attempt_budget"`.
    pub fn route_deadline_expiry_response_for_test(
        expiry: &str,
        handed_to_backend: bool,
    ) -> (crate::retry::BackendResponse, Option<&'static str>) {
        let expiry = match expiry {
            "not_started" => crate::proxy::RouteDeadlineExpiry::BeforeDispatch,
            "in_flight" => crate::proxy::RouteDeadlineExpiry::InFlight,
            _ => crate::proxy::RouteDeadlineExpiry::AttemptBudget,
        };
        let mut phase = None;
        let response =
            crate::proxy::route_deadline_expiry_response(expiry, handed_to_backend, &mut phase);
        (response, phase)
    }

    /// The transaction-log phase and dispatch error class proxy core records
    /// for a route request deadline expiry. `in_flight` selects a cancelled
    /// (rather than never-started) attempt; `handed_to_backend` is that
    /// attempt's dispatch marker.
    pub fn route_request_deadline_outcome_for_test(
        in_flight: bool,
        handed_to_backend: bool,
    ) -> (&'static str, crate::retry::ErrorClass) {
        let expiry = if in_flight {
            crate::proxy::RouteDeadlineExpiry::InFlight
        } else {
            crate::proxy::RouteDeadlineExpiry::BeforeDispatch
        };
        (
            expiry.phase(handed_to_backend),
            expiry.error_class(handed_to_backend),
        )
    }

    /// The native HTTP/3 terminal for an attempt a matched route rule's
    /// deadline ended before the response head (#5646): `(status, body, error
    /// class, logged phase, carries the typed read-timeout signal)`. Every
    /// native HTTP/3 attempt is handed to the backend from its first poll.
    /// `expiry` is one of `"not_started"`, `"in_flight"`, or `"attempt_budget"`.
    /// [`h3_route_deadline_wire_bits_for_test`] reports the wire state.
    pub fn h3_route_deadline_terminal_for_test(
        expiry: &str,
    ) -> (
        u16,
        &'static str,
        crate::retry::ErrorClass,
        Option<String>,
        bool,
    ) {
        let expiry = match expiry {
            "not_started" => crate::proxy::RouteDeadlineExpiry::BeforeDispatch,
            "in_flight" => crate::proxy::RouteDeadlineExpiry::InFlight,
            _ => crate::proxy::RouteDeadlineExpiry::AttemptBudget,
        };
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        let error = crate::http3::route_deadline::expiry_pool_error(&mut ctx, expiry);
        let (status, body) = crate::http3::route_deadline::expiry_status_body(expiry);
        let phase = ctx
            .metadata
            .remove(crate::plugins::ROUTE_REQUEST_TIMEOUT_METADATA_KEY);
        (
            status,
            body,
            crate::http3::route_deadline::expiry_error_class(expiry),
            phase,
            error.is_read_timeout(),
        )
    }

    /// `(request_on_wire, connection_error)` that each native HTTP/3 surface
    /// reports for an attempt a matched route rule's deadline ended (#5646), in
    /// order: the pool error the native relays raise, the buffered result the
    /// native retry loop records (built by its production constructor), and the
    /// `BackendResponse` the cross-protocol mesh bridge records. `expiry` is one of `"not_started"`, `"in_flight"`,
    /// or `"attempt_budget"`.
    pub fn h3_route_deadline_wire_bits_for_test(expiry: &str) -> [(bool, bool); 3] {
        let expiry = match expiry {
            "not_started" => crate::proxy::RouteDeadlineExpiry::BeforeDispatch,
            "in_flight" => crate::proxy::RouteDeadlineExpiry::InFlight,
            _ => crate::proxy::RouteDeadlineExpiry::AttemptBudget,
        };
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        let error = crate::http3::route_deadline::expiry_pool_error(&mut ctx, expiry);
        let buffered =
            crate::http3::server::h3_route_deadline_buffered_wire_bits_for_test(&mut ctx, expiry);
        let response = crate::http3::route_deadline::expiry_backend_response(&mut ctx, expiry);
        [
            (error.request_on_wire(), error.connection_error()),
            buffered,
            (response.request_on_wire, response.connection_error),
        ]
    }

    /// How the native HTTP/3 relays bound one attempt under a matched route
    /// rule's deadlines (#5646), for a total deadline `total`, an attempt
    /// budget `attempt_timeout`, and the committed attempt's budget instant
    /// `attempt_deadline`: `(a fresh attempt's budget instant, the committed
    /// body's deadline, how the body deadline ended the attempt)`.
    pub fn h3_route_attempt_bounds_for_test(
        total: Option<tokio::time::Instant>,
        attempt_timeout: Option<std::time::Duration>,
        attempt_deadline: Option<tokio::time::Instant>,
    ) -> (
        Option<tokio::time::Instant>,
        Option<tokio::time::Instant>,
        &'static str,
    ) {
        let route = crate::http3::route_deadline::H3RouteDeadlines::new(total, attempt_timeout);
        (
            route.start_attempt(),
            route.body_deadline(attempt_deadline),
            route_deadline_expiry_label(route.body_expiry()),
        )
    }

    /// The deadlines the native HTTP/3 relays read for a request whose matched
    /// rule carries `request_timeout_ms` / `attempt_timeout_ms` (#5646):
    /// `(total deadline armed, attempt budget)`. A gRPC-flavored request folds
    /// both into its RPC deadline instead, so the relays see neither.
    pub fn h3_route_deadlines_armed_for_test(
        request_timeout_ms: Option<u64>,
        attempt_timeout_ms: Option<u64>,
        grpc_flavored: bool,
    ) -> (bool, Option<std::time::Duration>) {
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        ctx.route_override_request_timeout_ms = request_timeout_ms;
        ctx.route_override_attempt_timeout_ms = attempt_timeout_ms;
        ctx.arm_route_request_deadline(grpc_flavored);
        let route = crate::http3::route_deadline::H3RouteDeadlines::from_ctx(&ctx);
        (route.total().is_some(), route.attempt_timeout())
    }

    /// The HTTP/3 error code a route deadline cut resets a committed response
    /// with (#5646): RFC 9114 `H3_REQUEST_CANCELLED`.
    pub fn h3_route_deadline_reset_code_for_test() -> u64 {
        let code = crate::http3::route_deadline::ROUTE_DEADLINE_RESET_CODE;
        code.value()
    }

    /// Outcome of the shared downstream H3 DATA/trailers/FIN write seam.
    pub use crate::http3::stream_util::H3AuthorizedWrite;

    /// Race one downstream H3 DATA/trailers/FIN write through the shared seam
    /// every streaming relay uses, against the earlier of the captured
    /// authorization plan and the route body deadline (#5646).
    pub async fn await_authorized_response_write_for_test<F, T, E>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        route_deadline: Option<tokio::time::Instant>,
        latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        write: F,
    ) -> H3AuthorizedWrite
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        let route_sleep = route_deadline.map(tokio::time::sleep_until);
        tokio::pin!(route_sleep);
        crate::http3::stream_util::await_authorized_response_write(
            plan,
            route_sleep,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
            latch,
            write,
        )
        .await
    }

    /// [`await_authorized_response_write_for_test`] against a route timer the
    /// caller pinned once, as every relay passes its `route_body_sleep` (#5745).
    pub async fn await_authorized_response_write_with_route_sleep_for_test<F, T, E>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        route_sleep: std::pin::Pin<&mut Option<tokio::time::Sleep>>,
        latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        write: F,
    ) -> H3AuthorizedWrite
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        crate::http3::stream_util::await_authorized_response_write(
            plan,
            route_sleep,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
            latch,
            write,
        )
        .await
    }

    /// Outcome of one stream-inspector call under a relay's deadlines.
    pub use crate::http3::stream_util::H3BoundedWait;

    /// Await `work` as the HTTP/3 relays await a stream inspector: under the
    /// captured authorization plan and the relay's pinned route timer.
    pub async fn await_within_stream_deadlines_for_test<F>(
        plan: Option<crate::proxy::auth_lifetime::StreamAuthDeadline>,
        route_sleep: std::pin::Pin<&mut Option<tokio::time::Sleep>>,
        latch: &crate::proxy::auth_lifetime::StreamAuthTerminationLatch,
        work: F,
    ) -> H3BoundedWait<F::Output>
    where
        F: std::future::Future,
    {
        crate::http3::stream_util::await_within_stream_deadlines(
            plan,
            route_sleep,
            crate::proxy::auth_lifetime::StreamAuthProtocolFamily::Http,
            latch,
            work,
        )
        .await
    }

    /// Race a response HEADERS write against `deadline` through the bridge's
    /// head-write seam, returning whether the deadline fired and whether the
    /// write had been offered to the send half first (#5745).
    pub async fn await_offered_response_write_for_test<F, T, E>(
        deadline: Option<tokio::time::Instant>,
        write: F,
    ) -> (bool, bool)
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        use crate::http3::stream_util as seam;
        let (result, offered) =
            seam::await_offered_response_write_before_deadline(deadline, write).await;
        let expired = matches!(result, Err(seam::H3ResponseWriteError::DeadlineExceeded));
        (expired, offered)
    }

    /// Attribute a native-H3 streaming HEADERS write's protocol-deadline
    /// expiry between the client RPC deadline and the route body deadline.
    pub fn attribute_streaming_headers_deadline_for_test(
        outcome: H3AuthorizedHeadersWrite,
        grpc_deadline: Option<tokio::time::Instant>,
        route_deadline: Option<tokio::time::Instant>,
    ) -> H3AuthorizedHeadersWrite {
        crate::http3::stream_util::attribute_streaming_headers_deadline(
            outcome,
            grpc_deadline,
            route_deadline,
        )
    }

    pub fn proxy_body_into_grpc_web_streaming_for_test(
        body: crate::proxy::ProxyBody,
        content_type: &str,
        http_status: u16,
        initial_terminal_metadata: Option<HashMap<String, String>>,
    ) -> crate::proxy::ProxyBody {
        body.into_grpc_web_streaming(
            content_type,
            http_status,
            initial_terminal_metadata,
            false,
            0,
        )
    }

    /// Feed `chunks` of a native backend body through one
    /// `grpc_web::BackendFrameBoundaryTracker`, as the streaming translator
    /// does. Returns `(chunk index, offset in that chunk)` of the first frame
    /// a gRPC-Web client would read as trailers.
    pub fn grpc_web_backend_trailer_frame_position_for_test(
        chunks: &[&[u8]],
    ) -> Option<(usize, usize)> {
        let mut tracker = crate::plugins::grpc_web::BackendFrameBoundaryTracker::default();
        chunks.iter().enumerate().find_map(|(index, chunk)| {
            tracker
                .find_trailer_frame(chunk)
                .map(|offset| (index, offset))
        })
    }

    /// Fixed `grpc-message` of the terminal that replaces a translated response
    /// whose backend wrote a trailer frame into its message stream.
    pub const GRPC_WEB_BACKEND_TRAILER_FRAME_REJECTED_MESSAGE: &str =
        crate::plugins::grpc_web::BACKEND_TRAILER_FRAME_REJECTED_MESSAGE;

    /// Same as [`proxy_body_into_grpc_web_streaming_for_test`], with the
    /// request's effective response ceiling (`0` = unlimited) charged against
    /// the translated bytes the client receives, exactly as the H1/H2 response
    /// funnels install it.
    pub fn proxy_body_into_grpc_web_streaming_with_response_limit_for_test(
        body: crate::proxy::ProxyBody,
        content_type: &str,
        http_status: u16,
        initial_terminal_metadata: Option<HashMap<String, String>>,
        max_response_body_size_bytes: usize,
    ) -> crate::proxy::ProxyBody {
        body.into_grpc_web_streaming(
            content_type,
            http_status,
            initial_terminal_metadata,
            false,
            max_response_body_size_bytes,
        )
    }

    /// Same as [`proxy_body_into_grpc_web_streaming_for_test`], with the
    /// non-gRPC HTTP error entity suppression the translation owner records for
    /// an unframed backend error document.
    pub fn proxy_body_into_grpc_web_streaming_suppressed_for_test(
        body: crate::proxy::ProxyBody,
        content_type: &str,
        http_status: u16,
        initial_terminal_metadata: Option<HashMap<String, String>>,
    ) -> crate::proxy::ProxyBody {
        body.into_grpc_web_streaming(
            content_type,
            http_status,
            initial_terminal_metadata,
            true,
            0,
        )
    }

    /// Wrap a body in the pass-through gRPC-Web relay, exactly as the H1/H2
    /// response funnels do for a route without the `grpc_web` translator.
    pub fn proxy_body_into_grpc_web_passthrough_streaming_for_test(
        body: crate::proxy::ProxyBody,
        text_mode: bool,
        http_status: u16,
    ) -> crate::proxy::ProxyBody {
        let framing = crate::plugins::grpc_web::PassthroughFraming {
            text_mode,
            content_encoded: false,
        };
        body.into_grpc_web_passthrough_streaming(framing, http_status)
    }

    /// [`proxy_body_into_grpc_web_passthrough_streaming_for_test`] with the
    /// framing read from the backend's response headers, as the H1/H2 funnels
    /// derive it (a `content-encoding` header hides the trailer frame).
    pub fn proxy_body_into_grpc_web_passthrough_streaming_with_headers_for_test(
        body: crate::proxy::ProxyBody,
        text_mode: bool,
        response_headers: &HashMap<String, String>,
        http_status: u16,
    ) -> crate::proxy::ProxyBody {
        let framing = crate::plugins::grpc_web::PassthroughFraming::from_response(
            text_mode,
            response_headers,
        );
        body.into_grpc_web_passthrough_streaming(framing, http_status)
    }

    /// Hold `permits` on `body` with gRPC trailer classification, exactly as
    /// the native gRPC streaming funnel does before its gRPC-Web wrapper.
    pub fn proxy_body_with_grpc_admission_outcome_for_test(
        body: crate::proxy::ProxyBody,
        permits: crate::plugins::BackendAdmissionPermitSet,
        response_status: u16,
    ) -> crate::proxy::ProxyBody {
        body.with_deferred_backend_admission_outcome(permits, response_status, Duration::ZERO)
            .with_grpc_trailer_admission_classification()
    }

    /// [`proxy_body_into_grpc_web_passthrough_streaming_for_test`] after
    /// attaching the authoritative gRPC message counter to the inner body,
    /// exactly as the H1/H2 response funnels attach it ahead of the adapter.
    pub fn proxy_body_into_grpc_web_passthrough_streaming_with_counter_for_test(
        body: crate::proxy::ProxyBody,
        text_mode: bool,
        messages: Arc<std::sync::atomic::AtomicU64>,
    ) -> crate::proxy::ProxyBody {
        let framing = crate::plugins::grpc_web::PassthroughFraming {
            text_mode,
            content_encoded: false,
        };
        body.with_grpc_message_counter(messages)
            .into_grpc_web_passthrough_streaming(framing, 200)
    }

    /// Complete gRPC-Web message frames the pass-through trailer observer
    /// counts over `chunks`, on the decoded frame stream.
    pub fn grpc_web_passthrough_messages_for_test(chunks: &[&[u8]], text_mode: bool) -> u64 {
        let mut observer = crate::plugins::grpc_web::GrpcWebTrailerStatusObserver::new(text_mode);
        for chunk in chunks {
            observer.push(chunk);
        }
        observer.messages()
    }

    /// The authoritative response message count a complete buffered backend
    /// body records, for a transaction that observes gRPC messages.
    pub fn record_backend_response_grpc_message_count_for_test(
        ctx: &crate::plugins::RequestContext,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> u64 {
        crate::plugins::grpc_web::record_backend_response_grpc_message_count(
            ctx,
            response_headers,
            body,
        );
        ctx.grpc_response_messages_observed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Stamp the frontend's classification of a recognized gRPC-Web upload,
    /// with `text_mode` for a `grpc-web-text` request `Content-Type`.
    pub fn set_request_grpc_web_upload_for_test(
        ctx: &mut crate::plugins::RequestContext,
        text_mode: bool,
    ) {
        ctx.set_request_wire_protocol(crate::config::types::HttpWireTransport::Http2, true);
        ctx.set_request_grpc_web_text(text_mode);
    }

    /// Stamp the typed `grpc_web` translation state (`plugin_state.grpc_web_translated`)
    /// without invoking `GrpcWebPlugin::on_request_received` (#7811).
    pub fn mark_request_grpc_web_translated_for_test(ctx: &mut crate::plugins::RequestContext) {
        ctx.plugin_state_mut().grpc_web_translated = true;
    }

    /// The authoritative request message count a complete buffered
    /// backend-visible body records, for a transaction that observes gRPC
    /// messages.
    pub fn record_request_grpc_message_count_for_test(
        ctx: &crate::plugins::RequestContext,
        body: &[u8],
    ) -> u64 {
        crate::plugins::grpc_web::record_request_grpc_message_count(ctx, body);
        ctx.grpc_request_messages_observed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// [`record_request_grpc_message_count_for_test`] through the counter a
    /// dispatch captures before a phase consumes its context.
    pub fn record_captured_request_grpc_message_count_for_test(
        ctx: &crate::plugins::RequestContext,
        body: &[u8],
    ) -> u64 {
        if let Some(counter) = crate::plugins::grpc_web::RequestGrpcMessageCounter::for_request(ctx)
        {
            counter.record(body);
        }
        ctx.grpc_request_messages_observed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Feed `chunks`, in order, to the message tap a streamed upload for `ctx`
    /// carries and return the request message count, or `None` when the
    /// upload carries no tap.
    pub fn request_stream_grpc_messages_for_test(
        ctx: &crate::plugins::RequestContext,
        chunks: &[&[u8]],
    ) -> Option<u64> {
        let mut tap = crate::plugins::grpc_web::request_stream_grpc_message_tap(ctx)?;
        for chunk in chunks {
            tap.push(chunk);
        }
        let messages = &ctx.grpc_request_messages_observed;
        Some(messages.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Framing the message scanner reads for a streamed upload from `ctx`.
    pub fn request_upload_grpc_message_framing_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> crate::plugins::mesh::prometheus_helpers::GrpcMessageFraming {
        crate::plugins::grpc_web::request_upload_grpc_message_framing(ctx)
    }

    /// Whether `ctx` uploads pass-through `grpc-web-text`, which only a
    /// text-mode message scanner can read.
    pub fn request_uploads_passthrough_grpc_web_text_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        crate::plugins::grpc_web::request_uploads_passthrough_grpc_web_text(ctx)
    }

    /// The gRPC-Web text representation check, paired with the reference
    /// verdict it must equal: decode the whole body, then parse the binary
    /// frame grammar over the decoded bytes (issue #7811).
    pub fn grpc_web_text_frames_verdicts_for_test(data: &[u8]) -> (bool, bool) {
        use crate::plugins::grpc_web::{
            decode_grpc_web_text_body, grpc_web_binary_frames_are_complete_for_test,
            grpc_web_text_frames_are_complete_for_test,
        };
        let streamed = grpc_web_text_frames_are_complete_for_test(data);
        let reference = decode_grpc_web_text_body(data)
            .is_some_and(|decoded| grpc_web_binary_frames_are_complete_for_test(&decoded));
        (streamed, reference)
    }

    /// Feed `chunks`, in order, to the pass-through gRPC-Web trailer observer
    /// and return the terminal status it read.
    pub fn grpc_web_trailer_status_for_test(chunks: &[&[u8]], text_mode: bool) -> Option<u32> {
        let mut observer = crate::plugins::grpc_web::GrpcWebTrailerStatusObserver::new(text_mode);
        for chunk in chunks {
            observer.push(chunk);
        }
        observer.status()
    }

    /// Feed `chunks` to the pass-through gRPC-Web trailer observer and return
    /// its full outcome: `Ok(status)` for a readable final trailer frame,
    /// `Err(reason)` for one present but unreadable, `None` for no final
    /// trailer frame naming a status.
    pub fn grpc_web_trailer_outcome_for_test(
        chunks: &[&[u8]],
        text_mode: bool,
    ) -> Option<Result<u32, &'static str>> {
        let mut observer = crate::plugins::grpc_web::GrpcWebTrailerStatusObserver::new(text_mode);
        for chunk in chunks {
            observer.push(chunk);
        }
        observer
            .outcome()
            .map(grpc_web_passthrough_outcome_for_test)
    }

    fn grpc_web_passthrough_outcome_for_test(
        outcome: crate::plugins::grpc_web::PassthroughGrpcStatus,
    ) -> Result<u32, &'static str> {
        match outcome {
            crate::plugins::grpc_web::PassthroughGrpcStatus::Status(code) => Ok(code),
            crate::plugins::grpc_web::PassthroughGrpcStatus::Unreadable(reason) => {
                Err(reason.as_str())
            }
        }
    }

    pub fn grpc_web_passthrough_response_text_mode_for_test(
        ctx: &crate::plugins::RequestContext,
        response_content_type: Option<&str>,
    ) -> Option<bool> {
        crate::plugins::grpc_web::passthrough_response_text_mode(ctx, response_content_type)
    }

    /// The terminal status a complete pass-through gRPC-Web body carries, as
    /// the buffered response paths read it: `Ok(status)`, `Err(reason)` for a
    /// status present but unreadable, `None` when not pass-through or absent.
    pub fn grpc_web_passthrough_body_trailer_status_for_test(
        ctx: &crate::plugins::RequestContext,
        response_headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Option<Result<u32, &'static str>> {
        crate::plugins::grpc_web::passthrough_body_trailer_status(ctx, response_headers, body)
            .map(grpc_web_passthrough_outcome_for_test)
    }

    /// Record a pass-through body's terminal status into `metadata` exactly as
    /// the buffered response paths do.
    pub fn record_grpc_web_passthrough_status_for_test<MS: std::hash::BuildHasher>(
        ctx: &crate::plugins::RequestContext,
        response_headers: &HashMap<String, String>,
        body: &[u8],
        metadata: &mut std::collections::HashMap<String, String, MS>,
    ) {
        if let Some(passthrough) =
            crate::plugins::grpc_web::passthrough_body_trailer_status(ctx, response_headers, body)
        {
            passthrough.record(metadata);
        }
    }

    pub fn take_streaming_initial_terminal_metadata_for_test(
        response_headers: &mut HashMap<String, String>,
        body_ended: bool,
        pristine_terminal_names: &HashSet<String>,
    ) -> HashMap<String, String> {
        crate::plugins::grpc_web::take_streaming_initial_terminal_metadata(
            response_headers,
            body_ended,
            Some(pristine_terminal_names),
        )
    }

    pub async fn finalized_upload_deadline_response_for_test(
        plugins: &[Arc<dyn Plugin>],
        ctx: &mut crate::plugins::RequestContext,
        grpc_web_response_content_type: Option<&str>,
    ) -> http::Response<crate::proxy::ProxyBody> {
        crate::proxy::build_finalized_upload_deadline_response(
            plugins,
            ctx,
            grpc_web_response_content_type,
        )
        .await
        .0
    }

    pub fn inspected_proxy_body_for_test(
        body: crate::proxy::ProxyBody,
        inspector: Box<dyn crate::plugins::ResponseStreamInspector>,
    ) -> crate::proxy::ProxyBody {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tokio::spawn(crate::proxy::body::run_proxy_body_response_inspection(
            body,
            inspector,
            tx,
            0,
            crate::proxy::LoadBalancerConnectionGuard::new(None, None),
        ));
        crate::proxy::body::inspected_streaming_body(rx)
    }

    /// Drive the PRODUCTION reqwest response-inspection task
    /// (`run_response_inspection`, the H1/H2 inspect path) over a scripted
    /// backend body of `chunks`, with the request's effective response ceiling
    /// `max_response_body_size_bytes` (`0` = unlimited), and return the
    /// client-visible inspected body.
    pub fn reqwest_inspected_response_body_for_test(
        chunks: &[&'static [u8]],
        inspector: Box<dyn crate::plugins::ResponseStreamInspector>,
        max_response_body_size_bytes: usize,
    ) -> crate::proxy::ProxyBody {
        let response = reqwest_response_with_trailers_for_test(chunks, &[]);
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tokio::spawn(crate::proxy::body::run_response_inspection(
            response,
            inspector,
            tx,
            max_response_body_size_bytes,
            0,
            None,
            crate::proxy::LoadBalancerConnectionGuard::new(None, None),
            crate::proxy::body::ReqwestResponseTrailers::drop_all(),
        ));
        crate::proxy::body::inspected_streaming_body(rx)
    }

    /// Build one standards-correct AWS event-stream message for external
    /// gateway tests without exposing a production message-construction API.
    ///
    /// Encoding lives here (not in the production parser module) so the binary
    /// target does not carry test-only constructors as dead code.
    pub fn encode_aws_event_stream_message_for_test(headers: &[u8], payload: &[u8]) -> Vec<u8> {
        const PRELUDE_LEN: usize = 12;
        const MESSAGE_CRC_LEN: usize = 4;
        let total = PRELUDE_LEN
            .saturating_add(headers.len())
            .saturating_add(payload.len())
            .saturating_add(MESSAGE_CRC_LEN);
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&encode_aws_event_stream_prelude_for_test(
            total as u32,
            headers.len() as u32,
        ));
        out.extend_from_slice(headers);
        out.extend_from_slice(payload);
        let message_crc = crc32fast::hash(&out);
        out.extend_from_slice(&message_crc.to_be_bytes());
        out
    }

    /// Build the CRC-valid twelve-byte AWS event-stream prelude used by hostile
    /// length and checksum regression fixtures.
    pub fn encode_aws_event_stream_prelude_for_test(
        total_length: u32,
        headers_length: u32,
    ) -> [u8; 12] {
        let mut prelude = [0u8; 12];
        prelude[0..4].copy_from_slice(&total_length.to_be_bytes());
        prelude[4..8].copy_from_slice(&headers_length.to_be_bytes());
        let prelude_crc = crc32fast::hash(&prelude[0..8]);
        prelude[8..12].copy_from_slice(&prelude_crc.to_be_bytes());
        prelude
    }

    pub fn mesh_tcp_egress_connection_accounting_for_test(
        cache: &crate::load_balancer::LoadBalancerCache,
        namespace: &str,
        upstream_id: &str,
        target: &crate::config::types::UpstreamTarget,
    ) -> Option<(i64, i64)> {
        let snapshot = cache.load_inner();
        let balancer =
            crate::proxy::mesh_tcp_egress_connection_balancer(&snapshot, namespace, upstream_id)?;
        let guard =
            crate::proxy::LoadBalancerConnectionGuard::new(Some(target), Some(balancer.as_ref()));
        let during = balancer
            .target_runtime_state(target)
            .map_or(0, |state| state.active_connections());
        drop(guard);
        let after = balancer
            .target_runtime_state(target)
            .map_or(0, |state| state.active_connections());
        Some((during, after))
    }

    pub fn h3_plugin_protocol_for_request_for_test(
        flavor: crate::config::types::HttpFlavor,
    ) -> crate::plugins::ProxyProtocol {
        crate::http3::server::h3_plugin_protocol_for_request(flavor)
    }

    pub fn udp_logging_should_replace_sender_on_resolve_for_test(
        elapsed: Duration,
        current_addr: Option<std::net::SocketAddr>,
        new_addr: std::net::SocketAddr,
        interval: Duration,
    ) -> bool {
        crate::plugins::udp_logging::should_replace_sender_on_resolve(
            elapsed,
            current_addr,
            new_addr,
            interval,
        )
    }

    pub fn udp_logging_classify_batch_size_for_test(
        payload_len: usize,
        batch_len: usize,
        max_datagram_bytes: usize,
    ) -> &'static str {
        use crate::plugins::udp_logging::BatchSizeDecision;
        match crate::plugins::udp_logging::classify_batch_size(
            payload_len,
            batch_len,
            max_datagram_bytes,
        ) {
            BatchSizeDecision::SendAsIs => "send_as_is",
            BatchSizeDecision::RejectOversizedSingle => "reject_oversized_single",
            BatchSizeDecision::SplitPerEntry => "split_per_entry",
        }
    }

    /// Effective per-datagram ceiling for the active transport.
    pub fn udp_logging_effective_datagram_limit_for_test(
        dtls_enabled: bool,
        remote_addr: Option<std::net::SocketAddr>,
    ) -> usize {
        crate::plugins::udp_logging::effective_datagram_limit(dtls_enabled, remote_addr)
    }

    /// Largest `max_entry_bytes` whose own datagram still fits `limit`.
    pub fn udp_logging_max_deliverable_entry_bytes_for_test(max_datagram_bytes: usize) -> usize {
        crate::plugins::udp_logging::max_deliverable_entry_bytes(max_datagram_bytes)
    }

    /// Lost-record total for injected split-batch retry sequences.
    ///
    /// Each inner slice is one attempt. Labels: `"reject"` (deterministic
    /// local size rejection), `"ok"` (delivered), `"transport"` (transport
    /// error). Matches production: local rejects count only on a completed
    /// attempt; exhausting retries counts the original batch once.
    pub fn udp_logging_split_retry_lost_record_count_for_test(attempts: &[&[&str]]) -> u64 {
        use crate::plugins::udp_logging::SplitEntryOutcome;
        let parsed: Vec<Vec<SplitEntryOutcome>> = attempts
            .iter()
            .map(|attempt| {
                attempt
                    .iter()
                    .map(|label| match *label {
                        "reject" => SplitEntryOutcome::LocalReject,
                        "ok" => SplitEntryOutcome::Delivered,
                        "transport" => SplitEntryOutcome::TransportError,
                        other => panic!(
                            "udp_logging split-retry fixture label must be \
                             reject/ok/transport, got {other}"
                        ),
                    })
                    .collect()
            })
            .collect();
        let refs: Vec<&[SplitEntryOutcome]> = parsed.iter().map(Vec::as_slice).collect();
        crate::plugins::udp_logging::split_retry_lost_record_count(&refs)
    }

    pub fn udp_logging_classify_serialized_summaries_for_test(
        summaries: &[crate::plugins::TransactionSummary],
        max_datagram_bytes: usize,
    ) -> Result<(&'static str, usize), String> {
        use crate::plugins::udp_logging::BatchSizeDecision;
        use crate::plugins::utils::ByteBudget;
        use crate::plugins::utils::byte_budget::accounted_summary_bytes;
        use crate::plugins::utils::summary_log_budget::serialize_under_byte_budget;
        const HARD_MAX: usize = 16 * 1024 * 1024;
        let aggregate_budget =
            accounted_summary_bytes(HARD_MAX).saturating_mul(summaries.len().max(1));
        let budget = ByteBudget::new("udp_logging_test", aggregate_budget);
        let mut entries = Vec::with_capacity(summaries.len());
        for summary in summaries {
            let Some(payload) = serialize_under_byte_budget(&budget, HARD_MAX, summary) else {
                return Err("udp_logging test helper failed to serialize summary".to_string());
            };
            entries.push(payload);
        }
        let (decision, payload_len) =
            crate::plugins::udp_logging::classify_serialized_batch_for_test(
                &entries,
                max_datagram_bytes,
            )?;
        let label = match decision {
            BatchSizeDecision::SendAsIs => "send_as_is",
            BatchSizeDecision::RejectOversizedSingle => "reject_oversized_single",
            BatchSizeDecision::SplitPerEntry => "split_per_entry",
        };
        Ok((label, payload_len))
    }

    #[cfg(feature = "test-support")]
    pub fn udp_logging_select_dtls_root_store_for_test(
        configured: Option<rustls::RootCertStore>,
        gateway_ca_path: Option<&str>,
    ) -> Result<rustls::RootCertStore, String> {
        crate::plugins::udp_logging::select_dtls_root_store(configured, gateway_ca_path)
    }

    pub fn udp_logging_validate_dtls_file_dependencies_for_test(
        config: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), String> {
        crate::plugins::udp_logging::validate_dtls_file_dependencies(config)
    }

    pub fn udp_logging_duplicate_dtls_materialization_probe_for_test(
        config: &serde_json::Map<String, serde_json::Value>,
    ) -> (Result<(), String>, Result<(), String>, usize, usize) {
        crate::plugins::udp_logging::duplicate_dtls_materialization_probe_for_test(config)
    }

    pub fn dtls_output_drain_needs_another_round_for_test(
        drain_round_exhausted: bool,
        send_failed: bool,
    ) -> bool {
        crate::dtls::output_drain_needs_another_round_for_test(drain_round_exhausted, send_failed)
    }

    /// Whether one UDP datagram may open a new frontend DTLS demux session.
    ///
    /// Only the initial fragment of a ClientHello is admitted. Later handshake
    /// records from an unknown peer (a refused client's Certificate/Finished
    /// retransmits) must not reserve a handshake-timeout slot.
    pub fn dtls_datagram_opens_session_for_test(data: &[u8]) -> bool {
        crate::dtls::dtls_datagram_opens_session_for_test(data)
    }

    pub fn dtls_packet_error_is_droppable_for_test(error: &dimpl::Error) -> bool {
        crate::dtls::dtls_packet_error_is_droppable_for_test(error)
    }

    /// The per-session DTLS output buffer for one pair of
    /// `FERRUM_DTLS_MAX_PLAINTEXT_BYTES` / `FERRUM_DTLS_RECORD_OVERHEAD_BYTES`.
    pub fn dtls_output_buf_size_for_test(max_plaintext: usize, record_overhead: usize) -> usize {
        crate::dtls::output_buf_size_for_test(max_plaintext, record_overhead)
    }

    /// External regression coverage for issue #2959 (DTLS demux identity-aware
    /// session removal). See
    /// [`crate::dtls::dtls_stale_session_removal_preserves_newer_generation_for_test`].
    pub fn dtls_stale_session_removal_preserves_newer_generation_for_test() -> Result<(), String> {
        crate::dtls::dtls_stale_session_removal_preserves_newer_generation_for_test()
    }

    /// Admission verdict for one terminating-frontend DTLS application send.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FrontendAppSendAdmitForTest {
        Proceed,
        Expired,
        Cancelled,
    }

    /// Shutdown / reject reason for a queued frontend DTLS application send.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FrontendAppSendRejectForTest {
        Expired,
        Cancelled,
        Closed,
    }

    fn map_frontend_app_send_admit_for_test(
        admit: crate::dtls::FrontendAppSendAdmit,
    ) -> FrontendAppSendAdmitForTest {
        match admit {
            crate::dtls::FrontendAppSendAdmit::Proceed => FrontendAppSendAdmitForTest::Proceed,
            crate::dtls::FrontendAppSendAdmit::Reject(
                crate::dtls::FrontendAppSendReject::Expired,
            ) => FrontendAppSendAdmitForTest::Expired,
            crate::dtls::FrontendAppSendAdmit::Reject(
                crate::dtls::FrontendAppSendReject::Cancelled
                | crate::dtls::FrontendAppSendReject::Closed,
            ) => FrontendAppSendAdmitForTest::Cancelled,
        }
    }

    fn map_frontend_app_send_reject_for_test(
        reject: crate::dtls::FrontendAppSendReject,
    ) -> FrontendAppSendRejectForTest {
        match reject {
            crate::dtls::FrontendAppSendReject::Expired => FrontendAppSendRejectForTest::Expired,
            crate::dtls::FrontendAppSendReject::Cancelled => {
                FrontendAppSendRejectForTest::Cancelled
            }
            crate::dtls::FrontendAppSendReject::Closed => FrontendAppSendRejectForTest::Closed,
        }
    }

    /// Compose a per-call frontend application-send deadline with the session's
    /// admitted authorization deadline. `None` only when both inputs are absent;
    /// otherwise the earliest instant governs.
    pub fn earliest_frontend_app_send_deadline_for_test(
        per_call: Option<tokio::time::Instant>,
        session: Option<tokio::time::Instant>,
    ) -> Option<tokio::time::Instant> {
        crate::dtls::earliest_frontend_app_send_deadline_for_test(per_call, session)
    }

    /// Pin whether a queued frontend DTLS application send may encrypt or
    /// poll `socket.send_to`. An already-elapsed deadline never proceeds;
    /// exact ties fail closed.
    pub fn admit_frontend_app_send_for_test(
        cancelled: bool,
        deadline: Option<tokio::time::Instant>,
        now: tokio::time::Instant,
    ) -> FrontendAppSendAdmitForTest {
        map_frontend_app_send_admit_for_test(crate::dtls::admit_frontend_app_send_for_test(
            cancelled, deadline, now,
        ))
    }

    /// Pin shutdown's refuse-to-flush decision: expired/cancelled keep that
    /// reason; a still-authorized leftover is closed rather than emitted.
    pub fn shutdown_queued_frontend_app_send_for_test(
        cancelled: bool,
        deadline: Option<tokio::time::Instant>,
        now: tokio::time::Instant,
    ) -> FrontendAppSendRejectForTest {
        map_frontend_app_send_reject_for_test(
            crate::dtls::shutdown_queued_frontend_app_send_for_test(cancelled, deadline, now),
        )
    }

    /// Pin cancel-receiver closed detection used when the proxy send future
    /// is dropped after channel enqueue.
    pub fn frontend_app_send_cancel_fired_for_test(
        cancel: &mut tokio::sync::oneshot::Receiver<()>,
    ) -> bool {
        crate::dtls::frontend_app_send_cancel_fired_for_test(cancel)
    }

    /// Race one application-ciphertext send (or a test double) against the
    /// admitted deadline and cancel receiver — the exact driver `send_to`
    /// seam.
    pub async fn frontend_app_ciphertext_send_until_expiry_for_test<F>(
        deadline: Option<tokio::time::Instant>,
        cancel: Option<&mut tokio::sync::oneshot::Receiver<()>>,
        send: F,
    ) -> Result<F::Output, FrontendAppSendRejectForTest>
    where
        F: std::future::Future,
    {
        crate::dtls::frontend_app_ciphertext_send_until_expiry_for_test(deadline, cancel, send)
            .await
            .map_err(map_frontend_app_send_reject_for_test)
    }

    /// Race one application-ciphertext send (or a test double) against the
    /// admitted deadline and the production single-`oneshot` completion sender
    /// cancellation (`completion.is_closed()` / `closed()`).
    pub async fn frontend_app_ciphertext_send_with_completion_cancel_for_test<F>(
        deadline: Option<tokio::time::Instant>,
        completion: Option<&mut tokio::sync::oneshot::Sender<Result<(), String>>>,
        send: F,
    ) -> Result<F::Output, FrontendAppSendRejectForTest>
    where
        F: std::future::Future,
    {
        crate::dtls::frontend_app_ciphertext_send_with_completion_cancel_for_test(
            deadline, completion, send,
        )
        .await
        .map_err(map_frontend_app_send_reject_for_test)
    }

    /// Race one post-registration DTLS delivery (plaintext, accept handoff, or
    /// UDP write) against frontend client-trust retirement. Unauthenticated
    /// sessions pass `None` and must not poll a retirement future.
    pub async fn frontend_trust_raced_delivery_for_test<F>(
        client_trust: Option<&crate::tls::ClientTrustSession>,
        op: F,
    ) -> Result<F::Output, FrontendAppSendRejectForTest>
    where
        F: std::future::Future,
    {
        crate::dtls::frontend_trust_raced_delivery_for_test(client_trust, op)
            .await
            .map_err(map_frontend_app_send_reject_for_test)
    }

    /// Bounded, credential-free reject strings. Must not contain identity,
    /// certificate, or absolute expiry values.
    pub fn frontend_app_send_reject_as_str_for_test(
        reject: FrontendAppSendRejectForTest,
    ) -> &'static str {
        crate::dtls::frontend_app_send_reject_as_str_for_test(match reject {
            FrontendAppSendRejectForTest::Expired => crate::dtls::FrontendAppSendReject::Expired,
            FrontendAppSendRejectForTest::Cancelled => {
                crate::dtls::FrontendAppSendReject::Cancelled
            }
            FrontendAppSendRejectForTest::Closed => crate::dtls::FrontendAppSendReject::Closed,
        })
    }

    /// Allocate a lock-free frontend session authorization deadline for tests.
    pub fn frontend_session_auth_deadline_for_test()
    -> crate::dtls::FrontendSessionAuthDeadlineForTest {
        crate::dtls::frontend_session_auth_deadline_for_test()
    }

    /// Publish one admitted authorization instant into the session deadline slot.
    pub fn publish_frontend_session_auth_deadline_for_test(
        auth_deadline: &crate::dtls::FrontendSessionAuthDeadlineForTest,
        at: tokio::time::Instant,
    ) {
        crate::dtls::publish_frontend_session_auth_deadline_for_test(auth_deadline, at);
    }

    /// Read the current monotonically-earliest session authorization deadline.
    pub fn read_frontend_session_auth_deadline_for_test(
        auth_deadline: &crate::dtls::FrontendSessionAuthDeadlineForTest,
    ) -> Option<tokio::time::Instant> {
        crate::dtls::read_frontend_session_auth_deadline_for_test(auth_deadline)
    }

    /// Encode a nanosecond offset from the session anchor for external tests.
    pub fn encode_frontend_session_auth_deadline_offset_for_test(offset_nanos: u128) -> u64 {
        crate::dtls::encode_frontend_session_auth_deadline_offset_for_test(offset_nanos)
    }

    /// Reconstruct a deadline instant from anchor + encoded offset for external tests.
    pub fn reconstruct_frontend_session_auth_deadline_for_test(
        anchor: tokio::time::Instant,
        encoded: u64,
    ) -> tokio::time::Instant {
        crate::dtls::reconstruct_frontend_session_auth_deadline_for_test(anchor, encoded)
    }

    /// Reconstruct a deadline instant from anchor + duration offset for external tests.
    pub fn reconstruct_frontend_session_auth_deadline_from_duration_for_test(
        anchor: tokio::time::Instant,
        offset: Duration,
    ) -> tokio::time::Instant {
        crate::dtls::reconstruct_frontend_session_auth_deadline_from_duration_for_test(
            anchor, offset,
        )
    }

    /// External coverage for the DTLS client-address metadata refusal
    /// diagnostic (issue #3289): drops are counted per refusal while the
    /// warning is rate-limited. See
    /// [`crate::dtls::dtls_datagram_metadata_refusal_accounting_for_test`].
    pub fn dtls_datagram_metadata_refusal_accounting_for_test(
        refusals_in_window: u64,
    ) -> Result<(u64, u64, u64), String> {
        crate::dtls::dtls_datagram_metadata_refusal_accounting_for_test(refusals_in_window)
    }

    /// External coverage for the frontend DTLS handshake-timeout diagnostic
    /// (GHSA-6j9w-xjqj-85x8): every abandoned handshake is counted while the
    /// warning is rate-limited to one record per window. See
    /// [`crate::dtls::dtls_handshake_timeout_warning_accounting_for_test`].
    pub fn dtls_handshake_timeout_warning_accounting_for_test(
        timeouts_in_window: u64,
    ) -> Result<(u64, u64, u64), String> {
        crate::dtls::dtls_handshake_timeout_warning_accounting_for_test(timeouts_in_window)
    }

    /// External coverage for the frontend DTLS per-source-IP pre-handshake
    /// bound (GHSA-cc8p-2cqj-7fgg). See
    /// [`crate::dtls::dtls_pre_handshake_per_source_ip_admission_for_test`].
    pub async fn dtls_pre_handshake_per_source_ip_admission_for_test(
        max_per_source: u64,
        attempts_from_one_source: u16,
    ) -> Result<(usize, usize, u64), String> {
        crate::dtls::dtls_pre_handshake_per_source_ip_admission_for_test(
            max_per_source,
            attempts_from_one_source,
        )
        .await
    }

    /// External coverage for the frontend DTLS opening-packet diagnostic: every
    /// failure is counted while the warning is rate-limited. See
    /// [`crate::dtls::dtls_unusable_client_hello_failures_for_test`].
    pub async fn dtls_unusable_client_hello_failures_for_test(
        sessions: u16,
    ) -> Result<u64, String> {
        crate::dtls::dtls_unusable_client_hello_failures_for_test(sessions).await
    }

    /// Observe Ferrum-managed DTLS loader key DER after zeroization and before
    /// the backing allocation is released (issue #3224 loader ownership path).
    pub fn load_dtls_certificate_with_rustls_key_drop_hook_for_test(
        cert_path: &str,
        key_path: &str,
        drop_hook: impl Fn(&[u8]) + Send + Sync + 'static,
    ) -> Result<dimpl::DtlsCertificateChain, anyhow::Error> {
        crate::dtls::load_dtls_certificate_with_key_drop_hook(
            cert_path,
            key_path,
            Some(std::sync::Arc::new(drop_hook)),
        )
    }

    pub fn udp_logging_dtls_send_timeout_requires_sender_reset_for_test() -> bool {
        crate::plugins::udp_logging::dtls_send_timeout_requires_sender_reset_for_test()
    }

    pub fn udp_logging_local_size_rejection_preserves_sender_for_test() -> bool {
        crate::plugins::udp_logging::local_size_rejection_preserves_sender_for_test()
    }

    pub fn udp_logging_transport_dtls_failure_requires_sender_reset_for_test() -> bool {
        crate::plugins::udp_logging::transport_dtls_failure_requires_sender_reset_for_test()
    }

    pub fn udp_logging_dtls_send_timeout_secs_for_test() -> u64 {
        crate::plugins::udp_logging::UDP_LOGGING_DTLS_SEND_TIMEOUT.as_secs()
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum EarlyUploadWaitError {
        TimedOut,
        DeadlineExceeded,
        Read,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EarlyUploadBoundKind {
        OperatorTimeout,
        RpcDeadline,
    }

    pub fn compose_early_upload_bound_for_test(
        absolute_deadline: Option<tokio::time::Instant>,
        operator_timeout_ms: u64,
    ) -> Option<(tokio::time::Instant, EarlyUploadBoundKind)> {
        crate::proxy::compose_early_upload_bound(absolute_deadline, operator_timeout_ms).map(
            |(deadline, kind)| {
                let kind = match kind {
                    crate::proxy::EarlyUploadBoundKind::OperatorTimeout => {
                        EarlyUploadBoundKind::OperatorTimeout
                    }
                    crate::proxy::EarlyUploadBoundKind::RpcDeadline => {
                        EarlyUploadBoundKind::RpcDeadline
                    }
                };
                (deadline, kind)
            },
        )
    }

    pub fn early_upload_phase_needs_fresh_drain_for_test(
        prebuffered_body: &Option<Vec<u8>>,
    ) -> bool {
        crate::proxy::early_upload_phase_needs_fresh_drain(prebuffered_body)
    }

    /// Public mirror of the crate-private direct-H2 upload gate decision.
    #[derive(Debug, PartialEq, Eq)]
    pub enum DirectH2UploadGateForTest {
        Forward,
        RequestBodyTooLarge,
        AuthorizationExpired,
        BackendWriteTimeout,
        FailClosed,
    }

    /// Public mirror of the crate-private upload-pump terminal state, limited to
    /// the variants the direct-H2 gate can observe through a join point.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum UploadPumpOutcomeForTest {
        Completed,
        SourceError,
        Cancelled,
        AuthorizationExpired,
        ConsumerGone,
        WriteTimeout,
    }

    /// Terminal outcome the size-limit adapter reports when it is dropped
    /// without ever having been polled to a terminal state. Hyper's HTTP/2
    /// client takes exactly that path for a known end-of-stream request body.
    pub fn request_body_drop_outcome_for_test(
        inner_is_end_stream: bool,
    ) -> crate::proxy::body::RequestBodyOutcome {
        crate::proxy::body::request_body_drop_outcome(inner_is_end_stream)
    }

    /// Gate a direct-H2 backend response on the terminal upload outcome plus the
    /// typed pump terminal. `None` models a completion sender dropped without
    /// reporting (or a pump that never ran).
    pub fn direct_h2_upload_gate_for_test(
        outcome: Option<crate::proxy::body::RequestBodyOutcome>,
        pump_outcome: Option<UploadPumpOutcomeForTest>,
        authorization_expired: bool,
    ) -> DirectH2UploadGateForTest {
        let pump = pump_outcome.map(upload_pump_outcome_from_test);
        match crate::proxy::classify_direct_h2_upload_outcome(outcome, pump, authorization_expired)
        {
            crate::proxy::DirectH2UploadGate::Forward => DirectH2UploadGateForTest::Forward,
            crate::proxy::DirectH2UploadGate::RequestBodyTooLarge => {
                DirectH2UploadGateForTest::RequestBodyTooLarge
            }
            crate::proxy::DirectH2UploadGate::AuthorizationExpired => {
                DirectH2UploadGateForTest::AuthorizationExpired
            }
            crate::proxy::DirectH2UploadGate::BackendWriteTimeout => {
                DirectH2UploadGateForTest::BackendWriteTimeout
            }
            crate::proxy::DirectH2UploadGate::FailClosed => DirectH2UploadGateForTest::FailClosed,
        }
    }

    fn upload_pump_outcome_from_test(
        outcome: UploadPumpOutcomeForTest,
    ) -> crate::proxy::upload_pump::UploadPumpOutcome {
        use crate::proxy::upload_pump::UploadPumpOutcome;
        match outcome {
            UploadPumpOutcomeForTest::Completed => UploadPumpOutcome::Completed,
            UploadPumpOutcomeForTest::SourceError => UploadPumpOutcome::SourceError,
            UploadPumpOutcomeForTest::Cancelled => UploadPumpOutcome::Cancelled,
            UploadPumpOutcomeForTest::AuthorizationExpired => {
                UploadPumpOutcome::AuthorizationExpired
            }
            UploadPumpOutcomeForTest::ConsumerGone => UploadPumpOutcome::ConsumerGone,
            UploadPumpOutcomeForTest::WriteTimeout => UploadPumpOutcome::WriteTimeout,
        }
    }

    /// Error class the direct-H2 fail-closed early-response refusal reports for
    /// the adapter's outcome, whether a gateway-owned pump fed that adapter, and
    /// the joined pump terminal.
    pub fn direct_h2_upload_refusal_error_class_for_test(
        body_outcome: Option<crate::proxy::body::RequestBodyOutcome>,
        upload_pumped: bool,
        pump_outcome: Option<UploadPumpOutcomeForTest>,
    ) -> crate::retry::ErrorClass {
        crate::proxy::upload_pump::early_response_upload_refusal_error_class(
            body_outcome,
            upload_pumped,
            pump_outcome.map(upload_pump_outcome_from_test),
        )
    }

    /// Public mirror of the crate-private attribution of a pre-response-head
    /// `send_request` failure on every HTTP/1.1 and HTTP/2 dispatcher (issue
    /// #6776).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PreHeaderSendTerminationForTest {
        Transport,
        ClientAbort,
        MalformedUpload,
        BackendWriteTimeout,
        AuthorizationExpired,
    }

    /// Public mirror of the crate-private typed client upload fault (issue
    /// #6776).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ClientUploadFaultForTest {
        Disconnected,
        Malformed,
    }

    fn client_upload_fault_from_test(
        fault: ClientUploadFaultForTest,
    ) -> crate::proxy::upload_pump::ClientUploadFault {
        use crate::proxy::upload_pump::ClientUploadFault;
        match fault {
            ClientUploadFaultForTest::Disconnected => ClientUploadFault::Disconnected,
            ClientUploadFaultForTest::Malformed => ClientUploadFault::Malformed,
        }
    }

    /// The typed fault the upload pump and the unpumped size-limit adapter
    /// record for a failed read of the client's upload.
    pub fn client_upload_error_fault_for_test(
        error: &(dyn std::error::Error + 'static),
    ) -> ClientUploadFaultForTest {
        match crate::proxy::upload_pump::client_upload_error_fault(error) {
            crate::proxy::upload_pump::ClientUploadFault::Disconnected => {
                ClientUploadFaultForTest::Disconnected
            }
            crate::proxy::upload_pump::ClientUploadFault::Malformed => {
                ClientUploadFaultForTest::Malformed
            }
        }
    }

    /// Record a buffered native-gRPC terminal's header status into transaction
    /// metadata, exactly as the generic dispatch handler does before it builds
    /// the terminal summary (issue #6776).
    pub fn record_buffered_native_grpc_header_status_for_test<MS: std::hash::BuildHasher>(
        metadata: &mut std::collections::HashMap<String, String, MS>,
        native_grpc_request: bool,
        response_is_buffered: bool,
        response_headers: &std::collections::HashMap<String, String>,
    ) {
        crate::proxy::record_buffered_native_grpc_header_status(
            metadata,
            native_grpc_request,
            response_is_buffered,
            response_headers,
        )
    }

    fn pre_header_send_termination_from_test(
        termination: PreHeaderSendTerminationForTest,
    ) -> crate::proxy::upload_pump::PreHeaderSendTermination {
        use crate::proxy::upload_pump::PreHeaderSendTermination;
        match termination {
            PreHeaderSendTerminationForTest::Transport => PreHeaderSendTermination::Transport,
            PreHeaderSendTerminationForTest::ClientAbort => PreHeaderSendTermination::ClientAbort,
            PreHeaderSendTerminationForTest::MalformedUpload => {
                PreHeaderSendTermination::MalformedUpload
            }
            PreHeaderSendTerminationForTest::BackendWriteTimeout => {
                PreHeaderSendTermination::BackendWriteTimeout
            }
            PreHeaderSendTerminationForTest::AuthorizationExpired => {
                PreHeaderSendTermination::AuthorizationExpired
            }
        }
    }

    /// How every HTTP/1.1 and HTTP/2 dispatcher attributes a `send_request`
    /// failure before the backend response head: whether the
    /// transport error proves the gateway's body ended the exchange, whether
    /// the authorization lifetime ended it, whether the transport read a
    /// streaming client body, whether a gateway-owned pump fed it, and the
    /// joined pump terminal, and the recorded typed client upload fault.
    pub fn pre_header_send_termination_for_test(
        gateway_ended_upload: bool,
        authorization_ended: bool,
        client_body_streamed: bool,
        upload_pumped: bool,
        pump_outcome: Option<UploadPumpOutcomeForTest>,
        client_fault: Option<ClientUploadFaultForTest>,
    ) -> PreHeaderSendTerminationForTest {
        use crate::proxy::upload_pump::PreHeaderSendTermination;
        match crate::proxy::upload_pump::pre_header_send_termination(
            gateway_ended_upload,
            authorization_ended,
            client_body_streamed,
            upload_pumped,
            pump_outcome.map(upload_pump_outcome_from_test),
            client_fault.map(client_upload_fault_from_test),
        ) {
            PreHeaderSendTermination::Transport => PreHeaderSendTerminationForTest::Transport,
            PreHeaderSendTermination::ClientAbort => PreHeaderSendTerminationForTest::ClientAbort,
            PreHeaderSendTermination::MalformedUpload => {
                PreHeaderSendTerminationForTest::MalformedUpload
            }
            PreHeaderSendTermination::BackendWriteTimeout => {
                PreHeaderSendTerminationForTest::BackendWriteTimeout
            }
            PreHeaderSendTermination::AuthorizationExpired => {
                PreHeaderSendTerminationForTest::AuthorizationExpired
            }
        }
    }

    /// Whether a hyper `send_request` failure is typed proof that the
    /// gateway's own request body ended the exchange (issue #6776).
    pub fn hyper_send_error_ended_by_gateway_upload_for_test(err: &hyper::Error) -> bool {
        crate::proxy::upload_pump::hyper_send_error_ended_by_gateway_upload(err)
    }

    /// The same proof for a transport that wraps hyper's error (reqwest).
    pub fn wrapped_send_error_ended_by_gateway_upload_for_test(
        err: &(dyn std::error::Error + 'static),
    ) -> bool {
        crate::proxy::upload_pump::wrapped_send_error_ended_by_gateway_upload(err)
    }

    /// Whether a failed read of the backend's response body names the backend
    /// as its cause, for an exchange whose client upload also failed.
    pub fn response_read_error_names_the_backend_for_test(
        err: &(dyn std::error::Error + 'static),
    ) -> bool {
        crate::proxy::upload_pump::response_read_error_names_the_backend(err)
    }

    /// The gRPC status and message a native gRPC dispatch answers when the
    /// client's own upload failed before the backend response head.
    pub fn grpc_client_upload_failure_terminal_for_test(disconnected: bool) -> (u32, &'static str) {
        crate::proxy::grpc_proxy::client_upload_failure_terminal(disconnected)
    }

    /// The dispatch response every HTTP/1.1 and HTTP/2 dispatcher returns for
    /// an attributed pre-response-head send failure.
    pub fn pre_header_upload_termination_response_for_test(
        termination: PreHeaderSendTerminationForTest,
        is_grpc_flavored: bool,
        resolved_ip: Option<String>,
    ) -> crate::retry::BackendResponse {
        crate::proxy::pre_header_upload_termination_response(
            "issue-6776-test",
            "test",
            pre_header_send_termination_from_test(termination),
            is_grpc_flavored,
            resolved_ip,
        )
    }

    /// Public mirror of the direct-H2 upload cancellation signal.
    #[derive(Debug, PartialEq, Eq)]
    pub enum UploadCancelSignalForTest {
        Cancelled,
        Idle,
    }

    /// Drive exactly one cancellation poll of a size-limited request body,
    /// using the same helper `SizeLimitedIncoming::poll_frame` calls.
    pub fn poll_upload_cancel_for_test(
        cancel: &mut Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> UploadCancelSignalForTest {
        match crate::proxy::body::poll_upload_cancel_once(cancel) {
            crate::proxy::body::UploadCancelSignal::Cancelled => {
                UploadCancelSignalForTest::Cancelled
            }
            crate::proxy::body::UploadCancelSignal::Idle => UploadCancelSignalForTest::Idle,
        }
    }

    /// A client request body that emits one DATA frame and then exactly one
    /// TRAILERS frame — the wire shape an attacker uses to smuggle reserved
    /// gateway assertions past the sanitized initial header block.
    struct RequestTrailerProbeBody {
        data: Option<bytes::Bytes>,
        trailers: Option<http::HeaderMap>,
    }

    impl http_body::Body for RequestTrailerProbeBody {
        type Data = bytes::Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, Self::Error>>> {
            if let Some(data) = self.data.take() {
                return std::task::Poll::Ready(Some(Ok(http_body::Frame::data(data))));
            }
            if let Some(trailers) = self.trailers.take() {
                return std::task::Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers))));
            }
            std::task::Poll::Ready(None)
        }
    }

    fn request_trailer_probe_map(trailers: &[(&str, &str)]) -> http::HeaderMap {
        let mut map = http::HeaderMap::with_capacity(trailers.len());
        for (name, value) in trailers {
            let name = http::HeaderName::from_bytes(name.as_bytes())
                .unwrap_or_else(|e| panic!("probe trailer name {name:?} is invalid: {e}"));
            let value = crate::util::http_headers::header_value_from_text(value)
                .unwrap_or_else(|e| panic!("probe trailer value {value:?} is invalid: {e}"));
            map.append(name, value);
        }
        map
    }

    fn sorted_trailer_entries(map: &http::HeaderMap) -> Vec<(String, String)> {
        let mut entries: Vec<(String, String)> = map
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        entries.sort();
        entries
    }

    /// The trailer block the backend would observe after the shared late
    /// request-trailer boundary runs, driven through the production applicator
    /// `crate::proxy::body::sanitize_backend_request_trailer_frame` (issue
    /// #4148).
    ///
    /// Sorted by `(name, value)` so assertions do not depend on `HeaderMap`
    /// hash order.
    pub fn sanitized_backend_request_trailer_frame(
        trailers: &[(&str, &str)],
    ) -> Vec<(String, String)> {
        let frame = http_body::Frame::trailers(request_trailer_probe_map(trailers));
        let sanitized = crate::proxy::body::sanitize_backend_request_trailer_frame(frame);
        match sanitized.into_trailers() {
            Ok(map) => sorted_trailer_entries(&map),
            Err(_) => panic!("the sanitized frame must still be a trailers frame"),
        }
    }

    /// The trailer block the backend would observe after the native HTTP/3
    /// relays' late boundary: the static filter
    /// (`sanitize_backend_request_trailers`) followed by the route's configured
    /// credential header locations
    /// (`strip_configured_credential_request_trailers`), exactly the two calls
    /// the H3 client relay, the H3 gRPC upload pump, and the H3-to-H2 bridge
    /// make.
    ///
    /// Sorted by `(name, value)`.
    pub fn sanitized_backend_request_trailers_for_route(
        trailers: &[(&str, &str)],
        credential_header_names: &[&str],
    ) -> Vec<(String, String)> {
        let names: Vec<String> = credential_header_names
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        let mut map = request_trailer_probe_map(trailers);
        crate::proxy::headers::sanitize_backend_request_trailers(&mut map);
        crate::proxy::headers::strip_configured_credential_request_trailers(&mut map, &names);
        sorted_trailer_entries(&map)
    }

    /// A DATA frame must cross the late request-trailer boundary byte-for-byte:
    /// the sanitizer is a trailer-only filter, never a body rewriter.
    pub fn sanitize_backend_request_trailer_frame_preserves_data(payload: &'static [u8]) -> bool {
        let frame = http_body::Frame::data(bytes::Bytes::from_static(payload));
        crate::proxy::body::sanitize_backend_request_trailer_frame(frame)
            .into_data()
            .is_ok_and(|data| data.as_ref() == payload)
    }

    /// Drive the REAL H1/H2 streaming request-body seam
    /// (`crate::proxy::body::UploadSource::poll_frame`) over a client body that
    /// ends in a TRAILERS frame, and report `(forwarded_data, trailers)` exactly
    /// as the backend transport would observe them (issue #4148).
    ///
    /// `SizeLimitedIncoming` (reqwest, direct HTTP/2 `Limited`, mesh-mTLS
    /// `Streaming`, Unix H1), `CountingIncoming` (unlimited reqwest), and
    /// `GrpcBody::Streaming` (the default native-gRPC fast path) all read their
    /// frames through this one seam, so this exercises the wiring those paths
    /// inherit rather than the predicate in isolation.
    pub async fn h1_h2_upload_source_forwarded_frames(
        payload: &'static [u8],
        trailers: &[(&str, &str)],
    ) -> (Vec<u8>, Vec<(String, String)>) {
        let body = RequestTrailerProbeBody {
            data: Some(bytes::Bytes::from_static(payload)),
            trailers: Some(request_trailer_probe_map(trailers)),
        };
        // `plan = None` / `write_timeout_ms = 0`: no authorization deadline and
        // no write watermark, so the pump is a plain bounded bridge and the only
        // behaviour under test is the trailer boundary.
        let (source, join) = crate::proxy::upload_pump::spawn_upload_pump(body, None, 0, false);
        let mut source = crate::proxy::body::UploadSource::Pumped(source);
        let mut forwarded_data = Vec::new();
        let mut forwarded_trailers = Vec::new();
        loop {
            let next = std::future::poll_fn(|cx| source.poll_frame(cx)).await;
            match next {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => forwarded_data.extend_from_slice(data.as_ref()),
                    Err(frame) => match frame.into_trailers() {
                        Ok(map) => forwarded_trailers.extend(sorted_trailer_entries(&map)),
                        Err(_) => panic!("unexpected non-data non-trailer frame"),
                    },
                },
                Some(Err(e)) => panic!("probe upload failed: {e}"),
                None => break,
            }
        }
        // Dropping the join disarms cancellation (a dropped sender is not a
        // cancellation), so the pump is never torn down mid-relay.
        drop(join);
        forwarded_trailers.sort();
        (forwarded_data, forwarded_trailers)
    }

    /// [`h1_h2_upload_source_forwarded_frames`] with a route's configured
    /// credential header locations, driven through
    /// `UploadSource::poll_frame_with_trailer_credentials` — the seam
    /// `SizeLimitedIncoming`, `CountingIncoming`, and `GrpcBody::Streaming`
    /// poll with the list `RequestContext::request_trailer_credential_header_names`
    /// hands them.
    pub async fn h1_h2_upload_source_forwarded_frames_for_route(
        payload: &'static [u8],
        trailers: &[(&str, &str)],
        credential_header_names: &[&str],
    ) -> (Vec<u8>, Vec<(String, String)>) {
        let names: Vec<String> = credential_header_names
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        let body = RequestTrailerProbeBody {
            data: Some(bytes::Bytes::from_static(payload)),
            trailers: Some(request_trailer_probe_map(trailers)),
        };
        let (source, join) = crate::proxy::upload_pump::spawn_upload_pump(body, None, 0, false);
        let mut source = crate::proxy::body::UploadSource::Pumped(source);
        let mut forwarded_data = Vec::new();
        let mut forwarded_trailers = Vec::new();
        loop {
            let next =
                std::future::poll_fn(|cx| source.poll_frame_with_trailer_credentials(cx, &names))
                    .await;
            match next {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => forwarded_data.extend_from_slice(data.as_ref()),
                    Err(frame) => match frame.into_trailers() {
                        Ok(map) => forwarded_trailers.extend(sorted_trailer_entries(&map)),
                        Err(_) => panic!("unexpected non-data non-trailer frame"),
                    },
                },
                Some(Err(e)) => panic!("probe upload failed: {e}"),
                None => break,
            }
        }
        drop(join);
        forwarded_trailers.sort();
        (forwarded_data, forwarded_trailers)
    }

    pub fn effective_request_body_limit_for_protocol_for_test(
        is_grpc_request: bool,
        http_limit: usize,
        grpc_limit: usize,
        plugin_limit: Option<usize>,
    ) -> usize {
        crate::proxy::effective_request_body_limit_for_protocol(
            is_grpc_request,
            http_limit,
            grpc_limit,
            plugin_limit,
        )
    }

    /// Fold a global body ceiling with a route/plugin ceiling exactly as every
    /// request path does (`GHSA-xrfj-852f-645j`).
    pub fn effective_request_body_limit_for_test(
        global_limit: usize,
        plugin_limit: Option<usize>,
    ) -> usize {
        crate::proxy::effective_request_body_limit(global_limit, plugin_limit)
    }

    /// Compose a phase's own buffering cap with the route ceiling.
    pub fn stricter_optional_limit_for_test(a: Option<usize>, b: Option<usize>) -> Option<usize> {
        crate::proxy::stricter_optional_limit(a, b)
    }

    /// Ceiling a *retained* (buffered) response body is collected under. A
    /// legacy `0` ("unlimited") folds to the fail-closed fallback rather than
    /// producing an unbounded buffer (`GHSA-pwcm-6rh8-f2gh`).
    pub fn buffered_response_body_ceiling_for_test(effective_limit: usize) -> usize {
        crate::proxy::response_buffer_budget::buffered_response_body_ceiling(effective_limit)
    }

    /// Blocks the aggregate buffered-response budget would expose for a given
    /// configuration, without touching the process-global budget.
    pub fn response_buffer_budget_blocks_for_test(
        fallback_per_response_bytes: usize,
        total_bytes: usize,
    ) -> usize {
        crate::proxy::response_buffer_budget::available_blocks_for_config(
            fallback_per_response_bytes,
            total_bytes,
        )
    }

    /// Granularity, in bytes, of one aggregate-budget block.
    pub const RESPONSE_BUFFER_RESERVATION_UNIT_BYTES: usize =
        crate::proxy::response_buffer_budget::RESERVATION_UNIT_BYTES;

    /// Conservative heap ceiling the representation gate reserves for one
    /// `gzip`/`x-gzip` decode pass before it constructs the decoder.
    pub const RESPONSE_DECODE_GZIP_SCRATCH_BYTES: usize =
        crate::plugins::charged_decode::GZIP_DECODER_SCRATCH_BYTES;

    /// Conservative heap ceiling the representation gate reserves for one `br`
    /// decode pass before it constructs the decoder.
    pub const RESPONSE_DECODE_BROTLI_SCRATCH_BYTES: usize =
        crate::plugins::charged_decode::BROTLI_DECODER_SCRATCH_BYTES;

    /// Conservative heap ceiling the charged content-coding chain reserves for
    /// one `zstd` decode pass before it constructs the decoder.
    pub const CHARGED_DECODE_ZSTD_SCRATCH_BYTES: usize =
        crate::plugins::charged_decode::ZSTD_DECODER_SCRATCH_BYTES;

    /// The `zstd` window cap (as a base-2 log) the charged chain enforces.
    pub const CHARGED_DECODE_ZSTD_WINDOW_LOG_MAX: u32 =
        crate::plugins::charged_decode::ZSTD_WINDOW_LOG_MAX;

    /// The output-buffer capacity the production decode ends up holding for a
    /// decoded body of `decoded_len` bytes under `limit`, computed with the
    /// production growth rule.
    ///
    /// External budget tests derive their brackets from this rather than from
    /// hardcoded block counts, so a change to the growth rule or to a codec's
    /// output size surfaces as a precise arithmetic mismatch instead of a
    /// seemingly flaky admission assertion.
    pub fn projected_decode_output_capacity_for_test(decoded_len: usize, limit: usize) -> usize {
        crate::plugins::charged_decode::projected_decode_output_capacity(decoded_len, limit)
    }

    /// The decode ceiling the gate applies when no smaller response-body limit
    /// is configured — the `limit` argument of
    /// [`projected_decode_output_capacity_for_test`] on a default deployment.
    pub const MAX_DECODED_RESPONSE_INSPECTION_BYTES: usize =
        crate::plugins::response_representation::MAX_DECODED_RESPONSE_INSPECTION_BYTES;

    /// Client-visible HTTP status for an aggregate-capacity refusal.
    pub const RESPONSE_BUFFER_OVERLOAD_STATUS: u16 =
        crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_STATUS;

    /// gRPC status for the same refusal.
    pub const RESPONSE_BUFFER_OVERLOAD_GRPC_STATUS: u32 =
        crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_GRPC_STATUS;

    /// Fixed, redaction-safe client body for the same refusal.
    pub const RESPONSE_BUFFER_OVERLOAD_BODY: &str =
        crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_BODY;

    /// Telemetry/retry class every transport uses for the same refusal.
    pub const RESPONSE_BUFFER_OVERLOAD_ERROR_CLASS: crate::retry::ErrorClass =
        crate::proxy::response_buffer_budget::RESPONSE_BUFFER_OVERLOAD_ERROR_CLASS;

    /// Ceiling a *retained* (buffered) REQUEST body is collected under. A
    /// legacy `0` ("unlimited") folds to the fail-closed fallback rather than
    /// producing an unbounded upload buffer (issue #4153).
    pub fn buffered_request_body_ceiling_for_test(effective_limit: usize) -> usize {
        crate::proxy::response_buffer_budget::buffered_request_body_ceiling(effective_limit)
    }

    /// Default fail-closed per-request ceiling for a `0` ("unlimited") limit.
    pub const DEFAULT_BUFFERED_REQUEST_FALLBACK_BYTES: usize =
        crate::proxy::response_buffer_budget::DEFAULT_BUFFERED_REQUEST_FALLBACK_BYTES;

    /// Default aggregate ceiling on concurrently buffered request bodies.
    pub const DEFAULT_REQUEST_BUFFER_TOTAL_BYTES: usize =
        crate::proxy::response_buffer_budget::DEFAULT_REQUEST_BUFFER_TOTAL_BYTES;

    /// Client-visible HTTP status for a buffered-REQUEST capacity refusal.
    pub const REQUEST_BUFFER_OVERLOAD_STATUS: u16 =
        crate::proxy::response_buffer_budget::REQUEST_BUFFER_OVERLOAD_STATUS;

    /// gRPC status for the same refusal.
    pub const REQUEST_BUFFER_OVERLOAD_GRPC_STATUS: u32 =
        crate::proxy::response_buffer_budget::REQUEST_BUFFER_OVERLOAD_GRPC_STATUS;

    /// Fixed, redaction-safe client body for the same refusal.
    pub const REQUEST_BUFFER_OVERLOAD_BODY: &str =
        crate::proxy::response_buffer_budget::REQUEST_BUFFER_OVERLOAD_BODY;

    /// Telemetry/retry class every request path uses for the same refusal.
    pub const REQUEST_BUFFER_OVERLOAD_ERROR_CLASS: crate::retry::ErrorClass =
        crate::proxy::response_buffer_budget::REQUEST_BUFFER_OVERLOAD_ERROR_CLASS;

    /// The reject headers the H1/H2 terminal-drain request-buffer capacity
    /// refusal hands the shared reject pipeline.
    pub fn request_buffer_capacity_reject_headers_for_test(
        is_grpc_request: bool,
    ) -> HashMap<String, String> {
        crate::proxy::request_buffer_capacity_reject_headers(is_grpc_request)
    }

    /// The request-buffer capacity refusal the backend-dispatch seams (mesh /
    /// Unix-socket body preparation, the H1/H2 retry/body-plugin collect, and
    /// the native-H3 backend collect) return for a frontend-classified request.
    pub fn request_buffer_capacity_backend_response_for_test(
        ctx: Option<&crate::plugins::RequestContext>,
        resolved_ip: Option<String>,
    ) -> crate::retry::BackendResponse {
        crate::proxy::request_buffer_capacity_backend_response(ctx, resolved_ip)
    }

    /// An isolated aggregate buffered-REQUEST budget built from the SAME
    /// [`crate::proxy::response_buffer_budget`] code the process-global one
    /// uses — same clamping, same non-blocking admission, same release-on-drop
    /// — but with its own semaphore, so external tests can observe admission
    /// and release deterministically under a parallel test binary (issue
    /// #4153).
    pub struct RequestBufferBudgetProbe(crate::proxy::response_buffer_budget::IsolatedBudget);

    /// An RAII claim on a [`RequestBufferBudgetProbe`], mirroring exactly what
    /// a buffered request path holds while it collects an upload. Dropping it
    /// returns the capacity. Publishing the collected bytes through
    /// [`Self::into_charged_bytes`] moves the charge onto those bytes so it is
    /// released when the last clone drops (issue #4231).
    pub struct RequestBufferPermitProbe(crate::proxy::response_buffer_budget::RequestBufferPermit);

    impl RequestBufferPermitProbe {
        /// Capacity this claim currently holds, in whole reservation blocks.
        pub fn reserved_bytes(&self) -> usize {
            self.0.reserved_bytes()
        }

        /// Move this claim onto a cheaply cloneable [`bytes::Bytes`] view of
        /// `data`, exactly as dispatch does after a governed collect (in-dispatch
        /// or pre-auth). The charge is released when the last clone drops
        /// (issue #4231). `None` is the fail-closed capacity refusal: the
        /// budget could not grow the charge to cover `data`, and both were
        /// dropped.
        pub fn into_charged_bytes(self, data: Vec<u8>) -> Option<bytes::Bytes> {
            self.0.into_charged_bytes(data)
        }
    }

    impl RequestBufferBudgetProbe {
        pub fn new(fallback_per_request_bytes: usize, total_bytes: usize) -> Self {
            Self(
                crate::proxy::response_buffer_budget::IsolatedBudget::new_request(
                    fallback_per_request_bytes,
                    total_bytes,
                ),
            )
        }

        /// Currently unreserved capacity, in bytes.
        pub fn available_bytes(&self) -> usize {
            self.0.available_bytes()
        }

        /// Retained-path ceiling for an effective per-request limit (`0` folds
        /// to the fail-closed fallback).
        pub fn buffered_request_body_ceiling(&self, effective_limit: usize) -> usize {
            self.0.buffered_request_body_ceiling(effective_limit)
        }

        /// A buffered-request charge of `bytes`, taken up front: the same
        /// permit type the production collectors grow and publish. `None` when
        /// the aggregate budget refuses.
        pub fn try_reserve(&self, bytes: usize) -> Option<RequestBufferPermitProbe> {
            self.0
                .try_reserve_request_permit(bytes)
                .map(RequestBufferPermitProbe)
        }

        /// The PRODUCTION buffered-request collector every H1/H2 collect and
        /// native-H3 drain uses, bound to this budget. Charges nothing until
        /// bytes are appended.
        pub fn collector(&self, effective_limit: usize) -> RequestBufferCollectorProbe {
            RequestBufferCollectorProbe(self.0.request_collector(effective_limit))
        }
    }

    /// Hold every block currently free in the PROCESS-GLOBAL buffered-request
    /// budget until the returned claim drops, so an in-process gateway's next
    /// buffered collect is refused on its first growth. The budget charges
    /// retained bytes, so this is how a functional test reaches the capacity
    /// refusal without uploading the whole budget. Process-global: only for a
    /// test that owns its process (nextest runs each test in its own).
    pub fn exhaust_process_request_buffer_budget_for_test() -> Option<RequestBufferPermitProbe> {
        use crate::proxy::response_buffer_budget::{
            BudgetRef, RequestBufferPermit, request_buffer_snapshot,
        };
        let available = request_buffer_snapshot().available_bytes;
        RequestBufferPermit::reserve_in(BudgetRef::request_buffer(), available)
            .map(RequestBufferPermitProbe)
    }

    /// The PRODUCTION buffered-request collector (`ChargedRequestCollector`),
    /// bound to a [`RequestBufferBudgetProbe`].
    pub struct RequestBufferCollectorProbe(
        crate::proxy::response_buffer_budget::ChargedRequestCollector,
    );

    impl RequestBufferCollectorProbe {
        /// Append one body chunk under the per-request ceiling and the
        /// aggregate budget, exactly as every buffered collect does per frame.
        pub fn append(&mut self, chunk: &[u8]) -> Result<(), ResponseBufferRetainRejection> {
            self.0
                .append(chunk)
                .map_err(ResponseBufferRetainRejection::from_internal)
        }

        /// Bytes collected so far.
        pub fn len(&self) -> usize {
            self.0.len()
        }

        pub fn is_empty(&self) -> bool {
            self.0.len() == 0
        }

        /// Capacity the charge currently covers, in bytes.
        pub fn reserved_bytes(&self) -> usize {
            self.0.reserved_bytes()
        }

        /// The collected body and its narrowed charge.
        pub fn finish(self) -> (Vec<u8>, RequestBufferPermitProbe) {
            let (body, permit) = self.0.finish();
            (body, RequestBufferPermitProbe(permit))
        }
    }

    /// Terminal outcome of the PRODUCTION buffered native-gRPC charged collect
    /// (`collect_grpc_upload`), projected from the crate-private error.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum GrpcChargedCollectOutcomeForTest {
        Collected(usize),
        ResourceExhausted(String),
        BufferCapacityExceeded,
        ClientDisconnected,
        Other,
    }

    /// Run the PRODUCTION buffered native-gRPC collect over `body` against an
    /// isolated buffered-request budget, with `max_grpc_recv_size_bytes` as the
    /// gRPC ceiling exactly as the proxy folds it.
    pub async fn collect_grpc_upload_for_test<B>(
        body: B,
        budget: &RequestBufferBudgetProbe,
        max_grpc_recv_size_bytes: usize,
    ) -> GrpcChargedCollectOutcomeForTest
    where
        B: http_body::Body<Data = bytes::Bytes, Error = crate::proxy::body::ProxyBodyError>,
    {
        use crate::proxy::grpc_proxy::{GrpcRequestBodyCollectError, collect_grpc_upload};
        let ceiling = budget
            .0
            .buffered_request_body_ceiling(max_grpc_recv_size_bytes);
        let collector = budget.0.request_collector(max_grpc_recv_size_bytes);
        match collect_grpc_upload(body, collector, ceiling, 0, None, None).await {
            Ok(collected) => GrpcChargedCollectOutcomeForTest::Collected(collected.body.len()),
            Err(GrpcRequestBodyCollectError::ResourceExhausted(message)) => {
                GrpcChargedCollectOutcomeForTest::ResourceExhausted(message)
            }
            Err(GrpcRequestBodyCollectError::BufferCapacityExceeded) => {
                GrpcChargedCollectOutcomeForTest::BufferCapacityExceeded
            }
            Err(GrpcRequestBodyCollectError::ClientDisconnected) => {
                GrpcChargedCollectOutcomeForTest::ClientDisconnected
            }
            Err(_) => GrpcChargedCollectOutcomeForTest::Other,
        }
    }

    /// Terminal outcome of the PRODUCTION H1/H2 charged request-body collect
    /// (`collect_charged_request_body`), projected from the crate-private
    /// types.
    pub enum ChargedRequestCollectOutcomeForTest {
        Collected {
            body: Vec<u8>,
            trailers: Option<hyper::HeaderMap>,
            permit: RequestBufferPermitProbe,
        },
        TooLarge,
        BufferCapacityExceeded,
        ClientDisconnected,
    }

    /// Run the PRODUCTION H1/H2 charged request-body collect over `body`
    /// against an isolated budget, so a test can hold collects open and
    /// observe what they charge.
    pub async fn collect_charged_request_body_for_test<B>(
        body: B,
        budget: &RequestBufferBudgetProbe,
        effective_limit: usize,
    ) -> ChargedRequestCollectOutcomeForTest
    where
        B: http_body::Body<Data = bytes::Bytes, Error = crate::proxy::body::ProxyBodyError>,
    {
        use crate::proxy::ChargedRequestCollectError;
        let collector = budget.0.request_collector(effective_limit);
        match crate::proxy::collect_charged_request_body(body, collector).await {
            Ok(collected) => ChargedRequestCollectOutcomeForTest::Collected {
                body: collected.body,
                trailers: collected.trailers,
                permit: RequestBufferPermitProbe(collected.permit),
            },
            Err(ChargedRequestCollectError::TooLarge) => {
                ChargedRequestCollectOutcomeForTest::TooLarge
            }
            Err(ChargedRequestCollectError::BufferCapacityExceeded) => {
                ChargedRequestCollectOutcomeForTest::BufferCapacityExceeded
            }
            Err(ChargedRequestCollectError::Body(_)) => {
                ChargedRequestCollectOutcomeForTest::ClientDisconnected
            }
        }
    }

    /// The pure early route-total preview (issue #6008), compiled from
    /// `plugins` (in execution order) exactly as one plugin-cache generation
    /// compiles it. Milliseconds from receipt, or `None` for no early bound.
    pub fn early_route_total_ms_for_test(
        plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        ctx: &crate::plugins::RequestContext,
        identity_ready: bool,
    ) -> Option<u64> {
        crate::plugins::early_route_total::EarlyRouteTotalPlan::compile(plugins)
            .select_ms(ctx, identity_ready)
    }

    /// The early route-total preview (issue #6008) exactly as an early
    /// collector reads it: through the request view of one plugin-cache
    /// generation, with the cache's own chain, finalizer, and deferred
    /// unmatched handling. Milliseconds from receipt, or `None`.
    pub fn plugin_cache_early_route_total_ms_for_test(
        cache: &crate::PluginCache,
        namespace: &str,
        proxy_id: &str,
        protocol: crate::plugins::ProxyProtocol,
        ctx: &crate::plugins::RequestContext,
        identity_ready: bool,
    ) -> Option<u64> {
        let view = cache.request_view(namespace, proxy_id, protocol);
        request_view_early_route_total_ms_for_test(&view, ctx, identity_ready)
    }

    /// [`plugin_cache_early_route_total_ms_for_test`] through a request view
    /// the caller already holds, so a test can pin one generation across a
    /// reload. Milliseconds from receipt, or `None`.
    pub fn request_view_early_route_total_ms_for_test(
        view: &crate::plugin_cache::PluginCacheRequestView,
        ctx: &crate::plugins::RequestContext,
        identity_ready: bool,
    ) -> Option<u64> {
        let at = view.early_route_total_at(ctx, identity_ready)?;
        let elapsed = at.duration_since(ctx.grpc_deadline_received_at);
        Some(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
    }

    /// Terminal outcome of one early (pre-`before_proxy`) H1/H2 body collect
    /// (issue #6008), projected from the crate-private error type.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EarlyBodyCollectOutcomeForTest {
        Collected(usize),
        TooLarge,
        ClientDisconnected,
        TimedOut,
        DeadlineExceeded,
        BufferCapacityExceeded,
        RouteDeadlineExceeded,
    }

    /// Run the PRODUCTION H1/H2 early collector over a real hyper request with
    /// an explicit RPC deadline and previewed route total.
    pub async fn buffer_early_request_body_for_test(
        request: hyper::Request<hyper::body::Incoming>,
        max_request_body_size_bytes: usize,
        request_body_read_timeout_ms: u64,
        rpc_deadline_at: Option<tokio::time::Instant>,
        route_deadline_at: Option<tokio::time::Instant>,
    ) -> EarlyBodyCollectOutcomeForTest {
        use crate::proxy::{ClientRequestBody, RequestBodyBufferError};
        let method = request.method().as_str().to_string();
        let headers: HashMap<String, String> = request
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                Some((name.as_str().to_string(), value.to_str().ok()?.to_string()))
            })
            .collect();
        match crate::proxy::buffer_request_body_for_before_proxy(
            request,
            &method,
            &headers,
            max_request_body_size_bytes,
            request_body_read_timeout_ms,
            rpc_deadline_at,
            route_deadline_at,
        )
        .await
        {
            Ok(ClientRequestBody::Buffered(buffered)) => {
                EarlyBodyCollectOutcomeForTest::Collected(buffered.body.len())
            }
            Ok(ClientRequestBody::Streaming(_)) => EarlyBodyCollectOutcomeForTest::Collected(0),
            Err(RequestBodyBufferError::TooLarge) => EarlyBodyCollectOutcomeForTest::TooLarge,
            Err(RequestBodyBufferError::ClientDisconnected(_)) => {
                EarlyBodyCollectOutcomeForTest::ClientDisconnected
            }
            Err(RequestBodyBufferError::TimedOut) => EarlyBodyCollectOutcomeForTest::TimedOut,
            Err(RequestBodyBufferError::DeadlineExceeded) => {
                EarlyBodyCollectOutcomeForTest::DeadlineExceeded
            }
            Err(RequestBodyBufferError::BufferCapacityExceeded) => {
                EarlyBodyCollectOutcomeForTest::BufferCapacityExceeded
            }
            Err(RequestBodyBufferError::RouteDeadlineExceeded) => {
                EarlyBodyCollectOutcomeForTest::RouteDeadlineExceeded
            }
        }
    }

    /// Terminal outcome of the PRODUCTION buffered native-gRPC request collect
    /// (`collect_grpc_request_body`), projected from the crate-private error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GrpcBufferedCollectOutcomeForTest {
        Collected(usize),
        ResourceExhausted,
        BufferCapacityExceeded,
        ClientDisconnected,
        TimedOut,
        DeadlineExceeded,
        AuthorizationExpired,
    }

    /// Run the PRODUCTION buffered native-gRPC collect over a real hyper
    /// request: unauthenticated and with no client RPC deadline.
    pub async fn collect_grpc_request_body_for_test(
        request: hyper::Request<hyper::body::Incoming>,
        max_grpc_recv_size_bytes: usize,
        request_body_read_timeout_ms: u64,
    ) -> GrpcBufferedCollectOutcomeForTest {
        use crate::proxy::grpc_proxy::GrpcRequestBodyCollectError;
        let collected = crate::proxy::grpc_proxy::collect_grpc_request_body_published(
            request,
            max_grpc_recv_size_bytes,
            request_body_read_timeout_ms,
            None,
            None,
        )
        .await;
        match collected {
            Ok((_, _, body)) => GrpcBufferedCollectOutcomeForTest::Collected(body.len()),
            Err(GrpcRequestBodyCollectError::ResourceExhausted(_)) => {
                GrpcBufferedCollectOutcomeForTest::ResourceExhausted
            }
            Err(GrpcRequestBodyCollectError::BufferCapacityExceeded) => {
                GrpcBufferedCollectOutcomeForTest::BufferCapacityExceeded
            }
            Err(GrpcRequestBodyCollectError::TimedOut) => {
                GrpcBufferedCollectOutcomeForTest::TimedOut
            }
            Err(GrpcRequestBodyCollectError::DeadlineExceeded) => {
                GrpcBufferedCollectOutcomeForTest::DeadlineExceeded
            }
            Err(GrpcRequestBodyCollectError::AuthorizationExpired(_)) => {
                GrpcBufferedCollectOutcomeForTest::AuthorizationExpired
            }
            Err(GrpcRequestBodyCollectError::ClientDisconnected) => {
                GrpcBufferedCollectOutcomeForTest::ClientDisconnected
            }
        }
    }

    /// Split a previewed route total as every early collector does: gRPC
    /// folds it into the RPC deadline, every other request keeps it apart.
    pub fn early_upload_deadlines_for_test(
        rpc_deadline_at: Option<tokio::time::Instant>,
        early_route_at: Option<tokio::time::Instant>,
        grpc_flavored: bool,
    ) -> (Option<tokio::time::Instant>, Option<tokio::time::Instant>) {
        crate::proxy::early_upload_deadlines(rpc_deadline_at, early_route_at, grpc_flavored)
    }

    /// The PRODUCTION native-H3 retained-upload collector (issue #6009),
    /// admitted against an isolated [`RequestBufferBudgetProbe`] so a test can
    /// observe admission, capped growth, and release deterministically.
    pub struct H3RetainedUploadProbe(crate::http3::server::H3RetainedUpload);

    impl H3RetainedUploadProbe {
        /// Open one upload exactly as every native-H3 drain site does: fold
        /// the effective limit to the retained ceiling. Nothing is charged
        /// until a DATA chunk is retained.
        pub fn admit(budget: &RequestBufferBudgetProbe, effective_limit: usize) -> Self {
            let ceiling = budget.0.buffered_request_body_ceiling(effective_limit);
            let upload =
                crate::http3::server::H3RetainedUpload::admit_in(budget.0.handle(), ceiling);
            Self(upload)
        }

        /// Append one DATA chunk. `TooLarge` is the `413` and
        /// `BudgetExhausted` the `503` (drop the probe either way).
        pub fn push(&mut self, chunk: &[u8]) -> Result<(), ResponseBufferRetainRejection> {
            self.0
                .push(chunk)
                .map_err(ResponseBufferRetainRejection::from_internal)
        }

        pub fn collected_len(&self) -> usize {
            self.0.collected_len()
        }

        pub fn reserved_bytes(&self) -> usize {
            self.0.reserved_bytes()
        }

        /// The collected body and its narrowed charge, as the drain hands them
        /// to the request handler.
        pub fn finish(self) -> (Vec<u8>, RequestBufferPermitProbe) {
            let (body, permit) = self.0.finish();
            (body, RequestBufferPermitProbe(permit))
        }

        /// Finish and publish the body for dispatch through the PRODUCTION
        /// native-H3 publication (`publish_h3_retained_body`): the charge
        /// moves onto the shared `Bytes` every attempt and retry replays.
        pub fn finish_and_publish(self) -> Option<bytes::Bytes> {
            let (body, permit) = self.0.finish();
            crate::http3::server::publish_h3_retained_body(body, Some(permit))
        }
    }

    /// What the shared charged content-coding chain decoder — the one
    /// `compression`'s opt-in `decompress_request` normalizer now runs
    /// (`GHSA-q76p-952x-7c3v`) — decided for one coding list, projected so
    /// external tests can assert on it without reaching into the crate-private
    /// error type.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ChargedCodingChainOutcome {
        /// Decoded under every bound, with the working-set charge released.
        Decoded(Vec<u8>),
        /// A coding token the strict decoder does not implement.
        Unsupported,
        /// Malformed, truncated, Large-Window Brotli, or trailing data.
        Malformed,
        /// Over a per-layer, cumulative, or amplification bound.
        TooLarge,
        /// The aggregate budget could not admit the decode's working set. The
        /// GATEWAY-local capacity terminal, deliberately not a byte fault.
        CapacityRefused,
    }

    /// Decode one canonical coding list through the PRODUCTION charged decoder,
    /// charged against an ISOLATED budget so a parallel test binary can observe
    /// admission and release deterministically.
    ///
    /// `codings` are lowercase tokens in APPLICATION order, exactly as
    /// `compression` hands them over after classification.
    pub fn decode_charged_coding_chain_in(
        probe: &ResponseBufferBudgetProbe,
        codings: &[String],
        body: &[u8],
        max_decoded_bytes: usize,
        max_cumulative_bytes: usize,
        max_amplification_ratio: u32,
    ) -> ChargedCodingChainOutcome {
        use crate::plugins::charged_decode::{
            ChargedDecodeError, decode_charged_content_coding_chain,
        };
        let limits = crate::plugins::utils::content_encoding::DecodeLimits {
            max_decoded_bytes,
            max_cumulative_bytes,
            // The caller bounds the layer COUNT before classification; this
            // decoder is handed an already-bounded list.
            max_codings: codings.len().max(1),
            max_amplification_ratio,
        };
        match decode_charged_content_coding_chain(codings, body, limits, probe.0.handle()) {
            Ok(plaintext) => ChargedCodingChainOutcome::Decoded(plaintext),
            Err(ChargedDecodeError::Unsupported) => ChargedCodingChainOutcome::Unsupported,
            Err(ChargedDecodeError::Malformed) => ChargedCodingChainOutcome::Malformed,
            Err(ChargedDecodeError::TooLarge) => ChargedCodingChainOutcome::TooLarge,
            Err(ChargedDecodeError::CapacityRefused) => ChargedCodingChainOutcome::CapacityRefused,
        }
    }

    /// Budget readings across one decoded request-body replacement.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DecodeChargeHandoffForTest {
        pub plaintext_capacity: usize,
        /// Available bytes once the decode returned its plaintext.
        pub available_after_decode: usize,
        /// Available bytes after the replacement scope handed the charge
        /// back, with the worker output still unconsumed.
        pub available_after_handoff: usize,
        /// Available bytes once the handed-off charge is released.
        pub available_after_release: usize,
    }

    /// Decode through the PRODUCTION charge-retaining decoder against an
    /// ISOLATED budget, then pass the decode charge through the PRODUCTION
    /// replacement scope exactly as a decoding normalizer does, holding the
    /// completed output across yields before it is consumed. `None` when the
    /// decode is refused.
    pub async fn decode_and_hand_off_charge_for_test(
        probe: &ResponseBufferBudgetProbe,
        codings: &[String],
        body: &[u8],
        max_decoded_bytes: usize,
    ) -> Option<DecodeChargeHandoffForTest> {
        use crate::plugins::charged_decode::decode_charged_content_coding_chain_with_charge;
        use crate::proxy::response_buffer_budget::{
            DecodeChargeHold, hand_off_replacement_decode_charge, with_replacement_decode_charge,
        };
        let limits = crate::plugins::utils::content_encoding::DecodeLimits {
            max_decoded_bytes,
            max_cumulative_bytes: max_decoded_bytes,
            max_codings: codings.len().max(1),
            max_amplification_ratio: 1024,
        };
        let (plaintext, charge) = decode_charged_content_coding_chain_with_charge(
            codings,
            body,
            limits,
            probe.0.handle(),
        )
        .ok()?;
        let available_after_decode = probe.available_bytes();
        let ((), handed_off) = with_replacement_decode_charge(async {
            tokio::task::yield_now().await;
            hand_off_replacement_decode_charge(DecodeChargeHold::new(charge));
            tokio::task::yield_now().await;
        })
        .await;
        let available_after_handoff = probe.available_bytes();
        drop(handed_off);
        let available_after_release = probe.available_bytes();
        Some(DecodeChargeHandoffForTest {
            plaintext_capacity: plaintext.capacity(),
            available_after_decode,
            available_after_handoff,
            available_after_release,
        })
    }

    /// Budget readings across the `compression` staged-plaintext handoff.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StagedDecodeChargeForTest {
        /// Available bytes while the plaintext is staged on the context.
        pub available_while_staged: usize,
        /// Available bytes after a context clone carrying it was dropped.
        pub available_after_clone_dropped: usize,
        /// Available bytes after the owning transform emitted the plaintext,
        /// with the handed-off charge still held by the replacement scope.
        pub available_after_emit: usize,
        /// Available bytes once that charge is released.
        pub available_after_release: usize,
    }

    /// Stage `staged_bytes` of plaintext on a request context with a decode
    /// charge taken from an ISOLATED budget, exactly as the `compression`
    /// fallback decode does, then emit it through the PRODUCTION replacement
    /// scope as its transform does.
    pub async fn staged_decode_charge_for_test(
        probe: &ResponseBufferBudgetProbe,
        staged_bytes: usize,
    ) -> Option<StagedDecodeChargeForTest> {
        use crate::proxy::response_buffer_budget::{
            DecodeChargeHold, hand_off_replacement_decode_charge, with_replacement_decode_charge,
        };
        let charge = probe.0.try_reserve(staged_bytes)?;
        let mut ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "POST".to_string(),
            "/upload".to_string(),
        );
        ctx.set_compression_staged_request_plaintext(
            vec![0u8; staged_bytes],
            DecodeChargeHold::new(charge),
        );
        let available_while_staged = probe.available_bytes();
        drop(ctx.clone());
        let available_after_clone_dropped = probe.available_bytes();
        let (plaintext, handed_off) = with_replacement_decode_charge(async {
            let (plaintext, decode_charge) = ctx.take_compression_staged_request_plaintext()?;
            hand_off_replacement_decode_charge(decode_charge);
            tokio::task::yield_now().await;
            Some(plaintext)
        })
        .await;
        let plaintext = plaintext?;
        let available_after_emit = probe.available_bytes();
        drop(handed_off);
        drop(plaintext);
        let available_after_release = probe.available_bytes();
        Some(StagedDecodeChargeForTest {
            available_while_staged,
            available_after_clone_dropped,
            available_after_emit,
            available_after_release,
        })
    }

    /// Undo a body's `Content-Encoding` exactly as `openapi_validator` does
    /// before schema validation, charged against an ISOLATED budget.
    ///
    /// On success returns the plaintext and the budget's available bytes
    /// measured WHILE the decoded body is still held (as during inspection).
    /// `Err(None)` is the decode-capacity refusal (the plugin's `503` capacity
    /// terminal); `Err(Some(detail))` is the fixed violation detail.
    pub fn openapi_validator_decode_body_in(
        probe: &ResponseBufferBudgetProbe,
        content_encoding: Option<&str>,
        body: &[u8],
        max_body_bytes: usize,
    ) -> Result<(Vec<u8>, usize), Option<String>> {
        crate::plugins::openapi_validator::decode_body_for_test(
            content_encoding,
            body,
            max_body_bytes,
            probe.0.handle(),
            |plaintext| (plaintext.to_vec(), probe.available_bytes()),
        )
    }

    /// The exact backend-request header filter the H3 cross-protocol bridge
    /// applies to both its plain and gRPC builders (issue #5110).
    pub fn cross_protocol_backend_header_is_stripped_for_test(name: &str) -> bool {
        crate::http3::cross_protocol::should_skip_cross_protocol_backend_header(name)
    }

    /// Whether an error class is neutral to circuit-breaker, passive-health, and
    /// adaptive-concurrency accounting.
    pub fn error_class_is_health_neutral_for_test(class: crate::retry::ErrorClass) -> bool {
        crate::proxy::backend_dispatch::client_side_no_backend_signal(Some(class))
    }

    /// Whether an error class is treated as a post-wire BACKEND failure (which
    /// shrinks adaptive concurrency and trips the breaker).
    pub fn error_class_is_backend_failure_for_test(class: crate::retry::ErrorClass) -> bool {
        crate::proxy::backend_dispatch::error_class_is_post_wire_backend_failure(Some(class))
    }

    /// Return the fail-closed direct-dispatch refusal for a retry target whose
    /// tags require a secure mesh transport.
    pub fn direct_http_mesh_transport_refusal_for_test(
        target: &crate::config::types::UpstreamTarget,
    ) -> Option<&'static str> {
        crate::proxy::backend_dispatch::direct_http_mesh_transport_refusal(Some(target))
    }

    /// Unix-only refusal the H3 plain / WebSocket bridges apply after mesh
    /// egress support (issue #3620). Mesh HBONE / Sidecar mTLS targets return
    /// `None` here — they are dispatchable through the shared pools.
    pub fn h3_bridge_transport_refusal_for_test(
        target: &crate::config::types::UpstreamTarget,
    ) -> Option<&'static str> {
        crate::proxy::backend_dispatch::h3_bridge_transport_refusal(Some(target))
    }

    /// Whether an H3 frontend can safely dispatch `target` (issue #3620).
    /// Unix-socket targets remain ineligible; mesh-tagged HBONE / Sidecar mTLS
    /// targets are eligible once the plain and WebSocket bridges share the
    /// H1/H2 mesh egress pools.
    pub fn h3_dispatch_target_eligible_for_test(
        target: &crate::config::types::UpstreamTarget,
    ) -> bool {
        crate::proxy::backend_dispatch::h3_dispatch_target_eligible(target)
    }

    /// Whether a plain-HTTP / WebSocket H3 attempt must ride mesh egress for
    /// `target` (issue #3620).
    pub fn target_requires_http_mesh_egress_for_test(
        target: &crate::config::types::UpstreamTarget,
    ) -> bool {
        crate::proxy::target_requires_http_mesh_egress(target)
    }

    /// Whether the H3→plain bridge should acquire the reqwest-only
    /// `http1MaxPendingRequests` slot (issue #3620). Mesh egress targets
    /// must never consult this lane; reqwest HTTP/1.1 direct targets keep
    /// the existing cap.
    pub fn h3_plain_http1_pending_gate_applies_for_test(
        mesh_egress_required: bool,
        reqwest_dispatch_is_http1_only: bool,
    ) -> bool {
        crate::proxy::h3_plain_http1_pending_gate_applies(
            mesh_egress_required,
            reqwest_dispatch_is_http1_only,
        )
    }

    /// Whether the inbound request may carry a request body, as the retry
    /// loop's replay gate evaluates it.
    pub fn inbound_request_may_carry_body_for_test(ctx: &crate::plugins::RequestContext) -> bool {
        crate::proxy::inbound_request_may_carry_body(ctx)
    }

    /// The exact replay-safety gate `handle_proxy_request_inner` applies at the top
    /// of its retry loop, covering the mesh, native-H3, and reqwest replay
    /// transports. `false` means the loop refuses to replay and surfaces the
    /// original backend failure instead.
    pub fn retry_replay_preserves_request_body_for_test(
        may_carry_body: bool,
        whole_body_was_read: bool,
    ) -> bool {
        crate::proxy::retry_replay_preserves_request_body(may_carry_body, whole_body_was_read)
    }

    /// An isolated aggregate retained-response budget built from the SAME
    /// [`crate::proxy::response_buffer_budget`] code the process-global one uses
    /// — same clamping, same non-blocking admission, same charge attachment —
    /// but with its own semaphore, so external tests can observe admission and
    /// release deterministically under a parallel test binary
    /// (`GHSA-pwcm-6rh8-f2gh`).
    pub struct ResponseBufferBudgetProbe(crate::proxy::response_buffer_budget::IsolatedBudget);

    /// A growing claim on a [`ResponseBufferBudgetProbe`], mirroring what a
    /// collector holds while it accumulates a retained body.
    pub struct ResponseBufferChargeProbe(
        crate::proxy::response_buffer_budget::ResponseBufferReservation,
    );

    impl ResponseBufferBudgetProbe {
        pub fn new(fallback_per_response_bytes: usize, total_bytes: usize) -> Self {
            Self(crate::proxy::response_buffer_budget::IsolatedBudget::new(
                fallback_per_response_bytes,
                total_bytes,
            ))
        }

        /// Currently unreserved capacity, in bytes.
        pub fn available_bytes(&self) -> usize {
            self.0.available_bytes()
        }

        /// Retained-path ceiling for an effective per-response limit (`0` folds
        /// to the fail-closed fallback).
        pub fn buffered_response_body_ceiling(&self, effective_limit: usize) -> usize {
            self.0.buffered_response_body_ceiling(effective_limit)
        }

        /// Charge `bytes` BEFORE allocating them — what the native-H3 and gRPC
        /// preallocation sites do. `None` when the budget refuses.
        pub fn try_reserve(&self, bytes: usize) -> Option<ResponseBufferChargeProbe> {
            self.0.try_reserve(bytes).map(ResponseBufferChargeProbe)
        }

        /// Grow an existing claim, as a collector does per chunk.
        pub fn grow(&self, charge: &mut ResponseBufferChargeProbe, bytes: usize) -> bool {
            self.0.grow(&mut charge.0, bytes)
        }

        /// Publish a retained body whose charge is attached to the returned
        /// `Bytes` — the production success path. `None` when the budget
        /// refuses. Every clone of the result shares the single charge, and the
        /// budget is returned only when the last clone drops.
        pub fn charge_retained_body(&self, data: Vec<u8>) -> Option<bytes::Bytes> {
            self.0.charge_retained_body(data)
        }

        /// Hand an existing claim to `data`, exactly as the collectors do on
        /// return. `None` when the claim does not cover the allocation's real
        /// CAPACITY — the publication gate that keeps a grown `Vec` from
        /// shipping bytes the budget never saw.
        pub fn attach(
            &self,
            data: Vec<u8>,
            charge: ResponseBufferChargeProbe,
        ) -> Option<bytes::Bytes> {
            crate::proxy::response_buffer_budget::charged_bytes(data, charge.0)
        }

        /// The PRODUCTION growing collector bound to this isolated budget —
        /// same ceiling folding, same charge-before-allocate growth, same
        /// capacity-gated publication.
        pub fn collector(&self, effective_limit: usize) -> ResponseBufferCollectorProbe<'_> {
            ResponseBufferCollectorProbe(self.0.collector(effective_limit))
        }

        /// The same collector with the preallocation hint the native-H3 and
        /// gRPC sites pass, charged before the allocation exists.
        pub fn collector_with_preallocation(
            &self,
            effective_limit: usize,
            hint: usize,
        ) -> Result<ResponseBufferCollectorProbe<'_>, ResponseBufferRetainRejection> {
            self.0
                .collector_with_preallocation(effective_limit, hint)
                .map(ResponseBufferCollectorProbe)
                .map_err(ResponseBufferRetainRejection::from_internal)
        }

        /// The PRODUCTION pre-allocation window a plugin-produced replacement
        /// body is charged out of. `None` when the budget cannot admit the
        /// window, which is what makes the refusal happen BEFORE the producer
        /// allocates.
        pub fn transform_window(
            &self,
            effective_limit: usize,
        ) -> Option<ResponseBufferTransformWindowProbe<'_>> {
            self.0
                .transform_window(effective_limit)
                .map(ResponseBufferTransformWindowProbe)
        }

        /// Charge a COPY that outlives the request which produced it — the
        /// `response_caching` entry body. `None` when the budget refuses, which
        /// is the signal to skip the store rather than retain uncharged bytes.
        pub fn charge_retained_copy(&self, data: &[u8]) -> Option<bytes::Bytes> {
            self.0.charge_retained_copy(data)
        }

        /// Drive the shared representation gate — the PRODUCTION
        /// `evaluate_response_body_policy_posture` plus the production
        /// `install_decoded_response_body` — with this isolated budget bound
        /// where the proxy binds the process-global one.
        ///
        /// This is the only way to observe the decode's aggregate accounting
        /// deterministically: the process-global semaphore is shared by every
        /// other test in a parallel binary, so an assertion about admission or
        /// release against it would be a race rather than a proof.
        ///
        /// On [`BufferedRepresentationOutcome::Decoded`] the decoded identity
        /// bytes have been installed into `response_body` and `response_headers`
        /// exactly as the proxy installs them, carrying the charge that is
        /// released when the last clone of those bytes drops.
        pub fn admit_buffered_representation(
            &self,
            plugins: &[Arc<dyn Plugin>],
            ctx: &mut crate::plugins::RequestContext,
            backend_origin: bool,
            response_status: u16,
            response_headers: &mut HashMap<String, String>,
            response_body: &mut bytes::Bytes,
        ) -> BufferedRepresentationOutcome {
            use crate::plugins::response_representation::{
                RepresentationOrigin, ResponseBodyPolicyPosture,
                evaluate_response_body_policy_posture, install_decoded_response_body,
            };

            let origin = if backend_origin {
                RepresentationOrigin::Backend
            } else {
                RepresentationOrigin::GatewayGenerated
            };
            let posture = evaluate_response_body_policy_posture(
                plugins,
                ctx,
                origin,
                response_status,
                response_headers,
                response_body,
                self.0.handle(),
            );
            match posture {
                ResponseBodyPolicyPosture::Unprotected => {
                    BufferedRepresentationOutcome::Unprotected
                }
                ResponseBodyPolicyPosture::CapacityRefused => {
                    BufferedRepresentationOutcome::CapacityRefused
                }
                ResponseBodyPolicyPosture::Reject(rejection) => {
                    BufferedRepresentationOutcome::Rejected(rejection.reason())
                }
                ResponseBodyPolicyPosture::Enforce { decoded } => match decoded {
                    None => BufferedRepresentationOutcome::EnforcedWithoutDecode,
                    Some(bytes) => {
                        // Same two outcomes the proxy distinguishes: an install
                        // whose charge does not cover the allocation installs
                        // nothing and becomes the capacity terminal.
                        if install_decoded_response_body(
                            ctx,
                            response_headers,
                            response_body,
                            bytes,
                        ) {
                            BufferedRepresentationOutcome::Decoded
                        } else {
                            BufferedRepresentationOutcome::CapacityRefused
                        }
                    }
                },
            }
        }
    }

    /// Charge a gRPC-Web plugin's text-mode request decode to `probe` instead
    /// of the process-global request-decode budget, so a test can drive the
    /// production capacity refusal without exhausting a shared budget.
    pub fn bind_grpc_web_request_decode_budget_for_test(
        plugin: &mut crate::plugins::grpc_web::GrpcWebPlugin,
        probe: &'static ResponseBufferBudgetProbe,
    ) {
        plugin.bind_request_decode_budget_for_test(probe.0.handle());
    }

    /// Charge a WAF's gRPC-Web text decodes and its copies of scanned bodies (both
    /// directions) to `probe`.
    pub fn bind_waf_body_budget_for_test(
        plugin: &mut crate::plugins::waf::Waf,
        probe: &'static ResponseBufferBudgetProbe,
    ) {
        plugin.bind_body_budget_for_test(probe.0.handle());
    }

    /// A decode charge a plugin handed to the replacement scope; released when
    /// this drops, as the transform chain drops it after covering the
    /// replacement.
    pub struct ReplacementDecodeChargeForTest(
        #[allow(dead_code)] crate::proxy::response_buffer_budget::DecodeChargeHold,
    );

    /// Run `future` inside the PRODUCTION replacement-decode scope the request
    /// transform chain wraps every transform in, returning its output and the
    /// decode charge it handed off, if any.
    pub async fn with_replacement_decode_charge_for_test<F>(
        future: F,
    ) -> (F::Output, Option<ReplacementDecodeChargeForTest>)
    where
        F: std::future::Future,
    {
        let (output, charge) =
            crate::proxy::response_buffer_budget::with_replacement_decode_charge(future).await;
        (output, charge.map(ReplacementDecodeChargeForTest))
    }

    /// What the shared REQUEST representation gate decided for one finalized
    /// backend-visible body, projected so external tests can assert on it
    /// without reaching into the crate-private posture.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FinalRequestRepresentationOutcome {
        /// Nothing to prove: either no configured final request-body policy
        /// claims these bytes, or they are already identity-coded.
        Inspectable,
        /// Claimed and decoded. Carries the plaintext the claiming hooks receive
        /// through `RequestContext::inspectable_final_request_body`.
        Decoded(Vec<u8>),
        /// Claimed and uninspectable, carrying the gate's low-cardinality reason.
        Rejected(&'static str),
        /// Claimed, but the aggregate request-decode budget could not admit the
        /// decode's working set. The GATEWAY-local capacity terminal, which is
        /// deliberately not a `Rejected` reason.
        CapacityRefused,
    }

    /// Drive the PRODUCTION request representation gate
    /// (`evaluate_final_request_body_posture`) over one finalized
    /// `(headers, body)` pair, charged against the process-global request-decode
    /// budget.
    ///
    /// This is the same call `run_final_request_body_hooks_with_provenance`
    /// makes immediately before the first final hook, so an assertion here is an
    /// assertion about the real fail-closed decision rather than a reimplemented
    /// one (`GHSA-3973-47g5-4mcx`).
    pub fn evaluate_final_request_representation(
        plugins: &[Arc<dyn Plugin>],
        ctx: &crate::plugins::RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> FinalRequestRepresentationOutcome {
        evaluate_final_request_representation_against(
            plugins,
            ctx,
            headers,
            body,
            crate::proxy::response_buffer_budget::BudgetRef::request_decode(),
        )
    }

    /// The same production gate, charged against an ISOLATED budget so a
    /// parallel test binary can observe admission and release deterministically
    /// without mutating the process-global semaphore under its neighbors.
    ///
    /// The staged plaintext is dropped before this returns on the `Decoded` arm
    /// (the projection copies the bytes out), so a caller that wants to assert
    /// the charge is HELD while the view is live must use
    /// [`ChargedRequestPlaintext`] instead.
    pub fn evaluate_final_request_representation_in(
        probe: &ResponseBufferBudgetProbe,
        plugins: &[Arc<dyn Plugin>],
        ctx: &crate::plugins::RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> FinalRequestRepresentationOutcome {
        evaluate_final_request_representation_against(plugins, ctx, headers, body, probe.0.handle())
    }

    fn evaluate_final_request_representation_against(
        plugins: &[Arc<dyn Plugin>],
        ctx: &crate::plugins::RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
        budget: crate::proxy::response_buffer_budget::BudgetRef<'_>,
    ) -> FinalRequestRepresentationOutcome {
        use crate::plugins::request_representation::{
            FinalRequestBodyPosture, evaluate_final_request_body_posture,
        };
        match evaluate_final_request_body_posture(plugins, ctx, headers, body, budget) {
            FinalRequestBodyPosture::Inspectable => FinalRequestRepresentationOutcome::Inspectable,
            FinalRequestBodyPosture::Decoded(plaintext) => {
                FinalRequestRepresentationOutcome::Decoded(plaintext.to_vec())
            }
            FinalRequestBodyPosture::Reject(rejection) => {
                FinalRequestRepresentationOutcome::Rejected(rejection.reason())
            }
            FinalRequestBodyPosture::CapacityRefused => {
                FinalRequestRepresentationOutcome::CapacityRefused
            }
        }
    }

    /// The gate's staged plaintext, still holding its aggregate-budget charge.
    ///
    /// Tests hold this to observe that the reservation is alive for exactly as
    /// long as the inspection view is readable, and that dropping it — the way
    /// every production disposal path does — returns the charge.
    pub struct ChargedRequestPlaintext(bytes::Bytes);

    impl ChargedRequestPlaintext {
        /// The staged plaintext bytes.
        pub fn as_bytes(&self) -> &[u8] {
            &self.0
        }

        /// Stage this view on a context exactly as the gate does, transferring
        /// the charge into the context.
        pub fn stage_on(self, ctx: &mut crate::plugins::RequestContext) {
            ctx.stage_governed_request_body_plaintext(self.0);
        }
    }

    /// Run the production gate against an isolated budget and RETAIN the charged
    /// plaintext, so a test can assert on the budget while the view is live.
    ///
    /// `None` for every non-`Decoded` posture; use
    /// [`evaluate_final_request_representation_in`] to assert on those.
    pub fn charged_request_plaintext_in(
        probe: &ResponseBufferBudgetProbe,
        plugins: &[Arc<dyn Plugin>],
        ctx: &crate::plugins::RequestContext,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Option<ChargedRequestPlaintext> {
        use crate::plugins::request_representation::{
            FinalRequestBodyPosture, evaluate_final_request_body_posture,
        };
        match evaluate_final_request_body_posture(plugins, ctx, headers, body, probe.0.handle()) {
            FinalRequestBodyPosture::Decoded(plaintext) => Some(ChargedRequestPlaintext(plaintext)),
            _ => None,
        }
    }

    /// Stage a plaintext view exactly as the gate stages it, so a test can call
    /// a plugin's final request-body hook and observe that it inspects the
    /// decoded document rather than the wire octets.
    ///
    /// This seam takes an UNCHARGED `Vec` on purpose: it exists to exercise
    /// plugin hooks against a known document, not to exercise the budget. Tests
    /// that assert on the budget go through [`charged_request_plaintext_in`].
    pub fn stage_final_request_body_plaintext(
        ctx: &mut crate::plugins::RequestContext,
        plaintext: Vec<u8>,
    ) {
        ctx.stage_governed_request_body_plaintext(bytes::Bytes::from(plaintext));
    }

    /// Clear a staged plaintext view exactly as the gate does at the start of
    /// every final-request-body hook run, so a test can observe that a retry or
    /// re-finalization releases the previous decode's charge.
    pub fn clear_final_request_body_plaintext(ctx: &mut crate::plugins::RequestContext) {
        ctx.clear_governed_request_body_plaintext();
    }

    /// Client-visible HTTP status for a request-decode capacity refusal.
    pub const REQUEST_DECODE_OVERLOAD_STATUS: u16 =
        crate::proxy::response_buffer_budget::REQUEST_DECODE_OVERLOAD_STATUS;

    /// gRPC status for the same refusal.
    pub const REQUEST_DECODE_OVERLOAD_GRPC_STATUS: u32 =
        crate::proxy::response_buffer_budget::REQUEST_DECODE_OVERLOAD_GRPC_STATUS;

    /// Fixed, redaction-safe client body for the same refusal.
    pub const REQUEST_DECODE_OVERLOAD_BODY: &str =
        crate::proxy::response_buffer_budget::REQUEST_DECODE_OVERLOAD_BODY;

    /// Fixed `grpc-message` for the same refusal.
    pub const REQUEST_DECODE_OVERLOAD_GRPC_MESSAGE: &str =
        crate::proxy::response_buffer_budget::REQUEST_DECODE_OVERLOAD_GRPC_MESSAGE;

    /// Fixed, redaction-safe client message for a request representation the
    /// gate could not reduce to plaintext.
    pub const REQUEST_REPRESENTATION_UNINSPECTABLE_MESSAGE: &str =
        crate::plugins::request_representation::REQUEST_REPRESENTATION_UNINSPECTABLE_MESSAGE;

    /// The decode ceiling the request gate applies when no smaller route
    /// request-body limit is active.
    pub const MAX_DECODED_REQUEST_INSPECTION_BYTES: usize =
        crate::plugins::request_representation::MAX_DECODED_REQUEST_INSPECTION_BYTES;

    /// The floor the request-decode budget is clamped to: `br` decoder scratch
    /// plus two decode ceilings, i.e. one worst-case governed request.
    pub const REQUEST_DECODE_WORST_CASE_PEAK_BYTES: usize =
        crate::proxy::response_buffer_budget::REQUEST_DECODE_WORST_CASE_PEAK_BYTES;

    /// What the shared representation gate decided for one buffered response,
    /// projected so external tests can assert on it without reaching into the
    /// crate-private posture.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BufferedRepresentationOutcome {
        /// No configured body policy claims these bytes — including the
        /// claim-WITHDRAWN case, where a decode ran, its plaintext proved the
        /// policy cannot act on it, and every byte and block the decode took was
        /// released again.
        Unprotected,
        /// Claimed and inspectable with no decode owed.
        EnforcedWithoutDecode,
        /// Claimed, decoded, and the identity bytes were installed as the
        /// client-visible body together with their aggregate-budget charge.
        Decoded,
        /// The aggregate retained-response budget could not admit the decode.
        /// The proxy answers this with the gateway-local transient-capacity
        /// terminal, never a backend representation error.
        CapacityRefused,
        /// Claimed and uninspectable, carrying the gate's low-cardinality
        /// reason.
        Rejected(&'static str),
    }

    impl ResponseBufferChargeProbe {
        /// Whole reserved blocks expressed in bytes.
        pub fn reserved_bytes(&self) -> usize {
            self.0.reserved_bytes()
        }
    }

    use crate::proxy::response_buffer_budget::RetainRejection as CrateRetainRejection;

    /// Why a retained allocation was refused, projected for external tests.
    ///
    /// The split is load-bearing: `TooLarge` is a BACKEND attribution
    /// (`ResponseBodyTooLarge`, which feeds passive health), `BudgetExhausted`
    /// is gateway-local transient capacity and must stay health-neutral
    /// (`GHSA-pwcm-6rh8-f2gh`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ResponseBufferRetainRejection {
        TooLarge,
        BudgetExhausted,
    }

    impl ResponseBufferRetainRejection {
        fn from_internal(rejection: CrateRetainRejection) -> Self {
            match rejection {
                CrateRetainRejection::TooLarge => Self::TooLarge,
                CrateRetainRejection::BudgetExhausted => Self::BudgetExhausted,
            }
        }
    }

    /// The PRODUCTION growing retained-response collector every buffered
    /// transport uses, bound to an isolated budget.
    pub struct ResponseBufferCollectorProbe<'a>(
        crate::proxy::response_buffer_budget::ChargedBodyCollector<'a>,
    );

    impl ResponseBufferCollectorProbe<'_> {
        /// Bytes collected so far (LENGTH, not capacity).
        pub fn len(&self) -> usize {
            self.0.len()
        }

        pub fn is_empty(&self) -> bool {
            self.0.len() == 0
        }

        /// Append one wire chunk under both bounds, exactly as every buffered
        /// transport does per frame.
        pub fn append(&mut self, chunk: &[u8]) -> Result<(), ResponseBufferRetainRejection> {
            self.0
                .append(chunk)
                .map_err(ResponseBufferRetainRejection::from_internal)
        }

        /// Publish, moving the charge into the returned handle. `None` when the
        /// charge does not cover the final CAPACITY.
        pub fn into_charged_bytes(self) -> Option<bytes::Bytes> {
            self.0.into_charged_bytes()
        }
    }

    /// The PRODUCTION pre-allocation window for plugin-produced replacement
    /// bodies, bound to an isolated budget.
    pub struct ResponseBufferTransformWindowProbe<'a>(
        crate::proxy::response_buffer_budget::ResponseTransformWindow<'a>,
    );

    impl ResponseBufferTransformWindowProbe<'_> {
        /// Bytes still reserved by the window.
        pub fn available_bytes(&self) -> usize {
            self.0.available_bytes()
        }

        /// The full window size, i.e. this response's retained ceiling.
        pub fn window_bytes(&self) -> usize {
            self.0.window_bytes()
        }

        /// The PRODUCTION precondition every producer invocation must clear:
        /// re-establish a full covering window after the previous replacement
        /// was installed. `false` is the signal to install the neutral capacity
        /// terminal INSTEAD of invoking the next producer.
        pub fn ensure_covering_window(&mut self) -> bool {
            self.0.ensure_covering_window()
        }

        /// The PRODUCTION bounded sink a producer builds its replacement
        /// through, sized to this window.
        pub fn sink(&self) -> BoundedResponseBodySinkProbe {
            BoundedResponseBodySinkProbe(self.0.sink())
        }

        /// Transfer the blocks covering `data` out of the window and publish it.
        /// `None` when the producer overran the window (i.e. the per-response
        /// retained ceiling), which is the fail-closed answer.
        pub fn charge(&mut self, data: Vec<u8>) -> Option<bytes::Bytes> {
            self.0.charge(data)
        }
    }

    /// The PRODUCTION ceiling-bounded replacement-body sink, so external tests
    /// can prove an over-ceiling output is refused DURING construction rather
    /// than allocated and rejected afterwards (`GHSA-pwcm-6rh8-f2gh`).
    pub struct BoundedResponseBodySinkProbe(
        crate::proxy::response_buffer_budget::BoundedResponseBodySink,
    );

    impl BoundedResponseBodySinkProbe {
        pub fn with_ceiling(ceiling: usize) -> Self {
            use crate::proxy::response_buffer_budget::BoundedResponseBodySink;
            Self(BoundedResponseBodySink::with_ceiling(ceiling))
        }

        pub fn ceiling(&self) -> usize {
            self.0.ceiling()
        }

        pub fn len(&self) -> usize {
            self.0.len()
        }

        /// Resident allocation capacity currently held by the sink.
        pub fn capacity(&self) -> usize {
            self.0.capacity()
        }

        pub fn is_empty(&self) -> bool {
            self.0.len() == 0
        }

        pub fn overflowed(&self) -> bool {
            self.0.overflowed()
        }

        /// `false` means the write was refused and nothing was appended.
        pub fn push(&mut self, bytes: &[u8]) -> bool {
            self.0.push(bytes)
        }

        /// The PRODUCTION reserve-then-fill seam a producer uses when it knows
        /// its output length before it can produce the bytes (a protobuf
        /// re-encode), so it writes into the sink's own buffer instead of
        /// building a complete replacement beside it.
        pub fn append_exact(&mut self, bytes: &[u8]) -> bool {
            self.append_declaring(bytes.len(), bytes)
        }

        /// The same seam driven by a `fill` that writes a length other than the
        /// one it was admitted for — which must fail closed rather than publish.
        ///
        /// The write mirrors what `prost::Message::encode` does with the limited
        /// target this seam hands out: check `remaining_mut()` first and refuse
        /// rather than write past the admitted room, so an over-declaring fill
        /// is an `Err` and an under-writing one is caught by the length check.
        pub fn append_declaring(&mut self, declared: usize, bytes: &[u8]) -> bool {
            self.0.append_with(declared, |buffer| {
                use bytes::BufMut;
                if buffer.remaining_mut() < bytes.len() {
                    return Err(());
                }
                buffer.put_slice(bytes);
                Ok::<(), ()>(())
            })
        }

        /// The same seam driven by a `fill` that FAILS.
        pub fn append_failing(&mut self, declared: usize) -> bool {
            self.0.append_with(declared, |_buffer| Err::<(), ()>(()))
        }

        /// The room the limited target actually admits, observed from inside
        /// `fill` — the proof that a producer cannot address more than the
        /// bytes it was admitted for.
        pub fn append_observing_room(&mut self, declared: usize) -> Option<usize> {
            let mut observed = None;
            let admitted = self.0.append_with(declared, |buffer| {
                use bytes::BufMut;
                observed = Some(buffer.remaining_mut());
                for _ in 0..declared {
                    buffer.put_u8(0);
                }
                Ok::<(), ()>(())
            });
            if admitted { observed } else { None }
        }

        pub fn finish(self) -> Option<Vec<u8>> {
            self.0.finish()
        }
    }

    /// The PRODUCTION bounded JSON materialisation every JSON-producing response
    /// transform goes through.
    pub fn bounded_json_response_body_for_test(
        value: &serde_json::Value,
        ceiling: usize,
    ) -> Option<Vec<u8>> {
        crate::proxy::response_buffer_budget::bounded_json_vec(value, ceiling)
    }

    /// The PRODUCTION precondition both buffered producer phases evaluate
    /// immediately before invoking a plugin's response-body producer hook.
    ///
    /// `None` means the hook is invoked. `Some(reason)` means it is NOT invoked
    /// and the phase installs the neutral capacity terminal instead — which is
    /// what makes "no producer ever allocates under a partial window" checkable
    /// deterministically against an isolated budget (`GHSA-pwcm-6rh8-f2gh`).
    pub fn admit_response_body_producer_for_test(
        production: crate::plugins::ResponseBodyProduction,
        window: Option<&mut ResponseBufferTransformWindowProbe<'_>>,
    ) -> Option<&'static str> {
        crate::plugins::admit_response_body_producer(production, window.map(|w| &mut w.0))
    }

    /// Refusal reason: a full covering window could not be re-established.
    pub const PRODUCER_REFUSED_WINDOW_UNAVAILABLE: &str =
        crate::plugins::PRODUCER_REFUSED_WINDOW_UNAVAILABLE;

    /// Refusal reason: the plugin declares no bounded replacement contract.
    pub const PRODUCER_REFUSED_UNDECLARED_CONTRACT: &str =
        crate::plugins::PRODUCER_REFUSED_UNDECLARED_CONTRACT;

    /// Install the gateway-local retained-response-capacity refusal exactly as
    /// the buffered normalize / transform phases do when the aggregate budget
    /// refuses a replacement allocation (`GHSA-pwcm-6rh8-f2gh`).
    pub fn install_response_buffer_capacity_refusal_for_test(
        ctx: &mut crate::plugins::RequestContext,
        response_status: &mut u16,
        response_headers: &mut std::collections::HashMap<String, String>,
        response_body: &mut bytes::Bytes,
    ) {
        crate::proxy::replace_buffered_response_with_capacity_refusal(
            ctx,
            response_status,
            response_headers,
            response_body,
            &[],
        );
    }

    /// The exact metadata key that stamps a request as a translated/retained
    /// gRPC-Web exchange, so a test can drive the gRPC-Web terminal shape through
    /// the same provenance the proxy uses.
    pub const GRPC_WEB_RETAINED_RESPONSE_CONTENT_TYPE_METADATA_KEY: &str =
        crate::plugins::grpc_web::META_GRPC_WEB_ORIGINAL_CT;

    /// Whether ANY active buffering plugin will let the shared retry refinement
    /// consider releasing this response.
    ///
    /// Retry-enabled dispatch buffers by default; this is the gate that decides
    /// whether the header-time release path is entered at all. A `false` here
    /// means every response stays fully buffered under retries, no matter what
    /// the per-response confirmation hook would have said
    /// (`GHSA-pwcm-6rh8-f2gh`).
    pub fn plugins_may_release_response_body_under_retries_for_test(
        plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        crate::proxy::plugins_may_release_response_body_under_retries(plugins, ctx)
    }

    /// The retry decision context every retry-enabled dispatch path builds before
    /// consulting the shared header-time refinement.
    pub fn retry_response_decision_context_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> crate::plugins::RequestContext {
        crate::proxy::retry_response_decision_context(ctx)
    }

    /// The shared header-time buffer -> stream refinement, driven exactly as
    /// every dispatch path drives it. Returns `true` when the response may
    /// stream (`GHSA-pwcm-6rh8-f2gh`).
    pub fn refine_stream_response_for_content_type_for_test(
        proxy: &crate::config::types::Proxy,
        plugins: &[std::sync::Arc<dyn crate::plugins::Plugin>],
        ctx: &crate::plugins::RequestContext,
        response_status: u16,
        response_headers: &HashMap<String, String>,
    ) -> bool {
        crate::proxy::refine_stream_response_for_content_type(
            false,
            proxy,
            plugins,
            Some(ctx),
            response_status,
            response_headers,
        )
    }

    /// The prospective retained length a collector computes ONCE and reuses for
    /// its ceiling check, its budget charge, and its allocation. Saturating, so
    /// a hostile length cannot wrap past a finite ceiling or panic a debug
    /// build (`GHSA-pwcm-6rh8-f2gh`).
    pub fn prospective_retained_len_for_test(current: usize, added: usize) -> usize {
        crate::proxy::response_buffer_budget::prospective_retained_len(current, added)
    }

    /// Canonical declared `Content-Length` from a raw header map, honoring
    /// standards-valid repeated identical values and refusing ambiguity.
    pub fn canonical_header_content_length_for_test(headers: &http::HeaderMap) -> Option<u64> {
        crate::proxy::canonical_header_content_length(headers)
    }

    /// One wire request-header block observed through both request-header
    /// representations (issue #6671).
    pub struct RequestHeaderPassthroughProbe {
        /// The map the eager routed path builds: materialization, the `Host`
        /// backfill from the request authority, then the hop re-assertion.
        pub eager: std::collections::HashMap<String, String>,
        /// The passthrough view rebuilt as a map.
        pub view_map: std::collections::HashMap<String, String>,
        /// The map a passthrough request holds after leaving the lane.
        pub rematerialized: std::collections::HashMap<String, String>,
        /// Every eager key and probe name reads the same through the view, the
        /// lookup trait, and the context accessor as through the eager map.
        pub lookups_match: bool,
        /// The view's length and entry count both equal the eager map's length.
        pub len_matches: bool,
        /// The view's `Connection`-listed names equal the eager map parse.
        pub connection_listed_matches: bool,
        /// Outbound headers built from the eager map, as sorted name/bytes pairs.
        pub eager_outbound: Vec<(String, Vec<u8>)>,
        /// Outbound headers built from the passthrough view.
        pub view_outbound: Vec<(String, Vec<u8>)>,
    }

    /// Drive `raw` through the eager routed materialization and through the
    /// passthrough lane, with `authority` as the request URI authority and
    /// `proxy_hops` as the re-asserted `X-Ferrum-Hops` count. `None` when the
    /// block is not passthrough-eligible.
    pub fn request_header_passthrough_probe_for_test(
        raw: http::HeaderMap,
        authority: Option<&str>,
        proxy_hops: Option<u8>,
        probe_names: &[&str],
    ) -> Option<RequestHeaderPassthroughProbe> {
        use crate::proxy::request_headers::{RequestHeaderLookup, RequestHeaders};

        fn new_ctx() -> crate::plugins::RequestContext {
            crate::plugins::RequestContext::new(
                "127.0.0.1".to_string(),
                "GET".to_string(),
                "/".to_string(),
            )
        }
        fn sorted(map: &http::HeaderMap) -> Vec<(String, Vec<u8>)> {
            let mut out: Vec<(String, Vec<u8>)> = map
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
                .collect();
            out.sort();
            out
        }

        let mut eager_ctx = new_ctx();
        eager_ctx.set_raw_headers(raw.clone());
        eager_ctx.materialize_headers();
        let mut eager = std::mem::take(&mut eager_ctx.headers);
        if !eager.contains_key("host")
            && let Some(authority) = authority
        {
            eager.insert("host".to_string(), authority.to_string());
        }
        crate::proxy::hop_limit::reassert_outbound_proxy_hops_in_map(proxy_hops, &mut eager);

        let mut ctx = new_ctx();
        ctx.set_raw_headers(raw);
        if !ctx.try_begin_request_header_passthrough(authority) {
            return None;
        }
        ctx.set_request_header_passthrough_proxy_hops(proxy_hops);
        let view = ctx.request_headers_view(None);
        let view_map = view.to_map().into_owned();
        let lookups_match = eager
            .keys()
            .map(String::as_str)
            .chain(probe_names.iter().copied())
            .all(|name| {
                let expected = eager.get(name).map(String::as_str);
                view.get(name) == expected
                    && view.request_header(name) == expected
                    && ctx.effective_request_header(name) == expected
            });
        let len_matches = view.len() == eager.len() && view.entries().count() == eager.len();
        let connection_listed_matches = view.connection_listed()
            == crate::proxy::headers::parse_connection_listed_from_str_map(&eager);
        let eager_outbound = sorted(&crate::proxy::outbound_request_headers_for_test(
            RequestHeaders::Materialized(&eager),
        ));
        let view_outbound = sorted(&crate::proxy::outbound_request_headers_for_test(view));
        ctx.end_request_header_passthrough();
        Some(RequestHeaderPassthroughProbe {
            eager,
            view_map,
            rematerialized: ctx.headers.clone(),
            lookups_match,
            len_matches,
            connection_listed_matches,
            eager_outbound,
            view_outbound,
        })
    }

    /// Attach `raw` and enter the request-header passthrough lane on `ctx`,
    /// leaving `ctx.headers` empty and unmaterialized just as `handle_proxy_request_inner`
    /// does for passthrough-eligible plugin chains.
    pub fn begin_request_header_passthrough_for_test(
        ctx: &mut crate::plugins::RequestContext,
        raw: http::HeaderMap,
        authority: Option<&str>,
    ) -> bool {
        ctx.set_raw_headers(raw);
        ctx.try_begin_request_header_passthrough(authority)
    }

    /// End the request-header passthrough lane on `ctx` and materialize the
    /// effective request header map (including strips and gateway assertions).
    pub fn end_request_header_passthrough_for_test(ctx: &mut crate::plugins::RequestContext) {
        ctx.end_request_header_passthrough();
    }

    /// Drive `raw` through both the eager path and the passthrough lane WITH
    /// stripped credential headers and gateway-asserted headers (`key_auth`
    /// passthrough overlay). Returns `None` if either the block is ineligible
    /// or any gateway-assertion value cannot forward unchanged.
    #[allow(clippy::too_many_arguments)]
    pub fn request_header_passthrough_overlay_probe_for_test(
        raw: http::HeaderMap,
        authority: Option<&str>,
        proxy_hops: Option<u8>,
        stripped_headers: &[&str],
        username: Option<&str>,
        custom_id: Option<&str>,
        identity: Option<&str>,
        geo_country: Option<&str>,
        probe_names: &[&str],
    ) -> Option<RequestHeaderPassthroughProbe> {
        use crate::proxy::request_headers::{RequestHeaderLookup, RequestHeaders};

        fn new_ctx() -> crate::plugins::RequestContext {
            crate::plugins::RequestContext::new(
                "127.0.0.1".to_string(),
                "GET".to_string(),
                "/".to_string(),
            )
        }
        fn sorted(map: &http::HeaderMap) -> Vec<(String, Vec<u8>)> {
            let mut out: Vec<(String, Vec<u8>)> = map
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
                .collect();
            out.sort();
            out
        }

        let mut eager_ctx = new_ctx();
        eager_ctx.set_raw_headers(raw.clone());
        eager_ctx.materialize_headers();
        let mut eager = std::mem::take(&mut eager_ctx.headers);
        if !eager.contains_key("host")
            && let Some(authority) = authority
        {
            eager.insert("host".to_string(), authority.to_string());
        }
        for name in stripped_headers {
            crate::proxy::headers::remove_backend_equivalent_request_headers(&mut eager, name);
        }
        if let Some(u) = username {
            eager.insert("x-consumer-username".to_string(), u.to_string());
            if let Some(c) = custom_id {
                eager.insert("x-consumer-custom-id".to_string(), c.to_string());
            }
        }
        if let Some(id) = identity {
            eager.insert("x-authenticated-identity".to_string(), id.to_string());
        }
        if let Some(geo) = geo_country {
            eager.insert("x-geo-country".to_string(), geo.to_string());
        }
        crate::proxy::hop_limit::reassert_outbound_proxy_hops_in_map(proxy_hops, &mut eager);

        let mut ctx = new_ctx();
        ctx.set_raw_headers(raw);
        if !ctx.try_begin_request_header_passthrough(authority) {
            return None;
        }
        ctx.set_request_header_passthrough_proxy_hops(proxy_hops);
        if !stripped_headers.is_empty() {
            ctx.set_request_header_passthrough_stripped_headers(std::sync::Arc::new(
                stripped_headers.iter().map(|s| (*s).to_string()).collect(),
            ));
        }
        if !ctx.try_set_request_header_passthrough_gateway_assertions(
            username,
            custom_id,
            identity,
            geo_country,
        ) {
            return None;
        }
        let view = ctx.request_headers_view(None);
        let view_map = view.to_map().into_owned();
        let lookups_match = eager
            .keys()
            .map(String::as_str)
            .chain(stripped_headers.iter().copied())
            .chain(probe_names.iter().copied())
            .all(|name| {
                let expected = eager.get(name).map(String::as_str);
                view.get(name) == expected
                    && view.request_header(name) == expected
                    && ctx.effective_request_header(name) == expected
            });
        let len_matches = view.len() == eager.len() && view.entries().count() == eager.len();
        let connection_listed_matches = view.connection_listed()
            == crate::proxy::headers::parse_connection_listed_from_str_map(&eager);
        let eager_outbound = sorted(&crate::proxy::outbound_request_headers_for_test(
            RequestHeaders::Materialized(&eager),
        ));
        let view_outbound = sorted(&crate::proxy::outbound_request_headers_for_test(view));
        ctx.end_request_header_passthrough();
        Some(RequestHeaderPassthroughProbe {
            eager,
            view_map,
            rematerialized: ctx.headers.clone(),
            lookups_match,
            len_matches,
            connection_listed_matches,
            eager_outbound,
            view_outbound,
        })
    }

    /// Sorted wire `(lowercase-name, raw-bytes)` pairs used by header-parity tests.
    pub type WireHeaderList = Vec<(String, Vec<u8>)>;

    /// Compare [`crate::proxy::build_direct_grpc_passthrough_headers`] over a
    /// passthrough view against the materialized native-gRPC path
    /// (`apply_effective_backend_scheme_headers` +
    /// `merge_proxy_headers_and_strip_for_grpc`). Returns `None` when `raw` is
    /// ineligible for request-header passthrough or a gateway assertion cannot
    /// forward unchanged.
    #[allow(clippy::too_many_arguments)]
    pub fn direct_grpc_passthrough_headers_parity_for_test(
        raw: http::HeaderMap,
        authority: Option<&str>,
        proxy_hops: Option<u8>,
        stripped_headers: &[&str],
        username: Option<&str>,
        custom_id: Option<&str>,
        identity: Option<&str>,
        geo_country: Option<&str>,
        client_ip: &str,
        peer_ip: &str,
        trusted_proxies: &crate::proxy::client_ip::TrustedProxies,
        request_is_secure: bool,
        add_forwarded_header: bool,
    ) -> Option<(WireHeaderList, WireHeaderList)> {
        fn sorted(map: &http::HeaderMap) -> WireHeaderList {
            let mut out: WireHeaderList = map
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
                .collect();
            out.sort();
            out
        }

        // Materialized baseline path.
        let mut eager_ctx = crate::plugins::RequestContext::new(
            client_ip.to_string(),
            "POST".to_string(),
            "/pkg.Svc/Method".to_string(),
        );
        eager_ctx.set_raw_headers(raw.clone());
        eager_ctx.materialize_headers();
        let mut eager_map = std::mem::take(&mut eager_ctx.headers);
        if !eager_map.contains_key("host")
            && let Some(authority) = authority
        {
            eager_map.insert("host".to_string(), authority.to_string());
        }
        for name in stripped_headers {
            crate::proxy::headers::remove_backend_equivalent_request_headers(&mut eager_map, name);
        }
        if let Some(u) = username {
            eager_map.insert("x-consumer-username".to_string(), u.to_string());
            if let Some(cid) = custom_id {
                eager_map.insert("x-consumer-custom-id".to_string(), cid.to_string());
            }
        }
        if let Some(id) = identity {
            eager_map.insert("x-authenticated-identity".to_string(), id.to_string());
        }
        if let Some(geo) = geo_country {
            eager_map.insert("x-geo-country".to_string(), geo.to_string());
        }
        crate::proxy::hop_limit::reassert_outbound_proxy_hops_in_map(proxy_hops, &mut eager_map);
        crate::proxy::apply_effective_backend_scheme_headers(
            &mut eager_map,
            client_ip,
            peer_ip,
            trusted_proxies,
            request_is_secure,
            add_forwarded_header,
        );
        let mut eager_wire = raw.clone();
        crate::proxy::headers::merge_proxy_headers_and_strip_for_grpc(&mut eager_wire, &eager_map);

        // Passthrough fast path.
        let mut pt_ctx = crate::plugins::RequestContext::new(
            client_ip.to_string(),
            "POST".to_string(),
            "/pkg.Svc/Method".to_string(),
        );
        pt_ctx.set_raw_headers(raw);
        if !pt_ctx.try_begin_request_header_passthrough(authority) {
            return None;
        }
        pt_ctx.set_request_header_passthrough_proxy_hops(proxy_hops);
        if !stripped_headers.is_empty() {
            pt_ctx.set_request_header_passthrough_stripped_headers(std::sync::Arc::new(
                stripped_headers.iter().map(|s| (*s).to_string()).collect(),
            ));
        }
        if !pt_ctx.try_set_request_header_passthrough_gateway_assertions(
            username,
            custom_id,
            identity,
            geo_country,
        ) {
            return None;
        }
        let view = pt_ctx.request_headers_view(None);
        let passthrough_wire = crate::proxy::build_direct_grpc_passthrough_headers(
            &view,
            client_ip,
            peer_ip,
            trusted_proxies,
            request_is_secure,
            add_forwarded_header,
        );
        Some((sorted(&eager_wire), sorted(&passthrough_wire)))
    }

    /// Expose the authorization-terminal native-gRPC classifier and passthrough
    /// credential-strip helper for regression testing (verifies hiding
    /// `content-type` via passthrough `key_auth` does not downgrade an admitted
    /// native gRPC request to an HTTP 401 terminal).
    pub fn set_request_header_passthrough_stripped_headers_for_test(
        ctx: &mut crate::plugins::RequestContext,
        stripped: &[&str],
    ) {
        ctx.set_request_header_passthrough_stripped_headers(std::sync::Arc::new(
            stripped.iter().map(|s| (*s).to_string()).collect(),
        ));
    }

    pub fn auth_terminal_classifies_native_grpc_for_test(
        ctx: &crate::plugins::RequestContext,
    ) -> bool {
        crate::proxy::is_native_grpc_request(ctx)
    }

    /// Return `(prebuilt_count, materialized_count)` for native gRPC dispatches
    /// on this specific [`crate::proxy::ProxyState`] in debug builds so
    /// integration tests can prove passthrough execution without cross-test
    /// interference.
    #[cfg(debug_assertions)]
    pub fn proxy_state_grpc_dispatch_mode_counts_for_test(
        state: &crate::proxy::ProxyState,
    ) -> (u64, u64) {
        (
            state
                .grpc_pool
                .streaming_prebuilt_dispatches
                .load(std::sync::atomic::Ordering::Relaxed),
            state
                .grpc_pool
                .materialized_dispatches
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Compare the deferred `HeaderMap` streaming response-header lane against
    /// the materialized `HashMap` round-trip. Returns `None` when
    /// `response_headers_passthrough_eligible` rejects `raw`.
    pub fn response_header_passthrough_parity_for_test(
        raw: http::HeaderMap,
        status: u16,
        via: Option<&str>,
        alt_svc: Option<&str>,
    ) -> Option<(WireHeaderList, WireHeaderList)> {
        use crate::proxy::headers::{
            ClientResponseFraming, apply_sanitized_response_headers,
            response_headers_passthrough_eligible, sanitize_client_response_header_map_for_wire,
            strip_gateway_owned_diagnostic_response_headers,
        };

        if !response_headers_passthrough_eligible(&raw) {
            return None;
        }

        fn sorted(map: &http::HeaderMap) -> Vec<(String, Vec<u8>)> {
            let mut out: Vec<(String, Vec<u8>)> = map
                .iter()
                .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
                .collect();
            out.sort();
            out
        }

        let framing = ClientResponseFraming::Streaming;

        let mut map = std::collections::HashMap::new();
        crate::proxy::collect_hyper_response_headers(&raw, &mut map);
        strip_gateway_owned_diagnostic_response_headers(&mut map);
        let mut builder = http::Response::builder().status(status);
        builder = apply_sanitized_response_headers(builder, &mut map, framing);
        if let Some(alt_svc) = alt_svc
            && let Ok(value) = crate::util::http_headers::header_value_from_text(alt_svc)
        {
            builder = builder.header(http::header::ALT_SVC, value);
        }
        if let Some(via) = via
            && let Ok(value) = crate::util::http_headers::header_value_from_text(via)
        {
            builder = builder.header(http::header::VIA, value);
        }
        let materialized_resp = builder
            .body(())
            .expect("materialized response builder must succeed");

        let mut deferred = raw;
        sanitize_client_response_header_map_for_wire(&mut deferred, framing);
        if let Some(alt_svc) = alt_svc
            && let Ok(value) = crate::util::http_headers::header_value_from_text(alt_svc)
        {
            deferred.append(http::header::ALT_SVC, value);
        }
        if let Some(via) = via
            && let Ok(value) = crate::util::http_headers::header_value_from_text(via)
        {
            deferred.append(http::header::VIA, value);
        }

        Some((sorted(materialized_resp.headers()), sorted(&deferred)))
    }

    /// Compare `preserved_response_content_length` (materialized map) against
    /// `preserved_response_content_length_from_header_map` (deferred lane) for
    /// the same backend header block and status.
    pub fn preserved_response_content_length_parity_for_test(
        raw: http::HeaderMap,
        status: u16,
    ) -> (Option<u64>, Option<u64>) {
        let mut map = std::collections::HashMap::new();
        crate::proxy::collect_hyper_response_headers(&raw, &mut map);
        let materialized = crate::proxy::headers::preserved_response_content_length(&map, status);
        let deferred =
            crate::proxy::headers::preserved_response_content_length_from_header_map(&raw, status);
        (materialized, deferred)
    }

    /// Prove that cloning a `RequestContext` before its lazy
    /// `StreamAuthTerminationLatch` is initialized still shares the exact same
    /// underlying `Arc`-backed handle.
    pub fn cloned_request_context_shares_lazy_auth_latch_for_test() -> bool {
        use crate::proxy::auth_lifetime::{StreamAuthProtocolFamily, StreamAuthTermination};

        let ctx = crate::plugins::RequestContext::new(
            "127.0.0.1".to_string(),
            "GET".to_string(),
            "/".to_string(),
        );
        let cloned = ctx.clone();
        let _ = cloned.authorization_termination_latch().record_once(
            StreamAuthTermination::CredentialExpired,
            StreamAuthProtocolFamily::Http,
        );
        ctx.observed_authorization_termination() == Some(StreamAuthTermination::CredentialExpired)
    }

    /// Canonical declared `Content-Length` from a comma-folded header map.
    pub fn canonical_header_content_length_from_map_for_test(
        headers: &std::collections::HashMap<String, String>,
    ) -> Option<u64> {
        crate::proxy::canonical_header_content_length_from_map(headers)
    }

    /// Whether a streaming response must wrap the size-limited adapter, using
    /// the trusted backend-observed length captured before `after_proxy`.
    pub fn streaming_response_requires_size_limit_for_test(
        max_response_body_size_bytes: usize,
        trusted_backend_content_length: Option<u64>,
    ) -> bool {
        crate::proxy::streaming_response_requires_size_limit(
            max_response_body_size_bytes,
            trusted_backend_content_length,
        )
    }

    /// The length a streamed, unmodified HTTP/1.x backend body may advertise
    /// to the client (issue #5588).
    pub fn passthrough_streaming_content_length_for_test(
        backend_version: http::Version,
        decoder_length: Option<u64>,
        trusted_backend_content_length: Option<u64>,
        declared_after_hooks: Option<u64>,
        response_status: u16,
        client_grpc_deadline: bool,
    ) -> Option<u64> {
        crate::proxy::passthrough_streaming_content_length(
            backend_version,
            decoder_length,
            trusted_backend_content_length,
            declared_after_hooks,
            response_status,
            client_grpc_deadline,
        )
    }

    /// Whether a streaming reqwest response may skip the coalescing adapter
    /// entirely (issue #5588). A configured aggregation window must count as a
    /// reason to coalesce, or the window is inert in the default configuration.
    pub fn streaming_response_takes_direct_fast_path_for_test(
        response_buffer_cutoff_bytes: usize,
        max_response_body_size_bytes: usize,
        coalesce_flush: Option<std::time::Duration>,
    ) -> bool {
        crate::proxy::streaming_response_takes_direct_fast_path(
            response_buffer_cutoff_bytes,
            max_response_body_size_bytes,
            coalesce_flush,
        )
    }

    /// The response-coalescing window after the idle-read-timeout clamp
    /// (issue #5588).
    pub fn coalesce_flush_window_for_test(
        flush_ms: u64,
        read_timeout_ms: u64,
    ) -> Option<std::time::Duration> {
        crate::proxy::coalesce_flush_window(flush_ms, read_timeout_ms)
    }

    /// The `StreamingH2` response-arm regime (issue #5588), as
    /// `(read_timeout_ms, total_deadline, coalesce_flush, h1_backend)`.
    pub fn streaming_h2_body_regime_for_test(
        backend_version: http::Version,
        pool_http1_direct: bool,
        grpc_request_deadline: Option<tokio::time::Instant>,
        read_timeout_ms: u64,
        coalesce_flush_ms: u64,
    ) -> (
        u64,
        Option<tokio::time::Instant>,
        Option<std::time::Duration>,
        bool,
    ) {
        let regime = crate::proxy::streaming_h2_body_regime(
            backend_version,
            pool_http1_direct,
            grpc_request_deadline,
            read_timeout_ms,
            coalesce_flush_ms,
        );
        (
            regime.read_timeout_ms,
            regime.total_deadline,
            regime.coalesce_flush,
            regime.h1_backend,
        )
    }

    /// Direct-H2 large-response passthrough predicate. Callers must pass the
    /// trusted backend-observed length, never a post-hook header.
    pub fn should_bypass_h2_coalesce_for_large_response_for_test(
        trusted_backend_content_length: Option<u64>,
        max_response_body_size_bytes: usize,
    ) -> bool {
        crate::proxy::should_bypass_h2_coalesce_for_large_response(
            trusted_backend_content_length,
            max_response_body_size_bytes,
        )
    }

    /// Post-hook declared length used only for HEAD advertisement and H3
    /// client-facing completeness — not size-limit enforcement.
    pub fn preserved_response_content_length_for_test(
        headers: &std::collections::HashMap<String, String>,
        status: u16,
    ) -> Option<u64> {
        crate::proxy::headers::preserved_response_content_length(headers, status)
    }

    /// Request-side declared-length reject predicate used by every dispatch path.
    pub fn declared_request_content_length_over_limit_for_test(
        headers: &std::collections::HashMap<String, String>,
        max_bytes: usize,
    ) -> bool {
        crate::proxy::declared_request_content_length_over_limit(headers, max_bytes)
    }

    /// Response-side declared-length reject predicate used by every dispatch path.
    /// Bodyless `HEAD` / `1xx` / `204` / `205` / `304` replies must not reject
    /// on a representation `Content-Length`.
    pub fn declared_response_length_exceeds_limit_for_test(
        method: &str,
        status: u16,
        headers: &std::collections::HashMap<String, String>,
        max_response_body_size_bytes: usize,
    ) -> Option<usize> {
        crate::proxy::declared_response_length_exceeds_limit(
            method,
            status,
            headers,
            max_response_body_size_bytes,
        )
    }

    pub async fn collect_h1h2_request_body_with_deadline_for_test<F, T, E>(
        collect: F,
        deadline: Option<tokio::time::Instant>,
        request_body_read_timeout_ms: u64,
    ) -> Result<Result<T, E>, EarlyUploadWaitError>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        match crate::proxy::collect_request_body_with_deadline(
            collect,
            deadline,
            request_body_read_timeout_ms,
        )
        .await
        {
            Ok(result) => Ok(result),
            Err(crate::proxy::RequestBodyWaitError::TimedOut) => {
                Err(EarlyUploadWaitError::TimedOut)
            }
            Err(crate::proxy::RequestBodyWaitError::DeadlineExceeded) => {
                Err(EarlyUploadWaitError::DeadlineExceeded)
            }
        }
    }

    pub async fn collect_h3_request_body_with_deadline_for_test<F, T, E>(
        collect: F,
        deadline: Option<tokio::time::Instant>,
        request_body_read_timeout_ms: u64,
    ) -> Result<T, EarlyUploadWaitError>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        match crate::http3::server::collect_h3_request_body_with_deadline(
            collect,
            deadline,
            request_body_read_timeout_ms,
        )
        .await
        {
            Ok(value) => Ok(value),
            Err(crate::http3::server::H3RequestBodyReadError::TimedOut) => {
                Err(EarlyUploadWaitError::TimedOut)
            }
            Err(crate::http3::server::H3RequestBodyReadError::DeadlineExceeded(_)) => {
                Err(EarlyUploadWaitError::DeadlineExceeded)
            }
            Err(crate::http3::server::H3RequestBodyReadError::Read(_)) => {
                Err(EarlyUploadWaitError::Read)
            }
        }
    }

    /// Which bound ended a NATIVE-H3 buffered request-upload drain, and — when
    /// the composed absolute bound is what fired — which of its two owners was
    /// captured at composition time (issue #3815).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum H3UploadWaitOutcomeForTest {
        Collected,
        ClientError,
        /// The operator whole-upload stall guard fired. It composes on top of
        /// the absolute bound and never carries an authorization attribution.
        TimedOut,
        /// The composed absolute bound fired and the CLIENT's own RPC deadline
        /// is the captured winner.
        DeadlineExceeded,
        /// The composed absolute bound fired and the admitted credential's
        /// authorization lifetime is the captured winner.
        AuthorizationExpired(crate::proxy::auth_lifetime::StreamAuthTermination),
    }

    /// Compose the native-H3 buffered-upload bound exactly as all seven
    /// native-H3 upload sites do: the client's optional RPC deadline against
    /// the admitted request's authorization plan, keeping the winning owner.
    pub fn compose_h3_upload_bound_for_test(
        ctx: &crate::plugins::RequestContext,
        max_lifetime_seconds: u64,
    ) -> crate::proxy::auth_lifetime::ComposedAuthBound {
        crate::http3::server::h3_upload_authorization_bound(ctx, max_lifetime_seconds)
    }

    /// Run one native-H3 buffered request-upload drain against an
    /// ALREADY-COMPOSED authorization bound (issue #3815).
    ///
    /// This is the seam every native-H3 upload site uses, so a test can
    /// compose, let arbitrary scheduling delay pass, and still observe that the
    /// reported owner comes from the composition rather than from the clock.
    pub async fn collect_h3_upload_under_authorization_for_test<F>(
        collect: F,
        bound: crate::proxy::auth_lifetime::ComposedAuthBound,
        request_body_read_timeout_ms: u64,
    ) -> H3UploadWaitOutcomeForTest
    where
        F: std::future::Future<Output = Result<(), ()>>,
    {
        use crate::http3::server::H3RequestBodyReadError as H3UploadError;

        match crate::http3::server::collect_h3_request_body_under_authorization(
            collect,
            bound,
            request_body_read_timeout_ms,
        )
        .await
        {
            Ok(()) => H3UploadWaitOutcomeForTest::Collected,
            Err(H3UploadError::Read(())) => H3UploadWaitOutcomeForTest::ClientError,
            Err(H3UploadError::TimedOut) => H3UploadWaitOutcomeForTest::TimedOut,
            Err(H3UploadError::DeadlineExceeded(None)) => {
                H3UploadWaitOutcomeForTest::DeadlineExceeded
            }
            Err(H3UploadError::DeadlineExceeded(Some(termination))) => {
                H3UploadWaitOutcomeForTest::AuthorizationExpired(termination)
            }
        }
    }

    /// The fixed cap on the H3 CORS preflight end-of-stream wait (issue #6110).
    pub const H3_PREFLIGHT_END_OF_STREAM_WAIT_MS: u64 =
        crate::http3::server::H3_PREFLIGHT_END_OF_STREAM_WAIT_MS;

    /// Run the H3 CORS preflight end-of-stream proof (issue #6110) exactly as
    /// the dispatcher does, over a stand-in for the request stream's next-DATA
    /// future (`Ok(None)` is the end of the body, `Ok(Some(_))` a DATA payload).
    pub async fn h3_request_stream_ends_without_data_for_test<F>(
        recv_data: F,
        backend_read_timeout_ms: u64,
    ) -> bool
    where
        F: std::future::Future<Output = Result<Option<bytes::Bytes>, ()>>,
    {
        crate::http3::server::h3_request_stream_ends_without_data(
            recv_data,
            backend_read_timeout_ms,
        )
        .await
    }

    // ── CP overlay / poll isolation (#2982–#2984) ───────────────────────────

    #[cfg(feature = "test-support")]
    pub use crate::config_sources::k8s::route_resource_admission::count_generated_plugin_checks;
    #[cfg(feature = "test-support")]
    pub use crate::config_sources::k8s::route_table_admission::{
        RouteTableAdmissionEquivalenceReport, RouteTableAdmissionStats,
        compare_route_table_admission_against_naive_for_test,
        route_table_admission_unresolvable_warnings_for_test, with_route_table_admission_stats,
    };
    #[cfg(feature = "test-support")]
    pub use crate::k8s_controller::reconciler::{
        K8sOverlayAdmissionStats, with_k8s_overlay_admission_stats,
    };
    pub use crate::k8s_controller::reconciler::{
        K8sPublication, merge_k8s_translation, publish_k8s_reconcile, store_accepted_k8s_overlay,
        swap_merged_k8s_translation,
    };
    pub use crate::k8s_controller::{
        CpPublicationGate, K8sOverlaySlot, compose_db_with_k8s_overlay, empty_k8s_overlay_slot,
    };

    /// Test-only view of the crate-private shared status-object generation
    /// helper. Takes ownership of the reconcile `Vec` and moves it into one
    /// shared `Arc<[K8sObject]>` when a writer is present (no element clone).
    pub fn shared_status_objects_snapshot(
        objects: Vec<crate::config_sources::k8s::K8sObject>,
        gateway_writer_present: bool,
        istio_writer_present: bool,
    ) -> Option<std::sync::Arc<[crate::config_sources::k8s::K8sObject]>> {
        crate::k8s_controller::reconciler::shared_status_objects_snapshot(
            objects,
            gateway_writer_present,
            istio_writer_present,
        )
    }

    /// Test-only view of the crate-private reconcile status dispatch:
    /// translates the generation once, then plans and patches both writers'
    /// batches from that translation exactly as a reconcile does (default
    /// Gateway API status context).
    pub async fn run_status_patchers_for_test(
        gateway_writer: Option<crate::k8s_controller::status::GatewayApiStatusWriter>,
        istio_writer: Option<crate::k8s_controller::istio_status::IstioStatusWriter>,
        objects: Vec<crate::config_sources::k8s::K8sObject>,
        options: crate::config_sources::k8s::K8sTranslationOptions,
        metrics: &std::sync::Arc<crate::k8s_controller::metrics::ControllerMetrics>,
    ) {
        crate::k8s_controller::reconciler::run_status_patchers_for_test(
            gateway_writer,
            istio_writer,
            objects,
            options,
            metrics,
        )
        .await
    }

    /// One-shot GET/PATCH intercept for the live Istio status competing-writer
    /// lane. After the first identity-matching GET, Ferrum waits until `resume`
    /// is completed before PATCHing.
    pub fn install_istio_status_write_intercept_for_test(
        after_get: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    ) {
        crate::k8s_controller::istio_status::install_istio_status_write_intercept_for_test(
            after_get, resume,
        )
    }

    pub fn clear_istio_status_write_intercept_for_test() {
        crate::k8s_controller::istio_status::clear_istio_status_write_intercept_for_test()
    }

    // ── K8s controller shutdown supervision (#3220) ─────────────────────────

    pub use crate::k8s_controller::K8sControllerHandle;

    /// Test-only view of the crate-private controller task registry.
    ///
    /// External tests register synthetic tasks through the **production**
    /// `spawn_named` — the same lifecycle wrapper that records the shutdown
    /// watch at each task's own completion boundary, and the same
    /// close-on-shutdown ownership transfer the CRD reprobe loop races — rather
    /// than through a parallel mock classifier. A regression in either would
    /// therefore fail them.
    #[derive(Clone)]
    pub struct K8sControllerRegistryForTest(Arc<crate::k8s_controller::ControllerTaskRegistry>);

    impl K8sControllerRegistryForTest {
        /// Register a synthetic controller task exactly as the CRD watchers,
        /// the reconciler, and the CRD reprobe loop do. The resulting task name
        /// is `{label}#{registration sequence}`.
        ///
        /// Returns `false` when shutdown has already closed the registry, in
        /// which case the future is dropped and never spawned. Must be called
        /// from within a tokio runtime.
        pub fn spawn<F>(
            &self,
            label: &str,
            shutdown: tokio::sync::watch::Receiver<bool>,
            fut: F,
        ) -> bool
        where
            F: std::future::Future<Output = ()> + Send + 'static,
        {
            self.0.spawn_named(label, fut, shutdown)
        }

        /// `true` once a `shutdown()` has taken ownership of the task set.
        pub fn is_closed(&self) -> bool {
            self.0.is_closed()
        }

        /// The handle control-plane mode owns, over this exact registry, so
        /// tasks registered after this call are still drained by `shutdown()`.
        pub fn handle(&self) -> K8sControllerHandle {
            K8sControllerHandle::new(
                Arc::new(crate::k8s_controller::metrics::ControllerMetrics::new()),
                self.0.clone(),
            )
        }
    }

    /// Fresh controller task registry for external shutdown-supervision tests
    /// (delayed exit, panic propagation, grace-period abort, early exit,
    /// dynamic registration) without a live Kubernetes API server and without
    /// making the task set a production-public field.
    pub fn k8s_controller_registry_for_test() -> K8sControllerRegistryForTest {
        K8sControllerRegistryForTest(crate::k8s_controller::ControllerTaskRegistry::new())
    }

    /// One watch scope driven by the production watcher task
    /// ([`crate::k8s_controller::watcher::run_watcher_generations`]) over
    /// scripted reflector generations instead of a live Kubernetes API server.
    ///
    /// Each generation gets its own event channel, so a test can hold a
    /// replacement generation mid-initial-list and observe exactly what the
    /// reconciler would see at that moment — which is what the make-before-break
    /// relist contract is about.
    pub struct K8sWatchScopeForTest {
        store_set: std::sync::Arc<
            tokio::sync::Mutex<crate::k8s_controller::resource_store::ResourceStoreSet>,
        >,
        senders: Vec<
            tokio::sync::mpsc::UnboundedSender<
                Result<
                    kube::runtime::watcher::Event<kube::api::DynamicObject>,
                    kube::runtime::watcher::Error,
                >,
            >,
        >,
        resource: kube::api::ApiResource,
        revision: std::sync::Arc<crate::k8s_controller::revision::K8sConfigRevisionTracker>,
        metrics: std::sync::Arc<crate::k8s_controller::metrics::ControllerMetrics>,
    }

    impl K8sWatchScopeForTest {
        /// The Kubernetes convergence watermark for this scope set, read at the
        /// production coherence point (issue #3611): the registered scope set is
        /// pinned under the `ResourceStoreSet` lock and the watermark is read
        /// BEFORE any snapshot would be materialized from it.
        pub async fn revision_watermark(&self) -> Option<u64> {
            let set = self.store_set.lock().await;
            let scopes = set.scope_keys();
            self.revision.converged_watermark(scopes.iter())
        }

        /// The revision this scope set would stamp on a publication right now,
        /// including the in-process monotonic floor and the retain-last-good
        /// behaviour when evidence is incomplete.
        pub async fn publish_revision(
            &self,
        ) -> Option<crate::modes::mesh::revision::MeshConfigRevision> {
            let watermark = self.revision_watermark().await;
            self.revision.publish(watermark)
        }

        /// Tracker counters (withheld advances, unsequenced publications,
        /// unparsable `resourceVersion` values).
        pub fn revision_stats(&self) -> crate::k8s_controller::revision::K8sRevisionStats {
            self.revision.stats()
        }

        /// Idle/readiness-timeout relists recorded by the production watcher.
        /// Demand-driven revision-evidence refreshes deliberately do not
        /// increment this long-standing metric.
        pub fn watch_idle_relists(&self) -> u64 {
            self.metrics.snapshot().watch_idle_relists
        }

        /// Reflector rebuilds a demand-driven revision-evidence refresh started
        /// (issue #7399), counted apart from idle relists.
        pub fn watch_evidence_refresh_relists(&self) -> u64 {
            self.metrics.snapshot().watch_evidence_refresh_relists
        }

        /// Watch `Delete` events the production watcher observed (issue #4491).
        pub fn watch_deletes(&self) -> u64 {
            self.metrics.snapshot().watch_deletes
        }

        /// Watch stream errors the production watcher counted (issue #4491),
        /// one per attempt whatever the logging decision was.
        pub fn watch_errors(&self) -> u64 {
            self.metrics.snapshot().watch_errors
        }

        /// Objects a relist found missing from the store it replaced without a
        /// `Delete` event having delivered the withdrawal (issue #4491).
        pub fn watch_relist_missed_deletes(&self) -> u64 {
            self.metrics.snapshot().watch_relist_missed_deletes
        }

        /// Objects a relist found that the store it replaced never held
        /// (issue #4491).
        pub fn watch_relist_missed_adds(&self) -> u64 {
            self.metrics.snapshot().watch_relist_missed_adds
        }

        /// Reconciler wake-ups the scope set has issued so far: the change
        /// notifier's monotonic revision. A watch item that changes nothing
        /// (kube-rs's `Init`) must not advance it (issue #4491).
        pub async fn change_notifications(&self) -> u64 {
            *self.store_set.lock().await.subscribe().borrow()
        }

        /// Raise the demand-driven evidence refresh the reconciler publication
        /// boundary raises when it has to withhold mesh content under a
        /// sequence it cannot advance (issue #3611). Every subscribed watch
        /// scope starts a fresh generation, spaced by its own floor interval.
        pub fn request_evidence_refresh(&self) {
            self.revision.request_evidence_refresh();
        }
        /// A `DynamicObject` in this scope's namespace, shaped like one the
        /// reflector would receive.
        pub fn object(&self, namespace: &str, name: &str) -> kube::api::DynamicObject {
            kube::api::DynamicObject::new(name, &self.resource)
                .within(namespace)
                .data(serde_json::json!({ "spec": {} }))
        }

        /// [`Self::object`] stamped with a `metadata.resourceVersion`, as every
        /// object the API server returns is.
        pub fn object_at(
            &self,
            namespace: &str,
            name: &str,
            resource_version: &str,
        ) -> kube::api::DynamicObject {
            let mut object = self.object(namespace, name);
            object.metadata.resource_version = Some(resource_version.to_string());
            object
        }

        /// Deliver one watch event on `generation`'s stream. Panics if that
        /// generation was never scripted.
        pub fn emit(
            &self,
            generation: usize,
            event: kube::runtime::watcher::Event<kube::api::DynamicObject>,
        ) {
            self.senders[generation]
                .send(Ok(event))
                .expect("scripted watch generation stream was dropped");
        }

        /// Deliver one watch stream error on `generation`'s stream, exactly as
        /// kube-rs's `watcher` yields a failed list or watch (issue #4491).
        /// Panics if that generation was never scripted.
        pub fn emit_error(&self, generation: usize, error: kube::runtime::watcher::Error) {
            self.senders[generation]
                .send(Err(error))
                .expect("scripted watch generation stream was dropped");
        }

        /// Object names the reconciler would see right now, sorted. This reads
        /// the same `snapshot_all` the reconciler reads.
        pub async fn visible_names(&self) -> Vec<String> {
            let mut names: Vec<String> = self
                .store_set
                .lock()
                .await
                .snapshot_all()
                .into_iter()
                .map(|object| object.metadata.name)
                .collect();
            names.sort();
            names
        }
    }

    /// The bounded per-scope idle-relist offset for one watch scope, in
    /// milliseconds.
    ///
    /// Exposed so tests can assert its BOUNDS and its stability within one
    /// process. The offset carries a per-process random seed (so control-plane
    /// replicas do not relist the same scope in the same instant), so no test
    /// may assert a particular value.
    pub fn k8s_watch_idle_relist_jitter_millis(
        api_version: &str,
        kind: &str,
        scope: &str,
        idle_relist_secs: u64,
    ) -> u64 {
        use crate::k8s_controller::watcher::{RelistPolicy, idle_relist_jitter};

        let window = RelistPolicy::from_idle_secs(idle_relist_secs).idle_window;
        idle_relist_jitter(api_version, kind, scope, window).as_millis() as u64
    }

    /// Build a watch scope with `generations` scripted reflector generations and
    /// return it alongside the production watcher task future.
    ///
    /// Generation 0's store is pre-registered exactly as `start_crd_watchers`
    /// registers it. Streams past `generations` never yield and never end, so a
    /// test cannot accidentally trip the stream-end deregistration path.
    #[allow(clippy::too_many_arguments)]
    pub fn k8s_watch_scope_for_test(
        group: &str,
        version: &str,
        kind: &str,
        plural: &str,
        scope: &str,
        idle_relist_secs: u64,
        generations: usize,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> (K8sWatchScopeForTest, impl std::future::Future<Output = ()>) {
        k8s_watch_scope_with_revision_for_test(
            group,
            version,
            kind,
            plural,
            scope,
            idle_relist_secs,
            generations,
            None,
            Vec::new(),
            shutdown,
        )
    }

    /// [`k8s_watch_scope_for_test`] plus the Kubernetes mesh-config revision
    /// tracker (issue #3611).
    ///
    /// `authority` is the ordering domain the scope publishes under (`None`
    /// disables publication). `boundaries` scripts the authoritative
    /// `resourceVersion` boundary each successive watcher generation reads
    /// immediately before its list — the value a one-item consistent list
    /// returns in production. Generations past the end of `boundaries` read no
    /// boundary, which is exactly what a failed or timed-out read yields.
    #[allow(clippy::too_many_arguments)]
    pub fn k8s_watch_scope_with_revision_for_test(
        group: &str,
        version: &str,
        kind: &str,
        plural: &str,
        scope: &str,
        idle_relist_secs: u64,
        generations: usize,
        authority: Option<String>,
        boundaries: Vec<Option<u64>>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> (K8sWatchScopeForTest, impl std::future::Future<Output = ()>) {
        use crate::k8s_controller::resource_store::{CrdResourceStore, ResourceStoreSet};
        use crate::k8s_controller::revision::K8sConfigRevisionTracker;
        use crate::k8s_controller::watcher::{
            RelistPolicy, WatchBoundaryReader, WatchTarget, run_watcher_generations,
        };
        use futures_util::Stream;
        use kube::api::{ApiResource, DynamicObject};
        use kube::runtime::{reflector, watcher};

        let api_version = if group.is_empty() {
            version.to_string()
        } else {
            format!("{group}/{version}")
        };
        let resource = ApiResource {
            group: group.to_string(),
            version: version.to_string(),
            api_version: api_version.clone(),
            kind: kind.to_string(),
            plural: plural.to_string(),
        };

        let mut senders = Vec::with_capacity(generations);
        let mut receivers = std::collections::VecDeque::with_capacity(generations);
        for _ in 0..generations {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            senders.push(tx);
            receivers.push_back(rx);
        }

        let initial_writer = reflector::store::Writer::new(resource.clone());
        let mut set = ResourceStoreSet::new();
        set.add_store(std::sync::Arc::new(CrdResourceStore::new_scoped(
            api_version.clone(),
            kind.to_string(),
            scope.to_string(),
            initial_writer.as_reader(),
        )));
        let change_notifier = set.change_notifier();
        let store_set = std::sync::Arc::new(tokio::sync::Mutex::new(set));

        let target = WatchTarget {
            api_version,
            kind: kind.to_string(),
            scope: scope.to_string(),
            resource: resource.clone(),
            watcher_label: "CRD watcher",
        };

        type ScriptedStream = std::pin::Pin<
            Box<
                dyn Stream<Item = Result<watcher::Event<DynamicObject>, watcher::Error>>
                    + Send
                    + 'static,
            >,
        >;
        let make_stream = move |writer: reflector::store::Writer<DynamicObject>| -> ScriptedStream {
            match receivers.pop_front() {
                Some(rx) => Box::pin(reflector::reflector(
                    writer,
                    tokio_stream::wrappers::UnboundedReceiverStream::new(rx),
                )),
                // Unscripted generations stay silent forever rather than ending,
                // so they never look like a watch that closed.
                None => Box::pin(futures_util::stream::pending::<
                    Result<watcher::Event<DynamicObject>, watcher::Error>,
                >()),
            }
        };

        let revision = std::sync::Arc::new(K8sConfigRevisionTracker::new(authority));
        let queue = std::collections::VecDeque::from(boundaries);
        let scripted_boundaries = std::sync::Arc::new(std::sync::Mutex::new(queue));
        let read_boundary: WatchBoundaryReader = Box::new(move || {
            let next = match scripted_boundaries.lock() {
                Ok(mut queue) => queue.pop_front().flatten(),
                Err(poisoned) => poisoned.into_inner().pop_front().flatten(),
            };
            Box::pin(std::future::ready(next))
        });

        let metrics = std::sync::Arc::new(crate::k8s_controller::metrics::ControllerMetrics::new());
        let task = run_watcher_generations(
            target,
            initial_writer,
            store_set.clone(),
            change_notifier,
            RelistPolicy::from_idle_secs(idle_relist_secs),
            std::sync::Arc::clone(&metrics),
            std::sync::Arc::clone(&revision),
            read_boundary,
            shutdown,
            make_stream,
        );

        (
            K8sWatchScopeForTest {
                store_set,
                senders,
                resource,
                revision,
                metrics,
            },
            task,
        )
    }

    /// Thin wrapper over the production CP full-reload publication so external
    /// tests can drive it against real broadcast channels.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_cp_full_reload_for_test(
        publication_gate: &CpPublicationGate,
        config_arc: &arc_swap::ArcSwap<crate::config::types::GatewayConfig>,
        overlay_slot: &K8sOverlaySlot,
        db_config: crate::config::types::GatewayConfig,
        refreshed_namespaces: &[String],
        trust_scope: crate::config::gateway_trust::TrustPublicationScope,
        broadcasts: &crate::grpc::cp_server::NamespaceBroadcasts,
        dp_registry: &crate::grpc::cp_server::DpNodeRegistry,
        cp_scope: &crate::grpc::cp_server::CpScope,
        mesh_update_tx: &tokio::sync::broadcast::Sender<
            crate::grpc::mesh_server::MeshConfigBroadcast,
        >,
        mesh_registry: &crate::grpc::mesh_registry::MeshNodeRegistry,
    ) {
        crate::modes::control_plane::publish_cp_full_reload(
            publication_gate,
            config_arc,
            overlay_slot,
            db_config,
            refreshed_namespaces,
            trust_scope,
            broadcasts,
            dp_registry,
            cp_scope,
            mesh_update_tx,
            mesh_registry,
            None,
        );
    }

    /// Thin wrapper over the production CP incremental publication.
    ///
    /// Returns `(accepted_namespaces, rejected_namespaces)`; the composed view
    /// itself is not exposed because it carries consumer credentials.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_cp_incremental_for_test(
        publication_gate: &CpPublicationGate,
        config_arc: &arc_swap::ArcSwap<crate::config::types::GatewayConfig>,
        partitions: &std::collections::HashMap<
            String,
            crate::config::db_backend::IncrementalResult,
        >,
        version: &str,
        sequence_cursor: u64,
        poll_timestamp: crate::time_compat::UtcTimestamp,
        broadcasts: &crate::grpc::cp_server::NamespaceBroadcasts,
        dp_registry: &crate::grpc::cp_server::DpNodeRegistry,
        cp_scope: &crate::grpc::cp_server::CpScope,
        mesh_update_tx: &tokio::sync::broadcast::Sender<
            crate::grpc::mesh_server::MeshConfigBroadcast,
        >,
        mesh_registry: &crate::grpc::mesh_registry::MeshNodeRegistry,
    ) -> (Vec<String>, Vec<String>) {
        let outcome = crate::modes::control_plane::publish_cp_incremental(
            publication_gate,
            config_arc,
            partitions,
            version,
            sequence_cursor,
            poll_timestamp,
            broadcasts,
            dp_registry,
            cp_scope,
            mesh_update_tx,
            mesh_registry,
            &std::collections::HashMap::new(),
        );
        let mut accepted: Vec<String> = outcome.accepted.keys().cloned().collect();
        accepted.sort();
        let mut rejected: Vec<String> = outcome.rejected.iter().map(|(ns, _)| ns.clone()).collect();
        rejected.sort();
        (accepted, rejected)
    }

    /// Thin wrapper over the ConfigSync Subscribe snapshot-coverage capture
    /// (issue #6163). `between_reads` runs inside the publication gate after
    /// the receiver's queued count is read and before the snapshot loads.
    pub fn capture_configsync_snapshot_coverage_for_test(
        publication_gate: &CpPublicationGate,
        rx: &tokio::sync::broadcast::Receiver<crate::grpc::proto::ConfigUpdate>,
        config: &arc_swap::ArcSwap<crate::config::types::GatewayConfig>,
        between_reads: impl FnOnce(),
    ) -> (u64, std::sync::Arc<crate::config::types::GatewayConfig>) {
        crate::grpc::cp_server::capture_configsync_snapshot_coverage(
            publication_gate,
            rx,
            config,
            between_reads,
        )
    }

    pub fn cas_publish_db_snapshot_with_k8s_overlay_for_test(
        config_arc: &arc_swap::ArcSwap<crate::config::types::GatewayConfig>,
        overlay_slot: &K8sOverlaySlot,
        db_config: crate::config::types::GatewayConfig,
    ) -> std::sync::Arc<crate::config::types::GatewayConfig> {
        use crate::modes::control_plane::cas_publish_db_snapshot_with_k8s_overlay;
        cas_publish_db_snapshot_with_k8s_overlay(config_arc, overlay_slot, db_config)
    }

    /// Returns `(composed_config, accepted_namespaces, rejected_namespaces)`.
    pub fn compose_incremental_partitions_for_test(
        base: &crate::config::types::GatewayConfig,
        partitions: &std::collections::HashMap<
            String,
            crate::config::db_backend::IncrementalResult,
        >,
    ) -> (
        crate::config::types::GatewayConfig,
        Vec<String>,
        Vec<String>,
    ) {
        use crate::modes::control_plane::compose_incremental_partitions;
        let outcome = compose_incremental_partitions(base, partitions);
        let mut accepted: Vec<String> = outcome.accepted.keys().cloned().collect();
        accepted.sort();
        let mut rejected: Vec<String> = outcome.rejected.iter().map(|(ns, _)| ns.clone()).collect();
        rejected.sort();
        ((*outcome.config).clone(), accepted, rejected)
    }

    /// Returns `(published_config, accepted_namespaces, rejected_namespaces)`.
    pub fn cas_publish_incremental_partitions_for_test(
        config_arc: &arc_swap::ArcSwap<crate::config::types::GatewayConfig>,
        partitions: &std::collections::HashMap<
            String,
            crate::config::db_backend::IncrementalResult,
        >,
    ) -> (
        crate::config::types::GatewayConfig,
        Vec<String>,
        Vec<String>,
    ) {
        use crate::modes::control_plane::cas_publish_incremental_partitions;
        let outcome = cas_publish_incremental_partitions(
            config_arc,
            partitions,
            &std::collections::HashMap::new(),
        );
        let published = (*config_arc.load_full()).clone();
        let mut accepted: Vec<String> = outcome.accepted.keys().cloned().collect();
        accepted.sort();
        let mut rejected: Vec<String> = outcome.rejected.iter().map(|(ns, _)| ns.clone()).collect();
        rejected.sort();
        // When nothing was accepted the ArcSwap is unchanged; return the
        // compose view so callers can still inspect last-known-good state.
        let config = if accepted.is_empty() {
            (*outcome.config).clone()
        } else {
            published
        };
        (config, accepted, rejected)
    }

    /// Returns `(accepted_namespaces, rejected_namespaces)` after publishing an
    /// incremental partition batch under `publication_gate` with an explicit
    /// Kubernetes cluster DNS domain.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_cp_incremental_with_cluster_domain_for_test(
        publication_gate: &CpPublicationGate,
        config_arc: &arc_swap::ArcSwap<crate::config::types::GatewayConfig>,
        partitions: &std::collections::HashMap<
            String,
            crate::config::db_backend::IncrementalResult,
        >,
        version: &str,
        sequence_cursor: u64,
        poll_timestamp: crate::time_compat::UtcTimestamp,
        broadcasts: &crate::grpc::cp_server::NamespaceBroadcasts,
        dp_registry: &crate::grpc::cp_server::DpNodeRegistry,
        cp_scope: &crate::grpc::cp_server::CpScope,
        mesh_update_tx: &tokio::sync::broadcast::Sender<
            crate::grpc::mesh_server::MeshConfigBroadcast,
        >,
        mesh_registry: &crate::grpc::mesh_registry::MeshNodeRegistry,
        cluster_domain: &str,
    ) -> (Vec<String>, Vec<String>) {
        let outcome = crate::modes::control_plane::publish_cp_incremental_with_cluster_domain(
            publication_gate,
            config_arc,
            partitions,
            version,
            sequence_cursor,
            poll_timestamp,
            broadcasts,
            dp_registry,
            cp_scope,
            mesh_update_tx,
            mesh_registry,
            &std::collections::HashMap::new(),
            cluster_domain,
        );
        let mut accepted: Vec<String> = outcome.accepted.keys().cloned().collect();
        accepted.sort();
        let mut rejected: Vec<String> = outcome.rejected.iter().map(|(ns, _)| ns.clone()).collect();
        rejected.sort();
        (accepted, rejected)
    }

    // ── modes/node_agent watcher exit (#2369) ────────────────────────────────
    pub type NodeAgentPodWatcherEventForTest = Result<
        kube::runtime::watcher::Event<k8s_openapi::api::core::v1::Pod>,
        kube::runtime::watcher::Error,
    >;
    pub type NodeAgentIngressTopologyOutcomeForTest =
        crate::ebpf::ingress_topology::IngressTopologyOutcome;
    pub type NodeAgentNodeWatcherEventForTest = Result<
        kube::runtime::watcher::Event<k8s_openapi::api::core::v1::Node>,
        kube::runtime::watcher::Error,
    >;

    pub fn spawn_node_agent_ingress_topology_monitor_for_test<S>(
        validator: crate::ebpf::ingress_topology::IngressTopologyValidator,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
        stream: S,
    ) -> (
        tokio::sync::watch::Receiver<NodeAgentIngressTopologyOutcomeForTest>,
        tokio::task::JoinHandle<()>,
    )
    where
        S: futures_util::Stream<Item = NodeAgentNodeWatcherEventForTest> + Send + 'static,
    {
        let monitor = validator.spawn_monitor_with_event_stream_for_test(stream, shutdown_rx);
        (monitor.outcomes, monitor.task)
    }

    pub fn apply_bounded_node_topology_sequence_for_test(
        snapshot: Vec<k8s_openapi::api::core::v1::Node>,
        incremental: Option<k8s_openapi::api::core::v1::Node>,
    ) -> Result<(usize, usize), crate::ebpf::ingress_topology::IngressTopologyReason> {
        crate::ebpf::ingress_topology::apply_bounded_node_topology_sequence_for_test(
            snapshot,
            incremental,
        )
    }

    pub async fn run_with_pod_stream_for_test<S, I>(
        backend: &mut crate::ebpf::MockEbpfBackend,
        config: &crate::modes::node_agent::NodeAgentConfig,
        metrics: Arc<crate::ebpf::NodeAgentMetrics>,
        shutdown_tx: &crate::overload::ShutdownSender,
        pod_stream: S,
        seed_pods: I,
    ) -> Result<(), anyhow::Error>
    where
        S: futures_util::Stream<Item = NodeAgentPodWatcherEventForTest> + Unpin,
        I: IntoIterator<Item = crate::ebpf::PodAttachmentState>,
    {
        crate::modes::node_agent::run_with_pod_stream_for_test(
            backend,
            config,
            metrics,
            shutdown_tx,
            pod_stream,
            seed_pods,
        )
        .await
    }

    pub fn apply_node_agent_ingress_topology_outcome_for_test(
        backend: &mut crate::ebpf::MockEbpfBackend,
        config: &crate::modes::node_agent::NodeAgentConfig,
        metrics: &crate::ebpf::NodeAgentMetrics,
        initial_sync_complete: bool,
        outcome: &crate::ebpf::ingress_topology::IngressTopologyOutcome,
    ) -> (bool, bool) {
        crate::modes::node_agent::apply_ingress_topology_outcome_for_test(
            backend,
            config,
            metrics,
            initial_sync_complete,
            outcome,
        )
    }

    pub fn set_node_agent_startup_readiness_for_test(
        initial_pod_sync_complete: bool,
        topology_ready: bool,
        udp_migration_ready: bool,
    ) -> bool {
        crate::modes::node_agent::set_node_agent_startup_readiness_for_test(
            initial_pod_sync_complete,
            topology_ready,
            udp_migration_ready,
        )
    }

    pub type NodeIdentityRefreshForTest = crate::modes::node_agent::NodeIdentityRefresh;

    /// Drive the production node-identity retry/revalidation ordering with
    /// injected lookup and publication so external tests can prove recovery,
    /// UID change, and retraction/publication failure without a Kubernetes API.
    pub async fn refresh_node_identity_binding_for_test<L, Fut, RS, RI, P>(
        current_uid: Option<&str>,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
        lookup: L,
        retract_registry_sync: RS,
        retract_identity: RI,
        publish_identity: P,
    ) -> NodeIdentityRefreshForTest
    where
        L: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<String, String>>,
        RS: FnOnce() -> Result<(), String>,
        RI: FnMut() -> Result<(), String>,
        P: FnOnce(&str) -> Result<(), String>,
    {
        crate::modes::node_agent::refresh_node_identity_binding(
            current_uid,
            shutdown,
            lookup,
            retract_registry_sync,
            retract_identity,
            publish_identity,
        )
        .await
    }

    /// `startup_ready` is the loop's published `/health` bit; a
    /// `udp_migration_generation` requires `config.node_waypoint_pod_registry_dir`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_with_node_agent_topology_outcome_stream_for_test<S, T>(
        backend: &mut crate::ebpf::MockEbpfBackend,
        config: &crate::modes::node_agent::NodeAgentConfig,
        metrics: Arc<crate::ebpf::NodeAgentMetrics>,
        shutdown_tx: &crate::overload::ShutdownSender,
        startup_ready: Arc<std::sync::atomic::AtomicBool>,
        udp_migration_generation: Option<String>,
        pod_stream: S,
        initial_topology: NodeAgentIngressTopologyOutcomeForTest,
        topology_stream: T,
    ) -> Result<(), anyhow::Error>
    where
        S: futures_util::Stream<Item = NodeAgentPodWatcherEventForTest> + Unpin,
        T: futures_util::Stream<Item = NodeAgentIngressTopologyOutcomeForTest>
            + Unpin
            + Send
            + 'static,
    {
        crate::modes::node_agent::run_with_topology_outcome_stream_for_test(
            backend,
            config,
            metrics,
            shutdown_tx,
            startup_ready,
            udp_migration_generation,
            pod_stream,
            initial_topology,
            topology_stream,
        )
        .await
    }

    pub fn node_agent_cni_capture_readiness_rejection_for_test(
        verb: crate::cni::rpc::RpcVerb,
        initial_sync_complete: bool,
        topology_ready: bool,
        udp_migration_ready: bool,
    ) -> Option<&'static str> {
        crate::modes::node_agent::cni_capture_readiness_rejection_for_test(
            verb,
            initial_sync_complete,
            topology_ready,
            udp_migration_ready,
        )
    }

    // ── node-agent eBPF startup-rollback seams (issue #2371) ─────────────────
    pub type NodeAgentStartupCleanupProbe = node_agent_cleanup_seams::NodeAgentStartupCleanupProbe;

    /// Drive the production node-agent admin HTTP/HTTPS listener planner
    /// (issue #3704) from external unit/integration tests.
    pub async fn start_node_agent_admin_listeners_for_test(
        env_config: &crate::config::EnvConfig,
        shutdown_tx: &crate::overload::ShutdownSender,
        startup_ready: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<Vec<tokio::task::JoinHandle<()>>, anyhow::Error> {
        crate::modes::node_agent::start_node_agent_admin_listeners_for_test(
            env_config,
            shutdown_tx,
            startup_ready,
        )
        .await
    }

    /// Post-`load_programs` initialization failure must roll back BPF state.
    pub fn node_agent_post_load_init_failure_cleanup_probe_for_test() -> NodeAgentStartupCleanupProbe
    {
        node_agent_cleanup_seams::probe_post_load_init_failure_cleanup_for_test()
    }

    /// A `load_programs` failure created nothing, so it must NOT clean up.
    pub fn node_agent_pre_load_failure_skips_cleanup_probe_for_test() -> NodeAgentStartupCleanupProbe
    {
        node_agent_cleanup_seams::probe_pre_load_failure_skips_cleanup_for_test()
    }

    /// Kubernetes-client-style late failure after successful eBPF init.
    pub fn node_agent_k8s_client_style_late_failure_cleanup_probe_for_test()
    -> NodeAgentStartupCleanupProbe {
        node_agent_cleanup_seams::probe_k8s_client_style_late_failure_cleanup_for_test()
    }

    /// Normal shutdown must invoke `cleanup_all` exactly once.
    pub fn node_agent_normal_shutdown_cleanup_once_probe_for_test() -> NodeAgentStartupCleanupProbe
    {
        node_agent_cleanup_seams::probe_normal_shutdown_cleanup_once_for_test()
    }

    /// Cleanup failure must preserve the original startup/runtime error.
    pub fn node_agent_cleanup_failure_preserves_original_error_probe_for_test()
    -> NodeAgentStartupCleanupProbe {
        node_agent_cleanup_seams::probe_cleanup_failure_preserves_original_error_for_test()
    }

    // ── CNI STATUS live Kubernetes ADD-dependency readiness (#3225 / #3536) ─
    /// Exact STATUS Kubernetes probe budget used by production (under the 5s CNI RPC timeout).
    pub const CNI_STATUS_KUBE_PROBE_TIMEOUT: Duration =
        crate::modes::node_agent::CNI_STATUS_KUBE_PROBE_TIMEOUT_FOR_TEST;

    /// Drive STATUS (and other CNI verbs) through the kube-metadata path with an
    /// injectable [`kube::Client`] so external tests can prove live ADD-dependency
    /// success, failure, timeout, and recovery without network access.
    pub async fn apply_cni_request_with_kube_metadata_for_test(
        backend: &mut dyn crate::ebpf::EbpfBackend,
        pod_states: &dashmap::DashMap<String, crate::ebpf::PodAttachmentState>,
        config: &crate::modes::node_agent::NodeAgentConfig,
        metrics: &crate::ebpf::NodeAgentMetrics,
        kube_client: &kube::Client,
        request: &crate::cni::rpc::CniRpcRequest,
    ) -> (crate::cni::rpc::CniRpcResponse, Option<String>) {
        crate::modes::node_agent::apply_cni_request_with_kube_metadata_for_test(
            backend,
            pod_states,
            config,
            metrics,
            kube_client,
            request,
        )
        .await
    }

    // ── mesh startup-rollback seams (issue #2372) ────────────────────────────
    pub type MeshStartupRollbackProbe = mesh_startup_rollback_seams::MeshStartupRollbackProbe;
    pub type MeshStartupListenerDrainProbe =
        mesh_startup_rollback_seams::MeshStartupListenerDrainProbe;

    /// Failure after admin/netns side effects, before the final startup_result gate.
    pub async fn mesh_startup_failure_before_startup_result_gate_probe_for_test()
    -> MeshStartupRollbackProbe {
        mesh_startup_rollback_seams::probe_failure_before_startup_result_gate_for_test().await
    }

    /// Failure inside the existing listener/start-signal startup_result gate.
    pub async fn mesh_startup_failure_inside_startup_result_gate_probe_for_test()
    -> MeshStartupRollbackProbe {
        mesh_startup_rollback_seams::probe_failure_inside_startup_result_gate_for_test().await
    }

    /// Failure before MeshStartupOwner exists (pre-ProxyState preparation).
    pub async fn mesh_startup_failure_before_owner_probe_for_test() -> MeshStartupRollbackProbe {
        mesh_startup_rollback_seams::probe_failure_before_owner_for_test().await
    }

    /// Stuck listeners must not wedge startup-failure rollback forever.
    pub async fn mesh_startup_failure_listener_join_bounded_probe_for_test()
    -> MeshStartupListenerDrainProbe {
        mesh_startup_rollback_seams::probe_startup_failure_listener_join_is_bounded_for_test().await
    }

    // ── load_balancer first-wave counter seams ───────────────────────────────
    /// Snapshot parent selection-counter shard phases without widening the
    /// production `LoadBalancer` API for external unit tests.
    pub fn selection_counter_phases_for_test(lb: &crate::load_balancer::LoadBalancer) -> [u64; 16] {
        lb.selection_counter_phases_for_test()
    }

    /// One RoundRobin pick driven by an explicit counter shard.
    pub fn select_round_robin_from_shard_for_test(
        lb: &crate::load_balancer::LoadBalancer,
        shard: usize,
    ) -> Option<Arc<crate::config::types::UpstreamTarget>> {
        lb.select_round_robin_from_shard_for_test(shard)
    }

    /// One Random pick driven by an explicit counter shard.
    pub fn select_random_from_shard_for_test(
        lb: &crate::load_balancer::LoadBalancer,
        shard: usize,
    ) -> Option<Arc<crate::config::types::UpstreamTarget>> {
        lb.select_random_from_shard_for_test(shard)
    }

    /// First-wave locality-distribute bucket moduli across shards for `total`.
    pub fn distribute_first_wave_bucket_mods_for_test(
        lb: &crate::load_balancer::LoadBalancer,
        total: u64,
    ) -> Option<Vec<u64>> {
        lb.distribute_first_wave_bucket_mods_for_test(total)
    }

    /// Drive CP listener supervision the same way `control_plane::run` does,
    /// so external tests can assert Ok/Err without constructing a full CP.
    pub async fn wait_for_cp_listeners_until_shutdown_or_exit_for_test(
        listener_handles: Vec<(String, tokio::task::JoinHandle<Result<(), anyhow::Error>>)>,
        shutdown_tx: crate::overload::ShutdownSender,
        drain_timeout: std::time::Duration,
    ) -> Result<(), anyhow::Error> {
        crate::modes::control_plane::wait_for_cp_listeners_until_shutdown_or_exit(
            listener_handles,
            shutdown_tx,
            drain_timeout,
        )
        .await
    }

    /// The exact client identity the HTTP-family accept loop installs for one
    /// accepted connection, including node-agent source-IP restoration.
    ///
    /// This is the production function `run_accept_loop` calls, not a mirror of
    /// it, so external coverage of the ingress canonicalization boundary
    /// (GHSA-vjwj-657f-5w9g) cannot drift away from the served path.
    pub fn accept_peer_identity_for_test(
        accepted: std::net::SocketAddr,
        source_ip_override: Option<std::net::IpAddr>,
    ) -> std::net::SocketAddr {
        crate::proxy::resolve_accept_peer_identity(accepted, source_ip_override)
    }

    /// The canonical `(typed peer, pre-formatted IP string)` pair the HTTP/3
    /// connection loop derives for a QUIC peer, at connection start and again on
    /// every observed connection migration.
    ///
    /// Production function, not a mirror — see
    /// [`accept_peer_identity_for_test`].
    pub fn h3_client_identity_for_test(
        addr: std::net::SocketAddr,
    ) -> (std::net::SocketAddr, Arc<str>) {
        crate::http3::server::h3_client_identity(addr)
    }

    /// Construct `workload_metrics` with an injected environment lookup so
    /// external tests can exercise `custom_env_tags` present/missing/empty/
    /// oversized/non-Unicode outcomes without mutating process environment.
    pub fn workload_metrics_new_with_env_lookup_for_test<F>(
        config: &serde_json::Value,
        env_lookup: F,
    ) -> Result<crate::plugins::mesh::workload_metrics::WorkloadMetrics, String>
    where
        F: FnMut(&str) -> Result<String, std::env::VarError>,
    {
        crate::plugins::mesh::workload_metrics::WorkloadMetrics::new_with_env_lookup_for_test(
            config, env_lookup,
        )
    }

    /// Deterministic `Retry-After` rounding and exponential-backoff helpers
    /// used by the spec-expose failure-cache tests.
    pub fn spec_expose_retry_after_seconds_for_test(remaining: Duration) -> u64 {
        crate::plugins::spec_expose::spec_expose_retry_after_seconds(remaining)
    }

    /// Return the bounded exponential delay after `previous_failures`.
    pub fn spec_expose_failure_backoff_seconds_for_test(previous_failures: u32) -> u64 {
        crate::plugins::spec_expose::spec_expose_failure_backoff_seconds(previous_failures)
    }

    /// Production HBONE CONNECT circuit-breaker settlement after
    /// `connect_backend`. External tests use this so a DNS-screen policy
    /// refusal (403 denial or 503 not-ready) cannot drift from the served
    /// HALF_OPEN accounting.
    pub fn settle_hbone_backend_connect_circuit_breaker_outcome_for_test(
        cb: &crate::circuit_breaker::CircuitBreaker,
        status: hyper::StatusCode,
        policy_refusal: bool,
        ticket: crate::circuit_breaker::ProbeTicket,
    ) {
        crate::proxy::settle_hbone_backend_connect_circuit_breaker_outcome(
            cb,
            status,
            policy_refusal,
            ticket,
        )
    }

    /// The `ai_semantic_firewall` supported extraction paths: the request list
    /// and the response list, in declaration order.
    ///
    /// These are the same arrays `openapi.yaml` publishes as the `enum` and
    /// `default` of `AiSemanticFirewallConfig.extraction.request_json_paths` /
    /// `response_json_paths`, and the same set `docs/plugins.md` tabulates
    /// under "Supported provider shapes". Exposed so the OpenAPI parity test
    /// can assert that three-way agreement instead of carrying a second copy of
    /// the list that can silently drift.
    pub fn ai_semantic_firewall_extraction_paths_for_test()
    -> (&'static [&'static str], &'static [&'static str]) {
        (
            crate::plugins::ai_semantic_firewall::DEFAULT_REQUEST_JSON_PATHS,
            crate::plugins::ai_semantic_firewall::DEFAULT_RESPONSE_JSON_PATHS,
        )
    }

    /// Build an email channel with deterministic `*_env` resolution for unit
    /// tests. Production uses [`crate::notifications::channels::EmailChannel::new`]
    /// and real `std::env::var`.
    pub fn email_channel_new_with_env_for_test(
        name: &str,
        value: &serde_json::Value,
        env: &HashMap<String, String>,
    ) -> Result<crate::notifications::channels::EmailChannel, String> {
        crate::notifications::channels::EmailChannel::new_with_env_lookup(
            name,
            value,
            &crate::config::BackendEgressPolicy::from_allow_ips(
                crate::config::BackendAllowIps::Both,
            ),
            &|var| env.get(var).cloned().ok_or(std::env::VarError::NotPresent),
        )
    }

    // ── Response coalescing (issue #5040) ───────────────────────────────────
    //
    // `proxy::body::Coalescing` is the ONE adapter every reqwest, direct-H2 /
    // gRPC and native-H3 streaming response body is built on. The seam below
    // scripts a `FrameSource` and drives `Body::poll_frame` one poll at a time
    // so external tests assert the lazy-aggregation contract against the
    // production adapter rather than a copy of it: construction reserves
    // nothing, a one-frame response reaches the client on the backend's own
    // `Bytes`, and an aggregation buffer exists only once a second frame has
    // to be merged into the first.

    /// Frame the scripted coalescing source yields.
    type CoalesceFrame = http_body::Frame<bytes::Bytes>;

    /// Error type the scripted coalescing source yields.
    type CoalesceFrameError = crate::proxy::body::ProxyBodyError;

    /// The production default flush target (128 KiB) the HTTP/1.1 and
    /// HTTP/2-via-reqwest response paths construct the coalescer with.
    pub fn default_coalesce_target_bytes() -> usize {
        crate::proxy::body::COALESCE_TARGET
    }

    /// The HTTP/1.1 / HTTP/2-via-reqwest size-limited streaming response body
    /// (an unknown-length backend body under a response size limit), fed from
    /// `chunks` that are all ready at once, as when a small backend response
    /// arrives in a single read. The idle read timeout is off.
    pub fn size_limited_streaming_body_from_ready_chunks(
        chunks: Vec<bytes::Bytes>,
        max_bytes: usize,
    ) -> crate::proxy::body::ProxyBody {
        let frames = chunks
            .into_iter()
            .map(|chunk| Ok::<_, CoalesceFrameError>(http_body::Frame::data(chunk)));
        crate::proxy::body::size_limited_frame_stream_body(
            futures_util::stream::iter(frames),
            max_bytes,
            None,
            0,
        )
    }

    /// The unlimited streaming response body named by `adapter`, fed from
    /// `chunks` that are all ready at once and followed at once by a backend
    /// read error, as when a backend resets right after a small first write.
    /// A `read_timeout_ms` of 0 turns the idle read timeout off.
    ///
    /// `adapter` picks the production builder: `"direct"` or `"coalescing"`
    /// (reqwest), `"h2_direct"` or `"h2_coalescing"` (direct HTTP/2 and gRPC),
    /// `"h3_direct"` or `"h3_coalescing"` (native HTTP/3). The
    /// `"h2_direct_grpc_deadline"` and `"h2_coalescing_grpc_deadline"`
    /// variants replace the idle read timeout with a client gRPC deadline
    /// `read_timeout_ms` from now.
    pub fn unlimited_streaming_body_from_ready_chunks_then_error(
        adapter: &str,
        chunks: Vec<bytes::Bytes>,
        read_timeout_ms: u64,
    ) -> crate::proxy::body::ProxyBody {
        let backend = ScriptedBackendReset {
            pending_first: false,
            chunks: chunks.into(),
            reset_pending: true,
        };
        unlimited_streaming_body_over(adapter, backend, read_timeout_ms)
    }

    /// The unlimited streaming response body named by `adapter` (see
    /// [`unlimited_streaming_body_from_ready_chunks_then_error`]) over a
    /// backend whose first read is `Pending` (it wakes its task at once) and
    /// whose next read is a backend reset, as when a backend stalls and then
    /// fails without sending any body bytes.
    pub fn unlimited_streaming_body_pending_once_then_error(
        adapter: &str,
        read_timeout_ms: u64,
    ) -> crate::proxy::body::ProxyBody {
        let backend = ScriptedBackendReset {
            pending_first: true,
            chunks: std::collections::VecDeque::new(),
            reset_pending: true,
        };
        unlimited_streaming_body_over(adapter, backend, read_timeout_ms)
    }

    fn unlimited_streaming_body_over(
        adapter: &str,
        backend: ScriptedBackendReset,
        read_timeout_ms: u64,
    ) -> crate::proxy::body::ProxyBody {
        use crate::proxy::body::{
            coalescing_frame_stream_body, coalescing_h2_body_strip_hop_by_hop_trailers,
            coalescing_h3_body, direct_frame_stream_body,
            direct_streaming_h2_body_strip_hop_by_hop_trailers, direct_streaming_h3_body,
        };
        use futures_util::TryStreamExt;

        let deadline = || tokio::time::Instant::now() + Duration::from_millis(read_timeout_ms);
        match adapter {
            "direct" => {
                let stream = backend.map_err(|err| Box::new(err) as CoalesceFrameError);
                direct_frame_stream_body(stream, None, read_timeout_ms)
            }
            "coalescing" => {
                let stream = backend.map_err(|err| Box::new(err) as CoalesceFrameError);
                coalescing_frame_stream_body(stream, None, read_timeout_ms, None)
            }
            "h2_direct" => direct_streaming_h2_body_strip_hop_by_hop_trailers(
                http_body_util::StreamBody::new(backend),
                None,
                read_timeout_ms,
                None,
                None,
            ),
            "h2_direct_grpc_deadline" => direct_streaming_h2_body_strip_hop_by_hop_trailers(
                http_body_util::StreamBody::new(backend),
                None,
                0,
                Some(crate::proxy::body::ClientGrpcResponseDeadline::new(
                    deadline(),
                    None,
                )),
                None,
            ),
            "h2_coalescing" => coalescing_h2_body_strip_hop_by_hop_trailers(
                http_body_util::StreamBody::new(backend),
                None,
                default_coalesce_target_bytes(),
                read_timeout_ms,
                None,
                None,
            ),
            "h2_coalescing_grpc_deadline" => coalescing_h2_body_strip_hop_by_hop_trailers(
                http_body_util::StreamBody::new(backend),
                None,
                default_coalesce_target_bytes(),
                0,
                Some(crate::proxy::body::ClientGrpcResponseDeadline::new(
                    deadline(),
                    None,
                )),
                None,
            ),
            "h3_direct" => direct_streaming_h3_body(
                backend,
                Arc::from("GET"),
                200,
                None,
                None,
                read_timeout_ms,
                None,
            ),
            "h3_coalescing" => coalescing_h3_body(
                backend,
                Arc::from("GET"),
                200,
                None,
                None,
                crate::http3::config::H3_COALESCE_MIN_FLOOR,
                crate::http3::config::H3_COALESCE_MAX_CAP,
                Duration::from_millis(2),
                read_timeout_ms,
                None,
            ),
            other => panic!("unknown unlimited streaming adapter {other:?}"),
        }
    }

    /// A scripted backend body for the unlimited streaming adapters: an
    /// optional first `Pending`, then `chunks` all ready at once, then one
    /// backend reset, then end of stream. It is both a frame stream (reqwest,
    /// direct HTTP/2) and a native-H3 receive stream.
    struct ScriptedBackendReset {
        pending_first: bool,
        chunks: std::collections::VecDeque<bytes::Bytes>,
        reset_pending: bool,
    }

    impl ScriptedBackendReset {
        fn poll_next_chunk(
            &mut self,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<bytes::Bytes, std::io::Error>>> {
            if std::mem::take(&mut self.pending_first) {
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
            if let Some(chunk) = self.chunks.pop_front() {
                return std::task::Poll::Ready(Some(Ok(chunk)));
            }
            if std::mem::take(&mut self.reset_pending) {
                let error = std::io::Error::other("backend reset");
                return std::task::Poll::Ready(Some(Err(error)));
            }
            std::task::Poll::Ready(None)
        }
    }

    impl futures_util::Stream for ScriptedBackendReset {
        type Item = Result<http_body::Frame<bytes::Bytes>, std::io::Error>;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            let next = std::task::ready!(self.get_mut().poll_next_chunk(cx));
            std::task::Poll::Ready(next.map(|chunk| chunk.map(http_body::Frame::data)))
        }
    }

    impl crate::proxy::body::H3RecvStream for ScriptedBackendReset {
        fn poll_recv_data_bytes(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<Option<bytes::Bytes>, CoalesceFrameError>> {
            let next = std::task::ready!(self.get_mut().poll_next_chunk(cx));
            let next = next
                .transpose()
                .map_err(|err| Box::new(err) as CoalesceFrameError);
            std::task::Poll::Ready(next)
        }

        fn poll_recv_trailers_map(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<Option<http::HeaderMap>, CoalesceFrameError>> {
            std::task::Poll::Ready(Ok(None))
        }
    }

    /// The plugin-inspected streaming response body after its inspection task
    /// has already queued every chunk in `chunks` and then the response size
    /// limit error, as when a small SSE response overruns the limit in a single
    /// backend read.
    pub fn inspected_streaming_body_from_ready_chunks_then_limit_error(
        chunks: Vec<bytes::Bytes>,
    ) -> crate::proxy::body::ProxyBody {
        let (tx, rx) = tokio::sync::mpsc::channel(chunks.len() + 1);
        for chunk in chunks {
            tx.try_send(Ok(http_body::Frame::data(chunk)))
                .expect("channel has room for every chunk");
        }
        let error: CoalesceFrameError = "response body exceeds maximum size".into();
        tx.try_send(Err(error))
            .expect("channel has room for the terminal error");
        crate::proxy::body::inspected_streaming_body(rx)
    }

    /// One scripted backend event for [`CoalesceProbe`].
    #[derive(Clone, Debug)]
    pub enum CoalesceStep {
        /// A DATA frame carrying exactly these bytes (may be empty).
        Data(bytes::Bytes),
        /// A trailers frame.
        Trailers(http::HeaderMap),
        /// A source error carrying this message.
        Error(String),
        /// The backend has produced nothing yet.
        Pending,
        /// End of stream.
        End,
    }

    /// What one `Body::poll_frame` on the coalescer produced.
    #[derive(Debug)]
    pub enum CoalesceOutcome {
        Data(bytes::Bytes),
        Trailers(http::HeaderMap),
        Error(String),
        Pending,
        End,
    }

    impl CoalesceOutcome {
        /// The DATA payload, or `None` for every other outcome.
        pub fn data(&self) -> Option<&bytes::Bytes> {
            match self {
                Self::Data(data) => Some(data),
                _ => None,
            }
        }

        /// The trailer map, or `None` for every other outcome.
        pub fn trailers(&self) -> Option<&http::HeaderMap> {
            match self {
                Self::Trailers(trailers) => Some(trailers),
                _ => None,
            }
        }

        /// The error message, or `None` for every other outcome.
        pub fn error(&self) -> Option<&str> {
            match self {
                Self::Error(message) => Some(message.as_str()),
                _ => None,
            }
        }

        /// Stable short name, for assertion messages.
        pub fn name(&self) -> &'static str {
            match self {
                Self::Data(_) => "data",
                Self::Trailers(_) => "trailers",
                Self::Error(_) => "error",
                Self::Pending => "pending",
                Self::End => "end",
            }
        }
    }

    /// A `FrameSource` that replays scripted steps, counts polls, and records
    /// its own drop so a cancelled body can be observed after it is gone.
    struct CoalesceScriptedSource {
        steps: std::collections::VecDeque<CoalesceStep>,
        polls: Arc<std::sync::atomic::AtomicUsize>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for CoalesceScriptedSource {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    impl crate::proxy::body::FrameSource for CoalesceScriptedSource {
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<CoalesceFrame, CoalesceFrameError>>> {
            let this = self.get_mut();
            this.polls.fetch_add(1, Ordering::Release);
            match this.steps.pop_front().unwrap_or(CoalesceStep::End) {
                CoalesceStep::Data(data) => {
                    std::task::Poll::Ready(Some(Ok(http_body::Frame::data(data))))
                }
                CoalesceStep::Trailers(trailers) => {
                    std::task::Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers))))
                }
                CoalesceStep::Error(message) => {
                    let err: CoalesceFrameError = Box::new(std::io::Error::other(message));
                    std::task::Poll::Ready(Some(Err(err)))
                }
                CoalesceStep::Pending => std::task::Poll::Pending,
                CoalesceStep::End => std::task::Poll::Ready(None),
            }
        }
    }

    /// A production `Coalescing` under test plus the scripted source feeding
    /// it.
    ///
    /// The source is built by [`CoalesceProbe::new`] /
    /// [`CoalesceProbe::with_flush_after`], the adapter itself only by
    /// [`CoalesceProbe::construct`], so an allocation-counting test can measure
    /// construction on its own with no probe setup inside the window.
    pub struct CoalesceProbe {
        source: Option<CoalesceScriptedSource>,
        body: Option<crate::proxy::body::Coalescing<CoalesceScriptedSource>>,
        target_bytes: usize,
        buffer_capacity: Option<usize>,
        content_length: Option<u64>,
        flush_after: Option<Duration>,
        polls: Arc<std::sync::atomic::AtomicUsize>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl CoalesceProbe {
        /// The reqwest / direct-H2 shape: no timed flush, and the aggregation
        /// capacity the production constructor derives from `target_bytes`.
        pub fn new(
            steps: Vec<CoalesceStep>,
            target_bytes: usize,
            content_length: Option<u64>,
        ) -> Self {
            Self::build(steps, target_bytes, None, content_length, None)
        }

        /// The native-HTTP/3 shape: an explicit aggregation capacity plus the
        /// timed flush bounding how long a sub-target frame may be held.
        pub fn with_flush_after(
            steps: Vec<CoalesceStep>,
            target_bytes: usize,
            buffer_capacity: usize,
            content_length: Option<u64>,
            flush_after: Duration,
        ) -> Self {
            Self::build(
                steps,
                target_bytes,
                Some(buffer_capacity),
                content_length,
                Some(flush_after),
            )
        }

        fn build(
            steps: Vec<CoalesceStep>,
            target_bytes: usize,
            buffer_capacity: Option<usize>,
            content_length: Option<u64>,
            flush_after: Option<Duration>,
        ) -> Self {
            let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let source = CoalesceScriptedSource {
                steps: steps.into_iter().collect(),
                polls: Arc::clone(&polls),
                dropped: Arc::clone(&dropped),
            };
            Self {
                source: Some(source),
                body: None,
                target_bytes,
                buffer_capacity,
                content_length,
                flush_after,
                polls,
                dropped,
            }
        }

        /// Build the adapter. Idempotent, and performed automatically by the
        /// first [`CoalesceProbe::poll_once`]; call it explicitly to keep
        /// construction outside an allocation-measurement window.
        pub fn construct(&mut self) {
            use crate::proxy::body::Coalescing;

            if self.body.is_some() {
                return;
            }
            let Some(source) = self.source.take() else {
                return;
            };
            let body = match self.buffer_capacity {
                Some(capacity) => Coalescing::with_flush_after_and_capacity(
                    source,
                    self.target_bytes,
                    capacity,
                    self.content_length,
                    self.flush_after,
                ),
                None => Coalescing::new(source, self.target_bytes, self.content_length),
            };
            self.body = Some(body);
        }

        /// Drive exactly one `Body::poll_frame` with a no-op waker.
        pub fn poll_once(&mut self) -> CoalesceOutcome {
            self.construct();
            let Some(body) = self.body.as_mut() else {
                return CoalesceOutcome::End;
            };
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match http_body::Body::poll_frame(std::pin::Pin::new(body), &mut cx) {
                std::task::Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => CoalesceOutcome::Data(data),
                    Err(frame) => match frame.into_trailers() {
                        Ok(trailers) => CoalesceOutcome::Trailers(trailers),
                        Err(_) => CoalesceOutcome::End,
                    },
                },
                std::task::Poll::Ready(Some(Err(err))) => CoalesceOutcome::Error(err.to_string()),
                std::task::Poll::Ready(None) => CoalesceOutcome::End,
                std::task::Poll::Pending => CoalesceOutcome::Pending,
            }
        }

        /// `Body::is_end_stream` on the constructed adapter.
        pub fn is_end_stream(&self) -> bool {
            match self.body.as_ref() {
                Some(body) => http_body::Body::is_end_stream(body),
                None => false,
            }
        }

        /// The exact `Body::size_hint`, when the adapter publishes one.
        pub fn size_hint_exact(&self) -> Option<u64> {
            let body = self.body.as_ref()?;
            http_body::Body::size_hint(body).exact()
        }

        /// Lazy-accumulator state: `"unconstructed"`, `"empty"`, `"single"`
        /// (one frame held with no aggregation buffer) or `"merged"`.
        pub fn buffer_state(&self) -> &'static str {
            match self.body.as_ref() {
                Some(body) => body.buffer_state_name(),
                None => "unconstructed",
            }
        }

        /// Capacity of the aggregation `BytesMut`, or `0` while none has been
        /// allocated.
        pub fn aggregation_capacity(&self) -> usize {
            match self.body.as_ref() {
                Some(body) => body.aggregation_capacity(),
                None => 0,
            }
        }

        /// Bytes currently held pending a flush.
        pub fn buffered_len(&self) -> usize {
            match self.body.as_ref() {
                Some(body) => body.buffered_len(),
                None => 0,
            }
        }

        /// Capacity of the retained aggregation region the next merge would
        /// reuse, or `0` when the adapter holds none.
        pub fn retained_region_capacity(&self) -> usize {
            match self.body.as_ref() {
                Some(body) => body.retained_region_capacity(),
                None => 0,
            }
        }

        /// Times the scripted source has been polled. Shared, so it stays
        /// readable after the probe is dropped.
        pub fn source_polls(&self) -> Arc<std::sync::atomic::AtomicUsize> {
            Arc::clone(&self.polls)
        }

        /// Set once the scripted source has been dropped.
        pub fn source_dropped(&self) -> Arc<std::sync::atomic::AtomicBool> {
            Arc::clone(&self.dropped)
        }
    }
}
