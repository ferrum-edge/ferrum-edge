//! Shared functional-test infrastructure.
//!
//! This module consolidates the subprocess-harness, echo-server, and config-builder
//! patterns that were previously copy-pasted across 19+ functional test files. It is
//! intentionally additive: it introduces shared abstractions alongside the
//! existing per-test harnesses, which can migrate incrementally.
//!
//! # Modules
//!
//! - [`gateway_harness`] — [`TestGateway`] spawns the `ferrum-edge` binary as a
//!   subprocess with a retry-on-port-race loop (see CLAUDE.md "Functional test
//!   port allocation — MUST use retry pattern"). Provides a fluent builder for
//!   mode, env vars, JWT, and health-check tuning, plus `Drop` cleanup.
//! - [`echo_servers`] — HTTP/TCP/UDP echo spawners that return pre-bound
//!   listeners. Eliminates the bind-drop-rebind race documented in CLAUDE.md
//!   ("Backend/echo server ports should be held, not dropped").
//! - [`config_builder`] — Fluent JSON/YAML builders for `GatewayConfig`,
//!   `Proxy`, `Consumer`, `Upstream`, `PluginConfig`. Writes to the harness's
//!   temp dir; returns `serde_json::Value` so the same bodies can drive the
//!   admin API or file-mode YAML.
//!
//! # Usage
//!
//! ```ignore
//! use crate::common::{TestGateway, spawn_http_echo, ProxyBuilder};
//!
//! #[tokio::test]
//! #[ignore]
//! async fn my_test() {
//!     let echo = spawn_http_echo().await;
//!     let gw = TestGateway::builder()
//!         .mode_database_sqlite()
//!         .spawn()
//!         .await
//!         .expect("spawn gateway");
//!
//!     let client = reqwest::Client::new();
//!     let proxy = ProxyBuilder::new("echo")
//!         .listen_path("/echo")
//!         .backend("127.0.0.1", echo.port)
//!         .build();
//!     client
//!         .post(gw.admin_url("/proxies"))
//!         .header("Authorization", gw.auth_header())
//!         .json(&proxy)
//!         .send()
//!         .await
//!         .unwrap();
//! }
//! ```
//!
//! The module is `#![allow(dead_code, unused_imports)]` because individual
//! tests consume only the subset of helpers they need (same pattern as
//! `functional/namespace_helpers.rs`). `unused_imports` covers the pub
//! re-exports below, which stay warning-clean while the migration is in
//! progress — once callers in later PRs import them, the allow is a no-op.
#![allow(dead_code, unused_imports)]

/// Build a multi-thread runtime for in-process gateway functional tests with
/// the same 8 MiB worker stacks as `src/gateway_entry.rs`.
///
/// Tokio's default 2 MiB worker stack can overflow on the gateway's broad
/// request futures. Use this for tests that already used a multi-thread runtime,
/// preserving their worker count and enabled I/O and time drivers.
pub fn in_process_gateway_runtime(worker_threads: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .expect("build in-process gateway runtime matching src/gateway_entry.rs")
}

/// Run a current-thread in-process gateway test on an 8 MiB thread stack.
///
/// Preserve the scheduling semantics of plain `#[tokio::test]` tests while
/// matching production's stack budget. Construct the future inside the spawned
/// thread so it never occupies the caller's smaller stack. A one-worker
/// multi-thread runtime changes scheduling and can reorder concurrent requests.
pub fn run_in_process_gateway_current_thread_test<F, Fut>(test: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + 'static,
{
    let thread = std::thread::Builder::new()
        .name("in-process-gateway-current-thread-test".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build current-thread in-process gateway runtime");
            runtime.block_on(test());
        })
        .expect("spawn current-thread in-process gateway test thread");

    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

pub mod backend_availability;
pub mod config_builder;
pub mod crl_fixtures;
pub mod echo_servers;
pub mod gateway_harness;
pub mod guarded_admission;
pub mod hmac_helpers;
pub mod isolated_audit_fallback;
pub mod plugin_quarantine;
pub mod protocol_managed_response_headers;
pub mod proxy_group_cleanup;
#[allow(dead_code)] // shared by several test targets; not every one drives a fake Redis
pub mod redis_resp;
pub mod scheduled_scaling;
pub mod trusted_projected_gateway;
pub mod undecodable_repair;
pub mod workload_api_socket_paths;

pub use crate::scaffolding::port_registry;

pub use backend_availability::{
    IsolatedSqlDatabase, continue_if_backend_available, continue_if_tls_fixture_available,
    db_backends_required, db_tls_required, ensure_shared_sql_containers_resumed,
    host_port_from_db_url, mysql_test_url, postgres_test_url, provision_isolated_sql_database,
    tcp_endpoint_reachable,
};
pub use config_builder::{
    ConsumerBuilder, GatewayConfigBuilder, PluginConfigBuilder, ProxyBuilder, UpstreamBuilder,
    write_yaml_value,
};
pub use echo_servers::{
    EchoServer, spawn_http_counting_mutations, spawn_http_echo, spawn_http_flapping,
    spawn_http_identifying, spawn_http_slow_identifying, spawn_http_status, spawn_tcp_echo,
    spawn_udp_echo,
};
pub use gateway_harness::{
    DbType, GatewayChildGuard, GatewayMode, GatewaySpawnFailure, HARNESS_GATEWAY_RUST_LOG_OPT_IN,
    SpawnedGatewayIdentity, TestGateway, TestGatewayBuilder,
    captured_output_reports_listener_addr_in_use, configure_coverage_gateway_command,
    ensure_gateway_built, ensure_release_gateway_built, ephemeral_port, explicit_test_binary,
    gateway_binary_path, locate_binary, pin_gateway_command_rust_log, probe_gateway_identity,
    scrub_gateway_capture_for_diagnostics, shutdown_gateway_child,
    wait_for_child_gateway_readiness, wait_for_child_tcp_accept, wait_for_owned_gateway_identity,
};
pub use hmac_helpers::{
    HmacV2Request, content_digest_sha256_header, empty_digest_header, hmac_authority_from_url,
    hmac_v2_authorization, hmac_v2_authorization_header, hmac_v2_nonce,
};
pub use isolated_audit_fallback::isolated_audit_fallback_dir;
pub use scheduled_scaling::{
    SCHEDULED_SCALING_ADMIN_JWT_TTL_SECS, post_admin_batch,
    scheduled_scaling_admin_jwt_max_ttl_value,
};
pub use trusted_projected_gateway::{
    TrustedProjectedGateway, TrustedProjectedGatewayOptions, run_trusted_projected_gateway_test,
    trusted_projected_config_from_yaml,
};
