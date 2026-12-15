//! Functional tests for Ferrum Edge load balancing capabilities.
//!
//! These tests validate end-to-end load balancing behavior by:
//! 1. Starting multiple backend echo servers that identify themselves
//! 2. Creating YAML configs with upstreams, targets, and health checks
//! 3. Starting the gateway binary in file mode
//! 4. Sending requests and verifying correct distribution across backends
//!
//! Run with: cargo test --test functional_load_balancer_test -- --ignored --nocapture

use crate::common::GatewayChildGuard;
use crate::scaffolding::harness::wait_for_spawned_gateway;
use crate::scaffolding::port_registry::TestSocket;
use crate::scaffolding::ports::{reserve_port, unbound_port};

use std::collections::HashMap;
use std::io::Write;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::sleep;

// ============================================================================
// Identifying Echo Server — each backend returns its own identity
// ============================================================================

/// Reserve a backend port and keep its listener bound until server handoff.
async fn reserve_backend() -> (u16, TcpListener) {
    let reservation = reserve_port().await.expect("reserve backend listener");
    (reservation.port, reservation.into_listener())
}

/// Serve an identifying backend from a listener reserved by the caller.
async fn start_identifying_server(listener: TcpListener, name: &'static str) {
    loop {
        if let Ok((mut stream, _)) = listener.accept().await {
            let server_name = name;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();

                // Parse the request path
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");

                let (status, body) = if path == "/health" {
                    (
                        200,
                        format!(r#"{{"server":"{}","status":"healthy"}}"#, server_name),
                    )
                } else {
                    (
                        200,
                        format!(r#"{{"server":"{}","path":"{}"}}"#, server_name, path),
                    )
                };

                let response = format!(
                    "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    }
}

/// Start an HTTP server that always responds with a specific status code (for health check testing).
async fn start_status_server(listener: TcpListener, name: &'static str, status_code: u16) {
    loop {
        if let Ok((mut stream, _)) = listener.accept().await {
            let server_name = name;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _n = stream.read(&mut buf).await.unwrap_or(0);

                let body = format!(
                    r#"{{"server":"{}","status_code":{}}}"#,
                    server_name, status_code
                );
                let response = format!(
                    "HTTP/1.1 {} Error\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
                    status_code,
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    }
}

async fn start_retry_accounting_server_on(
    listener: TcpListener,
    name: &'static str,
    trigger_status: u16,
    probe_status: u16,
) {
    loop {
        if let Ok((mut stream, _)) = listener.accept().await {
            let server_name = name;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");

                let status_code = if path.contains("/trigger") {
                    trigger_status
                } else {
                    probe_status
                };
                let reason = if status_code < 400 { "OK" } else { "Error" };
                let body = format!(
                    r#"{{"server":"{}","path":"{}","status_code":{}}}"#,
                    server_name, path, status_code
                );
                let response = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
                    status_code,
                    reason,
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    }
}

/// Start a server that initially returns errors then switches to healthy.
/// Uses a shared atomic counter to track call count.
async fn start_flapping_server(listener: TcpListener, name: &'static str, fail_count: u32) {
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));

    loop {
        if let Ok((mut stream, _)) = listener.accept().await {
            let server_name = name;
            let counter = counter.clone();
            let fail_limit = fail_count;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _n = stream.read(&mut buf).await.unwrap_or(0);

                let call_num = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let (status_code, status_text) = if call_num < fail_limit {
                    (500, "Internal Server Error")
                } else {
                    (200, "OK")
                };

                let body = format!(
                    r#"{{"server":"{}","call":{},"status_code":{}}}"#,
                    server_name, call_num, status_code
                );
                let response = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
                    status_code,
                    status_text,
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    }
}

// ============================================================================
// Gateway Startup Helper
// ============================================================================

fn start_gateway_in_file_mode(
    config_path: &str,
    http_port: u16,
    admin_port: u16,
    identity: &crate::common::SpawnedGatewayIdentity,
) -> Result<GatewayChildGuard, Box<dyn std::error::Error>> {
    // Build (or verify the prebuilt artifact) via the shared helper so this
    // file shares the `OnceLock` memoization and `FERRUM_SKIP_GATEWAY_BUILD=1`
    // contract used by the [`crate::common::TestGateway`] builder.
    crate::common::ensure_gateway_built().map_err(|e| -> Box<dyn std::error::Error> { e })?;

    let binary_path =
        crate::common::locate_binary(false).map_err(|e| -> Box<dyn std::error::Error> { e })?;

    let mut cmd = std::process::Command::new(binary_path);
    cmd.arg("run");
    cmd.env("FERRUM_MODE", "file")
        .env("FERRUM_FILE_CONFIG_PATH", config_path)
        .env("FERRUM_PROXY_HTTP_PORT", http_port.to_string())
        .env("FERRUM_ADMIN_HTTP_PORT", admin_port.to_string())
        // Every test in this module counts which backend served each request.
        // Startup pool warmup issues a `HEAD /` to each configured target, so
        // leaving it at the production default adds one backend hit per target
        // before any client traffic (`.claude/rules/testing.md`). Every backend
        // here is plain HTTP/1.1, so no test needs the capability registry
        // pre-populated by warmup.
        .env("FERRUM_POOL_WARMUP_ENABLED", "false")
        .env("RUST_LOG", "ferrum_edge=debug")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    identity.apply_to_command(&mut cmd);
    Ok(GatewayChildGuard::spawn(&mut cmd)?)
}

/// Poll until this child owns admin `/health` and the proxy listener accepts.
/// Unauthenticated `/health` and CIDR-granted health detail are not identity
/// (issue #4253).
async fn wait_for_owned_gateway(
    child: &mut GatewayChildGuard,
    admin_port: u16,
    proxy_port: u16,
    identity: &crate::common::SpawnedGatewayIdentity,
) -> bool {
    if let Err(error) = crate::common::wait_for_owned_gateway_identity(
        child.child_mut(),
        admin_port,
        identity,
        Duration::from_secs(15),
    )
    .await
    {
        eprintln!(
            "Gateway identity readiness failed: {error}\n{}",
            child.startup_diagnostics()
        );
        return false;
    }
    match wait_for_spawned_gateway(child, proxy_port, None).await {
        Ok(()) => true,
        Err(error) => {
            eprintln!("Gateway listener readiness failed: {error}");
            false
        }
    }
}

/// Start the gateway with port allocation retry logic.
/// Allocates fresh proxy and admin ports each attempt.
/// Returns (child process, proxy_port, admin_port) on success.
async fn start_gateway_with_retry(config_path: &str) -> (GatewayChildGuard, u16, u16) {
    const MAX_ATTEMPTS: u32 = 3;
    for attempt in 1..=MAX_ATTEMPTS {
        // Allocate fresh non-ephemeral ports each attempt
        let proxy_port = unbound_port().await.expect("lease gateway proxy port");
        let admin_port = unbound_port().await.expect("lease gateway admin port");

        let identity = crate::common::SpawnedGatewayIdentity::mint("load-balancer");
        match start_gateway_in_file_mode(config_path, proxy_port, admin_port, &identity) {
            Ok(mut child) => {
                if wait_for_owned_gateway(&mut child, admin_port, proxy_port, &identity).await {
                    return (child, proxy_port, admin_port);
                }
                eprintln!(
                    "Gateway startup attempt {}/{} failed (readiness timeout on admin port {} / proxy port {})",
                    attempt, MAX_ATTEMPTS, admin_port, proxy_port
                );
                child.shutdown();
            }
            Err(e) => {
                eprintln!(
                    "Gateway startup attempt {}/{} failed to spawn: {}",
                    attempt, MAX_ATTEMPTS, e
                );
            }
        }
        if attempt < MAX_ATTEMPTS {
            sleep(Duration::from_secs(1)).await;
        }
    }
    panic!("Gateway did not start after {} attempts", MAX_ATTEMPTS);
}

/// Start an HTTP server that identifies itself but delays its response.
/// This keeps connections alive long enough for least-connections to see non-zero counts.
async fn start_slow_identifying_server(listener: TcpListener, name: &'static str, delay_ms: u64) {
    loop {
        if let Ok((mut stream, _)) = listener.accept().await {
            let server_name = name;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();

                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");

                // Delay before responding so connections stay open
                sleep(Duration::from_millis(delay_ms)).await;

                let body = format!(r#"{{"server":"{}","path":"{}"}}"#, server_name, path);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    }
}

/// Parse the "server" field from a JSON response body.
fn parse_server_name(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("server").and_then(|s| s.as_str()).map(String::from))
        .unwrap_or_default()
}

// ============================================================================
// Test: Round-Robin Load Balancing
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_round_robin_load_balancing() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;
    let (port3, listener3) = reserve_backend().await;

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-proxy"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-rr"

upstreams:
  - id: "upstream-rr"
    name: "Round Robin Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
      - host: "127.0.0.1"
        port: {port3}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Start 3 backend servers
    let s1 = tokio::spawn(start_identifying_server(listener1, "server1"));
    let s2 = tokio::spawn(start_identifying_server(listener2, "server2"));
    let s3 = tokio::spawn(start_identifying_server(listener3, "server3"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();
    let mut counts: HashMap<String, u32> = HashMap::new();

    // Send 30 requests — should distribute evenly across 3 servers (10 each)
    for i in 0..30 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/api/test-{}", proxy_port, i))
            .send()
            .await;

        match resp {
            Ok(r) => {
                assert!(
                    r.status().is_success(),
                    "Request {} failed with {}",
                    i,
                    r.status()
                );
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("Round-robin distribution: {:?}", counts);

    // Verify all 3 servers received traffic
    assert!(
        counts.len() == 3,
        "Expected traffic to 3 servers, got {:?}",
        counts
    );

    // No response went unattributed: the rotation shifted, nothing was lost.
    assert_eq!(counts.values().sum::<u32>(), 30, "got {counts:?}");

    // Round-robin advances a per-worker selection counter shard
    // (`wrr_counter_shard` / `selection_counter_ticket` in `src/load_balancer.rs`),
    // deliberately trading a globally contended counter for per-core ownership.
    // Each shard walks the full rotation from its own starting phase, so a batch
    // spread over several tokio workers ends on a few partial rotations even
    // though every shard preserves the 1:1:1 order — issue #4481 observed
    // 11/10/9 for exactly this reason. Unit tests cover the exact single-shard
    // sequence; this end-to-end assertion allows one request of drift per
    // typical hosted worker, matching `test_weighted_round_robin_three_targets`.
    const SHARDED_PERIOD_TOLERANCE: u32 = 4;
    for (server, count) in &counts {
        assert!(
            count.abs_diff(10) <= SHARDED_PERIOD_TOLERANCE,
            "{server} got {count} of 30 — round-robin should stay near 10 ({counts:?})"
        );
    }

    // Cleanup
    gateway.shutdown();
    s1.abort();
    s2.abort();
    s3.abort();
}

// ============================================================================
// Test: Weighted Round-Robin Load Balancing
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_weighted_round_robin_load_balancing() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;

    // Weight 5 for heavy, weight 1 for light — heavy should get ~5x traffic
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-wrr-proxy"
    listen_path: "/wrr"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-wrr"

upstreams:
  - id: "upstream-wrr"
    name: "Weighted Round Robin Upstream"
    algorithm: weighted_round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 5
      - host: "127.0.0.1"
        port: {port2}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    let s1 = tokio::spawn(start_identifying_server(listener1, "heavy"));
    let s2 = tokio::spawn(start_identifying_server(listener2, "light"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();
    let mut counts: HashMap<String, u32> = HashMap::new();

    // Send 60 requests — heavy should get ~50, light ~10
    for i in 0..60 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/wrr/test-{}", proxy_port, i))
            .send()
            .await;

        match resp {
            Ok(r) => {
                assert!(
                    r.status().is_success(),
                    "Request {} failed with {}",
                    i,
                    r.status()
                );
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("Weighted round-robin distribution: {:?}", counts);

    let heavy = counts.get("heavy").copied().unwrap_or(0);
    let light = counts.get("light").copied().unwrap_or(0);

    assert_eq!(heavy + light, 60, "Total requests should be 60");
    // heavy should get at least 3x more than light (actual ratio is 5:1)
    assert!(
        heavy > light * 3,
        "Heavy ({}) should get at least 3x more than light ({})",
        heavy,
        light
    );
    // Expected: heavy=50, light=10. Same per-worker sharded schedule caveat as
    // `test_round_robin_load_balancing` and `test_weighted_round_robin_three_targets`
    // (issue #4481): a finite batch spread over several tokio workers ends on
    // partial schedule periods even though every shard preserves 5:1.
    const SHARDED_PERIOD_TOLERANCE: u32 = 4;
    assert!(
        heavy.abs_diff(50) <= SHARDED_PERIOD_TOLERANCE,
        "Heavy server count {heavy} should remain near 50"
    );
    assert!(
        light.abs_diff(10) <= SHARDED_PERIOD_TOLERANCE,
        "Light server count {light} should remain near 10"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
}

// ============================================================================
// Test: Consistent Hashing — same key always routes to same server
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_consistent_hashing_load_balancing() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;
    let (port3, listener3) = reserve_backend().await;

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-hash-proxy"
    listen_path: "/hash"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-hash"

upstreams:
  - id: "upstream-hash"
    name: "Consistent Hash Upstream"
    algorithm: consistent_hashing
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
      - host: "127.0.0.1"
        port: {port3}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    let s1 = tokio::spawn(start_identifying_server(listener1, "hash-server1"));
    let s2 = tokio::spawn(start_identifying_server(listener2, "hash-server2"));
    let s3 = tokio::spawn(start_identifying_server(listener3, "hash-server3"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();

    // Same client IP (127.0.0.1) should always route to the same server
    let mut first_server = String::new();
    for i in 0..20 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/hash/test-{}", proxy_port, i))
            .send()
            .await;

        match resp {
            Ok(r) => {
                assert!(r.status().is_success());
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if first_server.is_empty() {
                    first_server = server.clone();
                    println!("Consistent hashing selected server: {}", first_server);
                }
                assert_eq!(
                    server, first_server,
                    "Request {} went to {} instead of {}",
                    i, server, first_server
                );
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    gateway.shutdown();
    s1.abort();
    s2.abort();
    s3.abort();
}

// ============================================================================
// Test: Active Health Checks — unhealthy targets are excluded
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_active_health_check_excludes_unhealthy() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;

    // The first server is healthy; the second returns 500s.
    // Active health checks should mark the second unhealthy after threshold.
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-health-proxy"
    listen_path: "/health-test"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-health"

upstreams:
  - id: "upstream-health"
    name: "Health Check Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 1
        timeout_ms: 2000
        healthy_threshold: 1
        unhealthy_threshold: 2
        healthy_status_codes: [200]

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Server 1 is healthy, server 2 returns 500
    let s1 = tokio::spawn(start_identifying_server(listener1, "healthy-server"));
    let s2 = tokio::spawn(start_status_server(listener2, "unhealthy-server", 500));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    // Wait for health checks to run (interval=1s, threshold=2 → needs ~3s)
    sleep(Duration::from_secs(3)).await;

    let client = reqwest::Client::new();
    let mut counts: HashMap<String, u32> = HashMap::new();

    // After health checks run, all traffic should go to the healthy server
    for i in 0..20 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/health-test/test-{}",
                proxy_port, i
            ))
            .send()
            .await;

        match resp {
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("Health check distribution: {:?}", counts);

    // All traffic should go to the healthy server
    assert!(
        counts.get("healthy-server").copied().unwrap_or(0) == 20,
        "All 20 requests should go to healthy-server, got {:?}",
        counts
    );
    assert!(
        !counts.contains_key("unhealthy-server"),
        "No requests should go to unhealthy-server, got {:?}",
        counts
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
}

// ============================================================================
// Test: Passive Health Checks — backends returning errors get excluded
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_passive_health_check_marks_unhealthy() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;

    // One server always returns 500, passive health check should eventually mark it unhealthy
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-passive-proxy"
    listen_path: "/passive"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-passive"

upstreams:
  - id: "upstream-passive"
    name: "Passive Health Check Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
    health_checks:
      passive:
        unhealthy_status_codes: [500, 502, 503]
        unhealthy_threshold: 3
        unhealthy_window_seconds: 60

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Server 1 is healthy, server 2 always returns 500
    let s1 = tokio::spawn(start_identifying_server(listener1, "good-server"));
    let s2 = tokio::spawn(start_status_server(listener2, "bad-server", 500));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();

    // First, send enough requests that the bad server gets 3+ failures (threshold)
    // With round-robin across 2 servers, ~half go to bad-server
    for i in 0..10 {
        let _ = client
            .get(format!(
                "http://127.0.0.1:{}/passive/warmup-{}",
                proxy_port, i
            ))
            .send()
            .await;
    }

    // Give passive health check time to process
    sleep(Duration::from_millis(500)).await;

    // Now send more requests — bad-server should be excluded
    let mut counts: HashMap<String, u32> = HashMap::new();
    for i in 0..20 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/passive/test-{}",
                proxy_port, i
            ))
            .send()
            .await;

        match resp {
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("Passive health check distribution: {:?}", counts);

    // After passive health check kicks in, majority should go to good-server
    let good = counts.get("good-server").copied().unwrap_or(0);
    assert!(
        good >= 18,
        "At least 18 of 20 requests should go to good-server after passive health check, got {}",
        good
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
}

// ============================================================================
// Test: Active Health Check Recovery — server recovers and gets traffic again
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_active_health_check_recovery() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;

    // The first server is always healthy.
    // The second starts failing then recovers (flapping server).
    // Active health check should eventually re-include server 2.
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-recovery-proxy"
    listen_path: "/recovery"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-recovery"

upstreams:
  - id: "upstream-recovery"
    name: "Recovery Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 1
        timeout_ms: 2000
        healthy_threshold: 1
        unhealthy_threshold: 2
        healthy_status_codes: [200]

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Server 1 is always healthy. Server 2 starts by failing 4 health checks then recovers.
    let s1 = tokio::spawn(start_identifying_server(listener1, "always-healthy"));
    let s2 = tokio::spawn(start_flapping_server(listener2, "recovering", 4));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    // Wait for health checks: server2 fails first 4 checks, then recovers
    // interval=1s, so after ~6s server2 should have recovered
    sleep(Duration::from_secs(8)).await;

    let client = reqwest::Client::new();
    let mut counts: HashMap<String, u32> = HashMap::new();

    // After recovery, both servers should receive traffic
    for i in 0..20 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/recovery/test-{}",
                proxy_port, i
            ))
            .send()
            .await;

        match resp {
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("Recovery distribution: {:?}", counts);

    // Both servers should get some traffic after recovery
    assert!(
        counts.len() == 2,
        "Both servers should get traffic after recovery, got {:?}",
        counts
    );
    assert!(
        counts.get("always-healthy").copied().unwrap_or(0) > 0,
        "always-healthy should get traffic"
    );
    assert!(
        counts.get("recovering").copied().unwrap_or(0) > 0,
        "recovering server should get traffic after recovery"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
}

// ============================================================================
// Test: Config Reload Updates Upstream Targets (SIGHUP)
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_config_reload_updates_upstream_targets() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;
    let (port3, listener3) = reserve_backend().await;

    // Initial config with 2 targets
    let initial_config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-reload-proxy"
    listen_path: "/reload"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-reload"

upstreams:
  - id: "upstream-reload"
    name: "Reload Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(initial_config.as_bytes())
        .unwrap();

    let s1 = tokio::spawn(start_identifying_server(listener1, "target-a"));
    let s2 = tokio::spawn(start_identifying_server(listener2, "target-b"));
    let s3 = tokio::spawn(start_identifying_server(listener3, "target-c"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();

    // Verify initial state: traffic goes to target-a and target-b
    let mut initial_counts: HashMap<String, u32> = HashMap::new();
    for i in 0..10 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/reload/test-{}", proxy_port, i))
            .send()
            .await;
        if let Ok(r) = resp {
            let body = r.text().await.unwrap_or_default();
            let server = parse_server_name(&body);
            if !server.is_empty() {
                *initial_counts.entry(server).or_insert(0) += 1;
            }
        }
    }

    println!("Initial distribution: {:?}", initial_counts);
    assert!(
        initial_counts.contains_key("target-a"),
        "target-a should get traffic initially"
    );
    assert!(
        initial_counts.contains_key("target-b"),
        "target-b should get traffic initially"
    );
    assert!(
        !initial_counts.contains_key("target-c"),
        "target-c should NOT get traffic initially"
    );

    // Update config: add target-c, remove target-b
    let updated_config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-reload-proxy"
    listen_path: "/reload"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-reload"

upstreams:
  - id: "upstream-reload"
    name: "Reload Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port3}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(updated_config.as_bytes())
        .unwrap();

    // Send SIGHUP to reload config
    #[cfg(unix)]
    {
        let pid = gateway.child_mut().id();
        let _ = std::process::Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .output();
    }

    sleep(Duration::from_secs(2)).await;

    // Verify updated state: traffic goes to target-a and target-c
    let mut updated_counts: HashMap<String, u32> = HashMap::new();
    for i in 0..10 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/reload/updated-{}",
                proxy_port, i
            ))
            .send()
            .await;
        if let Ok(r) = resp {
            let body = r.text().await.unwrap_or_default();
            let server = parse_server_name(&body);
            if !server.is_empty() {
                *updated_counts.entry(server).or_insert(0) += 1;
            }
        }
    }

    println!("Updated distribution: {:?}", updated_counts);
    assert!(
        updated_counts.contains_key("target-a"),
        "target-a should get traffic after reload"
    );
    assert!(
        updated_counts.contains_key("target-c"),
        "target-c should get traffic after reload"
    );
    assert!(
        !updated_counts.contains_key("target-b"),
        "target-b should NOT get traffic after reload"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
    s3.abort();
}

// ============================================================================
// Test: Retry with Load Balancing — retry goes to different target
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_retry_selects_different_target() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;

    // One server always returns 502, retry should go to the other server
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-retry-proxy"
    listen_path: "/retry"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-retry"
    retry:
      max_retries: 3
      retryable_status_codes: [502, 503]
      retryable_methods: ["GET", "HEAD"]
      retry_on_connect_failure: true
      backoff: !fixed
        delay_ms: 100

upstreams:
  - id: "upstream-retry"
    name: "Retry Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Server 1 always returns 502, server 2 is healthy
    let s1 = tokio::spawn(start_status_server(listener1, "failing-server", 502));
    let s2 = tokio::spawn(start_identifying_server(listener2, "fallback-server"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();

    // Send requests — retry logic should route to fallback-server after 502 from failing-server
    let mut success_count = 0;
    for i in 0..10 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/retry/test-{}", proxy_port, i))
            .send()
            .await;

        match resp {
            Ok(r) => {
                if r.status().is_success() {
                    success_count += 1;
                }
            }
            Err(e) => eprintln!("Request {} error: {}", i, e),
        }
    }

    println!(
        "Retry test: {} successful responses out of 10",
        success_count
    );

    // At least some requests should succeed via retry to fallback-server
    assert!(
        success_count > 0,
        "Some requests should succeed via retry to fallback-server"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
}

#[ignore]
#[tokio::test]
async fn test_retry_final_status_marks_rotated_target_passively_unhealthy() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let initial_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let initial_port = initial_listener.local_addr().unwrap().port();
    let retry_listener = TcpListener::bind_test("127.0.0.1:0").await.unwrap();
    let retry_port = retry_listener.local_addr().unwrap().port();

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "retry-accounting-proxy"
    listen_path: "/retry-accounting"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {initial_port}
    strip_listen_path: true
    upstream_id: "retry-accounting-upstream"
    retry:
      max_retries: 1
      retryable_status_codes: [502]
      retryable_methods: ["GET"]
      retry_on_connect_failure: false
      backoff: !fixed
        delay_ms: 1

upstreams:
  - id: "retry-accounting-upstream"
    name: "Retry Accounting Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {initial_port}
        weight: 1
      - host: "127.0.0.1"
        port: {retry_port}
        weight: 1
    health_checks:
      passive:
        unhealthy_status_codes: [429]
        unhealthy_threshold: 1
        unhealthy_window_seconds: 60

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Round-robin dispatches the first request to initial-target. That response
    // is retryable (502), so the retry rotates to retry-target, whose final 429
    // is passively unhealthy. The follow-up probe should therefore avoid only
    // retry-target. Before #1943's fix the final 429 was charged to
    // initial-target, making the probe land on retry-target instead.
    let s1 = tokio::spawn(start_retry_accounting_server_on(
        initial_listener,
        "initial-target",
        502,
        200,
    ));
    let s2 = tokio::spawn(start_retry_accounting_server_on(
        retry_listener,
        "retry-target",
        429,
        429,
    ));

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();
    let trigger_resp = client
        .get(format!(
            "http://127.0.0.1:{}/retry-accounting/trigger",
            proxy_port
        ))
        .send()
        .await
        .expect("trigger request should complete");
    assert_eq!(trigger_resp.status().as_u16(), 429);
    let trigger_body = trigger_resp.text().await.unwrap_or_default();
    assert_eq!(parse_server_name(&trigger_body), "retry-target");

    sleep(Duration::from_millis(200)).await;

    let probe_resp = client
        .get(format!(
            "http://127.0.0.1:{}/retry-accounting/probe",
            proxy_port
        ))
        .send()
        .await
        .expect("probe request should complete");
    assert_eq!(probe_resp.status().as_u16(), 200);
    let probe_body = probe_resp.text().await.unwrap_or_default();
    assert_eq!(parse_server_name(&probe_body), "initial-target");

    gateway.shutdown();
    s1.abort();
    s2.abort();
}

/// Always answer 503 and count every request that reached this backend.
async fn start_counting_status_server(
    listener: TcpListener,
    status_code: u16,
    hits: std::sync::Arc<std::sync::atomic::AtomicU32>,
) {
    loop {
        if let Ok((mut stream, _)) = listener.accept().await {
            let hits = std::sync::Arc::clone(&hits);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = r#"{"server":"failing-target"}"#;
                let response = format!(
                    "HTTP/1.1 {} Error\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
                    status_code,
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    }
}

/// Issue #7742: a failed attempt that the retry loop absorbs on another target
/// still reaches passive health, so the failing target is ejected after
/// `unhealthy_threshold` failures even though every client response is a 200.
/// Before the fix only the final (successful) attempt was reported, the
/// failing target was never ejected, and it took about half of all attempts.
#[ignore]
#[tokio::test]
async fn test_retried_failures_reach_passive_health() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (good_port, good_listener) = reserve_backend().await;
    let (bad_port, bad_listener) = reserve_backend().await;

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "retried-health-proxy"
    listen_path: "/retried-health"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {good_port}
    strip_listen_path: true
    upstream_id: "retried-health-upstream"
    retry:
      max_retries: 2
      retryable_status_codes: [503]
      retryable_methods: ["GET"]
      backoff: !fixed
        delay_ms: 1

upstreams:
  - id: "retried-health-upstream"
    name: "Retried Health Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {good_port}
        weight: 1
      - host: "127.0.0.1"
        port: {bad_port}
        weight: 1
    health_checks:
      passive:
        unhealthy_status_codes: [503]
        unhealthy_threshold: 2
        unhealthy_window_seconds: 60
        healthy_after_seconds: 300

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    let bad_hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let s1 = tokio::spawn(start_identifying_server(good_listener, "good-target"));
    let s2 = tokio::spawn(start_counting_status_server(
        bad_listener,
        503,
        std::sync::Arc::clone(&bad_hits),
    ));

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();
    for request in 0..20 {
        let response = client
            .get(format!("http://127.0.0.1:{proxy_port}/retried-health/x"))
            .send()
            .await
            .expect("request should complete");
        assert_eq!(
            response.status().as_u16(),
            200,
            "request {request}: the retry must absorb the failing target"
        );
        let body = response.text().await.unwrap_or_default();
        assert_eq!(parse_server_name(&body), "good-target");
    }

    // `unhealthy_threshold: 2`: the failing target takes exactly the two
    // attempts that eject it. One extra is tolerated for scheduling slack;
    // before the fix it took about ten of the twenty requests' first attempts.
    let hits = bad_hits.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        (2..=3).contains(&hits),
        "the failing target must be passively ejected after its retried failures; it took {hits} attempts"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
}

// ============================================================================
// Test: All Unhealthy Fallback — when all targets are unhealthy, still serves
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_all_unhealthy_fallback() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;

    // Both servers return 500 on /health but 200 on other paths.
    // Active health checks will mark both as unhealthy,
    // but requests should still be served (fallback to all targets).
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-fallback-proxy"
    listen_path: "/fallback"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-fallback"

upstreams:
  - id: "upstream-fallback"
    name: "Fallback Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 1
        timeout_ms: 2000
        healthy_threshold: 1
        unhealthy_threshold: 2
        healthy_status_codes: [200]

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Both servers return 500 on /health (so active checks mark them unhealthy)
    // but they respond normally to other requests
    let s1 = tokio::spawn(start_status_server(listener1, "server-x", 500));
    let s2 = tokio::spawn(start_status_server(listener2, "server-y", 500));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    // Wait for active health checks to mark both unhealthy
    sleep(Duration::from_secs(3)).await;

    let client = reqwest::Client::new();

    // Even with all targets unhealthy, gateway should still route (fallback behavior)
    let mut response_count = 0;
    for i in 0..10 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/fallback/test-{}",
                proxy_port, i
            ))
            .send()
            .await;

        if resp.is_ok() {
            response_count += 1;
        }
    }

    println!(
        "Fallback test: {} responses received out of 10",
        response_count
    );

    // Should get responses even though all targets are unhealthy (fallback behavior)
    assert!(
        response_count == 10,
        "All 10 requests should get responses via fallback, got {}",
        response_count
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
}

// ============================================================================
// Test: Multiple Upstreams — different proxies use different upstreams
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_multiple_upstreams() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;
    let (port3, listener3) = reserve_backend().await;
    let (port4, listener4) = reserve_backend().await;

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "api-proxy"
    listen_path: "/api"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-api"

  - id: "static-proxy"
    listen_path: "/static"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port3}
    strip_listen_path: true
    upstream_id: "upstream-static"

upstreams:
  - id: "upstream-api"
    name: "API Servers"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1

  - id: "upstream-static"
    name: "Static Servers"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port3}
        weight: 1
      - host: "127.0.0.1"
        port: {port4}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    let s1 = tokio::spawn(start_identifying_server(listener1, "api-1"));
    let s2 = tokio::spawn(start_identifying_server(listener2, "api-2"));
    let s3 = tokio::spawn(start_identifying_server(listener3, "static-1"));
    let s4 = tokio::spawn(start_identifying_server(listener4, "static-2"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();

    // Test /api routes to api servers
    let mut api_servers: HashMap<String, u32> = HashMap::new();
    for i in 0..10 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/api/test-{}", proxy_port, i))
            .send()
            .await;
        if let Ok(r) = resp {
            let body = r.text().await.unwrap_or_default();
            let server = parse_server_name(&body);
            if !server.is_empty() {
                *api_servers.entry(server).or_insert(0) += 1;
            }
        }
    }

    // Test /static routes to static servers
    let mut static_servers: HashMap<String, u32> = HashMap::new();
    for i in 0..10 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/static/test-{}", proxy_port, i))
            .send()
            .await;
        if let Ok(r) = resp {
            let body = r.text().await.unwrap_or_default();
            let server = parse_server_name(&body);
            if !server.is_empty() {
                *static_servers.entry(server).or_insert(0) += 1;
            }
        }
    }

    println!("API servers: {:?}", api_servers);
    println!("Static servers: {:?}", static_servers);

    // API traffic should only go to api-1 and api-2
    assert!(
        api_servers.contains_key("api-1"),
        "api-1 should get /api traffic"
    );
    assert!(
        api_servers.contains_key("api-2"),
        "api-2 should get /api traffic"
    );
    assert!(
        !api_servers.contains_key("static-1"),
        "static-1 should NOT get /api traffic"
    );

    // Static traffic should only go to static-1 and static-2
    assert!(
        static_servers.contains_key("static-1"),
        "static-1 should get /static traffic"
    );
    assert!(
        static_servers.contains_key("static-2"),
        "static-2 should get /static traffic"
    );
    assert!(
        !static_servers.contains_key("api-1"),
        "api-1 should NOT get /static traffic"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
    s3.abort();
    s4.abort();
}

// ============================================================================
// Test: Weighted Targets with Unequal Weights (3:2:1 ratio)
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_weighted_round_robin_three_targets() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;
    let (port3, listener3) = reserve_backend().await;

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-wrr3-proxy"
    listen_path: "/wrr3"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-wrr3"

upstreams:
  - id: "upstream-wrr3"
    name: "WRR 3 Targets"
    algorithm: weighted_round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 3
      - host: "127.0.0.1"
        port: {port2}
        weight: 2
      - host: "127.0.0.1"
        port: {port3}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    let s1 = tokio::spawn(start_identifying_server(listener1, "weight-3"));
    let s2 = tokio::spawn(start_identifying_server(listener2, "weight-2"));
    let s3 = tokio::spawn(start_identifying_server(listener3, "weight-1"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();
    let mut counts: HashMap<String, u32> = HashMap::new();

    // Send 60 requests: expected ratio 3:2:1 → 30:20:10
    for i in 0..60 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/wrr3/test-{}", proxy_port, i))
            .send()
            .await;

        match resp {
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("WRR 3:2:1 distribution: {:?}", counts);

    let w3 = counts.get("weight-3").copied().unwrap_or(0);
    let w2 = counts.get("weight-2").copied().unwrap_or(0);
    let w1 = counts.get("weight-1").copied().unwrap_or(0);

    assert_eq!(w3 + w2 + w1, 60, "Total should be 60");
    // weight-3 should get the most, weight-1 the least
    assert!(
        w3 > w2,
        "weight-3 ({}) should get more than weight-2 ({})",
        w3,
        w2
    );
    assert!(
        w2 > w1,
        "weight-2 ({}) should get more than weight-1 ({})",
        w2,
        w1
    );
    // Production advances independent per-worker WRR schedules to avoid a
    // globally contended counter. A finite batch can therefore end with a few
    // partial schedule periods even though every worker preserves 3:2:1.
    // Unit tests cover the exact single-schedule sequence; this end-to-end
    // assertion allows one request of drift per typical hosted worker.
    const SHARDED_PERIOD_TOLERANCE: u32 = 4;
    assert!(
        w3.abs_diff(30) <= SHARDED_PERIOD_TOLERANCE,
        "weight-3 count {w3} should remain near 30"
    );
    assert!(
        w2.abs_diff(20) <= SHARDED_PERIOD_TOLERANCE,
        "weight-2 count {w2} should remain near 20"
    );
    assert!(
        w1.abs_diff(10) <= SHARDED_PERIOD_TOLERANCE,
        "weight-1 count {w1} should remain near 10"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
    s3.abort();
}

// ============================================================================
// Test: Combined Active + Passive Health Checks
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_combined_active_and_passive_health_checks() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;
    let (port3, listener3) = reserve_backend().await;

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-combined-proxy"
    listen_path: "/combined"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-combined"

upstreams:
  - id: "upstream-combined"
    name: "Combined Health Check Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
      - host: "127.0.0.1"
        port: {port3}
        weight: 1
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 1
        timeout_ms: 2000
        healthy_threshold: 1
        unhealthy_threshold: 2
        healthy_status_codes: [200]
      passive:
        unhealthy_status_codes: [500, 502, 503]
        unhealthy_threshold: 3
        unhealthy_window_seconds: 60

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Server 1 healthy, server 2 returns 500 (caught by active), server 3 healthy
    let s1 = tokio::spawn(start_identifying_server(listener1, "combined-ok-1"));
    let s2 = tokio::spawn(start_status_server(listener2, "combined-bad", 500));
    let s3 = tokio::spawn(start_identifying_server(listener3, "combined-ok-2"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    // Wait for active health checks to detect unhealthy server
    sleep(Duration::from_secs(3)).await;

    let client = reqwest::Client::new();
    let mut counts: HashMap<String, u32> = HashMap::new();

    for i in 0..20 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/combined/test-{}",
                proxy_port, i
            ))
            .send()
            .await;

        match resp {
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("Combined health check distribution: {:?}", counts);

    // Traffic should only go to healthy servers
    assert!(
        counts.get("combined-ok-1").copied().unwrap_or(0) > 0,
        "combined-ok-1 should get traffic"
    );
    assert!(
        counts.get("combined-ok-2").copied().unwrap_or(0) > 0,
        "combined-ok-2 should get traffic"
    );
    assert!(
        !counts.contains_key("combined-bad"),
        "combined-bad should NOT get traffic, got {:?}",
        counts
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
    s3.abort();
}

// ============================================================================
// Test: Unreachable Target — connection failure handled gracefully
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_unreachable_target_with_retry() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let unavailable_port = unbound_port()
        .await
        .expect("lease unavailable backend port");

    // One target is on a port where nothing is listening (connection refused)
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-unreachable-proxy"
    listen_path: "/unreachable"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-unreachable"
    retry:
      max_retries: 3
      retryable_status_codes: [502, 503]
      retryable_methods: ["GET"]
      retry_on_connect_failure: true
      backoff: !fixed
        delay_ms: 50

upstreams:
  - id: "upstream-unreachable"
    name: "Unreachable Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {unavailable_port}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Only the reachable backend has a listener; the other port stays leased.
    let s1 = tokio::spawn(start_identifying_server(listener1, "reachable-server"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();

    // Requests that initially hit the unreachable target should retry to the reachable one
    let mut success_count = 0;
    for i in 0..10 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/unreachable/test-{}",
                proxy_port, i
            ))
            .send()
            .await;

        match resp {
            Ok(r) => {
                if r.status().is_success() {
                    success_count += 1;
                }
            }
            Err(e) => eprintln!("Request {} error: {}", i, e),
        }
    }

    println!(
        "Unreachable target test: {} successes out of 10",
        success_count
    );

    // With retry logic and connection failure retry enabled,
    // requests should eventually reach the reachable server
    assert!(
        success_count > 0,
        "Some requests should succeed by retrying to the reachable server"
    );

    gateway.shutdown();
    s1.abort();
}

// ============================================================================
// Test: Single-Backend Proxy (no upstream_id) coexists with LB proxies
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_single_backend_and_load_balanced_coexist() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;
    let (port3, listener3) = reserve_backend().await;

    // Two proxies: one uses upstream_id (load balanced), one uses direct backend
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "direct-proxy"
    listen_path: "/direct"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true

  - id: "lb-proxy"
    listen_path: "/balanced"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-coexist"

upstreams:
  - id: "upstream-coexist"
    name: "Coexist Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
      - host: "127.0.0.1"
        port: {port3}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // direct-backend is the single-target server
    let s1 = tokio::spawn(start_identifying_server(listener1, "direct-backend"));
    // lb targets
    let s2 = tokio::spawn(start_identifying_server(listener2, "lb-target-1"));
    let s3 = tokio::spawn(start_identifying_server(listener3, "lb-target-2"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();

    // --- Test direct proxy (no upstream_id) ---
    let mut direct_servers: HashMap<String, u32> = HashMap::new();
    for i in 0..10 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/direct/test-{}", proxy_port, i))
            .send()
            .await;

        match resp {
            Ok(r) => {
                assert!(
                    r.status().is_success(),
                    "Direct request {} failed: {}",
                    i,
                    r.status()
                );
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *direct_servers.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Direct request {} failed: {}", i, e),
        }
    }

    println!("Direct proxy servers: {:?}", direct_servers);

    // All 10 requests should go to direct-backend (no load balancing)
    assert_eq!(
        direct_servers.get("direct-backend").copied().unwrap_or(0),
        10,
        "All 10 direct requests should go to direct-backend, got {:?}",
        direct_servers
    );
    assert!(
        !direct_servers.contains_key("lb-target-1") && !direct_servers.contains_key("lb-target-2"),
        "Direct proxy should NOT route to LB targets, got {:?}",
        direct_servers
    );

    // --- Test load-balanced proxy (with upstream_id) ---
    let mut lb_servers: HashMap<String, u32> = HashMap::new();
    for i in 0..10 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/balanced/test-{}",
                proxy_port, i
            ))
            .send()
            .await;

        match resp {
            Ok(r) => {
                assert!(
                    r.status().is_success(),
                    "LB request {} failed: {}",
                    i,
                    r.status()
                );
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *lb_servers.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("LB request {} failed: {}", i, e),
        }
    }

    println!("Load-balanced proxy servers: {:?}", lb_servers);

    // Traffic should be split across lb-target-1 and lb-target-2
    assert!(
        lb_servers.contains_key("lb-target-1") && lb_servers.contains_key("lb-target-2"),
        "LB proxy should route to both LB targets, got {:?}",
        lb_servers
    );
    assert!(
        !lb_servers.contains_key("direct-backend"),
        "LB proxy should NOT route to direct-backend, got {:?}",
        lb_servers
    );
    assert_eq!(
        lb_servers.get("lb-target-1").copied().unwrap_or(0),
        5,
        "lb-target-1 should get 5 requests"
    );
    assert_eq!(
        lb_servers.get("lb-target-2").copied().unwrap_or(0),
        5,
        "lb-target-2 should get 5 requests"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
    s3.abort();
}

// ============================================================================
// Test: Least Connections Load Balancing
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_least_connections_load_balancing() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;
    let (port3, listener3) = reserve_backend().await;

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-lc-proxy"
    listen_path: "/lc"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-lc"

upstreams:
  - id: "upstream-lc"
    name: "Least Connections Upstream"
    algorithm: least_connections
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
      - host: "127.0.0.1"
        port: {port3}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Use slow servers (200ms delay) so concurrent connections stay open
    // long enough for LC to see non-zero active connection counts.
    let s1 = tokio::spawn(start_slow_identifying_server(listener1, "lc-server1", 200));
    let s2 = tokio::spawn(start_slow_identifying_server(listener2, "lc-server2", 200));
    let s3 = tokio::spawn(start_slow_identifying_server(listener3, "lc-server3", 200));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();

    // Send 30 requests in concurrent batches of 6.
    // The 200ms server delay ensures connections overlap, giving LC real
    // connection counts to differentiate targets.
    let mut all_bodies: Vec<String> = Vec::new();
    for batch in 0..5 {
        let mut handles = Vec::new();
        for i in 0..6 {
            let c = client.clone();
            let pp = proxy_port;
            let idx = batch * 6 + i;
            handles.push(tokio::spawn(async move {
                let resp = c
                    .get(format!("http://127.0.0.1:{}/lc/test-{}", pp, idx))
                    .send()
                    .await;
                match resp {
                    Ok(r) => {
                        assert!(
                            r.status().is_success(),
                            "Request {} failed with {}",
                            idx,
                            r.status()
                        );
                        r.text().await.unwrap_or_default()
                    }
                    Err(e) => panic!("Request {} failed: {}", idx, e),
                }
            }));
        }
        for h in handles {
            all_bodies.push(h.await.unwrap());
        }
    }

    let mut counts: HashMap<String, u32> = HashMap::new();
    for body in &all_bodies {
        let server = parse_server_name(body);
        if !server.is_empty() {
            *counts.entry(server).or_insert(0) += 1;
        }
    }

    println!("Least connections distribution: {:?}", counts);

    // All 3 servers should receive traffic
    assert!(
        counts.len() == 3,
        "Expected traffic to 3 servers, got {:?}",
        counts
    );

    // Each server should get some traffic (LC distributes to least-loaded)
    for (server, count) in &counts {
        assert!(
            *count >= 3 && *count <= 20,
            "Server {} got {} requests — expected LC to spread across all targets (3-20 of 30)",
            server,
            count
        );
    }

    gateway.shutdown();
    s1.abort();
    s2.abort();
    s3.abort();
}

// ============================================================================
// Test: Random Load Balancing
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_random_load_balancing() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;
    let (port3, listener3) = reserve_backend().await;

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-rand-proxy"
    listen_path: "/rand"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-rand"

upstreams:
  - id: "upstream-rand"
    name: "Random Upstream"
    algorithm: random
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
      - host: "127.0.0.1"
        port: {port3}
        weight: 1

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    let s1 = tokio::spawn(start_identifying_server(listener1, "rand-server1"));
    let s2 = tokio::spawn(start_identifying_server(listener2, "rand-server2"));
    let s3 = tokio::spawn(start_identifying_server(listener3, "rand-server3"));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();
    let mut counts: HashMap<String, u32> = HashMap::new();

    // Send 90 requests to get a meaningful distribution sample
    for i in 0..90 {
        let resp = client
            .get(format!("http://127.0.0.1:{}/rand/test-{}", proxy_port, i))
            .send()
            .await;

        match resp {
            Ok(r) => {
                assert!(
                    r.status().is_success(),
                    "Request {} failed with {}",
                    i,
                    r.status()
                );
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("Random distribution: {:?}", counts);

    // All 3 servers should receive some traffic
    assert!(
        counts.len() == 3,
        "Expected traffic to all 3 servers with random distribution, got {:?}",
        counts
    );

    // With 90 requests across 3 targets, each should get at least some requests.
    // Statistical guarantee: P(any server gets 0 of 90) is vanishingly small.
    for (server, count) in &counts {
        assert!(
            *count >= 5,
            "Server {} got only {} requests — random distribution should spread across all targets",
            server,
            count
        );
    }

    gateway.shutdown();
    s1.abort();
    s2.abort();
    s3.abort();
}

// ============================================================================
// Test: Active Health Check with TCP Probes
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_active_health_check_tcp_probe() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    // Reserve the healthy backend continuously so concurrent functional tests
    // cannot steal a hard-coded port before its spawned server binds. Reserve a
    // second distinct ephemeral port through gateway startup so the harness
    // cannot allocate it for another listener. Releasing that reservation
    // below gives the TCP probe a deterministic refused target.
    let healthy_listener = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("reserve healthy TCP-probe backend");
    let healthy_port = healthy_listener.local_addr().unwrap().port();
    let unavailable_reservation = TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("reserve unavailable TCP-probe target");
    let unavailable_port = unavailable_reservation.local_addr().unwrap().port();

    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-tcp-probe-proxy"
    listen_path: "/tcp-probe"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {healthy_port}
    strip_listen_path: true
    upstream_id: "upstream-tcp-probe"

upstreams:
  - id: "upstream-tcp-probe"
    name: "TCP Probe Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {healthy_port}
        weight: 1
      - host: "127.0.0.1"
        port: {unavailable_port}
        weight: 1
    health_checks:
      active:
        probe_type: tcp
        interval_seconds: 1
        timeout_ms: 1000
        healthy_threshold: 1
        unhealthy_threshold: 2

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    let s1 = tokio::spawn(start_identifying_server(healthy_listener, "tcp-healthy"));

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;
    drop(unavailable_reservation);

    let client = reqwest::Client::new();

    // Observe the actual health-routing state instead of assuming two probe
    // intervals fit inside a fixed wall-clock sleep on a contended runner. Four
    // consecutive healthy responses cannot occur while round-robin still
    // admits the unavailable target.
    let convergence_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut consecutive_healthy = 0u8;
    while consecutive_healthy < 4 && tokio::time::Instant::now() < convergence_deadline {
        let healthy = match client
            .get(format!("http://127.0.0.1:{proxy_port}/tcp-probe/readiness"))
            .send()
            .await
        {
            Ok(response) => {
                let body = response.text().await.unwrap_or_default();
                parse_server_name(&body) == "tcp-healthy"
            }
            Err(_) => false,
        };
        consecutive_healthy = if healthy { consecutive_healthy + 1 } else { 0 };
        if consecutive_healthy < 4 {
            sleep(Duration::from_millis(100)).await;
        }
    }
    assert_eq!(
        consecutive_healthy, 4,
        "TCP active health checks did not converge before the deadline"
    );

    let mut counts: HashMap<String, u32> = HashMap::new();

    // All traffic should go to tcp-healthy after the TCP probe excludes the
    // deliberately unbound target.
    for i in 0..20 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/tcp-probe/test-{}",
                proxy_port, i
            ))
            .send()
            .await;

        match resp {
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("TCP probe health check distribution: {:?}", counts);

    assert_eq!(
        counts.get("tcp-healthy").copied().unwrap_or(0),
        20,
        "All 20 requests should go to tcp-healthy, got {:?}",
        counts
    );

    gateway.shutdown();
    s1.abort();
}

// ============================================================================
// Test: Passive Health Check Recovery Timer (healthy_after_seconds)
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_passive_health_check_recovery_timer() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;

    // Configure passive health check with a short recovery timer.
    // One server returns 500s initially then recovers, the other is always healthy.
    // After the recovery timer fires, the flapping server should be restored.
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-recovery-timer-proxy"
    listen_path: "/recovery-timer"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-recovery-timer"

upstreams:
  - id: "upstream-recovery-timer"
    name: "Recovery Timer Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
    health_checks:
      passive:
        unhealthy_status_codes: [500, 502, 503]
        unhealthy_threshold: 3
        unhealthy_window_seconds: 60
        healthy_after_seconds: 4

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Server 1 is always healthy. Server 2 fails first 10 requests then recovers.
    let s1 = tokio::spawn(start_identifying_server(listener1, "stable-server"));
    let s2 = tokio::spawn(start_flapping_server(listener2, "flapping-server", 10));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    let client = reqwest::Client::new();

    // Phase 1: Send requests to trigger passive health check marking server2 unhealthy
    for i in 0..10 {
        let _ = client
            .get(format!(
                "http://127.0.0.1:{}/recovery-timer/warmup-{}",
                proxy_port, i
            ))
            .send()
            .await;
    }
    sleep(Duration::from_millis(500)).await;

    // Phase 2: Verify bad server is excluded (most traffic to stable-server)
    let mut phase2_counts: HashMap<String, u32> = HashMap::new();
    for i in 0..10 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/recovery-timer/phase2-{}",
                proxy_port, i
            ))
            .send()
            .await;

        if let Ok(r) = resp {
            let body = r.text().await.unwrap_or_default();
            let server = parse_server_name(&body);
            if !server.is_empty() {
                *phase2_counts.entry(server).or_insert(0) += 1;
            }
        }
    }

    println!("Phase 2 (after marking unhealthy): {:?}", phase2_counts);
    let stable_phase2 = phase2_counts.get("stable-server").copied().unwrap_or(0);
    assert!(
        stable_phase2 >= 8,
        "At least 8/10 requests should go to stable-server while flapping is marked unhealthy, got {}",
        stable_phase2
    );

    // Phase 3: Wait for the recovery timer (healthy_after_seconds=4, check interval=1s)
    sleep(Duration::from_secs(6)).await;

    // Phase 4: After recovery timer fires, flapping-server (now returning 200s)
    // should be back in rotation and receive traffic
    let mut phase4_counts: HashMap<String, u32> = HashMap::new();
    for i in 0..20 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/recovery-timer/phase4-{}",
                proxy_port, i
            ))
            .send()
            .await;

        if let Ok(r) = resp {
            let body = r.text().await.unwrap_or_default();
            let server = parse_server_name(&body);
            if !server.is_empty() {
                *phase4_counts.entry(server).or_insert(0) += 1;
            }
        }
    }

    println!("Phase 4 (after recovery timer): {:?}", phase4_counts);

    // Both servers should receive traffic after recovery
    assert!(
        phase4_counts.len() == 2,
        "Both servers should get traffic after recovery timer, got {:?}",
        phase4_counts
    );
    assert!(
        phase4_counts.get("flapping-server").copied().unwrap_or(0) > 0,
        "flapping-server should get traffic after recovery timer restores it"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
}

// ============================================================================
// Test: Active Health Check with Custom Status Codes
// ============================================================================

#[ignore]
#[tokio::test]
async fn test_active_health_check_custom_status_codes() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let config_path = temp_dir.path().join("config.yaml");

    let (port1, listener1) = reserve_backend().await;
    let (port2, listener2) = reserve_backend().await;

    // Configure active health checks that accept 200 AND 503 as "healthy".
    // The first server returns 200 (healthy); the second returns 503.
    // Because 503 is in healthy_status_codes, BOTH servers should stay healthy.
    let config = format!(
        r#"
version: "1"
proxies:
  - id: "lb-custom-codes-proxy"
    listen_path: "/custom-codes"
    backend_scheme: http
    backend_host: "127.0.0.1"
    backend_port: {port1}
    strip_listen_path: true
    upstream_id: "upstream-custom-codes"

upstreams:
  - id: "upstream-custom-codes"
    name: "Custom Status Codes Upstream"
    algorithm: round_robin
    targets:
      - host: "127.0.0.1"
        port: {port1}
        weight: 1
      - host: "127.0.0.1"
        port: {port2}
        weight: 1
    health_checks:
      active:
        http_path: "/health"
        interval_seconds: 1
        timeout_ms: 2000
        healthy_threshold: 1
        unhealthy_threshold: 2
        healthy_status_codes: [200, 503]

consumers: []
plugin_configs: []
"#
    );

    std::fs::File::create(&config_path)
        .unwrap()
        .write_all(config.as_bytes())
        .unwrap();

    // Server 1 returns 200, server 2 returns 503 — but 503 is in healthy_status_codes
    let s1 = tokio::spawn(start_identifying_server(listener1, "ok-server"));
    let s2 = tokio::spawn(start_status_server(listener2, "maint-server", 503));
    sleep(Duration::from_millis(500)).await;

    let (mut gateway, proxy_port, _admin_port) =
        start_gateway_with_retry(config_path.to_str().unwrap()).await;

    // Wait for health checks to run — both should pass
    sleep(Duration::from_secs(3)).await;

    let client = reqwest::Client::new();
    let mut counts: HashMap<String, u32> = HashMap::new();

    // Both servers should be considered healthy since 503 is in the allowed list
    for i in 0..20 {
        let resp = client
            .get(format!(
                "http://127.0.0.1:{}/custom-codes/test-{}",
                proxy_port, i
            ))
            .send()
            .await;

        match resp {
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                let server = parse_server_name(&body);
                if !server.is_empty() {
                    *counts.entry(server).or_insert(0) += 1;
                }
            }
            Err(e) => panic!("Request {} failed: {}", i, e),
        }
    }

    println!("Custom status codes distribution: {:?}", counts);

    // Both servers should receive traffic since 503 is acceptable
    assert!(
        counts.len() == 2,
        "Both servers should get traffic (503 is in healthy_status_codes), got {:?}",
        counts
    );
    assert!(
        counts.get("ok-server").copied().unwrap_or(0) > 0,
        "ok-server should get traffic"
    );
    assert!(
        counts.get("maint-server").copied().unwrap_or(0) > 0,
        "maint-server should get traffic (503 is in healthy codes)"
    );

    gateway.shutdown();
    s1.abort();
    s2.abort();
}
