//! MongoDB Functional Tests
//!
//! Verifies that ferrum-edge works correctly with MongoDB as the database backend:
//! - Plaintext MongoDB connection (no TLS)
//! - TLS-encrypted MongoDB connection
//! - TLS-encrypted MongoDB connection without server certificate verification
//! - mTLS MongoDB connection (client certificate authentication)
//! - Full Admin API CRUD lifecycle (proxies, consumers, plugins, upstreams)
//! - Proxy traffic routing through a MongoDB-backed gateway
//! - Health endpoint reports MongoDB connectivity
//! - Plugin-config `expected_proxy_ids` precondition, over HTTP and directly
//!   against `MongoStore` (standalone + replica set)
//! - Index use of the admission uniqueness checks and batched incremental
//!   loads, read back from the server's profiler
//!
//! Prerequisites:
//!   1. MongoDB running on localhost:27017 (plaintext test)
//!      - Docker: `docker run -d --name mongo-test -p 127.0.0.1:27017:27017 mongo:9`
//!   2. For TLS/mTLS tests: TLS-enabled MongoDB with certs under
//!      `FERRUM_TEST_MONGO_CERT_DIR` (defaults to `/tmp/ferrum-mongo-tls-certs`)
//!      listening on 27018 (TLS) / 27019 (mTLS). Hosted data-plane CI
//!      provisions these fixtures inline; local runs skip unless present.
//!   3. Build the gateway: `cargo build`
//!
//! Hosted data-plane sets `FERRUM_DB_TLS_REQUIRED=1` with explicit
//! `FERRUM_TEST_MONGO_TLS_*` / `FERRUM_TEST_MONGO_CERT_DIR` values so missing
//! TLS fixtures fail closed. Local runs leave that flag unset and skip.
//!
//! Run with:
//!   cargo test --test functional_tests functional_mongodb -- --ignored --nocapture

use crate::scaffolding::port_registry::TestSocket;

use crate::common::{
    GatewayChildGuard, configure_coverage_gateway_command, continue_if_backend_available,
    continue_if_tls_fixture_available, host_port_from_db_url, tcp_endpoint_reachable,
};
use ferrum_edge::time_compat::UtcTimestamp;
use jsonwebtoken::{EncodingKey, Header, encode};
use mongodb::bson::{Bson, DateTime, Document, doc};
use mongodb::options::ClientOptions;
use mongodb::{Client as MongoClient, Database as MongoDatabase};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Default MongoDB connection for local development / CI.
const DEFAULT_MONGO_URL: &str = "mongodb://localhost:27017/ferrum_test";
const DEFAULT_MONGO_DATABASE: &str = "ferrum_test";

// A server has one `failCommand` fail point, and the filters in its data do not
// change that: arming it replaces what another test armed. Every test that uses
// it is therefore in the `mongo_fail_command` serial group.

/// Check if MongoDB is reachable at the expected address.
async fn mongodb_is_available(url: &str) -> bool {
    let host_port = host_port_from_db_url(url);
    tcp_endpoint_reachable(&host_port).await
}

/// Default certificate directory for TLS tests.
const DEFAULT_CERT_DIR: &str = "/tmp/ferrum-mongo-tls-certs";

/// Test harness for MongoDB functional testing.
struct MongoTestHarness {
    gateway_process: Option<GatewayChildGuard>,
    /// Private managed-TLS store for every gateway this harness spawns, so a
    /// child never writes `./ferrum-managed-tls` into the checkout (#5706).
    managed_tls_store: tempfile::TempDir,
    proxy_base_url: String,
    admin_base_url: String,
    jwt_secret: String,
    jwt_issuer: String,
    observability_token: String,
    mongo_app_name: String,
    admin_port: u16,
    proxy_port: u16,
}

impl MongoTestHarness {
    async fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let identity = crate::common::SpawnedGatewayIdentity::mint("mongodb");

        // Gateway handoff ports come from the registry outside the host's
        // ephemeral source range (leases are kept for the process).
        let admin_port = crate::scaffolding::ports::unbound_port().await?;
        let proxy_port = crate::scaffolding::ports::unbound_port().await?;

        Ok(Self {
            gateway_process: None,
            managed_tls_store: tempfile::TempDir::new()?,
            proxy_base_url: format!("http://127.0.0.1:{}", proxy_port),
            admin_base_url: format!("http://127.0.0.1:{}", admin_port),
            jwt_secret: identity.jwt_secret,
            jwt_issuer: identity.jwt_issuer,
            observability_token: identity.observability_token,
            mongo_app_name: format!("ferrum-functional-{}", Uuid::new_v4()),
            admin_port,
            proxy_port,
        })
    }

    fn mint_spawn_identity(&mut self) -> crate::common::SpawnedGatewayIdentity {
        let identity = crate::common::SpawnedGatewayIdentity::mint("mongodb");
        self.jwt_secret = identity.jwt_secret.clone();
        self.jwt_issuer = identity.jwt_issuer.clone();
        self.observability_token = identity.observability_token.clone();
        identity
    }

    /// Start the gateway with plaintext MongoDB connection.
    /// Retries up to 3 times with fresh ports to handle ephemeral port races.
    async fn start_gateway_plaintext(
        &mut self,
        mongo_url: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        const MAX_ATTEMPTS: u32 = 3;
        let mut last_err = String::new();
        for attempt in 1..=MAX_ATTEMPTS {
            match self.try_start_gateway_plaintext(mongo_url).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e.to_string();
                    eprintln!(
                        "start_gateway_plaintext attempt {}/{} failed: {}",
                        attempt, MAX_ATTEMPTS, last_err
                    );
                    if attempt < MAX_ATTEMPTS {
                        self.reallocate_ports().await?;
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            }
        }
        Err(format!(
            "Failed to start gateway (plaintext) after {} attempts: {}",
            MAX_ATTEMPTS, last_err
        )
        .into())
    }

    async fn try_start_gateway_plaintext(
        &mut self,
        mongo_url: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.try_start_gateway_plaintext_with_replica_set(mongo_url, None)
            .await
    }

    async fn try_start_gateway_plaintext_with_replica_set(
        &mut self,
        mongo_url: &str,
        replica_set: Option<&str>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.try_start_gateway_plaintext_with_env(mongo_url, replica_set, &[])
            .await
    }

    /// Same plaintext start, plus explicit env overrides applied last (so a
    /// caller can raise `FERRUM_DB_POLL_INTERVAL` or enable the change-stream
    /// watcher).
    async fn try_start_gateway_plaintext_with_env(
        &mut self,
        mongo_url: &str,
        replica_set: Option<&str>,
        extra_env: &[(&str, &str)],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let identity = self.mint_spawn_identity();
        let binary_path = find_binary()?;

        let mut command = Command::new(binary_path);
        command.arg("run");
        command
            .env("FERRUM_MODE", "database")
            .env("FERRUM_DB_TYPE", "mongodb")
            .env("FERRUM_DB_URL", mongo_url)
            .env("FERRUM_MONGO_DATABASE", DEFAULT_MONGO_DATABASE)
            .env("FERRUM_MONGO_APP_NAME", &self.mongo_app_name)
            .env("FERRUM_DB_POLL_INTERVAL", "2")
            .env("FERRUM_PROXY_HTTP_PORT", self.proxy_port.to_string())
            .env("FERRUM_ADMIN_HTTP_PORT", self.admin_port.to_string())
            .env(
                "FERRUM_TLS_MANAGED_STORE_PATH",
                self.managed_tls_store.path(),
            )
            .env("FERRUM_LOG_LEVEL", "info");
        if let Some(replica_set) = replica_set {
            command.env("FERRUM_MONGO_REPLICA_SET", replica_set);
        }
        for (key, value) in extra_env {
            command.env(key, value);
        }
        configure_coverage_gateway_command(&mut command);
        identity.apply_to_command(&mut command);
        self.spawn_and_wait_for_health(&mut command).await
    }

    /// Start the gateway against a MongoDB replica set.
    ///
    /// `POST /batch` needs multi-document transactions, which require a replica
    /// set (or mongos); `FERRUM_MONGO_REPLICA_SET` is what makes the store
    /// advertise that capability.
    async fn start_gateway_replica_set(
        &mut self,
        mongo_url: &str,
        replica_set: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        const MAX_ATTEMPTS: u32 = 3;
        let mut last_err = String::new();
        for attempt in 1..=MAX_ATTEMPTS {
            match self
                .try_start_gateway_plaintext_with_replica_set(mongo_url, Some(replica_set))
                .await
            {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e.to_string();
                    eprintln!(
                        "start_gateway_replica_set attempt {}/{} failed: {}",
                        attempt, MAX_ATTEMPTS, last_err
                    );
                    if attempt < MAX_ATTEMPTS {
                        self.reallocate_ports().await?;
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            }
        }
        Err(format!(
            "Failed to start gateway (replica set) after {} attempts: {}",
            MAX_ATTEMPTS, last_err
        )
        .into())
    }

    /// Start against a database of this test's own, which no other test's
    /// namespace-wide restore can clear. The caller drops it afterwards.
    async fn start_gateway_on_database(
        &mut self,
        mongo_url: &str,
        replica_set: Option<&str>,
        database: &str,
    ) -> Result<(), String> {
        const MAX_ATTEMPTS: u32 = 3;
        let mut last_err = String::new();
        for attempt in 1..=MAX_ATTEMPTS {
            let started = self
                .try_start_gateway_plaintext_with_env(
                    mongo_url,
                    replica_set,
                    &[("FERRUM_MONGO_DATABASE", database)],
                )
                .await
                .map_err(|error| error.to_string());
            let Err(error) = started else {
                return Ok(());
            };
            eprintln!("start on {database} attempt {attempt}/{MAX_ATTEMPTS} failed: {error}");
            last_err = error;
            if attempt < MAX_ATTEMPTS {
                self.reallocate_ports()
                    .await
                    .map_err(|error| error.to_string())?;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        Err(last_err)
    }

    /// Start against a replica set with the `config_changes` change-stream
    /// watcher enabled (issue #3330).
    ///
    /// `poll_interval_secs` and `max_backoff_secs` are caller-controlled so a
    /// single suite can prove prompt stream wake-ups (huge interval), reconnect
    /// recovery, and periodic-poll fallback (short interval + held-down watcher).
    /// `mongo_database` is overridden last so disruption can target an isolated
    /// database without touching the shared `ferrum_test` collections.
    async fn start_gateway_replica_set_change_stream(
        &mut self,
        mongo_url: &str,
        replica_set: &str,
        poll_interval_secs: u32,
        mongo_database: &str,
        max_backoff_secs: u32,
    ) -> Result<(), Box<dyn std::error::Error>> {
        const MAX_ATTEMPTS: u32 = 3;
        let poll_interval = poll_interval_secs.to_string();
        let max_backoff = max_backoff_secs.to_string();
        let mut last_err = String::new();
        for attempt in 1..=MAX_ATTEMPTS {
            let extra_env = [
                ("FERRUM_DB_POLL_INTERVAL", poll_interval.as_str()),
                ("FERRUM_MONGO_DATABASE", mongo_database),
                ("FERRUM_MONGO_CHANGE_STREAM_ENABLED", "true"),
                ("FERRUM_MONGO_CHANGE_STREAM_DEBOUNCE_MS", "50"),
                (
                    "FERRUM_MONGO_CHANGE_STREAM_MAX_BACKOFF_SECONDS",
                    max_backoff.as_str(),
                ),
            ];
            match self
                .try_start_gateway_plaintext_with_env(mongo_url, Some(replica_set), &extra_env)
                .await
            {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e.to_string();
                    eprintln!(
                        "start_gateway_replica_set_change_stream attempt {}/{} failed: {}",
                        attempt, MAX_ATTEMPTS, last_err
                    );
                    if attempt < MAX_ATTEMPTS {
                        self.reallocate_ports().await?;
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            }
        }
        Err(format!(
            "Failed to start gateway (change stream) after {} attempts: {}",
            MAX_ATTEMPTS, last_err
        )
        .into())
    }

    /// Start the gateway with TLS-encrypted MongoDB connection.
    /// Retries up to 3 times with fresh ports to handle ephemeral port races.
    async fn start_gateway_tls(
        &mut self,
        mongo_url: &str,
        cert_dir: &str,
        insecure: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        const MAX_ATTEMPTS: u32 = 3;
        let mut last_err = String::new();
        for attempt in 1..=MAX_ATTEMPTS {
            match self
                .try_start_gateway_tls(mongo_url, cert_dir, insecure)
                .await
            {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e.to_string();
                    eprintln!(
                        "start_gateway_tls attempt {}/{} failed: {}",
                        attempt, MAX_ATTEMPTS, last_err
                    );
                    if attempt < MAX_ATTEMPTS {
                        self.reallocate_ports().await?;
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            }
        }
        Err(format!(
            "Failed to start gateway (tls) after {} attempts: {}",
            MAX_ATTEMPTS, last_err
        )
        .into())
    }

    async fn try_start_gateway_tls(
        &mut self,
        mongo_url: &str,
        cert_dir: &str,
        insecure: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let identity = self.mint_spawn_identity();
        let binary_path = find_binary()?;
        let ca_cert_path = format!("{}/ca.crt", cert_dir);
        let tls_mode = if insecure { "require" } else { "verify-full" };
        let mut command = Command::new(binary_path);
        command.arg("run");
        command
            .env("FERRUM_MODE", "database")
            .env("FERRUM_DB_TYPE", "mongodb")
            .env("FERRUM_DB_URL", mongo_url)
            .env("FERRUM_MONGO_DATABASE", DEFAULT_MONGO_DATABASE)
            .env("FERRUM_MONGO_APP_NAME", &self.mongo_app_name)
            .env("FERRUM_DB_POLL_INTERVAL", "2")
            .env("FERRUM_PROXY_HTTP_PORT", self.proxy_port.to_string())
            .env("FERRUM_ADMIN_HTTP_PORT", self.admin_port.to_string())
            .env(
                "FERRUM_TLS_MANAGED_STORE_PATH",
                self.managed_tls_store.path(),
            )
            .env("FERRUM_LOG_LEVEL", "info")
            .env("FERRUM_DB_TLS_MODE", tls_mode);
        if !insecure {
            command.env("FERRUM_DB_TLS_CA_CERT_PATH", &ca_cert_path);
        }

        configure_coverage_gateway_command(&mut command);
        identity.apply_to_command(&mut command);
        self.spawn_and_wait_for_health(&mut command).await
    }

    /// Start the gateway with mTLS MongoDB connection (client certificate auth).
    /// Retries up to 3 times with fresh ports to handle ephemeral port races.
    async fn start_gateway_mtls(
        &mut self,
        mongo_url: &str,
        cert_dir: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        const MAX_ATTEMPTS: u32 = 3;
        let mut last_err = String::new();
        for attempt in 1..=MAX_ATTEMPTS {
            match self.try_start_gateway_mtls(mongo_url, cert_dir).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = e.to_string();
                    eprintln!(
                        "start_gateway_mtls attempt {}/{} failed: {}",
                        attempt, MAX_ATTEMPTS, last_err
                    );
                    if attempt < MAX_ATTEMPTS {
                        self.reallocate_ports().await?;
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            }
        }
        Err(format!(
            "Failed to start gateway (mtls) after {} attempts: {}",
            MAX_ATTEMPTS, last_err
        )
        .into())
    }

    async fn try_start_gateway_mtls(
        &mut self,
        mongo_url: &str,
        cert_dir: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let identity = self.mint_spawn_identity();
        let binary_path = find_binary()?;
        let ca_cert_path = format!("{}/ca.crt", cert_dir);
        let client_cert_path = format!("{}/client.crt", cert_dir);
        let client_key_path = format!("{}/client.key", cert_dir);

        let mut command = Command::new(binary_path);
        command.arg("run");
        command
            .env("FERRUM_MODE", "database")
            .env("FERRUM_DB_TYPE", "mongodb")
            .env("FERRUM_DB_URL", mongo_url)
            .env("FERRUM_MONGO_DATABASE", DEFAULT_MONGO_DATABASE)
            .env("FERRUM_MONGO_APP_NAME", &self.mongo_app_name)
            .env("FERRUM_DB_POLL_INTERVAL", "2")
            .env("FERRUM_PROXY_HTTP_PORT", self.proxy_port.to_string())
            .env("FERRUM_ADMIN_HTTP_PORT", self.admin_port.to_string())
            .env(
                "FERRUM_TLS_MANAGED_STORE_PATH",
                self.managed_tls_store.path(),
            )
            .env("FERRUM_LOG_LEVEL", "info")
            .env("FERRUM_DB_TLS_MODE", "verify-full")
            .env("FERRUM_DB_TLS_CA_CERT_PATH", &ca_cert_path)
            .env("FERRUM_DB_TLS_CLIENT_CERT_PATH", &client_cert_path)
            .env("FERRUM_DB_TLS_CLIENT_KEY_PATH", &client_key_path);
        configure_coverage_gateway_command(&mut command);
        identity.apply_to_command(&mut command);
        self.spawn_and_wait_for_health(&mut command).await
    }

    /// Spawn the gateway and wait until it is ready. The error of a failed start
    /// includes the gateway's own output.
    async fn spawn_and_wait_for_health(
        &mut self,
        command: &mut Command,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.gateway_process = Some(GatewayChildGuard::spawn(command)?);
        let Err(error) = self.wait_for_health().await else {
            return Ok(());
        };
        let Some(mut child) = self.gateway_process.take() else {
            return Err(error);
        };
        child.shutdown();
        Err(format!("{error}\n{}", child.startup_diagnostics()).into())
    }

    /// Lease fresh handoff ports after a failed startup attempt.
    async fn reallocate_ports(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        self.admin_port = crate::scaffolding::ports::unbound_port().await?;
        self.proxy_port = crate::scaffolding::ports::unbound_port().await?;

        self.admin_base_url = format!("http://127.0.0.1:{}", self.admin_port);
        self.proxy_base_url = format!("http://127.0.0.1:{}", self.proxy_port);
        Ok(())
    }

    async fn wait_for_health(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let identity = crate::common::SpawnedGatewayIdentity {
            jwt_secret: self.jwt_secret.clone(),
            jwt_issuer: self.jwt_issuer.clone(),
            observability_token: self.observability_token.clone(),
        };
        let child = self
            .gateway_process
            .as_mut()
            .ok_or("gateway process missing")?;
        crate::common::wait_for_owned_gateway_identity(
            child.child_mut(),
            self.admin_port,
            &identity,
            Duration::from_secs(30),
        )
        .await
        .map_err(|e| e.to_string())?;
        println!("  Gateway (mongodb) is ready!");
        Ok(())
    }

    fn generate_token(&self) -> Result<String, Box<dyn std::error::Error>> {
        let now = UtcTimestamp::now();
        let claims = json!({
            "iss": self.jwt_issuer,
            "sub": "test-admin",
            "role": "admin",
            "iat": now.unix_timestamp(),
            "nbf": now.unix_timestamp(),
            "exp": (now.checked_add(::time::SignedDuration::seconds(3600)).unwrap()).unix_timestamp(),
            "jti": Uuid::new_v4().to_string()
        });

        let header = Header::new(jsonwebtoken::Algorithm::HS256);
        let key = EncodingKey::from_secret(self.jwt_secret.as_bytes()).unwrap();
        Ok(encode(&header, &claims, &key)?)
    }
}

impl Drop for MongoTestHarness {
    fn drop(&mut self) {
        // Reap before `managed_tls_store` is removed.
        if let Some(mut child) = self.gateway_process.take() {
            child.shutdown();
        }
    }
}

fn find_binary() -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    crate::common::locate_binary(false).map_err(|e| -> Box<dyn std::error::Error> { e })
}

/// Create a simple echo HTTP server for backend testing.
/// Serve line echo on a listener the test bound and still holds, so the backend
/// port is never released and re-bound.
async fn start_echo_backend(
    listener: tokio::net::TcpListener,
) -> Result<tokio::task::JoinHandle<()>, Box<dyn std::error::Error>> {
    let handle = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
                let (reader, mut writer) = socket.into_split();
                let mut buf_reader = tokio::io::BufReader::new(reader);
                let mut line = String::new();

                if buf_reader.read_line(&mut line).await.is_err() {
                    return;
                }

                // Read headers until blank line
                loop {
                    line.clear();
                    if buf_reader.read_line(&mut line).await.is_err() {
                        return;
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }

                let body = r#"{"status":"ok","backend":"echo","db":"mongodb"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = writer.write_all(response.as_bytes()).await;
            });
        }
    });

    Ok(handle)
}

/// Run the full CRUD + proxy routing test suite against a running harness.
async fn run_crud_and_proxy_tests(
    harness: &MongoTestHarness,
    backend_port: u16,
    test_prefix: &str,
) {
    let client = reqwest::Client::new();
    let token = harness.generate_token().expect("Failed to generate token");
    let auth_header = format!("Bearer {}", token);

    // Use unique IDs per test run to avoid conflicts
    let run_id = Uuid::new_v4().to_string()[..8].to_string();
    let proxy_id = format!("{}-proxy-{}", test_prefix, run_id);
    let consumer_id = format!("{}-consumer-{}", test_prefix, run_id);
    let plugin_id = format!("{}-plugin-{}", test_prefix, run_id);

    // Test 1: Health check reports MongoDB
    println!("\n--- {}: Health Check ---", test_prefix);
    let resp = client
        .get(format!("{}/health", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("Health check failed");
    assert!(resp.status().is_success());
    let health: serde_json::Value = resp.json().await.expect("Parse health");
    assert_eq!(health["status"], "ok");
    assert_eq!(health["database"]["status"], "connected");
    assert_eq!(health["database"]["type"], "mongodb");
    println!("  OK: Health reports mongodb connected");

    // Test 2: Create proxy
    println!("\n--- {}: Create Proxy ---", test_prefix);
    let resp = client
        .post(format!("{}/proxies", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .json(&json!({
            "id": &proxy_id,
            "name": format!("{}-test", test_prefix),
            "listen_path": format!("/mongo-test-{}", run_id),
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": true,
        }))
        .send()
        .await
        .expect("Create proxy failed");
    assert!(
        resp.status().is_success(),
        "Create proxy: {}",
        resp.status()
    );
    println!("  OK: Proxy created");

    // Test 3: Read proxy back
    println!("\n--- {}: Get Proxy ---", test_prefix);
    let resp = client
        .get(format!("{}/proxies/{}", harness.admin_base_url, proxy_id))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("Get proxy failed");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "Get proxy failed with {}: {}",
        status,
        body
    );
    let proxy: serde_json::Value = serde_json::from_str(&body).expect("Parse proxy");
    assert_eq!(proxy["id"], proxy_id);
    println!("  OK: Proxy retrieved from MongoDB");

    // Test 4: Create consumer
    println!("\n--- {}: Create Consumer ---", test_prefix);
    let resp = client
        .post(format!("{}/consumers", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .json(&json!({
            "id": &consumer_id,
            "username": format!("user-{}", run_id),
            "custom_id": format!("custom-{}", run_id),
        }))
        .send()
        .await
        .expect("Create consumer failed");
    assert!(
        resp.status().is_success(),
        "Create consumer: {}",
        resp.status()
    );
    println!("  OK: Consumer created");

    // Test 5: Read consumer back
    let resp = client
        .get(format!(
            "{}/consumers/{}",
            harness.admin_base_url, consumer_id
        ))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("Get consumer failed");
    assert!(resp.status().is_success());
    let consumer: serde_json::Value = resp.json().await.expect("Parse consumer");
    assert_eq!(consumer["id"], consumer_id);
    println!("  OK: Consumer retrieved from MongoDB");

    // Test 6: Create plugin config
    println!("\n--- {}: Create Plugin Config ---", test_prefix);
    let resp = client
        .post(format!("{}/plugins/config", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .json(&json!({
            "id": &plugin_id,
            "plugin_name": "rate_limiting",
            "scope": "proxy",
            "proxy_id": &proxy_id,
            "enabled": true,
            "config": {
                "limit_by": "ip",
                "limits": [{"scope": "default", "requests_per_minute": 100}]
            }
        }))
        .send()
        .await
        .expect("Create plugin config failed");
    assert!(
        resp.status().is_success(),
        "Create plugin: {}",
        resp.status()
    );
    println!("  OK: Plugin config created");

    // Test 7: Wait for DB poll and route through proxy
    println!("\n--- {}: Route Traffic Through Proxy ---", test_prefix);
    tokio::time::sleep(Duration::from_secs(3)).await;

    let resp = client
        .get(format!("{}/mongo-test-{}", harness.proxy_base_url, run_id))
        .send()
        .await
        .expect("Proxy request failed");
    assert!(
        resp.status().is_success(),
        "Proxy routing failed: {}",
        resp.status()
    );
    let body: serde_json::Value = resp.json().await.expect("Parse proxy response");
    assert_eq!(body["db"], "mongodb");
    println!("  OK: Traffic routed through MongoDB-backed proxy");

    // Test 8: Update proxy
    println!("\n--- {}: Update Proxy ---", test_prefix);
    let resp = client
        .put(format!("{}/proxies/{}", harness.admin_base_url, proxy_id))
        .header("Authorization", &auth_header)
        .json(&json!({
            "id": &proxy_id,
            "name": format!("{}-updated", test_prefix),
            "listen_path": format!("/mongo-test-{}", run_id),
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": backend_port,
            "strip_listen_path": false,
        }))
        .send()
        .await
        .expect("Update proxy failed");
    assert!(
        resp.status().is_success(),
        "Update proxy: {}",
        resp.status()
    );
    println!("  OK: Proxy updated");

    // Test 9: Delete resources
    println!("\n--- {}: Delete Resources ---", test_prefix);
    let resp = client
        .delete(format!(
            "{}/plugins/config/{}?expected_proxy_ids={}",
            harness.admin_base_url, plugin_id, proxy_id
        ))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("Delete plugin failed");
    assert!(resp.status().is_success(), "Delete plugin");

    let resp = client
        .delete(format!("{}/proxies/{}", harness.admin_base_url, proxy_id))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("Delete proxy failed");
    assert!(resp.status().is_success(), "Delete proxy");

    let resp = client
        .delete(format!(
            "{}/consumers/{}",
            harness.admin_base_url, consumer_id
        ))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("Delete consumer failed");
    assert!(resp.status().is_success(), "Delete consumer");
    println!("  OK: All resources deleted");

    // Verify deletion
    tokio::time::sleep(Duration::from_secs(1)).await;
    let resp = client
        .get(format!("{}/proxies/{}", harness.admin_base_url, proxy_id))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("Get deleted proxy");
    assert_eq!(
        resp.status().as_u16(),
        404,
        "Proxy should be 404 after delete"
    );
    println!("  OK: Deletion verified");
}

// ==========================================================================
// Test: Plaintext MongoDB Connection
// ==========================================================================

#[tokio::test]
#[ignore]
async fn test_mongodb_plaintext_full_lifecycle() {
    println!("\n=== MongoDB Plaintext Functional Test ===\n");

    let mongo_url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());

    let mongo_host_port = host_port_from_db_url(&mongo_url);
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&mongo_url).await,
        &format!("not available at {mongo_host_port}"),
    ) {
        return;
    }

    // Start echo backend
    let backend_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("Bind backend");
    let backend_port = backend_listener.local_addr().expect("Backend addr").port();
    let _backend = start_echo_backend(backend_listener)
        .await
        .expect("Start echo");
    println!("Echo backend on port {}", backend_port);

    // Start gateway
    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_plaintext(&mongo_url)
        .await
        .expect("Start gateway with MongoDB");

    println!(
        "Gateway started (admin={}, proxy={})",
        harness.admin_port, harness.proxy_port
    );

    // Run full test suite
    run_crud_and_proxy_tests(&harness, backend_port, "plaintext").await;

    println!("\n=== MongoDB Plaintext Test PASSED ===\n");
}

// ==========================================================================
// Test: TLS MongoDB Connection
// ==========================================================================

#[tokio::test]
#[ignore]
async fn test_mongodb_tls_connection() {
    println!("\n=== MongoDB TLS Functional Test (verify-full) ===\n");

    let mongo_url = std::env::var("FERRUM_TEST_MONGO_TLS_URL")
        .unwrap_or_else(|_| "mongodb://localhost:27018/ferrum_test".to_string());
    let cert_dir = std::env::var("FERRUM_TEST_MONGO_CERT_DIR")
        .unwrap_or_else(|_| DEFAULT_CERT_DIR.to_string());

    let ca_path = format!("{cert_dir}/ca.crt");
    let ca_exists = std::path::Path::new(&ca_path).exists();
    let host_port = host_port_from_db_url(&mongo_url);
    let reachable = mongodb_is_available(&mongo_url).await;
    if !continue_if_tls_fixture_available(
        "mongodb",
        ca_exists && reachable,
        &format!(
            "verify-full fixture unavailable (ca_exists={ca_exists}, reachable at {host_port}); \
             hosted data-plane CI provisions Mongo TLS inline"
        ),
    ) {
        return;
    }

    let backend_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("Bind backend");
    let backend_port = backend_listener.local_addr().expect("Backend addr").port();
    let _backend = start_echo_backend(backend_listener)
        .await
        .expect("Start echo");

    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_tls(&mongo_url, &cert_dir, false)
        .await
        .expect("Start gateway with MongoDB TLS");

    run_crud_and_proxy_tests(&harness, backend_port, "tls").await;

    println!("\n=== MongoDB TLS Test PASSED ===\n");
}

// ==========================================================================
// Test: TLS MongoDB Connection Without Server Certificate Verification
// ==========================================================================

#[tokio::test]
#[ignore]
async fn test_mongodb_tls_require_connection() {
    println!("\n=== MongoDB TLS Require Functional Test ===\n");

    let mongo_url = std::env::var("FERRUM_TEST_MONGO_TLS_REQUIRE_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_TLS_URL"))
        .unwrap_or_else(|_| "mongodb://localhost:27018/ferrum_test".to_string());
    let cert_dir = std::env::var("FERRUM_TEST_MONGO_CERT_DIR")
        .unwrap_or_else(|_| DEFAULT_CERT_DIR.to_string());

    let host_port = host_port_from_db_url(&mongo_url);
    let reachable = mongodb_is_available(&mongo_url).await;
    if !continue_if_tls_fixture_available(
        "mongodb",
        reachable,
        &format!(
            "require-mode fixture unavailable (reachable at {host_port}); \
             hosted data-plane CI provisions Mongo TLS inline"
        ),
    ) {
        return;
    }

    let backend_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("Bind backend");
    let backend_port = backend_listener.local_addr().expect("Backend addr").port();
    let _backend = start_echo_backend(backend_listener)
        .await
        .expect("Start echo");

    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_tls(&mongo_url, &cert_dir, true)
        .await
        .expect("Start gateway with MongoDB TLS require");

    run_crud_and_proxy_tests(&harness, backend_port, "tls-require").await;

    println!("\n=== MongoDB TLS Require Test PASSED ===\n");
}

// ==========================================================================
// Test: mTLS MongoDB Connection (Client Certificate Authentication)
// ==========================================================================

#[tokio::test]
#[ignore]
async fn test_mongodb_mtls_connection() {
    println!("\n=== MongoDB mTLS Functional Test ===\n");

    let mongo_url = std::env::var("FERRUM_TEST_MONGO_MTLS_URL")
        .unwrap_or_else(|_| "mongodb://localhost:27019/ferrum_test".to_string());
    let cert_dir = std::env::var("FERRUM_TEST_MONGO_CERT_DIR")
        .unwrap_or_else(|_| DEFAULT_CERT_DIR.to_string());

    let client_cert = format!("{cert_dir}/client.crt");
    let client_key = format!("{cert_dir}/client.key");
    let ca_path = format!("{cert_dir}/ca.crt");
    let certs_present = std::path::Path::new(&client_cert).exists()
        && std::path::Path::new(&client_key).exists()
        && std::path::Path::new(&ca_path).exists();
    let host_port = host_port_from_db_url(&mongo_url);
    let reachable = mongodb_is_available(&mongo_url).await;
    if !continue_if_tls_fixture_available(
        "mongodb",
        certs_present && reachable,
        &format!(
            "mTLS fixture unavailable (certs_present={certs_present}, reachable at {host_port}); \
             hosted data-plane CI provisions Mongo mTLS inline"
        ),
    ) {
        return;
    }

    let backend_listener = tokio::net::TcpListener::bind_test("127.0.0.1:0")
        .await
        .expect("Bind backend");
    let backend_port = backend_listener.local_addr().expect("Backend addr").port();
    let _backend = start_echo_backend(backend_listener)
        .await
        .expect("Start echo");

    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_mtls(&mongo_url, &cert_dir)
        .await
        .expect("Start gateway with MongoDB mTLS");

    run_crud_and_proxy_tests(&harness, backend_port, "mtls").await;

    println!("\n=== MongoDB mTLS Test PASSED ===\n");
}

// ==========================================================================
// Test: POST /batch atomicity semantics per MongoDB topology (issue #2401)
// ==========================================================================

/// One graph that spans every dependency phase: an upstream, a proxy that
/// references it, and a proxy-scoped plugin config attached to that proxy.
fn batch_graph(run_id: &str, upstream_id: &str) -> serde_json::Value {
    json!({
        "consumers": [{
            "id": format!("batch-consumer-{run_id}"),
            "username": format!("batch-user-{run_id}"),
        }],
        "upstreams": [{
            "id": upstream_id,
            "name": format!("batch-upstream-{run_id}"),
            "targets": [{"host": "10.0.0.10", "port": 8080, "weight": 100}],
            "algorithm": "round_robin",
        }],
        "proxies": [{
            "id": format!("batch-proxy-{run_id}"),
            "name": format!("batch-proxy-{run_id}"),
            "listen_path": format!("/batch-atomic-{run_id}"),
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": 8080,
            "upstream_id": upstream_id,
            "plugins": [{"plugin_config_id": format!("batch-plugin-{run_id}")}],
        }],
        "plugin_configs": [{
            "id": format!("batch-plugin-{run_id}"),
            "plugin_name": "request_size_limiting",
            "scope": "proxy",
            "proxy_id": format!("batch-proxy-{run_id}"),
            "enabled": true,
            "config": {"max_bytes": 1048576},
        }],
    })
}

async fn resource_exists(
    client: &reqwest::Client,
    harness: &MongoTestHarness,
    auth_header: &str,
    path: &str,
) -> bool {
    let resp = client
        .get(format!("{}{}", harness.admin_base_url, path))
        .header("Authorization", auth_header)
        .send()
        .await
        .expect("admin GET");
    resp.status().as_u16() != 404
}

/// Standalone MongoDB has no multi-document transactions, so `POST /batch`
/// cannot be applied all-or-nothing. It must be refused with `501` **before any
/// mutation** rather than falling back to per-family writes that can strand half
/// a graph.
#[tokio::test]
#[ignore]
async fn test_mongodb_batch_atomicity_refused_on_standalone() {
    println!("\n=== MongoDB Standalone Batch Refusal Test ===\n");

    let mongo_url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    // Same required standalone backend as the plaintext lifecycle cell, so it
    // takes the same fail-closed gate: a missing container must fail the hosted
    // job rather than return success after a silent skip.
    let mongo_host_port = host_port_from_db_url(&mongo_url);
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&mongo_url).await,
        &format!("not available at {mongo_host_port}"),
    ) {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_plaintext(&mongo_url)
        .await
        .expect("Start gateway with standalone MongoDB");

    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let run_id = Uuid::new_v4().to_string()[..8].to_string();
    let upstream_id = format!("batch-upstream-{run_id}");
    let graph = batch_graph(&run_id, &upstream_id);

    let resp = client
        .post(format!("{}/batch", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .json(&graph)
        .send()
        .await
        .expect("POST /batch");
    let status = resp.status().as_u16();
    let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(
        status, 501,
        "standalone MongoDB must refuse POST /batch: {body:?}"
    );
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("FERRUM_MONGO_REPLICA_SET"),
        "the refusal must name the configuration that enables the guarantee: {body:?}"
    );
    println!("  OK: standalone refusal returns 501 with remediation");

    // Refused before any mutation: not one resource from the graph exists.
    for path in [
        format!("/consumers/batch-consumer-{run_id}"),
        format!("/upstreams/{upstream_id}"),
        format!("/proxies/batch-proxy-{run_id}"),
        format!("/plugins/config/batch-plugin-{run_id}"),
    ] {
        assert!(
            !resource_exists(&client, &harness, &auth_header, &path).await,
            "refused batch must not have written {path}"
        );
    }
    println!("  OK: nothing was written before the refusal");
    println!("\n=== MongoDB Standalone Batch Refusal Test PASSED ===\n");
}

/// Standalone MongoDB seeds the default namespace's registry row, and a full
/// `GET /backup` exports it. Restoring that unchanged export must succeed: the
/// row already matches, so restore writes no registry row and needs no
/// replica set. A backup that would change the row is refused with `501`
/// before anything is deleted, since standalone MongoDB cannot write the
/// registry atomically (issue #7532).
#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_restores_an_unchanged_backup_with_its_registry_row() {
    println!("\n=== MongoDB Standalone Registry Restore Test ===\n");

    let mongo_url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    // Same required standalone backend (and fail-closed gate) as the other
    // standalone cells in this job.
    let mongo_host_port = host_port_from_db_url(&mongo_url);
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&mongo_url).await,
        &format!("not available at {mongo_host_port}"),
    ) {
        return;
    }

    // A fresh database, so the seeded registry row and this test's resources
    // are the whole `ferrum` namespace being backed up and restored.
    let database = format!("ferrum_registry_restore_{}", Uuid::new_v4().simple());
    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_on_database(&mongo_url, None, &database)
        .await
        .expect("Start gateway with standalone MongoDB");

    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let proxy = json!({
        "id": "registry-restore-proxy",
        "listen_path": "/registry-restore",
        "backend_host": "127.0.0.1",
        "backend_port": 9
    });
    let (status, body) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::POST,
        "/proxies",
        Some(&proxy),
    )
    .await;
    assert_eq!(status, 201, "create proxy: {body:?}");

    let (status, backup) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::GET,
        "/backup",
        None,
    )
    .await;
    assert_eq!(status, 200, "backup: {backup:?}");
    assert_eq!(
        backup["namespace_registry"]["name"], "ferrum",
        "a full standalone export carries the seeded registry row: {backup:?}"
    );

    let (status, restored) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::POST,
        "/restore?confirm=true&confirm_non_atomic=true",
        Some(&backup),
    )
    .await;
    assert_eq!(
        status, 200,
        "an unchanged backup restores on standalone MongoDB: {restored:?}"
    );
    let (status, _) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::GET,
        "/proxies/registry-restore-proxy",
        None,
    )
    .await;
    assert_eq!(status, 200, "the restored proxy is present");
    println!("  OK: unchanged backup restored");

    let mut changed = backup.clone();
    changed["namespace_registry"]["description"] = json!("changed on restore");
    changed["proxies"] = json!([]);
    let (status, refused) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::POST,
        "/restore?confirm=true&confirm_non_atomic=true",
        Some(&changed),
    )
    .await;
    assert_eq!(
        status, 501,
        "a registry change is refused on standalone MongoDB: {refused:?}"
    );
    assert!(
        refused["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("FERRUM_MONGO_REPLICA_SET"),
        "the refusal names the configuration that enables it: {refused:?}"
    );
    let (status, _) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::GET,
        "/proxies/registry-restore-proxy",
        None,
    )
    .await;
    assert_eq!(status, 200, "the refused restore deleted nothing");
    println!("  OK: registry change refused before the clear");

    drop(harness);
    if let Ok(client) = MongoClient::with_uri_str(&mongo_url).await {
        let _ = client.database(&database).drop().await;
    }
    println!("\n=== MongoDB Standalone Registry Restore Test PASSED ===\n");
}

/// Standalone MongoDB cannot commit an unconditional restore atomically: the
/// proxies, plugin configs and their associations land in separate writes, so
/// a gateway reloading mid-restore could serve a route without its plugins.
/// The restore is refused with `409` before anything is deleted unless the
/// caller passes `confirm_non_atomic=true`; with it, the restore runs and
/// every route comes back with its global, proxy-group and proxy plugins.
#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_restore_requires_non_atomic_confirmation() {
    println!("\n=== MongoDB Standalone Non-Atomic Restore Confirmation Test ===\n");

    let mongo_url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    let mongo_host_port = host_port_from_db_url(&mongo_url);
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&mongo_url).await,
        &format!("not available at {mongo_host_port}"),
    ) {
        return;
    }

    let database = format!("ferrum_non_atomic_restore_{}", Uuid::new_v4().simple());
    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    let mut started = Err(String::new());
    for attempt in 1..=3 {
        match harness
            .try_start_gateway_plaintext_with_env(
                &mongo_url,
                None,
                &[("FERRUM_MONGO_DATABASE", database.as_str())],
            )
            .await
        {
            Ok(()) => {
                started = Ok(());
                break;
            }
            Err(error) => {
                let message = error.to_string();
                drop(error);
                eprintln!(
                    "standalone non-atomic restore start attempt {attempt}/3 failed: {message}"
                );
                started = Err(message);
                harness.reallocate_ports().await.expect("reallocate ports");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    started.expect("Start gateway with standalone MongoDB");

    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let (status, body) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::POST,
        "/proxies",
        Some(&json!({
            "id": "pre-restore-proxy",
            "listen_path": "/pre-restore",
            "backend_host": "127.0.0.1",
            "backend_port": 9
        })),
    )
    .await;
    assert_eq!(status, 201, "create proxy: {body:?}");

    let payload = json!({
        "proxies": [{
            "id": "guarded",
            "listen_path": "/guarded",
            "backend_host": "127.0.0.1",
            "backend_port": 9,
            "plugins": [{"plugin_config_id": "guarded-keyauth"}, {"plugin_config_id": "guarded-acl"}]
        }],
        "consumers": [{
            "id": "alice",
            "username": "alice",
            "credentials": {"keyauth": [{"key": "alice-non-atomic-restore-key"}]}
        }],
        "plugin_configs": [
            {
                "id": "guarded-keyauth",
                "plugin_name": "key_auth",
                "scope": "proxy",
                "proxy_id": "guarded",
                "enabled": true,
                "config": {}
            },
            {
                "id": "guarded-acl",
                "plugin_name": "access_control",
                "scope": "proxy_group",
                "enabled": true,
                "config": {"allowed_consumers": ["alice"]}
            },
            {
                "id": "global-rate-limit",
                "plugin_name": "rate_limiting",
                "scope": "global",
                "enabled": true,
                "config": {"limits": [{"scope": "default", "window_seconds": 60, "max_requests": 100}]}
            }
        ]
    });

    for path in [
        "/restore?confirm=true",
        "/restore?confirm=true&confirm_non_atomic=false",
    ] {
        let (status, refused) = admin_call(
            &client,
            &harness,
            &auth_header,
            reqwest::Method::POST,
            path,
            Some(&payload),
        )
        .await;
        assert_eq!(
            status, 409,
            "standalone MongoDB must refuse {path} without the opt-in: {refused:?}"
        );
        let error = refused["error"].as_str().unwrap_or_default();
        assert!(
            error.contains("cannot commit an unconditional restore atomically")
                && error.contains("without their plugins"),
            "the refusal explains the risk: {refused:?}"
        );
        assert_eq!(
            refused["confirmation_required"], "confirm_non_atomic=true",
            "the refusal names the opt-in: {refused:?}"
        );
    }
    let (status, _) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::GET,
        "/proxies/pre-restore-proxy",
        None,
    )
    .await;
    assert_eq!(status, 200, "the refused restore deleted nothing");
    println!("  OK: refused with 409 before the clear");

    let (status, restored) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::POST,
        "/restore?confirm=true&confirm_non_atomic=true",
        Some(&payload),
    )
    .await;
    assert_eq!(status, 200, "the opt-in restore succeeds: {restored:?}");
    assert_eq!(restored["restored"]["proxies"], 1, "{restored:?}");
    assert_eq!(restored["restored"]["plugin_configs"], 3, "{restored:?}");
    let (status, _) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::GET,
        "/proxies/pre-restore-proxy",
        None,
    )
    .await;
    assert_eq!(status, 404, "the opt-in restore replaced the namespace");
    let (status, guarded) = admin_call(
        &client,
        &harness,
        &auth_header,
        reqwest::Method::GET,
        "/proxies/guarded",
        None,
    )
    .await;
    assert_eq!(status, 200, "the restored proxy is present: {guarded:?}");
    let mut associated: Vec<&str> = guarded["plugins"]
        .as_array()
        .map(|plugins| {
            plugins
                .iter()
                .filter_map(|plugin| plugin["plugin_config_id"].as_str())
                .collect()
        })
        .unwrap_or_default();
    associated.sort_unstable();
    assert_eq!(
        associated,
        ["guarded-acl", "guarded-keyauth"],
        "the restored proxy keeps both plugin associations: {guarded:?}"
    );
    for id in ["guarded-keyauth", "guarded-acl", "global-rate-limit"] {
        let (status, plugin) = admin_call(
            &client,
            &harness,
            &auth_header,
            reqwest::Method::GET,
            &format!("/plugins/config/{id}"),
            None,
        )
        .await;
        assert_eq!(status, 200, "plugin config {id} restored: {plugin:?}");
    }
    println!("  OK: confirm_non_atomic=true restores the full graph");

    drop(harness);
    if let Ok(client) = MongoClient::with_uri_str(&mongo_url).await {
        let _ = client.database(&database).drop().await;
    }
    println!("\n=== MongoDB Standalone Non-Atomic Restore Confirmation Test PASSED ===\n");
}

/// Replica-set MongoDB persists the whole graph in one transaction. A duplicate
/// in a later dependency phase must roll back the earlier phases, and the
/// corrected retry must apply cleanly.
///
/// Requires a replica set. Set `FERRUM_TEST_MONGO_REPLICA_SET` (and optionally
/// `FERRUM_TEST_MONGO_REPLICA_SET_URL`) to run it; skipped otherwise, because a
/// plain `mongo:9` container cannot start a transaction.
#[tokio::test]
#[ignore]
async fn test_mongodb_batch_atomicity_all_or_nothing_on_replica_set() {
    println!("\n=== MongoDB Replica-Set Batch Atomicity Test ===\n");

    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set — no replica set available");
        return;
    };
    let mongo_url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    // The env opt-in above stays a plain skip (a replica set is not part of the
    // required-backend set). But once it is declared, an unreachable member is a
    // provisioning failure, not a reason to report success.
    let mongo_host_port = host_port_from_db_url(&mongo_url);
    if !continue_if_backend_available(
        "mongodb-replica-set",
        mongodb_is_available(&mongo_url).await,
        &format!("declared but not available at {mongo_host_port}"),
    ) {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_replica_set(&mongo_url, &replica_set)
        .await
        .expect("Start gateway with MongoDB replica set");

    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let run_id = Uuid::new_v4().to_string()[..8].to_string();

    // Seed the upstream the graph will collide with. Consumers are written
    // before upstreams, so the collision fails a *later* dependency phase.
    let taken_upstream = format!("batch-taken-upstream-{run_id}");
    let resp = client
        .post(format!("{}/upstreams", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .json(&json!({
            "id": &taken_upstream,
            "name": &taken_upstream,
            "targets": [{"host": "10.0.0.10", "port": 8080, "weight": 100}],
            "algorithm": "round_robin",
        }))
        .send()
        .await
        .expect("seed upstream");
    let seed_status = resp.status();
    assert!(seed_status.is_success(), "seed upstream: {seed_status}");

    let conflicting = batch_graph(&run_id, &taken_upstream);
    let resp = client
        .post(format!("{}/batch", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .json(&conflicting)
        .send()
        .await
        .expect("POST /batch");
    let status = resp.status().as_u16();
    let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(
        status, 409,
        "a duplicate in the graph must reject the whole graph: {body:?}"
    );
    assert!(
        body.get("created").is_none(),
        "a rejected graph must not report created counts: {body:?}"
    );

    // The consumer phase ran before the collision; nothing may survive.
    for path in [
        format!("/consumers/batch-consumer-{run_id}"),
        format!("/proxies/batch-proxy-{run_id}"),
        format!("/plugins/config/batch-plugin-{run_id}"),
    ] {
        assert!(
            !resource_exists(&client, &harness, &auth_header, &path).await,
            "a rolled-back MongoDB batch must not leave {path}"
        );
    }
    println!("  OK: an earlier phase was rolled back with the failing one");

    // Corrected retry: the identical consumer/proxy/plugin IDs still apply,
    // which is only possible because the failed attempt committed nothing.
    let fixed_upstream = format!("batch-fixed-upstream-{run_id}");
    let resp = client
        .post(format!("{}/batch", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .json(&batch_graph(&run_id, &fixed_upstream))
        .send()
        .await
        .expect("POST /batch retry");
    let status = resp.status().as_u16();
    let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(status, 201, "corrected retry must succeed: {body:?}");
    assert_eq!(body["created"]["consumers"], 1);
    assert_eq!(body["created"]["upstreams"], 1);
    assert_eq!(body["created"]["proxies"], 1);
    assert_eq!(body["created"]["plugin_configs"], 1);
    println!("  OK: corrected retry applied the whole graph");
    println!("\n=== MongoDB Replica-Set Batch Atomicity Test PASSED ===\n");
}

// ==========================================================================
// Test: plugin-config `expected_proxy_ids` precondition (issue #6756, #6744)
// ==========================================================================
//
// `PUT`/`DELETE /plugins/config/{id}` require `expected_proxy_ids` and refuse
// with `412` — before any mutation — when a proxy that references the config is
// missing from the set. The SQLite expectations live in
// `tests/integration/admin_conditional_write_tests.rs`; these cells pin the
// same contract on MongoDB, both standalone (lease-guarded check) and replica
// set (check repeated inside the write transaction).

/// Issue one admin request and return `(status, json body)`. A `204` or other
/// non-JSON body comes back as `Value::Null`.
async fn admin_call(
    client: &reqwest::Client,
    harness: &MongoTestHarness,
    auth_header: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<&serde_json::Value>,
) -> (u16, serde_json::Value) {
    let mut request = client
        .request(
            method.clone(),
            format!("{}{}", harness.admin_base_url, path),
        )
        .header("Authorization", auth_header);
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request
        .send()
        .await
        .unwrap_or_else(|e| panic!("{method} {path}: {e}"));
    let status = response.status().as_u16();
    let text = response.text().await.unwrap_or_default();
    let value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    (status, value)
}

/// A proxy that references `plugin_ids` through its association list.
fn expected_ids_proxy(id: &str, plugin_ids: &[&str]) -> serde_json::Value {
    json!({
        "id": id,
        "name": format!("expected-ids-{id}"),
        "listen_path": format!("/{id}"),
        "backend_scheme": "http",
        "backend_host": "127.0.0.1",
        "backend_port": 8080,
        "plugins": plugin_ids
            .iter()
            .map(|plugin_id| json!({"plugin_config_id": plugin_id}))
            .collect::<Vec<_>>(),
    })
}

fn expected_ids_plugin(id: &str, scope: &str, origin: &str) -> serde_json::Value {
    json!({
        "id": id,
        "plugin_name": "cors",
        "scope": scope,
        "enabled": true,
        "config": {"allowed_origins": [origin]},
    })
}

/// Durable proxy -> plugin association as the admin API reads it back.
async fn proxy_references_plugin(
    client: &reqwest::Client,
    harness: &MongoTestHarness,
    auth_header: &str,
    proxy_id: &str,
    plugin_id: &str,
) -> bool {
    let (status, body) = admin_call(
        client,
        harness,
        auth_header,
        reqwest::Method::GET,
        &format!("/proxies/{proxy_id}"),
        None,
    )
    .await;
    assert_eq!(status, 200, "GET proxy {proxy_id}: {body:?}");
    body["plugins"]
        .as_array()
        .map(|plugins| {
            plugins
                .iter()
                .any(|entry| entry["plugin_config_id"] == plugin_id)
        })
        .unwrap_or(false)
}

/// Durable plugin-config document, or `None` when it is gone.
async fn plugin_config_state(
    client: &reqwest::Client,
    harness: &MongoTestHarness,
    auth_header: &str,
    plugin_id: &str,
) -> Option<serde_json::Value> {
    let (status, body) = admin_call(
        client,
        harness,
        auth_header,
        reqwest::Method::GET,
        &format!("/plugins/config/{plugin_id}"),
        None,
    )
    .await;
    match status {
        200 => Some(body),
        404 => None,
        other => panic!("GET plugin config {plugin_id}: {other} {body:?}"),
    }
}

/// The fields a refused write must leave untouched.
fn plugin_config_fingerprint(body: &serde_json::Value) -> serde_json::Value {
    json!({
        "scope": body["scope"],
        "proxy_id": body["proxy_id"],
        "config": body["config"],
    })
}

/// Drive the full `expected_proxy_ids` contract against a running
/// MongoDB-backed gateway. Every id carries a fresh run suffix because the
/// standalone and replica-set cells share a persistent database.
async fn assert_plugin_config_expected_proxy_ids_enforced(harness: &MongoTestHarness, label: &str) {
    use reqwest::Method;

    let client = reqwest::Client::new();
    let auth = format!("Bearer {}", harness.generate_token().expect("token"));
    let run = Uuid::new_v4().to_string()[..8].to_string();
    let pa = format!("{label}-epi-pa-{run}");
    let pb = format!("{label}-epi-pb-{run}");
    let pc_del = format!("{label}-epi-del-{run}");
    let pc_lonely = format!("{label}-epi-lonely-{run}");
    let pc_move = format!("{label}-epi-move-{run}");
    let pc_home = format!("{label}-epi-home-{run}");

    let create = |path: &'static str, body: serde_json::Value| {
        let client = client.clone();
        let auth = auth.clone();
        async move {
            let (status, reply) =
                admin_call(&client, harness, &auth, Method::POST, path, Some(&body)).await;
            assert_eq!(status, 201, "create {path} {}: {reply:?}", body["id"]);
        }
    };
    let refs = |proxy: &str, plugin: &str| {
        let client = client.clone();
        let auth = auth.clone();
        let proxy = proxy.to_string();
        let plugin = plugin.to_string();
        async move { proxy_references_plugin(&client, harness, &auth, &proxy, &plugin).await }
    };

    // ---------------------------------------------------------------- DELETE
    println!("\n--- {label}: DELETE /plugins/config expected_proxy_ids ---");
    create(
        "/plugins/config",
        expected_ids_plugin(&pc_del, "proxy_group", "https://a.example"),
    )
    .await;
    create("/proxies", expected_ids_proxy(&pa, &[pc_del.as_str()])).await;
    create("/proxies", expected_ids_proxy(&pb, &[pc_del.as_str()])).await;
    let del_before = plugin_config_fingerprint(
        &plugin_config_state(&client, harness, &auth, &pc_del)
            .await
            .expect("pc_del exists"),
    );

    // Absent parameter: 400, nothing deleted.
    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::DELETE,
        &format!("/plugins/config/{pc_del}"),
        None,
    )
    .await;
    assert_eq!(status, 400, "absent expected_proxy_ids: {body:?}");

    // Malformed values: duplicate, empty entry, invalid id, repeated key.
    for query in [
        format!("expected_proxy_ids={pa},{pa}"),
        format!("expected_proxy_ids={pa},,{pb}"),
        "expected_proxy_ids=bad!id".to_string(),
        format!("expected_proxy_ids={pa}&expected_proxy_ids={pb}"),
    ] {
        let (status, body) = admin_call(
            &client,
            harness,
            &auth,
            Method::DELETE,
            &format!("/plugins/config/{pc_del}?{query}"),
            None,
        )
        .await;
        assert_eq!(status, 400, "malformed {query}: {body:?}");
    }
    assert!(
        plugin_config_state(&client, harness, &auth, &pc_del)
            .await
            .is_some(),
        "a 400 must not delete the plugin config"
    );
    assert!(refs(&pa, &pc_del).await && refs(&pb, &pc_del).await);
    println!("  OK: absent/malformed expected_proxy_ids -> 400, nothing deleted");

    // A referencing proxy outside the expected set: 412 naming it, state intact.
    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::DELETE,
        &format!("/plugins/config/{pc_del}?expected_proxy_ids={pa}"),
        None,
    )
    .await;
    assert_eq!(status, 412, "incomplete expected set: {body:?}");
    let error = body["error"].as_str().unwrap_or_default();
    assert!(error.contains(&pb), "412 must name {pb}: {body:?}");
    assert!(
        !error.contains(&pa),
        "412 must not name expected {pa}: {body:?}"
    );
    let del_after = plugin_config_state(&client, harness, &auth, &pc_del)
        .await
        .expect("a 412 must not delete the plugin config");
    assert_eq!(plugin_config_fingerprint(&del_after), del_before);
    assert!(
        refs(&pa, &pc_del).await,
        "a refused delete must not detach the expected proxy"
    );
    assert!(
        refs(&pb, &pc_del).await,
        "a refused delete must not detach the unexpected proxy"
    );
    println!("  OK: incomplete set -> 412 naming the proxy; config and associations intact");

    // The complete set, in a different order: delete lands, associations gone.
    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::DELETE,
        &format!("/plugins/config/{pc_del}?expected_proxy_ids={pb},{pa}"),
        None,
    )
    .await;
    assert_eq!(status, 204, "complete expected set: {body:?}");
    assert!(
        plugin_config_state(&client, harness, &auth, &pc_del)
            .await
            .is_none()
    );
    assert!(!refs(&pa, &pc_del).await && !refs(&pb, &pc_del).await);
    println!("  OK: complete set (order-insensitive) -> 204, associations removed");

    // An explicitly empty expectation deletes an unreferenced config.
    create(
        "/plugins/config",
        expected_ids_plugin(&pc_lonely, "global", "https://a.example"),
    )
    .await;
    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::DELETE,
        &format!("/plugins/config/{pc_lonely}?expected_proxy_ids="),
        None,
    )
    .await;
    assert_eq!(status, 204, "empty expectation on unreferenced: {body:?}");
    println!("  OK: empty expectation deletes an unreferenced config");

    // ------------------------------------------------------------------- PUT
    println!("\n--- {label}: PUT /plugins/config expected_proxy_ids ---");
    create(
        "/plugins/config",
        expected_ids_plugin(&pc_move, "proxy_group", "https://a.example"),
    )
    .await;
    for proxy in [&pa, &pb] {
        let (status, body) = admin_call(
            &client,
            harness,
            &auth,
            Method::PUT,
            &format!("/proxies/{proxy}"),
            Some(&expected_ids_proxy(proxy, &[pc_move.as_str()])),
        )
        .await;
        assert_eq!(status, 200, "attach {proxy} to {pc_move}: {body:?}");
    }
    let move_before = plugin_config_fingerprint(
        &plugin_config_state(&client, harness, &auth, &pc_move)
            .await
            .expect("pc_move exists"),
    );
    let global = expected_ids_plugin(&pc_move, "global", "https://b.example");

    // Absent and malformed parameters: 400 even though the body is valid.
    for query in [
        String::new(),
        format!("?expected_proxy_ids={pa},{pa}"),
        "?expected_proxy_ids=bad!id".to_string(),
        format!("?expected_proxy_ids={pa}&expected_proxy_ids={pb}"),
    ] {
        let (status, body) = admin_call(
            &client,
            harness,
            &auth,
            Method::PUT,
            &format!("/plugins/config/{pc_move}{query}"),
            Some(&global),
        )
        .await;
        assert_eq!(status, 400, "PUT {query:?}: {body:?}");
    }
    println!("  OK: absent/malformed expected_proxy_ids -> 400");

    // Retarget to global with an incomplete set: 412, nothing changed.
    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::PUT,
        &format!("/plugins/config/{pc_move}?expected_proxy_ids={pa}"),
        Some(&global),
    )
    .await;
    assert_eq!(status, 412, "incomplete retarget: {body:?}");
    assert!(
        body["error"].as_str().unwrap_or_default().contains(&pb),
        "412 must name {pb}: {body:?}"
    );
    let move_after = plugin_config_state(&client, harness, &auth, &pc_move)
        .await
        .expect("a 412 must not delete the plugin config");
    assert_eq!(
        plugin_config_fingerprint(&move_after),
        move_before,
        "a refused PUT must leave the plugin config unchanged"
    );
    assert!(refs(&pa, &pc_move).await && refs(&pb, &pc_move).await);
    println!("  OK: incomplete set -> 412; scope/config and associations intact");

    // Complete set (order-insensitive): retarget lands, both proxies detached.
    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::PUT,
        &format!("/plugins/config/{pc_move}?expected_proxy_ids={pb},{pa}"),
        Some(&global),
    )
    .await;
    assert_eq!(status, 200, "complete retarget: {body:?}");
    let moved = plugin_config_state(&client, harness, &auth, &pc_move)
        .await
        .expect("retargeted config exists");
    assert_eq!(moved["scope"], "global");
    assert_eq!(
        moved["config"]["allowed_origins"],
        json!(["https://b.example"])
    );
    assert!(!refs(&pa, &pc_move).await && !refs(&pb, &pc_move).await);
    println!("  OK: complete set -> 200, retargeted and detached");

    // Re-home a proxy_group config onto pb while pa references it.
    create(
        "/plugins/config",
        expected_ids_plugin(&pc_home, "proxy_group", "https://a.example"),
    )
    .await;
    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::PUT,
        &format!("/proxies/{pa}"),
        Some(&expected_ids_proxy(&pa, &[pc_home.as_str()])),
    )
    .await;
    assert_eq!(status, 200, "attach {pa} to {pc_home}: {body:?}");
    let home_before = plugin_config_fingerprint(
        &plugin_config_state(&client, harness, &auth, &pc_home)
            .await
            .expect("pc_home exists"),
    );
    let mut homed = expected_ids_plugin(&pc_home, "proxy", "https://a.example");
    homed["proxy_id"] = json!(pb);
    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::PUT,
        &format!("/plugins/config/{pc_home}?expected_proxy_ids="),
        Some(&homed),
    )
    .await;
    assert_eq!(status, 412, "re-home with {pa} unexpected: {body:?}");
    assert!(
        body["error"].as_str().unwrap_or_default().contains(&pa),
        "412 must name {pa}: {body:?}"
    );
    let home_after = plugin_config_state(&client, harness, &auth, &pc_home)
        .await
        .expect("pc_home exists");
    assert_eq!(plugin_config_fingerprint(&home_after), home_before);
    assert!(refs(&pa, &pc_home).await, "refused re-home kept {pa}");
    assert!(!refs(&pb, &pc_home).await, "refused re-home attached {pb}");

    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::PUT,
        &format!("/plugins/config/{pc_home}?expected_proxy_ids={pa}"),
        Some(&homed),
    )
    .await;
    assert_eq!(status, 200, "re-home with {pa} expected: {body:?}");
    assert!(!refs(&pa, &pc_home).await, "re-home detaches {pa}");
    assert!(refs(&pb, &pc_home).await, "re-home attaches {pb}");
    println!("  OK: proxy-scoped re-home -> 412 then 200 with the old target expected");

    // The kept target need not be listed: a same-target update with an
    // empty expectation succeeds while pb references the config.
    let mut tweaked = expected_ids_plugin(&pc_home, "proxy", "https://c.example");
    tweaked["proxy_id"] = json!(pb);
    let (status, body) = admin_call(
        &client,
        harness,
        &auth,
        Method::PUT,
        &format!("/plugins/config/{pc_home}?expected_proxy_ids="),
        Some(&tweaked),
    )
    .await;
    assert_eq!(status, 200, "kept target update: {body:?}");
    let kept = plugin_config_state(&client, harness, &auth, &pc_home)
        .await
        .expect("pc_home exists");
    assert_eq!(kept["proxy_id"], json!(pb));
    assert_eq!(
        kept["config"]["allowed_origins"],
        json!(["https://c.example"])
    );
    assert!(refs(&pb, &pc_home).await, "kept target stays attached");
    println!("  OK: proxy-scoped PUT keeping its target needs no expectation");

    // ---------------------------------------------------------------- cleanup
    for (method, path) in [
        (
            Method::DELETE,
            format!("/plugins/config/{pc_home}?expected_proxy_ids={pb}"),
        ),
        (
            Method::DELETE,
            format!("/plugins/config/{pc_move}?expected_proxy_ids="),
        ),
        (Method::DELETE, format!("/proxies/{pa}")),
        (Method::DELETE, format!("/proxies/{pb}")),
    ] {
        let (status, body) = admin_call(&client, harness, &auth, method, &path, None).await;
        assert_eq!(status, 204, "cleanup {path}: {body:?}");
    }
}

/// Standalone MongoDB: the precondition is enforced under the namespace
/// admission lease immediately before the (non-transactional) mutation.
#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_plugin_config_expected_proxy_ids() {
    println!("\n=== MongoDB Standalone Plugin expected_proxy_ids Test ===\n");

    let mongo_url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    let mongo_host_port = host_port_from_db_url(&mongo_url);
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&mongo_url).await,
        &format!("not available at {mongo_host_port}"),
    ) {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_plaintext(&mongo_url)
        .await
        .expect("Start gateway with standalone MongoDB");

    assert_plugin_config_expected_proxy_ids_enforced(&harness, "standalone").await;
    println!("\n=== MongoDB Standalone Plugin expected_proxy_ids Test PASSED ===\n");
}

/// Replica-set MongoDB: the precondition is additionally re-checked inside the
/// write transaction, and its refusal must still surface as `412`.
///
/// Requires a replica set (`FERRUM_TEST_MONGO_REPLICA_SET`, optionally
/// `FERRUM_TEST_MONGO_REPLICA_SET_URL`); skipped otherwise.
#[tokio::test]
#[ignore]
async fn test_mongodb_replica_set_plugin_config_expected_proxy_ids() {
    println!("\n=== MongoDB Replica-Set Plugin expected_proxy_ids Test ===\n");

    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set — no replica set available");
        return;
    };
    let mongo_url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    let mongo_host_port = host_port_from_db_url(&mongo_url);
    if !continue_if_backend_available(
        "mongodb-replica-set",
        mongodb_is_available(&mongo_url).await,
        &format!("declared but not available at {mongo_host_port}"),
    ) {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_replica_set(&mongo_url, &replica_set)
        .await
        .expect("Start gateway with MongoDB replica set");

    assert_plugin_config_expected_proxy_ids_enforced(&harness, "replset").await;
    println!("\n=== MongoDB Replica-Set Plugin expected_proxy_ids Test PASSED ===\n");
}

// The HTTP cells above are refused by the admin precheck before Mongo's write
// methods run. These cells call `MongoStore` directly, which bypasses admin
// admission and models a write that reaches persistence after its lease-held
// precheck went stale, so the store's own lease-held pre-mutation check is
// what refuses. On a replica set that check runs before the transaction, so
// the in-transaction re-check is not reached here: driving it needs a writer
// between the two reads, and there is no test hook for that. The SQLite
// equivalents live in
// `tests/integration/db_proxy_plugin_association_fail_closed_tests.rs`.

/// Connect a `MongoStore` to a fresh per-run database and apply the baseline.
async fn expected_ids_mongo_store(
    url: &str,
    replica_set: Option<&str>,
) -> (ferrum_edge::config::mongo_store::MongoStore, MongoDatabase) {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::mongo_store::MongoStore;

    let database_name = format!("ferrum_epi_{}", Uuid::new_v4().simple());
    let observer = MongoClient::with_uri_str(url)
        .await
        .expect("connect MongoDB test observer")
        .database(&database_name);
    let store = MongoStore::connect(
        url,
        &database_name,
        None,
        replica_set,
        None,
        Some(10),
        Some(10),
        false,
        None,
        None,
        None,
        false,
    )
    .await
    .expect("connect MongoStore");
    store.run_migrations().await.expect("apply Mongo baseline");
    (store, observer)
}

/// Seed `plugin-1` (proxy_group) referenced by both `proxy-1` and `proxy-2`.
async fn seed_store_shared_plugin(store: &ferrum_edge::config::mongo_store::MongoStore) {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::types::{PluginConfig, Proxy};

    let plugin: PluginConfig = serde_json::from_value(expected_ids_plugin(
        "plugin-1",
        "proxy_group",
        "https://a.example",
    ))
    .expect("plugin fixture");
    store
        .create_plugin_config(&plugin)
        .await
        .expect("create plugin-1");
    for proxy_id in ["proxy-1", "proxy-2"] {
        let proxy: Proxy = serde_json::from_value(expected_ids_proxy(proxy_id, &["plugin-1"]))
            .expect("proxy fixture");
        store.create_proxy(&proxy).await.expect("create proxy");
    }
    assert_eq!(
        store
            .list_plugin_config_referencing_proxy_ids("ferrum", "plugin-1")
            .await
            .unwrap(),
        BTreeSet::from(["proxy-1".to_string(), "proxy-2".to_string()])
    );
}

/// Raw documents a refused write must leave byte-for-byte unchanged.
async fn expected_ids_raw_state(observer: &MongoDatabase) -> (Vec<Document>, Vec<Document>) {
    async fn sorted(observer: &MongoDatabase, collection: &str) -> Vec<Document> {
        let mut cursor = observer
            .collection::<Document>(collection)
            .find(doc! { "namespace": "ferrum" })
            .sort(doc! { "_id": 1 })
            .await
            .unwrap();
        let mut docs = Vec::new();
        while cursor.advance().await.unwrap() {
            docs.push(cursor.deserialize_current().unwrap());
        }
        docs
    }
    (
        sorted(observer, "proxies").await,
        sorted(observer, "plugin_configs").await,
    )
}

fn assert_store_refusal(error: anyhow::Error) {
    use ferrum_edge::config::db_backend::plugin_association_precondition_failed;

    // The admin layer maps exactly this typed refusal to 412 through
    // `plugin_association_precondition_failed`; outer context must not hide it.
    let wrapped = error.context("outer database context must not change the refusal");
    let refusal = plugin_association_precondition_failed(&wrapped)
        .unwrap_or_else(|| panic!("expected typed precondition refusal, got {wrapped:#}"));
    assert_eq!(refusal.plugin_id, "plugin-1");
    assert_eq!(refusal.unexpected, ["proxy-2"]);
    assert_eq!(
        refusal.to_string(),
        r#"plugin config "plugin-1" is referenced by proxies outside expected_proxy_ids: ["proxy-2"]; re-read the namespace and retry with the current referencing set"#
    );
}

async fn assert_store_update_expected_enforced(url: &str, replica_set: Option<&str>) {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::types::PluginScope;

    let (store, observer) = expected_ids_mongo_store(url, replica_set).await;
    seed_store_shared_plugin(&store).await;
    let before = expected_ids_raw_state(&observer).await;
    let cursor = store.latest_change_sequence("ferrum").await.unwrap();
    let mut plugin = store
        .get_plugin_config("ferrum", "plugin-1")
        .await
        .unwrap()
        .unwrap();
    let incomplete = BTreeSet::from(["proxy-1".to_string()]);
    // A proxy_group write keeps the graph but must still enforce the set.
    for scope in [PluginScope::ProxyGroup, PluginScope::Global] {
        plugin.scope = scope;
        let error = store
            .update_plugin_config_expected(&plugin, &incomplete)
            .await
            .expect_err("incomplete expected set must be refused");
        assert_store_refusal(error);
        assert_eq!(expected_ids_raw_state(&observer).await, before);
        assert_eq!(
            store.latest_change_sequence("ferrum").await.unwrap(),
            cursor
        );
    }

    let complete = BTreeSet::from(["proxy-2".to_string(), "proxy-1".to_string()]);
    assert!(
        store
            .update_plugin_config_expected(&plugin, &complete)
            .await
            .unwrap()
    );
    assert!(
        store
            .list_plugin_config_referencing_proxy_ids("ferrum", "plugin-1")
            .await
            .unwrap()
            .is_empty(),
        "retargeting to global must detach every expected proxy"
    );
    assert_eq!(
        store
            .get_plugin_config("ferrum", "plugin-1")
            .await
            .unwrap()
            .unwrap()
            .scope,
        PluginScope::Global
    );
    assert!(store.latest_change_sequence("ferrum").await.unwrap() > cursor);
    observer.drop().await.unwrap();
}

async fn assert_store_delete_expected_enforced(url: &str, replica_set: Option<&str>) {
    use ferrum_edge::config::db_backend::DatabaseBackend;

    let (store, observer) = expected_ids_mongo_store(url, replica_set).await;
    seed_store_shared_plugin(&store).await;
    let before = expected_ids_raw_state(&observer).await;
    let cursor = store.latest_change_sequence("ferrum").await.unwrap();
    let error = store
        .delete_plugin_config_expected(
            "ferrum",
            "plugin-1",
            &BTreeSet::from(["proxy-1".to_string()]),
        )
        .await
        .expect_err("incomplete expected set must be refused");
    assert_store_refusal(error);
    assert_eq!(expected_ids_raw_state(&observer).await, before);
    assert_eq!(
        store.latest_change_sequence("ferrum").await.unwrap(),
        cursor
    );

    let complete = BTreeSet::from(["proxy-2".to_string(), "proxy-1".to_string()]);
    assert!(
        store
            .delete_plugin_config_expected("ferrum", "plugin-1", &complete)
            .await
            .unwrap()
    );
    assert!(
        store
            .get_plugin_config("ferrum", "plugin-1")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .list_plugin_config_referencing_proxy_ids("ferrum", "plugin-1")
            .await
            .unwrap()
            .is_empty(),
        "deleting the config must remove every association"
    );
    assert!(store.latest_change_sequence("ferrum").await.unwrap() > cursor);
    observer.drop().await.unwrap();
}

/// How a stored document becomes undecodable.
#[derive(Clone, Copy, Debug)]
enum StoredDamage {
    /// Valid BSON that is not a valid resource.
    Shape,
    /// A string that is not UTF-8, so the document itself is not valid BSON.
    Bytes,
}

/// Takes the UTF-8 out of a stored string. In BSON that is its type, its name, four
/// bytes for its length, and the text; `field` is the type and the name.
async fn damage_stored_text(
    observer: &MongoDatabase,
    namespace: &str,
    table: &str,
    id: &str,
    field: &[u8],
) {
    use mongodb::bson::RawDocumentBuf;

    let filter = doc! { "_id": mongo_doc_id(namespace, id) };
    let documents = observer.collection::<RawDocumentBuf>(table);
    let stored = documents
        .find_one(filter.clone())
        .await
        .expect("read the stored bytes")
        .expect("the document to damage");
    let mut bytes = stored.into_bytes();
    let at = bytes
        .windows(field.len())
        .position(|window| window == field)
        .expect("the value to damage")
        + field.len()
        + 4;
    bytes[at] = 0xff;
    let damaged = RawDocumentBuf::from_bytes(bytes).expect("the length is unchanged");
    let replaced = documents
        .replace_one(filter, damaged)
        .await
        .expect("damage a stored string");
    assert_eq!(replaced.modified_count, 1, "{table} {id}");
}

async fn damage_stored_document(
    observer: &MongoDatabase,
    namespace: &str,
    table: &str,
    id: &str,
    damage: StoredDamage,
) {
    let filter = doc! { "_id": mongo_doc_id(namespace, id) };
    let replaced = match damage {
        StoredDamage::Shape => {
            let field = match table {
                "proxies" => "hosts",
                "consumers" => "credentials",
                "upstreams" => "targets",
                _ => "scope",
            };
            let update = doc! { "$set": { field: "damaged" } };
            let documents = observer.collection::<Document>(table);
            documents.update_one(filter, update).await
        }
        StoredDamage::Bytes => {
            // The username is the value that a repair needs the most.
            let field: &[u8] = match table {
                "proxies" => b"\x02backend_host\0",
                "consumers" => b"\x02username\0",
                "upstreams" => b"\x02host\0",
                _ => b"\x02plugin_name\0",
            };
            return damage_stored_text(observer, namespace, table, id, field).await;
        }
    }
    .expect("damage a stored document");
    assert_eq!(replaced.modified_count, 1, "{table} {id}");
}

/// Issues #8519 and #8520 through the real binary. Its poll loop meets the
/// damage too, and must not close the Admin API that repairs it.
async fn assert_undecodable_documents_are_repaired(
    url: &str,
    replica_set: Option<&str>,
    damage: StoredDamage,
) {
    use crate::common::undecodable_repair::{RepairApi, assert_undecodable_resources_are_repaired};
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use reqwest::Method;

    let (store, observer) = expected_ids_mongo_store(url, replica_set).await;
    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_on_database(url, replica_set, observer.name())
        .await
        .expect("Start gateway");
    let api = RepairApi {
        base_url: harness.admin_base_url.clone(),
        token: harness.generate_token().expect("token"),
        namespace: "ferrum".to_string(),
    };

    let proxy = json!({"id": "polled", "listen_path": "/polled",
        "backend_host": "backend.example.com", "backend_port": 8080});
    let (status, reply) = api.call(Method::POST, "/proxies", Some(&proxy)).await;
    assert_eq!(status, 201, "{reply}");
    // A poll reads only changed documents. So the proxy is written again right
    // before each damage, until a poll comes after both.
    let mut polled = expected_ids_proxy("polled", &[]);
    polled["backend_host"] = proxy["backend_host"].clone();
    let polled = serde_json::from_value(polled).expect("proxy fixture");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        assert!(store.update_proxy(&polled).await.expect("write the proxy"));
        damage_stored_document(&observer, "ferrum", "proxies", "polled", damage).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (_, health) = api.call(Method::GET, "/health", None).await;
        if health["config_rejected"] == true {
            assert_eq!(health["admin_writes_enabled"], true, "{health}");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no poll rejected the damaged document: {health}"
        );
    }
    let (status, reply) = api.call(Method::PUT, "/proxies/polled", Some(&proxy)).await;
    assert_eq!(
        status, 200,
        "a rejected poll must not block the repair: {reply}"
    );

    // The running gateway holds the port of a stream proxy. That must not count
    // as a conflict when the proxy is repaired on the same port.
    let port = crate::common::gateway_harness::ephemeral_port()
        .await
        .expect("a free port");
    let stream = json!({"id": "stream", "backend_scheme": "tcp", "listen_port": port,
        "backend_host": "127.0.0.1", "backend_port": 9});
    let (status, reply) = api.call(Method::POST, "/proxies", Some(&stream)).await;
    assert_eq!(status, 201, "{reply}");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_err()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "no listener on {port}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    damage_stored_document(&observer, "ferrum", "proxies", "stream", damage).await;
    let (status, reply) = api
        .call(Method::PUT, "/proxies/stream", Some(&stream))
        .await;
    assert_eq!(status, 200, "the repair keeps the port: {reply}");
    // The `mtls_auth` policy below does not allow a stream proxy without TLS.
    let (status, reply) = api.call(Method::DELETE, "/proxies/stream", None).await;
    assert_eq!(status, 204, "{reply}");

    // The stored `id` is no help to tell a consumer from the others.
    let credentials = json!({"id": "renumbered", "username": "renumbered", "credentials": {
        "mtls_auth": [{"identity": "renumbered.example.com"}],
        "keyauth": [{"key": "key-of-renumbered-with-enough-length"}],
    }});
    let (status, reply) = api
        .call(Method::POST, "/consumers", Some(&credentials))
        .await;
    assert_eq!(status, 201, "{reply}");
    let replaced = observer
        .collection::<Document>("consumers")
        .update_one(
            doc! { "_id": mongo_doc_id("ferrum", "renumbered") },
            doc! { "$set": { "id": 7 } },
        )
        .await
        .expect("damage the id");
    assert_eq!(replaced.modified_count, 1);
    let (status, reply) = api
        .call(Method::PUT, "/consumers/renumbered", Some(&credentials))
        .await;
    assert_eq!(status, 200, "its own credentials are no conflict: {reply}");

    // Somebody changed the username too. The original one still counts, because an
    // `access_control` names it, also if it is the id or the custom id as well, or
    // if the new one is the id.
    for (original, changed) in [
        ("original", "changed"),
        ("original", "retitled"),
        ("retitled", "changed"),
    ] {
        let member = json!({"id": "retitled", "username": original, "custom_id": "original"});
        let list = json!({"id": "retitled-acl", "plugin_name": "access_control",
            "scope": "proxy_group", "config": {"allowed_consumers": [original]}});
        for (path, body) in [("/consumers", &member), ("/plugins/config", &list)] {
            let (status, reply) = api.call(Method::POST, path, Some(body)).await;
            assert_eq!(status, 201, "{reply}");
        }
        let replaced = observer
            .collection::<Document>("consumers")
            .update_one(
                doc! { "_id": mongo_doc_id("ferrum", "retitled") },
                doc! { "$set": { "username": changed, "credentials": "damaged" } },
            )
            .await
            .expect("damage the consumer");
        assert_eq!(replaced.modified_count, 1);
        let renamed = json!({"id": "retitled", "username": changed});
        let list = "/plugins/config/retitled-acl?expected_proxy_ids=";
        for (method, path, body, expected) in [
            (Method::DELETE, "/consumers/retitled", None, 409),
            (Method::PUT, "/consumers/retitled", Some(&renamed), 409),
            (Method::PUT, "/consumers/retitled", Some(&member), 200),
            (Method::DELETE, list, None, 204),
            (Method::DELETE, "/consumers/retitled", None, 204),
        ] {
            let (status, reply) = api.call(method.clone(), path, body).await;
            assert_eq!(
                status, expected,
                "{method} {path} {original} {changed}: {reply}"
            );
        }
    }
    // The damage of a proxy is in its id. Its key still shows which one it is.
    let numbered = json!({"id": "numbered", "listen_path": "/numbered",
        "backend_host": "backend.example.com", "backend_port": 8080});
    let cors = json!({"id": "numbered-cors", "plugin_name": "cors", "scope": "proxy",
        "proxy_id": "numbered", "enabled": true, "config": {"allowed_origins": ["https://a.example.com"]}});
    for (path, body) in [("/proxies", &numbered), ("/plugins/config", &cors)] {
        let (status, reply) = api.call(Method::POST, path, Some(body)).await;
        assert_eq!(status, 201, "{reply}");
    }
    match damage {
        StoredDamage::Shape => {
            let replaced = observer
                .collection::<Document>("proxies")
                .update_one(
                    doc! { "_id": mongo_doc_id("ferrum", "numbered") },
                    doc! { "$set": { "id": 7 } },
                )
                .await
                .expect("damage the id of the proxy");
            assert_eq!(replaced.modified_count, 1);
        }
        StoredDamage::Bytes => {
            damage_stored_text(&observer, "ferrum", "proxies", "numbered", b"\x02id\0").await;
        }
    }
    damage_stored_document(
        &observer,
        "ferrum",
        "plugin_configs",
        "numbered-cors",
        damage,
    )
    .await;
    let mut repaired = numbered.clone();
    repaired["plugins"] = json!([{"plugin_config_id": "numbered-cors"}]);
    let config = "/plugins/config/numbered-cors?expected_proxy_ids=numbered&apply=async";
    let proxy = "/proxies/numbered?apply=async";
    for (method, path, body) in [
        (Method::PUT, config, Some(&cors)),
        (Method::PUT, proxy, Some(&repaired)),
        (Method::GET, "/proxies/numbered", None),
        (Method::DELETE, proxy, None),
    ] {
        let (status, reply) = api.call(method.clone(), path, body).await;
        assert!(
            (200..300).contains(&status),
            "{method} {path}: {status} {reply}"
        );
        if method == Method::GET {
            assert_eq!(reply["id"], "numbered", "{reply}");
            assert_eq!(
                reply["plugins"][0]["plugin_config_id"], "numbered-cors",
                "{reply}"
            );
        }
    }
    assert_damaged_upstream_does_not_stop_proxy_delete(&api, &observer, replica_set, damage).await;

    assert_undecodable_resources_are_repaired(&api, "repair", |table, id| {
        let observer = &observer;
        async move { damage_stored_document(observer, "ferrum", table, &id, damage).await }
    })
    .await;
    drop(harness);
    observer.drop().await.expect("drop per-run database");
}

/// The upstream of a damaged proxy is damaged too. Its cleanup does not fail the
/// `DELETE`, which on standalone MongoDB has already removed the proxy then.
async fn assert_damaged_upstream_does_not_stop_proxy_delete(
    api: &crate::common::undecodable_repair::RepairApi,
    observer: &MongoDatabase,
    replica_set: Option<&str>,
    damage: StoredDamage,
) {
    use reqwest::Method;

    let upstream = json!({"id": "routed-upstream",
        "targets": [{"host": "backend.example.com", "port": 8080}]});
    let routed = json!({"id": "routed", "listen_path": "/routed",
        "backend_host": "backend.example.com", "backend_port": 8080,
        "upstream_id": "routed-upstream"});
    let left = async |collection: &str, id: &str| {
        observer
            .collection::<Document>(collection)
            .count_documents(doc! { "_id": mongo_doc_id("ferrum", id) })
            .await
            .expect("count documents")
    };
    let plugin_configs = observer.collection::<Document>("plugin_configs");
    // The upstream stays if a damaged plugin config could refer to it, or if its
    // own damage is in the tag of the API spec that owns it.
    for (hidden, tagged) in [(true, false), (false, true), (false, false)] {
        for (path, body) in [("/upstreams", &upstream), ("/proxies", &routed)] {
            let (status, reply) = api.call(Method::POST, path, Some(body)).await;
            assert_eq!(status, 201, "{reply}");
        }
        let dispatch = doc! { "_id": mongo_doc_id("ferrum", "dispatch") };
        if hidden {
            let mut damaged = dispatch.clone();
            damaged.extend(
                doc! { "id": "dispatch", "namespace": "ferrum", "enabled": true,
                "plugin_name": "mesh_route_dispatch", "scope": "damaged" },
            );
            plugin_configs
                .insert_one(damaged)
                .await
                .expect("insert a damaged plugin config");
        }
        if tagged {
            let owner = doc! { "$set": { "api_spec_id": 7 } };
            observer
                .collection::<Document>("upstreams")
                .update_one(
                    doc! { "_id": mongo_doc_id("ferrum", "routed-upstream") },
                    owner,
                )
                .await
                .expect("damage the owner");
        }
        damage_stored_document(observer, "ferrum", "upstreams", "routed-upstream", damage).await;
        damage_stored_document(observer, "ferrum", "proxies", "routed", damage).await;

        let (status, reply) = api
            .call(Method::DELETE, "/proxies/routed?apply=async", None)
            .await;
        // A transaction takes everything back instead.
        let refused = hidden && replica_set.is_some();
        assert_eq!(status >= 400, refused, "{status} {reply}");
        assert_eq!(left("proxies", "routed").await, u64::from(refused));
        assert_eq!(
            left("upstreams", "routed-upstream").await,
            u64::from(hidden || tagged)
        );
        for (collection, id) in [
            ("plugin_configs", "dispatch"),
            ("proxies", "routed"),
            ("upstreams", "routed-upstream"),
        ] {
            observer
                .collection::<Document>(collection)
                .delete_one(doc! { "_id": mongo_doc_id("ferrum", id) })
                .await
                .expect("remove what is left");
        }
    }
}

#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_repairs_undecodable_documents() {
    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        return;
    }
    tokio::join!(
        assert_undecodable_documents_are_repaired(&url, None, StoredDamage::Shape),
        assert_undecodable_documents_are_repaired(&url, None, StoredDamage::Bytes),
    );
}

#[tokio::test]
#[ignore]
async fn test_mongodb_replica_set_repairs_undecodable_documents() {
    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set — no replica set available");
        return;
    };
    let url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb-replica-set",
        mongodb_is_available(&url).await,
        &format!(
            "declared but not available at {}",
            host_port_from_db_url(&url)
        ),
    ) {
        return;
    }
    tokio::join!(
        assert_undecodable_documents_are_repaired(&url, Some(&replica_set), StoredDamage::Shape),
        assert_undecodable_documents_are_repaired(&url, Some(&replica_set), StoredDamage::Bytes),
    );
}

/// The admission recheck inside a write reads the whole policy graph only when
/// a stored or written plugin config needs it. Every refusal must survive that,
/// and a write that needs no graph must not decode one.
async fn assert_guarded_admission_scope(url: &str, replica_set: Option<&str>) {
    use crate::common::guarded_admission;

    let (store, observer) = expected_ids_mongo_store(url, replica_set).await;
    guarded_admission::assert_guarded_admission_refusals(&store).await;
    guarded_admission::assert_unrelated_policy_graph_is_not_loaded(
        &store,
        |namespace, proxy_id, plugin_id| {
            let observer = observer.clone();
            async move {
                for (collection, field, id) in [
                    ("proxies", "auth_mode", proxy_id),
                    ("plugin_configs", "scope", plugin_id),
                ] {
                    let updated = observer
                        .collection::<Document>(collection)
                        .update_one(
                            doc! { "_id": mongo_doc_id(&namespace, id) },
                            doc! { "$set": { field: "damaged" } },
                        )
                        .await
                        .expect("damage a stored document");
                    assert_eq!(updated.modified_count, 1, "{collection} fixture document");
                }
            }
        },
    )
    .await;
    observer.drop().await.unwrap();
}

#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_store_guarded_admission_scope() {
    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        return;
    }
    assert_guarded_admission_scope(&url, None).await;
}

/// Skipped without `FERRUM_TEST_MONGO_REPLICA_SET`.
#[tokio::test]
#[ignore]
async fn test_mongodb_replica_set_store_guarded_admission_scope() {
    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set — no replica set available");
        return;
    };
    let url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb-replica-set",
        mongodb_is_available(&url).await,
        &format!(
            "declared but not available at {}",
            host_port_from_db_url(&url)
        ),
    ) {
        return;
    }
    assert_guarded_admission_scope(&url, Some(&replica_set)).await;
}

async fn assert_group_plugin_cleanup(url: &str, replica_set: Option<&str>) {
    let (store, observer) = expected_ids_mongo_store(url, replica_set).await;
    crate::common::proxy_group_cleanup::assert_only_detached_group_plugins_are_deleted(&store)
        .await;
    assert_group_cleanup_deletes_by_document_key(&store, &observer).await;
    observer.drop().await.unwrap();
}

/// A document whose stored `id` disagrees with its `_id` must not redirect the
/// cleanup to the config that the `id` names.
async fn assert_group_cleanup_deletes_by_document_key(
    store: &ferrum_edge::config::mongo_store::MongoStore,
    observer: &MongoDatabase,
) {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::types::{PluginConfig, Proxy};

    for id in ["detached", "unattached"] {
        let plugin: PluginConfig =
            serde_json::from_value(expected_ids_plugin(id, "proxy_group", "https://a.example"))
                .expect("plugin fixture");
        store
            .create_plugin_config(&plugin)
            .await
            .expect("create group plugin config");
    }
    let mut proxy: Proxy = serde_json::from_value(expected_ids_proxy("identity", &["detached"]))
        .expect("proxy fixture");
    store.create_proxy(&proxy).await.expect("create proxy");
    let plugin_configs = observer.collection::<Document>("plugin_configs");
    let damaged = plugin_configs
        .update_one(
            doc! { "_id": mongo_doc_id("ferrum", "detached") },
            doc! { "$set": { "id": "unattached" } },
        )
        .await
        .expect("damage the stored id");
    assert_eq!(damaged.modified_count, 1, "fixture document");

    proxy.plugins.clear();
    assert!(store.update_proxy(&proxy).await.expect("update proxy"));

    let mut stored = Vec::new();
    for id in ["detached", "unattached"] {
        let key = doc! { "_id": mongo_doc_id("ferrum", id) };
        if plugin_configs.find_one(key).await.unwrap().is_some() {
            stored.push(id);
        }
    }
    assert_eq!(stored, ["unattached"], "group configs after the detach");
}

/// The loader is the same for a replica set.
#[tokio::test]
#[ignore]
async fn test_mongodb_store_quarantines_refused_schema_ref_plugins() {
    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        return;
    }
    let (store, observer) = expected_ids_mongo_store(&url, None).await;
    crate::common::plugin_quarantine::assert_refused_schema_referrers_are_quarantined(&store).await;
    observer.drop().await.unwrap();
}

#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_store_group_plugin_cleanup() {
    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        return;
    }
    assert_group_plugin_cleanup(&url, None).await;
}

/// Skipped without `FERRUM_TEST_MONGO_REPLICA_SET`.
#[tokio::test]
#[ignore]
async fn test_mongodb_replica_set_store_group_plugin_cleanup() {
    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set — no replica set available");
        return;
    };
    let url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb-replica-set",
        mongodb_is_available(&url).await,
        &format!(
            "declared but not available at {}",
            host_port_from_db_url(&url)
        ),
    ) {
        return;
    }
    assert_group_plugin_cleanup(&url, Some(&replica_set)).await;
}

/// Standalone `MongoStore`: the pre-mutation check refuses on its own.
#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_store_plugin_config_expected_proxy_ids() {
    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        return;
    }
    assert_store_update_expected_enforced(&url, None).await;
    assert_store_delete_expected_enforced(&url, None).await;
}

/// Replica-set `MongoStore`: the pre-transaction check refuses with the typed
/// error and the transactional success path applies. Skipped without
/// `FERRUM_TEST_MONGO_REPLICA_SET`.
#[tokio::test]
#[ignore]
async fn test_mongodb_replica_set_store_plugin_config_expected_proxy_ids() {
    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set — no replica set available");
        return;
    };
    let url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb-replica-set",
        mongodb_is_available(&url).await,
        &format!(
            "declared but not available at {}",
            host_port_from_db_url(&url)
        ),
    ) {
        return;
    }
    assert_store_update_expected_enforced(&url, Some(&replica_set)).await;
    assert_store_delete_expected_enforced(&url, Some(&replica_set)).await;
}

#[derive(Debug)]
struct OwnedProxyDeleteFixture {
    proxy_id: String,
    upstream_id: String,
    plugin_id: String,
}

impl OwnedProxyDeleteFixture {
    fn new(label: &str) -> Self {
        let run_id = Uuid::new_v4().to_string()[..8].to_string();
        Self {
            proxy_id: format!("{label}-proxy-{run_id}"),
            upstream_id: format!("{label}-upstream-{run_id}"),
            plugin_id: format!("{label}-plugin-{run_id}"),
        }
    }

    fn api_spec(&self) -> serde_json::Value {
        json!({
            "openapi": "3.1.0",
            "info": {
                "title": "Mongo proxy delete atomicity fixture",
                "version": "1.0.0"
            },
            "x-ferrum-proxy": {
                "id": self.proxy_id.as_str(),
                "listen_path": format!("/{}", self.proxy_id),
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 8080
            },
            "x-ferrum-upstream": {
                "id": self.upstream_id.as_str(),
                "name": self.upstream_id.as_str(),
                "targets": [{
                    "host": "127.0.0.1",
                    "port": 8080,
                    "weight": 100
                }],
                "algorithm": "round_robin"
            },
            "x-ferrum-plugins": [{
                "id": self.plugin_id.as_str(),
                "plugin_name": "request_size_limiting",
                "config": {"max_bytes": 1048576}
            }],
            "paths": {}
        })
    }

    fn change_filter(&self) -> Document {
        doc! {
            "namespace": "ferrum",
            "resource_id": {
                "$in": [
                    self.proxy_id.as_str(),
                    self.upstream_id.as_str(),
                    self.plugin_id.as_str(),
                ]
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct OwnedProxyDeleteSnapshot {
    proxies: u64,
    plugin_configs: u64,
    api_specs: u64,
    upstreams: u64,
    config_changes: u64,
}

async fn mongo_database(url: &str) -> MongoDatabase {
    MongoClient::with_uri_str(url)
        .await
        .expect("connect MongoDB test observer")
        .database(DEFAULT_MONGO_DATABASE)
}

async fn submit_owned_proxy_fixture(
    client: &reqwest::Client,
    harness: &MongoTestHarness,
    auth_header: &str,
    fixture: &OwnedProxyDeleteFixture,
) -> String {
    let response = client
        .post(format!("{}/api-specs", harness.admin_base_url))
        .header("Authorization", auth_header)
        .json(&fixture.api_spec())
        .send()
        .await
        .expect("submit API-spec-owned proxy fixture");
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(
        status.as_u16(),
        201,
        "API-spec-owned proxy fixture must be created: {body:?}"
    );
    body["id"]
        .as_str()
        .expect("API-spec response id")
        .to_string()
}

async fn submit_hand_managed_proxy(
    client: &reqwest::Client,
    harness: &MongoTestHarness,
    auth_header: &str,
    proxy_id: &str,
) {
    let response = client
        .post(format!("{}/proxies", harness.admin_base_url))
        .header("Authorization", auth_header)
        .json(&json!({
            "id": proxy_id,
            "name": format!("hand-managed-{proxy_id}"),
            "listen_path": format!("/{proxy_id}"),
            "backend_scheme": "http",
            "backend_host": "127.0.0.1",
            "backend_port": 8080,
        }))
        .send()
        .await
        .expect("submit hand-managed proxy fixture");
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(
        status.as_u16(),
        201,
        "hand-managed proxy fixture must be created: {body:?}"
    );
}

/// MongoDB durable key for a namespaced resource document: `"{namespace}:{id}"`
/// (`PRIMARY KEY (namespace, id)` parity, issue #4627). Test-side mirror of the
/// store's private `namespaced_doc_id`.
fn mongo_doc_id(namespace: &str, id: &str) -> String {
    format!("{namespace}:{id}")
}

async fn owned_proxy_delete_snapshot(
    db: &MongoDatabase,
    fixture: &OwnedProxyDeleteFixture,
    spec_id: &str,
) -> OwnedProxyDeleteSnapshot {
    OwnedProxyDeleteSnapshot {
        proxies: db
            .collection::<Document>("proxies")
            .count_documents(
                doc! { "_id": mongo_doc_id("ferrum", &fixture.proxy_id), "namespace": "ferrum" },
            )
            .await
            .expect("count fixture proxies"),
        plugin_configs: db
            .collection::<Document>("plugin_configs")
            .count_documents(
                doc! { "_id": mongo_doc_id("ferrum", &fixture.plugin_id), "namespace": "ferrum" },
            )
            .await
            .expect("count fixture plugin configs"),
        api_specs: db
            .collection::<Document>("api_specs")
            .count_documents(doc! { "_id": mongo_doc_id("ferrum", spec_id), "namespace": "ferrum" })
            .await
            .expect("count fixture API specs"),
        upstreams: db
            .collection::<Document>("upstreams")
            .count_documents(
                doc! { "_id": mongo_doc_id("ferrum", &fixture.upstream_id), "namespace": "ferrum" },
            )
            .await
            .expect("count fixture upstreams"),
        config_changes: db
            .collection::<Document>("config_changes")
            .count_documents(fixture.change_filter())
            .await
            .expect("count fixture config changes"),
    }
}

fn failpoint_count(result: &Document) -> i64 {
    match result.get("count") {
        Some(Bson::Int32(value)) => i64::from(*value),
        Some(Bson::Int64(value)) => *value,
        other => panic!("configureFailPoint response missing numeric count: {other:?}"),
    }
}

async fn enable_delete_failpoint(
    mongo_url: &str,
    app_name: &str,
    collection: &str,
) -> (MongoClient, i64) {
    let client = MongoClient::with_uri_str(mongo_url)
        .await
        .expect("connect MongoDB failpoint controller");
    let result = client
        .database("admin")
        .run_command(doc! {
            "configureFailPoint": "failCommand",
            "mode": "alwaysOn",
            "data": {
                "errorCode": 1,
                "failCommands": ["delete"],
                "namespace": format!("{DEFAULT_MONGO_DATABASE}.{collection}"),
                "appName": app_name,
            }
        })
        .await
        .expect("enable namespace-scoped MongoDB delete failpoint");
    let count = failpoint_count(&result);
    (client, count)
}

async fn enable_one_shot_insert_failpoint(
    mongo_url: &str,
    app_name: &str,
    collection: &str,
) -> (MongoClient, i64) {
    let client = MongoClient::with_uri_str(mongo_url)
        .await
        .expect("connect MongoDB restore failpoint controller");
    let result = client
        .database("admin")
        .run_command(doc! {
            "configureFailPoint": "failCommand",
            "mode": {"times": 1},
            "data": {
                "errorCode": 1,
                "failCommands": ["insert"],
                "namespace": format!("{DEFAULT_MONGO_DATABASE}.{collection}"),
                "appName": app_name,
            }
        })
        .await
        .expect("enable one-shot MongoDB restore insert failpoint");
    let count = failpoint_count(&result);
    (client, count)
}

async fn disable_delete_failpoint(client: &MongoClient, initial_count: i64) {
    let result = client
        .database("admin")
        .run_command(doc! {
            "configureFailPoint": "failCommand",
            "mode": "off",
        })
        .await
        .expect("disable MongoDB delete failpoint");
    assert!(
        failpoint_count(&result) > initial_count,
        "the targeted MongoDB delete command must reach the configured failpoint"
    );
}

async fn disable_insert_failpoint(client: &MongoClient, initial_count: i64) {
    let result = client
        .database("admin")
        .run_command(doc! {
            "configureFailPoint": "failCommand",
            "mode": "off",
        })
        .await
        .expect("disable MongoDB restore insert failpoint");
    assert!(
        failpoint_count(&result) > initial_count,
        "the targeted MongoDB restore insert must reach the configured failpoint"
    );
}

fn assert_delete_error_is_redacted(
    body: &serde_json::Value,
    mongo_url: &str,
    fixture: &OwnedProxyDeleteFixture,
    spec_id: &str,
) {
    let rendered = body.to_string();
    for forbidden in [
        mongo_url,
        fixture.proxy_id.as_str(),
        fixture.upstream_id.as_str(),
        fixture.plugin_id.as_str(),
        spec_id,
    ] {
        assert!(
            !rendered.contains(forbidden),
            "delete error must not expose database or ownership identifiers: {body:?}"
        );
    }
}

/// A standalone deployment must refuse a direct delete of an API-spec-owned
/// proxy before touching any member of the ownership graph or its change log.
#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_owned_proxy_delete_refuses_before_mutation() {
    let mongo_url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !mongodb_is_available(&mongo_url).await {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("create harness");
    harness
        .start_gateway_plaintext(&mongo_url)
        .await
        .expect("start gateway with standalone MongoDB");
    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let fixture = OwnedProxyDeleteFixture::new("standalone-owned-delete");
    let spec_id = submit_owned_proxy_fixture(&client, &harness, &auth_header, &fixture).await;
    let db = mongo_database(&mongo_url).await;
    let before = owned_proxy_delete_snapshot(&db, &fixture, &spec_id).await;
    assert_eq!(
        before,
        OwnedProxyDeleteSnapshot {
            proxies: 1,
            plugin_configs: 1,
            api_specs: 1,
            upstreams: 1,
            config_changes: 3,
        },
        "fixture must contain the complete ownership graph before refusal"
    );

    let response = client
        .delete(format!(
            "{}/proxies/{}",
            harness.admin_base_url, fixture.proxy_id
        ))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("delete API-spec-owned proxy");
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(
        status.as_u16(),
        501,
        "standalone owned proxy deletion must fail closed: {body:?}"
    );
    assert_eq!(
        body["error"],
        "Atomic deletion of an API-spec-owned proxy is not supported by the configured database deployment"
    );
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("FERRUM_MONGO_REPLICA_SET"),
        "refusal must name the transaction-capable remediation: {body:?}"
    );
    assert_delete_error_is_redacted(&body, &mongo_url, &fixture, &spec_id);

    let after = owned_proxy_delete_snapshot(&db, &fixture, &spec_id).await;
    assert_eq!(
        after, before,
        "preflight refusal must leave proxy, plugin, owner spec, generated upstream, and config changes untouched"
    );
}

/// Ownership metadata for another namespace must not classify a hand-managed
/// proxy in the requested namespace as API-spec-owned.
#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_proxy_delete_scopes_owner_preflight_to_namespace() {
    let mongo_url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !mongodb_is_available(&mongo_url).await {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("create harness");
    harness
        .start_gateway_plaintext(&mongo_url)
        .await
        .expect("start gateway with standalone MongoDB");
    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let proxy_id = format!("namespace-owner-proxy-{}", &Uuid::new_v4().to_string()[..8]);
    submit_hand_managed_proxy(&client, &harness, &auth_header, &proxy_id).await;

    let db = mongo_database(&mongo_url).await;
    let foreign_spec_id = format!("foreign-owner-{}", &Uuid::new_v4().to_string()[..8]);
    db.collection::<Document>("api_specs")
        .insert_one(doc! {
            "_id": mongo_doc_id("other-namespace", &foreign_spec_id),
            "namespace": "other-namespace",
            "proxy_id": proxy_id.as_str(),
        })
        .await
        .expect("insert same-id API-spec owner in another namespace");

    let response = client
        .delete(format!("{}/proxies/{proxy_id}", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("delete hand-managed proxy");
    assert_eq!(
        response.status().as_u16(),
        204,
        "foreign-namespace ownership metadata must not block the requested namespace"
    );
    assert_eq!(
        db.collection::<Document>("proxies")
            .count_documents(
                doc! { "_id": mongo_doc_id("ferrum", &proxy_id), "namespace": "ferrum" }
            )
            .await
            .expect("count deleted hand-managed proxy"),
        0
    );
    assert_eq!(
        db.collection::<Document>("api_specs")
            .count_documents(
                doc! { "_id": mongo_doc_id("other-namespace", &foreign_spec_id), "namespace": "other-namespace" },
            )
            .await
            .expect("count foreign owner metadata"),
        1,
        "deleting one namespace must not mutate another namespace's owner metadata"
    );
}

/// A malformed ownership tag is still an ownership/corruption signal. The
/// standalone path must refuse it before deleting the proxy or its change log.
#[tokio::test]
#[ignore]
async fn test_mongodb_standalone_proxy_delete_refuses_malformed_ownership_stamp() {
    let mongo_url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !mongodb_is_available(&mongo_url).await {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("create harness");
    harness
        .start_gateway_plaintext(&mongo_url)
        .await
        .expect("start gateway with standalone MongoDB");
    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let proxy_id = format!("malformed-owner-proxy-{}", &Uuid::new_v4().to_string()[..8]);
    submit_hand_managed_proxy(&client, &harness, &auth_header, &proxy_id).await;

    let db = mongo_database(&mongo_url).await;
    db.collection::<Document>("proxies")
        .update_one(
            doc! { "_id": mongo_doc_id("ferrum", &proxy_id), "namespace": "ferrum" },
            doc! { "$set": { "api_spec_id": 42 } },
        )
        .await
        .expect("inject malformed ownership stamp");
    let changes_before = db
        .collection::<Document>("config_changes")
        .count_documents(doc! { "namespace": "ferrum", "resource_id": proxy_id.as_str() })
        .await
        .expect("count proxy changes before refusal");

    let response = client
        .delete(format!("{}/proxies/{proxy_id}", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("delete proxy with malformed ownership stamp");
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or_else(|_| json!({}));
    let proxies_after = db
        .collection::<Document>("proxies")
        .count_documents(doc! { "_id": mongo_doc_id("ferrum", &proxy_id), "namespace": "ferrum" })
        .await
        .expect("count proxy after refusal");
    let changes_after = db
        .collection::<Document>("config_changes")
        .count_documents(doc! { "namespace": "ferrum", "resource_id": proxy_id.as_str() })
        .await
        .expect("count proxy changes after refusal");

    // Remove the intentionally undecodable fixture before asserts so a failed
    // expectation cannot poison the shared CI MongoDB used by later startups.
    db.collection::<Document>("proxies")
        .delete_one(doc! { "_id": mongo_doc_id("ferrum", &proxy_id), "namespace": "ferrum" })
        .await
        .expect("cleanup malformed ownership fixture");

    assert_eq!(status.as_u16(), 501, "malformed ownership must fail closed");
    assert_eq!(
        body["error"],
        "Atomic deletion of an API-spec-owned proxy is not supported by the configured database deployment"
    );
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("FERRUM_MONGO_REPLICA_SET"),
        "refusal must name the transaction-capable remediation: {body:?}"
    );
    assert!(
        !body.to_string().contains(&proxy_id),
        "refusal must not expose the proxy identifier: {body:?}"
    );
    assert_eq!(
        proxies_after, 1,
        "malformed ownership refusal must happen before proxy mutation"
    );
    assert_eq!(
        changes_after, changes_before,
        "malformed ownership refusal must not append config changes"
    );
}

async fn assert_replica_set_delete_failure_rolls_back(collection: &str) {
    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set");
        return;
    };
    let mongo_url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !mongodb_is_available(&mongo_url).await {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("create harness");
    harness
        .start_gateway_replica_set(&mongo_url, &replica_set)
        .await
        .expect("start gateway with MongoDB replica set");
    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let fixture = OwnedProxyDeleteFixture::new(collection);
    let spec_id = submit_owned_proxy_fixture(&client, &harness, &auth_header, &fixture).await;
    let db = mongo_database(&mongo_url).await;
    let before = owned_proxy_delete_snapshot(&db, &fixture, &spec_id).await;
    assert_eq!(
        before,
        OwnedProxyDeleteSnapshot {
            proxies: 1,
            plugin_configs: 1,
            api_specs: 1,
            upstreams: 1,
            config_changes: 3,
        },
        "failpoint fixture must contain the complete ownership graph"
    );

    let (failpoint_client, initial_count) =
        enable_delete_failpoint(&mongo_url, &harness.mongo_app_name, collection).await;
    let response_result = client
        .delete(format!(
            "{}/proxies/{}",
            harness.admin_base_url, fixture.proxy_id
        ))
        .header("Authorization", &auth_header)
        .send()
        .await;
    disable_delete_failpoint(&failpoint_client, initial_count).await;
    let response = response_result.expect("delete request with MongoDB failpoint");
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(
        status.as_u16(),
        503,
        "a failed {collection} cascade command must never report success: {body:?}"
    );
    assert_delete_error_is_redacted(&body, &mongo_url, &fixture, &spec_id);

    let after = owned_proxy_delete_snapshot(&db, &fixture, &spec_id).await;
    assert_eq!(
        after, before,
        "the transaction must roll back every resource and change record after {collection} deletion fails"
    );
}

/// The owner-row delete occurs after proxy/plugin mutations inside the MongoDB
/// transaction. Injecting failure there must abort the whole transaction.
#[tokio::test]
#[ignore]
#[serial_test::serial(mongo_fail_command)]
async fn test_mongodb_replica_set_owner_delete_failure_rolls_back() {
    assert_replica_set_delete_failure_rolls_back("api_specs").await;
}

/// The generated-upstream delete occurs after the owner row inside the same
/// transaction. Injecting failure there must restore the full graph and require
/// no convergence tombstones because nothing committed.
#[tokio::test]
#[ignore]
#[serial_test::serial(mongo_fail_command)]
async fn test_mongodb_replica_set_owned_upstream_delete_failure_rolls_back() {
    assert_replica_set_delete_failure_rolls_back("upstreams").await;
}

/// A restore failure after the namespace clear must replay the authoritative
/// snapshot, including the API spec document and its complete ownership graph.
#[tokio::test]
#[ignore]
#[serial_test::serial(mongo_fail_command)]
async fn test_mongodb_replica_set_restore_failure_rolls_back_api_specs() {
    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set");
        return;
    };
    let mongo_url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !mongodb_is_available(&mongo_url).await {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("create harness");
    harness
        .start_gateway_replica_set(&mongo_url, &replica_set)
        .await
        .expect("start gateway with MongoDB replica set");
    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let fixture = OwnedProxyDeleteFixture::new("restore-rollback");
    let spec_id = submit_owned_proxy_fixture(&client, &harness, &auth_header, &fixture).await;

    let backup_response = client
        .get(format!("{}/backup", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("take MongoDB API-spec recovery snapshot");
    let backup_status = backup_response.status();
    let backup: serde_json::Value = backup_response.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(
        backup_status.as_u16(),
        200,
        "MongoDB API-spec backup must succeed: {backup:?}"
    );
    let backup_spec_ids: Vec<String> = backup["api_specs"]["items"]
        .as_array()
        .expect("backup API-spec section must contain an items array")
        .iter()
        .map(|item| {
            item["id"]
                .as_str()
                .expect("backup API spec must carry an id")
                .to_string()
        })
        .collect();
    assert_eq!(
        backup["counts"]["api_specs"].as_u64(),
        u64::try_from(backup_spec_ids.len()).ok(),
        "backup API-spec count must describe the authoritative section: {backup:?}"
    );
    assert!(
        backup_spec_ids.iter().any(|id| id == &spec_id),
        "backup must contain the API spec created by this test: {backup:?}"
    );

    // The namespace clear completes before restore imports begin. Fail exactly
    // the first proxy insert, then let the one-shot failpoint disarm so the
    // rollback replay can restore the snapshot through the same insert path.
    let (failpoint_client, initial_count) =
        enable_one_shot_insert_failpoint(&mongo_url, &harness.mongo_app_name, "proxies").await;
    let response_result = client
        .post(format!("{}/restore?confirm=true", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .json(&backup)
        .send()
        .await;
    disable_insert_failpoint(&failpoint_client, initial_count).await;
    let response = response_result.expect("restore request with MongoDB insert failpoint");
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(
        status.as_u16(),
        500,
        "the injected MongoDB restore failure must never report success: {body:?}"
    );
    assert_eq!(
        body["rollback"], "completed",
        "the authoritative MongoDB snapshot must replay completely: {body:?}"
    );

    let specs_response = client
        .get(format!("{}/api-specs", harness.admin_base_url))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("list API specs after MongoDB restore rollback");
    let specs_status = specs_response.status();
    let specs: serde_json::Value = specs_response.json().await.unwrap_or_else(|_| json!({}));
    assert_eq!(
        specs_status.as_u16(),
        200,
        "API-spec list failed: {specs:?}"
    );
    assert_eq!(
        specs["total"].as_u64(),
        u64::try_from(backup_spec_ids.len()).ok(),
        "MongoDB rollback must restore exactly the authoritative API-spec count: {specs:?}"
    );
    for backup_spec_id in &backup_spec_ids {
        let restored_spec_response = client
            .get(format!(
                "{}/api-specs/{backup_spec_id}",
                harness.admin_base_url
            ))
            .header("Authorization", &auth_header)
            .send()
            .await
            .unwrap_or_else(|error| panic!("read restored API spec {backup_spec_id}: {error}"));
        assert_eq!(
            restored_spec_response.status().as_u16(),
            200,
            "MongoDB rollback must restore API spec {backup_spec_id}"
        );
    }

    for (resource, id) in [
        ("proxies", fixture.proxy_id.as_str()),
        ("upstreams", fixture.upstream_id.as_str()),
        ("plugins/config", fixture.plugin_id.as_str()),
    ] {
        let restored_response = client
            .get(format!("{}/{resource}/{id}", harness.admin_base_url))
            .header("Authorization", &auth_header)
            .send()
            .await
            .unwrap_or_else(|error| panic!("read restored {resource}/{id}: {error}"));
        let restored_status = restored_response.status();
        let restored: serde_json::Value =
            restored_response.json().await.unwrap_or_else(|_| json!({}));
        assert_eq!(
            restored_status.as_u16(),
            200,
            "MongoDB rollback must restore {resource}/{id}: {restored:?}"
        );
        assert_eq!(
            restored["api_spec_id"].as_str(),
            Some(spec_id.as_str()),
            "MongoDB rollback must restore ownership on {resource}/{id}: {restored:?}"
        );
    }
}

/// The transaction-capable path still removes the complete ownership graph and
/// commits one coherent runtime deletion record for each affected resource.
#[tokio::test]
#[ignore]
async fn test_mongodb_replica_set_owned_proxy_delete_commits_complete_graph() {
    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set");
        return;
    };
    let mongo_url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !mongodb_is_available(&mongo_url).await {
        return;
    }

    let mut harness = MongoTestHarness::new().await.expect("create harness");
    harness
        .start_gateway_replica_set(&mongo_url, &replica_set)
        .await
        .expect("start gateway with MongoDB replica set");
    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let fixture = OwnedProxyDeleteFixture::new("transactional-owned-delete");
    let spec_id = submit_owned_proxy_fixture(&client, &harness, &auth_header, &fixture).await;
    let db = mongo_database(&mongo_url).await;

    let response = client
        .delete(format!(
            "{}/proxies/{}",
            harness.admin_base_url, fixture.proxy_id
        ))
        .header("Authorization", &auth_header)
        .send()
        .await
        .expect("delete API-spec-owned proxy transactionally");
    assert_eq!(
        response.status().as_u16(),
        204,
        "transactional owned proxy deletion must succeed"
    );

    let after = owned_proxy_delete_snapshot(&db, &fixture, &spec_id).await;
    assert_eq!(after.proxies, 0, "proxy must be deleted");
    assert_eq!(after.plugin_configs, 0, "scoped plugin must be deleted");
    assert_eq!(after.api_specs, 0, "owning API spec must be deleted");
    assert_eq!(after.upstreams, 0, "generated upstream must be deleted");
    assert_eq!(
        after.config_changes, 6,
        "three create records plus three coherent delete records must remain"
    );

    for (resource_type, resource_id) in [
        ("proxy", fixture.proxy_id.as_str()),
        ("plugin_config", fixture.plugin_id.as_str()),
        ("upstream", fixture.upstream_id.as_str()),
    ] {
        let delete_changes = db
            .collection::<Document>("config_changes")
            .count_documents(doc! {
                "namespace": "ferrum",
                "resource_type": resource_type,
                "resource_id": resource_id,
                "operation": "delete",
            })
            .await
            .expect("count coherent delete change");
        assert_eq!(
            delete_changes, 1,
            "transaction must emit exactly one delete record for {resource_type}"
        );
    }
}

/// Bounds for the replica-set change-stream functional acceptance test
/// (`test_mongodb_change_stream_wakes_config_reload_on_replica_set`). Kept at
/// module scope so nested helpers can share them (nested `fn` items cannot
/// capture enclosing locals/consts).
const CHANGE_STREAM_TEST_HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const CHANGE_STREAM_TEST_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const CHANGE_STREAM_TEST_MONGO_OP_TIMEOUT: Duration = Duration::from_secs(10);
const CHANGE_STREAM_TEST_MONGO_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CHANGE_STREAM_TEST_MONGO_SERVER_SELECTION_TIMEOUT: Duration = Duration::from_secs(5);
// Longer than MONGO_OP_TIMEOUT so fallback cleanup normally completes before a
// later test can observe a still-armed shared failpoint, while remaining bounded.
const CHANGE_STREAM_TEST_DROP_JOIN_BUDGET: Duration = Duration::from_secs(12);

/// Issue #3330 acceptance: real replica-set coverage for prompt wake-up,
/// watcher disruption/reconnect with durable recovery across the gap, and
/// authoritative poll fallback while the watcher cannot deliver events.
///
/// Disruption uses a server-side `config_changes` collection drop in an
/// isolated per-run database (not a primary step-down). That raises a real
/// change-stream invalidation and exercises the production
/// `Invalidated → mark_degraded → wake authoritative poll → reconnect` path
/// without touching the shared `ferrum_test` database or other CI services.
/// Sustained unavailability uses the same appName+namespace-scoped
/// `failCommand` pattern already used by the replica-set delete-rollback
/// cells, failing only `aggregate` against this run's `config_changes`
/// collection (what `watch()` sends). Admin uniqueness checks also use
/// `count_documents` → aggregate, so the failpoint must not be
/// collection-unscoped or phase-3 Admin creates fail closed with 503.
///
/// Every HTTP/Mongo/cleanup step in this test is observably bounded below the
/// data-plane shard timeout. Loop deadlines alone are not enough: each await
/// inside them carries a request/command timeout, and RAII fallback cleanup
/// never joins a nested Tokio runtime indefinitely (cloned driver clients on a
/// fresh runtime can deadlock during unwind).
///
/// Requires a replica set. Set `FERRUM_TEST_MONGO_REPLICA_SET` (and optionally
/// `FERRUM_TEST_MONGO_REPLICA_SET_URL`) to run it; skipped otherwise, because a
/// plain `mongo:9` container cannot serve change streams.
#[tokio::test]
#[ignore]
#[serial_test::serial(mongo_fail_command)]
async fn test_mongodb_change_stream_wakes_config_reload_on_replica_set() {
    println!("\n=== MongoDB Change-Stream Wake / Reconnect / Fallback Test ===\n");

    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set — no replica set available");
        return;
    };
    let mongo_url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    let mongo_host_port = host_port_from_db_url(&mongo_url);
    if !continue_if_backend_available(
        "mongodb-replica-set",
        mongodb_is_available(&mongo_url).await,
        &format!("declared but not available at {mongo_host_port}"),
    ) {
        return;
    }

    async fn connect_controller_mongo(
        mongo_url: &str,
    ) -> Result<MongoClient, Box<dyn std::error::Error + Send + Sync>> {
        let mut options = ClientOptions::parse(mongo_url).await?;
        options.connect_timeout = Some(CHANGE_STREAM_TEST_MONGO_CONNECT_TIMEOUT);
        options.server_selection_timeout = Some(CHANGE_STREAM_TEST_MONGO_SERVER_SELECTION_TIMEOUT);
        Ok(MongoClient::with_options(options)?)
    }

    async fn mongo_op_timeout<T, E, F>(
        phase: &str,
        op: &str,
        action: F,
    ) -> Result<T, Box<dyn std::error::Error + Send + Sync>>
    where
        F: std::future::IntoFuture<Output = Result<T, E>>,
        E: std::fmt::Display,
    {
        match tokio::time::timeout(CHANGE_STREAM_TEST_MONGO_OP_TIMEOUT, action.into_future()).await
        {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(err)) => Err(format!("{phase}: {op} failed: {err}").into()),
            Err(_) => Err(format!(
                "{phase}: {op} timed out after {}s",
                CHANGE_STREAM_TEST_MONGO_OP_TIMEOUT.as_secs()
            )
            .into()),
        }
    }

    /// Best-effort cleanup that must never block Drop / suite teardown.
    ///
    /// Spawns a fresh OS thread + current-thread runtime and builds a **new**
    /// Mongo client from the URL (never reuses a client cloned from the test
    /// runtime — that pattern can deadlock when the outer runtime is tearing
    /// down). Joins only up to `CHANGE_STREAM_TEST_DROP_JOIN_BUDGET`, then detaches.
    fn spawn_bounded_mongo_cleanup<F>(label: &'static str, mongo_url: String, work: F)
    where
        F: FnOnce(MongoClient) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
            + Send
            + 'static,
    {
        let finished = Arc::new(AtomicBool::new(false));
        let done = finished.clone();
        let handle = match std::thread::Builder::new()
            .name(label.into())
            .spawn(move || {
                let mark_done = || done.store(true, Ordering::SeqCst);
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    mark_done();
                    return;
                };
                rt.block_on(async {
                    let _ = tokio::time::timeout(CHANGE_STREAM_TEST_MONGO_OP_TIMEOUT, async {
                        let Ok(mut options) = ClientOptions::parse(&mongo_url).await else {
                            return;
                        };
                        options.connect_timeout = Some(CHANGE_STREAM_TEST_MONGO_CONNECT_TIMEOUT);
                        options.server_selection_timeout =
                            Some(CHANGE_STREAM_TEST_MONGO_SERVER_SELECTION_TIMEOUT);
                        let Ok(client) = MongoClient::with_options(options) else {
                            return;
                        };
                        work(client).await;
                    })
                    .await;
                });
                mark_done();
            }) {
            Ok(handle) => handle,
            Err(_) => return,
        };

        let deadline = Instant::now() + CHANGE_STREAM_TEST_DROP_JOIN_BUDGET;
        while !finished.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if finished.load(Ordering::SeqCst) {
            let _ = handle.join();
        } else {
            // Dropping a standard JoinHandle detaches the thread without
            // leaking the handle allocation or blocking this nextest worker.
            drop(handle);
        }
    }

    // Isolated DB so dropping `config_changes` cannot disturb other cells that
    // share the replica-set mongod (data-plane nextest is serialized, but the
    // shared `ferrum_test` database still holds durable state across tests).
    let run_id = Uuid::new_v4().to_string()[..8].to_string();
    let mongo_database = format!("ferrum_cs_{run_id}");
    let mongo_client = match mongo_op_timeout(
        "setup",
        "controller Mongo connect",
        connect_controller_mongo(&mongo_url),
    )
    .await
    {
        Ok(client) => client,
        Err(err) => panic!("{err}"),
    };

    struct IsolatedMongoDbGuard {
        mongo_url: String,
        database: String,
        disarmed: bool,
    }
    impl IsolatedMongoDbGuard {
        fn disarm(&mut self) {
            self.disarmed = true;
        }
    }
    impl Drop for IsolatedMongoDbGuard {
        fn drop(&mut self) {
            if self.disarmed {
                return;
            }
            let mongo_url = self.mongo_url.clone();
            let database = self.database.clone();
            spawn_bounded_mongo_cleanup("mongo-cs-db-cleanup", mongo_url, move |client| {
                Box::pin(async move {
                    let _ = client.database(&database).drop().await;
                })
            });
        }
    }
    let db_guard = IsolatedMongoDbGuard {
        mongo_url: mongo_url.clone(),
        database: mongo_database.clone(),
        disarmed: false,
    };

    async fn authenticated_health(
        client: &reqwest::Client,
        harness: &MongoTestHarness,
        auth_header: &str,
        phase: &str,
    ) -> serde_json::Value {
        let resp = client
            .get(format!("{}/health", harness.admin_base_url))
            .header("Authorization", auth_header)
            .send()
            .await
            .unwrap_or_else(|err| panic!("{phase}: GET /health failed: {err}"));
        resp.json()
            .await
            .unwrap_or_else(|err| panic!("{phase}: decode /health JSON failed: {err}"))
    }

    async fn wait_for_watcher_connected(
        client: &reqwest::Client,
        harness: &MongoTestHarness,
        auth_header: &str,
        phase: &str,
    ) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut last = json!({});
        while Instant::now() < deadline {
            last = authenticated_health(client, harness, auth_header, phase).await;
            let watcher = &last["database_polling"]["change_stream"];
            if watcher["enabled"] == json!(true) && watcher["connected"] == json!(true) {
                return last;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("{phase}: watcher did not report enabled+connected: {last:?}");
    }

    async fn create_proxy(
        client: &reqwest::Client,
        harness: &MongoTestHarness,
        auth_header: &str,
        proxy_id: &str,
        listen_path: &str,
        phase: &str,
    ) {
        let resp = client
            .post(format!("{}/proxies", harness.admin_base_url))
            .header("Authorization", auth_header)
            .json(&json!({
                "id": proxy_id,
                "name": proxy_id,
                "listen_path": listen_path,
                "backend_scheme": "http",
                "backend_host": "127.0.0.1",
                "backend_port": 18080,
                "strip_listen_path": true,
            }))
            .send()
            .await
            .unwrap_or_else(|err| panic!("{phase}: create proxy {proxy_id} request failed: {err}"));
        assert!(
            resp.status().is_success(),
            "{phase}: create proxy {proxy_id}: {}",
            resp.status()
        );
    }

    async fn wait_for_proxy_count_above(
        client: &reqwest::Client,
        harness: &MongoTestHarness,
        auth_header: &str,
        proxies_before: u64,
        timeout: Duration,
        context: &str,
    ) -> serde_json::Value {
        let deadline = Instant::now() + timeout;
        let mut last = json!({});
        while Instant::now() < deadline {
            last = authenticated_health(client, harness, auth_header, context).await;
            if last["cached_config"]["proxy_count"].as_u64().unwrap_or(0) > proxies_before {
                return last;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("{context}: proxy_count did not advance above {proxies_before}: {last:?}");
    }

    fn assert_watcher_surface_bounded(watcher: &serde_json::Value, proxy_id: &str) {
        let watcher_keys: Vec<String> = watcher
            .as_object()
            .expect("watcher object")
            .keys()
            .cloned()
            .collect();
        for key in &watcher_keys {
            assert!(
                [
                    "enabled",
                    "connected",
                    "degraded_reason",
                    "events_total",
                    "reconnects_total",
                    "invalidations_total",
                    "history_losses_total",
                    "resume_token_retained",
                    "last_event_at",
                ]
                .contains(&key.as_str()),
                "unexpected watcher field '{key}' — the surface must stay bounded"
            );
        }
        let watcher_text = watcher.to_string();
        assert!(
            !watcher_text.contains("mongodb://") && !watcher_text.contains(proxy_id),
            "the watcher surface must not leak connection strings or resource ids: {watcher_text}"
        );
    }

    /// Fail only `aggregate` against this run's `config_changes` collection
    /// for the gateway's appName. Change-stream `watch()` opens via aggregate
    /// on that collection; Admin uniqueness (`count_documents` → aggregate on
    /// resource collections) and authoritative `config_changes` finds stay
    /// available, so this holds the watcher down without blocking the poll
    /// loop or the Admin mutation under test.
    async fn enable_change_stream_open_failpoint(
        client: &MongoClient,
        database: &str,
        app_name: &str,
        phase: &str,
    ) -> i64 {
        let result = mongo_op_timeout(
            phase,
            "enable appName+namespace-scoped aggregate failpoint",
            client.database("admin").run_command(doc! {
                "configureFailPoint": "failCommand",
                "mode": "alwaysOn",
                "data": {
                    "errorCode": 6, // HostUnreachable — classified as stream/connect fault
                    "failCommands": ["aggregate"],
                    "namespace": format!("{database}.config_changes"),
                    "appName": app_name,
                }
            }),
        )
        .await
        .unwrap_or_else(|err| panic!("{err}"));
        failpoint_count(&result)
    }

    async fn clear_fail_command_failpoint(client: &MongoClient, phase: &str) -> bool {
        mongo_op_timeout(
            phase,
            "clear failCommand failpoint",
            client.database("admin").run_command(doc! {
                "configureFailPoint": "failCommand",
                "mode": "off",
            }),
        )
        .await
        .is_ok()
    }

    async fn drop_config_changes(client: &MongoClient, database: &str, phase: &str) {
        mongo_op_timeout(
            phase,
            "drop isolated config_changes",
            client
                .database(database)
                .collection::<Document>("config_changes")
                .drop(),
        )
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    }

    struct FailCommandFailpointGuard {
        mongo_url: String,
        disarmed: bool,
    }
    impl FailCommandFailpointGuard {
        fn disarm(&mut self) {
            self.disarmed = true;
        }
    }
    impl Drop for FailCommandFailpointGuard {
        fn drop(&mut self) {
            if self.disarmed {
                return;
            }
            // Must clear the shared failpoint even on panic paths, but must
            // never deadlock the suite by joining a nested runtime forever.
            let mongo_url = self.mongo_url.clone();
            spawn_bounded_mongo_cleanup("mongo-cs-failpoint-cleanup", mongo_url, move |client| {
                Box::pin(async move {
                    let _ = client
                        .database("admin")
                        .run_command(doc! {
                            "configureFailPoint": "failCommand",
                            "mode": "off",
                        })
                        .await;
                })
            });
        }
    }

    // ── Phase 1: prompt change-stream wake-up (huge poll interval) ──────────
    // 15 minutes: far longer than this phase runs, so a prompt reload can only
    // have come from a stream wake-up.
    const WAKE_POLL_INTERVAL_SECS: u32 = 900;
    const FAST_RECONNECT_BACKOFF_SECS: u32 = 1;

    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_replica_set_change_stream(
            &mongo_url,
            &replica_set,
            WAKE_POLL_INTERVAL_SECS,
            &mongo_database,
            FAST_RECONNECT_BACKOFF_SECS,
        )
        .await
        .expect("Start gateway with MongoDB change-stream reloads");

    let client = reqwest::Client::builder()
        .timeout(CHANGE_STREAM_TEST_HTTP_TIMEOUT)
        .connect_timeout(CHANGE_STREAM_TEST_HTTP_CONNECT_TIMEOUT)
        .build()
        .expect("build bounded HTTP client");
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));

    let connected_health =
        wait_for_watcher_connected(&client, &harness, &auth_header, "phase1 connect").await;
    println!("  OK: watcher reports enabled + connected");
    let proxies_before = connected_health["cached_config"]["proxy_count"]
        .as_u64()
        .expect("cached_config.proxy_count");
    let reconnects_before =
        connected_health["database_polling"]["change_stream"]["reconnects_total"]
            .as_u64()
            .unwrap_or(0);
    let invalidations_before =
        connected_health["database_polling"]["change_stream"]["invalidations_total"]
            .as_u64()
            .unwrap_or(0);

    let wake_proxy_id = format!("change-stream-wake-{run_id}");
    create_proxy(
        &client,
        &harness,
        &auth_header,
        &wake_proxy_id,
        &format!("/change-stream-wake-{run_id}"),
        "phase1 create",
    )
    .await;

    let wake_health = wait_for_proxy_count_above(
        &client,
        &harness,
        &auth_header,
        proxies_before,
        Duration::from_secs(30),
        &format!(
            "phase1 wake-up: committed mutation must reload inside {WAKE_POLL_INTERVAL_SECS}s"
        ),
    )
    .await;
    assert_eq!(
        wake_health["database_polling"]["status"], "ok",
        "a stream-triggered reload must not degrade polling: {wake_health:?}"
    );
    let wake_watcher = wake_health["database_polling"]["change_stream"].clone();
    assert!(
        wake_watcher["events_total"].as_u64().unwrap_or(0) >= 1,
        "the watcher must have observed the committed change: {wake_watcher:?}"
    );
    assert_eq!(
        wake_watcher["degraded_reason"], "none",
        "watcher: {wake_watcher:?}"
    );
    assert_watcher_surface_bounded(&wake_watcher, &wake_proxy_id);
    println!("  OK: phase1 prompt change-stream wake-up");

    // ── Phase 2: real invalidation → reconnect + recover commit across gap ──
    // Dropping `config_changes` in this isolated DB invalidates the live stream
    // (production `OperationType::Invalidate`/`Drop` path). The huge poll
    // interval remains armed, so recovery of a commit made during the gap must
    // come from the invalidation/reconnect wake into the authoritative cursor
    // poll — not from a periodic tick.
    let proxies_before_gap = wake_health["cached_config"]["proxy_count"]
        .as_u64()
        .expect("proxy_count after wake");

    drop_config_changes(&mongo_client, &mongo_database, "phase2 invalidate").await;

    let mut saw_invalidation = false;
    let invalidate_deadline = Instant::now() + Duration::from_secs(30);
    let mut last_after_drop = json!({});
    while Instant::now() < invalidate_deadline {
        last_after_drop =
            authenticated_health(&client, &harness, &auth_header, "phase2 invalidate").await;
        let watcher = &last_after_drop["database_polling"]["change_stream"];
        let invalidations = watcher["invalidations_total"].as_u64().unwrap_or(0);
        if invalidations > invalidations_before {
            saw_invalidation = true;
            break;
        }
        // connected=false with a non-none degraded reason also proves disruption
        // even if the health scrape missed the counter transition.
        if watcher["connected"] == json!(false)
            && watcher["degraded_reason"] != json!("none")
            && watcher["degraded_reason"] != json!(null)
        {
            saw_invalidation = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        saw_invalidation,
        "dropping config_changes must disrupt the live watcher: {last_after_drop:?}"
    );
    println!("  OK: phase2 watcher disrupted by real collection invalidation/drop");

    let gap_proxy_id = format!("change-stream-gap-{run_id}");
    create_proxy(
        &client,
        &harness,
        &auth_header,
        &gap_proxy_id,
        &format!("/change-stream-gap-{run_id}"),
        "phase2 create",
    )
    .await;

    let gap_health = wait_for_proxy_count_above(
        &client,
        &harness,
        &auth_header,
        proxies_before_gap,
        Duration::from_secs(45),
        "phase2 reconnect: committed config must be recovered across the invalidation gap \
         via the authoritative poll woken by disruption/reconnect",
    )
    .await;
    assert_eq!(
        gap_health["database_polling"]["status"], "ok",
        "reconnect recovery must keep polling healthy: {gap_health:?}"
    );

    let mut reconnected = false;
    let reconnect_deadline = Instant::now() + Duration::from_secs(30);
    let mut last_reconnect = gap_health.clone();
    while Instant::now() < reconnect_deadline {
        last_reconnect =
            authenticated_health(&client, &harness, &auth_header, "phase2 reconnect").await;
        let watcher = &last_reconnect["database_polling"]["change_stream"];
        let reconnects = watcher["reconnects_total"].as_u64().unwrap_or(0);
        if watcher["connected"] == json!(true)
            && (reconnects > reconnects_before
                || watcher["invalidations_total"].as_u64().unwrap_or(0) > invalidations_before)
        {
            reconnected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        reconnected,
        "watcher must reconnect on the real replica set after invalidation: {last_reconnect:?}"
    );
    assert_watcher_surface_bounded(
        &last_reconnect["database_polling"]["change_stream"],
        &gap_proxy_id,
    );
    println!(
        "  OK: phase2 reconnect recovered committed config across the gap \
         (invalidations/reconnects advanced; polling stayed ok)"
    );

    // Stop the phase-1/2 gateway before the fallback phase so ports and the
    // watcher task release cleanly via the bounded child-shutdown helper.
    drop(harness);

    // ── Phase 3: periodic poll remains correctness fallback while unavailable ─
    // Short poll interval + appName+`config_changes`-scoped aggregate failpoint
    // keeps the watcher from delivering events without blocking Admin
    // uniqueness aggregates on other collections. A committed mutation must
    // still appear through the durable sequence-cursor poll. We assert
    // events_total does not advance for that commit so the stream is proven
    // non-authoritative.
    const FALLBACK_POLL_INTERVAL_SECS: u32 = 2;
    const FALLBACK_MAX_BACKOFF_SECS: u32 = 30;

    // Use a second database. The first gateway was killed just after the
    // reconnect woke its config poll, which reads `config_changes` in a
    // transaction. If the kill lands inside that transaction, MongoDB keeps it
    // open for 60 to 90s. Phase 2 also dropped `config_changes`, so a gateway
    // started on the same database has to rebuild its index and would wait for
    // the transaction.
    let fallback_database = format!("{mongo_database}_fallback");
    let fallback_db_guard = IsolatedMongoDbGuard {
        mongo_url: mongo_url.clone(),
        database: fallback_database.clone(),
        disarmed: false,
    };

    let mut harness = MongoTestHarness::new()
        .await
        .expect("Create fallback harness");
    harness
        .start_gateway_replica_set_change_stream(
            &mongo_url,
            &replica_set,
            FALLBACK_POLL_INTERVAL_SECS,
            &fallback_database,
            FALLBACK_MAX_BACKOFF_SECS,
        )
        .await
        .expect("Start gateway for change-stream fallback phase");
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let connected =
        wait_for_watcher_connected(&client, &harness, &auth_header, "phase3 connect").await;
    let proxies_before_fallback = connected["cached_config"]["proxy_count"]
        .as_u64()
        .expect("proxy_count before fallback");
    let events_before_fallback = connected["database_polling"]["change_stream"]["events_total"]
        .as_u64()
        .unwrap_or(0);
    let last_poll_before = connected["database_polling"]["last_poll_completed_at"]
        .as_str()
        .unwrap_or("")
        .to_string();

    let _failpoint_count_before = enable_change_stream_open_failpoint(
        &mongo_client,
        &fallback_database,
        &harness.mongo_app_name,
        "phase3 arm failpoint",
    )
    .await;
    let mut failpoint_guard = FailCommandFailpointGuard {
        mongo_url: mongo_url.clone(),
        disarmed: false,
    };
    // Drop again so the live stream dies and reopen attempts hit the failpoint.
    let _ = mongo_op_timeout(
        "phase3 hold",
        "drop isolated config_changes for failpoint reopen",
        mongo_client
            .database(&fallback_database)
            .collection::<Document>("config_changes")
            .drop(),
    )
    .await;

    let mut watcher_held_down = false;
    let hold_deadline = Instant::now() + Duration::from_secs(30);
    let mut last_held = json!({});
    while Instant::now() < hold_deadline {
        last_held = authenticated_health(&client, &harness, &auth_header, "phase3 hold").await;
        let watcher = &last_held["database_polling"]["change_stream"];
        if watcher["connected"] == json!(false) {
            watcher_held_down = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        watcher_held_down,
        "config_changes-scoped aggregate failpoint + collection drop must keep the watcher unavailable: {last_held:?}"
    );
    println!("  OK: phase3 watcher held unavailable (connected=false)");

    let fallback_proxy_id = format!("change-stream-fallback-{run_id}");
    create_proxy(
        &client,
        &harness,
        &auth_header,
        &fallback_proxy_id,
        &format!("/change-stream-fallback-{run_id}"),
        "phase3 create",
    )
    .await;

    let mut fallback_health = wait_for_proxy_count_above(
        &client,
        &harness,
        &auth_header,
        proxies_before_fallback,
        Duration::from_secs(20),
        "phase3 fallback: committed config must apply via authoritative polling while \
         the watcher cannot deliver stream events",
    )
    .await;

    // Applying the proxy happens inside the authoritative poll attempt, while
    // poll freshness is stamped at the attempt's normal exit. Do not sample
    // `/health` in the narrow interval between those two events: wait for the
    // independently observable completion signal before evaluating the same
    // watcher-down snapshot below.
    let freshness_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < freshness_deadline {
        let last_poll_after = fallback_health["database_polling"]["last_poll_completed_at"]
            .as_str()
            .unwrap_or("");
        if !last_poll_after.is_empty() && last_poll_after != last_poll_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        fallback_health =
            authenticated_health(&client, &harness, &auth_header, "phase3 freshness").await;
    }

    assert_eq!(
        fallback_health["database_polling"]["status"], "ok",
        "fallback polling must keep database_polling healthy: {fallback_health:?}"
    );
    let fallback_watcher = &fallback_health["database_polling"]["change_stream"];
    assert_eq!(
        fallback_watcher["connected"],
        json!(false),
        "fallback proof requires the watcher to still be unavailable when the \
         commit is observed: {fallback_health:?}"
    );
    assert_eq!(
        fallback_watcher["events_total"].as_u64().unwrap_or(0),
        events_before_fallback,
        "the stream must not have delivered the fallback commit (events_total \
         would advance only on observed inserts): {fallback_health:?}"
    );
    let last_poll_after = fallback_health["database_polling"]["last_poll_completed_at"]
        .as_str()
        .unwrap_or("");
    assert!(
        !last_poll_after.is_empty() && last_poll_after != last_poll_before,
        "authoritative poll freshness must advance while the watcher is down: \
         before={last_poll_before:?} after={last_poll_after:?} health={fallback_health:?}"
    );
    assert_watcher_surface_bounded(fallback_watcher, &fallback_proxy_id);

    // Prefer explicit bounded async cleanup; RAII remains as a panic-path
    // fallback that cannot join forever and still clears the shared failpoint.
    if clear_fail_command_failpoint(&mongo_client, "phase3 clear failpoint").await {
        failpoint_guard.disarm();
    }
    drop(harness);
    // Drop now: if the explicit clear failed, the still-armed guard retries
    // with a fresh client and a bounded join before later tests can start.
    drop(failpoint_guard);
    for mut guard in [db_guard, fallback_db_guard] {
        if mongo_op_timeout(
            "teardown",
            "drop isolated change-stream database",
            mongo_client.database(&guard.database).drop(),
        )
        .await
        .is_ok()
        {
            guard.disarm();
        }
        // Likewise, a guard that is still armed here retries a failed explicit
        // database drop through the bounded fresh-client fallback. A transaction
        // left by either killed gateway can make both attempts on its database
        // time out. That only slows the test down.
    }

    println!(
        "  OK: phase3 periodic/authoritative poll applied committed config while \
         watcher stayed unavailable (events_total unchanged)"
    );

    println!("\n=== MongoDB Change-Stream Wake / Reconnect / Fallback Test PASSED ===\n");
}

/// Build-out initialization must create the current baseline and preserve
/// existing registry rows and index constraints on every subsequent run.
#[tokio::test]
#[ignore = "requires a live MongoDB server"]
async fn test_mongodb_buildout_baseline_initialization() {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::mongo_index_plan::required_mongo_indexes;
    use ferrum_edge::config::mongo_store::MongoStore;
    use mongodb::IndexModel;
    use mongodb::options::IndexOptions;

    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available("mongodb", mongodb_is_available(&url).await, "unreachable") {
        return;
    }
    let database_name = format!("ferrum_baseline_{}", Uuid::new_v4().simple());
    let client = MongoClient::with_uri_str(&url).await.unwrap();
    let db = client.database(&database_name);
    let store = MongoStore::connect(
        &url,
        &database_name,
        None,
        None,
        None,
        Some(10),
        Some(10),
        false,
        None,
        None,
        None,
        false,
    )
    .await
    .unwrap();
    store.run_migrations().await.unwrap();
    let registry = db.collection::<Document>("namespaces");
    let seeded = registry
        .find_one(doc! { "_id": "ferrum" })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seeded.get_str("name").unwrap(), "ferrum");
    assert!(
        !db.list_collection_names()
            .await
            .unwrap()
            .iter()
            .any(|name| name == "_ferrum_schema_compat")
    );

    // Keep a valid registry row, as live registry mutations require, then
    // remove the default and add a resource-derived name without a registry row.
    let now = UtcTimestamp::now().to_rfc3339();
    registry
        .insert_one(doc! {
            "_id": "keeper", "name": "keeper", "created_at": &now, "updated_at": &now,
        })
        .await
        .unwrap();
    registry.delete_one(doc! { "_id": "ferrum" }).await.unwrap();
    db.collection::<Document>("upstreams")
        .insert_one(doc! {
            "_id": "derived-only:upstream", "namespace": "derived-only",
        })
        .await
        .unwrap();
    store.run_migrations().await.unwrap();
    assert_eq!(registry.count_documents(doc! {}).await.unwrap(), 1);
    assert_eq!(
        registry
            .find_one(doc! {})
            .await
            .unwrap()
            .unwrap()
            .get_str("name")
            .unwrap(),
        "keeper"
    );

    // Simulate each obsolete same-key baseline index in isolation. Applying
    // the new baseline must fail and leave the old constraint intact.
    for (collection_name, keys) in [
        ("proxies", doc! { "namespace": 1, "listen_port": 1 }),
        ("api_specs", doc! { "namespace": 1, "proxy_id": 1 }),
    ] {
        let collection = db.collection::<Document>(collection_name);
        let current = required_mongo_indexes()
            .into_iter()
            .find(|entry| entry.collection == collection_name && entry.model.keys == keys)
            .unwrap()
            .model;
        let index_name = ferrum_edge::config::mongo_index_plan::default_index_name(&keys);
        collection.drop_index(&index_name).await.unwrap();
        collection
            .create_index(
                IndexModel::builder()
                    .keys(keys)
                    .options(IndexOptions::builder().unique(true).build())
                    .build(),
            )
            .await
            .unwrap();
        assert!(
            store.run_migrations().await.is_err(),
            "{collection_name} drift must fail"
        );
        let mut indexes = collection.list_indexes().await.unwrap();
        let mut preserved = false;
        while indexes.advance().await.unwrap() {
            let index = indexes.deserialize_current().unwrap();
            if let Some(options) = index.options
                && options.name.as_deref() == Some(index_name.as_str())
            {
                assert_eq!(options.unique, Some(true));
                assert!(options.partial_filter_expression.is_none());
                preserved = true;
            }
        }
        assert!(preserved, "conflicting index must remain intact");
        collection.drop_index(&index_name).await.unwrap();
        collection.create_index(current).await.unwrap();
    }
    db.drop().await.unwrap();
}

/// The MongoDB index plan is versioned and forward-only: `up` records the
/// plan version, a later plan version adds indexes and drops exactly the
/// indexes it retires (once), and an older binary refuses a database that a
/// newer plan version already upgraded.
#[tokio::test]
#[ignore = "requires a live MongoDB server"]
async fn test_mongodb_index_plan_version_is_recorded_and_forward_only() {
    use ferrum_edge::_test_support::apply_mongo_index_plan_for_test;
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::mongo_index_plan::{
        MONGO_INDEX_PLAN_VERSION, MONGO_INDEX_PLAN_VERSION_COLLECTION, MongoIndexPlan,
        RequiredMongoIndex, RetiredMongoIndex,
    };
    use ferrum_edge::config::mongo_store::MongoStore;
    use mongodb::IndexModel;
    use mongodb::options::IndexOptions;

    const LEGACY_INDEX: &str = "ferrum_test_legacy_plan_index";
    const ADDED_INDEX: &str = "ferrum_test_added_field_1";

    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available("mongodb", mongodb_is_available(&url).await, "unreachable") {
        return;
    }
    let database_name = format!("ferrum_plan_version_{}", Uuid::new_v4().simple());
    let client = MongoClient::with_uri_str(&url).await.unwrap();
    let db = client.database(&database_name);
    let store = MongoStore::connect(
        &url,
        &database_name,
        None,
        None,
        None,
        Some(10),
        Some(10),
        false,
        None,
        None,
        None,
        false,
    )
    .await
    .unwrap();
    let versions = db.collection::<Document>(MONGO_INDEX_PLAN_VERSION_COLLECTION);
    let proxies = db.collection::<Document>("proxies");
    async fn recorded_plan_version(versions: &mongodb::Collection<Document>) -> i64 {
        versions
            .find_one(doc! {
                "_id": ferrum_edge::config::mongo_index_plan::MONGO_INDEX_PLAN_VERSION_DOCUMENT_ID,
            })
            .await
            .unwrap()
            .expect("plan version record")
            .get_i64("version")
            .unwrap()
    }
    let legacy_index = || {
        IndexModel::builder()
            .keys(doc! { "ferrum_test_legacy_field": 1 })
            .options(
                IndexOptions::builder()
                    .name(LEGACY_INDEX.to_string())
                    .build(),
            )
            .build()
    };

    // A fresh database records the shipped plan version; status reports it.
    store.run_migrations().await.unwrap();
    assert_eq!(
        recorded_plan_version(&versions).await,
        MONGO_INDEX_PLAN_VERSION
    );
    let status = store.migration_status().await.unwrap();
    assert_eq!(status.recorded_plan_version, Some(MONGO_INDEX_PLAN_VERSION));
    assert_eq!(status.plan_version, MONGO_INDEX_PLAN_VERSION);
    store.run_migrations().await.unwrap();
    assert_eq!(
        recorded_plan_version(&versions).await,
        MONGO_INDEX_PLAN_VERSION
    );

    // A database that the previous release left at plan version 1 lacks the
    // config-change type index; `up` adds it and records the new version.
    const TYPE_INDEX: &str = "namespace_1_resource_type_1_sequence_1";
    let changes = db.collection::<Document>("config_changes");
    changes.drop_index(TYPE_INDEX).await.unwrap();
    versions
        .update_one(
            doc! {
                "_id": ferrum_edge::config::mongo_index_plan::MONGO_INDEX_PLAN_VERSION_DOCUMENT_ID,
            },
            doc! { "$set": { "version": 1_i64 } },
        )
        .await
        .unwrap();
    store.run_migrations().await.unwrap();
    assert_eq!(
        recorded_plan_version(&versions).await,
        MONGO_INDEX_PLAN_VERSION
    );
    let names = changes.list_index_names().await.unwrap();
    assert!(
        names.iter().any(|name| name == TYPE_INDEX),
        "the upgrade must add {TYPE_INDEX}: {names:?}"
    );

    // A test-only next plan version: add one index, retire a legacy one.
    proxies.create_index(legacy_index()).await.unwrap();
    let mut next = MongoIndexPlan::current();
    next.version = MONGO_INDEX_PLAN_VERSION + 1;
    next.indexes.push(RequiredMongoIndex {
        collection: "proxies",
        model: IndexModel::builder()
            .keys(doc! { "ferrum_test_added_field": 1 })
            .build(),
    });
    next.retired.push(RetiredMongoIndex {
        retired_in: next.version,
        collection: "proxies",
        name: LEGACY_INDEX,
    });
    apply_mongo_index_plan_for_test(&store, &next)
        .await
        .unwrap();
    let names = proxies.list_index_names().await.unwrap();
    assert!(
        !names.iter().any(|name| name == LEGACY_INDEX),
        "the retired index must be dropped: {names:?}"
    );
    assert!(
        names.iter().any(|name| name == ADDED_INDEX),
        "the added index must exist: {names:?}"
    );
    assert_eq!(recorded_plan_version(&versions).await, next.version);

    // A retirement runs once: at the recorded version it is no longer pending,
    // so an index with that name created later is left alone.
    proxies.create_index(legacy_index()).await.unwrap();
    apply_mongo_index_plan_for_test(&store, &next)
        .await
        .unwrap();
    let names = proxies.list_index_names().await.unwrap();
    assert!(names.iter().any(|name| name == LEGACY_INDEX));

    // The shipped binary is now older than the database: up and status refuse
    // before any write, and the newer record and indexes are untouched.
    let error = store
        .run_migrations()
        .await
        .expect_err("an older plan must refuse a newer database");
    let rendered = format!("{error:#}");
    assert!(
        rendered.contains("recorded in this database is newer than version"),
        "unexpected refusal: {rendered}"
    );
    store
        .migration_status()
        .await
        .expect_err("status must refuse a newer database too");
    assert_eq!(recorded_plan_version(&versions).await, next.version);
    let names = proxies.list_index_names().await.unwrap();
    assert!(names.iter().any(|name| name == ADDED_INDEX));

    // The refusal is read-only: not even the migration-lease collection is
    // recreated.
    db.collection::<Document>("_ferrum_migration_locks")
        .drop()
        .await
        .unwrap();
    store
        .run_migrations()
        .await
        .expect_err("an older plan must refuse a newer database");
    assert!(
        !db.list_collection_names()
            .await
            .unwrap()
            .iter()
            .any(|name| name == "_ferrum_migration_locks"),
        "a refused run must not take the migration lease"
    );

    // An interrupted upgrade (marker written, completion not recorded) is
    // refused by the older plan and resumed by its own plan, which then
    // records completion and clears the marker in one update.
    let plan_document = doc! {
        "_id": ferrum_edge::config::mongo_index_plan::MONGO_INDEX_PLAN_VERSION_DOCUMENT_ID,
    };
    versions
        .update_one(
            plan_document.clone(),
            doc! { "$set": {
                "version": MONGO_INDEX_PLAN_VERSION,
                "in_progress_version": next.version,
            } },
        )
        .await
        .unwrap();
    let error = store
        .run_migrations()
        .await
        .expect_err("an older plan must refuse an unfinished newer upgrade");
    assert!(
        format!("{error:#}").contains("has not finished"),
        "unexpected refusal: {error:#}"
    );
    apply_mongo_index_plan_for_test(&store, &next)
        .await
        .expect("the interrupted plan resumes");
    let record = versions.find_one(plan_document).await.unwrap().unwrap();
    assert_eq!(record.get_i64("version").unwrap(), next.version);
    assert!(
        !record.contains_key("in_progress_version"),
        "completion clears the in-progress marker: {record:?}"
    );
    db.drop().await.unwrap();
}

/// A MongoDB database a 0.9.x release initialized holds Ferrum documents but
/// no `core_index_plan` record. `up` (also run at startup) and `status` refuse
/// it read-only with the rebuild-and-restore instruction; an empty database is
/// initialized normally.
#[tokio::test]
#[ignore = "requires a live MongoDB server"]
async fn test_mongodb_pre_release_database_is_refused() {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::mongo_index_plan::MONGO_INDEX_PLAN_VERSION_COLLECTION;
    use ferrum_edge::config::mongo_store::MongoStore;

    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available("mongodb", mongodb_is_available(&url).await, "unreachable") {
        return;
    }
    let client = MongoClient::with_uri_str(&url).await.unwrap();
    let connect = |database_name: String| {
        let url = url.clone();
        async move {
            MongoStore::connect(
                &url,
                &database_name,
                None,
                None,
                None,
                Some(10),
                Some(10),
                false,
                None,
                None,
                None,
                false,
            )
            .await
            .unwrap()
        }
    };

    // A 0.9.x-shaped database: Ferrum documents, no plan record.
    let legacy_name = format!("ferrum_pre_release_{}", Uuid::new_v4().simple());
    let legacy = client.database(&legacy_name);
    legacy
        .collection::<Document>("proxies")
        .insert_one(doc! { "_id": "ferrum:legacy", "namespace": "ferrum", "id": "legacy" })
        .await
        .unwrap();
    let store = connect(legacy_name.clone()).await;
    for (label, result) in [
        ("up", store.run_migrations().await.map(|_| ())),
        ("status", store.migration_status().await.map(|_| ())),
    ] {
        let error = result.expect_err("a 0.9.x database must be refused");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("kind=pre_release_database") && rendered.contains("proxies"),
            "{label}: unexpected refusal: {rendered}"
        );
        assert!(
            rendered.contains("rebuild the database"),
            "{label}: the refusal must name the rebuild-and-restore procedure: {rendered}"
        );
    }
    // Read-only: no plan record, migration lease or guard collection appears.
    let collections = legacy.list_collection_names().await.unwrap();
    assert!(
        !collections
            .iter()
            .any(|name| name == MONGO_INDEX_PLAN_VERSION_COLLECTION
                || name == "_ferrum_migration_locks"),
        "a refused database must not be written: {collections:?}"
    );
    legacy.drop().await.unwrap();

    // An empty database is new: initialized and recorded, then re-run cleanly.
    let fresh_name = format!("ferrum_pre_release_fresh_{}", Uuid::new_v4().simple());
    let fresh = connect(fresh_name.clone()).await;
    fresh
        .run_migrations()
        .await
        .expect("an empty database initializes");
    fresh
        .run_migrations()
        .await
        .expect("a 1.x database re-runs");
    let status = fresh
        .migration_status()
        .await
        .expect("status of a 1.x database");
    assert!(status.recorded_plan_version.is_some());
    client.database(&fresh_name).drop().await.unwrap();

    // Two 1.x initializers racing on one fresh database: the replica that
    // loses the race sees the winner's seeded registry row and must not
    // mistake it for a 0.9.x database (it re-reads the plan record first).
    for _ in 0..5 {
        let race_name = format!("ferrum_pre_release_race_{}", Uuid::new_v4().simple());
        let first = connect(race_name.clone()).await;
        let second = connect(race_name.clone()).await;
        let (first_result, second_result) =
            tokio::join!(first.run_migrations(), second.run_migrations());
        first_result.expect("the first concurrent initializer succeeds");
        second_result.expect("the second concurrent initializer succeeds");
        client.database(&race_name).drop().await.unwrap();
    }
}

/// The periodic audit age-retention sweep must reach MongoDB namespaces that
/// receive no new audit events (insert-path pruning never revisits them), and
/// must prune by age only.
#[tokio::test]
#[ignore = "requires a live MongoDB server"]
async fn test_mongodb_audit_retention_sweep_ages_out_idle_namespaces() {
    use ferrum_edge::admin::audit::{AuditEvent, AuditListFilter, AuditRetentionPolicy};
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::mongo_store::MongoStore;

    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available("mongodb", mongodb_is_available(&url).await, "unreachable") {
        return;
    }
    let database_name = format!("ferrum_audit_sweep_{}", Uuid::new_v4().simple());
    let mut store = MongoStore::connect(
        &url,
        &database_name,
        None,
        None,
        None,
        Some(10),
        Some(10),
        false,
        None,
        None,
        None,
        false,
    )
    .await
    .unwrap();
    store.run_migrations().await.unwrap();
    // Seed with retention disabled so no insert-path prune runs.
    store.set_audit_retention_policy(AuditRetentionPolicy {
        retention_days: None,
        max_rows_per_namespace: None,
    });
    for (namespace, id, days_ago) in [
        ("idle-a", "old-a", 10),
        ("idle-a", "new-a", 1),
        ("idle-b", "old-b", 10),
        ("idle-b", "older-b", 20),
        ("idle-c", "new-c-1", 1),
        ("idle-c", "new-c-2", 2),
        ("idle-c", "new-c-3", 3),
    ] {
        store
            .insert_audit_event(&AuditEvent {
                id: id.to_string(),
                ts: UtcTimestamp::now()
                    .checked_sub(::time::SignedDuration::days(days_ago))
                    .unwrap(),
                actor: "tester".to_string(),
                action: "update".to_string(),
                resource_type: "proxy".to_string(),
                resource_id: id.to_string(),
                namespace: namespace.to_string(),
                namespace_at_event: namespace.to_string(),
                source_address: String::new(),
                request_id: String::new(),
                outcome: String::new(),
                diff: json!({ "after": { "id": id } }),
            })
            .await
            .unwrap();
    }
    assert_eq!(store.prune_expired_audit_events().await.unwrap(), 0);

    store.set_audit_retention_policy(AuditRetentionPolicy {
        retention_days: Some(7),
        max_rows_per_namespace: Some(1),
    });
    assert_eq!(store.prune_expired_audit_events().await.unwrap(), 3);
    for (namespace, expected) in [("idle-a", 1), ("idle-b", 0), ("idle-c", 3)] {
        let listed = store
            .list_audit_events(
                namespace,
                &AuditListFilter {
                    limit: 50,
                    offset: 0,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(listed.total, expected, "namespace {namespace}");
    }
    assert_eq!(store.prune_expired_audit_events().await.unwrap(), 0);

    MongoClient::with_uri_str(&url)
        .await
        .unwrap()
        .database(&database_name)
        .drop()
        .await
        .unwrap();
}

/// Issue #7727: one `config_changes` row whose `sequence` is not a number
/// sorts above every numeric row in BSON. The post-commit live-apply
/// watermark must skip it and report the newest sequence Ferrum wrote,
/// instead of failing every later Admin write with `sequence_unavailable`.
#[tokio::test]
#[ignore]
async fn test_mongodb_change_watermark_ignores_non_numeric_sequence_rows() {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::types::Proxy;

    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        return;
    }
    let (store, observer) = expected_ids_mongo_store(&url, None).await;

    let proxy: Proxy =
        serde_json::from_value(expected_ids_proxy("watermark-1", &[])).expect("proxy fixture");
    store.create_proxy(&proxy).await.expect("create proxy");
    let written = store
        .latest_change_sequence("ferrum")
        .await
        .expect("watermark after a normal write");
    assert!(written > 0, "a write records a change: {written}");

    observer
        .collection::<Document>("config_changes")
        .insert_one(doc! {
            "namespace": "ferrum",
            "sequence": "corrupt",
            "resource_type": "proxy",
            "resource_id": "x",
            "operation": "upsert",
        })
        .await
        .expect("insert a non-numeric change row");
    // `$type: "number"` alone matches an array holding a number, and a
    // descending sort keys this one by its string element.
    observer
        .collection::<Document>("config_changes")
        .insert_one(doc! {
            "namespace": "ferrum",
            "sequence": [1_i64, "corrupt"],
            "resource_type": "proxy",
            "resource_id": "x-array",
            "operation": "upsert",
        })
        .await
        .expect("insert a mixed-array change row");

    assert_eq!(
        store
            .latest_change_sequence("ferrum")
            .await
            .expect("a non-numeric row must not fail the watermark"),
        written
    );
    // The other newest-row readers skip it too: the admin list revision and
    // the CP's All-scope watermark (whose `$first` grouping picks the
    // non-numeric row and must fall back to the numeric read).
    assert_eq!(
        store
            .config_collection_revision("ferrum", &["proxy"])
            .await
            .expect("a non-numeric row must not fail the list revision"),
        written
    );
    assert_eq!(
        store
            .latest_global_change_sequence()
            .await
            .expect("a non-numeric row must not fail the All-scope watermark"),
        written
    );

    // A later write still advances the watermark past the corrupt row.
    let proxy: Proxy =
        serde_json::from_value(expected_ids_proxy("watermark-2", &[])).expect("proxy fixture");
    store
        .create_proxy(&proxy)
        .await
        .expect("create second proxy");
    let advanced = store
        .latest_change_sequence("ferrum")
        .await
        .expect("watermark after a later write");
    assert!(advanced > written, "{advanced} > {written}");

    // An out-of-contract *numeric* sequence still fails closed.
    observer
        .collection::<Document>("config_changes")
        .insert_one(doc! {
            "namespace": "ferrum",
            "sequence": f64::MAX,
            "resource_type": "proxy",
            "resource_id": "z",
            "operation": "upsert",
        })
        .await
        .expect("insert a beyond-2^53 double change row");
    store
        .latest_change_sequence("ferrum")
        .await
        .expect_err("a numeric sequence beyond 2^53 must still fail the watermark closed");
    store.latest_global_change_sequence().await.expect_err(
        "the All-scope watermark must not fall back past a numeric out-of-contract row",
    );

    observer.drop().await.expect("drop per-run database");
}

/// Record every operation of one per-run database, so a test can assert how
/// the server executed the store's own query instead of a copy of it.
async fn start_profiling(database: &MongoDatabase) {
    for command in [doc! { "profile": 0 }, doc! { "drop": "system.profile" }] {
        // Dropping a profile collection that does not exist yet is an error.
        let _ = database.run_command(command).await;
    }
    database
        .run_command(doc! { "profile": 2 })
        .await
        .expect("enable the profiler");
}

/// Stop profiling and return the recorded operations on `collection`.
async fn stop_profiling(database: &MongoDatabase, collection: &str) -> Vec<Document> {
    database
        .run_command(doc! { "profile": 0 })
        .await
        .expect("disable the profiler");
    let mut cursor = database
        .collection::<Document>("system.profile")
        .find(doc! { "ns": format!("{}.{collection}", database.name()) })
        .sort(doc! { "ts": 1 })
        .await
        .expect("read the profiler");
    let mut entries = Vec::new();
    while cursor.advance().await.expect("advance the profiler cursor") {
        entries.push(cursor.deserialize_current().expect("profiler entry"));
    }
    entries
}

fn profiled_count(entry: &Document, field: &str) -> i64 {
    match entry.get(field) {
        Some(Bson::Int32(value)) => i64::from(*value),
        Some(Bson::Int64(value)) => *value,
        other => panic!("profiler `{field}` is not an integer: {other:?} in {entry}"),
    }
}

/// A stored document that cannot be decoded stops the rollback snapshot of a
/// restore. The error carries what the restore answer names as fields.
#[tokio::test]
#[ignore = "requires a live MongoDB server"]
async fn test_mongodb_restore_snapshot_error_names_the_undecodable_document() {
    use ferrum_edge::_test_support::restore_data_integrity_body_for_test;
    use ferrum_edge::config::db_backend::{DatabaseBackend, SnapshotDataIntegrityError};

    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        return;
    }
    let (store, observer) = expected_ids_mongo_store(&url, None).await;
    // `_id` is `<namespace>:<id>` in these four collections. The error names the
    // bare id, as the Admin API does.
    let undecodable = |doc_id: Bson, field: &str| {
        doc! { "_id": doc_id, "id": "broken", "namespace": "ferrum", field: 7 }
    };
    let composite = || Bson::from("ferrum:broken");
    for (collection, document, resource_type, resource_id) in [
        (
            "proxies",
            undecodable(composite(), "hosts"),
            "proxy",
            Some("broken"),
        ),
        (
            "consumers",
            undecodable(composite(), "username"),
            "consumer",
            Some("broken"),
        ),
        (
            "plugin_configs",
            undecodable(composite(), "plugin_name"),
            "plugin_config",
            Some("broken"),
        ),
        (
            "upstreams",
            undecodable(composite(), "targets"),
            "upstream",
            Some("broken"),
        ),
        // An `_id` that is not built from this namespace is reported whole.
        (
            "proxies",
            undecodable(Bson::from("other:broken"), "hosts"),
            "proxy",
            Some("other:broken"),
        ),
        (
            "proxies",
            undecodable(Bson::from("broken"), "hosts"),
            "proxy",
            Some("broken"),
        ),
        // A document whose `_id` is not text has no id to report.
        (
            "proxies",
            undecodable(Bson::Int32(7), "hosts"),
            "proxy",
            None,
        ),
        // The `_id` of a trust bundle is its namespace; its id is a field.
        (
            "gateway_trust_bundles",
            doc! { "_id": "ferrum", "id": "roots", "namespace": "ferrum" },
            "gateway_trust_bundle",
            Some("roots"),
        ),
        (
            "api_specs",
            doc! { "_id": "ferrum:broken", "id": "broken", "namespace": "ferrum" },
            "api_spec",
            Some("broken"),
        ),
    ] {
        let documents = observer.collection::<Document>(collection);
        documents
            .insert_one(document)
            .await
            .expect("insert an undecodable document");
        // A rollback snapshot reads the API specs separately.
        let error = if collection == "api_specs" {
            store.list_api_specs_with_content("ferrum").await.err()
        } else {
            store.load_namespace_snapshot("ferrum").await.err()
        }
        .expect("an undecodable document must stop the snapshot");
        let body = restore_data_integrity_body_for_test(
            error
                .downcast_ref::<SnapshotDataIntegrityError>()
                .expect("a data-integrity error"),
        );
        let (text, detail) = match resource_id {
            Some(id) => (
                format!("data-integrity failure decoding {resource_type} resource {id:?}"),
                json!({"resource_type": resource_type, "resource_id": id}),
            ),
            None => (
                format!(
                    "data-integrity failure decoding {resource_type} resource (id unavailable)"
                ),
                json!({"resource_type": resource_type}),
            ),
        };
        assert_eq!(body["restore_errors"], json!([text]));
        assert_eq!(body["restore_error_details"], json!([detail]));
        documents
            .delete_many(doc! {})
            .await
            .expect("remove the undecodable document");
    }

    observer.drop().await.expect("drop per-run database");
}

/// The admin list revision seeks the newest change of each resource type. It
/// must not walk back over the changes of other types.
#[tokio::test]
#[ignore = "requires a live MongoDB server"]
async fn test_mongodb_collection_revision_seeks_each_resource_type() {
    use ferrum_edge::config::db_backend::DatabaseBackend;

    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        return;
    }
    let (store, observer) = expected_ids_mongo_store(&url, None).await;
    // The changes of both wanted types are the oldest of the namespace.
    let changes: Vec<Document> = (1..=2_000_i64)
        .map(|sequence| {
            let resource_type = match sequence {
                1 => "proxy",
                2 => "plugin_config",
                _ => "consumer",
            };
            doc! {
                "namespace": "ferrum",
                "sequence": sequence,
                "resource_type": resource_type,
                "resource_id": format!("r{sequence}"),
                "operation": "upsert",
            }
        })
        .collect();
    observer
        .collection::<Document>("config_changes")
        .insert_many(&changes)
        .await
        .expect("seed change records");

    for (types, expected) in [
        (&["proxy"][..], 1),
        (&["plugin_config"][..], 2),
        (&["proxy", "plugin_config"][..], 2),
        (&["consumer", "proxy"][..], 2_000),
        // No change of the type is retained: the oldest retained change.
        (&["upstream"][..], 1),
    ] {
        start_profiling(&observer).await;
        let revision = store
            .config_collection_revision("ferrum", types)
            .await
            .expect("collection revision");
        let operations = stop_profiling(&observer, "config_changes").await;
        assert_eq!(revision, expected, "{types:?}");
        assert!(!operations.is_empty(), "{types:?}: no profiled read");
        for operation in &operations {
            let keys = profiled_count(operation, "keysExamined");
            assert!(
                keys < 100,
                "{types:?}: examined {keys} index keys: {operation}"
            );
            // A collection scan examines no keys but every document.
            let documents = profiled_count(operation, "docsExamined");
            assert!(
                documents < 100,
                "{types:?}: examined {documents} documents: {operation}"
            );
            let plan = operation.get_str("planSummary").expect("planSummary");
            assert!(plan.contains("IXSCAN"), "{types:?}: {plan}");
        }
        // Types whose newest change is old need the index on the type.
        if expected <= 2 {
            let plan = operations[0].get_str("planSummary").expect("planSummary");
            assert!(plan.contains("resource_type: 1"), "{types:?}: {plan}");
        }
    }

    observer.drop().await.expect("drop per-run database");
}

async fn assert_uniqueness_checks_use_partial_indexes(url: &str, replica_set: Option<&str>) {
    use ferrum_edge::config::db_backend::{DatabaseBackend, UniqueValue};

    const DOCUMENTS: usize = 2_000;
    let (store, observer) = expected_ids_mongo_store(url, replica_set).await;
    let ids = || (0..DOCUMENTS).map(|n| (format!("r{n}"), format!("ferrum:r{n}")));
    let consumers: Vec<Document> = ids()
        .map(|(id, doc_id)| {
            doc! {
                "_id": doc_id,
                "id": &id,
                "namespace": "ferrum",
                "username": &id,
                "credentials": {
                    // The second key pins equality on any element of the array.
                    "keyauth": [{ "key": format!("old-{id}") }, { "key": format!("key-{id}") }],
                    "mtls_auth": [{ "identity": format!("cn-{id}") }],
                },
            }
        })
        .collect();
    let named: Vec<Document> = ids()
        .map(|(id, doc_id)| {
            doc! {
                "_id": doc_id,
                "id": &id,
                "namespace": "ferrum",
                "name": format!("name-{id}"),
            }
        })
        .collect();
    for (collection, documents) in [
        ("consumers", &consumers),
        ("proxies", &named),
        ("upstreams", &named),
    ] {
        observer
            .collection::<Document>(collection)
            .insert_many(documents)
            .await
            .expect("seed documents");
    }

    for (collection, field, taken) in [
        ("consumers", "credentials.keyauth.key", "key-r7"),
        ("consumers", "credentials.mtls_auth.identity", "cn-r7"),
        ("proxies", "name", "name-r7"),
        ("upstreams", "name", "name-r7"),
    ] {
        start_profiling(&observer).await;
        for (value, exclude, expected) in [
            ("free", None, true),
            (taken, None, false),
            (taken, Some("r7"), true),
            (taken, Some("r8"), false),
        ] {
            let unique = match (collection, field) {
                ("consumers", "credentials.keyauth.key") => {
                    store
                        .check_keyauth_key_unique("ferrum", value, exclude)
                        .await
                }
                ("consumers", _) => {
                    store
                        .check_mtls_identity_unique("ferrum", value, exclude)
                        .await
                }
                ("proxies", _) => {
                    store
                        .check_proxy_name_unique("ferrum", value, exclude)
                        .await
                }
                _ => {
                    store
                        .check_upstream_name_unique("ferrum", value, exclude)
                        .await
                }
            }
            .expect("uniqueness check");
            assert_eq!(
                unique, expected,
                "{collection}.{field} {value:?} excluding {exclude:?}"
            );
        }

        let entries = stop_profiling(&observer, collection).await;
        assert_eq!(entries.len(), 4, "one query per check: {entries:?}");
        for entry in &entries {
            let plan = entry.get_str("planSummary").expect("planSummary");
            assert!(
                plan.starts_with("IXSCAN") && plan.contains(field),
                "{collection}.{field} must use its partial index, got {plan}"
            );
            let examined = profiled_count(entry, "docsExamined");
            assert!(
                examined <= 1,
                "{collection}.{field} examined {examined} of {DOCUMENTS} documents"
            );
        }

        // `POST /batch` asks the same question for many values at once and
        // must stay on the same index.
        start_profiling(&observer).await;
        let kind = match (collection, field) {
            ("consumers", "credentials.keyauth.key") => UniqueValue::KeyauthKey,
            ("consumers", _) => UniqueValue::MtlsIdentity,
            ("proxies", _) => UniqueValue::ProxyName,
            _ => UniqueValue::UpstreamName,
        };
        let stored = store
            .any_value_stored("ferrum", kind, &["free".to_string(), taken.to_string()])
            .await
            .expect("bulk uniqueness read");
        assert!(stored, "{collection}.{field}");
        let entries = stop_profiling(&observer, collection).await;
        assert_eq!(entries.len(), 1, "one query for every value: {entries:?}");
        let plan = entries[0].get_str("planSummary").expect("planSummary");
        assert!(
            plan.starts_with("IXSCAN") && plan.contains(field),
            "{collection}.{field} bulk read must use its partial index, got {plan}"
        );
        assert!(profiled_count(&entries[0], "docsExamined") <= 1);
    }
    observer.drop().await.expect("drop per-run database");
}

/// The four admission uniqueness checks read their partial unique index on the
/// oldest supported server and on the current one. MongoDB ignores a partial
/// index unless the query repeats its `$type` filter, and then every create
/// examines every document in the namespace.
#[tokio::test]
#[ignore]
async fn test_mongodb_uniqueness_checks_use_partial_indexes() {
    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        assert_uniqueness_checks_use_partial_indexes(&url, None).await;
    }
    if let Some((url, replica_set)) = available_replica_set().await {
        assert_uniqueness_checks_use_partial_indexes(&url, Some(&replica_set)).await;
    }
}

/// The subset check of an upstream create reads only the proxies that name the
/// upstream, through the `upstream_id` index (issue #8490).
#[tokio::test]
#[ignore]
async fn test_mongodb_proxy_subset_references_read_only_matching_proxies() {
    use ferrum_edge::config::db_backend::DatabaseBackend;

    const OTHERS: usize = 2_000;
    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if !continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        return;
    }
    let (store, observer) = expected_ids_mongo_store(&url, None).await;
    // None of these documents is a complete proxy, so a read that decodes whole
    // proxies fails.
    let proxy = |namespace: &str, id: &str, upstream: &str| {
        doc! {
            "_id": mongo_doc_id(namespace, id),
            "id": id,
            "namespace": namespace,
            "upstream_id": upstream,
        }
    };
    let with_subset = |mut document: Document, subset: Bson| {
        document.insert("upstream_subset", subset);
        document
    };
    let mut documents: Vec<Document> = (0..OTHERS)
        .map(|n| {
            with_subset(
                proxy("ferrum", &format!("other-{n}"), &format!("up-{n}")),
                "canary".into(),
            )
        })
        .collect();
    documents.extend([
        with_subset(proxy("ferrum", "ref-b", "late"), "canary".into()),
        with_subset(proxy("ferrum", "ref-a", "late"), "stable".into()),
        with_subset(proxy("ferrum", "null-subset", "late"), Bson::Null),
        proxy("ferrum", "no-subset", "late"),
        with_subset(proxy("another", "foreign", "late"), "canary".into()),
    ]);
    observer
        .collection::<Document>("proxies")
        .insert_many(&documents)
        .await
        .expect("seed proxies");

    start_profiling(&observer).await;
    let references: Vec<(String, String)> = store
        .list_proxy_subset_references("ferrum", "late")
        .await
        .expect("subset references")
        .into_iter()
        .map(|reference| (reference.proxy_id, reference.subset))
        .collect();
    let expected = [("ref-a", "stable"), ("ref-b", "canary")]
        .map(|(id, subset)| (id.to_string(), subset.to_string()));
    assert_eq!(references, expected);

    let entries = stop_profiling(&observer, "proxies").await;
    assert_eq!(entries.len(), 1, "one query: {entries:?}");
    let plan = entries[0].get_str("planSummary").expect("planSummary");
    assert!(
        plan.starts_with("IXSCAN") && plan.contains("upstream_id"),
        "must use the upstream_id index, got {plan}"
    );
    let examined = profiled_count(&entries[0], "docsExamined");
    assert!(
        examined <= 5,
        "examined {examined} documents for 5 that name the upstream"
    );
    observer.drop().await.expect("drop per-run database");
}

/// The declared replica-set fixture as `(url, replica_set)`, or `None` (after
/// a SKIP line) when this run has none.
async fn available_replica_set() -> Option<(String, String)> {
    let Ok(replica_set) = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET") else {
        println!("SKIP: FERRUM_TEST_MONGO_REPLICA_SET not set — no replica set available");
        return None;
    };
    let url = std::env::var("FERRUM_TEST_MONGO_REPLICA_SET_URL")
        .or_else(|_| std::env::var("FERRUM_TEST_MONGO_URL"))
        .unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    continue_if_backend_available(
        "mongodb-replica-set",
        mongodb_is_available(&url).await,
        &format!(
            "declared but not available at {}",
            host_port_from_db_url(&url)
        ),
    )
    .then_some((url, replica_set))
}

/// Write `count` plugin configs named `p0000`, `p0001`, ... straight to the
/// database, each with `padding` bytes in its config, plus one `upsert` change
/// row per id. Ids listed in `missing` get only the change row. Returns the
/// change-log sequence to poll from.
async fn seed_changed_plugin_configs(
    store: &ferrum_edge::config::mongo_store::MongoStore,
    observer: &MongoDatabase,
    count: usize,
    padding: usize,
    missing: &[usize],
) -> u64 {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::types::PluginConfig;

    let template: PluginConfig = serde_json::from_value(expected_ids_plugin(
        "template",
        "global",
        "https://a.example",
    ))
    .expect("plugin fixture");
    store
        .create_plugin_config(&template)
        .await
        .expect("create template");
    let plugin_configs = observer.collection::<Document>("plugin_configs");
    let template = plugin_configs
        .find_one(doc! { "id": "template" })
        .await
        .expect("read template")
        .expect("template document");
    let cursor = store
        .latest_change_sequence("ferrum")
        .await
        .expect("change watermark");

    let padding = "x".repeat(padding);
    let mut documents = Vec::new();
    let mut changes = Vec::new();
    for n in 0..count {
        let id = format!("p{n:04}");
        // Descending, so the ascending result order cannot come from the
        // order of the change rows.
        let sequence = cursor as i64 + (count - n) as i64;
        changes.push(doc! {
            "sequence": sequence,
            "namespace": "ferrum",
            "resource_type": "plugin_config",
            "resource_id": &id,
            "operation": "upsert",
        });
        if missing.contains(&n) {
            continue;
        }
        let mut document = template.clone();
        document.insert("_id", format!("ferrum:{id}"));
        document.insert("id", &id);
        document
            .get_document_mut("config")
            .expect("plugin config object")
            .extend(doc! { "marker": &id, "padding": &padding });
        documents.push(document);
    }
    for chunk in documents.chunks(500) {
        plugin_configs
            .insert_many(chunk)
            .await
            .expect("seed plugin configs");
    }
    observer
        .collection::<Document>("config_changes")
        .insert_many(changes)
        .await
        .expect("seed change rows");
    cursor
}

/// Delete one seeded plugin config, edit it and insert it again. An update
/// could not change its `_id`, and MongoDB 4.4 refuses one that writes keys
/// starting with `$`.
async fn rewrite_plugin_config(
    observer: &MongoDatabase,
    doc_id: &str,
    edit: impl FnOnce(&mut Document),
) {
    let plugin_configs = observer.collection::<Document>("plugin_configs");
    let mut document = plugin_configs
        .find_one_and_delete(doc! { "_id": doc_id })
        .await
        .expect("take the plugin config")
        .expect("seeded plugin config");
    edit(&mut document);
    plugin_configs
        .insert_one(document)
        .await
        .expect("store the edited plugin config");
}

/// The delta holds every existing document once, in id order and with its own
/// content, and reports every id without a document as removed.
fn assert_plugin_config_delta(
    delta: &ferrum_edge::config::db_backend::IncrementalResult,
    count: usize,
    padding: usize,
    missing: &[usize],
) {
    let loaded: Vec<&str> = delta
        .added_or_modified_plugin_configs
        .iter()
        .map(|plugin| plugin.id.as_str())
        .collect();
    let expected: Vec<String> = (0..count)
        .filter(|n| !missing.contains(n))
        .map(|n| format!("p{n:04}"))
        .collect();
    assert_eq!(loaded, expected);
    for plugin in &delta.added_or_modified_plugin_configs {
        assert_eq!(plugin.config["marker"], json!(plugin.id));
        assert_eq!(
            plugin.config["padding"].as_str().map(str::len),
            Some(padding)
        );
    }
    let removed: BTreeSet<&str> = delta
        .removed_plugin_config_ids
        .iter()
        .map(|removed| removed.id.as_str())
        .collect();
    let absent: Vec<String> = missing.iter().map(|n| format!("p{n:04}")).collect();
    assert_eq!(removed, absent.iter().map(String::as_str).collect());
}

/// Every recorded read was a `find` in one transaction whose cursor the server
/// closed with its first reply: AWS DocumentDB rejects a `getMore` inside a
/// transaction (issue #7486).
fn assert_single_reply_finds(entries: &[Document]) {
    let mut transactions = BTreeSet::new();
    for entry in entries {
        assert_eq!(entry.get_str("op").ok(), Some("query"), "{entry}");
        assert!(
            entry.get("cursorid").is_none(),
            "a point-load left a cursor open"
        );
        let command = entry.get_document("command").expect("profiled command");
        assert_eq!(command.get_bool("autocommit").ok(), Some(false));
        // Only the first command of a transaction may carry these.
        assert!(!command.contains_key("startTransaction"));
        assert!(!command.contains_key("readConcern"));
        transactions.insert(format!(
            "{:?} {:?}",
            command.get("lsid"),
            command.get("txnNumber")
        ));
    }
    assert_eq!(transactions.len(), 1, "one transaction: {transactions:?}");
}

/// An incremental poll reads changed documents in chunks, not one query per
/// id, and still tells a deleted document from a loaded one.
#[tokio::test]
#[ignore]
async fn test_mongodb_incremental_load_batches_point_loads() {
    use ferrum_edge::config::db_backend::DatabaseBackend;

    let Some((url, replica_set)) = available_replica_set().await else {
        return;
    };
    let (store, observer) = expected_ids_mongo_store(&url, Some(&replica_set)).await;
    // The first and last id, and both sides of the first chunk boundary.
    let missing = [0, 250, 499, 500, 1_199];
    let cursor = seed_changed_plugin_configs(&store, &observer, 1_200, 0, &missing).await;

    start_profiling(&observer).await;
    let delta = store
        .load_incremental_config("ferrum", cursor)
        .await
        .expect("incremental load");
    let reads = stop_profiling(&observer, "plugin_configs").await;

    assert_plugin_config_delta(&delta, 1_200, 0, &missing);
    assert_single_reply_finds(&reads);
    // Three chunks of at most 500 ids, plus one lookup per missing id.
    assert_eq!(reads.len(), 3 + missing.len());
    observer.drop().await.expect("drop per-run database");
}

/// Changed documents that together exceed MongoDB's 16 MiB reply limit all
/// load, although their chunk is cut short and no `getMore` may follow.
#[tokio::test]
#[ignore]
async fn test_mongodb_incremental_load_exceeds_one_reply() {
    use ferrum_edge::config::db_backend::DatabaseBackend;

    let Some((url, replica_set)) = available_replica_set().await else {
        return;
    };
    let (store, observer) = expected_ids_mongo_store(&url, Some(&replica_set)).await;
    const PADDING: usize = 4 * 1024 * 1024;
    let missing = [2];
    let cursor = seed_changed_plugin_configs(&store, &observer, 8, PADDING, &missing).await;

    start_profiling(&observer).await;
    let delta = store
        .load_incremental_config("ferrum", cursor)
        .await
        .expect("incremental load");
    let reads = stop_profiling(&observer, "plugin_configs").await;

    assert_plugin_config_delta(&delta, 8, PADDING, &missing);
    assert_single_reply_finds(&reads);
    let batched = reads
        .iter()
        .map(|entry| profiled_count(entry, "nreturned"))
        .max()
        .expect("a recorded read");
    assert!(
        (2..7).contains(&batched),
        "the chunk must be cut short by the reply limit, got {batched} of 7 documents"
    );
    observer.drop().await.expect("drop per-run database");
}

/// Several change rows for one id fold to the last operation, and a poll that
/// changed a single resource reads it with one plain point lookup.
#[tokio::test]
#[ignore]
async fn test_mongodb_incremental_load_folds_repeated_changes() {
    use ferrum_edge::config::db_backend::DatabaseBackend;

    let Some((url, replica_set)) = available_replica_set().await else {
        return;
    };
    let (store, observer) = expected_ids_mongo_store(&url, Some(&replica_set)).await;
    let cursor = seed_changed_plugin_configs(&store, &observer, 2, 0, &[]).await;
    // `p0000` ends as an upsert and `p0001` as a delete.
    let later = [
        ("p0000", "delete"),
        ("p0000", "upsert"),
        ("p0001", "upsert"),
        ("p0001", "delete"),
    ];
    let rows = later.iter().zip(3_i64..).map(|((id, operation), offset)| {
        doc! {
            "sequence": cursor as i64 + offset,
            "namespace": "ferrum",
            "resource_type": "plugin_config",
            "resource_id": *id,
            "operation": *operation,
        }
    });
    observer
        .collection::<Document>("config_changes")
        .insert_many(rows)
        .await
        .expect("seed later change rows");

    start_profiling(&observer).await;
    let delta = store
        .load_incremental_config("ferrum", cursor)
        .await
        .expect("incremental load");
    let reads = stop_profiling(&observer, "plugin_configs").await;

    assert_plugin_config_delta(&delta, 2, 0, &[1]);
    assert_eq!(delta.sequence_cursor, cursor + 6);
    assert_single_reply_finds(&reads);
    assert_eq!(reads.len(), 1, "{reads:?}");
    let filter = reads[0]
        .get_document("command")
        .and_then(|command| command.get_document("filter"))
        .expect("find filter");
    assert_eq!(filter.get_str("_id").ok(), Some("ferrum:p0000"));
    observer.drop().await.expect("drop per-run database");
}

/// String equality also matches a BSON Symbol, so a hand-written document can
/// answer a point-load with an `_id` that is not a string. It must load, not
/// fail the whole poll.
#[tokio::test]
#[ignore]
async fn test_mongodb_incremental_load_accepts_symbol_ids() {
    use ferrum_edge::config::db_backend::DatabaseBackend;

    let Some((url, replica_set)) = available_replica_set().await else {
        return;
    };
    let (store, observer) = expected_ids_mongo_store(&url, Some(&replica_set)).await;
    let cursor = seed_changed_plugin_configs(&store, &observer, 3, 0, &[]).await;
    rewrite_plugin_config(&observer, "ferrum:p0001", |document| {
        document.insert("_id", Bson::Symbol("ferrum:p0001".to_string()));
    })
    .await;

    start_profiling(&observer).await;
    let delta = store
        .load_incremental_config("ferrum", cursor)
        .await
        .expect("incremental load");
    let reads = stop_profiling(&observer, "plugin_configs").await;

    assert_plugin_config_delta(&delta, 3, 0, &[]);
    assert_single_reply_finds(&reads);
    // One batch, plus the lookup of the id the batch could not key.
    assert_eq!(reads.len(), 2, "{reads:?}");
    observer.drop().await.expect("drop per-run database");
}

/// A stored document gives the same configuration through a batched poll, a
/// poll that reads it alone, and a full load. The driver turns Extended JSON
/// keys in a stored map into BSON values, so a read that kept the keys would
/// publish another configuration than the next full load.
#[tokio::test]
#[ignore]
async fn test_mongodb_incremental_load_decodes_like_a_full_load() {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::types::PluginConfig;

    let Some((url, replica_set)) = available_replica_set().await else {
        return;
    };
    let (store, observer) = expected_ids_mongo_store(&url, Some(&replica_set)).await;
    let cursor = seed_changed_plugin_configs(&store, &observer, 2, 0, &[]).await;
    // A full load builds enabled plugins, which would refuse these configs.
    observer
        .collection::<Document>("plugin_configs")
        .update_many(doc! {}, doc! { "$set": { "enabled": false } })
        .await
        .expect("disable the seeded plugin configs");
    rewrite_plugin_config(&observer, "ferrum:p0000", |document| {
        let config = document.get_document_mut("config").expect("plugin config");
        config.extend(doc! {
            "long": { "$numberLong": "7" },
            "double": { "$numberDouble": "1.5" },
            "oid": { "$oid": "507f1f77bcf86cd799439011" },
            "date": { "$date": "2026-01-02T03:04:05Z" },
            "nested": [[{ "$numberInt": "8" }], { "list": [1, "two", { "$numberLong": "9" }] }],
            "native": [Bson::Int64(10), Bson::DateTime(DateTime::from_millis(11)), Bson::Null],
        });
    })
    .await;

    // `p0000` has the later change row, so a poll that starts between the two
    // rows reads it alone.
    let batched = store
        .load_incremental_config("ferrum", cursor)
        .await
        .expect("batched load");
    let single = store
        .load_incremental_config("ferrum", cursor + 1)
        .await
        .expect("single load");
    assert_eq!(batched.added_or_modified_plugin_configs.len(), 2);
    assert_eq!(single.added_or_modified_plugin_configs.len(), 1);
    let full = store.load_full_config("ferrum").await.expect("full load");

    let p0000 = |plugins: &[PluginConfig]| {
        let plugin = plugins.iter().find(|plugin| plugin.id == "p0000");
        serde_json::to_value(plugin.expect("p0000 loaded")).expect("plugin config as JSON")
    };
    let full = p0000(&full.plugin_configs);
    assert_eq!(full["config"]["long"], json!(7));
    assert_eq!(full["config"]["nested"][1]["list"], json!([1, "two", 9]));
    assert_eq!(p0000(&single.added_or_modified_plugin_configs), full);
    assert_eq!(p0000(&batched.added_or_modified_plugin_configs), full);
    observer.drop().await.expect("drop per-run database");
}

/// `VmRSS` (resident memory) or `VmHWM` (its peak) of this process, in bytes.
#[cfg(target_os = "linux")]
fn own_memory_bytes(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("process status");
    let kib = status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok())
        .expect("memory field");
    kib * 1024
}

/// A large document loads in a batch without a copy of it per nesting level.
/// 40 levels are possible: `openapi_validator` configs may be 14 MiB and 64
/// levels deep.
#[tokio::test]
#[ignore]
async fn test_mongodb_incremental_load_decodes_nested_documents_in_place() {
    use ferrum_edge::config::db_backend::DatabaseBackend;

    const LEVELS: usize = 40;
    const LEAF: usize = 8 * 1024 * 1024;
    let Some((url, replica_set)) = available_replica_set().await else {
        return;
    };
    let (store, observer) = expected_ids_mongo_store(&url, Some(&replica_set)).await;
    let cursor = seed_changed_plugin_configs(&store, &observer, 2, 0, &[]).await;
    rewrite_plugin_config(&observer, "ferrum:p0000", |document| {
        let mut nested = Bson::String("x".repeat(LEAF));
        for _ in 0..LEVELS {
            nested = Bson::Document(doc! { "level": nested });
        }
        let config = document.get_document_mut("config").expect("plugin config");
        config.insert("nested", nested);
    })
    .await;

    start_profiling(&observer).await;
    // `5` resets the peak to the current resident size.
    #[cfg(target_os = "linux")]
    let before = {
        std::fs::write("/proc/self/clear_refs", "5").expect("reset the memory peak");
        own_memory_bytes("VmRSS")
    };
    let delta = store
        .load_incremental_config("ferrum", cursor)
        .await
        .expect("incremental load");
    #[cfg(target_os = "linux")]
    {
        let growth = own_memory_bytes("VmHWM").saturating_sub(before) / (1024 * 1024);
        println!("peak memory growth: {growth} MiB");
        // Only nextest, which CI uses, gives each test its own process. In a
        // shared one, the growth can come from another test.
        assert!(
            growth < 128 || std::env::var_os("NEXTEST").is_none(),
            "loading one 8 MiB document needed {growth} MiB more memory"
        );
    }
    let reads = stop_profiling(&observer, "plugin_configs").await;

    assert_single_reply_finds(&reads);
    assert_eq!(reads.len(), 1, "both documents load in one batch");
    assert_eq!(delta.added_or_modified_plugin_configs.len(), 2);
    let plugin = &delta.added_or_modified_plugin_configs[0];
    assert_eq!(plugin.id, "p0000");
    let mut value = &plugin.config["nested"];
    for _ in 0..LEVELS {
        value = &value["level"];
    }
    assert_eq!(value.as_str().map(str::len), Some(LEAF));
    observer.drop().await.expect("drop per-run database");
}

/// A control plane that serves several namespaces must run a full reload when
/// the server refuses one namespace's batched read, because every later poll
/// would be refused too. An aborted transaction is not a refusal: only that
/// namespace waits for the next poll.
#[tokio::test]
#[ignore]
#[serial_test::serial(mongo_fail_command)]
async fn test_mongodb_refused_batched_read_forces_a_control_plane_full_reload() {
    use ferrum_edge::config::db_backend::is_incremental_batch_read_rejected;
    use ferrum_edge::modes::control_plane::load_incremental_config_multi_for_test;

    let Some((url, replica_set)) = available_replica_set().await else {
        return;
    };
    let (store, observer) = expected_ids_mongo_store(&url, Some(&replica_set)).await;
    let cursor = seed_changed_plugin_configs(&store, &observer, 2, 0, &[]).await;
    let namespaces = ["quiet".to_string(), "ferrum".to_string()];
    let cursors = HashMap::from(namespaces.clone().map(|namespace| (namespace, cursor)));

    let admin = observer.client().database("admin");
    let mut polls = Vec::new();
    for mut failure in [
        doc! { "errorCode": 2 },
        doc! { "errorCode": 251, "errorLabels": ["TransientTransactionError"] },
    ] {
        failure.extend(doc! {
            "failCommands": ["find"],
            "namespace": format!("{}.plugin_configs", observer.name()),
        });
        admin
            .run_command(doc! {
                "configureFailPoint": "failCommand",
                "mode": "alwaysOn",
                "data": failure,
            })
            .await
            .expect("fail reads of plugin_configs");
        polls.push(load_incremental_config_multi_for_test(&store, &namespaces, &cursors, 1).await);
    }
    // The fail point is server-wide, so switch it off before any assertion.
    admin
        .run_command(doc! { "configureFailPoint": "failCommand", "mode": "off" })
        .await
        .expect("disable the fail point");

    let aborted = polls.pop().expect("second poll");
    let refused = polls.pop().expect("first poll");
    match refused {
        Err(error) => assert!(is_incremental_batch_read_rejected(&error), "{error:#}"),
        Ok(_) => panic!("a refused batched read must fail the whole poll"),
    }
    let aborted = aborted.unwrap_or_else(|error| panic!("one namespace loaded: {error:#}"));
    let failed: Vec<&str> = aborted
        .load_failures
        .iter()
        .map(|(namespace, _)| namespace.as_str())
        .collect();
    assert_eq!(failed, ["ferrum"]);
    assert_eq!(
        aborted.next_sequences,
        HashMap::from([("quiet".to_string(), cursor)])
    );
    observer.drop().await.expect("drop per-run database");
}

/// Two creates race for one API key. The uniqueness check runs before the
/// write, so the loser may get past it; the unique index then refuses it, and
/// either way the loser must see `409`.
async fn assert_concurrent_creates_share_no_api_key(harness: &MongoTestHarness) {
    const ROUNDS: usize = 20;
    let client = reqwest::Client::new();
    let auth_header = format!("Bearer {}", harness.generate_token().expect("token"));
    let run = Uuid::new_v4().simple().to_string();
    for round in 0..ROUNDS {
        let key = format!("shared-key-{run}-{round}");
        let ids = ["a", "b"].map(|side| format!("race-{run}-{round}-{side}"));
        let bodies = ids.each_ref().map(|id| {
            json!({
                "id": id,
                "username": id,
                "credentials": { "keyauth": [{ "key": key }] },
            })
        });
        let create = |body| {
            admin_call(
                &client,
                harness,
                &auth_header,
                reqwest::Method::POST,
                "/consumers",
                Some(body),
            )
        };
        let (first, second) = tokio::join!(create(&bodies[0]), create(&bodies[1]));
        let mut statuses = [first.0, second.0];
        statuses.sort_unstable();
        assert_eq!(
            statuses,
            [201, 409],
            "round {round}: {first:?} / {second:?}"
        );
        let winner = &ids[usize::from(second.0 == 201)];
        for id in &ids {
            let (status, body) = admin_call(
                &client,
                harness,
                &auth_header,
                reqwest::Method::GET,
                &format!("/consumers/{id}"),
                None,
            )
            .await;
            let expected = if id == winner { 200 } else { 404 };
            assert_eq!(status, expected, "round {round}: {id}: {body}");
        }
        let (status, body) = admin_call(
            &client,
            harness,
            &auth_header,
            reqwest::Method::DELETE,
            &format!("/consumers/{winner}"),
            None,
        )
        .await;
        assert_eq!(status, 204, "cleanup {winner}: {body}");
    }
}

/// Runs the race above in a database of its own: a restore of the shared one
/// clears it for a moment, and a winner read then would be missing.
async fn race_creates_for_one_api_key(url: &str, replica_set: Option<&str>) {
    let database = format!("ferrum_key_race_{}", Uuid::new_v4().simple());
    let mut harness = MongoTestHarness::new().await.expect("Create harness");
    harness
        .start_gateway_on_database(url, replica_set, &database)
        .await
        .expect("Start gateway");
    assert_concurrent_creates_share_no_api_key(&harness).await;
    drop(harness);
    if let Ok(client) = MongoClient::with_uri_str(url).await {
        let _ = client.database(&database).drop().await;
    }
}

#[tokio::test]
#[ignore]
async fn test_mongodb_concurrent_creates_with_one_api_key_yield_one_conflict() {
    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        race_creates_for_one_api_key(&url, None).await;
    }
    if let Some((url, replica_set)) = available_replica_set().await {
        race_creates_for_one_api_key(&url, Some(&replica_set)).await;
    }
}

async fn assert_port_scoped_routes_use_partial_index(url: &str, replica_set: Option<&str>) {
    use ferrum_edge::config::db_backend::DatabaseBackend;
    use ferrum_edge::config::types::Proxy;

    const PROXIES: usize = 2_000;
    const PORTS: usize = 100;
    let (store, observer) = expected_ids_mongo_store(url, replica_set).await;
    let proxy = |id: &str, host: &str, port: u16| -> Proxy {
        let mut value = expected_ids_proxy(id, &[]);
        value.as_object_mut().expect("object").remove("listen_path");
        value["hosts"] = json!([host]);
        value["listen_port"] = json!(port);
        serde_json::from_value(value).expect("proxy fixture")
    };
    store
        .create_proxy(&proxy("template", "template.example", 30_000))
        .await
        .expect("create template");
    let proxies = observer.collection::<Document>("proxies");
    let template = proxies
        .find_one(doc! { "id": "template" })
        .await
        .expect("read template")
        .expect("template document");
    // Host-only routes and routes with a path, spread over the same ports.
    let documents = (0..2 * PROXIES).map(|n| {
        let mut document = template.clone();
        document.insert("_id", format!("ferrum:r{n}"));
        document.insert("id", format!("r{n}"));
        document.insert("name", format!("name-{n}"));
        document.insert("listen_port", 20_000 + (n % PORTS) as i32);
        if n < PROXIES {
            document.insert("hosts", vec![format!("h{n}.example")]);
        } else {
            document.insert("listen_path", format!("/r{n}"));
        }
        document
    });
    proxies
        .insert_many(documents)
        .await
        .expect("seed proxy documents");

    start_profiling(&observer).await;
    // The host-only checks run first, so a plan cached for them could leak
    // into the checks for routes with a path.
    for (port, path, host, expected) in [
        (Some(20_007), None, "free.example", true),
        (Some(20_007), None, "h7.example", false),
        // Another port is another bucket; a wildcard overlaps an exact host.
        (Some(20_008), None, "h7.example", true),
        (Some(20_007), None, "*.example", false),
        (None, None, "h7.example", true),
        (Some(20_007), Some("/free"), "h7.example", true),
        (Some(20_007), Some("/r2007"), "template.example", false),
        (Some(20_008), Some("/r2007"), "template.example", true),
    ] {
        let unique = store
            .check_listen_path_unique("ferrum", port, path, &[host.to_string()], None)
            .await
            .expect("route check");
        assert_eq!(unique, expected, "{port:?} {path:?} {host}");
    }
    // The write repeats the check: in its transaction on a replica set, and as
    // a reconciliation after the insert on a standalone server.
    store
        .create_proxy(&proxy("written", "written.example", 20_007))
        .await
        .expect("create a host-only proxy");

    let mut host_only = 0;
    let mut with_path = 0;
    for entry in stop_profiling(&observer, "proxies").await {
        let Ok(filter) = entry
            .get_document("command")
            .and_then(|command| command.get_document("filter"))
        else {
            continue;
        };
        let (Some(port), Some(path)) = (filter.get("listen_port"), filter.get("listen_path"))
        else {
            continue;
        };
        let plan = entry.get_str("planSummary").expect("planSummary");
        let examined = profiled_count(&entry, "docsExamined");
        if *path != Bson::Null {
            with_path += 1;
            assert!(
                plan.contains("listen_path") && examined <= 1,
                "a route with a path must stay on the listen_path index: {plan}, {examined} documents"
            );
        } else if *port != Bson::Null {
            host_only += 1;
            assert!(
                plan.contains("listen_port"),
                "a port-scoped host-only route must use the listen_port index, got {plan}"
            );
            // Both kinds of route on one port, plus the proxy just written.
            let on_port = (2 * PROXIES / PORTS) as i64 + 1;
            assert!(examined <= on_port, "examined {examined} documents");
        }
    }
    assert_eq!((host_only, with_path), (5, 3), "every route check profiled");

    // The bulk read of `POST /batch` finds the same buckets, with one query
    // for all host-only ports.
    let path_key = (Some(20_007), Some("/r2007".to_string()));
    let keys = [
        (Some(20_007), Some("/free".to_string())),
        path_key.clone(),
        (None, None),
        (Some(20_099), None),
        (Some(20_098), None),
        (Some(40_000), None),
    ];
    start_profiling(&observer).await;
    let stored = store
        .stored_route_keys("ferrum", &keys)
        .await
        .expect("bulk route read");
    let expected = [path_key, (Some(20_099), None), (Some(20_098), None)];
    assert_eq!(
        stored,
        expected
            .into_iter()
            .collect::<std::collections::HashSet<_>>()
    );
    let entries = stop_profiling(&observer, "proxies").await;
    let finds = entries
        .iter()
        .filter(|entry| {
            entry
                .get_document("command")
                .is_ok_and(|command| command.contains_key("find"))
        })
        .count();
    assert_eq!(finds, 3, "path, port-agnostic and port reads: {entries:?}");

    // MongoDB matches a decimal port to an integer one. The bulk read must not
    // drop such a document: it fails, and the caller runs the point checks.
    proxies
        .update_one(
            doc! { "id": "r99" },
            doc! { "$set": { "listen_port": Bson::Decimal128("20099".parse().expect("decimal")) } },
        )
        .await
        .expect("store a decimal port");
    store
        .stored_route_keys("ferrum", &keys)
        .await
        .expect_err("a port that is not an exact integer");
    assert!(
        !store
            .check_listen_path_unique(
                "ferrum",
                Some(20_099),
                None,
                &["h99.example".to_string()],
                None,
            )
            .await
            .expect("point route check")
    );
    observer.drop().await.expect("drop per-run database");
}

/// A host-only route on one port reads the proxies on that port, not every
/// host-only proxy in the namespace, at all three route checks. A route with a
/// path keeps its own index even after the host-only plans are cached.
#[tokio::test]
#[ignore]
async fn test_mongodb_port_scoped_route_checks_use_partial_index() {
    let url =
        std::env::var("FERRUM_TEST_MONGO_URL").unwrap_or_else(|_| DEFAULT_MONGO_URL.to_string());
    if continue_if_backend_available(
        "mongodb",
        mongodb_is_available(&url).await,
        &format!("not available at {}", host_port_from_db_url(&url)),
    ) {
        assert_port_scoped_routes_use_partial_index(&url, None).await;
    }
    if let Some((url, replica_set)) = available_replica_set().await {
        assert_port_scoped_routes_use_partial_index(&url, Some(&replica_set)).await;
    }
}
