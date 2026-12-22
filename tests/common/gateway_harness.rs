//! Shared functional-test harness for spawning the `ferrum-edge` binary.
//!
//! The old per-test `TestHarness` / `AdminTestHarness` / `LoadTestHarness`
//! structs all implemented the same skeleton: 3-attempt retry → allocated
//! ports → spawn binary → `wait_for_health` → `Drop`
//! cleanup. See CLAUDE.md "Functional test port allocation — MUST use retry
//! pattern" for the required behaviour.
//!
//! This module centralises that skeleton in [`TestGateway`] + [`TestGatewayBuilder`]
//! so each new test reaches for a builder instead of copy-pasting ~120 LOC.
//!
//! # Invariants preserved from CLAUDE.md
//!
//! - **3-attempt retry** with fresh ports + fresh temp dir each attempt,
//!   killing any surviving child before retrying. File-mode startup does
//!   not start backend capability refresh until the exclusive proxy bind
//!   has succeeded (issue #4080), so an abandoned EADDRINUSE child cannot
//!   consume a caller-owned scripted backend before the retry.
//!   Callers that pin `FERRUM_PROXY_HTTP_PORT` / `FERRUM_ADMIN_HTTP_PORT` via
//!   [`.env`](TestGatewayBuilder::env) keep that fixed value across attempts,
//!   so a bind-drop-rebind reservation outside the harness defeats the retry.
//!   Prefer letting the harness allocate and reading [`TestGateway::proxy_port`]
//!   after a successful spawn unless a coordinated fixed port is required.
//!   When other listener ports are pinned (e.g. `FERRUM_PROXY_HTTPS_PORT` for
//!   H3), the harness excludes them from its automatic admin/proxy allocations
//!   within each attempt so plaintext and TLS listeners cannot collide.
//! - **File-backed stdout/stderr** on every attempt, with null stdin. Failed
//!   attempts include redacted output tails and listener ports. Successful
//!   log assertions still opt in through [`TestGatewayBuilder::capture_output`].
//!   No unread pipe can block a child that logs more than a pipe buffer.
//! - **Backend/echo listeners held** — this struct only owns the gateway's
//!   own listen ports. Echo servers in `echo_servers.rs` keep their listener.
//! - **`Drop` cleans up the child** so a panic in a test cannot leave a zombie
//!   process holding the admin or proxy port.
//! - **Admin JWT** is HS256 with ≥32-char secret (CLAUDE.md `FERRUM_ADMIN_JWT_SECRET`).
//!
//! # Process identity (issue #3428)
//!
//! [`ephemeral_port`] leases a port across test processes and releases the socket
//! for the child's own bind. Despite the historical helper name, handoff ports
//! exclude the host's ephemeral source range (issue #5579). Unrelated OS
//! processes explicitly binding a listener can still claim the port.
//! Readiness alone cannot tell the two apart: a bare TCP accept
//! proves only that *some* listener answers, and an unauthenticated `/health`
//! is served identically by every gateway on the box.
//!
//! Every spawn attempt therefore mints a [`SpawnedGatewayIdentity`] — a fresh
//! admin JWT secret/issuer plus a fresh `FERRUM_METRICS_BEARER_TOKEN` — and
//! startup only succeeds once **this child** is still alive and:
//!
//! 1. the admin port answers `/health` as `ready: true` (readiness), and
//! 2. `GET /proxies` accepts a JWT minted from this attempt's secret/issuer
//!    (ownership).
//!
//! Authenticated `/health` detail is **not** ownership by itself.
//! `observability_detail_allowed` in `src/admin/mod.rs` also grants the full
//! body to `FERRUM_METRICS_ALLOWED_CIDRS` (parallel functional tests do this for
//! `127.0.0.1/32,::1`). A foreign gateway that won the admin port can therefore
//! look ready even when the metrics bearer is wrong. `GET /proxies` is
//! JWT-only and cannot be satisfied by that CIDR grant.
//!
//! - `ready` flips only after `wait_for_start_signals` observed *every*
//!   listener bind — including the proxy HTTP listener — so a live, JWT-owned,
//!   ready child is proof that the child, not a squatter, owns the proxy port.
//!   The child holds that socket for its whole lifetime, so the proof stays
//!   valid while it runs.
//! - That ownership claim requires an **exclusive** proxy bind. Production
//!   binds one exclusive listen socket and duplicates it for
//!   `FERRUM_ACCEPT_THREADS` accept workers — it never sets `SO_REUSEPORT` —
//!   so a second process cannot join the same TCP proxy port. The harness
//!   still pins `FERRUM_ACCEPT_THREADS=1` unless the caller overrides it, so a
//!   colliding bind is a single-socket `EADDRINUSE` and the spawn retry picks
//!   a fresh port.
//!
//! Both waits poll `Child::try_wait` before probes, after a successful health
//! response, while waiting on the JWT endpoint, and immediately before
//! returning success. A child that dies after a partial bind — or after a
//! foreign full-detail `/health` — fails fast instead of attaching to whatever
//! else answers on the released port.
//!
//! Callers that pin `FERRUM_ADMIN_JWT_SECRET` / `FERRUM_METRICS_BEARER_TOKEN`
//! (or open `FERRUM_METRICS_ALLOWED_CIDRS`) keep their explicit value; identity
//! is then only as unique as what they chose.
//!
//! # Log filter isolation (issue #5533)
//!
//! Production tracing prefers `RUST_LOG` (`EnvFilter::try_from_default_env()`)
//! over `FERRUM_LOG_LEVEL`. [`TestGatewayBuilder::log_level`] previously set
//! only the latter, so a developer shell with `RUST_LOG=warn` hid debug lines
//! that log-asserting tests require and produced false failures.
//!
//! Every spawn therefore pins the child's `RUST_LOG` to the effective
//! `FERRUM_LOG_LEVEL` unless the test already set `RUST_LOG` via
//! [`.env`](TestGatewayBuilder::env). Inherited parent-shell `RUST_LOG` is
//! never forwarded.
//!
//! To raise verbosity on tests that did **not** request a specific filter, set
//! [`HARNESS_GATEWAY_RUST_LOG_OPT_IN`] (`FERRUM_TEST_GATEWAY_RUST_LOG`) in the
//! parent. That harness-only opt-in is ignored when the test already chose
//! `.log_level()`, `.env("FERRUM_LOG_LEVEL", ...)`, or `.env("RUST_LOG", ...)`,
//! so log assertions stay deterministic. Bespoke spawners that do not go
//! through [`TestGateway`] should call [`pin_gateway_command_rust_log`].

use super::port_registry::TestSocket;

use ferrum_edge::time_compat::UtcTimestamp;
use jsonwebtoken::{EncodingKey, Header, encode};
use reqwest::Client;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

/// Database backend used by a [`TestGateway`] in `database`/`cp` mode.
#[derive(Clone, Debug)]
pub enum DbType {
    /// Embedded SQLite in the harness's temp dir.
    Sqlite,
    /// External Postgres server at the given URL.
    Postgres(String),
    /// External MySQL server at the given URL.
    MySql(String),
    /// External MongoDB server at the given URL.
    Mongo(String),
    /// Fully custom `(db_type, db_url)` — escape hatch for niche TLS or
    /// replica-set configurations.
    Custom { db_type: String, db_url: String },
}

impl DbType {
    /// `FERRUM_DB_TYPE` value.
    fn db_type_value(&self) -> &str {
        match self {
            DbType::Sqlite => "sqlite",
            DbType::Postgres(_) => "postgres",
            DbType::MySql(_) => "mysql",
            DbType::Mongo(_) => "mongodb",
            DbType::Custom { db_type, .. } => db_type,
        }
    }
}

/// The operating mode of the gateway under test.
///
/// Mirrors `FERRUM_MODE` variants from CLAUDE.md §Architecture.
#[derive(Clone, Debug)]
pub enum GatewayMode {
    /// `FERRUM_MODE=database`.
    Database(DbType),
    /// `FERRUM_MODE=file`. The YAML content is written to a temp file.
    File { config_yaml: String },
    /// `FERRUM_MODE=cp`. Read-write admin API + gRPC config distribution.
    ControlPlane {
        db: DbType,
        grpc_listen_addr: Option<String>,
    },
    /// `FERRUM_MODE=dp`. Read-only admin API + gRPC stream from CP.
    DataPlane { cp_grpc_urls: Vec<String> },
}

/// A running gateway subprocess, with helpers for admin/proxy URLs and auth.
///
/// Drop cleans up the process. Under coverage it first asks the gateway to exit
/// normally so profile data can flush, then falls back to a hard kill.
pub struct TestGateway {
    pub temp_dir: TempDir,
    child: Option<Child>,
    pub proxy_port: u16,
    pub admin_port: u16,
    pub proxy_base_url: String,
    pub admin_base_url: String,
    pub jwt_secret: String,
    pub jwt_issuer: String,
    /// Per-spawn `FERRUM_METRICS_BEARER_TOKEN`. Used for authenticated
    /// `/health` readiness probes, not as the sole ownership proof (see the
    /// module docs). Treat it as a secret: never interpolate it into an
    /// assertion message or a log line.
    pub observability_token: String,
    pub basic_auth_hmac_secret: String,
    /// `FERRUM_DB_URL` the gateway was launched with (for DB-mode harnesses).
    pub db_url: Option<String>,
    /// Path to the YAML/JSON config file (file mode only).
    pub config_path: Option<PathBuf>,
    stdout_path: Option<PathBuf>,
    stderr_path: Option<PathBuf>,
    startup_output: GatewayStartupOutput,
    /// Environment the child was actually launched with (post-override).
    /// Lets tests read back per-attempt values such as the ports allocated by
    /// [`TestGatewayBuilder::env_ephemeral_port`].
    launch_env: HashMap<String, String>,
}

impl TestGateway {
    /// Start a fluent builder. Sets sensible defaults: `FERRUM_MODE=database`
    /// with SQLite, `FERRUM_LOG_LEVEL=info` (and a matching `RUST_LOG` pin),
    /// 30s health timeout, 3 retry attempts, pool warmup disabled (tests are
    /// ephemeral).
    pub fn builder() -> TestGatewayBuilder {
        TestGatewayBuilder::default()
    }

    /// Full URL for a proxy-port path, e.g. `gw.proxy_url("/echo/hi")`.
    pub fn proxy_url(&self, path: &str) -> String {
        format!("{}{}", self.proxy_base_url, path)
    }

    /// Full URL for an admin-port path, e.g. `gw.admin_url("/proxies")`.
    pub fn admin_url(&self, path: &str) -> String {
        format!("{}{}", self.admin_base_url, path)
    }

    /// Mint a fresh admin JWT bearer token (1-hour TTL, fresh `jti`).
    pub fn admin_token(&self) -> String {
        let now = UtcTimestamp::now();
        let claims = json!({
            "iss": self.jwt_issuer,
            "sub": "test-admin",
            "role": "admin",
            "iat": now.unix_timestamp(),
            "nbf": now.unix_timestamp(),
            "exp": (now.checked_add(::time::SignedDuration::seconds(3600)).unwrap()).unix_timestamp(),
            "jti": Uuid::new_v4().to_string(),
        });
        let header = Header::new(jsonwebtoken::Algorithm::HS256);
        let key = EncodingKey::from_secret(self.jwt_secret.as_bytes()).unwrap();
        encode(&header, &claims, &key).expect("encode admin JWT")
    }

    /// `Authorization: Bearer <jwt>` header value.
    pub fn auth_header(&self) -> String {
        format!("Bearer {}", self.admin_token())
    }

    /// Poll the admin `/health` endpoint until **this child process** answers
    /// it as ready. Safe to call again after startup to confirm the gateway is
    /// still up (e.g. after a SIGHUP reload).
    ///
    /// This is the identity-anchored probe described in the module docs: it
    /// requires the authenticated detail tier for this instance's
    /// [`observability_token`](Self::observability_token) *and* `ready: true`.
    /// Spawn-time ownership still requires JWT `GET /proxies` on the same
    /// `Child`; `/health` detail can be granted by allowed source CIDRs.
    pub async fn wait_for_health(
        &self,
        timeout: Duration,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        probe_gateway_identity(self.admin_port, &self.observability_token, timeout).await
    }

    /// Poll the admin `/health` endpoint until it reports `"ready": true`.
    ///
    /// Every serving mode binds the admin HTTP listener *before* the rest of
    /// startup (admin HTTPS setup, the CP gRPC bind, `wait_for_start_signals`),
    /// so a bare TCP accept — or any check that tolerates a non-2xx `/health` —
    /// does not prove startup completed. `ready` is stored only after that
    /// barrier, which is also why it doubles as the proxy-listener bind proof
    /// (see the module docs).
    ///
    /// Identical to [`wait_for_health`](Self::wait_for_health); both re-check
    /// authenticated-detail readiness after the spawn-time JWT ownership
    /// barrier. Kept as a distinct name because callers use it to express
    /// "I depend on full startup", not just liveness.
    pub async fn wait_for_ready(
        &self,
        timeout: Duration,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        probe_gateway_identity(self.admin_port, &self.observability_token, timeout).await
    }

    /// Whether the gateway subprocess is still running. `false` once it has
    /// exited, or if the child was already shut down / taken by the caller.
    pub fn is_running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Poll the proxy port with a raw TCP connect until it accepts or the
    /// deadline expires. Tests that bypass `reqwest` (raw HTTP, hyper H2 prior
    /// knowledge, TCP/UDP listeners) should call this after `spawn` because the
    /// proxy listener is bound on a separate spawned task and there is a brief
    /// window where the admin port answers but the proxy port hasn't propagated
    /// through the kernel's accept queue yet on a loaded CI runner.
    ///
    /// A bare TCP accept proves only that *some* listener answers, so this
    /// first re-proves admin-port ownership (issue #3428). A live, identified
    /// child bound the proxy listener before it ever reported `ready` and never
    /// releases that socket, so the accept that follows is this child's.
    pub async fn wait_for_proxy_port(
        &self,
        timeout: Duration,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // One shared deadline: re-proving identity must not silently double the
        // caller's timeout budget.
        let deadline = Instant::now() + timeout;
        probe_gateway_identity(self.admin_port, &self.observability_token, timeout).await?;
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        wait_for_tcp_port_inner("proxy", self.proxy_port, Instant::now() + remaining, None).await
    }

    /// Explicit shutdown. Safe to call multiple times; subsequent calls are
    /// no-ops. Drop also cleans up the child if this was not called.
    pub fn shutdown(&mut self) {
        if let Some(mut child) = self.child.take() {
            shutdown_gateway_child(&mut child);
        }
    }

    /// OS PID of the running gateway process, if any. Use for `kill -HUP <pid>`
    /// in file-mode config-reload tests without relinquishing ownership
    /// (Drop still cleans up).
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    /// Write a YAML/JSON file into the harness's temp dir. Returns the
    /// absolute path. The file is cleaned up when the harness drops.
    /// The launched child's env var `key` parsed as a port, if set.
    ///
    /// This is how a test reads the effective value of a port the harness
    /// allocated per attempt via
    /// [`TestGatewayBuilder::env_ephemeral_port`] — the local variable a
    /// caller-side reservation would have captured does not exist there. A
    /// `host:port` value, such as the CP gRPC address, answers its port.
    pub fn env_port(&self, key: &str) -> Option<u16> {
        let value = self.launch_env.get(key)?;
        value.parse().ok().or_else(|| parse_listen_addr_port(value))
    }

    pub fn write_temp_file(&self, name: &str, contents: &str) -> Result<PathBuf, std::io::Error> {
        let p = self.temp_dir.path().join(name);
        std::fs::write(&p, contents)?;
        Ok(p)
    }

    /// Read the captured stdout/stderr files when [`TestGatewayBuilder::capture_output`]
    /// was enabled. Missing capture files return empty strings.
    pub fn read_captured_output(&self) -> Result<(String, String), std::io::Error> {
        let stdout = self
            .stdout_path
            .as_ref()
            .map(std::fs::read_to_string)
            .transpose()?
            .unwrap_or_default();
        let stderr = self
            .stderr_path
            .as_ref()
            .map(std::fs::read_to_string)
            .transpose()?
            .unwrap_or_default();
        Ok((stdout, stderr))
    }

    /// Read captured stderr + stdout in one string, keeping stderr first to
    /// match the previous logging-test behaviour.
    pub fn read_combined_captured_output(&self) -> Result<String, std::io::Error> {
        let (stdout, stderr) = self.read_captured_output()?;
        let mut combined = stderr;
        if !stdout.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&stdout);
        }
        Ok(combined)
    }

    /// Secret-scrubbed, size-bounded view of captured child output for failure
    /// diagnostics. Never includes the raw JWT secret, observability token, or
    /// basic-auth HMAC material held by this gateway.
    pub fn diagnostic_captured_output(&self) -> String {
        self.startup_output.diagnostics()
    }

    /// Poll [`read_combined_captured_output`](Self::read_combined_captured_output)
    /// until `predicate` matches, then return that snapshot. On timeout (or a
    /// persistent read error) the last result is returned so the caller can
    /// assert on it and print the output it actually saw.
    ///
    /// The gateway logs through an async `NonBlockingSink`, so a line the child
    /// has already emitted may not have reached the capture file yet — a
    /// readiness or exit barrier does not imply the log worker drained. Polling
    /// is strictly safer than a one-shot read: it can only turn a flush-race
    /// miss into a hit, never a hit into a miss. If the line is never emitted,
    /// the predicate stays false and the caller fails exactly as before.
    ///
    /// Requires [`TestGatewayBuilder::capture_output`]; without it both capture
    /// files are absent, the snapshot is always empty, and the predicate never
    /// matches.
    pub async fn wait_for_captured_output<F>(
        &self,
        predicate: F,
        timeout: Duration,
    ) -> Result<String, std::io::Error>
    where
        F: Fn(&str) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            let snapshot = self.read_combined_captured_output();
            let matched = snapshot
                .as_ref()
                .is_ok_and(|output| predicate(output.as_str()));
            if matched || Instant::now() >= deadline {
                return snapshot;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for TestGateway {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// An owned, panic-safe handle to a spawned gateway child.
///
/// A raw [`std::process::Child`] does **not** kill its process when dropped, so
/// any early exit between spawn and the explicit shutdown call — an assertion
/// panic, a `?`, an early `return` — leaves a live gateway reparented to init,
/// still owning its listen ports and contaminating every later run on those
/// fixed ports (issue #4991). Wrapping the child the instant it is spawned
/// makes teardown a property of scope instead of a property of reaching the
/// last line of a test.
///
/// Teardown goes through [`shutdown_gateway_child`], so the coverage build
/// still gets its SIGTERM grace period rather than an immediate `kill`.
pub struct GatewayChildGuard {
    child: Option<Child>,
    startup_output: Option<GatewayStartupOutput>,
    readiness_identity: Option<(u16, SpawnedGatewayIdentity)>,
}

impl GatewayChildGuard {
    /// Take ownership of a freshly spawned gateway.
    pub fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            startup_output: None,
            readiness_identity: None,
        }
    }

    /// Spawn with file-backed diagnostics. No unread pipe can block startup;
    /// the guard retains both files until the child has been shut down.
    pub fn spawn(command: &mut Command) -> std::io::Result<Self> {
        let startup_output = GatewayStartupOutput::capture(command)?;
        Ok(Self {
            child: Some(command.spawn()?),
            startup_output: Some(startup_output),
            readiness_identity: None,
        })
    }

    /// Spawn with an admin identity for readiness without touching stream ports.
    /// The caller supplies fresh credentials for this attempt, which are captured
    /// for redaction before spawning and retained until the child is reaped.
    pub fn spawn_with_identity(
        command: &mut Command,
        admin_port: u16,
        identity: SpawnedGatewayIdentity,
    ) -> std::io::Result<Self> {
        command.env("FERRUM_ADMIN_HTTP_PORT", admin_port.to_string());
        identity.apply_to_command(command);
        let mut guard = Self::spawn(command)?;
        guard.readiness_identity = Some((admin_port, identity));
        Ok(guard)
    }

    /// Prove this child's admin ownership and completed listener startup.
    pub async fn wait_for_owned_ready(&mut self, timeout: Duration) -> std::io::Result<()> {
        let (admin_port, identity) = self.readiness_identity.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDP readiness requires GatewayChildGuard::spawn_with_identity",
            )
        })?;
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| std::io::Error::other("gateway child was already reaped"))?;
        wait_for_owned_gateway_identity(child, *admin_port, identity, timeout)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))
    }

    pub fn startup_diagnostics(&self) -> String {
        match &self.startup_output {
            Some(output) => output.diagnostics(),
            None => "gateway output capture was not configured".to_string(),
        }
    }

    /// Raw captured stderr + stdout, stderr first. Empty when the guard was
    /// built with [`GatewayChildGuard::new`], which captures nothing.
    ///
    /// Unscrubbed, so it is for matching log lines only. Print
    /// [`startup_diagnostics`](Self::startup_diagnostics) instead.
    pub fn read_captured_output(&self) -> std::io::Result<String> {
        match &self.startup_output {
            Some(output) => output.read_combined(),
            None => Ok(String::new()),
        }
    }

    /// Borrow the child for readiness probes (`try_wait`) and log reads.
    pub fn child_mut(&mut self) -> &mut Child {
        self.child
            .as_mut()
            .expect("gateway child was already reaped by this guard")
    }

    /// The child's OS process id while it is still owned.
    pub fn id(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Whether the child has already exited on its own.
    pub fn has_exited(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(Some(_))),
            None => true,
        }
    }

    /// Shut the gateway down now. Idempotent: the guard's `Drop` becomes a
    /// no-op afterwards, so an explicit shutdown and an unwind cannot both
    /// reap the same child.
    pub fn shutdown(&mut self) {
        if let Some(mut child) = self.child.take() {
            shutdown_gateway_child(&mut child);
        }
    }
}

impl Drop for GatewayChildGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Files, listener env and redaction material for a single child. Only listener
/// addresses are printed; the command's arguments/config/environment are not.
struct GatewayStartupOutput {
    directory: TempDir,
    ports: Vec<(String, String)>,
    secrets: Vec<String>,
}

impl GatewayStartupOutput {
    fn capture(command: &mut Command) -> std::io::Result<Self> {
        let directory = TempDir::new()?;
        command
            .stdout(Stdio::from(File::create(directory.path().join("stdout"))?))
            .stderr(Stdio::from(File::create(directory.path().join("stderr"))?));
        let mut ports = Vec::new();
        let mut secrets = Vec::new();
        // Redact inherited secrets conservatively, even for env_clear commands.
        // Only report explicit listener overrides: Command cannot reveal
        // whether env_clear was called, so inherited ports may not be in use.
        let explicit: HashSet<_> = command.get_envs().map(|(key, _)| key.to_owned()).collect();
        let mut env: HashMap<_, _> = std::env::vars_os().collect();
        for (key, value) in command.get_envs() {
            if let Some(value) = value {
                env.insert(key.to_owned(), value.to_owned());
            } else {
                env.remove(key);
            }
        }
        for (key, value) in env {
            let report_port = explicit.contains(&key);
            let key = key.to_string_lossy();
            let value = value.to_string_lossy();
            if LISTENER_PORT_ENV_KEYS.contains(&key.as_ref()) {
                if report_port && let Ok(port) = value.parse::<u16>() {
                    ports.push((key.into_owned(), port.to_string()));
                }
            } else if key == "FERRUM_CP_GRPC_LISTEN_ADDR" {
                if report_port && let Some(port) = parse_listen_addr_port(&value) {
                    ports.push((key.into_owned(), port.to_string()));
                }
            } else if key.contains("SECRET") || key.contains("TOKEN") || key.contains("PASSWORD") {
                secrets.push(value.into_owned());
            }
        }
        ports.sort();
        Ok(Self {
            directory,
            ports,
            secrets,
        })
    }

    fn read_combined(&self) -> std::io::Result<String> {
        let read = |stream: &str| -> std::io::Result<String> {
            let bytes = std::fs::read(self.directory.path().join(stream))?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        };
        let mut combined = read("stderr")?;
        let stdout = read("stdout")?;
        if !stdout.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&stdout);
        }
        Ok(combined)
    }

    fn diagnostics(&self) -> String {
        let secrets: Vec<_> = self.secrets.iter().map(String::as_str).collect();
        let mut message = format!("configured listener ports: {:?}", self.ports);
        for stream in ["stderr", "stdout"] {
            let output = match std::fs::read(self.directory.path().join(stream)) {
                Ok(bytes) => scrub_gateway_capture_for_diagnostics(
                    &String::from_utf8_lossy(&bytes),
                    &secrets,
                ),
                Err(error) => format!("failed to read {stream}: {error}"),
            };
            message.push_str(&format!("\n--- gateway {stream} tail ---\n{output}"));
        }
        message
    }
}

pub fn shutdown_gateway_child(child: &mut Child) {
    if coverage_profiles_enabled() {
        terminate_child_for_coverage(child, Duration::from_secs(15));
    } else {
        let _ = child.kill();
        let _ = child.wait();
    }
}

pub fn configure_coverage_gateway_command(cmd: &mut Command) {
    if coverage_profiles_enabled() {
        // Keep SIGTERM teardown inside the coverage helper's grace period; the
        // gateway still runs its fixed cleanup step before LLVM profiles flush.
        cmd.env("FERRUM_SHUTDOWN_DRAIN_SECONDS", "0");
    }
}

fn coverage_profiles_enabled() -> bool {
    std::env::var_os("LLVM_PROFILE_FILE").is_some()
}

fn terminate_child_for_coverage(child: &mut Child, timeout: Duration) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }

    #[cfg(unix)]
    {
        // Coverage profiles are written on normal process exit. SIGTERM lets
        // the gateway's shutdown handler flush coverage data; kill remains the
        // fallback so failed tests do not leak subprocesses.
        let _ = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    }

    #[cfg(not(unix))]
    {
        let _ = child.kill();
        let _ = child.wait();
        return;
    }

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(_) => break,
        }
    }

    let _ = child.kill();
    let _ = child.wait();
}

/// Fluent builder for [`TestGateway`].
///
/// Typical use:
///
/// ```ignore
/// let gw = TestGateway::builder()
///     .mode_database_sqlite()
///     .log_level("warn")
///     .env("FERRUM_TRUSTED_PROXIES", "127.0.0.1")
///     .spawn()
///     .await?;
/// ```
pub struct TestGatewayBuilder {
    mode: GatewayMode,
    /// `None` ⇒ mint a per-spawn-attempt secret so no other gateway on the box
    /// can satisfy this instance's admin auth (issue #3428).
    jwt_secret: Option<String>,
    /// `None` ⇒ mint a per-spawn-attempt issuer, for the same reason.
    jwt_issuer: Option<String>,
    /// `None` ⇒ mint a per-spawn-attempt `FERRUM_METRICS_BEARER_TOKEN` for
    /// authenticated `/health` readiness. Ownership still requires the JWT.
    observability_token: Option<String>,
    basic_auth_hmac_secret: String,
    log_level: String,
    health_timeout: Duration,
    max_attempts: u32,
    auto_build: bool,
    extra_env: Vec<(String, String)>,
    /// `true` after [`Self::log_level`] — the test requested a specific
    /// filter, so [`HARNESS_GATEWAY_RUST_LOG_OPT_IN`] must not override it.
    log_level_explicit: bool,
    /// Env var names that receive a fresh non-ephemeral port on every spawn
    /// attempt (see [`Self::env_ephemeral_port`]).
    ephemeral_port_env: Vec<String>,
    /// Listener ports carried outside `extra_env` (for example, raw stream
    /// ports embedded in file-mode YAML). Automatic allocations must not reuse
    /// them within a spawn attempt.
    reserved_listener_ports: HashSet<u16>,
    /// Extra env vars to **remove** before spawning. Handy when the caller's
    /// parent shell has `FERRUM_*` set.
    scrub_env: Vec<String>,
    clear_env: bool,
    capture_output: bool,
    omit_admin_jwt_secret: bool,
    namespace: Option<String>,
    db_poll_interval_seconds: u64,
}

impl Default for TestGatewayBuilder {
    fn default() -> Self {
        Self {
            mode: GatewayMode::Database(DbType::Sqlite),
            // Minted per spawn attempt by `SpawnedGatewayIdentity::mint_for_builder`.
            // Secrets are ≥32 chars per the admin-JWT rule.
            jwt_secret: None,
            jwt_issuer: None,
            observability_token: None,
            // Not an identity factor: the HMAC secret is asserted on by
            // basic-auth tests, so it stays a stable shared default.
            basic_auth_hmac_secret: "ferrum-edge-shared-harness-hmac-secret".to_string(),
            log_level: "info".to_string(),
            health_timeout: Duration::from_secs(30),
            max_attempts: 3,
            auto_build: true,
            extra_env: Vec::new(),
            log_level_explicit: false,
            ephemeral_port_env: Vec::new(),
            reserved_listener_ports: HashSet::new(),
            scrub_env: Vec::new(),
            clear_env: false,
            capture_output: false,
            omit_admin_jwt_secret: false,
            namespace: None,
            db_poll_interval_seconds: 2,
        }
    }
}

impl TestGatewayBuilder {
    // ────── Mode selection ──────────────────────────────────────────────

    /// Database mode, SQLite in the harness's temp dir (`test.db`). This is
    /// the default.
    pub fn mode_database_sqlite(mut self) -> Self {
        self.mode = GatewayMode::Database(DbType::Sqlite);
        self
    }

    /// Database mode with a caller-supplied DB type + URL.
    pub fn mode_database(mut self, db: DbType) -> Self {
        self.mode = GatewayMode::Database(db);
        self
    }

    /// File mode. The YAML config string is written into the harness's
    /// temp dir at `ferrum.yaml` and passed via `FERRUM_FILE_CONFIG_PATH`.
    pub fn mode_file(mut self, config_yaml: impl Into<String>) -> Self {
        self.mode = GatewayMode::File {
            config_yaml: config_yaml.into(),
        };
        self
    }

    /// Control-plane mode with the given DB backend. If `grpc_listen_addr`
    /// is `None`, the harness picks a non-ephemeral port.
    pub fn mode_cp(mut self, db: DbType, grpc_listen_addr: Option<String>) -> Self {
        self.mode = GatewayMode::ControlPlane {
            db,
            grpc_listen_addr,
        };
        self
    }

    /// Data-plane mode pointing at one or more CP gRPC URLs (primary first,
    /// fallbacks after). Passed as `FERRUM_DP_CP_GRPC_URLS` when >1 URL.
    pub fn mode_dp(mut self, cp_grpc_urls: Vec<String>) -> Self {
        self.mode = GatewayMode::DataPlane { cp_grpc_urls };
        self
    }

    // ────── Env/config tuning ───────────────────────────────────────────

    /// Override the admin JWT HS256 secret. Must be ≥32 characters for
    /// database/CP modes (CLAUDE.md §Admin JWT secret handling).
    ///
    /// Pinning a shared literal here weakens the JWT ownership proof; a unique
    /// per-attempt secret is the credential a CIDR-granted foreign `/health`
    /// cannot satisfy.
    pub fn jwt_secret(mut self, secret: impl Into<String>) -> Self {
        self.jwt_secret = Some(secret.into());
        self
    }

    /// Override the admin JWT issuer claim (`iss`).
    pub fn jwt_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.jwt_issuer = Some(issuer.into());
        self
    }

    /// Override `FERRUM_METRICS_BEARER_TOKEN`. Only needed by tests that assert
    /// on the metrics auth policy itself — the harness otherwise mints a fresh
    /// token per spawn attempt for authenticated `/health` readiness.
    pub fn observability_token(mut self, token: impl Into<String>) -> Self {
        self.observability_token = Some(token.into());
        self
    }

    /// Override the basic-auth HMAC secret (`FERRUM_BASIC_AUTH_HMAC_SECRET`).
    pub fn basic_auth_hmac_secret(mut self, secret: impl Into<String>) -> Self {
        self.basic_auth_hmac_secret = secret.into();
        self
    }

    /// Set `FERRUM_LOG_LEVEL` and pin the child's `RUST_LOG` to the same
    /// value. Defaults to `info`.
    ///
    /// Production `EnvFilter::try_from_default_env()` prefers `RUST_LOG` over
    /// `FERRUM_LOG_LEVEL`, so this pin is what makes log-asserting tests
    /// independent of the caller's shell (issue #5533). `.env("RUST_LOG", ...)`
    /// still wins when a test needs a target-specific directive.
    pub fn log_level(mut self, level: impl Into<String>) -> Self {
        self.log_level = level.into();
        self.log_level_explicit = true;
        self
    }

    /// How long to wait for `/health` to respond. Default 30s.
    pub fn health_timeout(mut self, timeout: Duration) -> Self {
        self.health_timeout = timeout;
        self
    }

    /// How many spawn attempts before giving up. Default 3 (per CLAUDE.md).
    pub fn max_attempts(mut self, attempts: u32) -> Self {
        self.max_attempts = attempts;
        self
    }

    /// Skip the `cargo build --bin ferrum-edge` step. The binary must
    /// already exist under `target/debug/` or `target/release/`.
    pub fn skip_auto_build(mut self) -> Self {
        self.auto_build = false;
        self
    }

    /// Add a custom env var. Takes precedence over the builder's defaults,
    /// so `.env("FERRUM_LOG_LEVEL", "debug")` overrides `.log_level(..)`.
    ///
    /// `.env("RUST_LOG", ...)` pins the child's tracing filter directly and
    /// skips the default pin-to-`FERRUM_LOG_LEVEL` behaviour.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_env.push((key.into(), value.into()));
        self
    }

    /// Set `key` to a fresh non-ephemeral port on every spawn attempt.
    ///
    /// A caller-side bind-drop reservation passed through [`.env`](Self::env)
    /// keeps its fixed value across the harness's retry loop, so a single
    /// port steal defeats all attempts (every retry re-collides on the same
    /// port and the child exits 1 at bind). This variant participates in the
    /// per-attempt fresh-port contract instead: each attempt allocates a new
    /// port against the same exclusion set as the admin/proxy allocations, so
    /// it cannot collide with this attempt's other listeners. Read the
    /// effective value after spawn with [`TestGateway::env_port`].
    pub fn env_ephemeral_port(mut self, key: impl Into<String>) -> Self {
        self.ephemeral_port_env.push(key.into());
        self
    }

    /// Reserve a nonzero listener port that is configured outside the
    /// builder's environment map, such as a raw TCP/UDP `listen_port` embedded
    /// in file-mode YAML. Automatic admin, proxy HTTP, and CP gRPC allocations
    /// will not reuse it within a spawn attempt.
    pub fn reserve_listener_port(mut self, port: u16) -> Self {
        if port != 0 {
            self.reserved_listener_ports.insert(port);
        }
        self
    }

    /// Remove a var from the subprocess environment. Useful when the parent
    /// shell has `FERRUM_*` vars set that would override builder defaults.
    pub fn scrub_env(mut self, key: impl Into<String>) -> Self {
        self.scrub_env.push(key.into());
        self
    }

    /// Start from a clean environment, preserving only command lookup,
    /// home/temp dirs, locale vars, and platform loader paths before
    /// applying the builder's explicit `FERRUM_*` settings.
    pub fn clear_env(mut self) -> Self {
        self.clear_env = true;
        self
    }

    /// Redirect stdout/stderr to temp files so tests can inspect structured
    /// logs without risking pipe-buffer deadlocks.
    pub fn capture_output(mut self) -> Self {
        self.capture_output = true;
        self
    }

    /// Omit `FERRUM_ADMIN_JWT_SECRET` from the subprocess env. Useful for
    /// negative tests that assert database/CP mode rejects missing admin JWT
    /// configuration.
    pub fn omit_admin_jwt_secret(mut self) -> Self {
        self.omit_admin_jwt_secret = true;
        self
    }

    /// Set `FERRUM_NAMESPACE`. When omitted, the gateway uses the default
    /// (`ferrum`).
    pub fn namespace(mut self, ns: impl Into<String>) -> Self {
        self.namespace = Some(ns.into());
        self
    }

    /// Set `FERRUM_DB_POLL_INTERVAL` in seconds. Default 2 (fast reload for
    /// tests; production default is 30).
    pub fn db_poll_interval_seconds(mut self, secs: u64) -> Self {
        self.db_poll_interval_seconds = secs;
        self
    }

    // ────── Spawn ───────────────────────────────────────────────────────

    /// Attempt to spawn the gateway, retrying up to `max_attempts` times to
    /// absorb ephemeral-port races. Each attempt allocates a fresh port
    /// pair and a fresh temp dir for the DB / config file.
    pub async fn spawn(mut self) -> Result<TestGateway, Box<dyn std::error::Error + Send + Sync>> {
        if self.auto_build {
            ensure_gateway_built()?;
        }
        let max_attempts = self.max_attempts.max(1);
        let mut last_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
        for attempt in 1..=max_attempts {
            match self.try_spawn().await {
                Ok(gw) => return Ok(gw),
                Err(e) => {
                    eprintln!(
                        "TestGateway spawn attempt {}/{} failed: {}",
                        attempt, max_attempts, e
                    );
                    last_err = Some(e);
                    if attempt < max_attempts {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| "spawn failed with no recorded error".into()))
    }

    /// Spawn once and classify a failure, instead of retrying every error.
    ///
    /// `spawn`'s blanket `max_attempts` loop is right for suites that only care
    /// that a gateway came up, but it also silently re-rolls deterministic
    /// failures — a rejected config, a bad JWT secret, a parse error, a child
    /// that died on its own fault — and reports them, three attempts later, as
    /// "gateway failed to start". A caller that needs a flake budget bounded to
    /// the one race that a fresh port set can fix uses this instead: it makes
    /// exactly one attempt and hands back
    /// [`GatewaySpawnFailure::listener_addr_in_use`], which is `true` only when
    /// THIS child reported a listener bind that failed because the address was
    /// already in use.
    pub async fn spawn_classified(mut self) -> Result<TestGateway, GatewaySpawnFailure> {
        // Classification reads the CHILD's own records, so the capture is not
        // optional on this path: without it `detail` is the harness observation
        // alone ("gateway process exited ... before proving ownership of admin
        // port N"), which can never name a listener, and a genuinely lost port
        // race is reported as `listener_addr_in_use=false` and panics instead
        // of retrying on a fresh port (issue #4972).
        self.capture_output = true;
        if self.auto_build
            && let Err(error) = ensure_gateway_built()
        {
            return GatewaySpawnFailure::from_detail(error.to_string());
        }
        match self.try_spawn().await {
            Ok(gateway) => Ok(gateway),
            Err(error) => GatewaySpawnFailure::from_detail(error.to_string()),
        }
    }

    /// Spawn the gateway and assert it exits non-zero within `timeout`.
    ///
    /// This is useful for conflict-detection / missing-required-env tests where
    /// success is the process rejecting bad configuration before it starts.
    pub async fn spawn_expect_failure(
        mut self,
        timeout: Duration,
    ) -> Result<FailedGatewayStart, Box<dyn std::error::Error + Send + Sync>> {
        if self.auto_build {
            ensure_gateway_built()?;
        }
        let max_attempts = self.max_attempts.max(1);
        let mut last_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
        for attempt in 1..=max_attempts {
            match self.try_spawn_expect_failure(timeout).await {
                Ok(result) => return Ok(result),
                Err(e) => {
                    eprintln!(
                        "TestGateway expected-failure attempt {}/{} failed: {}",
                        attempt, max_attempts, e
                    );
                    last_err = Some(e);
                    if attempt < max_attempts {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| "expected failure failed with no recorded error".into()))
    }

    async fn try_spawn(&mut self) -> Result<TestGateway, Box<dyn std::error::Error + Send + Sync>> {
        let temp_dir = TempDir::new()?;
        let mut excluded_ports = collect_builder_pinned_ports(self);
        // Held, not merely sampled: the sockets stay bound until immediately
        // before `cmd.spawn()` below, so no other process on the runner can
        // take these numbers while the env, config file, and database are
        // still being assembled (issue #4972).
        let admin_hold = hold_ephemeral_port_excluding(&mut excluded_ports).await?;
        let proxy_hold = hold_ephemeral_port_excluding(&mut excluded_ports).await?;
        let admin_port = admin_hold.port;
        let proxy_port = proxy_hold.port;
        let mut port_holds = vec![admin_hold, proxy_hold];
        // Fresh per *attempt*, not per builder: a previous attempt's child may
        // still be winding down, and a retry must never be satisfiable by it.
        let identity = SpawnedGatewayIdentity::mint_for_builder(self);

        let binary = locate_binary(false)?;

        let (mut env, mut db_url, config_path) = build_env(
            self,
            &identity,
            &temp_dir,
            admin_port,
            proxy_port,
            &mut excluded_ports,
        )
        .await?;

        // Caller overrides win — append after defaults so they replace keys.
        for (k, v) in &self.extra_env {
            env.insert(k.clone(), v.clone());
        }

        // Per-attempt listener env ports (see `env_ephemeral_port`): applied
        // after caller overrides so every retry gets a genuinely fresh value,
        // allocated against the same exclusion set as this attempt's
        // admin/proxy ports so listeners cannot collide within the attempt.
        for key in &self.ephemeral_port_env {
            let hold = hold_ephemeral_port_excluding(&mut excluded_ports).await?;
            env.insert(key.clone(), hold.port.to_string());
            port_holds.push(hold);
        }

        isolate_spawned_gateway_log_env(self, &mut env);

        let mut cmd = Command::new(&binary);
        cmd.arg("run");
        apply_builder_env_to_command(&mut cmd, self, &env);
        let startup_output = GatewayStartupOutput::capture(&mut cmd)?;
        let stdout_path = self
            .capture_output
            .then(|| startup_output.directory.path().join("stdout"));
        let stderr_path = self
            .capture_output
            .then(|| startup_output.directory.path().join("stderr"));
        cmd.stdin(Stdio::null());

        // Hand the reserved ports over: release them at the last possible
        // moment so the window in which the child has not yet bound them is
        // the spawn itself rather than every step since allocation.
        drop(port_holds);
        let child = cmd.spawn()?;

        // A final sanity check: pull the db_url we ended up using back out,
        // in case `build_env` picked a fresh path per-attempt.
        if db_url.is_none() {
            db_url = env.get("FERRUM_DB_URL").cloned();
        }

        let effective_proxy_port = parse_port_override(&env, "FERRUM_PROXY_HTTP_PORT", proxy_port)?;
        let effective_admin_port = parse_port_override(&env, "FERRUM_ADMIN_HTTP_PORT", admin_port)?;

        let effective_jwt_secret = env
            .get("FERRUM_ADMIN_JWT_SECRET")
            .cloned()
            .unwrap_or_else(|| identity.jwt_secret.clone());
        let effective_jwt_issuer = env
            .get("FERRUM_ADMIN_JWT_ISSUER")
            .cloned()
            .unwrap_or_else(|| identity.jwt_issuer.clone());
        // Caller `.env(..)` overrides win over the minted token, so read the
        // effective value back rather than trusting `identity`.
        let effective_observability_token = env
            .get("FERRUM_METRICS_BEARER_TOKEN")
            .cloned()
            .unwrap_or_else(|| identity.observability_token.clone());
        let should_verify_admin_auth = env.contains_key("FERRUM_ADMIN_JWT_SECRET");

        let mut gw = TestGateway {
            temp_dir,
            child: Some(child),
            proxy_port: effective_proxy_port,
            admin_port: effective_admin_port,
            proxy_base_url: format!("http://127.0.0.1:{}", effective_proxy_port),
            admin_base_url: format!("http://127.0.0.1:{}", effective_admin_port),
            jwt_secret: effective_jwt_secret,
            jwt_issuer: effective_jwt_issuer,
            observability_token: effective_observability_token,
            basic_auth_hmac_secret: self.basic_auth_hmac_secret.clone(),
            db_url,
            config_path,
            stdout_path,
            stderr_path,
            startup_output,
            launch_env: env,
        };

        // Ownership barrier. Health proves readiness; JWT `GET /proxies`
        // proves this child (not a CIDR-granted foreign listener) owns the
        // port. `Child::try_wait` is coupled to both waits.
        let identity_result = {
            let owned = SpawnedGatewayIdentity {
                jwt_secret: gw.jwt_secret.clone(),
                jwt_issuer: gw.jwt_issuer.clone(),
                observability_token: gw.observability_token.clone(),
            };
            let child_handle = gw
                .child
                .as_mut()
                .expect("spawned child must still be owned during identity wait");
            if should_verify_admin_auth {
                wait_for_owned_gateway_identity(
                    child_handle,
                    effective_admin_port,
                    &owned,
                    self.health_timeout,
                )
                .await
            } else {
                wait_for_gateway_identity(
                    effective_admin_port,
                    &owned.observability_token,
                    self.health_timeout,
                    Some(child_handle),
                )
                .await
            }
        };

        match identity_result {
            Ok(()) => Ok(gw),
            Err(e) => {
                // Clean up the failed child so the retry loop starts fresh.
                gw.shutdown();
                let combined_logs = gw.diagnostic_captured_output();
                Err(format!(
                    "{e}\nreserved stream ports: {:?}\n{combined_logs}",
                    self.reserved_listener_ports
                )
                .into())
            }
        }
    }

    async fn try_spawn_expect_failure(
        &mut self,
        timeout: Duration,
    ) -> Result<FailedGatewayStart, Box<dyn std::error::Error + Send + Sync>> {
        let temp_dir = TempDir::new()?;
        let mut excluded_ports = collect_builder_pinned_ports(self);
        let admin_port = ephemeral_port_excluding(&mut excluded_ports).await?;
        let proxy_port = ephemeral_port_excluding(&mut excluded_ports).await?;
        let identity = SpawnedGatewayIdentity::mint_for_builder(self);
        let binary = locate_binary(false)?;
        let (mut env, db_url, config_path) = build_env(
            self,
            &identity,
            &temp_dir,
            admin_port,
            proxy_port,
            &mut excluded_ports,
        )
        .await?;
        for (k, v) in &self.extra_env {
            env.insert(k.clone(), v.clone());
        }

        isolate_spawned_gateway_log_env(self, &mut env);

        let mut cmd = Command::new(&binary);
        cmd.arg("run");
        apply_builder_env_to_command(&mut cmd, self, &env);
        parse_port_override(&env, "FERRUM_PROXY_HTTP_PORT", proxy_port)?;
        parse_port_override(&env, "FERRUM_ADMIN_HTTP_PORT", admin_port)?;
        let stdout_path = temp_dir.path().join("gateway.stdout.log");
        let stderr_path = temp_dir.path().join("gateway.stderr.log");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(File::create(&stdout_path)?))
            .stderr(Stdio::from(File::create(&stderr_path)?));

        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let stdout = std::fs::read_to_string(&stdout_path).unwrap_or_default();
                let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                return Err(format!(
                    "gateway did not exit within {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                    timeout, stdout, stderr
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };

        if status.success() {
            let stdout = std::fs::read_to_string(&stdout_path).unwrap_or_default();
            let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            return Err(format!(
                "gateway unexpectedly exited successfully\n--- stdout ---\n{}\n--- stderr ---\n{}",
                stdout, stderr
            )
            .into());
        }

        Ok(FailedGatewayStart {
            status: Some(status),
            stdout: std::fs::read_to_string(&stdout_path).unwrap_or_default(),
            stderr: std::fs::read_to_string(&stderr_path).unwrap_or_default(),
            db_url,
            config_path,
            env,
            // Keep the harness temp dir alive for as long as callers hold this
            // result: `db_url` / `config_path` (and the captured log files we
            // already read) live inside it. Dropping it here would make those
            // public diagnostics point at already-deleted paths.
            _temp_dir: temp_dir,
        })
    }
}

/// A classified `TestGateway` spawn failure.
///
/// The classification exists so a suite can bound its retries to the ONE
/// failure a fresh port set can fix. Anything else — a rejected config, a JWT
/// or auth failure, a parse error, a missing binary, a readiness timeout, a
/// child that died on its own fault — must surface immediately with evidence
/// rather than being re-rolled until the attempt budget runs out.
#[derive(Debug)]
pub struct GatewaySpawnFailure {
    /// `true` only when the spawned child itself reported a listener bind that
    /// failed because the address was already in use.
    pub listener_addr_in_use: bool,
    /// Harness observation plus the child's captured (secret-scrubbed) output.
    pub detail: String,
}

impl GatewaySpawnFailure {
    fn from_detail<T>(detail: String) -> Result<T, Self> {
        Err(Self {
            listener_addr_in_use: captured_output_reports_listener_addr_in_use(&detail),
            detail,
        })
    }

    /// Whether attempt `attempt` (1-based, of `max_attempts`) may be re-rolled
    /// on a fresh port set.
    ///
    /// Exactly one failure is retryable — THIS child losing an address race —
    /// and only while a later attempt remains, so the last attempt always
    /// surfaces its own diagnostic instead of the caller's loop falling
    /// through to a contentless "the gateway never started".
    pub fn is_retryable_port_race(&self, attempt: u32, max_attempts: u32) -> bool {
        self.listener_addr_in_use && attempt < max_attempts
    }
}

impl std::fmt::Display for GatewaySpawnFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "listener_addr_in_use={}: {}",
            self.listener_addr_in_use, self.detail
        )
    }
}

/// The gateway's own listener-failure messages. A record must carry one of
/// these AND an address-in-use indication to be classified retryable.
///
/// The first two interpolate the bind error into the message itself. The third
/// is `crate::startup::flip_ready_off_on_listener_failure`, whose message is
/// fixed and whose cause lives in a sibling `error` field — see
/// [`record_reports_listener_addr_in_use`].
const LISTENER_BIND_MARKERS: [&str; 3] = [
    "Gateway listener task",
    "Stream listener(s) failed to bind",
    "Serving listener task exited with an error",
];

/// Spellings of `std::io::ErrorKind::AddrInUse`. The gateway interpolates the
/// OS error string (Linux and macOS both render "Address already in use"), and
/// a `std::io::Error` constructed from the kind alone renders "address in use".
const ADDR_IN_USE_MARKERS: [&str; 2] = ["address already in use", "address in use"];

/// Decide whether captured gateway output proves a listener bind lost an
/// address race.
///
/// Deliberately **structural**, not a substring scan of the whole capture. The
/// gateway's stdout is the JSON tracing stream, so each line is parsed and only
/// the record's own message (`fields.message`, or a flattened root `message`)
/// is examined. Config values, request bodies, header names, and every other
/// operator- or fixture-supplied string live in different fields and can never
/// satisfy this, so a test whose config happens to contain the phrase is not
/// misclassified as a port race. Non-JSON lines (the pre-subscriber bootstrap
/// error path) are matched as a whole line but still require BOTH a
/// gateway-authored listener marker and an address-in-use marker.
pub fn captured_output_reports_listener_addr_in_use(captured: &str) -> bool {
    captured.lines().any(|line| {
        let line = line.trim();
        if line.is_empty() {
            return false;
        }
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(record) => record_reports_listener_addr_in_use(&record),
            Err(_) => message_reports_listener_addr_in_use(line),
        }
    })
}

/// Decide whether one structured tracing record is the gateway reporting a
/// lost address race.
///
/// Two shapes qualify. The mode runtimes that interpolate the bind error into
/// the message (`Gateway listener task '<name>' failed: <io error>`) are
/// matched on the message alone. `flip_ready_off_on_listener_failure` — the
/// path every admin/CP/mesh listener takes when its bind fails after the
/// runtime is up — instead emits a FIXED message with the listener name and
/// the rendered `io::Error` in sibling `listener` / `error` fields, so the
/// address-in-use half is read from `error`. Both halves stay gateway-authored
/// and the `error` field is only consulted once the record's own message names
/// a listener failure, so a fixture- or operator-supplied string elsewhere in
/// the record still cannot classify as a port race.
fn record_reports_listener_addr_in_use(record: &serde_json::Value) -> bool {
    let field = |name: &str| {
        record
            .get("fields")
            .and_then(|fields| fields.get(name))
            .or_else(|| record.get(name))
            .and_then(serde_json::Value::as_str)
    };
    let Some(message) = field("message") else {
        return false;
    };
    if message_reports_listener_addr_in_use(message) {
        return true;
    }
    names_listener(message) && field("error").is_some_and(reports_addr_in_use)
}

fn message_reports_listener_addr_in_use(message: &str) -> bool {
    names_listener(message) && reports_addr_in_use(message)
}

fn names_listener(message: &str) -> bool {
    LISTENER_BIND_MARKERS.iter().any(|m| message.contains(m))
}

fn reports_addr_in_use(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    ADDR_IN_USE_MARKERS.iter().any(|m| lowered.contains(m))
}

#[derive(Debug)]
pub struct FailedGatewayStart {
    pub status: Option<ExitStatus>,
    pub stdout: String,
    pub stderr: String,
    pub db_url: Option<String>,
    pub config_path: Option<PathBuf>,
    env: HashMap<String, String>,
    /// Retains the spawn temp dir so `db_url` / `config_path` stay valid while
    /// this result is inspected. Not part of the public diagnostic surface.
    _temp_dir: TempDir,
}

impl FailedGatewayStart {
    pub fn combined_output(&self) -> String {
        let mut combined = self.stderr.clone();
        if !self.stdout.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&self.stdout);
        }
        combined
    }

    pub fn env_port(&self, key: &str) -> Option<u16> {
        self.env.get(key)?.parse().ok()
    }
}

/// Env var names we scrub unless the builder explicitly sets them. Prevents
/// parent-shell leakage from fighting the builder's defaults.
const SCRUB_DEFAULTS: &[&str] = &[
    "FERRUM_MODE",
    "FERRUM_FILE_CONFIG_PATH",
    "FERRUM_CP_GRPC_LISTEN_ADDR",
    "FERRUM_DP_CP_GRPC_URLS",
    "FERRUM_PROXY_HTTP_PORT",
    "FERRUM_PROXY_HTTPS_PORT",
    "FERRUM_ADMIN_HTTP_PORT",
    "FERRUM_ADMIN_HTTPS_PORT",
    "FERRUM_ADMIN_MAX_CONNECTIONS",
    "FERRUM_ADMIN_MAX_CONNECTIONS_PER_IP",
    "FERRUM_LOG_LEVEL",
    // Production tracing prefers `RUST_LOG` over `FERRUM_LOG_LEVEL`. Scrub the
    // inherited parent-shell value so log-asserting tests cannot be silenced
    // by `RUST_LOG=warn` (issue #5533). `isolate_spawned_gateway_log_env`
    // re-inserts the pin after extra_env is merged.
    "RUST_LOG",
    "FERRUM_POOL_WARMUP_ENABLED",
    "FERRUM_ACCEPT_THREADS",
    "FERRUM_BASIC_AUTH_HMAC_SECRET",
    "FERRUM_NAMESPACE",
    "FERRUM_DB_TYPE",
    "FERRUM_DB_URL",
    "FERRUM_DB_POLL_INTERVAL",
    "FERRUM_DB_TLS_MODE",
    "FERRUM_DB_TLS_CA_CERT_PATH",
    "FERRUM_DB_TLS_CLIENT_CERT_PATH",
    "FERRUM_DB_TLS_CLIENT_KEY_PATH",
    "FERRUM_ADMIN_JWT_SECRET",
    "FERRUM_ADMIN_JWT_ISSUER",
    "FERRUM_CP_DP_GRPC_JWT_SECRET",
    "FERRUM_SHUTDOWN_DRAIN_SECONDS",
    // Identity factors (issue #3428). A leaked parent-shell value here would
    // let a foreign gateway answer the ownership probe.
    "FERRUM_METRICS_BEARER_TOKEN",
    "FERRUM_METRICS_ALLOWED_CIDRS",
];

/// Parent-process env var that opts a spawned gateway into a developer-chosen
/// `RUST_LOG` filter. Read only by this harness; never forwarded as itself.
///
/// Ignored when the test already requested a filter via
/// [`TestGatewayBuilder::log_level`], `.env("FERRUM_LOG_LEVEL", ...)`, or
/// `.env("RUST_LOG", ...)`, so log assertions stay independent of the
/// caller's shell (issue #5533).
pub const HARNESS_GATEWAY_RUST_LOG_OPT_IN: &str = "FERRUM_TEST_GATEWAY_RUST_LOG";

/// Pin `RUST_LOG` on a bespoke spawned-gateway `Command` so an inherited
/// parent-shell filter cannot hide log assertions (issue #5533).
///
/// Production `EnvFilter::try_from_default_env()` prefers `RUST_LOG` over
/// `FERRUM_LOG_LEVEL`. Call this with the same level the test already set as
/// `FERRUM_LOG_LEVEL`, or a target-specific directive. A later
/// `.env("RUST_LOG", ...)` still wins.
///
/// This helper always pins the requested filter and does **not** honour
/// [`HARNESS_GATEWAY_RUST_LOG_OPT_IN`]; log-asserting tests must observe the
/// lines they asked for. [`TestGateway`] callers get the same isolation
/// automatically.
pub fn pin_gateway_command_rust_log(cmd: &mut Command, filter: &str) {
    cmd.env("RUST_LOG", filter);
}

/// Pin the child's tracing filter so log-asserting tests do not inherit the
/// caller's `RUST_LOG`.
///
/// Rules (issue #5533):
/// 1. If `env` already contains `RUST_LOG` (`.env("RUST_LOG", ...)`), keep it.
/// 2. Else if the test explicitly chose a filter via `.log_level()` or
///    `.env("FERRUM_LOG_LEVEL", ...)`, set `RUST_LOG` to the effective
///    `FERRUM_LOG_LEVEL` so both knobs agree.
/// 3. Else if `opt_in_rust_log` is a non-empty harness debug opt-in, use that.
/// 4. Else set `RUST_LOG` to the effective `FERRUM_LOG_LEVEL` (default `info`)
///    so a parent-shell `RUST_LOG=warn` cannot leak through.
fn pin_spawned_gateway_log_filter(
    env: &mut HashMap<String, String>,
    log_level_explicit: bool,
    extra_env_set_ferrum_log_level: bool,
    opt_in_rust_log: Option<&str>,
) {
    if env.contains_key("RUST_LOG") {
        return;
    }
    let ferrum_level = env
        .get("FERRUM_LOG_LEVEL")
        .cloned()
        .unwrap_or_else(|| "info".to_string());
    let test_requested_filter = log_level_explicit || extra_env_set_ferrum_log_level;
    if !test_requested_filter
        && let Some(opt_in) = opt_in_rust_log
        && !opt_in.is_empty()
    {
        env.insert("RUST_LOG".to_string(), opt_in.to_string());
        return;
    }
    env.insert("RUST_LOG".to_string(), ferrum_level);
}

fn isolate_spawned_gateway_log_env(
    builder: &TestGatewayBuilder,
    env: &mut HashMap<String, String>,
) {
    let extra_env_set_ferrum_log_level = builder
        .extra_env
        .iter()
        .any(|(key, _)| key == "FERRUM_LOG_LEVEL");
    let opt_in = std::env::var(HARNESS_GATEWAY_RUST_LOG_OPT_IN).ok();
    pin_spawned_gateway_log_filter(
        env,
        builder.log_level_explicit,
        extra_env_set_ferrum_log_level,
        opt_in.as_deref(),
    );
}

/// Apply the builder's env map to `cmd`, scrubbing inherited parent-shell
/// leakage first so builder defaults (and the log-filter pin) win.
fn apply_builder_env_to_command(
    cmd: &mut Command,
    builder: &TestGatewayBuilder,
    env: &HashMap<String, String>,
) {
    if builder.clear_env {
        cmd.env_clear();
        preserve_base_env(cmd);
    }
    for key in &builder.scrub_env {
        cmd.env_remove(key);
    }
    // Clear common parent-shell `FERRUM_*` / `RUST_LOG` leakage so builder
    // defaults win deterministically. Only vars not explicitly set by the
    // builder get removed — `env` below re-sets the ones we care about.
    for var in SCRUB_DEFAULTS.iter() {
        if !env.contains_key(*var) {
            cmd.env_remove(*var);
        }
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
}

/// Per-spawn-attempt credentials that make one gateway process individually
/// identifiable on its admin port.
///
/// Nothing here is a real secret — it exists so that two gateways started by
/// two parallel tests can never be mistaken for each other — but the values
/// are still handled like secrets: they are never printed, and identity
/// failures report only *why* the probe failed, never the credential.
///
/// The admin JWT secret is always at least 32 characters (the repository
/// minimum for `FERRUM_ADMIN_JWT_SECRET`).
#[derive(Clone)]
pub struct SpawnedGatewayIdentity {
    pub jwt_secret: String,
    pub jwt_issuer: String,
    pub observability_token: String,
}

impl SpawnedGatewayIdentity {
    /// Mint fresh credentials for a bespoke `Command` spawn that does not go
    /// through [`TestGateway`]. `label` is a short test-local prefix.
    pub fn mint(label: &str) -> Self {
        let nonce = Uuid::new_v4().simple().to_string();
        let jwt_secret = format!("ferrum-edge-{label}-admin-secret-{nonce}");
        debug_assert!(
            jwt_secret.len() >= 32,
            "minted admin JWT secret must satisfy the repository minimum"
        );
        Self {
            jwt_secret,
            jwt_issuer: format!("ferrum-edge-{label}-{nonce}"),
            observability_token: format!("ferrum-edge-{label}-probe-{nonce}"),
        }
    }

    /// Mint fresh credentials, honouring any the caller pinned on the builder.
    fn mint_for_builder(b: &TestGatewayBuilder) -> Self {
        let minted = Self::mint("harness");
        Self {
            jwt_secret: b.jwt_secret.clone().unwrap_or(minted.jwt_secret),
            jwt_issuer: b.jwt_issuer.clone().unwrap_or(minted.jwt_issuer),
            observability_token: b
                .observability_token
                .clone()
                .unwrap_or(minted.observability_token),
        }
    }

    /// Configure this identity on a spawned-gateway `Command`. The same values
    /// must be used by [`wait_for_owned_gateway_identity`].
    pub fn apply_to_command(&self, cmd: &mut Command) {
        cmd.env("FERRUM_ADMIN_JWT_SECRET", &self.jwt_secret)
            .env("FERRUM_ADMIN_JWT_ISSUER", &self.jwt_issuer)
            .env("FERRUM_METRICS_BEARER_TOKEN", &self.observability_token);
    }

    /// Mint an HS256 admin JWT (1-hour TTL, fresh `jti`).
    pub fn admin_token(&self) -> String {
        let now = UtcTimestamp::now();
        let claims = json!({
            "iss": self.jwt_issuer,
            "sub": "test-admin",
            "role": "admin",
            "iat": now.unix_timestamp(),
            "nbf": now.unix_timestamp(),
            "exp": (now.checked_add(::time::SignedDuration::seconds(3600)).unwrap()).unix_timestamp(),
            "jti": Uuid::new_v4().to_string(),
        });
        let header = Header::new(jsonwebtoken::Algorithm::HS256);
        let key = EncodingKey::from_secret(self.jwt_secret.as_bytes()).unwrap();
        encode(&header, &claims, &key).expect("encode admin JWT")
    }

    /// `Authorization: Bearer <jwt>` header value.
    pub fn auth_header(&self) -> String {
        format!("Bearer {}", self.admin_token())
    }
}

/// Build the subprocess env map from the builder's mode + tuning knobs.
///
/// Returns (env, db_url, optional config file path). The config file (file
/// mode) is written inside the temp dir so it outlives just the env build.
async fn build_env(
    b: &TestGatewayBuilder,
    identity: &SpawnedGatewayIdentity,
    temp: &TempDir,
    admin_port: u16,
    proxy_port: u16,
    excluded_ports: &mut HashSet<u16>,
) -> Result<
    (HashMap<String, String>, Option<String>, Option<PathBuf>),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let mut env: HashMap<String, String> = HashMap::new();
    env.insert("FERRUM_PROXY_HTTP_PORT".into(), proxy_port.to_string());
    env.insert("FERRUM_ADMIN_HTTP_PORT".into(), admin_port.to_string());
    env.insert("FERRUM_LOG_LEVEL".into(), b.log_level.clone());
    // A test subprocess gets one accept socket unless the test explicitly
    // overrides this. Production accept workers share one exclusive listen
    // socket (never SO_REUSEPORT); pinning a single accept task keeps the
    // harness bind/drop retry's EADDRINUSE path simple.
    env.insert("FERRUM_ACCEPT_THREADS".into(), "1".into());
    // Tests don't need the 5s warmup stall; pool warmup failures are
    // non-fatal but noisy in test logs.
    env.insert("FERRUM_POOL_WARMUP_ENABLED".into(), "false".into());
    if coverage_profiles_enabled() {
        env.insert("FERRUM_SHUTDOWN_DRAIN_SECONDS".into(), "0".into());
    }
    env.insert(
        "FERRUM_BASIC_AUTH_HMAC_SECRET".into(),
        b.basic_auth_hmac_secret.clone(),
    );
    // The gateway binary resolves an unconfigured managed-TLS store to
    // `./ferrum-managed-tls` in its working directory, which for a spawned
    // test gateway is the repository checkout (issue #5706). Keep the store
    // and its TLS event log in this attempt's temp dir; `.env(..)` still wins.
    let managed_tls_dir = temp.path().join("managed-tls");
    env.insert(
        "FERRUM_TLS_MANAGED_STORE_PATH".into(),
        managed_tls_dir.to_string_lossy().into_owned(),
    );
    // Presenting this token unlocks the authenticated detail tier of `/health`
    // for readiness. Ownership still requires the JWT on `GET /proxies`
    // because allowed source CIDRs can grant the same health detail.
    env.insert(
        "FERRUM_METRICS_BEARER_TOKEN".into(),
        identity.observability_token.clone(),
    );
    if let Some(ns) = &b.namespace {
        env.insert("FERRUM_NAMESPACE".into(), ns.clone());
    }

    let mut db_url: Option<String> = None;
    let mut config_path: Option<PathBuf> = None;

    match &b.mode {
        GatewayMode::Database(db) => {
            env.insert("FERRUM_MODE".into(), "database".into());
            if !b.omit_admin_jwt_secret {
                env.insert(
                    "FERRUM_ADMIN_JWT_SECRET".into(),
                    identity.jwt_secret.clone(),
                );
            }
            env.insert(
                "FERRUM_ADMIN_JWT_ISSUER".into(),
                identity.jwt_issuer.clone(),
            );
            env.insert(
                "FERRUM_DB_POLL_INTERVAL".into(),
                b.db_poll_interval_seconds.to_string(),
            );
            let (db_type, url) = resolve_db(db, temp);
            env.insert("FERRUM_DB_TYPE".into(), db_type);
            env.insert("FERRUM_DB_URL".into(), url.clone());
            db_url = Some(url);
        }
        GatewayMode::File { config_yaml } => {
            env.insert("FERRUM_MODE".into(), "file".into());
            // File mode generates its own admin JWT secret internally (read-only
            // API), but setting a secret makes admin tokens testable.
            if !b.omit_admin_jwt_secret {
                env.insert(
                    "FERRUM_ADMIN_JWT_SECRET".into(),
                    identity.jwt_secret.clone(),
                );
            }
            env.insert(
                "FERRUM_ADMIN_JWT_ISSUER".into(),
                identity.jwt_issuer.clone(),
            );
            let path = temp.path().join("ferrum.yaml");
            std::fs::write(&path, config_yaml)?;
            env.insert(
                "FERRUM_FILE_CONFIG_PATH".into(),
                path.to_string_lossy().into_owned(),
            );
            config_path = Some(path);
        }
        GatewayMode::ControlPlane {
            db,
            grpc_listen_addr,
        } => {
            env.insert("FERRUM_MODE".into(), "cp".into());
            if !b.omit_admin_jwt_secret {
                env.insert(
                    "FERRUM_ADMIN_JWT_SECRET".into(),
                    identity.jwt_secret.clone(),
                );
            }
            env.insert(
                "FERRUM_ADMIN_JWT_ISSUER".into(),
                identity.jwt_issuer.clone(),
            );
            env.insert(
                "FERRUM_DB_POLL_INTERVAL".into(),
                b.db_poll_interval_seconds.to_string(),
            );
            // CP/DP gRPC JWT is a separate secret from the admin JWT.
            env.insert(
                "FERRUM_CP_DP_GRPC_JWT_SECRET".into(),
                "ferrum-edge-shared-harness-grpc-secret00".into(),
            );
            let (db_type, url) = resolve_db(db, temp);
            env.insert("FERRUM_DB_TYPE".into(), db_type);
            env.insert("FERRUM_DB_URL".into(), url.clone());
            db_url = Some(url);

            let addr = match grpc_listen_addr {
                Some(a) => a.clone(),
                None => {
                    let port = ephemeral_port_excluding(excluded_ports).await?;
                    format!("127.0.0.1:{port}")
                }
            };
            env.insert("FERRUM_CP_GRPC_LISTEN_ADDR".into(), addr);
        }
        GatewayMode::DataPlane { cp_grpc_urls } => {
            env.insert("FERRUM_MODE".into(), "dp".into());
            if !b.omit_admin_jwt_secret {
                env.insert(
                    "FERRUM_ADMIN_JWT_SECRET".into(),
                    identity.jwt_secret.clone(),
                );
            }
            env.insert(
                "FERRUM_ADMIN_JWT_ISSUER".into(),
                identity.jwt_issuer.clone(),
            );
            env.insert(
                "FERRUM_CP_DP_GRPC_JWT_SECRET".into(),
                "ferrum-edge-shared-harness-grpc-secret00".into(),
            );
            if cp_grpc_urls.is_empty() {
                return Err("mode_dp requires at least one CP gRPC URL".into());
            }
            env.insert("FERRUM_DP_CP_GRPC_URLS".into(), cp_grpc_urls.join(","));
        }
    }

    Ok((env, db_url, config_path))
}

fn resolve_db(db: &DbType, temp: &TempDir) -> (String, String) {
    match db {
        DbType::Sqlite => {
            let path = temp.path().join("test.db");
            (
                "sqlite".to_string(),
                format!("sqlite:{}?mode=rwc", path.to_string_lossy()),
            )
        }
        DbType::Postgres(url) => ("postgres".to_string(), url.clone()),
        DbType::MySql(url) => ("mysql".to_string(), url.clone()),
        DbType::Mongo(url) => ("mongodb".to_string(), url.clone()),
        DbType::Custom { db_type, db_url } => (db_type.clone(), db_url.clone()),
    }
}

/// Env vars that pin a gateway listener port when set via
/// [`TestGatewayBuilder::env`]. Automatic allocations within one spawn attempt
/// must not reuse these values, or a bind-drop-rebind reservation outside the
/// harness can collide with an auto-picked plaintext port (issue: ACME policy
/// path flake — TLS alert bytes on a raw H1 client).
const LISTENER_PORT_ENV_KEYS: &[&str] = &[
    "FERRUM_PROXY_HTTP_PORT",
    "FERRUM_PROXY_HTTPS_PORT",
    "FERRUM_ADMIN_HTTP_PORT",
    "FERRUM_ADMIN_HTTPS_PORT",
];

/// Ports explicitly pinned through [`TestGatewayBuilder::env`] before spawn.
fn collect_env_pinned_ports(extra_env: &[(String, String)]) -> HashSet<u16> {
    let mut pinned = HashSet::new();
    for (key, value) in extra_env {
        if LISTENER_PORT_ENV_KEYS.contains(&key.as_str()) {
            if let Ok(port) = value.parse::<u16>()
                && port != 0
            {
                pinned.insert(port);
            }
        } else if key == "FERRUM_CP_GRPC_LISTEN_ADDR"
            && let Some(port) = parse_listen_addr_port(value)
            && port != 0
        {
            pinned.insert(port);
        }
    }
    pinned
}

/// Every listener port known to the builder before automatic allocation.
/// Explicit CP addresses are part of the mode rather than `extra_env`; raw
/// stream ports embedded in file config are supplied through
/// [`TestGatewayBuilder::reserve_listener_port`].
fn collect_builder_pinned_ports(builder: &TestGatewayBuilder) -> HashSet<u16> {
    let mut pinned = builder.reserved_listener_ports.clone();
    pinned.extend(collect_env_pinned_ports(&builder.extra_env));
    if let GatewayMode::ControlPlane {
        grpc_listen_addr: Some(addr),
        ..
    } = &builder.mode
        && let Some(port) = parse_listen_addr_port(addr)
        && port != 0
    {
        pinned.insert(port);
    }
    pinned
}

fn parse_listen_addr_port(addr: &str) -> Option<u16> {
    let (_, port_str) = addr.rsplit_once(':')?;
    port_str.parse().ok()
}

/// Lease a port until test-process exit, releasing its socket for a gateway.
/// The `max_attempts` loop still covers residual collisions with OS users that
/// do not participate in the registry.
pub async fn ephemeral_port() -> Result<u16, std::io::Error> {
    crate::scaffolding::ports::unbound_tcp_port()
}

/// A non-ephemeral port kept bound until the caller hands it over.
///
/// The registry lease survives socket release; holding the socket additionally
/// excludes unrelated OS users until the child's spawn call.
pub struct HeldEphemeralPort {
    /// The held port.
    pub port: u16,
    _listener: TcpListener,
}

/// Like [`ephemeral_port_excluding`], but keeps the listener bound. Drop the
/// return value immediately before spawning the process that binds the port.
pub async fn hold_ephemeral_port_excluding(
    excluded: &mut HashSet<u16>,
) -> Result<HeldEphemeralPort, std::io::Error> {
    const MAX_ATTEMPTS: u32 = 50;
    for _ in 0..MAX_ATTEMPTS {
        let reservation = crate::scaffolding::ports::reserve_port().await?;
        let port = reservation.port;
        if excluded.contains(&port) {
            // Keep excluded candidates leased so the next attempt advances.
            reservation.drop_and_take_port();
            continue;
        }
        excluded.insert(port);
        return Ok(HeldEphemeralPort {
            port,
            _listener: reservation.into_listener(),
        });
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        "exhausted held ephemeral port allocation while excluding pinned ports",
    ))
}

/// Like [`ephemeral_port`], but never returns a port already present in
/// `excluded`. On success, inserts the chosen port into `excluded` so later
/// allocations in the same spawn attempt stay distinct.
pub async fn ephemeral_port_excluding(excluded: &mut HashSet<u16>) -> Result<u16, std::io::Error> {
    const MAX_ATTEMPTS: u32 = 50;
    for _ in 0..MAX_ATTEMPTS {
        let port = ephemeral_port().await?;
        if excluded.contains(&port) {
            continue;
        }
        excluded.insert(port);
        return Ok(port);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        "exhausted ephemeral port allocation while excluding pinned ports",
    ))
}

/// Field that `/health` emits only in the authenticated (detail) tier. The
/// unauthenticated tier is exactly `{"status": …, "ready": …}`, so seeing this
/// key proves the responder accepted our per-instance credential.
///
/// Keep in sync with the `/health` handler in `src/admin/mod.rs`, which sets
/// `cached_config` unconditionally in every serving mode (including DP before
/// its first CP snapshot, where it reports `available: false`) and returns the
/// full body only when `observability_detail_allowed` is true.
const HEALTH_DETAIL_TIER_MARKER: &str = "cached_config";

/// One ownership probe against an admin port. `Ok` means the responder is the
/// process holding `observability_token` *and* it reports `ready`.
///
/// Errors describe why the probe failed without ever echoing the credential.
/// The `/health` body is also not echoed wholesale: on a foreign gateway it
/// belongs to an unrelated test, and reproducing it here would be confusing
/// rather than diagnostic.
async fn probe_gateway_identity_once(
    client: &Client,
    admin_port: u16,
    observability_token: &str,
) -> Result<(), String> {
    let health_url = format!("http://127.0.0.1:{}/health", admin_port);
    let response = client
        .get(&health_url)
        .header("Authorization", format!("Bearer {observability_token}"))
        .send()
        .await
        .map_err(|err| err.to_string())?;
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    let value: serde_json::Value = serde_json::from_str(&body)
        .map_err(|err| format!("HTTP {status}: /health body was not JSON ({err})"))?;
    if value.get(HEALTH_DETAIL_TIER_MARKER).is_none() {
        return Err(format!(
            "HTTP {status}: /health answered in the unauthenticated tier — the listener on \
             this port did not accept this instance's credential, so it is not the spawned child"
        ));
    }
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }
    if value.get("ready").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(format!(
            "HTTP {status}: identified gateway is not ready yet"
        ));
    }
    Ok(())
}

/// Poll [`probe_gateway_identity_once`] until it succeeds or the deadline
/// expires, optionally failing fast when the spawned child exits first.
///
/// Passing the child is what keeps a partial bind from looking like success: a
/// gateway that binds the admin listener and then dies during
/// `wait_for_start_signals` releases the port, and without this check the loop
/// would keep polling whatever claims it next until the full timeout elapses.
/// A successful health response is re-checked against `Child::try_wait`
/// before returning so a foreign full-detail responder cannot win while this
/// child is concurrently exiting.
async fn wait_for_gateway_identity(
    admin_port: u16,
    observability_token: &str,
    timeout: Duration,
    mut child: Option<&mut Child>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // No idle pooling: every probe opens a fresh connection, so it observes
    // whichever listener owns the admin port *now*. A pooled keep-alive
    // connection stays attached to the responder that accepted it, so a
    // foreign process that answered an early probe and then released the port
    // could otherwise keep answering every later probe until the deadline.
    // (The bespoke spawners this replaced renewed their client every 1 s.)
    let client = Client::builder()
        .timeout(Duration::from_secs(2))
        .pool_max_idle_per_host(0)
        .build()?;
    let deadline = Instant::now() + timeout;
    let mut last_observation = String::from("no response yet");
    loop {
        if let Some(child) = child.as_deref_mut() {
            fail_if_child_exited(child, admin_port, &last_observation)?;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "gateway did not prove readiness on admin port {admin_port} within {timeout:?} \
                 (last observation: {last_observation})"
            )
            .into());
        }
        match probe_gateway_identity_once(&client, admin_port, observability_token).await {
            Ok(()) => {
                last_observation = "authenticated /health ready".to_string();
                if let Some(child) = child.as_deref_mut() {
                    fail_if_child_exited(child, admin_port, &last_observation)?;
                }
                return Ok(());
            }
            Err(observation) => last_observation = observation,
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn fail_if_child_exited(
    child: &mut Child,
    admin_port: u16,
    last_observation: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match child.try_wait() {
        Ok(None) => Ok(()),
        Ok(Some(status)) => Err(format!(
            "gateway process exited with {status} before proving ownership of admin \
             port {admin_port} (last observation: {last_observation})"
        )
        .into()),
        Err(err) => Err(format!(
            "could not confirm gateway process is still alive on admin port {admin_port} \
             (try_wait failed: {err}; last observation: {last_observation})"
        )
        .into()),
    }
}

/// Ownership probe without a child handle — for callers that only hold the
/// admin port and the instance token (post-startup re-checks, and the
/// foreign-listener regression tests). This is readiness, not JWT ownership.
pub async fn probe_gateway_identity(
    admin_port: u16,
    observability_token: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    wait_for_gateway_identity(admin_port, observability_token, timeout, None).await
}

/// Health-only readiness barrier bound to a bespoke spawner's `child`.
///
/// This is the testing rules' *explicit health-only alternative* to
/// [`wait_for_owned_gateway_identity`], and the same wait [`TestGateway`]
/// takes when admin-auth verification is off. It succeeds once the admin port
/// answers `/health` in the authenticated detail tier for
/// `observability_token` with `ready: true`, and fails as soon as
/// `Child::try_wait` reports that `child` exited: before every probe and
/// again after a successful one.
///
/// It is readiness, **not** JWT ownership. `/health` detail is also granted by
/// `FERRUM_METRICS_ALLOWED_CIDRS`, so a foreign gateway with a matching CIDR
/// grant can satisfy it. Spawners that can mint a [`SpawnedGatewayIdentity`]
/// should prefer [`wait_for_owned_gateway_identity`].
///
/// Callers that dial a TCP listener afterwards share one deadline with
/// [`wait_for_child_tcp_accept`] so the second stage cannot extend `timeout`.
pub async fn wait_for_child_gateway_readiness(
    child: &mut Child,
    admin_port: u16,
    observability_token: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    wait_for_gateway_identity(admin_port, observability_token, timeout, Some(child)).await
}

/// Poll `127.0.0.1:port` with a raw TCP connect until it accepts, bound to
/// `child`: `Child::try_wait` runs before every connect and again after a
/// successful one, so a child that died after proving readiness fails instead
/// of handing the caller whatever listener claimed its released port. Fails
/// without connecting once `deadline` (normally the one shared with
/// [`wait_for_child_gateway_readiness`]) has passed.
///
/// A TCP accept proves nothing about identity on its own; call this only
/// after [`wait_for_child_gateway_readiness`] or
/// [`wait_for_owned_gateway_identity`] succeeded for the same `child`.
pub async fn wait_for_child_tcp_accept(
    child: &mut Child,
    port: u16,
    deadline: Instant,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    wait_for_tcp_port_inner("listener", port, deadline, Some(child)).await
}

/// Fail-fast ownership barrier for a spawned child.
///
/// Couples authenticated `/health` readiness and JWT-only `GET /proxies` to
/// the same `Child`. A foreign gateway granted full `/health` detail by
/// `FERRUM_METRICS_ALLOWED_CIDRS` cannot satisfy the unique per-attempt JWT.
/// `Child::try_wait` runs before probes, after health success, while waiting on
/// `/proxies`, and immediately before returning success.
pub async fn wait_for_owned_gateway_identity(
    child: &mut Child,
    admin_port: u16,
    identity: &SpawnedGatewayIdentity,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let deadline = Instant::now() + timeout;
    wait_for_gateway_identity(
        admin_port,
        &identity.observability_token,
        timeout,
        Some(child),
    )
    .await?;
    fail_if_child_exited(
        child,
        admin_port,
        "authenticated /health ready; waiting for JWT /proxies",
    )?;
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    wait_for_admin_auth_inner(admin_port, &identity.auth_header(), remaining, Some(child)).await?;
    fail_if_child_exited(
        child,
        admin_port,
        "authenticated /health ready; JWT /proxies accepted",
    )
}

async fn wait_for_admin_auth_inner(
    admin_port: u16,
    auth_header: &str,
    timeout: Duration,
    mut child: Option<&mut Child>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let auth_url = format!("http://127.0.0.1:{}/proxies", admin_port);
    let client = Client::builder().timeout(Duration::from_secs(2)).build()?;
    let deadline = Instant::now() + timeout;
    let mut last_observation = String::from("no response yet");
    loop {
        if let Some(child) = child.as_deref_mut() {
            fail_if_child_exited(child, admin_port, &last_observation)?;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "gateway admin JWT did not validate on port {} within {:?} (last observation: {})",
                admin_port, timeout, last_observation
            )
            .into());
        }
        match client
            .get(&auth_url)
            .header("Authorization", auth_header)
            .send()
            .await
        {
            Ok(r) => {
                let status = r.status();
                // Drain the body so the connection can close, but never echo it:
                // a foreign listener may be serving another test's admin data.
                let _ = r.bytes().await;
                if status.as_u16() == 200 {
                    last_observation = "HTTP 200 on GET /proxies".to_string();
                    if let Some(child) = child.as_deref_mut() {
                        fail_if_child_exited(child, admin_port, &last_observation)?;
                    }
                    return Ok(());
                }
                last_observation = format!("HTTP {status} on GET /proxies");
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(err) => {
                last_observation = err.to_string();
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
}

/// Poll a TCP accept until the absolute `deadline`. The caller's `Instant` is
/// compared directly, never re-derived from a sampled remaining duration, so a
/// shared deadline cannot be extended by the time between the caller's read
/// and this loop's first check.
async fn wait_for_tcp_port_inner(
    label: &str,
    port: u16,
    deadline: Instant,
    mut child: Option<&mut Child>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Diagnostic only: the budget left when this stage started.
    let budget = deadline.saturating_duration_since(Instant::now());
    let mut last_err: Option<std::io::Error> = None;
    loop {
        if let Some(child) = child.as_deref_mut() {
            match child.try_wait() {
                Ok(None) => {}
                Ok(Some(status)) => {
                    return Err(format!(
                        "gateway process exited with {status} before its {label} port {port} \
                         accepted TCP connections"
                    )
                    .into());
                }
                Err(err) => {
                    return Err(format!(
                        "could not confirm gateway process is still alive while waiting for \
                         its {label} port {port} (try_wait failed: {err})"
                    )
                    .into());
                }
            }
        }
        if Instant::now() >= deadline {
            let observation = last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no response yet".to_string());
            return Err(format!(
                "gateway {label} port {port} did not accept TCP connections before the shared \
                 deadline ({budget:?} remained when this stage started; last observation: \
                 {observation})"
            )
            .into());
        }
        match TcpStream::connect(("127.0.0.1", port)).await {
            Ok(stream) => {
                drop(stream);
                // A child that died between the pre-connect check and this
                // accept no longer owns the port: the accept may belong to a
                // listener that claimed it after the child released it.
                if let Some(child) = child.as_deref_mut() {
                    match child.try_wait() {
                        Ok(None) => {}
                        Ok(Some(status)) => {
                            return Err(format!(
                                "gateway process exited with {status} while its {label} port \
                                 {port} accepted a TCP connection; that accept may belong to \
                                 another listener"
                            )
                            .into());
                        }
                        Err(err) => {
                            return Err(format!(
                                "could not confirm gateway process is still alive after its \
                                 {label} port {port} accepted a TCP connection (try_wait \
                                 failed: {err})"
                            )
                            .into());
                        }
                    }
                }
                return Ok(());
            }
            Err(err) => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

fn parse_port_override(
    env: &HashMap<String, String>,
    key: &str,
    fallback: u16,
) -> Result<u16, std::io::Error> {
    match env.get(key) {
        Some(raw) => raw.parse::<u16>().map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid {key} override '{raw}': {err}"),
            )
        }),
        None => Ok(fallback),
    }
}

fn preserve_base_env(cmd: &mut Command) {
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LD_LIBRARY_PATH",
        "DYLD_LIBRARY_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "LLVM_PROFILE_FILE",
        "LLVM_PROFILE_MERGER_POOL_SIZE",
    ] {
        if let Ok(value) = std::env::var(key) {
            cmd.env(key, value);
        }
    }
    for (key, value) in std::env::vars() {
        if key.starts_with("LC_") && key != "LC_ALL" && key != "LC_CTYPE" {
            cmd.env(key, value);
        }
    }
}

fn explicit_binary_candidates() -> [Option<PathBuf>; 2] {
    ["FERRUM_EDGE_TEST_BIN", "CARGO_BIN_EXE_ferrum-edge"]
        .map(|key| std::env::var_os(key).map(PathBuf::from))
}

pub fn explicit_test_binary() -> Option<PathBuf> {
    explicit_binary_candidates()
        .into_iter()
        .flatten()
        .find(|path| path.exists())
}

/// Pure resolution behind [`locate_binary`]. `explicit` holds the
/// `FERRUM_EDGE_TEST_BIN` and `CARGO_BIN_EXE_ferrum-edge` candidates in that
/// order. An existing `FERRUM_EDGE_TEST_BIN` always wins. Then
/// `<root>/target/release/ferrum-edge` if `prefer_release`, then an existing
/// `CARGO_BIN_EXE_ferrum-edge`, then `<root>/target/debug/ferrum-edge`, then
/// the release build.
///
/// Cargo sets `CARGO_BIN_EXE_ferrum-edge` at runtime under every
/// `cargo test`, pointing at the test profile's build (`target/debug` unless
/// a profile says otherwise). It must not outrank the release build a load
/// test asks for: when it did, the scheduled 30k-proxy scale and 10k load
/// stress tests measured the debug gateway while CI built a release one.
pub fn select_gateway_binary(
    explicit: &[Option<PathBuf>],
    root: &Path,
    prefer_release: bool,
) -> Option<PathBuf> {
    fn existing_path(path: &Option<PathBuf>) -> Option<&PathBuf> {
        path.as_ref().filter(|path| path.exists())
    }
    let mut existing = explicit.iter().map(existing_path);
    let operator = existing.next().flatten();
    let cargo_built = existing.flatten().next();
    if let Some(path) = operator {
        return Some(path.clone());
    }

    let debug = root.join("target/debug/ferrum-edge");
    let release = root.join("target/release/ferrum-edge");
    if prefer_release && release.exists() {
        return Some(release);
    }
    if let Some(path) = cargo_built {
        return Some(path.clone());
    }
    [debug, release].into_iter().find(|path| path.exists())
}

/// Locate the built `ferrum-edge` binary. Preference order:
/// 1. `FERRUM_EDGE_TEST_BIN`, when an outer harness wants an explicit binary.
/// 2. `target/release/ferrum-edge` if `prefer_release` (load tests).
/// 3. `CARGO_BIN_EXE_ferrum-edge`, the binary Cargo built for this test run
///    (set at runtime by `cargo test`; instrumented under coverage).
/// 4. `target/debug/ferrum-edge` (normal).
/// 5. `target/release/ferrum-edge` as a fallback.
///
/// Bespoke functional spawners must resolve through this function or
/// [`gateway_binary_path`], never a fixed `target/` path: local
/// `scripts/coverage.sh --functional` selects its instrumented binary only
/// through `FERRUM_EDGE_TEST_BIN` (issue #6379).
pub fn locate_binary(
    prefer_release: bool,
) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    select_gateway_binary(
        &explicit_binary_candidates(),
        Path::new("."),
        prefer_release,
    )
    .ok_or_else(|| {
        "ferrum-edge binary not found. Run `cargo build --bin ferrum-edge` first.".into()
    })
}

/// The `ferrum-edge` binary a bespoke functional spawner launches, resolved
/// exactly like [`TestGateway`] (see [`locate_binary`]). When no binary exists
/// it returns the release path so the spawn error names a concrete file.
pub fn gateway_binary_path() -> PathBuf {
    locate_binary(false).unwrap_or_else(|_| PathBuf::from("./target/release/ferrum-edge"))
}

fn skip_gateway_build_enabled() -> bool {
    std::env::var_os("FERRUM_SKIP_GATEWAY_BUILD").is_some_and(|v| !v.is_empty() && v != "0")
}

/// Environment variables `cargo test` injects for the running test crate.
///
/// Forwarding them into a nested `cargo build` changes the parent environment
/// that Cargo compares against build-script `cargo:rerun-if-env-changed`
/// records (notably `ring`'s `build.rs`, which registers `OUT_DIR`,
/// `CARGO_MANIFEST_DIR`, and `CARGO_PKG_*`). That invalidates a prebuilt
/// release fingerprint and forces a full 30+ minute fat-LTO rebuild of `ring`
/// and every TLS/HTTP/DB dependent inside the test process (issue #4116).
fn is_nested_cargo_test_env_key(name: &str) -> bool {
    matches!(
        name,
        "OUT_DIR"
            | "CARGO"
            | "CARGO_CRATE_NAME"
            | "CARGO_MANIFEST_DIR"
            | "CARGO_MANIFEST_PATH"
            | "CARGO_MANIFEST_LINKS"
            | "CARGO_PRIMARY_PACKAGE"
            | "CARGO_TARGET_TMPDIR"
    ) || name.starts_with("CARGO_PKG_")
        || name.starts_with("CARGO_BIN_EXE_")
}

fn nested_cargo_command() -> Command {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| std::ffi::OsString::from("cargo"));
    let mut cmd = Command::new(cargo);
    for (key, _) in std::env::vars_os() {
        if let Some(name) = key.to_str()
            && is_nested_cargo_test_env_key(name)
        {
            cmd.env_remove(&key);
        }
    }
    cmd
}

#[derive(Debug, PartialEq, Eq)]
enum ReleaseBuildPlan {
    Skip,
    Build,
}

fn plan_release_gateway_build(
    operator_bin: Option<&Path>,
    skip_gateway_build: bool,
    root: &Path,
) -> Result<ReleaseBuildPlan, String> {
    if operator_bin.is_some_and(Path::exists) {
        return Ok(ReleaseBuildPlan::Skip);
    }
    if skip_gateway_build {
        let release = root.join("target/release/ferrum-edge");
        if !release.exists() {
            return Err(
                "FERRUM_SKIP_GATEWAY_BUILD set but release ferrum-edge binary not found at \
                 ./target/release/ferrum-edge. Run `cargo build --release --bin ferrum-edge` first."
                    .to_string(),
            );
        }
        return Ok(ReleaseBuildPlan::Skip);
    }
    Ok(ReleaseBuildPlan::Build)
}

/// Build the gateway binary at most once per test-binary process. Parallel
/// tests share the result via `OnceLock`.
///
/// Always invokes `cargo build --bin ferrum-edge` — cargo's own incremental
/// build is a no-op (~100ms) when nothing has changed, and guarantees that
/// tests never run against a stale binary after a source edit. Callers that
/// want to skip the build entirely (e.g. when the binary was built by an
/// outer CI step) can opt out via [`TestGatewayBuilder::skip_auto_build`].
///
/// Setting `FERRUM_SKIP_GATEWAY_BUILD=1` short-circuits the cargo invocation
/// globally — used in CI when a prebuilt binary has already been downloaded
/// into `target/debug/` (or `target/release/`) by an upstream job. With
/// nextest (one process per test) that single env var saves N cargo
/// fingerprint checks per shard, where N is the number of tests.
///
/// Exposed publicly so functional tests with their own subprocess helpers
/// (rather than [`TestGateway`]) share the same skip-build contract without
/// duplicating the env-var + path-existence dance.
pub fn ensure_gateway_built() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    static RESULT: OnceLock<Result<(), String>> = OnceLock::new();
    let result = RESULT.get_or_init(|| -> Result<(), String> {
        if explicit_test_binary().is_some() {
            return Ok(());
        }

        if skip_gateway_build_enabled() {
            let debug = PathBuf::from("./target/debug/ferrum-edge");
            let release = PathBuf::from("./target/release/ferrum-edge");
            if !debug.exists() && !release.exists() {
                return Err(
                    "FERRUM_SKIP_GATEWAY_BUILD set but ferrum-edge binary not found in \
                     ./target/debug/ or ./target/release/"
                        .to_string(),
                );
            }
            return Ok(());
        }
        let status = nested_cargo_command()
            .args(["build", "--bin", "ferrum-edge"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("cargo build spawn failed: {e}"))?;
        if !status.success() {
            return Err(format!("cargo build --bin ferrum-edge failed: {}", status));
        }
        Ok(())
    });
    match result {
        Ok(()) => Ok(()),
        Err(msg) => Err(msg.clone().into()),
    }
}

/// Build the release gateway binary at most once per test-binary process.
///
/// Used by scale and load-stress harnesses that benchmark the release binary.
/// Unlike [`ensure_gateway_built`], this never short-circuits on Cargo's
/// runtime `CARGO_BIN_EXE_ferrum-edge` (which points at the debug test build,
/// PR #7463), and when `FERRUM_SKIP_GATEWAY_BUILD=1` is set it requires
/// `./target/release/ferrum-edge` specifically instead of accepting a debug
/// build. When it does invoke `cargo build --release --bin ferrum-edge`, it
/// strips `cargo test`'s injected package env vars via [`nested_cargo_command`]
/// so a prebuilt release binary stays a fast fingerprint no-op instead of
/// invalidating `ring`'s build script and triggering a full fat-LTO rebuild
/// (issue #4116).
pub fn ensure_release_gateway_built() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    static RESULT: OnceLock<Result<(), String>> = OnceLock::new();
    let result = RESULT.get_or_init(|| -> Result<(), String> {
        let operator_bin = std::env::var_os("FERRUM_EDGE_TEST_BIN").map(PathBuf::from);
        let plan = plan_release_gateway_build(
            operator_bin.as_deref(),
            skip_gateway_build_enabled(),
            Path::new("."),
        )?;
        if plan == ReleaseBuildPlan::Skip {
            return Ok(());
        }
        let status = nested_cargo_command()
            .args(["build", "--release", "--bin", "ferrum-edge"])
            .status()
            .map_err(|e| format!("cargo build spawn failed: {e}"))?;
        if !status.success() {
            return Err(format!(
                "cargo build --release --bin ferrum-edge failed: {status}"
            ));
        }
        Ok(())
    });
    match result {
        Ok(()) => Ok(()),
        Err(msg) => Err(msg.clone().into()),
    }
}

/// Maximum bytes of captured gateway output retained in spawn-failure errors.
const GATEWAY_CAPTURE_DIAGNOSTIC_MAX_BYTES: usize = 16 * 1024;

/// Scrub secrets and bound captured gateway logs for harness failure diagnostics.
///
/// Redacts URL userinfo before replacing every provided non-empty secret (empty
/// strings are skipped because replacing them would corrupt the entire capture)
/// (`scheme://user:pass@host`), and keeps only the trailing
/// `GATEWAY_CAPTURE_DIAGNOSTIC_MAX_BYTES` so hosted CI stays actionable without
/// dumping unbounded child output.
pub fn scrub_gateway_capture_for_diagnostics(raw: &str, secrets: &[&str]) -> String {
    // Preserve URL delimiters until userinfo has been removed: a short caller
    // secret such as `/`, `:`, or `@` could otherwise make the URL unrecognizable.
    let mut text = scrub_url_userinfo_in_text(raw);
    for secret in secrets {
        if !secret.is_empty() {
            text = text.replace(secret, "***");
        }
    }
    truncate_utf8_suffix(&text, GATEWAY_CAPTURE_DIAGNOSTIC_MAX_BYTES)
}

fn scrub_url_userinfo_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(scheme_rel) = rest.find("://") {
        let after_scheme = scheme_rel + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        match tail.find('@') {
            Some(at_rel)
                if !tail[..at_rel].is_empty()
                    && !tail[..at_rel].contains('/')
                    && !tail[..at_rel].contains(|c: char| c.is_whitespace()) =>
            {
                out.push_str("***");
                rest = &tail[at_rel..];
            }
            _ => {
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

fn truncate_utf8_suffix(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    format!("…[truncated]…\n{}", &text[start..])
}

#[cfg(test)]
mod port_allocation_tests {
    use super::*;

    #[tokio::test]
    async fn ephemeral_port_excluding_skips_pinned_port() {
        let mut excluded = HashSet::from([42424u16]);
        let port = ephemeral_port_excluding(&mut excluded)
            .await
            .expect("allocate excluding pinned port");
        assert_ne!(port, 42424, "must not reuse an env-pinned listener port");
        assert!(excluded.contains(&port));
    }

    #[tokio::test]
    async fn ephemeral_port_excluding_keeps_allocations_distinct() {
        let mut excluded = HashSet::new();
        let first = ephemeral_port_excluding(&mut excluded)
            .await
            .expect("first allocation");
        let second = ephemeral_port_excluding(&mut excluded)
            .await
            .expect("second allocation");
        assert_ne!(first, second, "ports within one spawn attempt must differ");
    }

    #[test]
    fn collect_env_pinned_ports_reads_listener_overrides() {
        let extra_env = vec![
            ("FERRUM_PROXY_HTTPS_PORT".to_string(), "3443".to_string()),
            (
                "FERRUM_CP_GRPC_LISTEN_ADDR".to_string(),
                "127.0.0.1:9090".to_string(),
            ),
            ("FERRUM_PROXY_HTTP_PORT".to_string(), "0".to_string()),
        ];
        let pinned = collect_env_pinned_ports(&extra_env);
        assert_eq!(pinned, HashSet::from([3443, 9090]));
    }

    #[test]
    fn collect_builder_pinned_ports_includes_mode_and_reserved_listeners() {
        let builder = TestGateway::builder()
            .mode_cp(DbType::Sqlite, Some("127.0.0.1:9443".to_string()))
            .reserve_listener_port(7443)
            .reserve_listener_port(0)
            .env("FERRUM_PROXY_HTTPS_PORT", "3443");
        let pinned = collect_builder_pinned_ports(&builder);
        assert_eq!(pinned, HashSet::from([3443, 7443, 9443]));
    }

    /// Deterministic classification: only the gateway's own listener-bind
    /// failure counts as a retryable port race.
    #[test]
    fn listener_addr_in_use_classification_is_structural() {
        // Real shape: a JSON tracing record whose `fields.message` is the
        // gateway's listener-task failure carrying the OS error.
        let record = r#"{"timestamp":"2026-08-05T00:00:00Z","level":"ERROR","fields":{"message":"Gateway listener task 'proxy_https' failed: Address already in use (os error 98)"},"target":"ferrum_edge::modes::file"}"#;
        assert!(captured_output_reports_listener_addr_in_use(record));

        // Stream-listener bind failures are the same class.
        let stream = r#"{"level":"ERROR","fields":{"message":"Stream listener(s) failed to bind:\n  tcp 9000: Address already in use (os error 48)"}}"#;
        assert!(captured_output_reports_listener_addr_in_use(stream));

        // A DIFFERENT deterministic failure must not be retried.
        let config_error = r#"{"level":"ERROR","fields":{"message":"Configuration validation failed: 1 invalid upstream reference(s) found"}}"#;
        assert!(!captured_output_reports_listener_addr_in_use(config_error));

        // A listener message without the address-in-use cause is not a port race.
        let other_bind = r#"{"level":"ERROR","fields":{"message":"Gateway listener task 'proxy_https' failed: Permission denied (os error 13)"}}"#;
        assert!(!captured_output_reports_listener_addr_in_use(other_bind));

        // The phrase appearing in operator-controlled DATA must not classify:
        // it is not the record's own message.
        let data_only = r#"{"level":"INFO","fields":{"message":"Configuration loaded"},"config":"Gateway listener task Address already in use"}"#;
        assert!(!captured_output_reports_listener_addr_in_use(data_only));

        // ...and neither must a body/echo field that merely quotes it.
        let echoed = r#"{"level":"INFO","fields":{"message":"proxy response","body":"Gateway listener task 'x' failed: Address already in use"}}"#;
        assert!(!captured_output_reports_listener_addr_in_use(echoed));

        // The pre-subscriber bootstrap path is plain text, and still needs BOTH
        // markers on the same line.
        assert!(captured_output_reports_listener_addr_in_use(
            "Gateway listener task failed: Address already in use (os error 98)"
        ));
        assert!(!captured_output_reports_listener_addr_in_use(
            "Address already in use"
        ));
        assert!(!captured_output_reports_listener_addr_in_use(""));
    }

    /// Issue #4972: `flip_ready_off_on_listener_failure` keeps its message
    /// fixed and puts the cause in a sibling `error` field, so a classifier
    /// that only reads `fields.message` calls a lost admin-port race
    /// `listener_addr_in_use=false` and the caller panics instead of retrying.
    #[test]
    fn listener_addr_in_use_classification_reads_the_structured_error_field() {
        // Verbatim shape of the CP admin listener failure captured in CI.
        let admin_race = r#"{"timestamp":"2026-09-09T00:00:00Z","level":"ERROR","fields":{"message":"Serving listener task exited with an error; marked serving degraded and flipped readiness to not-ready","listener":"CP admin HTTP listener","error":"Address already in use (os error 98)"},"target":"ferrum_edge::startup"}"#;
        assert!(captured_output_reports_listener_addr_in_use(admin_race));

        // The same listener failure with a DIFFERENT cause stays deterministic.
        let denied = r#"{"level":"ERROR","fields":{"message":"Serving listener task exited with an error; marked serving degraded and flipped readiness to not-ready","listener":"CP admin HTTP listener","error":"Permission denied (os error 13)"}}"#;
        assert!(!captured_output_reports_listener_addr_in_use(denied));

        // An `error` field alone does not classify: the record's own message
        // must still be a gateway-authored listener failure.
        let unrelated = r#"{"level":"ERROR","fields":{"message":"Configuration validation failed: 1 invalid upstream reference(s) found","error":"Address already in use (os error 98)"}}"#;
        assert!(!captured_output_reports_listener_addr_in_use(unrelated));

        // Neither does a record with no message at all.
        let messageless = r#"{"level":"ERROR","fields":{"listener":"CP admin HTTP listener","error":"Address already in use (os error 98)"}}"#;
        assert!(!captured_output_reports_listener_addr_in_use(messageless));
    }

    /// The retry budget callers share: a classified port race is re-rolled
    /// only while a later attempt remains, and nothing else is ever re-rolled.
    #[test]
    fn retryable_port_race_is_bounded_to_the_classified_race() {
        let race = GatewaySpawnFailure {
            listener_addr_in_use: true,
            detail: "port race".to_string(),
        };
        assert!(race.is_retryable_port_race(1, 3));
        assert!(race.is_retryable_port_race(2, 3));
        // The final attempt surfaces its diagnostic rather than being consumed.
        assert!(!race.is_retryable_port_race(3, 3));
        assert!(!race.is_retryable_port_race(1, 1));

        let deterministic = GatewaySpawnFailure {
            listener_addr_in_use: false,
            detail: "Configuration validation failed".to_string(),
        };
        assert!(!deterministic.is_retryable_port_race(1, 3));
    }

    #[tokio::test]
    async fn held_ephemeral_port_cannot_be_stolen_until_dropped() {
        let mut excluded = HashSet::new();
        let hold = hold_ephemeral_port_excluding(&mut excluded)
            .await
            .expect("hold ephemeral port");
        let port = hold.port;
        assert!(excluded.contains(&port));
        assert!(
            TcpListener::bind_test(("127.0.0.1", port)).await.is_err(),
            "a held reservation must keep the port from being stolen"
        );
        drop(hold);
        TcpListener::bind_test(("127.0.0.1", port))
            .await
            .expect("released port must be bindable again");
    }

    #[tokio::test]
    async fn held_ephemeral_ports_are_distinct() {
        let mut excluded = HashSet::new();
        let first = hold_ephemeral_port_excluding(&mut excluded)
            .await
            .expect("first hold");
        let second = hold_ephemeral_port_excluding(&mut excluded)
            .await
            .expect("second hold");
        assert_ne!(first.port, second.port);
    }
}

#[cfg(test)]
mod ownership_proof_tests {
    use super::*;
    use std::process::{Command, Stdio};
    #[cfg(unix)]
    use std::sync::Arc;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone)]
    enum FakeAdminBehavior {
        /// Full `/health` detail for every caller (CIDR grant) and 401 on
        /// JWT-only `GET /proxies`.
        CidrHealthJwtRejected,
        /// Full `/health` detail (CIDR grant) and a non-401 non-success
        /// `GET /proxies` — must not count as JWT ownership.
        CidrHealthProxiesNonSuccess,
        /// The first `/health` request SIGKILLs `pid` and waits until it has
        /// exited before answering with full detail; then 200 on `/proxies`.
        #[cfg(unix)]
        KillChildThenHealth { pid: u32, killed: Arc<AtomicBool> },
    }

    /// SIGKILL `pid` and wait until it has exited, without reaping it.
    ///
    /// `kill` only queues the signal: the child becomes waitable once the
    /// kernel schedules its exit, which on a loaded runner can lag behind the
    /// fake `/health` response and the harness's post-health `try_wait`.
    /// `waitid(WNOWAIT)` blocks until that exit but leaves the status for the
    /// harness's own `Child::try_wait` to collect, so the response is sent
    /// strictly after the child is dead.
    #[cfg(unix)]
    async fn kill_and_await_exit(pid: u32) {
        tokio::task::spawn_blocking(move || {
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            loop {
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        pid as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT,
                    )
                };
                if rc == 0 {
                    return;
                }
                let err = std::io::Error::last_os_error();
                assert_eq!(
                    err.kind(),
                    std::io::ErrorKind::Interrupted,
                    "waitid on killed child {pid} failed: {err}"
                );
            }
        })
        .await
        .expect("kill-and-wait task");
    }

    async fn spawn_fake_admin(behavior: FakeAdminBehavior) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind fake admin");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let behavior = behavior.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        match stream.read(&mut chunk).await {
                            Ok(0) => break,
                            Ok(n) => {
                                request.extend_from_slice(&chunk[..n]);
                                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => return,
                        }
                    }
                    let request = String::from_utf8_lossy(&request).into_owned();
                    let is_proxies = request.lines().next().unwrap_or("").contains(" /proxies");
                    #[cfg(unix)]
                    if !is_proxies
                        && let FakeAdminBehavior::KillChildThenHealth { pid, killed } = &behavior
                        && !killed.swap(true, Ordering::SeqCst)
                    {
                        kill_and_await_exit(*pid).await;
                    }
                    let body = if is_proxies {
                        match &behavior {
                            FakeAdminBehavior::CidrHealthJwtRejected => {
                                r#"{"error":"Token verification failed: InvalidSignature"}"#
                            }
                            FakeAdminBehavior::CidrHealthProxiesNonSuccess => {
                                r#"{"error":"internal"}"#
                            }
                            #[cfg(unix)]
                            FakeAdminBehavior::KillChildThenHealth { .. } => "[]",
                        }
                    } else {
                        r#"{"status":"ok","ready":true,"cached_config":{"available":true}}"#
                    };
                    let status = if is_proxies {
                        match &behavior {
                            FakeAdminBehavior::CidrHealthJwtRejected => "401 Unauthorized",
                            FakeAdminBehavior::CidrHealthProxiesNonSuccess => {
                                "500 Internal Server Error"
                            }
                            #[cfg(unix)]
                            FakeAdminBehavior::KillChildThenHealth { .. } => "200 OK",
                        }
                    } else {
                        "200 OK"
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        (port, handle)
    }

    #[test]
    fn minted_admin_jwt_secret_meets_repository_minimum() {
        let identity = SpawnedGatewayIdentity::mint("sse");
        assert!(identity.jwt_secret.len() >= 32);
        assert!(!identity.jwt_secret.is_empty());
        assert!(!identity.jwt_issuer.is_empty());
    }

    #[tokio::test]
    async fn jwt_ownership_rejects_cidr_granted_foreign_health() {
        let (port, listener) = spawn_fake_admin(FakeAdminBehavior::CidrHealthJwtRejected).await;
        let identity = SpawnedGatewayIdentity::mint("cidr-foreign");
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn live child");

        let err =
            wait_for_owned_gateway_identity(&mut child, port, &identity, Duration::from_secs(2))
                .await
                .expect_err("CIDR-granted /health must not satisfy unique JWT /proxies");
        let err = err.to_string();
        assert!(
            err.contains("GET /proxies") || err.contains("401") || err.contains("JWT"),
            "error should name the JWT-only proof, got: {err}"
        );
        assert!(
            !err.contains(&identity.jwt_secret) && !err.contains(&identity.observability_token),
            "diagnostics must not echo credentials: {err}"
        );

        let _ = child.kill();
        let _ = child.wait();
        listener.abort();
    }

    #[tokio::test]
    async fn jwt_ownership_rejects_non_success_foreign_proxies() {
        let (port, listener) =
            spawn_fake_admin(FakeAdminBehavior::CidrHealthProxiesNonSuccess).await;
        let identity = SpawnedGatewayIdentity::mint("proxies-non-success");
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn live child");

        let err =
            wait_for_owned_gateway_identity(&mut child, port, &identity, Duration::from_secs(2))
                .await
                .expect_err("HTTP 500 on GET /proxies must not satisfy JWT ownership");
        let err = err.to_string();
        assert!(
            err.contains("GET /proxies") && err.contains("500"),
            "error should name the unsuccessful JWT proof, got: {err}"
        );
        assert!(
            !err.contains(&identity.jwt_secret) && !err.contains(&identity.observability_token),
            "diagnostics must not echo credentials: {err}"
        );
        assert!(
            !err.contains("internal"),
            "diagnostics must not echo the foreign response body: {err}"
        );

        let _ = child.kill();
        let _ = child.wait();
        listener.abort();
    }

    #[test]
    fn mint_produces_unique_admin_credentials_per_call() {
        let a = SpawnedGatewayIdentity::mint("shared-harness");
        let b = SpawnedGatewayIdentity::mint("shared-harness");
        assert_ne!(a.jwt_secret, b.jwt_secret);
        assert_ne!(a.jwt_issuer, b.jwt_issuer);
        assert_ne!(a.observability_token, b.observability_token);
        assert!(a.jwt_secret.len() >= 32);
        assert!(b.jwt_secret.len() >= 32);
    }

    #[tokio::test]
    async fn ownership_wait_rejects_child_that_already_exited() {
        let (port, listener) = spawn_fake_admin(FakeAdminBehavior::CidrHealthJwtRejected).await;
        let identity = SpawnedGatewayIdentity::mint("dead-child");
        let mut child = Command::new("true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn exiting child");
        let _ = child.wait().expect("reap exited child");

        let err =
            wait_for_owned_gateway_identity(&mut child, port, &identity, Duration::from_secs(2))
                .await
                .expect_err("an exited child must not attach to a foreign health responder");
        let err = err.to_string();
        assert!(
            err.contains("exited"),
            "error should report child exit, got: {err}"
        );

        listener.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ownership_wait_rejects_child_killed_at_health_success_boundary() {
        let mut child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn live child");
        let pid = child.id();
        let (port, listener) = spawn_fake_admin(FakeAdminBehavior::KillChildThenHealth {
            pid,
            killed: Arc::new(AtomicBool::new(false)),
        })
        .await;
        let identity = SpawnedGatewayIdentity::mint("health-boundary");

        let err =
            wait_for_owned_gateway_identity(&mut child, port, &identity, Duration::from_secs(2))
                .await
                .expect_err("child death at health success must fail ownership");
        let err = err.to_string();
        assert!(
            err.contains("exited")
                && err.contains("(last observation: authenticated /health ready)"),
            "post-health child check must reject, got: {err}"
        );
        assert!(
            !err.contains(&identity.jwt_secret),
            "diagnostics must not echo the JWT secret: {err}"
        );

        let _ = child.wait();
        listener.abort();
    }

    // ── Health-only child-bound barrier for bespoke spawners ──────────────
    //
    // `wait_for_child_gateway_readiness` + `wait_for_child_tcp_accept` are the
    // shared barrier of the bespoke functional spawners (websocket, a2a,
    // grpc_plugins, otel_ldap, overload, passthrough, scripted UDP).

    fn live_child() -> Child {
        Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn live child")
    }

    fn exited_child() -> Child {
        let mut child = Command::new("true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn exiting child");
        let _ = child.wait().expect("reap exited child");
        child
    }

    #[tokio::test]
    async fn child_readiness_rejects_child_that_already_exited() {
        // The responder answers ready detail to anyone, so only the child
        // check can reject this attempt.
        let (port, listener) = spawn_fake_admin(FakeAdminBehavior::CidrHealthJwtRejected).await;
        let mut child = exited_child();

        let err = wait_for_child_gateway_readiness(
            &mut child,
            port,
            "dead-child-token",
            Duration::from_secs(2),
        )
        .await
        .expect_err("an exited child must not attach to a ready foreign responder")
        .to_string();
        assert!(
            err.contains("exited") && err.contains("(last observation: no response yet)"),
            "the child must be checked before the first probe, got: {err}"
        );

        listener.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn child_readiness_rejects_child_killed_at_health_success_boundary() {
        let mut child = live_child();
        let pid = child.id();
        let (port, listener) = spawn_fake_admin(FakeAdminBehavior::KillChildThenHealth {
            pid,
            killed: Arc::new(AtomicBool::new(false)),
        })
        .await;

        let err = wait_for_child_gateway_readiness(
            &mut child,
            port,
            "boundary-token",
            Duration::from_secs(2),
        )
        .await
        .expect_err("child death at health success must fail readiness")
        .to_string();
        assert!(
            err.contains("exited")
                && err.contains("(last observation: authenticated /health ready)"),
            "the child must be re-checked after a successful probe, got: {err}"
        );
        assert!(
            !err.contains("boundary-token"),
            "diagnostics must not echo the credential: {err}"
        );

        let _ = child.wait();
        listener.abort();
    }

    /// Read one HTTP/1 request head. `false` on EOF or error.
    async fn read_request_head(stream: &mut TcpStream) -> bool {
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    request.extend_from_slice(&chunk[..n]);
                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                        return true;
                    }
                }
            }
        }
    }

    /// The first accepted connection is a stale foreign responder: it answers
    /// every request on it with unauthenticated-tier `/health` and keeps the
    /// connection alive. Every later connection reaches the current owner of
    /// the port, which answers ready detail and closes.
    async fn spawn_stale_keepalive_then_ready_admin() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind fake admin");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            let mut accepted = 0usize;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                accepted += 1;
                let stale = accepted == 1;
                tokio::spawn(async move {
                    while read_request_head(&mut stream).await {
                        let (body, connection) = if stale {
                            (r#"{"status":"ok","ready":true}"#, "keep-alive")
                        } else {
                            (
                                r#"{"status":"ok","ready":true,"cached_config":{"available":true}}"#,
                                "close",
                            )
                        };
                        let response = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                             content-length: {}\r\nconnection: {connection}\r\n\r\n{body}",
                            body.len()
                        );
                        if stream.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = stream.flush().await;
                        if !stale {
                            return;
                        }
                    }
                });
            }
        });
        (port, handle)
    }

    /// Characterization of the replaced per-site loops, which renewed their
    /// HTTP client every 1 s: a keep-alive connection held by a foreign
    /// responder must not pin readiness to it. A fresh connection reaches the
    /// listener that owns the port now, so the wait recovers within budget.
    #[tokio::test]
    async fn child_readiness_is_not_pinned_to_a_stale_keepalive_connection() {
        let (port, admin) = spawn_stale_keepalive_then_ready_admin().await;
        let mut child = live_child();

        wait_for_child_gateway_readiness(&mut child, port, "fresh-token", Duration::from_secs(5))
            .await
            .expect("a fresh connection must reach the ready responder within the budget");

        let _ = child.kill();
        let _ = child.wait();
        admin.abort();
    }

    /// Runs once, after the first `/health` answer has been written.
    type AfterFirstAnswer = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

    /// Authenticated-tier `/health` responder that answers `503` with
    /// `ready: false` to the first `not_ready` requests and ready detail
    /// afterwards, one request per connection. Connections are served one at a
    /// time, so `after_first` completes before the next request is answered.
    async fn spawn_scripted_health(
        not_ready: usize,
        after_first: Option<AfterFirstAnswer>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind fake admin");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            let mut after_first = after_first;
            let mut answered = 0usize;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                if !read_request_head(&mut stream).await {
                    continue;
                }
                let (status, body) = if answered < not_ready {
                    (
                        "503 Service Unavailable",
                        r#"{"status":"starting","ready":false,"cached_config":{"available":false}}"#,
                    )
                } else {
                    (
                        "200 OK",
                        r#"{"status":"ok","ready":true,"cached_config":{"available":true}}"#,
                    )
                };
                answered += 1;
                let response = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
                drop(stream);
                if let Some(hook) = after_first.take() {
                    hook.await;
                }
            }
        });
        (port, handle)
    }

    /// `Child::try_wait` runs before every probe, not just the first: a child
    /// that exits after an unsuccessful probe, while the responder keeps
    /// answering not-ready, fails the wait promptly instead of polling until
    /// the deadline.
    #[cfg(unix)]
    #[tokio::test]
    async fn child_readiness_fails_fast_when_child_dies_between_unsuccessful_probes() {
        let mut child = live_child();
        let pid = child.id();
        let kill: AfterFirstAnswer = Box::pin(kill_and_await_exit_or_reaped(pid));
        let (port, admin) = spawn_scripted_health(usize::MAX, Some(kill)).await;
        let budget = Duration::from_secs(20);

        let started = Instant::now();
        let err = wait_for_child_gateway_readiness(&mut child, port, "not-ready-token", budget)
            .await
            .expect_err("a dead child must fail readiness")
            .to_string();
        let elapsed = started.elapsed();

        assert!(
            err.contains("exited") && err.contains("(last observation: HTTP 503"),
            "the exit must be reported after an unsuccessful probe, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "the exit must fail the wait promptly, not at the {budget:?} deadline \
             (took {elapsed:?})"
        );

        let _ = child.wait();
        admin.abort();
    }

    /// Control for the test above: while the child lives, unsuccessful probes
    /// are retried until the responder reports ready.
    #[tokio::test]
    async fn child_readiness_retries_unsuccessful_probes_while_child_lives() {
        let (port, admin) = spawn_scripted_health(2, None).await;
        let mut child = live_child();

        wait_for_child_gateway_readiness(&mut child, port, "retry-token", Duration::from_secs(10))
            .await
            .expect("a live child is retried until the responder is ready");

        let _ = child.kill();
        let _ = child.wait();
        admin.abort();
    }

    /// Intentional difference from `wait_for_owned_gateway_identity`: the
    /// bespoke-spawner barrier is health-only. A CIDR-granted detail responder
    /// satisfies it but not the JWT ownership barrier. If this starts failing
    /// because the helper now demands JWT `/proxies`, every bespoke spawner
    /// must first set a per-attempt `FERRUM_ADMIN_JWT_SECRET`.
    #[tokio::test]
    async fn child_readiness_is_health_only_not_jwt_ownership() {
        let (port, listener) = spawn_fake_admin(FakeAdminBehavior::CidrHealthJwtRejected).await;
        let mut child = live_child();

        wait_for_child_gateway_readiness(&mut child, port, "any-token", Duration::from_secs(2))
            .await
            .expect("health-only readiness accepts ready /health detail");
        let identity = SpawnedGatewayIdentity::mint("health-only");
        wait_for_owned_gateway_identity(&mut child, port, &identity, Duration::from_secs(2))
            .await
            .expect_err("the same responder must not satisfy JWT ownership");

        let _ = child.kill();
        let _ = child.wait();
        listener.abort();
    }

    #[tokio::test]
    async fn child_tcp_accept_rejects_foreign_listener_after_child_exit() {
        // Held and accepting for the whole test: a bare connect would succeed.
        let squatter = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind foreign listener");
        let port = squatter.local_addr().expect("addr").port();
        let mut child = exited_child();

        let err =
            wait_for_child_tcp_accept(&mut child, port, Instant::now() + Duration::from_secs(2))
                .await
                .expect_err("a dead child must not adopt a foreign listener's accept")
                .to_string();
        assert!(err.contains("exited"), "got: {err}");
        assert!(
            TcpStream::connect(("127.0.0.1", port)).await.is_ok(),
            "the foreign listener must still accept, or this proves nothing"
        );
        drop(squatter);
    }

    #[tokio::test]
    async fn child_tcp_accept_succeeds_for_live_child() {
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let mut child = live_child();

        wait_for_child_tcp_accept(&mut child, port, Instant::now() + Duration::from_secs(2))
            .await
            .expect("a live child's accepting port satisfies the TCP stage");

        let _ = child.kill();
        let _ = child.wait();
        drop(listener);
    }

    /// The TCP stage spends what is left of the caller's shared deadline and
    /// never extends it, even when the port would accept.
    #[tokio::test]
    async fn child_tcp_accept_does_not_extend_an_expired_shared_deadline() {
        let listener = TcpListener::bind_test("127.0.0.1:0")
            .await
            .expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let mut child = live_child();

        let err = wait_for_child_tcp_accept(&mut child, port, Instant::now())
            .await
            .expect_err("an expired deadline must fail without connecting")
            .to_string();
        assert!(err.contains("did not accept TCP connections"), "got: {err}");

        let _ = child.kill();
        let _ = child.wait();
        drop(listener);
    }

    /// A positive remaining deadline expires at the caller's original instant.
    /// Time spent between computing the shared deadline and entering the TCP
    /// stage (stage 1, scheduling) is consumed, never handed back.
    #[tokio::test]
    async fn child_tcp_accept_honours_the_original_positive_deadline() {
        // Nothing is bound on a released handoff port, so each connect is
        // refused at once on every host (a bound-but-unlistened port would
        // black-hole on Darwin instead).
        let port = ephemeral_port().await.expect("refusing handoff port");
        let mut child = live_child();

        let deadline = Instant::now() + Duration::from_millis(3000);
        // Stand-in for stage 1 spending most of the shared budget.
        tokio::time::sleep(Duration::from_millis(2000)).await;
        let err = wait_for_child_tcp_accept(&mut child, port, deadline)
            .await
            .expect_err("a refusing port must time out")
            .to_string();
        let returned = Instant::now();

        assert!(err.contains("did not accept TCP connections"), "got: {err}");
        assert!(
            returned >= deadline,
            "the stage must keep polling until the original deadline"
        );
        // A stage that restarted the full 3 s budget on entry would return
        // about 2 s after the original deadline; 1.25 s covers a loaded runner.
        assert!(
            returned < deadline + Duration::from_millis(1250),
            "the stage overran the caller's deadline by {:?}",
            returned.duration_since(deadline)
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    /// Like [`kill_and_await_exit`], but tolerates the harness reaping the
    /// child first: the TCP stage polls `try_wait` concurrently, so `waitid`
    /// may find no child (`ECHILD`), which also means it has exited.
    #[cfg(unix)]
    async fn kill_and_await_exit_or_reaped(pid: u32) {
        tokio::task::spawn_blocking(move || {
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            loop {
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        pid as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT,
                    )
                };
                if rc == 0 {
                    return;
                }
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ECHILD) => return,
                    _ => panic!("waitid on killed child {pid} failed: {err}"),
                }
            }
        })
        .await
        .expect("kill-and-wait task");
    }

    /// `Child::try_wait` runs on every poll iteration, not only before the
    /// first connect: a child that dies mid-poll, after which a foreign
    /// listener claims its released port, must fail the stage. Deterministic:
    /// the listener binds only after the exit is observable, and a successful
    /// connect is re-checked against the child.
    #[cfg(unix)]
    #[tokio::test]
    async fn child_tcp_accept_rechecks_child_on_every_poll() {
        let port = ephemeral_port().await.expect("refusing handoff port");
        let mut child = live_child();
        let pid = child.id();
        let squatter = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            // The child has exited before the foreign listener appears, so only
            // a fresh `try_wait` can tell them apart.
            kill_and_await_exit_or_reaped(pid).await;
            TcpListener::bind_test(format!("127.0.0.1:{port}"))
                .await
                .expect("foreign listener binds the released port")
        });

        let err =
            wait_for_child_tcp_accept(&mut child, port, Instant::now() + Duration::from_secs(10))
                .await
                .expect_err("a child that died mid-poll must not adopt a foreign listener")
                .to_string();
        let squatter = squatter.await.expect("squatter task");

        assert!(err.contains("exited"), "got: {err}");
        assert!(
            TcpStream::connect(("127.0.0.1", port)).await.is_ok(),
            "the foreign listener must accept, or this proves nothing"
        );
        drop(squatter);
        let _ = child.wait();
    }
}

#[cfg(test)]
mod log_filter_isolation_tests {
    use super::*;

    fn ferrum_debug() -> HashMap<String, String> {
        HashMap::from([("FERRUM_LOG_LEVEL".to_string(), "debug".to_string())])
    }

    #[test]
    fn explicit_log_level_pins_rust_log_and_ignores_opt_in() {
        let mut env = ferrum_debug();
        pin_spawned_gateway_log_filter(&mut env, true, false, Some("error"));
        assert_eq!(env.get("RUST_LOG").map(String::as_str), Some("debug"));
    }

    #[test]
    fn extra_env_rust_log_wins_over_log_level_and_opt_in() {
        let mut env = ferrum_debug();
        env.insert("RUST_LOG".to_string(), "ws_frame_log=info".to_string());
        pin_spawned_gateway_log_filter(&mut env, true, false, Some("error"));
        assert_eq!(
            env.get("RUST_LOG").map(String::as_str),
            Some("ws_frame_log=info")
        );
    }

    #[test]
    fn extra_env_ferrum_log_level_pins_rust_log_and_ignores_opt_in() {
        let mut env = ferrum_debug();
        pin_spawned_gateway_log_filter(&mut env, false, true, Some("error"));
        assert_eq!(env.get("RUST_LOG").map(String::as_str), Some("debug"));
    }

    #[test]
    fn default_log_level_uses_nonempty_opt_in() {
        let mut env = HashMap::from([("FERRUM_LOG_LEVEL".to_string(), "info".to_string())]);
        pin_spawned_gateway_log_filter(&mut env, false, false, Some("ferrum_edge=trace"));
        assert_eq!(
            env.get("RUST_LOG").map(String::as_str),
            Some("ferrum_edge=trace")
        );
    }

    #[test]
    fn default_log_level_pins_info_without_opt_in() {
        let mut env = HashMap::from([("FERRUM_LOG_LEVEL".to_string(), "info".to_string())]);
        pin_spawned_gateway_log_filter(&mut env, false, false, None);
        assert_eq!(env.get("RUST_LOG").map(String::as_str), Some("info"));
    }

    #[test]
    fn empty_opt_in_is_ignored() {
        let mut env = HashMap::from([("FERRUM_LOG_LEVEL".to_string(), "info".to_string())]);
        pin_spawned_gateway_log_filter(&mut env, false, false, Some(""));
        assert_eq!(env.get("RUST_LOG").map(String::as_str), Some("info"));
    }

    #[test]
    fn inherited_rust_log_is_in_scrub_defaults() {
        assert!(
            SCRUB_DEFAULTS.contains(&"RUST_LOG"),
            "inherited RUST_LOG must be scrubbed unless the env map pins it"
        );
        assert!(SCRUB_DEFAULTS.contains(&"FERRUM_LOG_LEVEL"));
    }

    /// Count the lines that start with `call`: the needle also appears in
    /// this test module's own source, so a plain substring count would
    /// include itself.
    fn call_sites(src: &str, call: &str) -> usize {
        src.lines()
            .filter(|line| line.trim_start().starts_with(call))
            .count()
    }

    #[test]
    fn both_spawn_paths_isolate_log_filter() {
        let src = include_str!("gateway_harness.rs");
        assert_eq!(
            call_sites(src, "isolate_spawned_gateway_log_env(self, &mut env);"),
            2,
            "try_spawn and try_spawn_expect_failure must both isolate log filters"
        );
        assert_eq!(
            call_sites(src, "apply_builder_env_to_command(&mut cmd, self, &env);"),
            2,
            "both spawn paths must share apply_builder_env_to_command"
        );
        assert_eq!(
            HARNESS_GATEWAY_RUST_LOG_OPT_IN,
            "FERRUM_TEST_GATEWAY_RUST_LOG"
        );
    }

    #[test]
    fn builder_log_level_marks_the_filter_explicit() {
        let unset = TestGatewayBuilder::default();
        assert!(!unset.log_level_explicit);
        let set = TestGateway::builder().log_level("debug");
        assert!(set.log_level_explicit);
        assert_eq!(set.log_level, "debug");
    }
}

#[cfg(test)]
mod binary_selection_tests {
    use super::*;

    fn write_stub(path: &Path) {
        std::fs::create_dir_all(path.parent().expect("stub parent")).expect("create stub dir");
        std::fs::write(path, b"").expect("write stub binary");
    }

    fn select(explicit: Option<&Path>, root: &Path, prefer_release: bool) -> Option<PathBuf> {
        let explicit = [explicit.map(Path::to_path_buf), None];
        select_gateway_binary(&explicit, root, prefer_release)
    }

    #[test]
    fn explicit_binary_wins_over_a_stale_fixed_path_build() {
        let root = TempDir::new().expect("temp root");
        let target = root.path().join("target");
        let stale = target.join("debug/ferrum-edge");
        let instrumented = target.join("llvm-cov-target/debug/ferrum-edge");
        write_stub(&stale);
        write_stub(&instrumented);

        for prefer_release in [false, true] {
            assert_eq!(
                select(Some(&instrumented), root.path(), prefer_release),
                Some(instrumented.clone())
            );
        }
    }

    #[test]
    fn explicit_binary_is_selected_when_only_it_exists() {
        let root = TempDir::new().expect("temp root");
        let instrumented = root.path().join("llvm-cov-target/debug/ferrum-edge");
        write_stub(&instrumented);

        assert_eq!(
            select(Some(&instrumented), root.path(), false),
            Some(instrumented)
        );
        assert_eq!(select(None, root.path(), false), None);
    }

    #[test]
    fn missing_explicit_binary_falls_back_to_the_fixed_path_build() {
        let root = TempDir::new().expect("temp root");
        let debug = root.path().join("target/debug/ferrum-edge");
        let missing = root.path().join("missing/ferrum-edge");
        write_stub(&debug);

        assert_eq!(select(Some(&missing), root.path(), false), Some(debug));
    }

    #[test]
    fn release_preference_applies_only_without_an_explicit_binary() {
        let root = TempDir::new().expect("temp root");
        let debug = root.path().join("target/debug/ferrum-edge");
        let release = root.path().join("target/release/ferrum-edge");
        write_stub(&debug);
        write_stub(&release);

        assert_eq!(select(None, root.path(), false), Some(debug.clone()));
        assert_eq!(select(None, root.path(), true), Some(release));
        assert_eq!(select(Some(&debug), root.path(), true), Some(debug));
    }

    #[test]
    fn cargo_test_binary_never_outranks_a_requested_release_build() {
        let root = TempDir::new().expect("temp root");
        let cargo_built = root.path().join("cargo/debug/ferrum-edge");
        let release = root.path().join("target/release/ferrum-edge");
        write_stub(&cargo_built);
        write_stub(&release);
        let explicit = [None, Some(cargo_built.clone())];

        assert_eq!(
            select_gateway_binary(&explicit, root.path(), true),
            Some(release)
        );
        assert_eq!(
            select_gateway_binary(&explicit, root.path(), false),
            Some(cargo_built)
        );
    }

    #[test]
    fn cargo_test_binary_stands_in_when_no_release_build_exists() {
        let root = TempDir::new().expect("temp root");
        let cargo_built = root.path().join("cargo/debug/ferrum-edge");
        write_stub(&cargo_built);
        let explicit = [None, Some(cargo_built.clone())];

        assert_eq!(
            select_gateway_binary(&explicit, root.path(), true),
            Some(cargo_built)
        );
    }

    #[test]
    fn release_build_plan_requires_release_binary_when_skip_is_set() {
        let root = TempDir::new().expect("temp root");
        let debug = root.path().join("target/debug/ferrum-edge");
        write_stub(&debug);

        // Debug binary alone must never satisfy a release skip.
        let err = plan_release_gateway_build(None, true, root.path())
            .expect_err("skip with only debug binary must fail");
        assert!(err.contains("./target/release/ferrum-edge"));

        // Without skip or operator binary, it requests a build.
        assert_eq!(
            plan_release_gateway_build(None, false, root.path()),
            Ok(ReleaseBuildPlan::Build)
        );

        // Once the release binary exists, skip succeeds.
        let release = root.path().join("target/release/ferrum-edge");
        write_stub(&release);
        assert_eq!(
            plan_release_gateway_build(None, true, root.path()),
            Ok(ReleaseBuildPlan::Skip)
        );
    }

    #[test]
    fn release_build_plan_honors_existing_operator_binary_only() {
        let root = TempDir::new().expect("temp root");
        let operator = root.path().join("custom/ferrum-edge");
        let missing = root.path().join("missing/ferrum-edge");
        write_stub(&operator);

        assert_eq!(
            plan_release_gateway_build(Some(&operator), false, root.path()),
            Ok(ReleaseBuildPlan::Skip)
        );
        assert_eq!(
            plan_release_gateway_build(Some(&missing), false, root.path()),
            Ok(ReleaseBuildPlan::Build)
        );
    }

    #[test]
    fn nested_cargo_env_scrubs_cargo_test_package_vars_only() {
        for scrubbed in [
            "OUT_DIR",
            "CARGO",
            "CARGO_CRATE_NAME",
            "CARGO_MANIFEST_DIR",
            "CARGO_MANIFEST_PATH",
            "CARGO_MANIFEST_LINKS",
            "CARGO_PRIMARY_PACKAGE",
            "CARGO_TARGET_TMPDIR",
            "CARGO_PKG_NAME",
            "CARGO_PKG_VERSION",
            "CARGO_BIN_EXE_ferrum-edge",
        ] {
            assert!(
                is_nested_cargo_test_env_key(scrubbed),
                "{scrubbed} must be scrubbed from nested cargo invocations"
            );
        }
        for preserved in [
            "CARGO_HOME",
            "CARGO_TARGET_DIR",
            "CARGO_INCREMENTAL",
            "CARGO_TERM_COLOR",
            "CARGO_NET_RETRY",
            "CARGO_HTTP_MULTIPLEXING",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "RUSTC_WRAPPER",
            "FERRUM_CUSTOM_PLUGINS",
            "PROTOC",
            "PATH",
        ] {
            assert!(
                !is_nested_cargo_test_env_key(preserved),
                "{preserved} must be preserved for nested cargo invocations"
            );
        }
    }
}
