//! Admin API for Ferrum Edge.

pub mod api_specs;
pub mod audit;
pub mod audit_spool;
mod backend_egress_policy;
mod backup;
mod conditional_snapshots;
pub mod config_export;
pub mod conn_limit;
pub(crate) mod crud;
mod deployment_mutations;
pub mod jwt_auth;
mod mcp_tool_catalog;
pub mod mesh_config_drift;
pub mod mesh_remote_clusters;
pub mod mesh_slice_drift;
pub mod metrics;
pub(crate) mod pattern_admission;
pub mod plugin_config_projection;
pub(crate) mod preconditions;
pub mod provisioning;
pub(crate) mod restore_admission;
pub mod spec_codec;
pub(crate) mod tls_management;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use tls_management::{
    TlsReferenceScanHookAction, set_tls_reference_scan_hook_for_tests,
    set_tls_store_delete_hook_for_tests,
};

use crate::time_compat::UtcTimestamp;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue, RETRY_AFTER};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tracing::{debug, error, info, warn};

use crate::admin::audit::{AuditActor, NamespaceCeilingDecision};
use crate::admin::backup::{
    ApiSpecsBackupSection, BACKUP_API_SPECS_FILTER_DEPENDENCY_ERROR,
    BACKUP_UNSUPPORTED_RESOURCE_FILTER_ERROR, BackupCounts, BackupPayload, BatchCreateRequest,
    NamespaceRegistryBackupSection, RestorePayload, borrow_backup_resources,
    clear_api_spec_ownership_tags, filter_config_by_namespace, parse_backup_resources,
    parse_confirm_api_spec_deletion, parse_confirm_non_atomic, parse_restore_confirm,
    validate_backup_api_specs_resource_filter, validate_backup_resources_allowlist,
};
use crate::admin::jwt_auth::{AdminRole, JwtError, JwtManager};
use crate::config::config_change_watch::ConfigChangeWakeSignal;
use crate::config::config_pattern::NamespacePatternBudgets;
use crate::config::db_backend::{
    AtomicBatchGraph, BatchConfigWriteMode, DatabaseBackend, FullConfigLoadPurpose,
    LiveApplyTopologyPins, MTLS_DNS_ADMISSION_UNAVAILABLE_MESSAGE, NamespaceResourceCounts,
    PROXY_ROUTE_CONFLICT_ERROR, RouteKey, SnapshotDataIntegrityError, UniqueValue,
    classify_atomic_clear_verification, is_mtls_dns_admission_unavailable,
    mtls_dns_identity_conflict, tcp_connection_throttle_attachment_conflict,
};
use crate::config::gateway_trust::GatewayTrustBundleRecord;
use crate::config::runtime_config_apply::{
    ADMIN_WRITE_LIVE_APPLY_TIMEOUT, LiveApplyCursor, LiveApplyCursorState, LiveApplyFailure,
    LiveApplyMode, PreparedLiveApply, RuntimeConfigApply,
};
use crate::config::types::{
    ApiSpec, Consumer, GatewayConfig, PluginConfig, PluginScope, Proxy, Upstream,
    max_credentials_per_type,
};
use crate::config::validation_pipeline::{ValidationAction, ValidationPipeline};
use crate::diagnostic_ref::DIAGNOSTICS_READ_SCOPE;
use crate::grpc::backend_egress_attestation::{DataPlaneEgressSummary, attestation_label};
use crate::grpc::cp_server::{CpScope, DpNodeRegistry};
use crate::grpc::dp_client::DpCpConnectionState;
use crate::grpc::mesh_registry::MeshNodeRegistry;
use crate::plugins;
use crate::proxy::ProxyState;
use crate::tls::managed::ManagedTlsMaterialKind;
use crate::util::body_limit::{BodyCollectError, collect_body_with_limits};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

pub use conn_limit::AdminConnLimiter;

/// Default absolute deadline for reading an admin request body.
pub const DEFAULT_ADMIN_BODY_READ_TIMEOUT_SECONDS: u64 = 30;
/// Default `SETTINGS_MAX_CONCURRENT_STREAMS` advertised on admin HTTP/2.
pub const DEFAULT_ADMIN_HTTP2_MAX_CONCURRENT_STREAMS: u32 = 64;
/// Default `SETTINGS_MAX_HEADER_LIST_SIZE` advertised on admin HTTP/2.
pub const DEFAULT_ADMIN_HTTP2_MAX_HEADER_LIST_SIZE_BYTES: u32 = 65_536;

/// Slowloris bounds for admin request heads and bodies.
///
/// These are grouped rather than flattened onto [`AdminState`] because they are
/// one policy: how long a single admin request may take to *arrive*, and how
/// much of a connection it may hold while it does. See issue #2404.
#[derive(Debug, Clone, Copy)]
pub struct AdminRequestLimits {
    /// Absolute deadline (seconds) for collecting a request body. `0` disables
    /// the deadline, leaving bodies bounded only by size.
    pub body_read_timeout_seconds: u64,
    /// Server-advertised `SETTINGS_MAX_CONCURRENT_STREAMS` for admin HTTP/2.
    pub http2_max_concurrent_streams: u32,
    /// Server-advertised `SETTINGS_MAX_HEADER_LIST_SIZE` for admin HTTP/2.
    pub http2_max_header_list_size_bytes: u32,
}

impl Default for AdminRequestLimits {
    fn default() -> Self {
        Self {
            body_read_timeout_seconds: DEFAULT_ADMIN_BODY_READ_TIMEOUT_SECONDS,
            http2_max_concurrent_streams: DEFAULT_ADMIN_HTTP2_MAX_CONCURRENT_STREAMS,
            http2_max_header_list_size_bytes: DEFAULT_ADMIN_HTTP2_MAX_HEADER_LIST_SIZE_BYTES,
        }
    }
}

impl AdminRequestLimits {
    /// Build the limits from parsed environment configuration.
    pub fn from_env_config(env_config: &crate::config::EnvConfig) -> Self {
        Self {
            body_read_timeout_seconds: env_config.admin_body_read_timeout_seconds,
            http2_max_concurrent_streams: env_config.admin_http2_max_concurrent_streams,
            http2_max_header_list_size_bytes: env_config.admin_http2_max_header_list_size_bytes,
        }
    }

    /// The configured body deadline for a standard (1 MiB) admin body, or
    /// `None` when disabled.
    fn body_read_timeout(&self) -> Option<Duration> {
        if self.body_read_timeout_seconds == 0 {
            return None;
        }
        Some(Duration::from_secs(self.body_read_timeout_seconds))
    }

    /// The effective body deadline for a route whose size cap is `max_bytes`.
    ///
    /// `body_read_timeout_seconds` is the budget for the standard 1 MiB admin
    /// body. Charging that same wall-clock figure to the routes with a larger
    /// cap would demand proportionally more upload throughput from exactly the
    /// requests that legitimately carry the most bytes: at the defaults a
    /// 1 MiB body may arrive at ~35 KiB/s, while `POST /restore` (100 MiB) and
    /// `POST`/`PUT /api-specs` (25 MiB) would have to sustain ~3.4 MiB/s and
    /// ~850 KiB/s respectively — enough to reject the ~80 MB backups
    /// `/restore` exists to accept over an ordinary WAN link. It would also
    /// make the knob unusable: raising it far enough for a slow restore would
    /// loosen every 1 MiB route by the same factor.
    ///
    /// Scaling the deadline by the route's own cap makes the bound one shared
    /// *minimum throughput* instead. Every route keeps a real deadline, the
    /// buffered bytes stay capped by the size limit that produced the
    /// multiplier, and raising a size cap moves its deadline with it.
    pub(crate) fn body_read_timeout_for(&self, max_bytes: usize) -> Option<Duration> {
        let base = self.body_read_timeout()?;
        let cap_mib = max_bytes.div_ceil(1024 * 1024).max(1);
        let multiplier = u32::try_from(cap_mib).unwrap_or(u32::MAX);
        Some(base.saturating_mul(multiplier))
    }
}

/// `408` for a request body that did not finish arriving inside
/// `FERRUM_ADMIN_BODY_READ_TIMEOUT_SECONDS`. Shared so the generic admin body
/// read and the API-spec body read report the bound identically.
pub(crate) fn body_timeout_response(seconds: u64) -> Response<Full<Bytes>> {
    let message = format!("Request body was not fully received within {seconds} seconds");
    json_response(StatusCode::REQUEST_TIMEOUT, &json!({"error": message}))
}

/// Cached result of the database health check to avoid hitting the DB on every
/// `/health` request. The result is reused for `DB_HEALTH_CACHE_TTL` seconds.
#[derive(Clone)]
pub struct CachedDbHealthResult {
    connected: bool,
    checked_at: Instant,
}

/// Duration for which a DB health check result is reused.
const DB_HEALTH_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(15);

/// Bound on a single `/health`-driven database probe. A hung dependency must
/// not hold the single-flight refresh lock (or the readiness signal) hostage;
/// `SELECT 1` on a healthy path is sub-second.
const DB_HEALTH_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Return the cached DB connectivity signal without letting a slow database
/// hold the readiness answer hostage (issue #7698).
///
/// * Fresh entry: returned lock-free, no probe.
/// * Expired entry (stale-while-revalidate): the stale value is returned at
///   once. If no refresh is in flight, this caller becomes the refresh owner
///   and starts one detached, bounded probe; concurrent callers keep getting
///   the stale value until the refresh stores its result.
/// * No entry yet (cold start): the caller waits for one detached probe. The
///   refresh runs in its own task, so a caller that is dropped mid-probe (a
///   probe client hitting its own deadline) cannot cancel it: the result is
///   still stored for the next caller.
///
/// Refreshes are single-flight across all three paths (`refresh_lock` is held
/// by the refresh task until its result is stored), and `probe_factory` is
/// invoked only by the refresh owner, so neither fresh- nor stale-cache hits
/// construct a boxed async-trait probe future. Probe failures and timeouts
/// cache `false`, preserving the previous per-request error semantics.
pub async fn cached_db_health_connected<P, F, E>(
    cache: &Arc<ArcSwap<Option<CachedDbHealthResult>>>,
    refresh_lock: &Arc<tokio::sync::Mutex<()>>,
    cache_ttl: std::time::Duration,
    probe_timeout: std::time::Duration,
    probe_factory: P,
) -> bool
where
    P: FnOnce() -> F,
    F: std::future::Future<Output = Result<(), E>> + Send + 'static,
    E: Send + 'static,
{
    if let Some(entry) = &**cache.load() {
        if entry.checked_at.elapsed() < cache_ttl {
            return entry.connected;
        }
        // Stale: answer with the last known value and refresh in the
        // background. `try_lock_owned` fails only while another refresh is
        // in flight, which will store a newer value shortly.
        let stale = entry.connected;
        if let Ok(guard) = Arc::clone(refresh_lock).try_lock_owned() {
            // A refresh may have completed between the load above and taking
            // the lock; do not start a second probe for the same window.
            if let Some(entry) = &**cache.load()
                && entry.checked_at.elapsed() < cache_ttl
            {
                return entry.connected;
            }
            drop(tokio::spawn(refresh_db_health_cache(
                Arc::clone(cache),
                guard,
                probe_timeout,
                probe_factory(),
            )));
        }
        return stale;
    }

    // Cold cache: there is no previous answer to serve, so wait for one
    // probe. Concurrent cold callers queue on the lock and share its result.
    let guard = Arc::clone(refresh_lock).lock_owned().await;
    if let Some(entry) = &**cache.load() {
        // Another caller's refresh stored a result while we waited.
        return entry.connected;
    }
    let refresh = tokio::spawn(refresh_db_health_cache(
        Arc::clone(cache),
        guard,
        probe_timeout,
        probe_factory(),
    ));
    // A join error means the probe task panicked; report not-connected.
    refresh.await.unwrap_or(false)
}

/// Run one bounded database probe and store its result. Holds the
/// single-flight `guard` until the result is stored, then releases it.
async fn refresh_db_health_cache<F, E>(
    cache: Arc<ArcSwap<Option<CachedDbHealthResult>>>,
    guard: tokio::sync::OwnedMutexGuard<()>,
    probe_timeout: std::time::Duration,
    probe: F,
) -> bool
where
    F: std::future::Future<Output = Result<(), E>>,
{
    let connected = match tokio::time::timeout(probe_timeout, probe).await {
        Ok(Ok(())) => true,
        Ok(Err(_error)) => {
            warn_persistence_failure_redacted("admin_health_database_query");
            false
        }
        Err(_elapsed) => {
            warn_persistence_failure_redacted("admin_health_database_query_timeout");
            false
        }
    };
    cache.store(Arc::new(Some(CachedDbHealthResult {
        connected,
        checked_at: Instant::now(),
    })));
    drop(guard);
    connected
}

/// Authorization policy for the observability scrape surfaces — `/metrics`, and
/// the *detailed* views of `/health` and `/overload`.
///
/// These surfaces are **not** unauthenticated by default. A caller is granted
/// the detailed/scrape view only when one of the following holds:
///   1. a valid admin JWT that is not namespace-bounded is presented
///      (`Authorization: Bearer <jwt>`), or
///   2. a dedicated metrics bearer token is configured and matches, or
///   3. the request originates from an operator-allowlisted CIDR (on
///      `/metrics`, only when it presents no namespace-bounded admin JWT).
///
/// When none apply, `/metrics` returns `401` and `/health` / `/overload`
/// fall back to a minimal, LB-safe projection that reveals no operational
/// internals. The liveness endpoint `/live` is always unauthenticated and
/// minimal and does not consult this policy.
#[derive(Debug, Clone)]
pub struct MetricsAuthPolicy {
    /// Source ranges permitted to scrape / see detail without any credential.
    /// Empty (the default) disables unauthenticated scraping entirely.
    pub allowed_cidrs: crate::proxy::client_ip::TrustedProxies,
    /// Dedicated metrics bearer token. When `Some`, a request whose
    /// `Authorization: Bearer <token>` matches (constant-time) is authorized.
    /// `None` disables this path.
    pub bearer_token: Option<String>,
}

impl Default for MetricsAuthPolicy {
    fn default() -> Self {
        // Secure default: no allowlisted CIDRs and no token ⇒ scraping requires
        // a valid admin JWT.
        Self {
            allowed_cidrs: crate::proxy::client_ip::TrustedProxies::none(),
            bearer_token: None,
        }
    }
}

impl MetricsAuthPolicy {
    /// Build the policy from environment config, validating configured CIDRs
    /// and the trimmed token even for callers that construct `EnvConfig` directly.
    pub fn from_env(env: &crate::config::EnvConfig) -> Result<Self, String> {
        let allowed_cidrs = crate::proxy::client_ip::TrustedProxies::parse_strict(
            &env.metrics_allowed_cidrs,
            "FERRUM_METRICS_ALLOWED_CIDRS",
        )
        .map_err(|e| format!("FERRUM_METRICS_ALLOWED_CIDRS: {e}"))?;
        let bearer_token = crate::config::env_config::normalized_metrics_bearer_token(
            env.metrics_bearer_token.as_deref(),
        )?
        .map(str::to_owned);
        Ok(Self {
            allowed_cidrs,
            bearer_token,
        })
    }

    /// True when the request's client IP is in the unauthenticated allowlist.
    fn ip_allowed(&self, client_ip: &std::net::IpAddr) -> bool {
        !self.allowed_cidrs.is_empty() && self.allowed_cidrs.contains(client_ip)
    }

    /// True when a configured bearer token matches the request's
    /// `Authorization` header (constant-time compare).
    fn token_matches(&self, auth_header: Option<&str>) -> bool {
        let Some(expected) = self.bearer_token.as_deref() else {
            return false;
        };
        let Some(provided) = auth_header.and_then(JwtManager::extract_token_from_header) else {
            return false;
        };
        crate::plugins::utils::auth_flow::constant_time_eq(provided.as_bytes(), expected.as_bytes())
    }
}

/// Admin API state.
#[derive(Clone)]
pub struct AdminState {
    pub db: Option<Arc<dyn DatabaseBackend>>,
    pub jwt_manager: JwtManager,
    pub proxy_state: Option<ProxyState>,
    /// In-memory cached config for resilient reads when DB is unavailable.
    /// Falls back to this when database queries fail or no DB is configured.
    pub cached_config: Option<Arc<ArcSwap<GatewayConfig>>>,
    pub mode: String,
    pub read_only: bool,
    /// Enables database-backed audit events for successful admin mutations.
    /// Does not gate `GET /backup` security-record admission (always on).
    pub admin_audit_enabled: bool,
    /// Optional override for the local security-audit fallback directory.
    /// When `None`, uses [`audit::audit_local_fallback_dir`] (env/config).
    /// Tests inject an isolated path here so they do not mutate process-global
    /// environment state.
    pub admin_audit_fallback_dir: Option<std::path::PathBuf>,
    /// When `true`, namespace-scoped admin routes require the admin JWT to
    /// carry an `ns` claim authorizing the `X-Ferrum-Namespace` value.
    ///
    /// Set explicitly by `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM`, and forced on
    /// in `cp` mode whenever the CP scope is multi-namespace (`FERRUM_CP_NAMESPACES`
    /// naming more than one namespace or `*`) — the same rule the CP↔DP gRPC
    /// plane applies via `CpScope::namespace_claim_required` (issue #4529), so
    /// both planes agree on whether namespace is an authorization boundary.
    /// The effective value is derived once at `AdminState` construction.
    ///
    /// Otherwise `false`: the namespace header stays a routing selector and any
    /// valid admin JWT may address any namespace.
    pub admin_require_namespace_claim: bool,
    /// Startup readiness flag — flipped once by the mode after the initial config
    /// is loaded, all caches are built, DNS/pools are warmed, and every listener
    /// (proxy, admin, stream) is bound and accepting connections.
    ///
    /// While `false`, `/health` returns 503 `"starting"`. Once `true`, `/health`
    /// returns 200 (possibly `"degraded"` if DB is unreachable).
    ///
    /// **Intentionally set before the DB polling loop starts** in database and CP
    /// modes. Two paths apply in database mode:
    ///
    ///   1. Normal — `load_full_config()` succeeded, proving DB connectivity.
    ///   2. Backup — `load_full_config()` failed but `FERRUM_DB_CONFIG_BACKUP_PATH`
    ///      was set, so config was restored from the on-disk backup. `db_available`
    ///      starts `false`, `/health` reports `"degraded"`, and admin writes are
    ///      blocked until the polling loop reconnects to the DB.
    ///
    /// CP mode always requires a live DB (no backup path).
    ///
    /// The polling loop handles *ongoing incremental updates*, not initial
    /// readiness. `/health` independently validates DB connectivity via a
    /// `SELECT 1` check (cached 15 s via `cached_db_health`), so DB failures
    /// surface in the health response regardless of polling state. Deferring
    /// readiness until the first poll tick would add an unnecessary
    /// `FERRUM_DB_POLL_INTERVAL_SECONDS` (default 30 s) startup delay.
    ///
    /// DP mode differs: it starts with an empty config and defers `startup_ready`
    /// until the first CP snapshot is applied + backend capabilities are classified.
    pub startup_ready: Option<Arc<AtomicBool>>,
    /// Sticky serving-degradation signal (set in CP/DP/mesh modes, which
    /// supervise post-start listener/server tasks). Set once — and never unset —
    /// by [`crate::startup::flip_ready_off_on_listener_failure`] when a serving
    /// task (CP gRPC server; DP proxy/admin listeners) exits with an error after
    /// startup. `/health` reports not-ready when this is `true` OR
    /// `startup_ready` is `false`. Unlike `startup_ready` — which CP stores
    /// `true` once after the gRPC start signal and DP re-stores `true` on every
    /// CP-reconnect snapshot — this flag is monotonic, so a post-start serve
    /// failure stays visible even after a later readiness restore. `None` in
    /// modes without post-start listener supervision (file/database/node_agent),
    /// where readiness is governed by `startup_ready` alone.
    pub serving_degraded: Option<Arc<AtomicBool>>,
    /// Durable sanitized details for post-start listener failures. Populated by
    /// mesh mode and exposed only on authenticated observability responses.
    pub serving_listener_failures: Option<Arc<crate::startup::ServingListenerFailures>>,
    /// Bounded realization status for dynamic Gateway API listener ports
    /// (issue #3810). Populated in file, database, and data-plane modes — the
    /// modes that run
    /// [`crate::proxy::gateway_listener::GatewayListenerManager`].
    ///
    /// Deliberately NOT `serving_listener_failures`: that surface is sticky by
    /// design for fatal post-start serve-task exits, while a Gateway listener
    /// bind failure is retried every 30s and must clear on recovery. Active
    /// entries degrade `status` (and, when
    /// `FERRUM_GATEWAY_LISTENER_FAILURE_FAILS_READINESS` is enabled, readiness)
    /// without ever making liveness fail or withdrawing healthy listeners.
    pub gateway_listener_status:
        Option<Arc<crate::proxy::gateway_listener_status::GatewayListenerStatus>>,
    /// Whether an active dynamic Gateway listener failure also degrades
    /// readiness (`FERRUM_GATEWAY_LISTENER_FAILURE_FAILS_READINESS`). Default
    /// `false`: one unbindable port must not withdraw a replica whose other
    /// listeners are serving normally.
    pub gateway_listener_failure_fails_readiness: bool,
    /// Dynamic flag set by the DB polling loop. When `false`, write operations
    /// are rejected early to preserve the cached config until the DB recovers.
    /// This flag is orthogonal to `startup_ready` — a gateway can be ready to
    /// serve traffic (`startup_ready=true`) while admin writes are blocked
    /// (`db_available=false`) during a transient DB outage.
    pub db_available: Option<Arc<AtomicBool>>,
    /// Set by the database- or CP-mode poll loop when the latest full config
    /// load was rejected by the shared runtime-config validation contract or by
    /// typed SQL row decoding (a reachable backend served a semantically invalid
    /// or undecodable snapshot) rather than failing on connectivity — and by
    /// file-mode SIGHUP reload when a candidate fails read/parse/validation/apply.
    /// Orthogonal to `db_available`: on a DB/CP validation or row-decode rejection
    /// the backend is reachable and admin writes are the in-band repair tool, so
    /// `db_available` stays `true` while this flag rises. File mode has no DB
    /// (`db_available` is `None`, treated as reachable for `/health` gating) and
    /// stays read-only; operators repair by fixing the file and reloading. Cleared
    /// only by the next accepted authoritative full reload (Applied or Unchanged).
    /// Surfaced only in the authenticated `/health` detail (`config_rejected`) and
    /// coarsely as a `"degraded"` status; `None` in modes without a reload
    /// rejection signal.
    ///
    /// The stored flag is deliberately sticky across a later connectivity outage;
    /// the `/health` handler suppresses the detailed `config_rejected` field while
    /// `db_available=false` so it never advertises the writable repair path when
    /// admin writes are actually blocked. See issues #2158 and #2997 (DB/CP) and
    /// #2979 (file).
    pub config_rejected: Option<Arc<AtomicBool>>,
    /// Max request body size in MiB for POST /restore.
    pub admin_restore_max_body_size_mib: usize,
    /// Max request body size in MiB for POST/PUT /api-specs.
    pub admin_spec_max_body_size_mib: usize,
    /// Ports reserved by the gateway's own listeners (proxy, admin, gRPC).
    /// Stream proxy listener groups must not collide with these ports.
    pub reserved_ports: std::collections::HashSet<u16>,
    /// Bind address used for stream proxy listeners (for OS port availability checks).
    pub stream_proxy_bind_address: String,
    /// Parsed admin API IP allowlist. When non-empty, only connections from
    /// matching IPs are accepted. Checked at the TCP level before any processing.
    pub admin_allowed_cidrs: Arc<crate::proxy::client_ip::TrustedProxies>,
    /// Authorization policy gating the observability scrape surfaces
    /// (`/metrics` and the detailed `/health` / `/overload` views). See
    /// [`MetricsAuthPolicy`]. Defaults to "require admin JWT".
    pub metrics_auth: Arc<MetricsAuthPolicy>,
    /// Cached DB health check result to avoid hitting the database on every
    /// `/health` request. Shared across clones via `Arc<ArcSwap<_>>`.
    pub cached_db_health: Arc<ArcSwap<Option<CachedDbHealthResult>>>,
    /// Single-flight lock serializing refreshes of `cached_db_health`. Shared
    /// across clones via `Arc` so at most one `/health`-driven database probe
    /// runs per refresh window process-wide; fresh-cache hits never touch it.
    pub db_health_refresh: Arc<tokio::sync::Mutex<()>>,
    /// Registry of connected DP nodes (CP mode only).
    pub dp_registry: Option<Arc<DpNodeRegistry>>,
    /// Registry of connected mesh config-stream nodes (CP mode only).
    pub mesh_registry: Option<Arc<MeshNodeRegistry>>,
    /// Connection state to the CP (DP mode only).
    pub cp_connection_state: Option<Arc<ArcSwap<DpCpConnectionState>>>,
    /// Live mesh runtime state (mesh mode only). Carries the per-runtime egress
    /// scope snapshot/counters powering `/mesh/egress-scope` and `/health`.
    pub mesh_runtime_state: Option<crate::modes::mesh::runtime::MeshRuntimeState>,
    /// Admin HTTP header read timeout (seconds). 0 disables.
    ///
    /// Applies to the HTTP/1.1 header read (hyper's own timer) *and*, through
    /// [`AdminConnActivity`], to the HTTP/2 and version-sniff windows that
    /// timer cannot reach. See [`serve_admin_io`].
    pub admin_http_header_read_timeout_seconds: u64,
    /// Admin TLS handshake timeout (seconds). 0 disables.
    pub admin_tls_handshake_timeout_seconds: u64,
    /// Slowloris bounds for admin request bodies and HTTP/2 streams.
    pub admin_request_limits: AdminRequestLimits,
    /// Configured backend IP egress policy (`FERRUM_BACKEND_ALLOW_IPS`). Used to
    /// validate plugin endpoint IPs at the admin boundary in modes without a
    /// `ProxyState` (e.g. control plane), so CP-accepted configs match what data
    /// planes will accept.
    pub backend_allow_ips: crate::config::BackendEgressPolicy,
    /// Process-level OpenAPI external `$ref` gate and budgets (from EnvConfig).
    pub external_ref_policy: std::sync::Arc<crate::admin::api_specs::ExternalRefProcessPolicy>,
    /// Loader used when external `$ref` resolution is effectively enabled.
    /// Serving modes install [`crate::admin::api_specs::DefaultExternalDocumentLoader`];
    /// tests substitute their own in-memory loader through the trait.
    pub external_ref_loader: std::sync::Arc<dyn crate::admin::api_specs::ExternalDocumentLoader>,
    /// How a committed config mutation reaches this process's poll loop.
    /// `None` in modes without a poll loop and in tests that do not run one, so
    /// existing write handlers stay non-blocking.
    pub runtime_config_apply: Option<AdminWriteApply>,
}

/// What a committed config mutation does to the poll loop of the process that
/// took it.
#[derive(Clone)]
pub enum AdminWriteApply {
    /// Database mode: the mutation returns 2xx only after the poll loop
    /// publishes a covering `config_changes` watermark (issue #3926).
    Live(Arc<RuntimeConfigApply>),
    /// Control plane: the mutation wakes the poll loop and never waits for it.
    /// The response is the one a control plane gives without a wake.
    ///
    /// The scope is shared: `AdminState` is cloned for every connection and
    /// request, and an explicit namespace list can be long.
    Wake {
        scope: Arc<CpScope>,
        signal: Arc<ConfigChangeWakeSignal>,
    },
}

impl AdminWriteApply {
    fn serves_namespace(&self, namespace: &str) -> bool {
        match self {
            Self::Live(apply) => apply.serves_namespace(namespace),
            Self::Wake { scope, .. } => scope.includes(namespace),
        }
    }
}

impl From<Arc<RuntimeConfigApply>> for AdminWriteApply {
    fn from(apply: Arc<RuntimeConfigApply>) -> Self {
        Self::Live(apply)
    }
}

impl AdminState {
    /// Get the current cached config if available.
    fn cached_gateway_config(&self) -> Option<Arc<GatewayConfig>> {
        self.cached_config.as_ref().map(|c| c.load_full())
    }

    /// Observe-only write-gate evaluation (issue #3001).
    ///
    /// Used by `/health` and policy tests. **Mutation handlers must call
    /// [`Self::admit_write`] instead** so a reconnect cannot redirect an
    /// already-admitted write onto a newly published failover topology.
    ///
    /// Observationally pure: does not mutate failover topology counters or
    /// risk markers. Opt-in enablement is recorded by the store when
    /// `set_failover_allow_writes(true)` is applied on failover topology.
    pub fn check_write_allowed(&self) -> Option<Response<Full<Bytes>>> {
        self.evaluate_write_gate()
    }

    /// Whether admin mutations are currently blocked (same policy as
    /// [`Self::check_write_allowed`], for observe-only callers such as `/health`).
    ///
    /// Evaluates the exact same boolean predicates without serializing a JSON
    /// error body or constructing a `hyper::Response`.
    pub fn admin_writes_currently_blocked(&self) -> bool {
        if self.read_only {
            return true;
        }
        if let Some(ref flag) = self.db_available
            && !flag.load(Ordering::Relaxed)
        {
            return true;
        }
        if self.admin_audit_enabled && audit::fail_closed_block_reason().is_some() {
            return true;
        }
        if let Some(ref db) = self.db {
            let topology = db.failover_topology_status();
            if !topology.primary_active && !topology.allow_writes {
                return true;
            }
        }
        false
    }

    /// Wake a control plane's poll loop after a restore that answers an error but
    /// left a complete configuration: it was rolled back, or only something that
    /// follows the import failed, which is the release of the admission guard or
    /// the namespace registry row. The restore's clear and
    /// import commit separately, so a poll that another write woke may have
    /// published the gap between them, and the error response skips
    /// [`Self::complete_live_config_mutation_after_commit`].
    ///
    /// After a rollback `?apply=async` does not suppress this wake: it repairs
    /// what the data planes hold rather than publishing the client's change. The
    /// caller still holds its pins, which can only delay a reconnect until it
    /// returns. A no-op outside control-plane mode.
    fn wake_control_plane_after_restore_error(&self, namespace: &str) {
        if let Some(AdminWriteApply::Wake { scope, signal }) = self.runtime_config_apply.as_ref()
            && scope.includes(namespace)
        {
            signal.signal();
        }
    }

    /// After a config-database mutation commits, capture the covering
    /// `config_changes` watermark from the **same pinned write topology**
    /// that just persisted the row (issue #3926).
    ///
    /// Call this after persist succeeds and **before** dropping the
    /// write-topology permit (and before dropping a still-held namespace
    /// admission guard). A sequence-read failure is a truthful `503`
    /// `sequence_unavailable` after a durable commit.
    ///
    /// No-ops when this process has no poll loop (DP/file/tests) or when the
    /// write targeted a namespace this process does not serve. A control plane
    /// captures no watermark: it only prepares a poll-loop wake.
    #[allow(clippy::result_large_err)]
    pub async fn prepare_live_apply_after_commit(
        &self,
        namespace: &str,
        topology_epoch: u64,
    ) -> Result<PreparedLiveApply, Response<Full<Bytes>>> {
        let Some(apply) = self.runtime_config_apply.as_ref() else {
            return Ok(PreparedLiveApply::noop());
        };
        if !apply.serves_namespace(namespace) {
            return Ok(PreparedLiveApply::noop());
        }
        let apply = match apply {
            AdminWriteApply::Live(apply) => apply,
            AdminWriteApply::Wake { signal, .. } => {
                return Ok(PreparedLiveApply::wake_only(signal.clone()));
            }
        };
        let Some(db) = self.db.as_ref() else {
            warn_persistence_failure_redacted("admin_write_live_apply_store");
            return Err(live_apply_failure_response(
                LiveApplyFailure::SequenceUnavailable,
            ));
        };
        if db.config_topology_epoch() != topology_epoch {
            warn_persistence_failure_redacted("admin_write_live_apply_topology");
            return Err(live_apply_failure_response(
                LiveApplyFailure::SequenceUnavailable,
            ));
        }
        match db.latest_change_sequence(namespace).await {
            Ok(sequence) if db.config_topology_epoch() == topology_epoch => {
                let cursor = LiveApplyCursor::new(topology_epoch, sequence);
                apply.record_issued_cursor(cursor);
                Ok(PreparedLiveApply::from_covering_cursor(cursor))
            }
            Ok(_) => {
                warn_persistence_failure_redacted("admin_write_live_apply_topology");
                Err(live_apply_failure_response(
                    LiveApplyFailure::SequenceUnavailable,
                ))
            }
            Err(_error) => {
                warn_persistence_failure_redacted("admin_write_live_apply_sequence");
                Err(live_apply_failure_response(
                    LiveApplyFailure::SequenceUnavailable,
                ))
            }
        }
    }

    /// Phase 2: wait on a covering watermark captured by
    /// [`Self::prepare_live_apply_after_commit`]. Call **after** releasing
    /// topology / namespace pins. Never re-queries `latest_change_sequence`.
    ///
    /// On a control plane this is where the poll-loop wake is raised: the commit
    /// is durable and no pin can hold up the poll or a reconnect it needs.
    #[allow(clippy::result_large_err)]
    pub async fn await_prepared_live_apply(
        &self,
        prepared: &PreparedLiveApply,
    ) -> Result<(), Response<Full<Bytes>>> {
        let Some(cursor) = prepared.covering_cursor() else {
            prepared.raise_wake();
            return Ok(());
        };
        let Some(AdminWriteApply::Live(apply)) = self.runtime_config_apply.as_ref() else {
            return Err(live_apply_failure_response(
                LiveApplyFailure::SequenceUnavailable,
            ));
        };
        let Some(db) = self.db.as_ref() else {
            return Err(live_apply_failure_response(
                LiveApplyFailure::SequenceUnavailable,
            ));
        };
        if db.config_topology_epoch() != cursor.topology_epoch {
            return Err(live_apply_failure_response(
                LiveApplyFailure::SequenceUnavailable,
            ));
        }
        apply
            .await_committed_cursor(cursor)
            .await
            .map_err(live_apply_failure_response)?;
        // The coordinator and database epoch are deliberately checked on both
        // sides of the await. An old poll can finish concurrently with a
        // reconnect, but it cannot turn that race into a successful response.
        if db.config_topology_epoch() != cursor.topology_epoch {
            return Err(live_apply_failure_response(
                LiveApplyFailure::SequenceUnavailable,
            ));
        }
        Ok(())
    }

    /// Overlay live-apply waiting onto a successful mutation response using a
    /// previously captured covering watermark.
    pub async fn finish_prepared_live_apply(
        &self,
        prepared: PreparedLiveApply,
        response: Response<Full<Bytes>>,
    ) -> Response<Full<Bytes>> {
        if !response.status().is_success() {
            return response;
        }
        match self.await_prepared_live_apply(&prepared).await {
            Ok(()) => response,
            Err(failure) => failure,
        }
    }

    /// Capture the covering watermark while `pins` (write-topology permit and
    /// a still-held namespace admission guard, when the handler still has one)
    /// remain live, then drop those pins **before** waiting so a poll or
    /// reconnect needed to publish the generation is not blocked.
    ///
    /// This is the only supported success-path completion for config-database
    /// mutations. Non-success responses skip capture and wait.
    /// Heap-boxed [`Self::complete_live_config_mutation_after_commit`].
    ///
    /// At the coverage profile's `opt-level = 0`, every temporary in a
    /// coroutine's `poll` body is a fixed alloca emitted on entry, so awaiting
    /// the generic async fn directly charges its whole future — a
    /// `Response<Full<Bytes>>`, the pins, and the live-apply wait state — to
    /// EVERY admin write handler's frame. Adding that to the API-spec handlers
    /// overflowed the stack in the `admin-api` coverage shard (22 tests
    /// aborting with `fatal runtime error: stack overflow`).
    ///
    /// A call-site `Box::pin` does not fix this: the future is still
    /// materialized in the caller's frame before it is moved to the heap. The
    /// box has to happen behind an `#[inline(never)]` boundary so the
    /// construction lands in THIS function's frame and the caller keeps only a
    /// pointer. Same remedy as the #3764 / #3820 coverage overflows.
    #[inline(never)]
    pub fn complete_live_config_mutation_after_commit_boxed<'a, P>(
        &'a self,
        namespace: &'a str,
        pins: P,
        response: Response<Full<Bytes>>,
        mode: LiveApplyMode,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<Full<Bytes>>> + Send + 'a>>
    where
        P: LiveApplyTopologyPins + Send + 'a,
    {
        Box::pin(self.complete_live_config_mutation_after_commit(namespace, pins, response, mode))
    }

    pub async fn complete_live_config_mutation_after_commit<P>(
        &self,
        namespace: &str,
        pins: P,
        response: Response<Full<Bytes>>,
        mode: LiveApplyMode,
    ) -> Response<Full<Bytes>>
    where
        P: LiveApplyTopologyPins,
    {
        if !response.status().is_success() {
            drop(pins);
            return response;
        }
        let topology_epoch = pins.topology_epoch();
        let prepared = match self
            .prepare_live_apply_after_commit(namespace, topology_epoch)
            .await
        {
            Ok(prepared) => prepared,
            Err(failure) => {
                drop(pins);
                return failure;
            }
        };
        drop(pins);
        let Some(cursor) = prepared.covering_cursor() else {
            // No poll-loop coordinator, or a namespace this process does not
            // serve: there is no local generation to wait for or defer, in
            // either mode (documented in docs/admin_api.md). A control plane's
            // synchronous write still wakes its poll loop; a deferred one leaves
            // the change to the periodic tick, for the reason given below.
            return match mode {
                LiveApplyMode::Sync => self.finish_prepared_live_apply(prepared, response).await,
                LiveApplyMode::Deferred => response,
            };
        };
        match mode {
            LiveApplyMode::Sync => {
                // The cursor header rides on BOTH outcomes: on 2xx it names the
                // proven-live generation; on the committed-but-not-live `503`
                // (`reload_timeout` / `config_rejected`) it is what lets the
                // caller keep gating on `GET /config/apply-status` instead of
                // guessing whether a durable commit ever converged.
                let response = self.finish_prepared_live_apply(prepared, response).await;
                attach_config_cursor_header(response, cursor)
            }
            LiveApplyMode::Deferred => {
                // Explicit `?apply=async` (issue #4139): the row is durable and
                // the covering cursor was captured fail-closed under the pins,
                // but the client chose not to pay the synchronous reload.
                // Answer 202 — never a 2xx that claims live.
                //
                // Deliberately NO immediate poll wake here. A bulk stream of
                // deferred writes with per-write wakes turns the poll loop
                // into gapless back-to-back reloads that saturate the
                // database in exactly the scenario this mode exists for
                // (observed starving the namespace admission lease renewer on
                // the 30k PostgreSQL scaling leg). Background convergence
                // rides the periodic `FERRUM_DB_POLL_INTERVAL` tick and the
                // change-stream backstop — the pre-#3987 external-writer
                // cadence — and a blocking `GET /config/apply-status` probe
                // raises the immediate wake the moment convergence is
                // actually demanded.
                let mut response = attach_config_cursor_header(response, cursor);
                *response.status_mut() = StatusCode::ACCEPTED;
                response
            }
        }
    }

    /// Admit an Admin API mutation under a write-topology pin (issue #3001).
    ///
    /// Acquires a backend topology pin **before** evaluating sticky-failover
    /// policy, and returns that pin so the caller retains it through
    /// persistence and covering-sequence capture. Drop the pin before the
    /// live-apply wait so a poll or reconnect needed to publish that
    /// generation is not blocked. Ordering:
    /// - If a failover reconnect publishes first, this returns the existing
    ///   `503` fail-closed response (or admits under opt-in and pins failover).
    /// - If this pin wins first, reconnect publication waits (SQL) or
    ///   fail-fast defers (Mongo) until the permit drops, so the mutation
    ///   cannot silently land on a different topology.
    ///
    /// Use this for config-database mutations (CRUD, credentials, API specs,
    /// batch, restore). Managed TLS / ACME handlers mutate independent stores
    /// and must call [`Self::admit_non_config_db_write`] instead.
    // Returning the constructed response by value matches the established admin
    // admission contract; boxing would add allocation and API churn to a cold
    // rejection path without reducing the successful-path footprint.
    #[allow(clippy::result_large_err)]
    pub async fn admit_write(
        &self,
    ) -> Result<crate::config::db_backend::DbWriteTopologyPermit, Response<Full<Bytes>>> {
        // Mutation admission re-attempts the bounded durable prepare even when
        // the previous attempt latched an unavailable reason. Otherwise a
        // transient spool I/O error would permanently wedge fail-closed writes
        // after the filesystem recovered. Observe-only health still uses the
        // cached reason through `evaluate_write_gate()`.
        if let Some(response) = self.admit_read_only_gate() {
            return Err(response);
        }
        if let Some(response) = self.evaluate_db_unavailable_gate() {
            return Err(response);
        }
        if let Some(ref db) = self.db {
            let permit = db.acquire_write_topology_permit().await;
            let topology = db.failover_topology_status();
            if !topology.primary_active && !topology.allow_writes {
                return Err(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({
                        "error": "Admin writes are disabled while connected to a failover database; set FERRUM_DB_FAILOVER_ALLOW_WRITES=true only for synchronously replicated multi-primary topologies"
                    }),
                ));
            }
            if !topology.primary_active {
                db.note_failover_admin_write();
            }
            if let Some(response) = self.prepare_audit_intent().await {
                return Err(response);
            }
            return Ok(permit);
        }
        if let Some(response) = self.prepare_audit_intent().await {
            return Err(response);
        }
        Ok(crate::config::db_backend::DbWriteTopologyPermit::noop())
    }

    /// Durably prepare the pre-mutation audit intent for the in-flight request
    /// (issue #2421).
    ///
    /// This is the last step of admission, immediately before the handler
    /// performs the configuration mutation, so a committed mutation can never
    /// exist without durable audit evidence. Under `fail_closed` a failed
    /// handoff refuses the mutation with `503` and a closed static reason —
    /// never a path or an OS error. Under `fail_open` the mutation proceeds
    /// after a fixed-cardinality warning and counter, and the pipeline stops
    /// claiming durable audit coverage on `/health` and `/metrics`.
    async fn prepare_audit_intent(&self) -> Option<Response<Full<Bytes>>> {
        // `prepare_request_intent` counts the refusal itself.
        let reason = audit::prepare_request_intent(self.admin_audit_enabled).await?;
        Some(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "Admin mutations are refused because the audit pipeline cannot durably record events (FERRUM_ADMIN_AUDIT_UNAVAILABLE_POLICY=fail_closed)",
                "audit_unavailable_reason": reason
            }),
        ))
    }

    /// Admit a mutation that does **not** touch the sticky config-database
    /// topology (managed TLS / ACME file stores).
    ///
    /// Applies the pre-existing non-topology Admin write gates (explicit
    /// read-only mode and database-unavailable), then durably prepares the
    /// audit intent before the independent-store mutation. Does **not** acquire
    /// a config-DB write-topology pin and does **not** apply
    /// `FERRUM_DB_FAILOVER_ALLOW_WRITES`, so slow ACME network work cannot
    /// defer failover/failback and independent TLS stores are not gated by
    /// sticky DB failover policy.
    // Returning the response by value keeps this gate identical to the async
    // `admit_write` contract and lets every handler return it without an extra
    // allocation/dereference layer on an already exceptional path.
    #[allow(clippy::result_large_err)]
    pub async fn admit_non_config_db_write(&self) -> Result<(), Response<Full<Bytes>>> {
        if let Some(response) = self.admit_read_only_gate() {
            return Err(response);
        }
        if let Some(response) = self.evaluate_db_unavailable_gate() {
            return Err(response);
        }
        if let Some(response) = self.prepare_audit_intent().await {
            return Err(response);
        }
        Ok(())
    }

    /// Admit an audited operational action that does not mutate either the
    /// configuration database or an independently persisted store (for
    /// example, an explicit TLS source reload). It participates only in the
    /// durable audit handoff policy; read-only and database-availability gates
    /// remain unchanged for the operational action itself.
    #[allow(clippy::result_large_err)]
    pub(super) async fn admit_audited_operation(&self) -> Result<(), Response<Full<Bytes>>> {
        if let Some(response) = self.prepare_audit_intent().await {
            return Err(response);
        }
        Ok(())
    }

    fn evaluate_non_topology_write_gate(&self) -> Option<Response<Full<Bytes>>> {
        if let Some(response) = self.evaluate_independent_store_write_gate() {
            return Some(response);
        }
        // Audit fail-closed policy (issue #2421). Refusing a mutation that
        // cannot be durably audited is strictly better than performing it and
        // reporting the audit failure afterwards, so the gate runs *before* the
        // write rather than converting a committed mutation into a 503. The
        // reason is a closed static label — never a path or an OS error.
        if self.admin_audit_enabled
            && let Some(reason) = audit::fail_closed_block_reason()
        {
            return Some(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": "Admin mutations are refused because the audit pipeline cannot durably record events (FERRUM_ADMIN_AUDIT_UNAVAILABLE_POLICY=fail_closed)",
                    "audit_unavailable_reason": reason
                }),
            ));
        }
        None
    }

    fn read_only_forbidden_response() -> Response<Full<Bytes>> {
        json_response(
            StatusCode::FORBIDDEN,
            &json!({"error": "Admin API is in read-only mode"}),
        )
    }

    /// Admission-only read-only gate. Observationally pure callers such as
    /// [`Self::check_write_allowed`] use [`Self::evaluate_independent_store_write_gate`]
    /// instead so health probes do not inflate rejection counters or logs.
    fn admit_read_only_gate(&self) -> Option<Response<Full<Bytes>>> {
        if !self.read_only {
            return None;
        }
        note_read_only_rejection();
        Some(Self::read_only_forbidden_response())
    }

    fn evaluate_db_unavailable_gate(&self) -> Option<Response<Full<Bytes>>> {
        if let Some(ref flag) = self.db_available
            && !flag.load(Ordering::Relaxed)
        {
            // `failure_class` matches the restore abort contract, so recovery
            // tooling sees the same retryable class for the whole outage, not
            // only until the first failed poll engages this gate (#7719).
            return Some(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": "Database is currently unavailable — admin API is temporarily read-only",
                    "failure_class": "connectivity",
                }),
            ));
        }
        None
    }

    /// Common gates for mutations of stores independent from config-DB
    /// topology and from the config-DB audit event stream.
    fn evaluate_independent_store_write_gate(&self) -> Option<Response<Full<Bytes>>> {
        if self.read_only {
            return Some(Self::read_only_forbidden_response());
        }
        self.evaluate_db_unavailable_gate()
    }

    fn evaluate_write_gate(&self) -> Option<Response<Full<Bytes>>> {
        if let Some(response) = self.evaluate_non_topology_write_gate() {
            return Some(response);
        }
        if let Some(ref db) = self.db {
            let topology = db.failover_topology_status();
            if !topology.primary_active && !topology.allow_writes {
                return Some(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({
                        "error": "Admin writes are disabled while connected to a failover database; set FERRUM_DB_FAILOVER_ALLOW_WRITES=true only for synchronously replicated multi-primary topologies"
                    }),
                ));
            }
        }
        None
    }
}

static READ_ONLY_REJECTION_WARN_LAST_MS: AtomicU64 = AtomicU64::new(0);

/// Count and emit a bounded structured warning for one admin mutation refused
/// by read-only mode. Called only from admission paths, never from observe-only
/// gates such as [`AdminState::check_write_allowed`].
fn note_read_only_rejection() {
    let total = crate::plugins::prometheus_metrics::global_registry()
        .record_admin_read_only_rejection()
        .saturating_add(1);

    let should_sample = total == 1 || total.is_multiple_of(1_024);
    if !should_sample {
        return;
    }
    const WINDOW_MS: u64 = 5_000;
    let now = crate::socket_opts::monotonic_now_ms();
    let last = READ_ONLY_REJECTION_WARN_LAST_MS.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < WINDOW_MS {
        return;
    }
    if READ_ONLY_REJECTION_WARN_LAST_MS
        .compare_exchange(last, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let Some((method, path, namespace)) = audit::read_only_rejection_log_context() else {
        return;
    };
    warn!(
        method = %method,
        path = %path,
        namespace = %namespace,
        outcome = "forbidden",
        total_rejections = total,
        "admin mutation blocked by read-only mode"
    );
}

// Consumed only by the external `tests/` crates.
#[doc(hidden)]
pub fn reset_read_only_rejection_observability_for_test() {
    READ_ONLY_REJECTION_WARN_LAST_MS.store(0, Ordering::Relaxed);
    crate::plugins::prometheus_metrics::global_registry()
        .reset_admin_read_only_rejection_metrics_for_test();
}

/// Configured maximum age of the cached TLS inventory snapshot behind the
/// `/metrics` certificate gauges (`FERRUM_TLS_INVENTORY_SNAPSHOT_TTL_SECONDS`).
/// `0` disables the bounded background refresh. Modes without proxy state fall
/// back to the built-in default.
fn tls_inventory_snapshot_ttl_seconds(state: &AdminState) -> u64 {
    state
        .proxy_state
        .as_ref()
        .map(|proxy| proxy.env_config.tls_inventory_snapshot_ttl_seconds)
        .unwrap_or(crate::tls::inventory_cache::DEFAULT_SNAPSHOT_TTL_SECONDS)
}

fn tls_inventory_cache(state: &AdminState) -> &Arc<crate::tls::inventory_cache::TlsInventoryCache> {
    match state.proxy_state.as_ref() {
        Some(proxy) => &proxy.tls_inventory_cache,
        None => crate::tls::inventory_cache::process_cache(),
    }
}

fn admin_metrics_registry(
    state: &AdminState,
) -> Arc<crate::plugins::prometheus_metrics::MetricsRegistry> {
    state
        .proxy_state
        .as_ref()
        .map(|proxy| Arc::clone(&proxy.admin_metrics_registry))
        .unwrap_or_else(crate::plugins::prometheus_metrics::global_registry)
}

/// Register the metrics inventory collector and warm the snapshot when an admin
/// listener starts, so the first Prometheus scrape already has certificate
/// metadata instead of waiting for its own background refresh to land.
fn warm_tls_inventory_snapshot(state: &AdminState) {
    tls_management::replace_metrics_inventory_collector_for_serving_cycle(state);
    let ttl_seconds = tls_inventory_snapshot_ttl_seconds(state);
    if ttl_seconds > 0 {
        let ttl = Duration::from_secs(ttl_seconds);
        let _ = tls_inventory_cache(state).schedule_refresh_if_due(ttl);
    }
}

/// Start the Admin API listener with optional TLS support and signal readiness
/// after the TCP socket binds successfully.
pub async fn start_admin_listener_with_tls_and_signal(
    addr: SocketAddr,
    state: AdminState,
    shutdown: tokio::sync::watch::Receiver<bool>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    started_tx: Option<tokio::sync::oneshot::Sender<()>>,
    conn_limiter: Arc<conn_limit::AdminConnLimiter>,
) -> Result<(), anyhow::Error> {
    let listener = TcpListener::bind(addr).await?;
    info!("Admin API listener started on {}", addr);
    if let Some(started_tx) = started_tx {
        let _ = started_tx.send(());
    }
    serve_admin_on_listener(listener, state, shutdown, tls_config, conn_limiter).await
}

/// Start the Admin API HTTPS listener with a hot-swappable frontend TLS slot
/// and signal readiness after the TCP socket binds successfully.
pub async fn start_admin_listener_with_dynamic_tls_and_signal(
    addr: SocketAddr,
    state: AdminState,
    shutdown: tokio::sync::watch::Receiver<bool>,
    tls_slot: crate::tls::SharedFrontendTls,
    started_tx: Option<tokio::sync::oneshot::Sender<()>>,
    conn_limiter: Arc<conn_limit::AdminConnLimiter>,
) -> Result<(), anyhow::Error> {
    let listener = TcpListener::bind(addr).await?;
    info!("Admin API listener started on {}", addr);
    if let Some(started_tx) = started_tx {
        let _ = started_tx.send(());
    }
    serve_admin_on_listener_with_dynamic_tls(listener, state, shutdown, tls_slot, conn_limiter)
        .await
}

/// Run the Admin API accept loop on a pre-bound `TcpListener`.
///
/// Useful for tests that allocate an ephemeral port up front: passing the
/// listener through avoids the bind→drop→rebind window where another process
/// can steal the port between releasing it and the listener task re-binding.
/// Production callers go through [`start_admin_listener_with_tls_and_signal`],
/// which binds internally and signals startup readiness. Mesh mode binds with
/// `modes::mesh::bind_mesh_admin_listener` and passes the listener here.
///
/// `file::serve` (the in-process gateway entry point) calls this for a
/// supplied `ServeOptions::admin_http` listener, and for
/// `ServeOptions::admin_https` when frontend TLS live reload did not prepare
/// a hot-swap slot. When a slot is present, file mode uses
/// [`serve_admin_on_listener_with_dynamic_tls`] instead so cert rotation
/// reaches the caller-owned HTTPS socket.
pub async fn serve_admin_on_listener(
    listener: TcpListener,
    state: AdminState,
    shutdown: tokio::sync::watch::Receiver<bool>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    conn_limiter: Arc<conn_limit::AdminConnLimiter>,
) -> Result<(), anyhow::Error> {
    // Publish the limiter so `/metrics` can render its gauge/counters.
    admin_metrics_registry(&state).set_admin_conn_metrics(conn_limiter.clone());
    // Publish the metrics-safe TLS inventory collector and warm its snapshot so
    // the first scrape reads cached certificate metadata instead of loading
    // TLS material inline (issue #2410).
    warm_tls_inventory_snapshot(&state);
    let mut shutdown_rx = shutdown;
    let mut accept_backoff = crate::util::accept_backoff::AcceptBackoff::new();
    let mut accept_err_log = crate::util::accept_backoff::LogRateLimiter::new();
    let mut reject_log = crate::util::accept_backoff::LogRateLimiter::new();

    loop {
        tokio::select! {
            result = listener.accept() => {
                match result {
                    Ok((stream, remote_addr)) => {
                        accept_backoff.on_success();
                        // Admin IP allowlist: reject connections from non-allowed IPs
                        // at the TCP level, before TLS handshake or request processing.
                        if !state.admin_allowed_cidrs.is_empty()
                            && !state.admin_allowed_cidrs.contains(&remote_addr.ip())
                        {
                            debug!(
                                remote_addr = %remote_addr.ip(),
                                "Admin connection rejected: IP not in FERRUM_ADMIN_ALLOWED_CIDRS"
                            );
                            drop(stream);
                            continue;
                        }

                        // Admin connection cap: acquire a permit before spawning
                        // a per-connection task. Over-limit connections are
                        // dropped (TCP RST) with zero task/TLS-handshake overhead.
                        let conn_permit = match conn_limiter.try_acquire(remote_addr.ip()) {
                            Ok(permit) => permit,
                            Err(reason) => {
                                if let Some(suppressed) =
                                    reject_log.on_event(crate::socket_opts::monotonic_now_ms())
                                {
                                    warn!(
                                        suppressed,
                                        remote_addr = %remote_addr.ip(),
                                        reason = reason.as_label(),
                                        "Admin connection rejected: connection limit reached"
                                    );
                                }
                                drop(stream);
                                continue;
                            }
                        };

                        let state = state.clone();
                        // Capture the admin client-trust generation BEFORE the
                        // `ServerConfig` this handshake will use is selected
                        // (issue #3857). Publication swaps the material first
                        // and advances the generation second, so reading them
                        // in this order keeps the captured generation at or
                        // older than the verifier actually served — the
                        // conservative direction. `None`, and therefore zero
                        // per-connection cost, unless the admin trust domain is
                        // armed, which requires both live reload and a
                        // configured admin client-CA bundle.
                        let client_trust_admission = if tls_config.is_some() {
                            capture_admin_client_trust()
                        } else {
                            None
                        };
                        let tls_config = tls_config.clone();

                        tokio::spawn(async move {
                            // Hold the permit for the connection lifetime; it is
                            // released on every exit path when this drops.
                            let _conn_permit = conn_permit;
                            let result = if let Some(tls_config) = tls_config {
                                // Handle TLS connection
                                handle_admin_tls_connection(
                                    stream,
                                    remote_addr,
                                    state,
                                    tls_config,
                                    client_trust_admission,
                                    None,
                                )
                                .await
                            } else {
                                // Handle plain HTTP connection
                                handle_admin_connection(stream, remote_addr, state).await
                            };

                            if let Err(e) = result {
                                debug!("Admin connection handling error: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        // Bound the log rate independently of the backoff: an
                        // abort/reset flood is not backed off, so emit the
                        // first error then one summary per second with the
                        // suppressed count.
                        if let Some(suppressed) =
                            accept_err_log.on_event(crate::socket_opts::monotonic_now_ms())
                        {
                            error!(suppressed, "Failed to accept admin connection: {}", e);
                        }
                        // Back off on a sustained fd-exhaustion run so accept()
                        // cannot busy-spin a core (abort/reset floods make
                        // progress and are not throttled; see AcceptBackoff).
                        if let Some(delay) = accept_backoff.on_error(e.kind()) {
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                info!("Admin API listener shutting down");
                return Ok(());
            }
        }
    }
}

/// Admin HTTPS accept loop that reads the active `Arc<rustls::ServerConfig>`
/// from a shared `ArcSwap` slot on every new connection, allowing the
/// frontend TLS file-watch task to atomically swap in a rotated cert/key
/// pair without restarting the listener.
///
/// Used by the env-bound admin HTTPS path (via
/// [`start_admin_listener_with_dynamic_tls_and_signal`]) and by
/// `file::serve` when a caller-owned `ServeOptions::admin_https` socket is
/// served with live reload enabled — both paths share this accept loop so
/// cert rotation is not limited to process-bound listeners.
///
/// In-flight admin connections keep their original `ServerConfig` because
/// rustls consults it only during the handshake. Cert/key-only and additive
/// trust rotations leave those sessions running; an accepted client-CA or CRL
/// narrowing retires client-certificate-authenticated sessions through the
/// separate trust fence below. When the slot holds `None` (e.g., live reload was
/// turned on with no cert/key configured), the connection is dropped with
/// a debug log — the admin listener cannot serve TLS without a config and
/// must not silently downgrade to plaintext.
pub async fn serve_admin_on_listener_with_dynamic_tls(
    listener: TcpListener,
    state: AdminState,
    shutdown: tokio::sync::watch::Receiver<bool>,
    tls_slot: crate::tls::SharedFrontendTls,
    conn_limiter: Arc<conn_limit::AdminConnLimiter>,
) -> Result<(), anyhow::Error> {
    // Publish the limiter so `/metrics` can render its gauge/counters.
    admin_metrics_registry(&state).set_admin_conn_metrics(conn_limiter.clone());
    // Publish the metrics-safe TLS inventory collector and warm its snapshot so
    // the first scrape reads cached certificate metadata instead of loading
    // TLS material inline (issue #2410).
    warm_tls_inventory_snapshot(&state);
    let mut shutdown_rx = shutdown;
    let mut accept_backoff = crate::util::accept_backoff::AcceptBackoff::new();
    let mut accept_err_log = crate::util::accept_backoff::LogRateLimiter::new();
    let mut reject_log = crate::util::accept_backoff::LogRateLimiter::new();

    loop {
        tokio::select! {
            result = listener.accept() => {
                match result {
                    Ok((stream, remote_addr)) => {
                        accept_backoff.on_success();
                        if !state.admin_allowed_cidrs.is_empty()
                            && !state.admin_allowed_cidrs.contains(&remote_addr.ip())
                        {
                            debug!(
                                remote_addr = %remote_addr.ip(),
                                "Admin connection rejected: IP not in FERRUM_ADMIN_ALLOWED_CIDRS"
                            );
                            drop(stream);
                            continue;
                        }

                        // Admin connection cap (see `serve_admin_on_listener`):
                        // acquire before spawning / before the TLS handshake.
                        let conn_permit = match conn_limiter.try_acquire(remote_addr.ip()) {
                            Ok(permit) => permit,
                            Err(reason) => {
                                if let Some(suppressed) =
                                    reject_log.on_event(crate::socket_opts::monotonic_now_ms())
                                {
                                    warn!(
                                        suppressed,
                                        remote_addr = %remote_addr.ip(),
                                        reason = reason.as_label(),
                                        "Admin connection rejected: connection limit reached"
                                    );
                                }
                                drop(stream);
                                continue;
                            }
                        };

                        // Issue #3857. Read the generation BEFORE the slot, never
                        // after: the reload task stores the rotated
                        // `ServerConfig` and only then advances the generation,
                        // so this order guarantees the captured generation is at
                        // or older than the verifier this handshake runs. Reading
                        // the slot first would let a connection that handshakes
                        // against the withdrawn verifier claim the
                        // post-withdrawal generation and escape the fence.
                        let client_trust_admission = capture_admin_client_trust();
                        let tls_config = tls_slot.load().as_ref().clone();
                        let tls_reload_slot = tls_slot.clone();
                        let state = state.clone();

                        tokio::spawn(async move {
                            // Hold the permit for the connection lifetime.
                            let _conn_permit = conn_permit;
                            let Some(tls_config) = tls_config else {
                                debug!(
                                    remote_addr = %remote_addr.ip(),
                                    "Admin HTTPS connection dropped: TLS slot is empty (live-reload race or misconfiguration)"
                                );
                                drop(stream);
                                return;
                            };
                            if let Err(e) = handle_admin_tls_connection(
                                stream,
                                remote_addr,
                                state,
                                tls_config,
                                client_trust_admission,
                                Some(tls_reload_slot),
                            )
                            .await
                            {
                                debug!("Admin connection handling error: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        // Bound the log rate independently of the backoff: an
                        // abort/reset flood is not backed off, so emit the
                        // first error then one summary per second with the
                        // suppressed count.
                        if let Some(suppressed) =
                            accept_err_log.on_event(crate::socket_opts::monotonic_now_ms())
                        {
                            error!(suppressed, "Failed to accept admin connection: {}", e);
                        }
                        // Back off on a sustained fd-exhaustion run so accept()
                        // cannot busy-spin a core (abort/reset floods make
                        // progress and are not throttled; see AcceptBackoff).
                        if let Some(delay) = accept_backoff.on_error(e.kind()) {
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                info!("Admin API listener shutting down");
                return Ok(());
            }
        }
    }
}

/// Per-connection request-progress accounting used by the admin header/idle
/// watchdog in [`serve_admin_io`].
///
/// hyper's `header_read_timeout` covers exactly one window: an HTTP/1.1 message
/// head that is taking too long to arrive. Two windows on the admin listener
/// are outside it and were previously unbounded (issue #2404):
///
/// * the version-sniff read that `hyper_util`'s auto builder performs before it
///   knows whether the peer speaks HTTP/1.1 or HTTP/2 — a peer that connects
///   and sends nothing never reaches the HTTP/1 timer at all; and
/// * every HTTP/2 stream, where an incomplete `HEADERS`/`CONTINUATION` block
///   holds a stream slot indefinitely and one connection can multiplex many of
///   them.
///
/// Rather than reach into either protocol, the watchdog observes the one signal
/// both share: whether the connection is *delivering requests*. `dispatched`
/// counts request heads handed to the service; `in_flight` counts requests
/// whose response body has not yet been written out. A connection that neither
/// delivers a new request nor holds one in flight for a whole deadline window
/// is making no progress and is closed — the same outcome hyper's HTTP/1 timer
/// already produces for an idle or half-written head.
struct AdminConnActivity {
    /// Monotonically increasing count of request heads handed to the service.
    dispatched: AtomicU64,
    /// Requests currently between service entry and response-body drop.
    in_flight: AtomicU64,
    /// Monotonic milliseconds of the last dispatch or completion.
    last_progress_ms: AtomicU64,
}

/// Point-in-time read of [`AdminConnActivity`].
#[derive(Clone, Copy)]
struct AdminConnActivitySnapshot {
    dispatched: u64,
    in_flight: u64,
}

impl AdminConnActivity {
    fn new() -> Self {
        Self {
            dispatched: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            last_progress_ms: AtomicU64::new(crate::socket_opts::monotonic_now_ms()),
        }
    }

    fn touch(&self) {
        self.last_progress_ms
            .store(crate::socket_opts::monotonic_now_ms(), Ordering::SeqCst);
    }

    /// Read `in_flight` **before** `dispatched`. A guard drop stores in the
    /// opposite order (touch, then decrement), so observing `in_flight == 0`
    /// here guarantees the completing request's progress stamp is already
    /// visible to the `idle_for` read that follows.
    fn snapshot(&self) -> AdminConnActivitySnapshot {
        let in_flight = self.in_flight.load(Ordering::SeqCst);
        let dispatched = self.dispatched.load(Ordering::SeqCst);
        AdminConnActivitySnapshot {
            dispatched,
            in_flight,
        }
    }

    fn idle_for(&self) -> Duration {
        let last = self.last_progress_ms.load(Ordering::SeqCst);
        Duration::from_millis(crate::socket_opts::monotonic_now_ms().saturating_sub(last))
    }
}

/// Marks one admin request as in flight for the whole time it occupies the
/// connection: from service entry until hyper drops the response body (i.e.
/// until the response has been written). Holding it through the write keeps the
/// watchdog from closing a connection that is streaming a large `GET /backup`
/// out to a slow reader.
struct AdminActivityGuard(Arc<AdminConnActivity>);

impl AdminActivityGuard {
    fn new(activity: Arc<AdminConnActivity>) -> Self {
        activity.dispatched.fetch_add(1, Ordering::SeqCst);
        activity.in_flight.fetch_add(1, Ordering::SeqCst);
        activity.touch();
        Self(activity)
    }
}

impl Drop for AdminActivityGuard {
    fn drop(&mut self) {
        // Stamp before releasing: see `AdminConnActivity::snapshot`.
        self.0.touch();
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Per-connection byte budget (in KiB units) limiting buffered spec response
/// body memory held across multiplexed HTTP/2 streams on one admin connection.
///
/// Using a per-connection non-blocking semaphore prevents one stalled HTTP/2
/// reader from stacking dozens of multi-MiB spec responses while avoiding any
/// cross-connection or cross-namespace starvation.
#[derive(Clone)]
pub(crate) struct AdminConnResponseBudget {
    semaphore: Arc<tokio::sync::Semaphore>,
    capacity_kib: u32,
}

impl AdminConnResponseBudget {
    pub(crate) fn new(capacity_kib: u32) -> Self {
        let capacity_kib = capacity_kib.max(1);
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(capacity_kib as usize)),
            capacity_kib,
        }
    }

    fn cost_kib(&self, bytes: usize) -> Option<u32> {
        let kib = bytes.div_ceil(1024).max(1);
        let kib = u32::try_from(kib).ok()?;
        (kib <= self.capacity_kib).then_some(kib)
    }

    pub(crate) fn has_capacity_for_bytes(&self, bytes: usize) -> bool {
        self.cost_kib(bytes)
            .is_some_and(|cost| self.semaphore.available_permits() >= cost as usize)
    }

    /// Atomically reserve `bytes` from this connection's budget before
    /// acquiring global read codec slots or loading compressed spec blobs.
    pub(crate) fn try_reserve_bytes(&self, bytes: usize) -> Option<ResponseBodyBudgetReservation> {
        let cost_kib = self.cost_kib(bytes)?;
        self.semaphore
            .clone()
            .try_acquire_many_owned(cost_kib)
            .ok()
            .map(|permit| ResponseBodyBudgetReservation {
                budget: self.clone(),
                permit,
            })
    }

    pub(crate) fn try_acquire_bytes(&self, bytes: usize) -> Option<ResponseBodyBudgetPermit> {
        self.try_reserve_bytes(bytes)
            .map(|res| ResponseBodyBudgetPermit(Arc::new(res.permit)))
    }

    pub(crate) fn available_kib(&self) -> usize {
        self.semaphore.available_permits()
    }
}

/// Exclusive pre-response budget reservation held while fetching and decoding
/// a spec body, then adjusted to the exact final response size and converted
/// into a cloneable [`ResponseBodyBudgetPermit`].
pub(crate) struct ResponseBodyBudgetReservation {
    budget: AdminConnResponseBudget,
    permit: tokio::sync::OwnedSemaphorePermit,
}

impl ResponseBodyBudgetReservation {
    /// Currently reserved KiB held by this reservation.
    pub(crate) fn reserved_kib(&self) -> usize {
        self.permit.num_permits()
    }

    /// Best-effort advisory upper bound (in bytes) on the total capacity
    /// currently reachable by this reservation without blocking. Callers still
    /// enforce exact limits atomically via [`Self::try_grow_to_bytes`].
    pub(crate) fn max_available_bytes_hint(&self) -> usize {
        self.permit
            .num_permits()
            .saturating_add(self.budget.available_kib())
            .saturating_mul(1024)
    }

    /// Atomically grow this reservation up to `expected_bytes` before entering
    /// the blocking decode step (for example if a concurrent `PUT` replaced a
    /// small spec with a larger one between metadata preflight and content
    /// fetch). Returns `false` if `expected_bytes` exceeds the connection
    /// budget or the additional KiB are unavailable.
    pub(crate) fn try_grow_to_bytes(&mut self, expected_bytes: usize) -> bool {
        let Some(desired_kib) = self.budget.cost_kib(expected_bytes).map(|k| k as usize) else {
            return false;
        };
        let current_kib = self.permit.num_permits();
        if desired_kib <= current_kib {
            return true;
        }
        let Ok(delta) = u32::try_from(desired_kib - current_kib) else {
            return false;
        };
        let Ok(extra) = self.budget.semaphore.clone().try_acquire_many_owned(delta) else {
            return false;
        };
        self.permit.merge(extra);
        true
    }

    /// Adjust this reservation to `actual_bytes`, releasing excess KiB
    /// immediately or atomically acquiring any positive delta without blocking.
    pub(crate) fn adjust_to_bytes(
        mut self,
        actual_bytes: usize,
    ) -> Option<ResponseBodyBudgetPermit> {
        let desired_kib = self.budget.cost_kib(actual_bytes)? as usize;
        let current_kib = self.permit.num_permits();
        if desired_kib < current_kib {
            if let Some(excess) = self.permit.split(current_kib - desired_kib) {
                drop(excess);
            }
        } else if desired_kib > current_kib && !self.try_grow_to_bytes(actual_bytes) {
            return None;
        }
        Some(ResponseBodyBudgetPermit(Arc::new(self.permit)))
    }
}

/// Maximum chunk size allocated by budgeted writers and yielded per
/// `poll_frame` for budgeted responses. Each chunk is an independently
/// allocated `<= 64 KiB` buffer already accounted under its
/// [`ResponseBodyBudgetPermit`], so `GuardedAdminBody` moves chunks straight
/// into `GuardedAdminData` frames without copying or pinning a full-document
/// backing allocation.
pub(crate) const BUDGETED_BODY_CHUNK_BYTES: usize = 64 * 1024;

/// Cloneable RAII permit carried inside [`BudgetedResponseBody`] and cloned
/// onto every yielded [`GuardedAdminData`] frame so per-connection buffered
/// response memory stays accounted until both the body and all frames queued
/// in Hyper/`h2` have drained or dropped.
#[derive(Clone)]
pub(crate) struct ResponseBodyBudgetPermit(
    #[allow(dead_code)] Arc<tokio::sync::OwnedSemaphorePermit>,
);

/// Independently allocated `<= BUDGETED_BODY_CHUNK_BYTES` response chunks
/// paired with their per-connection [`ResponseBodyBudgetPermit`].
///
/// Moved out of response extensions by [`GuardedAdminBody::wrap_response`] (or
/// dropped immediately by [`strip_head_response_body`]) so outgoing HTTP/1 and
/// HTTP/2 frames move pre-budgeted chunks with zero extra copies.
#[derive(Clone)]
pub(crate) struct BudgetedResponseBody {
    chunks: std::collections::VecDeque<Bytes>,
    remaining_bytes: usize,
    permit: ResponseBodyBudgetPermit,
}

/// Backing owner for a single `<= BUDGETED_BODY_CHUNK_BYTES` chunk wrapped in
/// [`Bytes::from_owner`].
///
/// Field declaration order guarantees `bytes` is freed before `_permit` drops.
/// Because [`Bytes::split_to`] / [`bytes::Buf::copy_to_bytes`] shares this
/// owner via refcounting, any split prefix queued in `h2` after a stream reset
/// keeps the connection budget permit reserved until the last slice drops.
struct BudgetedChunkOwner {
    bytes: Vec<u8>,
    _permit: ResponseBodyBudgetPermit,
}

impl AsRef<[u8]> for BudgetedChunkOwner {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl BudgetedResponseBody {
    pub(crate) fn from_chunks(chunks: Vec<Vec<u8>>, permit: ResponseBodyBudgetPermit) -> Self {
        let mut queue = std::collections::VecDeque::with_capacity(chunks.len());
        let mut remaining_bytes = 0usize;
        for chunk in chunks {
            if chunk.is_empty() {
                continue;
            }
            remaining_bytes = remaining_bytes.saturating_add(chunk.len());
            queue.push_back(Bytes::from_owner(BudgetedChunkOwner {
                bytes: chunk,
                _permit: permit.clone(),
            }));
        }
        Self {
            chunks: queue,
            remaining_bytes,
            permit,
        }
    }

    pub(crate) fn total_len(&self) -> usize {
        self.remaining_bytes
    }

    pub(crate) fn chunks(&self) -> &std::collections::VecDeque<Bytes> {
        &self.chunks
    }
}

/// `bytes::Buf` frame yielded by [`GuardedAdminBody`]. Carries an optional
/// [`ResponseBodyBudgetPermit`] so the permit stays alive while the frame sits
/// in Hyper/`h2` send buffers awaiting socket write or flow-control window.
struct GuardedAdminData {
    bytes: Bytes,
    _budget_permit: Option<ResponseBodyBudgetPermit>,
}

impl bytes::Buf for GuardedAdminData {
    fn remaining(&self) -> usize {
        bytes::Buf::remaining(&self.bytes)
    }

    fn chunk(&self) -> &[u8] {
        bytes::Buf::chunk(&self.bytes)
    }

    fn advance(&mut self, cnt: usize) {
        bytes::Buf::advance(&mut self.bytes, cnt);
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        bytes::Buf::copy_to_bytes(&mut self.bytes, len)
    }
}

/// Admin response body that keeps its [`AdminActivityGuard`] alive until hyper
/// has finished writing the response and dropped the body.
struct GuardedAdminBody {
    inner: Full<Bytes>,
    /// Pre-chunked budgeted response moved out of response extensions. Each
    /// chunk is an independently allocated `<= 64 KiB` `Bytes` buffer already
    /// accounted under `budgeted.permit`, so `poll_frame` moves chunks directly
    /// into [`GuardedAdminData`] with zero extra copies.
    budgeted: Option<BudgetedResponseBody>,
    /// `GET /charges` delivery acknowledgement, fired once hyper has taken
    /// the complete document from this body (issue #5276). A response dropped
    /// before then — a scrape cancelled while the registry was rendering, or a
    /// stream reset before the body was polled — acknowledges nothing. Taking
    /// the body is not proof the peer received it, so the registry confirms
    /// collection only after two such deliveries.
    delivery_ack: Option<plugins::api_chargeback::ChargesDeliveryAck>,
    _guard: AdminActivityGuard,
}

impl GuardedAdminBody {
    fn new(inner: Full<Bytes>, guard: AdminActivityGuard) -> Self {
        Self {
            inner,
            budgeted: None,
            delivery_ack: None,
            _guard: guard,
        }
    }

    /// Wrap a dispatched admin response, moving a `/charges` delivery
    /// acknowledgement and any pre-chunked budgeted body out of response
    /// extensions into the body so they live until the body is taken/dropped.
    fn wrap_response(response: Response<Full<Bytes>>, guard: AdminActivityGuard) -> Response<Self> {
        let (mut parts, inner) = response.into_parts();
        let delivery_ack = parts
            .extensions
            .remove::<plugins::api_chargeback::ChargesDeliveryAck>();
        let budgeted = parts.extensions.remove::<BudgetedResponseBody>();
        let mut body = Self::new(inner, guard);
        body.delivery_ack = delivery_ack;
        body.budgeted = budgeted;
        Response::from_parts(parts, body)
    }
}

impl http_body::Body for GuardedAdminBody {
    type Data = GuardedAdminData;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(budgeted) = this.budgeted.as_mut() {
            let Some(chunk) = budgeted.chunks.pop_front() else {
                return std::task::Poll::Ready(None);
            };
            budgeted.remaining_bytes = budgeted.remaining_bytes.saturating_sub(chunk.len());
            let permit = budgeted.permit.clone();
            return std::task::Poll::Ready(Some(Ok(http_body::Frame::data(GuardedAdminData {
                bytes: chunk,
                _budget_permit: Some(permit),
            }))));
        }
        // `Full<Bytes>` is `Unpin`, so the projection is a plain reborrow.
        let polled = http_body::Body::poll_frame(std::pin::Pin::new(&mut this.inner), cx);
        if this.delivery_ack.is_some() {
            let body_taken = match &polled {
                std::task::Poll::Ready(None) => true,
                std::task::Poll::Ready(Some(Ok(_))) => http_body::Body::is_end_stream(&this.inner),
                _ => false,
            };
            if body_taken && let Some(ack) = this.delivery_ack.take() {
                ack.acknowledge();
            }
        }
        polled.map(|opt| {
            opt.map(|res| {
                res.map(|frame| match frame.into_data() {
                    Ok(bytes) => http_body::Frame::data(GuardedAdminData {
                        bytes,
                        _budget_permit: None,
                    }),
                    Err(frame) => match frame.into_trailers() {
                        Ok(trailers) => http_body::Frame::trailers(trailers),
                        Err(_) => http_body::Frame::data(GuardedAdminData {
                            bytes: Bytes::new(),
                            _budget_permit: None,
                        }),
                    },
                })
            })
        })
    }

    fn is_end_stream(&self) -> bool {
        if let Some(budgeted) = &self.budgeted {
            budgeted.chunks.is_empty()
        } else {
            http_body::Body::is_end_stream(&self.inner)
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        if let Some(budgeted) = &self.budgeted {
            http_body::SizeHint::with_exact(budgeted.remaining_bytes as u64)
        } else {
            http_body::Body::size_hint(&self.inner)
        }
    }
}

fn budgeted_test_chunks(total_bytes: usize, fill: u8) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut remaining = total_bytes;
    while remaining > 0 {
        let len = remaining.min(BUDGETED_BODY_CHUNK_BYTES);
        chunks.push(vec![fill; len]);
        remaining -= len;
    }
    chunks
}

/// Structured result returned by the response-budget wrapper test helper.
#[doc(hidden)]
pub struct ResponseBudgetWrapperAudit {
    pub frame_count: usize,
    pub available_after_acquire: usize,
    pub available_mid_stream: usize,
    pub available_while_frame_queued: usize,
    pub available_after_frames_dropped: usize,
    pub early_drop_released: bool,
    pub head_released: bool,
}

/// Exercise budgeted `GuardedAdminBody` chunking, permit retention across
/// intermediate frames and queued `GuardedAdminData` frames after body drop,
/// early-drop release, and HEAD body stripping. Reached through `_test_support`.
pub(crate) async fn exercise_response_budget_wrapper_for_test(
    capacity_kib: u32,
    body_bytes: usize,
) -> Result<ResponseBudgetWrapperAudit, &'static str> {
    let build_budgeted_response = |bytes: usize, permit: ResponseBodyBudgetPermit| {
        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| admin_builder_failure_response());
        resp.extensions_mut()
            .insert(BudgetedResponseBody::from_chunks(
                budgeted_test_chunks(bytes, b'x'),
                permit,
            ));
        resp
    };

    let budget = AdminConnResponseBudget::new(capacity_kib);
    let Some(permit) = budget.try_acquire_bytes(body_bytes) else {
        return Err("initial body did not fit budget");
    };
    let available_after_acquire = budget.available_kib();

    let response = build_budgeted_response(body_bytes, permit);

    let activity = Arc::new(AdminConnActivity::new());
    let wrapped = GuardedAdminBody::wrap_response(response, AdminActivityGuard::new(activity));
    let mut body = wrapped.into_body();
    if http_body::Body::size_hint(&body).exact() != Some(body_bytes as u64) {
        return Err("initial size_hint did not match budgeted body length");
    }
    let mut frame_count = 0usize;
    let mut total_emitted = 0usize;
    let mut available_mid_stream = None;
    let mut queued_frames = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(never) => match never {},
        };
        let Ok(data) = frame.into_data() else {
            return Err("unexpected non-data frame");
        };
        let chunk_len = bytes::Buf::remaining(&data);
        if chunk_len > BUDGETED_BODY_CHUNK_BYTES {
            return Err("budgeted chunk exceeded 64 KiB");
        }
        total_emitted += chunk_len;
        if http_body::Body::size_hint(&body).exact() != Some((body_bytes - total_emitted) as u64) {
            return Err("remaining size_hint did not track popped chunk");
        }
        frame_count += 1;
        if frame_count == 1 {
            if http_body::Body::is_end_stream(&body) {
                return Err("multi-chunk body unexpectedly reported end_stream after first chunk");
            }
            available_mid_stream = Some(budget.available_kib());
        }
        queued_frames.push(data);
    }
    if total_emitted != body_bytes {
        return Err("emitted bytes did not equal budgeted body length");
    }
    let Some(available_mid_stream) = available_mid_stream else {
        return Err("body produced zero frames");
    };

    // Dropping `GuardedAdminBody` while Hyper/h2 still owns queued
    // `GuardedAdminData` frames must keep the connection budget reserved.
    drop(body);
    let available_while_frame_queued = budget.available_kib();
    drop(queued_frames);
    let available_after_frames_dropped = budget.available_kib();

    // Early drop (disconnect after one chunk, without draining the remaining
    // chunks) must release the connection budget immediately.
    let Some(early_permit) = budget.try_acquire_bytes(body_bytes) else {
        return Err("budget was not reusable after queued frames dropped");
    };
    let early_response = build_budgeted_response(body_bytes, early_permit);
    let early_activity = Arc::new(AdminConnActivity::new());
    let mut early_body =
        GuardedAdminBody::wrap_response(early_response, AdminActivityGuard::new(early_activity))
            .into_body();
    let first_frame = early_body.frame().await;
    if first_frame.is_none() || http_body::Body::is_end_stream(&early_body) {
        return Err("early-drop body did not pause mid-stream");
    }
    drop(first_frame);
    drop(early_body);
    let early_drop_released = budget.available_kib() == capacity_kib as usize;

    // Stream reset while h2 still holds a `copy_to_bytes`-split prefix for a
    // pending socket write: dropping both the remaining frame and body must
    // keep the budget reserved until the split `Bytes` prefix itself drops.
    if body_bytes < 1024 {
        return Err("split-prefix check requires body_bytes >= 1024");
    }
    let Some(split_permit) = budget.try_acquire_bytes(body_bytes) else {
        return Err("budget was not reusable before split-prefix check");
    };
    let split_response = build_budgeted_response(body_bytes, split_permit);
    let split_activity = Arc::new(AdminConnActivity::new());
    let mut split_body =
        GuardedAdminBody::wrap_response(split_response, AdminActivityGuard::new(split_activity))
            .into_body();
    let Some(Ok(split_frame)) = split_body.frame().await else {
        return Err("split-prefix body did not yield first frame");
    };
    let Ok(mut split_data) = split_frame.into_data() else {
        return Err("split-prefix frame was not data");
    };
    let split_prefix = bytes::Buf::copy_to_bytes(&mut split_data, 1024);
    if split_prefix.len() != 1024 {
        return Err("split prefix had unexpected length");
    }
    drop(split_data);
    drop(split_body);
    if budget.available_kib() != available_after_acquire {
        return Err("dropping frame and body released budget while split prefix remained live");
    }
    drop(split_prefix);
    if budget.available_kib() != capacity_kib as usize {
        return Err("dropping split prefix did not release connection budget");
    }

    // HEAD stripping drops the budgeted chunks + permit immediately while
    // preserving Content-Length from the pre-chunked body length.
    let Some(head_permit) = budget.try_acquire_bytes(body_bytes) else {
        return Err("budget was not reusable after early drop");
    };
    let mut head_response = build_budgeted_response(body_bytes, head_permit);
    strip_head_response_body(&mut head_response);
    let expected_cl = body_bytes.to_string();
    let head_cl_ok = head_response
        .headers()
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        == Some(expected_cl.as_str());
    let head_released = head_cl_ok && budget.available_kib() == capacity_kib as usize;

    Ok(ResponseBudgetWrapperAudit {
        frame_count,
        available_after_acquire,
        available_mid_stream,
        available_while_frame_queued,
        available_after_frames_dropped,
        early_drop_released,
        head_released,
    })
}

/// Test helper verifying strict budget refusal when `bytes` exceeds capacity
/// (no clamping bypass), reservation shrink/grow adjustment, and
/// `has_capacity_for_bytes` pre-check behavior.
pub(crate) fn check_response_budget_limits_for_test(
    capacity_kib: u32,
    oversized_bytes: usize,
    fitting_bytes: usize,
) -> (bool, bool, bool, bool) {
    let budget = AdminConnResponseBudget::new(capacity_kib);
    let oversized_refused = !budget.has_capacity_for_bytes(oversized_bytes)
        && budget.try_acquire_bytes(oversized_bytes).is_none();
    let first_admitted = budget.has_capacity_for_bytes(fitting_bytes);
    let held = budget.try_acquire_bytes(fitting_bytes);
    let second_refused = held.is_some()
        && !budget.has_capacity_for_bytes(fitting_bytes)
        && budget.try_acquire_bytes(fitting_bytes).is_none();
    drop(held);

    // Verify shrink (180 KiB -> 50 KiB), successful grow (50 KiB -> 120 KiB),
    // and overflow grow rejection (50 KiB -> 200 KiB when only 36 KiB remain),
    // ensuring each prerequisite reservation actually succeeded.
    let shrink_and_grow_ok = (|| {
        let initial = budget.try_reserve_bytes(180 * 1024)?;
        if budget.available_kib() != (capacity_kib as usize).saturating_sub(180) {
            return None;
        }
        let shrunk = initial.adjust_to_bytes(50 * 1024)?;
        if budget.available_kib() != (capacity_kib as usize).saturating_sub(50) {
            return None;
        }
        let growable = budget.try_reserve_bytes(50 * 1024)?;
        let grown = growable.adjust_to_bytes(120 * 1024)?;
        if budget.available_kib() != (capacity_kib as usize).saturating_sub(170) {
            return None;
        }
        let overflow_candidate = budget.try_reserve_bytes(50 * 1024)?;
        if budget.available_kib() != (capacity_kib as usize).saturating_sub(220) {
            return None;
        }
        if overflow_candidate.adjust_to_bytes(200 * 1024).is_some() {
            return None;
        }
        // Failed grow must release the 50 KiB candidate reservation immediately.
        if budget.available_kib() != (capacity_kib as usize).saturating_sub(170) {
            return None;
        }
        drop(grown);
        drop(shrunk);
        (budget.available_kib() == capacity_kib as usize).then_some(())
    })()
    .is_some();

    (
        oversized_refused,
        first_admitted,
        second_refused,
        shrink_and_grow_ok,
    )
}

/// Apply the shared admin HTTP/2 transport settings used by [`serve_admin_io`]
/// and transport tests.
///
/// Setting `max_send_buf_size(BUDGETED_BODY_CHUNK_BYTES)` sets `h2`'s
/// per-stream send-buffer threshold to 64 KiB (down from ~400 KiB), while
/// `h2`'s `FramedWrite` uses `COALESCE_LIMIT` (64 KiB) as its data-coalescing
/// target (control frames or a single queued chunk may transiently exceed
/// those thresholds).
fn configure_admin_http2_builder(
    builder: &mut hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>,
    limits: AdminRequestLimits,
) {
    builder
        .http2()
        .timer(hyper_util::rt::TokioTimer::new())
        .max_concurrent_streams(limits.http2_max_concurrent_streams)
        .max_header_list_size(limits.http2_max_header_list_size_bytes)
        .max_send_buf_size(BUDGETED_BODY_CHUNK_BYTES);
}

/// Exercise a real HTTP/2 server using [`configure_admin_http2_builder`] and a
/// client over a small paused duplex pipe so `h2` actively encodes Stream 1
/// until the duplex pipe saturates mid-body on a 512 KiB budgeted response
/// while the connection budget is 640 KiB. Verifies that a concurrent 512 KiB
/// request receives `503` with `Retry-After: 1` while Stream 1 is stalled, and
/// that a follow-up request succeeds with `200` once Stream 1 drains. Reached
/// through `_test_support`.
pub(crate) async fn exercise_http2_stalled_response_budget_for_test() -> Result<(), &'static str> {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    struct PausedReadIo {
        inner: tokio::io::DuplexStream,
        paused: Arc<AtomicBool>,
        read_waker: Arc<std::sync::Mutex<Option<Waker>>>,
    }

    impl tokio::io::AsyncRead for PausedReadIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.paused.load(Ordering::Acquire) {
                if let Ok(mut guard) = self.read_waker.lock() {
                    *guard = Some(cx.waker().clone());
                }
                if self.paused.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for PausedReadIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct CountingWriteIo {
        inner: tokio::io::DuplexStream,
        counting: Arc<AtomicBool>,
        bytes_written: Arc<AtomicUsize>,
        threshold: usize,
        reached: Arc<tokio::sync::Notify>,
    }

    impl tokio::io::AsyncRead for CountingWriteIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for CountingWriteIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = poll
                && n > 0
                && self.counting.load(Ordering::Acquire)
            {
                let total = self.bytes_written.fetch_add(n, Ordering::AcqRel) + n;
                if total >= self.threshold {
                    self.reached.notify_waiters();
                }
            }
            poll
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    const CAPACITY_KIB: u32 = 640;
    const BODY_BYTES: usize = 512 * 1024;
    const DUPLEX_BYTES: usize = 16 * 1024;
    // 512 KiB leaves wide headroom above the 16 KiB duplex pipe, h2's 64 KiB
    // per-stream send-buffer threshold, and FramedWrite's 64 KiB coalescing
    // target so Stream 1 reliably stalls mid-body while client reads are paused.
    let (client_io, server_io) = tokio::io::duplex(DUPLEX_BYTES);
    let paused = Arc::new(AtomicBool::new(false));
    let read_waker = Arc::new(std::sync::Mutex::new(None));
    let gated_client = PausedReadIo {
        inner: client_io,
        paused: Arc::clone(&paused),
        read_waker: Arc::clone(&read_waker),
    };
    let server_bytes_written = Arc::new(AtomicUsize::new(0));
    let pipe_saturated = Arc::new(tokio::sync::Notify::new());
    let counted_server = CountingWriteIo {
        inner: server_io,
        counting: Arc::clone(&paused),
        bytes_written: Arc::clone(&server_bytes_written),
        threshold: DUPLEX_BYTES,
        reached: Arc::clone(&pipe_saturated),
    };

    let budget = AdminConnResponseBudget::new(CAPACITY_KIB);
    let stream1_dispatched = Arc::new(tokio::sync::Notify::new());
    let stream2_dispatched = Arc::new(tokio::sync::Notify::new());
    let server_budget = budget.clone();
    let s1_notify = Arc::clone(&stream1_dispatched);
    let s2_notify = Arc::clone(&stream2_dispatched);
    let activity = Arc::new(AdminConnActivity::new());

    let server = tokio::spawn(async move {
        let svc = service_fn(move |req: Request<Incoming>| {
            let budget = server_budget.clone();
            let guard = AdminActivityGuard::new(Arc::clone(&activity));
            let s1_notify = Arc::clone(&s1_notify);
            let s2_notify = Arc::clone(&s2_notify);
            async move {
                let path = req.uri().path().to_string();
                let resp = if path == "/ping" {
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"ok")))
                        .unwrap_or_else(|_| admin_builder_failure_response())
                } else if let Some(permit) = budget.try_acquire_bytes(BODY_BYTES) {
                    let mut resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("Content-Length", BODY_BYTES.to_string())
                        .body(Full::new(Bytes::new()))
                        .unwrap_or_else(|_| admin_builder_failure_response());
                    resp.extensions_mut()
                        .insert(BudgetedResponseBody::from_chunks(
                            budgeted_test_chunks(BODY_BYTES, b'a'),
                            permit,
                        ));
                    resp
                } else {
                    Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header("Retry-After", "1")
                        .body(Full::new(Bytes::from_static(b"budget full")))
                        .unwrap_or_else(|_| admin_builder_failure_response())
                };
                if path == "/stream1" {
                    s1_notify.notify_waiters();
                } else if path == "/stream2" {
                    s2_notify.notify_waiters();
                }
                Ok::<_, hyper::Error>(GuardedAdminBody::wrap_response(resp, guard))
            }
        });
        let mut builder =
            hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
        configure_admin_http2_builder(&mut builder, AdminRequestLimits::default());
        let _ = builder
            .serve_connection(TokioIo::new(counted_server), svc)
            .await;
    });

    let (mut sender, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(gated_client),
    )
    .await
    .map_err(|_| "h2 handshake failed")?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Complete handshake with a tiny ping before pausing reads.
    let ping_req = Request::builder()
        .method(Method::GET)
        .uri("http://localhost/ping")
        .body(http_body_util::Empty::<Bytes>::new())
        .map_err(|_| "build ping req")?;
    let ping_resp = sender
        .send_request(ping_req)
        .await
        .map_err(|_| "send ping")?;
    if ping_resp.status() != StatusCode::OK {
        return Err("ping did not return 200");
    }
    let _ = ping_resp.into_body().collect().await;

    // Pause client reads so Stream 1 actively pumps frames into h2 and fills
    // the 16 KiB duplex pipe before stalling mid-body.
    let s1_wait = stream1_dispatched.notified();
    tokio::pin!(s1_wait);
    s1_wait.as_mut().enable();
    let pipe_wait = pipe_saturated.notified();
    tokio::pin!(pipe_wait);
    pipe_wait.as_mut().enable();
    paused.store(true, Ordering::Release);

    let req1 = Request::builder()
        .method(Method::GET)
        .uri("http://localhost/stream1")
        .body(http_body_util::Empty::<Bytes>::new())
        .map_err(|_| "build req1")?;
    let resp1_fut = sender.send_request(req1);
    tokio::time::timeout(Duration::from_secs(5), s1_wait)
        .await
        .map_err(|_| "timed out waiting for Stream 1 dispatch")?;
    tokio::time::timeout(Duration::from_secs(5), pipe_wait)
        .await
        .map_err(|_| "timed out waiting for h2 to saturate duplex pipe")?;
    if budget.available_kib() != (CAPACITY_KIB as usize - BODY_BYTES / 1024) {
        return Err("h2 released response budget before stalled Stream 1 drained");
    }

    // Stream 2 arrives while Stream 1 is stalled and must fail fast with 503.
    let s2_wait = stream2_dispatched.notified();
    tokio::pin!(s2_wait);
    s2_wait.as_mut().enable();
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("http://localhost/stream2")
        .body(http_body_util::Empty::<Bytes>::new())
        .map_err(|_| "build req2")?;
    let resp2_fut = sender.send_request(req2);
    tokio::time::timeout(Duration::from_secs(5), s2_wait)
        .await
        .map_err(|_| "timed out waiting for Stream 2 dispatch")?;

    // Resume reads so both Stream 1 (200) and Stream 2 (503) deliver to client.
    paused.store(false, Ordering::Release);
    if let Ok(mut guard) = read_waker.lock()
        && let Some(waker) = guard.take()
    {
        waker.wake();
    }

    let resp2 = resp2_fut.await.map_err(|_| "await resp2")?;
    if resp2.status() != StatusCode::SERVICE_UNAVAILABLE {
        return Err("stalled Stream 2 did not receive 503");
    }
    if resp2
        .headers()
        .get("Retry-After")
        .and_then(|v| v.to_str().ok())
        != Some("1")
    {
        return Err("stalled Stream 2 missing Retry-After: 1");
    }
    let _ = resp2.into_body().collect().await;

    let resp1 = resp1_fut.await.map_err(|_| "await resp1")?;
    if resp1.status() != StatusCode::OK {
        return Err("Stream 1 did not return 200");
    }
    let body1 = resp1
        .into_body()
        .collect()
        .await
        .map_err(|_| "collect Stream 1")?
        .to_bytes();
    if body1.len() != BODY_BYTES {
        return Err("Stream 1 body length mismatch");
    }

    // Once Stream 1 drains, Stream 3 must be admitted with 200 OK.
    let req3 = Request::builder()
        .method(Method::GET)
        .uri("http://localhost/stream3")
        .body(http_body_util::Empty::<Bytes>::new())
        .map_err(|_| "build req3")?;
    let resp3 = sender
        .send_request(req3)
        .await
        .map_err(|_| "send Stream 3")?;
    if resp3.status() != StatusCode::OK {
        return Err("Stream 3 was not admitted after Stream 1 drained");
    }
    let body3 = resp3
        .into_body()
        .collect()
        .await
        .map_err(|_| "collect Stream 3")?
        .to_bytes();
    if body3.len() != BODY_BYTES {
        return Err("Stream 3 body length mismatch");
    }

    drop(sender);
    let _ = conn_task.await;
    let _ = server.await;
    Ok(())
}

/// Drive one admin connection through [`serve_admin_io`] with an explicit
/// [`crate::tls::ClientTrustSession`] so transport tests can exercise client
/// certificate trust withdrawal over HTTP/2 deterministically. Reached through
/// `_test_support`.
pub(crate) async fn serve_admin_io_with_client_trust_for_test<I>(
    io: I,
    state: AdminState,
    client_ip: std::net::IpAddr,
    client_trust: crate::tls::ClientTrustSession,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_admin_io(TokioIo::new(io), state, client_ip, Some(client_trust)).await;
}

/// Drive an admin response through the connection body wrapper exactly as
/// [`serve_admin_io`] does and collect its body, so tests can observe what the
/// wrapper does once hyper takes the document (issue #5276).
///
/// Reached through `_test_support`.
pub(crate) async fn collect_guarded_admin_response_for_test(
    response: Response<Full<Bytes>>,
) -> Bytes {
    let guard = AdminActivityGuard::new(Arc::new(AdminConnActivity::new()));
    let guarded = GuardedAdminBody::wrap_response(response, guard);
    match guarded.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(never) => match never {},
    }
}

/// Wrap an admin response as [`serve_admin_io`] does, then drop it without
/// polling its body: a connection that went away before writing the response.
///
/// Reached through `_test_support`.
pub(crate) fn drop_guarded_admin_response_unpolled_for_test(response: Response<Full<Bytes>>) {
    let guard = AdminActivityGuard::new(Arc::new(AdminConnActivity::new()));
    drop(GuardedAdminBody::wrap_response(response, guard));
}

/// Drive one accepted admin connection (plaintext or TLS-terminated) to
/// completion under the configured slowloris bounds.
///
/// Both admin listeners share this so their protections cannot drift:
///
/// * HTTP/1.1 keeps hyper's native `header_read_timeout` — unchanged.
/// * HTTP/2 advertises bounded `SETTINGS_MAX_CONCURRENT_STREAMS` and
///   `SETTINGS_MAX_HEADER_LIST_SIZE`, so one connection can neither multiplex
///   unbounded streams nor accumulate an unbounded header block per stream.
/// * A connection-level watchdog closes connections that stop making request
///   progress, covering the version-sniff and HTTP/2 header windows hyper's
///   HTTP/1 timer cannot see.
///
/// Returning drops the connection future, which closes the transport and
/// releases the accept-loop's [`conn_limit::AdminConnPermit`].
async fn serve_admin_io<I>(
    io: I,
    state: AdminState,
    client_ip: std::net::IpAddr,
    client_trust: Option<crate::tls::ClientTrustSession>,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let header_read_timeout_seconds = state.admin_http_header_read_timeout_seconds;
    let limits = state.admin_request_limits;

    let activity = Arc::new(AdminConnActivity::new());
    let service_activity = Arc::clone(&activity);
    let conn_budget_kib =
        api_specs::handlers::max_spec_decompress_bytes(state.admin_spec_max_body_size_mib)
            .div_ceil(1024)
            .max(64 * 1024)
            .min(u32::MAX as usize) as u32;
    let conn_response_budget = AdminConnResponseBudget::new(conn_budget_kib);
    // Kept out of the service closure so the connection-level select below can
    // still observe retirement after the closure has taken its own handle.
    let connection_trust = client_trust.clone();
    let svc = service_fn(move |mut req: Request<Incoming>| {
        let state = state.clone();
        let guard = AdminActivityGuard::new(Arc::clone(&service_activity));
        let client_trust = client_trust.clone();
        let conn_response_budget = conn_response_budget.clone();
        async move {
            // Frontend client-trust admission fence (issue #3857). One relaxed
            // atomic read of connection-local state, and only for a connection
            // that actually authenticated with a client certificate on an armed
            // admin trust domain — every other request loads a `None` and does
            // no work at all.
            //
            // This is what stops a request already buffered on a retired
            // keep-alive / HTTP-2 connection from entering admin routing while
            // the graceful shutdown below is still draining. The body is a
            // compiled-in literal naming no serial, subject, issuer,
            // fingerprint, path, or generation.
            let is_head = req.method() == Method::HEAD;
            let mut response = if let Some(session) = client_trust.as_ref()
                && session.is_retired()
            {
                session.record_fenced();
                with_admin_challenge(
                    json_response(
                        StatusCode::UNAUTHORIZED,
                        &json!({ "error": "Client certificate trust withdrawn" }),
                    ),
                    crate::plugins::utils::auth_flow::CLIENT_CERTIFICATE_AUTHENTICATION_CHALLENGE,
                )
            } else {
                req.extensions_mut().insert(conn_response_budget);
                handle_admin_request(req, state, client_ip).await?
            };
            if is_head {
                strip_head_response_body(&mut response);
            }
            let guarded = GuardedAdminBody::wrap_response(response, guard);
            Ok::<_, hyper::Error>(guarded)
        }
    });

    // Auto builder on both listeners: TLS negotiates h2/http1.1 via ALPN and
    // plaintext accepts HTTP/1.1 or h2c prior knowledge. Serving one protocol
    // set from one builder is what lets the bounds below be identical on both.
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    if header_read_timeout_seconds > 0 {
        let mut http1 = builder.http1();
        http1.timer(hyper_util::rt::TokioTimer::new());
        http1.header_read_timeout(Duration::from_secs(header_read_timeout_seconds));
    }
    configure_admin_http2_builder(&mut builder, limits);

    let conn = builder.serve_connection(io, svc);
    tokio::pin!(conn);

    if header_read_timeout_seconds == 0 {
        let result = tokio::select! {
            biased;
            result = conn.as_mut() => result,
            // Issue #3857: the operator withdrew this connection's
            // client-certificate trust decision. Reuse hyper's own graceful
            // shutdown — HTTP/2 gets a GOAWAY so no further stream is admitted,
            // HTTP/1.1 ends keep-alive after the in-flight request — so the
            // activity guards, the connection permit, and the response write
            // all complete exactly once through the paths this connection
            // already uses. No detached task and no second teardown path.
            //
            // With no slowloris deadline configured there is no listener window
            // to drain inside, so the drain is bounded by the shared
            // `AUTHORIZATION_TRANSPORT_CLOSE_SETTLE`: `graceful_shutdown` alone
            // would let an already-open in-flight response run unbounded on a
            // connection whose trust the operator just withdrew. Returning drops
            // `conn` and closes the transport.
            _ = wait_for_admin_trust_withdrawal(connection_trust.as_ref()) => {
                debug!(
                    client_ip = %client_ip,
                    "Retiring established admin TLS connection: frontend client-certificate trust was withdrawn"
                );
                conn.as_mut().graceful_shutdown();
                match tokio::time::timeout(
                    crate::proxy::AUTHORIZATION_TRANSPORT_CLOSE_SETTLE,
                    conn.as_mut(),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => {
                        debug!(
                            client_ip = %client_ip,
                            "Admin connection closed: retired connection did not drain within the settle window"
                        );
                        Ok(())
                    }
                }
            }
        };
        if let Err(e) = result {
            // Debug, not error: a slowloris flood would otherwise turn every
            // aborted connection into an error-level log line.
            debug!(error = %e, "Admin HTTP connection error");
        }
        return;
    }

    let deadline = Duration::from_secs(header_read_timeout_seconds);
    let mut previous = activity.snapshot();
    loop {
        tokio::select! {
            biased;
            result = conn.as_mut() => {
                if let Err(e) = result {
                    debug!(error = %e, "Admin HTTP connection error");
                }
                return;
            }
            // Same ordinary teardown as the untimed path above, but the drain
            // stays inside this listener's configured slowloris window: a peer
            // that stops making progress must not be able to hold the retired
            // connection (and its permit) open by never finishing its request.
            // Returning drops `conn` and closes the transport.
            _ = wait_for_admin_trust_withdrawal(connection_trust.as_ref()) => {
                debug!(
                    client_ip = %client_ip,
                    "Retiring established admin TLS connection: frontend client-certificate trust was withdrawn"
                );
                conn.as_mut().graceful_shutdown();
                match tokio::time::timeout(deadline, conn.as_mut()).await {
                    Ok(Err(e)) => debug!(error = %e, "Admin HTTP connection error"),
                    Err(_) => debug!(
                        client_ip = %client_ip,
                        "Admin connection closed: retired connection did not drain within the deadline"
                    ),
                    Ok(Ok(())) => {}
                }
                return;
            }
            _ = tokio::time::sleep(deadline) => {
                let current = activity.snapshot();
                // No request in flight, none delivered during the window just
                // elapsed, and nothing has touched the connection for a full
                // deadline: the peer is holding it open without making
                // progress. Returning drops `conn` and closes the transport.
                if current.in_flight == 0
                    && current.dispatched == previous.dispatched
                    && activity.idle_for() >= deadline
                {
                    debug!(
                        client_ip = %client_ip,
                        "Admin connection closed: no request progress within the deadline"
                    );
                    return;
                }
                previous = current;
            }
        }
    }
}

/// Capture the admin HTTPS client-trust generation (issue #3857).
///
/// **Call this before loading / selecting the `ServerConfig`** the handshake
/// will use. Returns `None` — and therefore costs nothing per connection —
/// until the admin scope has accepted material, which requires both
/// `FERRUM_FRONTEND_TLS_LIVE_RELOAD_ENABLED` and verified client-certificate
/// authentication on the admin listener.
fn capture_admin_client_trust() -> Option<crate::tls::ClientTrustAdmission> {
    crate::tls::client_trust::capture(crate::tls::ClientTrustScope::AdminHttps)
}

/// Resolve once `session` is retired; never resolve when there is nothing to
/// fence, so an untracked connection registers no waker at all.
async fn wait_for_admin_trust_withdrawal(session: Option<&crate::tls::ClientTrustSession>) {
    match session {
        Some(session) => session.retired().await,
        None => std::future::pending().await,
    }
}

/// Handle TLS connections for Admin API.
async fn handle_admin_tls_connection(
    stream: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    state: AdminState,
    tls_config: Arc<rustls::ServerConfig>,
    client_trust_admission: Option<crate::tls::ClientTrustAdmission>,
    tls_reload_slot: Option<crate::tls::SharedFrontendTls>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use tokio_rustls::TlsAcceptor;

    let mut tls_config = tls_config;
    let mut client_trust_admission = client_trust_admission;
    if let Some(slot) = tls_reload_slot.as_ref() {
        client_trust_admission = capture_admin_client_trust();
        match slot.load().as_ref().clone() {
            Some(current) => tls_config = current,
            None => {
                return Err("Admin HTTPS TLS slot is empty".into());
            }
        }
    }

    let acceptor = TlsAcceptor::from(tls_config);
    let tls_handshake_timeout = state.admin_tls_handshake_timeout_seconds;
    let tls_stream = crate::tls::accept_with_optional_timeout(
        &acceptor,
        stream,
        tls_handshake_timeout,
        &remote_addr,
        false,
    )
    .await?;
    info!("Admin TLS connection established from {}", remote_addr.ip());

    // Register this transport against the admin client-trust domain (issue
    // #3857). Only a connection on which rustls actually authenticated a peer
    // client certificate holds a trust decision a CRL or client-CA withdrawal
    // can revoke; an anonymous admin TLS connection registers nothing, is never
    // retired, and pays a single `Option` branch. The guard is held for the
    // whole admin connection lifetime below and deregisters on every exit path.
    let peer_certs = tls_stream.get_ref().1.peer_certificates();
    if let Some(admission) = client_trust_admission
        && !crate::tls::client_trust::armed_handshake_still_trusted(admission.scope(), peer_certs)
    {
        return Err(crate::tls::client_trust::TRUST_WITHDRAWN_REASON.into());
    }
    let client_cert_authenticated = peer_certs.is_some_and(|certs| !certs.is_empty());
    let client_trust_guard =
        client_trust_admission.and_then(|admission| admission.register(client_cert_authenticated));
    let client_trust_session = client_trust_guard
        .as_ref()
        .map(|guard| guard.session().clone());

    serve_admin_io(
        hyper_util::rt::TokioIo::new(tls_stream),
        state,
        remote_addr.ip(),
        client_trust_session,
    )
    .await;

    drop(client_trust_guard);
    Ok(())
}

/// Handle a single admin connection.
async fn handle_admin_connection(
    stream: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    state: AdminState,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Plaintext admin connections carry no client certificate and therefore no
    // withdrawable client-certificate trust decision.
    serve_admin_io(TokioIo::new(stream), state, remote_addr.ip(), None).await;

    Ok(())
}

/// Pagination parameters parsed from query string.
///
/// An omitted `limit` applies [`DEFAULT_PAGE_SIZE`] — list endpoints never
/// return unbounded collections (`GET /backup` is the intentional full-export
/// mechanism). `offset` is bounded at parse time to the backend-safe `i64`
/// range so later conversions cannot wrap negative (which MongoDB would then
/// reinterpret as a huge `u64` skip).
pub(crate) struct PaginationParams {
    offset: i64,
    limit: usize,
}

const DEFAULT_PAGE_SIZE: usize = 100;
const MAX_PAGE_SIZE: usize = 1000;

impl Default for PaginationParams {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: DEFAULT_PAGE_SIZE,
        }
    }
}

impl PaginationParams {
    fn in_memory_limit(&self) -> usize {
        self.limit
    }

    /// Offset for an in-memory collection. A backend-safe offset can exceed
    /// `usize` on a 32-bit target; that is a valid request beyond any
    /// addressable in-memory collection, so callers return an empty page.
    fn in_memory_offset(&self) -> Option<usize> {
        usize::try_from(self.offset).ok()
    }

    pub(crate) fn query_limit_i64(&self) -> i64 {
        self.limit as i64
    }

    /// Offset is stored in the backend-safe type, without a target-sized
    /// narrowing between parsing and the database call.
    pub(crate) fn query_offset_i64(&self) -> i64 {
        self.offset
    }

    fn response_limit(&self) -> usize {
        self.limit
    }
}

/// Apply the documented limit default/cap and reject malformed values or
/// offsets outside the backend-safe range with `400` rather than wrapping.
fn invalid_pagination_response(field: &str, reason: &str) -> Box<Response<Full<Bytes>>> {
    Box::new(json_response(
        StatusCode::BAD_REQUEST,
        &json!({"error": format!("Invalid {field} pagination parameter: {reason}")}),
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PaginationValueError {
    Malformed,
    Overflow,
}

impl PaginationValueError {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "must be a non-negative integer",
            Self::Overflow => "exceeds the maximum supported value",
        }
    }
}

/// Parse an unsigned pagination value while keeping malformed and numeric
/// overflow diagnostics distinct. The distinction is part of the stable 400
/// contract, not a reflection of parser internals.
pub(crate) fn parse_unsigned_pagination_value(value: &str) -> Result<u64, PaginationValueError> {
    value.parse().map_err(|_| {
        if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
            PaginationValueError::Overflow
        } else {
            PaginationValueError::Malformed
        }
    })
}

fn parse_pagination(uri: &hyper::Uri) -> Result<PaginationParams, Box<Response<Full<Bytes>>>> {
    let mut offset = 0i64;
    let mut limit = DEFAULT_PAGE_SIZE;
    if let Some(query) = uri.query() {
        for (key, val) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "offset" => {
                    let parsed = parse_unsigned_pagination_value(&val)
                        .map_err(|error| invalid_pagination_response("offset", error.reason()))?;
                    if parsed > i64::MAX as u64 {
                        return Err(invalid_pagination_response(
                            "offset",
                            "exceeds the maximum supported value",
                        ));
                    }
                    offset = i64::try_from(parsed).map_err(|_| {
                        invalid_pagination_response("offset", "exceeds the maximum supported value")
                    })?;
                }
                "limit" => {
                    let parsed = parse_unsigned_pagination_value(&val)
                        .map_err(|error| invalid_pagination_response("limit", error.reason()))?;
                    // `0` keeps the documented "server default" meaning; values
                    // above the maximum are capped, both per openapi.yaml.
                    let parsed = if parsed == 0 {
                        DEFAULT_PAGE_SIZE
                    } else {
                        usize::try_from(parsed.min(MAX_PAGE_SIZE as u64)).map_err(|_| {
                            invalid_pagination_response(
                                "limit",
                                "exceeds the maximum supported value",
                            )
                        })?
                    };
                    limit = parsed;
                }
                _ => {}
            }
        }
    }
    Ok(PaginationParams { offset, limit })
}

/// Parse the optional `proxy_id` query filter for `GET /plugins/config`.
///
/// The value is validated with the same resource-id rules as every other id in
/// the admin API (invalid → 400 with the shared `{"error": ...}` shape);
/// duplicate `proxy_id` parameters are rejected rather than silently
/// last-wins, matching other strict query-parameter parsers.
fn parse_plugin_config_proxy_id(
    uri: &hyper::Uri,
) -> Result<Option<String>, Box<Response<Full<Bytes>>>> {
    let Some(query) = uri.query() else {
        return Ok(None);
    };
    let mut proxy_id: Option<String> = None;
    for (key, val) in url::form_urlencoded::parse(query.as_bytes()) {
        if key.as_ref() != "proxy_id" {
            continue;
        }
        if proxy_id.is_some() {
            return Err(Box::new(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": "proxy_id must not be supplied more than once"}),
            )));
        }
        if let Err(error) = crate::config::types::validate_resource_id(&val) {
            return Err(Box::new(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": error}),
            )));
        }
        proxy_id = Some(val.into_owned());
    }
    Ok(proxy_id)
}

/// Narrow a shared `i64` pagination offset to the `u32` the audit store
/// indexes by, producing the documented audit 400 when it does not fit.
///
/// Shared by `parse_audit_filter` and the pre-body validation in
/// [`enforce_route_pagination_bounds`] so the two paths cannot report different
/// results for the same request.
fn audit_pagination_offset(offset: i64) -> Result<u32, Box<Response<Full<Bytes>>>> {
    u32::try_from(offset).map_err(|_| {
        Box::new(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": "Audit offset exceeds supported range"}),
        ))
    })
}

/// Apply the route-specific pagination ceilings that are narrower than the
/// shared [`parse_pagination`] contract.
///
/// `parse_pagination` accepts any offset up to `i64::MAX`, but some routes
/// narrow it further inside their handler. Replaying those ceilings in the
/// pre-body path keeps its verdict identical to the one the route arm reaches
/// after the body read — otherwise a request that the arm would reject with the
/// documented `400` instead buffers an unused body and returns `413`.
///
/// Keep this in sync with the per-route narrowing the handlers perform; every
/// route listed here must also appear in [`paginated_get_list_route_role`], or
/// the bound is never reached before the body read.
fn enforce_route_pagination_bounds(
    segments: &[&str],
    pagination: &PaginationParams,
) -> Result<(), Box<Response<Full<Bytes>>>> {
    match segments {
        // `parse_audit_filter` narrows the offset to the audit store's `u32`.
        // `limit` needs no extra bound: `parse_pagination` already caps it at
        // `MAX_PAGE_SIZE`, so the arm's `clamp(1, MAX_PAGE_SIZE) as u32` is
        // infallible.
        ["audit"] => {
            audit_pagination_offset(pagination.offset)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Return a representable, strictly advancing cursor only when more rows
/// remain. `None` prevents clients from looping at the `u32` ceiling or when a
/// backend unexpectedly returns an empty page before its reported total.
pub fn advancing_u32_offset(offset: u32, item_count: usize, total: i64) -> Option<u32> {
    let item_count = u32::try_from(item_count).ok()?;
    let next = offset.checked_add(item_count)?;
    (next > offset && i64::from(next) < total).then_some(next)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChargebackFormat {
    Prometheus,
    Json,
}

/// A rendered `/charges` document plus the acknowledgement its delivery owes
/// the registry.
type RenderedCharges = (String, Option<plugins::api_chargeback::ChargesDeliveryAck>);

/// Render `/charges` from the process-global registry on the blocking pool.
///
/// An uncached render walks the whole registry (up to `max_entries` rows, and
/// up to [`plugins::api_chargeback::MAX_RENDER_ATTEMPTS`] walks under reload
/// churn) and serializes it synchronously; running it inline would occupy an
/// async worker shared with the data plane for the whole walk. The returned
/// receipt is not acknowledged here — see
/// [`plugins::api_chargeback::ChargesDeliveryAck`].
async fn render_charges_off_worker(
    registry: Arc<plugins::api_chargeback::ChargebackRegistry>,
    format: ChargebackFormat,
) -> Result<RenderedCharges, String> {
    let rendered = tokio::task::spawn_blocking(move || {
        let rendered = match format {
            ChargebackFormat::Json => registry.render_json_pending(),
            ChargebackFormat::Prometheus => registry.render_prometheus_pending(),
        };
        rendered.map(|(output, receipt)| {
            (
                output,
                Some(plugins::api_chargeback::ChargesDeliveryAck::new(
                    registry, receipt,
                )),
            )
        })
    })
    .await;
    match rendered {
        Ok(result) => result,
        Err(join_error) => Err(format!(
            "api_chargeback: /charges render task failed: {join_error}"
        )),
    }
}

/// Render the Prometheus `/metrics` document on the blocking pool.
///
/// A render miss sweeps stale series, walks every series of the registry, and
/// serializes it all under a mutex that concurrent scrapes wait on. Inline, both the
/// walk and that wait would occupy async workers shared with the data plane,
/// for the same reason as [`render_charges_off_worker`].
///
/// A render keeps running when its scraper disconnects, so the number at once is
/// capped. A scrape that still waits for its turn ends with its connection.
pub(crate) async fn render_metrics_off_worker(
    registry: Arc<plugins::prometheus_metrics::MetricsRegistry>,
    proxy_state: Option<ProxyState>,
    mesh_runtime_state: Option<crate::modes::mesh::runtime::MeshRuntimeState>,
    tls_inventory: Option<TlsInventoryMetricsSource>,
) -> Result<String, tokio::task::JoinError> {
    // The profilers buffer per thread and a render publishes only its own.
    #[cfg(feature = "bench-h1-profile")]
    crate::h1_profile::publish_current_thread();
    #[cfg(feature = "bench-pool-profile")]
    crate::pool_profile::publish_current_thread();
    #[cfg(feature = "bench-udp-profile")]
    crate::udp_profile::publish_current_thread();
    static RENDER_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    // Never closed, so this always holds a permit.
    let slot = RENDER_SLOTS.acquire().await.ok();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        // Read here and not before the wait, so it is the state at scrape time.
        let mesh_stream_status = mesh_runtime_state.and_then(|rt| rt.config_stream_status());
        render_metrics_document(
            &registry,
            proxy_state.as_ref(),
            mesh_stream_status,
            tls_inventory.as_ref(),
        )
    })
    .await
}

/// Where a `/metrics` render reads the TLS certificate gauges from.
pub(crate) struct TlsInventoryMetricsSource {
    cache: Arc<crate::tls::inventory_cache::TlsInventoryCache>,
    snapshot_ttl_seconds: u64,
}

/// Copy the current inventory snapshot into the registry's certificate gauges.
fn publish_tls_inventory_gauges(
    registry: &plugins::prometheus_metrics::MetricsRegistry,
    source: &TlsInventoryMetricsSource,
) {
    match source.cache.snapshot() {
        Some(snapshot) => {
            let collected_at = snapshot.collected_at.unix_timestamp();
            registry.refresh_tls_certificate_inventory(&snapshot.inventory);
            registry.set_tls_inventory_freshness(Some((collected_at, source.snapshot_ttl_seconds)));
        }
        None => {
            // A serving-cycle collector replacement invalidates the prior
            // cycle's snapshot. Clear any gauges derived from it rather
            // than exposing stale certificate metadata until the new
            // generation's background refresh publishes.
            registry
                .refresh_tls_certificate_inventory(&crate::tls::inventory::TlsInventory::default());
            registry.set_tls_inventory_freshness(None);
        }
    }
}

fn render_metrics_document(
    registry: &plugins::prometheus_metrics::MetricsRegistry,
    proxy_state: Option<&ProxyState>,
    mesh_stream_status: Option<
        crate::modes::mesh::config_consumer::stream_lifecycle::MeshConfigStreamStatus,
    >,
    tls_inventory: Option<&TlsInventoryMetricsSource>,
) -> String {
    // Held through the registry render, so a document cannot pair one
    // snapshot's certificate gauges with the timestamp of another.
    static TLS_GAUGE_PUBLICATION: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let mut metrics_output = {
        let _publication = TLS_GAUGE_PUBLICATION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(source) = tls_inventory {
            publish_tls_inventory_gauges(registry, source);
        }
        registry.render()
    };
    #[cfg(feature = "bench-h1-profile")]
    metrics_output.push_str(&crate::h1_profile::render_prometheus());
    #[cfg(feature = "bench-pool-profile")]
    metrics_output.push_str(&crate::pool_profile::render_prometheus());
    #[cfg(feature = "bench-udp-profile")]
    metrics_output.push_str(&crate::udp_profile::render_prometheus());
    metrics_output.push_str(&crate::plugins::utils::jwks_cache::render_prometheus());
    metrics_output.push_str(&crate::logging::render_prometheus());
    metrics_output.push_str(&crate::observability_delivery::render_prometheus());
    metrics_output.push_str(&crate::plugins::utils::sink_loss::render_prometheus());
    metrics_output.push_str(&crate::notifications::render_delivery_prometheus());
    metrics_output.push_str(&crate::plugins::kafka_logging::render_prometheus());
    metrics_output.push_str(&crate::plugins::api_chargeback_sink::render_prometheus());
    // Diagnostic reference store (issue #5767); empty while it is off.
    metrics_output.push_str(&crate::diagnostic_ref::render_prometheus());
    // Data-path families (issue #4156): load shedding, upstream health,
    // circuit-breaker state, backend retries, pool saturation, and frontend
    // TLS admission. Sampled here on the cold scrape path from state the
    // gateway already keeps; nothing is added to the proxy hot path.
    metrics_output.push_str(&crate::data_path_metrics::render_prometheus(
        proxy_state,
        &registry.namespace_label_fragment(),
    ));
    crate::plugins::mesh::prometheus_helpers::render_mesh_config_stream_connected(
        &mut metrics_output,
        mesh_stream_status,
        &registry.gateway_namespace_label_fragment(),
    );
    // Append the active `__mesh_bpf_metrics` surface exactly once from the
    // current plugin-cache generation. Absent when the plugin is not in
    // the published configuration; zero-valued when active without an
    // attached BPF consumer. The auth and observability-detail gates run in
    // the caller, so this never rides unauthenticated paths.
    if let Some(exporter) =
        proxy_state.and_then(|proxy| proxy.plugin_cache.mesh_bpf_metrics_exporter())
    {
        metrics_output.push_str(&exporter.render_prometheus());
    }
    metrics_output
}

/// Whether a verified admin token is a designated `/charges` billing
/// collector: its `scope` claim grants
/// [`plugins::api_chargeback::CHARGES_COLLECT_SCOPE`]. Tier-aware through
/// [`crate::admin::jwt_auth::VerifiedAdminToken::grants_scope`], so a token
/// verified by `FERRUM_ADMIN_JWT_VIEWER_SECRET` is never a collector, and the
/// `role` claim never implies the scope (GHSA-jjvr-vvwv-8qmh).
fn charges_collection_granted(token: &crate::admin::jwt_auth::VerifiedAdminToken) -> bool {
    token.grants_scope(plugins::api_chargeback::CHARGES_COLLECT_SCOPE)
}

/// `GET /charges`, after authentication and the namespace-bounded global-route
/// gate.
///
/// Every authenticated caller receives the same document. Only a designated
/// collector (`acknowledges_collection`, from [`charges_collection_granted`])
/// also carries the delivery acknowledgement that counts toward the
/// two-hand-off rule for idle-row eviction (issue #5276). Dashboards, drift
/// tools, viewer-key tokens, and ad-hoc reads are side-effect free, so they
/// cannot make rows the billing collector never saw evictable
/// (GHSA-jjvr-vvwv-8qmh).
async fn charges_response(
    registry: Option<Arc<plugins::api_chargeback::ChargebackRegistry>>,
    query: Option<&str>,
    acknowledges_collection: bool,
) -> Response<Full<Bytes>> {
    let format = match parse_chargeback_format(query) {
        Ok(format) => format,
        Err(resp) => return *resp,
    };
    let rendered = match registry {
        Some(registry) => render_charges_off_worker(registry, format).await,
        None => {
            let empty = match format {
                ChargebackFormat::Json => crate::plugins::api_chargeback::empty_charges_json(),
                ChargebackFormat::Prometheus => {
                    crate::plugins::api_chargeback::empty_charges_prometheus()
                }
            };
            empty.map(|output| (output, None))
        }
    };
    match rendered {
        Ok((output, delivery_ack)) => {
            let content_type = match format {
                ChargebackFormat::Json => "application/json",
                ChargebackFormat::Prometheus => "text/plain; version=0.0.4; charset=utf-8",
            };
            match with_admin_security_headers(Response::builder())
                .status(StatusCode::OK)
                .header("Content-Type", content_type)
                .body(Full::new(Bytes::from(output)))
            {
                Ok(mut resp) => {
                    // Collection is acknowledged by the connection's body
                    // wrapper once it has taken this document, never here at
                    // render time (issue #5276), and only for a designated
                    // collector (GHSA-jjvr-vvwv-8qmh).
                    if acknowledges_collection && let Some(ack) = delivery_ack {
                        resp.extensions_mut().insert(ack);
                    }
                    resp
                }
                Err(_) => admin_builder_failure_response(),
            }
        }
        // Fail closed: never serialize non-finite monetary values as JSON
        // null (serde_json's default for Inf/NaN) or publish non-finite
        // Prometheus samples.
        Err(err) => json_response(StatusCode::INTERNAL_SERVER_ERROR, &json!({"error": err})),
    }
}

/// `GET /charges` as the dispatcher answers it for `authorization`, against an
/// explicit registry instead of the process-global one. `None` when the token
/// does not verify. Reached through `_test_support`.
pub(crate) async fn charges_response_for_test(
    jwt_manager: &JwtManager,
    authorization: &str,
    registry: Arc<plugins::api_chargeback::ChargebackRegistry>,
    query: Option<&str>,
) -> Option<Response<Full<Bytes>>> {
    let token = jwt_manager.verify_request(Some(authorization)).ok()?;
    Some(charges_response(Some(registry), query, charges_collection_granted(&token)).await)
}

fn parse_chargeback_format(
    query: Option<&str>,
) -> Result<ChargebackFormat, Box<Response<Full<Bytes>>>> {
    let mut format = ChargebackFormat::Prometheus;
    let Some(query) = query else {
        return Ok(format);
    };

    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key.as_ref() != "format" {
            continue;
        }
        format = match value.as_ref() {
            "prometheus" => ChargebackFormat::Prometheus,
            "json" => ChargebackFormat::Json,
            other => {
                return Err(Box::new(json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": format!(
                        "Unsupported charges format '{}'; expected 'prometheus' or 'json'",
                        other
                    )}),
                )));
            }
        };
    }

    Ok(format)
}

fn require_admin_role(actor: &AuditActor, required: AdminRole) -> Option<Response<Full<Bytes>>> {
    if actor.role.allows(required) {
        return None;
    }
    Some(json_response(
        StatusCode::FORBIDDEN,
        &json!({
            "error": format!(
                "Admin role '{}' cannot access this endpoint; required role is '{}'",
                actor.role.as_str(),
                required.as_str()
            )
        }),
    ))
}

/// The GET list routes that actually consume `limit`/`offset`, paired with the
/// role their route arm requires before parsing pagination.
///
/// `Some(None)` means the arm has no role gate (the caller's role is passed
/// through to the handler for row-level filtering instead); `Some(Some(role))`
/// mirrors the `require_admin_role` call the arm makes first. `None` means the
/// route does not consume pagination — those routes must keep ignoring
/// irrelevant `limit`/`offset` parameters, so they are deliberately absent
/// (including the non-paginated `/admin/tls/**/{id}` detail routes that
/// [`tls_route_required_role`] also matches).
///
/// This exists so pagination can be validated before the shared request-body
/// read without reordering authentication, namespace-claim enforcement, or
/// RBAC ahead of it. Keep it in sync with the `route_pagination!()` call sites.
fn paginated_get_list_route_role(method: &Method, segments: &[&str]) -> Option<Option<AdminRole>> {
    if method != Method::GET {
        return None;
    }
    match segments {
        ["proxies"] | ["consumers"] | ["upstreams"] | ["plugins", "config"] | ["namespaces"] => {
            Some(None)
        }
        // Viewer or above: every authenticated actor, so no arm-level gate.
        ["proxies", _, "mcp", "tools"] => Some(None),
        // Trust material is security state: even the list shape is Operator-gated.
        ["gateway-trust-bundles"] => Some(Some(AdminRole::Operator)),
        ["audit"] => Some(Some(AdminRole::Admin)),
        ["admin", "tls", "inventory"]
        | ["admin", "tls", "events"]
        | ["admin", "tls", "acme", "certificates"]
        | ["admin", "tls", "acme", "accounts"]
        | ["admin", "tls", "acme", "orders"]
        | ["admin", "tls", "certificates"]
        | ["admin", "tls", "ca-bundles"]
        | ["admin", "tls", "crls"]
        | ["admin", "tls", "ocsp-responses"]
        | ["admin", "tls", "jwks"] => Some(Some(AdminRole::Operator)),
        _ => None,
    }
}

/// The admin routes whose handler actually reads the shared request body,
/// paired with the role their route arm requires before that body is read.
///
/// `Some(None)` means the arm has no role gate; `Some(Some(role))` mirrors the
/// `require_admin_role` call the arm makes. `None` means the route does not
/// consume a body — including every unknown path, every method not routed on a
/// known path, and every read/delete route.
///
/// This is the admission gate for body collection (issue #2404). A request that
/// is not going to have its body *used* must never have it buffered: otherwise
/// an unknown path, a wrong method, or a caller whose role the route would
/// reject can still hold a collecting task and its buffer open for as long as
/// it likes, and over HTTP/2 can do so on many streams of one connection. The
/// in-arm `require_admin_role` gates stay authoritative and simply re-run
/// idempotently; this table only decides whether the body is read at all.
///
/// Keep it in sync with the `&body_bytes` call sites in the route match below.
fn body_consuming_route_role(method: &Method, segments: &[&str]) -> Option<Option<AdminRole>> {
    // Every admin route that reads the shared body is a POST or a PUT, so any
    // other method — including a wrong method on a known path — is refused a
    // body read outright.
    let is_post = method == Method::POST;
    let is_put = method == Method::PUT;
    if !is_post && !is_put {
        return None;
    }
    // The TLS management surface keeps one source of truth for its roles; its
    // body-carrying members are enumerated below and take the role from
    // `tls_route_required_role`, falling back to the strictest role if the two
    // tables ever drift.
    let tls_role = || {
        Some(Some(
            tls_route_required_role(method, segments).unwrap_or(AdminRole::Admin),
        ))
    };
    match segments {
        ["proxies"] if is_post => Some(Some(AdminRole::Operator)),
        ["proxies", _] if is_put => Some(Some(AdminRole::Operator)),
        ["consumers"] if is_post => Some(Some(AdminRole::Admin)),
        ["consumers", _] if is_put => Some(Some(AdminRole::Admin)),
        ["consumers", _, "credentials", _] => Some(Some(AdminRole::Admin)),
        ["plugins", "config"] if is_post => Some(Some(AdminRole::Operator)),
        ["plugins", "config", _] if is_put => Some(Some(AdminRole::Operator)),
        ["upstreams"] if is_post => Some(Some(AdminRole::Operator)),
        ["upstreams", _] if is_put => Some(Some(AdminRole::Operator)),
        // Writing gateway trust roots is an Admin-only operation: it changes
        // which peer identities the fleet will accept.
        ["gateway-trust-bundles"] if is_post => Some(Some(AdminRole::Admin)),
        ["gateway-trust-bundles", _] if is_put => Some(Some(AdminRole::Admin)),
        ["namespaces"] if is_post => Some(Some(AdminRole::Admin)),
        ["namespaces", _] if is_put => Some(Some(AdminRole::Admin)),
        ["batch"] | ["restore"] if is_post => Some(Some(AdminRole::Admin)),
        ["mesh", "egress-scope", "test"] if is_post => Some(Some(AdminRole::Operator)),
        ["admin", "tls", "acme", "certificates"] if is_post => tls_role(),
        ["admin", "tls", "acme", "certificates", _] if is_put => tls_role(),
        ["admin", "tls", "acme", "renew", _] if is_post => tls_role(),
        ["admin", "tls", "acme", "orders"] if is_post => tls_role(),
        ["admin", "tls", "acme", "orders", _, "finalize"] if is_post => tls_role(),
        ["admin", "tls", "certificates"] if is_post => tls_role(),
        ["admin", "tls", "certificates", _] if is_put => tls_role(),
        ["admin", "tls", "ca-bundles"] if is_post => tls_role(),
        ["admin", "tls", "ca-bundles", _] if is_put => tls_role(),
        ["admin", "tls", "crls"] if is_post => tls_role(),
        ["admin", "tls", "crls", _] if is_put => tls_role(),
        ["admin", "tls", "ocsp-responses"] if is_post => tls_role(),
        ["admin", "tls", "ocsp-responses", _] if is_put => tls_role(),
        ["admin", "tls", "jwks"] if is_post => tls_role(),
        ["admin", "tls", "jwks", _] if is_put => tls_role(),
        ["admin", "tls", "validate"] if is_post => tls_role(),
        _ => None,
    }
}

/// Required minimum role for any known mutating route (`POST`, `PUT`, `PATCH`,
/// `DELETE`), including bodyless `POST` and `DELETE` endpoints. Used by
/// pre-dispatch header/query refusal gates (`If-Match`, `?conditional=true`) so
/// an unauthorized caller always receives `403 Forbidden` rather than `400 Bad
/// Request`.
fn mutating_route_role(method: &Method, segments: &[&str]) -> Option<AdminRole> {
    if let Some(role) = body_consuming_route_role(method, segments).flatten() {
        return Some(role);
    }
    if let Some(role) = tls_route_required_role(method, segments) {
        return Some(role);
    }
    match (method, segments) {
        (m, ["api-specs"]) if m == Method::POST => Some(AdminRole::Admin),
        (m, ["api-specs", _]) if m == Method::PUT || m == Method::DELETE => Some(AdminRole::Admin),
        (m, ["proxies", _]) if m == Method::DELETE => Some(AdminRole::Operator),
        (m, ["consumers", _]) if m == Method::DELETE => Some(AdminRole::Admin),
        (m, ["consumers", _, "credentials", _]) if m == Method::DELETE => Some(AdminRole::Admin),
        (m, ["consumers", _, "credentials", _, _]) if m == Method::DELETE => Some(AdminRole::Admin),
        (m, ["plugins", "config", _]) if m == Method::DELETE => Some(AdminRole::Operator),
        (m, ["upstreams", _]) if m == Method::DELETE => Some(AdminRole::Operator),
        (m, ["gateway-trust-bundles", _]) if m == Method::DELETE => Some(AdminRole::Admin),
        (m, ["namespaces", _]) if m == Method::DELETE => Some(AdminRole::Admin),
        (m, ["backend-capabilities", "refresh"]) if m == Method::POST => Some(AdminRole::Operator),
        (m, ["mesh", "config-revision", "reset"]) if m == Method::POST => Some(AdminRole::Operator),
        _ => None,
    }
}

fn tls_route_required_role(method: &Method, segments: &[&str]) -> Option<AdminRole> {
    match (method, segments) {
        (
            method,
            ["admin", "tls", "inventory"]
            | ["admin", "tls", "events"]
            | ["admin", "tls", "acme", "certificates"]
            | ["admin", "tls", "acme", "certificates", _]
            | ["admin", "tls", "acme", "accounts"]
            | ["admin", "tls", "acme", "orders"]
            | ["admin", "tls", "acme", "orders", _]
            | ["admin", "tls", "certificates"]
            | ["admin", "tls", "certificates", _]
            | ["admin", "tls", "ca-bundles"]
            | ["admin", "tls", "ca-bundles", _]
            | ["admin", "tls", "crls"]
            | ["admin", "tls", "crls", _]
            | ["admin", "tls", "ocsp-responses"]
            | ["admin", "tls", "ocsp-responses", _]
            | ["admin", "tls", "jwks"]
            | ["admin", "tls", "jwks", _],
        ) if method == Method::GET => Some(AdminRole::Operator),
        (method, ["admin", "tls", "rotate", _] | ["admin", "tls", "validate"])
            if method == Method::POST =>
        {
            Some(AdminRole::Operator)
        }
        (
            method,
            ["admin", "tls", "acme", "certificates"]
            | ["admin", "tls", "acme", "orders"]
            | ["admin", "tls", "certificates"]
            | ["admin", "tls", "ca-bundles"]
            | ["admin", "tls", "crls"]
            | ["admin", "tls", "ocsp-responses"]
            | ["admin", "tls", "jwks"],
        ) if method == Method::POST => Some(AdminRole::Admin),
        (
            method,
            ["admin", "tls", "acme", "certificates", _]
            | ["admin", "tls", "certificates", _]
            | ["admin", "tls", "ca-bundles", _]
            | ["admin", "tls", "crls", _]
            | ["admin", "tls", "ocsp-responses", _]
            | ["admin", "tls", "jwks", _],
        ) if method == Method::PUT => Some(AdminRole::Admin),
        (
            method,
            ["admin", "tls", "acme", "certificates", _]
            | ["admin", "tls", "acme", "orders", _]
            | ["admin", "tls", "certificates", _]
            | ["admin", "tls", "ca-bundles", _]
            | ["admin", "tls", "crls", _]
            | ["admin", "tls", "ocsp-responses", _]
            | ["admin", "tls", "jwks", _],
        ) if method == Method::DELETE => Some(AdminRole::Admin),
        (method, ["admin", "tls", "acme", "renew", _]) if method == Method::POST => {
            Some(AdminRole::Admin)
        }
        (method, ["admin", "tls", "acme", "orders", _, "finalize"]) if method == Method::POST => {
            Some(AdminRole::Admin)
        }
        _ => None,
    }
}

/// Report a failed durable audit handoff without disclosing the underlying
/// detail (which can carry a spool path or an OS error string).
///
/// Under `FERRUM_ADMIN_AUDIT_UNAVAILABLE_POLICY=fail_closed` this line is the
/// last mutation admitted before the write gate closes; under `fail_open` the
/// response proceeds and the gap is reconciled from `/health` and `/metrics`.
pub(crate) fn log_audit_enqueue_failure(_error: &anyhow::Error) {
    warn!(
        surface = "audit_enqueue",
        detail_withheld = true,
        "Admin mutation persisted but the audit event had no durable handoff"
    );
}

/// Apply pagination before mapping or serializing an in-memory collection.
/// The iterator is cloned only to compute the total; the mapper runs for the
/// selected page, so role-aware redaction and JSON conversion stay bounded by
/// the applied limit.
fn paginate_mapped_response<I, F>(items: I, pagination: &PaginationParams, map: F) -> Value
where
    I: Iterator + Clone,
    F: FnMut(I::Item) -> Value,
{
    let total = items.clone().count();
    let paginated: Vec<Value> = match pagination.in_memory_offset() {
        Some(offset) => items
            .skip(offset)
            .take(pagination.in_memory_limit())
            .map(map)
            .collect(),
        None => Vec::new(),
    };
    json!({
        "data": paginated,
        "pagination": {
            "offset": pagination.offset,
            "limit": pagination.response_limit(),
            "total": total
        }
    })
}

/// Apply pagination to a serializable slice and wrap it in the shared
/// response envelope. Serialization happens only for the selected page.
fn paginate_response<T: Serialize>(items: &[T], pagination: &PaginationParams) -> Value {
    paginate_mapped_response(items.iter(), pagination, |item| json!(item))
}

/// Build pagination envelope from database-paginated results.
fn paginate_db_response<T: Serialize>(
    items: &[T],
    total: i64,
    pagination: &PaginationParams,
) -> Value {
    json!({
        "data": items,
        "pagination": {
            "offset": pagination.offset,
            "limit": pagination.response_limit(),
            "total": total
        }
    })
}

/// Only an absent namespace header selects the default. A present value must
/// decode as visible ASCII and satisfy the namespace identifier rules.
fn validated_namespace_header(headers: &hyper::HeaderMap) -> Result<&str, String> {
    let ns = match headers.get("x-ferrum-namespace") {
        None => crate::config::types::DEFAULT_NAMESPACE,
        Some(value) => value
            .to_str()
            .map_err(|_| "header must contain only visible ASCII characters".to_string())?,
    };
    crate::config::types::validate_namespace(ns)?;
    Ok(ns)
}

/// Extract the validated namespace or return the documented client error.
#[allow(clippy::result_large_err)]
fn extract_namespace(headers: &hyper::HeaderMap) -> Result<String, Response<Full<Bytes>>> {
    validated_namespace_header(headers)
        .map(str::to_string)
        .map_err(|error| {
            json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": format!("Invalid X-Ferrum-Namespace: {}", error)}),
            )
        })
}

/// Canonical audit bucket for fleet-global mutations, invalid
/// `X-Ferrum-Namespace` values, and `ns`-claim denials. `GET /audit` still
/// filters on this field, so a caller must not be able to choose it via an
/// unvalidated header on routes the claim gate never checks.
fn canonical_global_audit_namespace() -> &'static str {
    crate::config::types::DEFAULT_NAMESPACE
}

/// Namespace stored on an admin audit row (and on the per-request audit slot).
///
/// `X-Ferrum-Namespace` may label an event only for routes selected by that
/// header ([`is_namespace_scoped_route`]), and only after the existing
/// `ns`-claim gate has authorized it. Fleet-global surfaces (TLS/ACME
/// management, mesh config-revision reset, observability, `/cluster`, the
/// `/namespaces` registry path) always use [`canonical_global_audit_namespace`].
fn audit_namespace_for_request<'a>(segments: &[&str], request_namespace: &'a str) -> &'a str {
    if is_namespace_scoped_route(segments) {
        request_namespace
    } else {
        canonical_global_audit_namespace()
    }
}

/// Closed-set resource-kind label for an admin route operating on
/// namespace-scoped resources selected via `X-Ferrum-Namespace`, or `None` when
/// the header does not select a tenant on that route.
///
/// The label is a fixed `&'static str` taken from the route table, never a
/// caller-supplied path segment, so it is safe to use as a log field and as
/// half of a bounded dedup key (see [`note_unserved_namespace_mutation`]).
fn namespace_scoped_resource_kind(segments: &[&str]) -> Option<&'static str> {
    let kind = match *segments.first()? {
        "proxies" => "proxies",
        "consumers" => "consumers",
        "upstreams" => "upstreams",
        "api-specs" => "api-specs",
        "batch" => "batch",
        "backup" => "backup",
        "deployment-snapshot" => "deployment-snapshot",
        // Process policy applicable to this tenant, disclosed only through
        // namespace read authorization (including the viewer-key ceiling).
        "backend-egress-policy" if segments.len() == 1 => "backend-egress-policy",
        // Only the export: `/config/apply-status` is a process-topology
        // surface, not a tenant-addressed resource.
        "config" if segments == ["config", "export"] => "config-export",
        "restore" => "restore",
        "audit" => "audit",
        "gateway-trust-bundles" => "gateway-trust-bundles",
        "gateway-trust" if segments == ["gateway-trust", "status"] => "gateway-trust",
        // `GET /plugins` lists available plugin *types* (global metadata);
        // `/plugins/config[...]` is the namespace-scoped PluginConfig CRUD.
        "plugins" if segments.len() > 1 => "plugins",
        _ => return None,
    };
    Some(kind)
}

/// Whether an admin route operates on namespace-scoped resources selected via
/// `X-Ferrum-Namespace`. Used by the opt-in per-namespace `ns`-claim gate
/// (`FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM`); global admin surfaces (TLS
/// management, `/cluster`, `/namespaces` registry CRUD, metrics, backend
/// capabilities, mesh introspection, `/plugins` type listing) are exempt
/// because the namespace header does not select a tenant there. Namespace
/// registry handlers apply the `ns` claim to the path/body name themselves.
fn is_namespace_scoped_route(segments: &[&str]) -> bool {
    namespace_scoped_resource_kind(segments).is_some()
}

/// How this process's data plane is scoped relative to the deliberately
/// multi-namespace Admin API (issue #5447).
///
/// The Admin API accepts any valid `X-Ferrum-Namespace`, but a proxy data plane
/// builds its router, plugin, consumer, and load-balancer caches from exactly
/// one namespace. This label is the closed-set answer to "will a resource I
/// write under namespace N be routed by *this* process?", published on the
/// authenticated `/health` and `/status` detail so provisioning clients can
/// discover it instead of inferring it from a data-plane `404`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceServingScope {
    /// This process runs a proxy data plane bound to one namespace
    /// (`FERRUM_NAMESPACE`): `database`, `file`, `dp`, and `mesh`. Resources in
    /// any other namespace are stored and Admin-visible but never routed here.
    SingleNamespaceDataPlane,
    /// Control plane: stores and distributes every namespace in its scope
    /// (`FERRUM_CP_NAMESPACES`) and routes no traffic itself. Multi-namespace
    /// Admin writes are the intended usage — each data plane subscribes to its
    /// own namespace — so nothing is unserved from the CP's point of view.
    ControlPlane,
    /// An admin surface with neither a local proxy nor a control-plane scope
    /// (`node_agent`, and test states constructed without a `ProxyState`).
    NoDataPlane,
}

impl NamespaceServingScope {
    /// Stable wire label. Downstream tooling (Ferrum Nexus, Ferrum Foundry)
    /// matches on these exact strings, so treat them as API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SingleNamespaceDataPlane => "single-namespace-data-plane",
            Self::ControlPlane => "control-plane",
            Self::NoDataPlane => "no-data-plane",
        }
    }
}

/// Classify this process's data-plane namespace scope.
///
/// Presence of a [`ProxyState`] is the authoritative signal that this process
/// serves traffic: every serving mode constructs one and both `cp` and
/// `node_agent` leave it `None`. Deriving the scope from it rather than from a
/// separate flag keeps the report honest for a mode added later.
fn namespace_serving_scope(state: &AdminState) -> NamespaceServingScope {
    if state.proxy_state.is_some() {
        NamespaceServingScope::SingleNamespaceDataPlane
    } else if state.mode == "cp" {
        NamespaceServingScope::ControlPlane
    } else {
        NamespaceServingScope::NoDataPlane
    }
}

/// The single namespace this process's data plane routes, or `None` when it has
/// no data plane (`cp`, `node_agent`).
fn active_data_plane_namespace(state: &AdminState) -> Option<&str> {
    state
        .proxy_state
        .as_ref()
        .map(|proxy| proxy.env_config.namespace.as_str())
}

/// Whether stream listeners in `namespace` would be bound by this process.
///
/// `true` when there is no local data plane to compare against (the caller's
/// own mode checks decide those cases) or `namespace` is the one it serves;
/// `false` for a namespace this process stores but never routes (issue
/// #7716), whose listeners another fleet binds on other hosts.
pub(crate) fn namespace_served_by_local_data_plane(state: &AdminState, namespace: &str) -> bool {
    active_data_plane_namespace(state).is_none_or(|active| active == namespace)
}

/// The `namespace` block of `/health` and `/status`: `active` is the namespace
/// the local data plane routes (`null` when this process has none),
/// `serving_scope` the closed-set [`NamespaceServingScope`] label, and
/// `data_plane_single_namespace` whether anything outside `active` is unrouted
/// here. The detailed and tenant tiers share this one builder so the shape
/// cannot drift between them.
fn namespace_serving_block(state: &AdminState) -> serde_json::Value {
    let namespace_scope = namespace_serving_scope(state);
    let data_plane_single_namespace =
        namespace_scope == NamespaceServingScope::SingleNamespaceDataPlane;
    json!({
        "active": active_data_plane_namespace(state),
        "serving_scope": namespace_scope.as_str(),
        "data_plane_single_namespace": data_plane_single_namespace,
    })
}

/// Documented spelling of the response header marking an accepted Admin
/// mutation whose `X-Ferrum-Namespace` names a namespace this process's data
/// plane does not route (issue #5447).
///
/// HTTP field names are case-insensitive and hyper emits the lowercase form on
/// the wire; this constant is the spelling used in `openapi.yaml` and the docs.
///
/// Consumed by the external `tests/` crates (spec parity and response
/// assertions).
pub const NAMESPACE_UNSERVED_HEADER: &str = "X-Ferrum-Namespace-Unserved";

/// Lowercase wire form of [`NAMESPACE_UNSERVED_HEADER`].
///
/// `HeaderName::from_static` panics on anything that is not a valid lowercase
/// field name; the documented invariant is that this is a compile-time literal
/// satisfying that grammar, and the spec-parity test pins it against
/// `openapi.yaml`. No caller-supplied bytes ever reach the constructor.
const NAMESPACE_UNSERVED_HEADER_WIRE: &str = "x-ferrum-namespace-unserved";

/// An admin mutation whose requested namespace this process will never route,
/// plus the closed-set context the response marker and bounded warning need.
struct UnservedNamespaceMutation {
    /// Validated `X-Ferrum-Namespace` value (namespace grammar, ≤254 chars).
    namespace: String,
    /// The namespace this process's data plane actually serves.
    active_namespace: String,
    /// Fixed-cardinality route label from [`namespace_scoped_resource_kind`].
    resource_kind: &'static str,
}

/// Decide whether an admin mutation targets a namespace whose resources this
/// process's data plane will never route (issue #5447).
///
/// Multi-namespace admin writes are **legitimate** on a control plane: the CP
/// stores every tenant's configuration and each data plane subscribes to its
/// own, so `cp` (and any admin surface with no local proxy) is never marked. A
/// single-process deployment is different: `database`, `file`, `dp`, and `mesh`
/// project every configuration snapshot down to `FERRUM_NAMESPACE` before
/// serving it, so a resource written to another namespace is committed, listed
/// by Admin, and then silently absent from the router — the failure reported in
/// issue #5447.
///
/// This is an observability marker only: routing, filtering, admission, and
/// status codes are unchanged.
///
/// Scoped deliberately:
/// - only `POST`/`PUT`/`PATCH`/`DELETE`, because a read has one-call discovery
///   through the `namespace` block on authenticated `/health` and `/status`;
/// - only routes selected by `X-Ferrum-Namespace`
///   ([`namespace_scoped_resource_kind`]), never a global admin surface;
/// - never for an invalid header value, which the dispatcher rejects with `400`
///   before any handler runs.
fn unserved_namespace_mutation_marker(
    state: &AdminState,
    method: &Method,
    segments: &[&str],
    headers: &hyper::HeaderMap,
) -> Option<UnservedNamespaceMutation> {
    if !matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
        return None;
    }
    let resource_kind = namespace_scoped_resource_kind(segments)?;
    let active = active_data_plane_namespace(state)?;
    let requested = validated_namespace_header(headers).ok()?;
    if requested == active {
        return None;
    }
    Some(UnservedNamespaceMutation {
        namespace: requested.to_string(),
        active_namespace: active.to_string(),
        resource_kind,
    })
}

/// Distinct `(namespace, resource kind)` pairs already warned about. Capped
/// because the namespace half is caller-chosen: a client cycling values must
/// not be able to grow this set without bound. Past the cap the shared time
/// window below is the only rate limit.
const UNSERVED_NAMESPACE_WARN_MAX_KEYS: usize = 256;

/// Minimum spacing between warnings once the dedup set is full.
const UNSERVED_NAMESPACE_WARN_WINDOW_MS: u64 = 5_000;

static UNSERVED_NAMESPACE_WARNED: OnceLock<Mutex<HashSet<(String, &'static str)>>> =
    OnceLock::new();
static UNSERVED_NAMESPACE_WARN_LAST_MS: AtomicU64 = AtomicU64::new(0);
static UNSERVED_NAMESPACE_MUTATION_COUNT: AtomicU64 = AtomicU64::new(0);
static UNSERVED_NAMESPACE_WARN_EMITTED: AtomicU64 = AtomicU64::new(0);

fn unserved_namespace_warned() -> std::sync::MutexGuard<'static, HashSet<(String, &'static str)>> {
    UNSERVED_NAMESPACE_WARNED
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Outcome of consulting the bounded `(namespace, resource kind)` dedup set in
/// [`note_unserved_namespace_mutation`].
enum UnservedWarnAdmission {
    /// Newly seen and remembered: emit the WARN.
    First,
    /// Already reported for this process: emit nothing.
    AlreadyWarned,
    /// The set is at capacity and could not remember this key: rate limit.
    SetFull,
}

/// Emit one bounded structured WARN for an **accepted** admin mutation that
/// targeted a namespace this process's data plane does not route (issue #5447).
///
/// Deduplicated per `(namespace, resource kind)` so a provisioning client
/// looping over one tenant logs once rather than once per resource, and rate
/// limited to one line per [`UNSERVED_NAMESPACE_WARN_WINDOW_MS`] once the
/// bounded dedup set is full. Called only after the dispatcher returned `2xx`:
/// a rejected write is not the silent-success condition being reported.
fn note_unserved_namespace_mutation(marker: &UnservedNamespaceMutation) {
    let total = UNSERVED_NAMESPACE_MUTATION_COUNT
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let key = (marker.namespace.clone(), marker.resource_kind);
    let admission = {
        let mut warned = unserved_namespace_warned();
        if warned.contains(&key) {
            UnservedWarnAdmission::AlreadyWarned
        } else if warned.len() < UNSERVED_NAMESPACE_WARN_MAX_KEYS {
            // The cap is checked before the insert so a caller cycling
            // namespace values cannot grow the set without bound.
            warned.insert(key);
            UnservedWarnAdmission::First
        } else {
            UnservedWarnAdmission::SetFull
        }
    };
    match admission {
        UnservedWarnAdmission::First => {}
        // This `(namespace, resource kind)` pair was already reported: stay
        // silent for the rest of the process lifetime, which is the dedup.
        UnservedWarnAdmission::AlreadyWarned => return,
        // The bounded set cannot remember any more keys, so fall back to one
        // line per window: the condition stays visible without flooding the
        // log when a client cycles through many namespaces.
        UnservedWarnAdmission::SetFull => {
            let now = crate::socket_opts::monotonic_now_ms();
            let last = UNSERVED_NAMESPACE_WARN_LAST_MS.load(Ordering::Relaxed);
            if last != 0 && now.saturating_sub(last) < UNSERVED_NAMESPACE_WARN_WINDOW_MS {
                return;
            }
            if UNSERVED_NAMESPACE_WARN_LAST_MS
                .compare_exchange(last, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
        }
    }
    UNSERVED_NAMESPACE_WARN_EMITTED.fetch_add(1, Ordering::Relaxed);
    warn!(
        namespace = %marker.namespace,
        active_namespace = %marker.active_namespace,
        resource = marker.resource_kind,
        unserved_mutations_total = total,
        "admin mutation accepted for a namespace this process's data plane does not serve; \
         the resource is stored and Admin-visible but will never be routed here — write to \
         the active namespace, or run a control plane with a data plane per namespace"
    );
}

/// Reset the issue #5447 warning bookkeeping. Consumed only by the external
/// `tests/` crates.
#[doc(hidden)]
pub fn reset_unserved_namespace_observability_for_test() {
    unserved_namespace_warned().clear();
    UNSERVED_NAMESPACE_WARN_LAST_MS.store(0, Ordering::Relaxed);
    UNSERVED_NAMESPACE_MUTATION_COUNT.store(0, Ordering::Relaxed);
    UNSERVED_NAMESPACE_WARN_EMITTED.store(0, Ordering::Relaxed);
}

/// Process-cumulative count of accepted admin mutations that targeted a
/// namespace this process's data plane does not serve. Test-only observation of
/// [`note_unserved_namespace_mutation`].
#[doc(hidden)]
pub fn unserved_namespace_mutation_count_for_test() -> u64 {
    UNSERVED_NAMESPACE_MUTATION_COUNT.load(Ordering::Relaxed)
}

/// How many `WARN` lines [`note_unserved_namespace_mutation`] actually emitted.
/// In-process tests capture no gateway logs, so this counter is the observable
/// proof that the `(namespace, resource kind)` deduplication holds.
#[doc(hidden)]
pub fn unserved_namespace_warn_emitted_count_for_test() -> u64 {
    UNSERVED_NAMESPACE_WARN_EMITTED.load(Ordering::Relaxed)
}

/// Enforce the admin JWT `ns` claim against the requested namespace. Returns
/// `Some(403)` when the token does not authorize `namespace`; `None` when
/// authorized. Claim shapes are identical to the CP↔DP gRPC plane (single
/// string or array of strings); a token without an `ns` claim is rejected
/// outright when enforcement is on — tenancy intent must be explicit.
fn enforce_namespace_claim(
    auth: &AuditActor,
    namespace: &str,
    path: &str,
) -> Option<Response<Full<Bytes>>> {
    if auth.allowed_namespaces.is_present() {
        if auth.allowed_namespaces.allows(namespace) {
            return None;
        }
        warn!(
            audit.event = "admin_namespace_authz",
            actor = %auth.sub,
            key_tier = auth.key_tier.as_str(),
            namespace = %namespace,
            path = %path,
            namespace_ceiling = auth.namespace_ceiling_decision(namespace).as_str(),
            result = "denied",
            "Admin request rejected: JWT `ns` claim does not authorize the requested namespace"
        );
        return Some(json_response(
            StatusCode::FORBIDDEN,
            &json!({"error": format!(
                "JWT `ns` claim does not authorize namespace '{}'; the bearer may only \
                 address the namespaces listed in its token",
                namespace
            )}),
        ));
    }
    warn!(
        audit.event = "admin_namespace_authz",
        actor = %auth.sub,
        key_tier = auth.key_tier.as_str(),
        namespace = %namespace,
        path = %path,
        namespace_ceiling = auth.namespace_ceiling_decision(namespace).as_str(),
        result = "denied",
        "Admin request rejected: FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=true but the JWT has no `ns` claim"
    );
    Some(json_response(
        StatusCode::FORBIDDEN,
        &json!({"error": "FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM=true on this instance: the admin \
             JWT must include an `ns` claim (string or array) listing the namespaces it may manage"}),
    ))
}

/// Enforce the viewer-key namespace ceiling (`FERRUM_ADMIN_JWT_VIEWER_NAMESPACES`,
/// issue #5929) against the requested namespace. Returns `Some(403)` when
/// `namespace` is outside it; `None` when it is inside or no ceiling applies
/// (every primary-key token, and every token while the setting is unset).
///
/// Unlike [`enforce_namespace_claim`] this does not depend on
/// `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` or on the token's `ns` claim: the
/// viewer secret's holder chooses its own claims, so only the operator-set
/// ceiling bounds which tenants it reads. The refusal depends on the
/// credential and the requested name only, never on whether any resource
/// exists there.
fn enforce_viewer_namespace_ceiling(
    auth: &AuditActor,
    namespace: &str,
    path: &str,
) -> Option<Response<Full<Bytes>>> {
    let decision = auth.namespace_ceiling_decision(namespace);
    if decision != NamespaceCeilingDecision::Outside {
        return None;
    }
    warn!(
        audit.event = "admin_namespace_authz",
        actor = %auth.sub,
        key_tier = auth.key_tier.as_str(),
        namespace = %namespace,
        path = %path,
        namespace_ceiling = decision.as_str(),
        result = "denied",
        "Admin request rejected: the namespace is outside FERRUM_ADMIN_JWT_VIEWER_NAMESPACES \
         for viewer-key tokens"
    );
    Some(json_response(
        StatusCode::FORBIDDEN,
        &json!({"error": format!(
            "namespace '{namespace}' is outside the namespace ceiling for viewer-key tokens \
             (FERRUM_ADMIN_JWT_VIEWER_NAMESPACES)"
        )}),
    ))
}

/// Namespace authorization for a request that addresses `namespace`: the
/// viewer-key namespace ceiling first, always, then the `ns` claim when
/// `require_claim` (`FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM`, or its automatic
/// engagement on a multi-namespace CP) or whenever the token carries one. A
/// token that declares its namespaces is bounded by them whatever the flag
/// says; the flag only decides whether a claim-less token is refused. Every
/// namespace-scoped route and the namespace registry authorize through here,
/// so the ceiling is enforced in one place, exactly as the role ceiling is.
fn authorize_request_namespace(
    require_claim: bool,
    auth: &AuditActor,
    namespace: &str,
    path: &str,
) -> Option<Response<Full<Bytes>>> {
    if let Some(resp) = enforce_viewer_namespace_ceiling(auth, namespace, path) {
        return Some(resp);
    }
    if require_claim || auth.allowed_namespaces.is_present() {
        return enforce_namespace_claim(auth, namespace, path);
    }
    None
}

/// Global routes that remain available to viewer-key tokens with a namespace
/// ceiling. Keep this list explicit: a new global route is denied by default.
fn ceiling_global_route_is_allowed(method: &Method, segments: &[&str]) -> bool {
    (*method == Method::GET && matches!(segments, ["plugins"]))
        || (*method == Method::GET
            && matches!(segments, ["health"] | ["live"] | ["status"] | ["overload"]))
        || (*method == Method::GET && matches!(segments, ["namespaces"] | ["namespaces", _]))
}

/// Global routes that remain available to tokens carrying an `ns` claim: the
/// viewer-key allowlist plus the routes whose handlers authorize the claim
/// themselves, namely the namespace registry writes (each path or body name)
/// and the diagnostic reference lookup (the reference's own namespace). Keep
/// this list explicit: a new global route is denied by default.
fn ns_claim_global_route_is_allowed(method: &Method, segments: &[&str]) -> bool {
    ceiling_global_route_is_allowed(method, segments)
        || (*method == Method::POST && matches!(segments, ["namespaces"]))
        || ((*method == Method::PUT || *method == Method::DELETE)
            && matches!(segments, ["namespaces", _]))
        || (*method == Method::GET && matches!(segments, ["diagnostics", "v1", "refs", _]))
}

/// Refuse a namespace-bounded token ([`AuditActor::is_namespace_bounded`]) on
/// every fleet-global route outside its allowlist: a viewer-key token under a
/// namespace ceiling is held to [`ceiling_global_route_is_allowed`], any other
/// token carrying an `ns` claim to [`ns_claim_global_route_is_allowed`].
/// Fleet-global routes need a token with neither. Namespace-scoped routes have
/// their own name-based authorization through [`authorize_request_namespace`].
fn authorize_namespace_bounded_global_route(
    method: &Method,
    segments: &[&str],
    path: &str,
    auth: &AuditActor,
) -> Option<Response<Full<Bytes>>> {
    if is_namespace_scoped_route(segments) {
        return None;
    }

    if auth.namespace_ceiling.is_some() {
        if ceiling_global_route_is_allowed(method, segments) {
            return None;
        }
        warn!(
            audit.event = "admin_namespace_authz",
            actor = %auth.sub,
            key_tier = auth.key_tier.as_str(),
            path = %path,
            namespace_ceiling = "global_route_denied",
            result = "denied",
            "Admin request rejected: viewer-key tokens with a namespace ceiling cannot access this global route"
        );
        return Some(json_response(
            StatusCode::FORBIDDEN,
            &json!({"error": format!(
                "global route '{path}' is unavailable to viewer-key tokens with a namespace \
                 ceiling (FERRUM_ADMIN_JWT_VIEWER_NAMESPACES)"
            )}),
        ));
    }

    let claim_bounded = auth.allowed_namespaces.is_present();
    if !claim_bounded || ns_claim_global_route_is_allowed(method, segments) {
        return None;
    }
    warn!(
        audit.event = "admin_namespace_authz",
        actor = %auth.sub,
        key_tier = auth.key_tier.as_str(),
        path = %path,
        namespace_claim = "global_route_denied",
        result = "denied",
        "Admin request rejected: tokens with an `ns` claim cannot access this fleet-global route"
    );
    Some(json_response(
        StatusCode::FORBIDDEN,
        &json!({"error": format!(
            "global route '{path}' is unavailable to admin JWTs with an `ns` claim; fleet-global \
             routes require a token without one"
        )}),
    ))
}

/// Whether the caller may see the detailed observability views (`/metrics`
/// scrape body, full `/health`, full `/overload`). Granted on any of: a valid
/// admin JWT that is not namespace-bounded, a matching metrics bearer token, or
/// an allowlisted source IP. A namespace-bounded admin JWT (a viewer-key token
/// under a namespace ceiling, or any token carrying an `ns` claim) is not
/// itself detail authorization. On `/health`, `/status` and `/overload` it does
/// not revoke source-IP authorization either. `/metrics` is different: it is a
/// fleet-global route, so a presented namespace-bounded JWT is refused with
/// `403` before this check runs, and the source-IP allowance covers only
/// scrapes that present no such token.
///
/// `/metrics` turns a `false` here into `401`; `/health` and `/overload` turn
/// it into a minimal, LB-safe projection instead (`/health` and `/status` give
/// a namespace-bounded JWT the tenant tier).
fn observability_detail_allowed(
    state: &AdminState,
    auth_header: Option<&str>,
    client_ip: &std::net::IpAddr,
) -> bool {
    observability_detail_allowed_with(
        state,
        admin_jwt_detail_allowed(state, auth_header),
        auth_header,
        client_ip,
    )
}

/// [`observability_detail_allowed`] with the admin-JWT half already decided
/// ([`admin_jwt_detail_allowed`]), so `/health` verifies the token only once.
fn observability_detail_allowed_with(
    state: &AdminState,
    admin_jwt_detail: bool,
    auth_header: Option<&str>,
    client_ip: &std::net::IpAddr,
) -> bool {
    admin_jwt_detail
        || state.metrics_auth.token_matches(auth_header)
        || state.metrics_auth.ip_allowed(client_ip)
}

/// Whether the caller presented a valid Admin API JWT that is not
/// namespace-bounded ([`AuditActor::is_namespace_bounded`]): the detail tier
/// describes the whole process, not one tenant. Values keyed by the Admin API
/// signing secret are gated separately by [`admin_secret_keyed_detail_allowed`].
fn admin_jwt_detail_allowed(state: &AdminState, auth_header: Option<&str>) -> bool {
    verified_admin_actor(state, auth_header).is_some_and(|actor| !actor.is_namespace_bounded())
}

/// Whether a detail-tier caller may also see values keyed by
/// `FERRUM_ADMIN_JWT_SECRET` (`cp_dp_trust.active_generation`): only a
/// fleet-wide token that the primary key itself verified
/// (GHSA-crqx-mp2f-v8c8).
///
/// Such a token is already an HMAC under that secret, so one more keyed value
/// gives its holder no new offline verifier for guesses of the secret. A
/// `FERRUM_ADMIN_JWT_VIEWER_SECRET` token, a metrics bearer token, and a
/// metrics-allowlisted source hold no such MAC, and for them a keyed value
/// over known input would be exactly that verifier.
fn admin_secret_keyed_detail_allowed(actor: Option<&AuditActor>) -> bool {
    actor.is_some_and(|actor| {
        actor.key_tier == crate::admin::jwt_auth::AdminKeyTier::Primary
            && !actor.is_namespace_bounded()
    })
}

/// The actor of a valid Admin API JWT in `auth_header`, or `None` when none was
/// presented or it does not verify.
fn verified_admin_actor(state: &AdminState, auth_header: Option<&str>) -> Option<AuditActor> {
    state
        .jwt_manager
        .verify_request(auth_header)
        .ok()
        .and_then(|token| AuditActor::from_verified(&token).ok())
}

/// Whether a namespace-bounded token's bound admits `namespace`: inside the
/// viewer-key namespace ceiling when one applies, and inside the `ns` claim
/// when the token carries one.
fn namespace_bound_admits(auth: &AuditActor, namespace: &str) -> bool {
    auth.namespace_ceiling_decision(namespace) != NamespaceCeilingDecision::Outside
        && (!auth.allowed_namespaces.is_present() || auth.allowed_namespaces.allows(namespace))
}

/// Throttles the `diagnostic_ref_lookup` audit event for refused (`403`) and
/// rate-limited (`429`) attempts; the metric still counts every attempt.
static DIAGNOSTIC_REF_LOOKUP_AUDIT: crate::diagnostic_ref::DiagnosticRefLookupAudit =
    crate::diagnostic_ref::DiagnosticRefLookupAudit::new();

/// `GET /diagnostics/v1/refs/{ref}`: resolve a gateway diagnostic reference
/// (issue #5767).
///
/// Every attempt is charged against its JWT `sub`'s share of the lookup rate
/// limit first (`429` + `Retry-After`), including one then refused for its
/// credential; only an attempt whose credential passes the scope and `ns`
/// checks is also charged against the global budget. Requires the
/// `diagnostics:read` JWT scope and an `ns` claim (`403` otherwise; both
/// depend only on the credential, never on the reference). A malformed,
/// unknown, expired, or evicted reference, one minted for a namespace the
/// token does not name, and every reference while the feature is off all
/// answer the same `404`, so references cannot be probed.
/// Every `200`/`404` emits one `audit.event = "diagnostic_ref_lookup"` event at
/// WARN, visible at the default log level; `403` and `429` events are
/// throttled to one per second each, carrying how many were suppressed.
///
/// A replica-tagged (`fd2_`) reference minted by another gateway process
/// (issue #5846) answers the same `404` status and body as a miss. When the
/// caller passed every check a `200` here would need (scope, `ns` binding, and
/// this process's namespace), the `404` also carries
/// `X-Ferrum-Diagnostic-Owner-Replica` naming the replica id the reference
/// embeds, so operator tooling can route the lookup to that process.
///
/// `diagnostics_read_granted` comes from the claims the main admin gate
/// already verified for this request; the token is not verified twice.
fn diagnostic_ref_lookup_response(
    auth: &AuditActor,
    diagnostics_read_granted: bool,
    reference: &str,
) -> Response<Full<Bytes>> {
    use crate::diagnostic_ref::DiagnosticRefLookup;

    // Defense in depth: the caller already derived the grant through
    // `VerifiedAdminToken::grants_scope`, which refuses viewer-key scopes.
    let diagnostics_read_granted = diagnostics_read_granted && auth.key_tier.honours_scopes();
    let outcome = crate::diagnostic_ref::authorize_lookup(
        crate::diagnostic_ref::active_store(),
        &auth.sub,
        diagnostics_read_granted,
        &auth.allowed_namespaces,
        reference,
        Instant::now(),
    );
    // The path segment is caller-controlled: only the fixed reference shape
    // (prefix plus lowercase hex) is ever echoed into the audit event.
    let logged_reference = if crate::diagnostic_ref::is_well_formed_ref(reference) {
        reference
    } else {
        "malformed"
    };
    let result = outcome.result();
    let now_ms = crate::socket_opts::monotonic_now_ms();
    if let Some(suppressed) = DIAGNOSTIC_REF_LOOKUP_AUDIT.admit(result, now_ms) {
        warn!(
            audit.event = "diagnostic_ref_lookup",
            actor = %auth.sub,
            key_tier = auth.key_tier.as_str(),
            reference = %logged_reference,
            result = result.as_str(),
            suppressed_since_last = suppressed,
            "Diagnostic reference lookup"
        );
    }
    match outcome {
        DiagnosticRefLookup::Found(view) => match serde_json::to_value(&*view) {
            Ok(body) => json_response(StatusCode::OK, &body),
            Err(_) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "Diagnostic reference could not be rendered"}),
            ),
        },
        DiagnosticRefLookup::NotFound => diagnostic_ref_not_found_response(),
        DiagnosticRefLookup::NotOwned(owner) => {
            let mut response = diagnostic_ref_not_found_response();
            crate::diagnostic_ref::insert_owner_hint(response.headers_mut(), owner);
            response
        }
        DiagnosticRefLookup::MissingScope => json_response(
            StatusCode::FORBIDDEN,
            &json!({"error": "Diagnostic reference lookups require the `diagnostics:read` \
                     JWT scope"}),
        ),
        DiagnosticRefLookup::MissingNamespaceBinding => json_response(
            StatusCode::FORBIDDEN,
            &json!({"error": "Diagnostic reference lookups require a namespace-bound admin \
                     JWT (`ns` claim)"}),
        ),
        DiagnosticRefLookup::RateLimited => {
            let mut response = json_response(
                StatusCode::TOO_MANY_REQUESTS,
                &json!({"error": "Diagnostic reference lookup rate limit exceeded"}),
            );
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
    }
}

/// The one `404` every unresolved diagnostic reference lookup answers.
fn diagnostic_ref_not_found_response() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::NOT_FOUND,
        &json!({"error": "Diagnostic reference not found"}),
    )
}

/// Attach the admin API's `WWW-Authenticate` challenge to a `401` (RFC 9110
/// §15.5.2, issue #6774). The admin API accepts RFC 6750 bearer JWTs; the
/// client-certificate trust fence names the certificate instead. `challenge`
/// is always a compiled-in, header-valid literal.
fn with_admin_challenge(
    mut response: Response<Full<Bytes>>,
    challenge: &'static str,
) -> Response<Full<Bytes>> {
    response.headers_mut().insert(
        hyper::header::WWW_AUTHENTICATE,
        HeaderValue::from_static(challenge),
    );
    response
}

/// `401` response for `/metrics` when the caller is not authorized to scrape.
/// Advertises the supported credential scheme so well-behaved scrapers can
/// retry with a token.
fn metrics_unauthorized_response() -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&json!({
        "error": "Unauthorized: /metrics requires a valid admin JWT or metrics bearer token, \
    or the client must be in FERRUM_METRICS_ALLOWED_CIDRS"
    }))
    .unwrap_or_default();
    with_admin_security_headers(Response::builder())
        .status(StatusCode::UNAUTHORIZED)
        .header("Content-Type", "application/json")
        .header("WWW-Authenticate", "Bearer")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| admin_builder_failure_response())
}

/// Handle an admin API request. `client_ip` is the peer address of the admin
/// connection (admin uses the socket peer directly — it never trusts forwarded
/// headers), used to evaluate [`MetricsAuthPolicy`] CIDR allowlists.
///
/// Wraps the dispatcher in a per-request audit slot (issue #2421). The slot is
/// how the admin write gate reaches the request context it must make durable
/// *before* a configuration mutation runs, and how the response path finalizes
/// an intent that no handler turned into an audit event. Creating the slot is
/// allocation-only: nothing touches the spool until an authenticated request
/// actually reaches the write gate, so unauthenticated probes can never drive
/// filesystem work.
pub async fn handle_admin_request(
    req: Request<Incoming>,
    state: AdminState,
    client_ip: std::net::IpAddr,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let request_path = req.uri().path();
    let request_segments: Vec<&str> = request_path.trim_start_matches('/').split('/').collect();
    // Invalid headers use the canonical audit bucket; the dispatcher still
    // rejects them and records backup namespace_status=invalid without raw bytes.
    let header_namespace = validated_namespace_header(req.headers())
        .unwrap_or_else(|_| canonical_global_audit_namespace());
    // Issue #5447: decided here, before `state` and `req` are moved into the
    // dispatch future. The marker is a fact about the requested namespace
    // rather than about any handler's outcome, and stamping it on the way out
    // is the only way to reach every response the dispatcher can produce
    // without touching each of the ~200 return points.
    let unserved_namespace = unserved_namespace_mutation_marker(
        &state,
        req.method(),
        request_segments.as_slice(),
        req.headers(),
    );
    let is_head = req.method() == Method::HEAD;
    let slot = audit::new_request_slot(
        req.method().as_str(),
        request_path,
        audit_namespace_for_request(request_segments.as_slice(), header_namespace),
    );
    let mut result = audit::scope_request(
        Arc::clone(&slot),
        boxed_handle_admin_request_inner(req, state, client_ip),
    )
    .await;
    // The mutation returned, so the outcome is knowable. A prepared intent that
    // no handler consumed is finalized here as success or failure — it is never
    // left dangling to be replayed as `unknown_outcome`, which is reserved for
    // records whose process died before the outcome was known.
    let status = result
        .as_ref()
        .map(|response| response.status().as_u16())
        .unwrap_or(500);
    audit::finalize_unconsumed_intent(&slot, status).await;
    // Every dispatched admin response carries the admin security headers
    // (issue #7074), including one a handler built by hand. Fields a handler
    // set explicitly are kept.
    if let Ok(response) = result.as_mut() {
        insert_missing_admin_security_headers(response.headers_mut());
    }
    // Mark the accepted-but-unrouted namespace on the way out (issue #5447).
    // Scoped to `2xx` mutations: a rejected write never reached the store so it
    // is not the silent-success condition, and a read has `GET /status` as its
    // one-call discovery surface. Keeping the marker to exactly the accepted
    // mutation responses is also what makes the `openapi.yaml` declaration
    // exact rather than "may appear anywhere".
    if let Some(marker) = unserved_namespace.as_ref()
        && let Ok(response) = result.as_mut()
        && response.status().is_success()
    {
        response.headers_mut().insert(
            HeaderName::from_static(NAMESPACE_UNSERVED_HEADER_WIRE),
            HeaderValue::from_static("true"),
        );
        note_unserved_namespace_mutation(marker);
    }
    if is_head && let Ok(response) = result.as_mut() {
        strip_head_response_body(response);
    }
    result
}

/// RFC 9110 §9.3.2: HEAD responses MUST NOT contain a message body. Strip
/// the body at the transport boundary while preserving status and
/// representation metadata (including `Content-Length`) so both HTTP/1.1 and
/// HTTP/2 emit `END_STREAM` on the `HEADERS` frame without sending `DATA`
/// frames.
fn strip_head_response_body(response: &mut Response<Full<Bytes>>) {
    let status = response.status();
    let budgeted = response.extensions_mut().remove::<BudgetedResponseBody>();
    if !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
        && !response
            .headers()
            .contains_key(hyper::header::CONTENT_LENGTH)
    {
        let exact_len = budgeted
            .as_ref()
            .map(|b| b.total_len() as u64)
            .or_else(|| <Full<Bytes> as hyper::body::Body>::size_hint(response.body()).exact());
        if let Some(len) = exact_len {
            response
                .headers_mut()
                .insert(hyper::header::CONTENT_LENGTH, HeaderValue::from(len));
        }
    }
    drop(budgeted);
    *response.body_mut() = Full::new(Bytes::new());
}

type BoxedAdminResponseFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Response<Full<Bytes>>, hyper::Error>> + Send>,
>;

/// Construct the large route-dispatch future behind a non-inlined heap
/// boundary.
///
/// The coverage profile instruments the unoptimized dispatcher, whose match
/// includes every admin handler future. Keeping that aggregate future inline
/// in [`handle_admin_request`] can exhaust the same two-MiB worker stack used
/// by production Tokio runtimes as the route surface grows. The factory must
/// return before the future is polled so the caller retains only a pointer.
#[inline(never)]
fn boxed_handle_admin_request_inner(
    req: Request<Incoming>,
    state: AdminState,
    client_ip: std::net::IpAddr,
) -> BoxedAdminResponseFuture {
    Box::pin(handle_admin_request_inner(req, state, client_ip))
}

async fn handle_admin_request_inner(
    req: Request<Incoming>,
    state: AdminState,
    client_ip: std::net::IpAddr,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|q| q.to_string());
    // Retain the URI after the request body is consumed. Pagination is parsed
    // only inside list-route arms, after their authentication, namespace, and
    // role gates, so irrelevant query keys cannot change another route.
    let uri = req.uri().clone();
    // Extracted once: used both for observability-detail tiering below and the
    // main admin JWT gate further down.
    let auth_header = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    // Liveness probe — always unauthenticated and minimal. Never reveals any
    // operational internals; safe to expose to load balancers / orchestrators.
    if path == "/live" && matches!(method, Method::GET | Method::HEAD) {
        return Ok(json_response(StatusCode::OK, &json!({"status": "ok"})));
    }

    // Health check (unauthenticated)
    if (path == "/health" || path == "/status") && matches!(method, Method::GET | Method::HEAD) {
        // The admin JWT is verified once: the detail decision and the tenant
        // tier below both derive from this actor.
        let admin_actor = verified_admin_actor(&state, auth_header.as_deref());
        let admin_jwt_detail = admin_actor
            .as_ref()
            .is_some_and(|actor| !actor.is_namespace_bounded());
        let admin_secret_keyed_detail = admin_secret_keyed_detail_allowed(admin_actor.as_ref());
        let detailed = observability_detail_allowed_with(
            &state,
            admin_jwt_detail,
            auth_header.as_deref(),
            &client_ip,
        );
        let mut health_status = json!({
            "status": "ok",
            "timestamp": crate::time_compat::UtcTimestamp::now().to_rfc3339(),
            "mode": state.mode
        });

        // Check database connectivity if available (cached for 15s; refreshes
        // are single-flight so concurrent unauthenticated requests on an empty
        // or expired cache cannot stampede the database pool). An expired
        // entry is served stale while one detached probe refreshes it, so a
        // hung database never stalls a readiness probe (issue #7698).
        if let Some(db) = &state.db {
            let db_connected = cached_db_health_connected(
                &state.cached_db_health,
                &state.db_health_refresh,
                DB_HEALTH_CACHE_TTL,
                DB_HEALTH_PROBE_TIMEOUT,
                || {
                    let db = Arc::clone(db);
                    async move { db.health_check().await }
                },
            )
            .await;

            if db_connected {
                let mut db_info = json!({
                    "status": "connected",
                    "type": db.db_type()
                });
                // Pool stats are authenticated detail (issue #7216): built
                // only for the detailed tier, never for an anonymous probe.
                if detailed && let Some(stats) = db.pool_stats() {
                    db_info["pool"] = serde_json::to_value(&stats).unwrap_or_else(|_| json!(null));
                }
                health_status["database"] = db_info;
            } else {
                health_status["status"] = json!("degraded");
                health_status["database"] = json!({
                    "status": "disconnected"
                });
            }
        }

        // Report whether config-database admin writes are enabled (read_only
        // flag + db_available + sticky failover write gate). Policy observation
        // only; managed TLS/ACME stores use an independent non-topology gate.
        let writes_blocked = state.admin_writes_currently_blocked();
        health_status["admin_writes_enabled"] = json!(!writes_blocked);
        if writes_blocked && !state.read_only {
            // DB-driven read-only — mark as degraded if not already
            health_status["status"] = json!("degraded");
        }

        // Failover topology and admission fences are authenticated detail and
        // change neither `status` nor `ready`, so they are built only for the
        // detailed tier (issue #7216).
        if detailed && let Some(db) = &state.db {
            let topology = db.failover_topology_status();
            if !topology.primary_active {
                let mut failover = json!({
                    "primary_active": topology.primary_active,
                    "allow_writes": topology.allow_writes,
                    "opt_in_writes_enabled_during_window":
                        topology.opt_in_writes_enabled_during_window,
                    "primary_failback_fenced": topology.primary_failback_fenced,
                });
                if let Some(since) = topology.failover_since_unix_ms {
                    failover["failover_since_unix_ms"] = json!(since);
                }
                if let Some(redacted) = topology.active_url_redacted {
                    failover["active_url_redacted"] = json!(redacted);
                }
                match health_status.get_mut("database") {
                    Some(serde_json::Value::Object(map)) => {
                        map.insert("failover_topology".to_string(), failover);
                    }
                    _ => {
                        health_status["database"] = json!({
                            "failover_topology": failover
                        });
                    }
                }
            }

            // Process-local mTLS DNS admission fences (issue #7031). Present
            // only while at least one namespace is fenced; authenticated
            // detail tier only, like `failover_topology`. The snapshot walks
            // the store's fence registry, so unauthenticated (minimal) and
            // tenant probes must never pay for it. Does not change
            // `status`/`ready`: reconnect/failover stay available and only the
            // fenced namespaces' admissions fail closed.
            let fence = db.mtls_dns_admission_fence_status();
            if fence.fenced() {
                let mut fence_info = json!({
                    "fenced": true,
                    "retained_fences": fence.retained_fences,
                    "namespaces": fence.namespaces,
                });
                if let Some(since) = fence.oldest_retained_since_unix_ms {
                    fence_info["oldest_retained_since_unix_ms"] = json!(since);
                }
                match health_status.get_mut("database") {
                    Some(serde_json::Value::Object(map)) => {
                        map.insert("mtls_dns_admission_fence".to_string(), fence_info);
                    }
                    _ => {
                        health_status["database"] = json!({
                            "mtls_dns_admission_fence": fence_info
                        });
                    }
                }
            }
        }

        // Acquire pairs with the Release store in each mode's startup path
        // (dp_client, file, database, control_plane). On x86 this is free;
        // on ARM it ensures cross-task visibility of the readiness flip.
        let startup_ready = state
            .startup_ready
            .as_ref()
            .is_none_or(|flag| flag.load(Ordering::Acquire));
        // Sticky serving-degradation overrides a readiness restore (issue
        // #2117 / #2986): once a CP/DP/mesh serving task — or the CP database
        // config poll task — dies after startup, `/health` stays not-ready even
        // though the mode's main task (CP) or a CP reconnect (DP) later stores
        // `startup_ready = true`. Only CP/DP/mesh populate this flag.
        let serving_degraded = state
            .serving_degraded
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire));
        // Active remote JWKS trust aggregate (issue #3739). O(1) ArcSwap load
        // with monotonic deadline comparison — never scans stores or URLs on
        // the probe path. Expired active remotes fail readiness; grace keeps
        // ready but marks degraded. Inline JWKS never participates.
        let jwks_trust = crate::plugins::utils::jwks_cache::trust_health_snapshot();
        let jwks_now = tokio::time::Instant::now();
        let jwks_ready = jwks_trust.ready(jwks_now);
        let jwks_degraded = jwks_trust.degraded(jwks_now);
        // Service-discovery task lifecycle and bounded staleness (issues #3717 /
        // #3721). Readiness fails for an explicit `fail_readiness` policy and
        // while a default fail-closed withdrawal is still retrying publication.
        // A crash-looping, restarting, or successfully withdrawn task only
        // degrades coarse health.
        let discovery_health = crate::service_discovery::health::coarse_aggregate();
        let discovery_ready = discovery_health.ready();
        // Bounded last-known-good DP configuration age (issue #3726). `None`
        // outside DP mode, so no other mode's readiness changes. Evaluating
        // here (rather than reading a cached bit) keeps the probe exact at the
        // boundary; it is a handful of relaxed atomic loads with no allocation,
        // no lock, and no I/O, so an unauthenticated probe flood cannot drive
        // work. The projection below is authenticated-detail only.
        let dp_config_freshness = crate::dp_config_freshness::snapshot();
        let dp_config_stale = dp_config_freshness
            .as_ref()
            .is_some_and(|freshness| freshness.stale);
        // Bounded CP/DP trust-reload health (issue #3813). `None` outside a CP
        // that watches a trust bundle. The unauthenticated probe uses the
        // lock-free coarse verdict (atomic loads, no heap) so a probe flood
        // cannot allocate the closed reason map. Readiness fails once the CP
        // is authorizing under a trust generation it could not revalidate
        // within the bound, or once the reload worker has died and no
        // revocation can ever be published again. A stalled worker degrades
        // immediately but does not fail readiness inside the stale window.
        let cp_trust_coarse = crate::grpc::cp_trust_health::coarse();
        let cp_trust_blocked = cp_trust_coarse.is_some_and(|trust| trust.readiness_blocked);
        // Dynamic Gateway API listener realization (issue #3810). One lock-free
        // `ArcSwap` load with no allocation, no I/O, and no lock, so an
        // unauthenticated probe flood cannot drive work. Unlike
        // `serving_degraded` this signal is RECOVERABLE: it clears as soon as a
        // retry binds the port, so it must not be folded into the sticky flag.
        let gateway_listener_snapshot = state
            .gateway_listener_status
            .as_ref()
            .map(|status| status.snapshot());
        let gateway_listeners_degraded = gateway_listener_snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.degraded());
        // Healthy listeners keep serving either way; this only decides whether
        // orchestration is told to stop steering new traffic at the replica.
        let gateway_listeners_not_ready =
            gateway_listeners_degraded && state.gateway_listener_failure_fails_readiness;
        // Shared single-use replay authority (issues #3834 / #3837). A policy
        // that declared `shared` scope has no local fallback by design: while
        // its backend is unavailable, every protected request on it fails
        // closed. That is a lost dependency, not a per-request error, so it must
        // withdraw the replica rather than let an orchestrator keep steering
        // authenticated DPoP / `ferrum-hmac-v2` traffic at a gateway that can
        // only refuse it. The snapshot is one acquire-load of a packed atomic
        // published on lifecycle transitions — no mutex, no registry scan, no
        // allocation, no I/O, and no work proportional to configured or
        // historical authorities — so an unauthenticated probe flood cannot
        // contend plugin construction or walk reload history. Retired plugin
        // generations drop their registration immediately and stop contributing.
        // Recovery is automatic: the client's background recovery checker
        // republishes availability and the next probe is ready again.
        let replay_authority_health =
            crate::plugins::utils::replay_authority::shared_health_snapshot();
        let replay_authority_unavailable = replay_authority_health.unavailable();
        // Graceful-shutdown drain (issue #4154). A replica that has been told
        // to terminate must stop being steered NEW traffic even while every
        // dependency below is still healthy, otherwise Kubernetes keeps it in
        // the Service endpoints until `failureThreshold` probe periods have
        // elapsed and kube-proxy steers new connections at accept loops that
        // are about to close. The process-wide latch is published the moment
        // the signal is observed — ahead of the accept-loop close — and the
        // per-instance flag covers a mode that drains without the signal path.
        // Two `Acquire` loads: no allocation, no lock, no I/O, so an
        // unauthenticated probe flood cannot drive work. `/live` above is
        // deliberately untouched: failing liveness during the drain would have
        // kubelet SIGKILL the pod mid-drain.
        let instance_draining = state
            .proxy_state
            .as_ref()
            .is_some_and(|proxy| proxy.overload.draining.load(Ordering::Acquire));
        let draining = crate::overload::shutdown_drain_announced() || instance_draining;
        let stream_listeners_not_ready = state
            .proxy_state
            .as_ref()
            .is_some_and(|proxy| !proxy.stream_listener_manager.is_ready());
        let stream_listeners_degraded = state
            .proxy_state
            .as_ref()
            .is_some_and(|proxy| proxy.stream_listener_manager.has_degraded_listeners());
        let ready = startup_ready
            && !serving_degraded
            && jwks_ready
            && discovery_ready
            && !dp_config_stale
            && !cp_trust_blocked
            && !replay_authority_unavailable
            && !gateway_listeners_not_ready
            && !stream_listeners_not_ready
            && !draining;
        health_status["ready"] = json!(ready);
        if gateway_listeners_degraded || stream_listeners_degraded || stream_listeners_not_ready {
            health_status["status"] = json!("degraded");
        }
        // Ports, sanitized error detail, config generation, and occurrence
        // history are authenticated-tier only. The minimal body below carries
        // neither this object nor any derived count.
        if detailed && let Some(snapshot) = gateway_listener_snapshot.as_ref() {
            health_status["gateway_listeners"] =
                serde_json::to_value(&**snapshot).unwrap_or_default();
        }
        if detailed && let Some(freshness) = dp_config_freshness.as_ref() {
            // Fixed-cardinality only: booleans, seconds, counters, and
            // closed-set reason/action labels. Never a CP URL, token,
            // namespace, node id, or config content.
            health_status["dp_config"] = serde_json::to_value(freshness).unwrap_or_default();
        }
        if detailed {
            // Allocates the closed reason map and the keyed generation
            // identifier. Authenticated detail only — never the coarse probe.
            if let Some(mut trust) = crate::grpc::cp_trust_health::snapshot() {
                // This identifier is an HMAC under FERRUM_ADMIN_JWT_SECRET.
                // Viewer-key tokens, metrics-only credentials, and CIDR
                // allowlists authorize the operational counters above, but
                // never an offline verifier for guesses of the Admin API
                // signing secret (GHSA-crqx-mp2f-v8c8).
                if !admin_secret_keyed_detail {
                    trust.active_generation = None;
                }
                // Booleans, seconds, counters, a closed-set reason, and the
                // keyed HMAC generation identifier. Never a bundle path, key
                // material, `kid`, namespace, token, or the private fingerprint.
                health_status["cp_dp_trust"] = serde_json::to_value(trust).unwrap_or_default();
            }
        }
        if let Some(trust) = cp_trust_coarse.as_ref()
            && trust.degraded
            && !cp_trust_blocked
        {
            health_status["status"] = json!("degraded");
        }
        // Authenticated tier only, and only two integers: how many distinct
        // shared replay authorities live plugin generations hold, and how many
        // of those are currently unavailable. Fixed cardinality by construction
        // — never an endpoint, host, namespace, plugin id, provider, key
        // prefix, credential, marker, or backend error string. The
        // unauthenticated body below keeps the repository's coarse
        // `status` + `ready` contract and carries none of this.
        if detailed && replay_authority_health.required() {
            health_status["replay_authority"] =
                serde_json::to_value(replay_authority_health).unwrap_or_default();
        }
        if jwks_degraded && jwks_ready {
            health_status["status"] = json!("degraded");
        }
        if discovery_health.degraded() && discovery_ready {
            health_status["status"] = json!("degraded");
        }

        if detailed && let Some(failures) = state.serving_listener_failures.as_ref() {
            let snapshot = failures.snapshot();
            if snapshot.failures_total > 0 {
                health_status["listener_failures"] =
                    serde_json::to_value(snapshot).unwrap_or_default();
            }
        }

        // FIPS deployment mode / provider metadata.
        //
        // Authenticated detail tier only. Every field is a boolean or a
        // fixed-set string — no key material, no module internals, no paths,
        // no operator-supplied values — but the combination of build profile
        // and enforcement posture is still deployment intelligence that an
        // anonymous caller has no need for, so it sits inside the `detailed`
        // gate with the rest of the diagnostics. The payload carries an
        // explicit `certified: false`: Ferrum is not itself a validated
        // cryptographic module, and a status scraper must not be able to read
        // "enforcing" as "certified". See docs/fips.md.
        if detailed {
            health_status["fips"] = crate::fips::status_metadata();
        }

        // Data-plane namespace scope (issue #5447). The Admin API is
        // deliberately multi-namespace, but a proxy data plane serves exactly
        // one namespace, so a client that provisions under its own
        // `X-Ferrum-Namespace` has no way to tell from a `201` whether this
        // process will ever route the result. These three fields are that
        // answer: `active` is the namespace the local data plane routes (`null`
        // when this process has none), `serving_scope` is the closed-set label
        // from [`NamespaceServingScope`], and `data_plane_single_namespace`
        // says whether anything outside `active` is unrouted here.
        //
        // Authenticated tier only: the namespace name is operator-supplied
        // deployment topology, and the minimal probe body below carries neither
        // this object nor anything derived from it. Three field reads, one small
        // allocation, no lock and no I/O — and skipped entirely for an
        // unauthenticated probe flood.
        if detailed {
            health_status["namespace"] = namespace_serving_block(&state);
        }

        // Admin audit delivery pipeline (issue #2421). An unavailable or
        // degraded pipeline degrades `status` so a stuck audit backlog is not
        // invisible behind an otherwise green probe. Both checks are single
        // atomic loads, and so is the detailed projection below, so no probe
        // tier can drive filesystem work. `pipeline_degraded()` is sticky
        // evidence that records were corrupted, retained as unrecoverable, or
        // permanently discarded: a later successful delivery must not clear it,
        // so it stays visible until the evidence itself is resolved.
        if state.admin_audit_enabled && (!audit::pipeline_available() || audit::pipeline_degraded())
        {
            health_status["status"] = json!("degraded");
        }

        // Report cached config availability for resilience visibility.
        // Authenticated detail only (issue #7216): it never changes `status`.
        if detailed {
            if let Some(config) = state.cached_gateway_config() {
                health_status["cached_config"] = json!({
                    "available": true,
                    "loaded_at": config.loaded_at.to_rfc3339(),
                    "proxy_count": config.proxies.len(),
                    "consumer_count": config.consumers.len(),
                });
            } else {
                health_status["cached_config"] = json!({
                    "available": false
                });
            }
        }

        if (state.mode == "database" || state.mode == "cp")
            && let Some(snapshot) = crate::plugins::prometheus_metrics::global_registry()
                .database_delta_poll_metrics_snapshot()
        {
            // Backend config-change watcher (issue #3330). Reported as a
            // reload-latency signal only: a disconnected or degraded watcher
            // never forces `status: degraded`, because periodic polling remains
            // authoritative and keeps applying committed changes.
            //
            // A degraded poll loop degrades the coarse `status` for every
            // tier; the `database_polling` object itself is authenticated
            // detail and is built only for the detailed tier (issue #7216).
            if snapshot.degraded.is_some() {
                health_status["status"] = json!("degraded");
            }
            if detailed {
                let change_stream = snapshot.change_stream.clone();
                if let Some(degraded) = snapshot.degraded {
                    let mut polling = json!({
                        "status": "degraded",
                        "reason": degraded.reason,
                        "resource_category": degraded.resource_category,
                        "validation_category": degraded.validation_category,
                        "consecutive_identical_rejections": degraded.consecutive_identical_rejections,
                        "current_backoff_bucket": degraded.current_backoff_bucket,
                        "current_backoff_seconds": degraded.current_backoff_seconds,
                        "escalated": degraded.escalated,
                    });
                    if let Some(at) = snapshot.last_poll_completed_at {
                        polling["last_poll_completed_at"] = json!(at);
                    }
                    health_status["database_polling"] = polling;
                } else {
                    let mut polling = json!({
                        "status": "ok",
                        "consecutive_identical_rejections": snapshot.consecutive_identical_rejections,
                        "current_backoff_bucket": snapshot.current_backoff_bucket,
                        "current_backoff_seconds": snapshot.current_backoff_seconds,
                    });
                    if let Some(at) = snapshot.last_poll_completed_at {
                        polling["last_poll_completed_at"] = json!(at);
                    }
                    health_status["database_polling"] = polling;
                }
                if let Some(change_stream) = change_stream
                    && let Ok(value) = serde_json::to_value(&change_stream)
                    && let Some(polling) = health_status.get_mut("database_polling")
                {
                    polling["change_stream"] = value;
                }
            }
        }

        // Config-rejection signal (issues #2158 / #2997 / #2979 / #3776): the latest
        // full config load was rejected by the runtime-config validation
        // contract or by typed SQL row decoding (DB/CP), a file-mode SIGHUP
        // candidate failed read/parse/validation/apply, or a localized mesh
        // file / stock-xDS policy reload failed, while the previous
        // generation kept serving. In DB/CP, admin writes remain ENABLED (they
        // are the in-band repair path — `db_available` is left `true`), so
        // surface the condition as a coarse `"degraded"` status plus a
        // `config_rejected` detail flag. File/mesh modes have `db_available: None`
        // (treated as reachable below) and stay read-only; repair is a fixed
        // file + reload. The boolean detail is authenticated-only: it is added
        // to `health_status`, which the minimal unauthenticated body below does
        // not echo. The coarse status is consistent with the other degradations
        // above. Cleared by the next accepted full reload (Applied or Unchanged).
        //
        // The stored flag is intentionally STICKY across a later connectivity
        // outage (it clears only on an accepted authoritative full reload). But
        // while `db_available=false` the writable in-band repair path is gone
        // (`admin_writes_enabled=false`), so surfacing `config_rejected=true`
        // would falsely advertise that path. Suppress the detailed field during
        // an outage — without touching the sticky stored flag — so the two
        // authenticated details stay mutually honest (issue #2158).
        let config_rejected = state
            .config_rejected
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed));
        let db_reachable = state
            .db_available
            .as_ref()
            .is_none_or(|flag| flag.load(Ordering::Relaxed));
        if config_rejected && db_reachable {
            health_status["status"] = json!("degraded");
            health_status["config_rejected"] = json!(true);
        }

        // Mesh egress-scope / config-stream detail never changes `status`, so
        // it is built only for the detailed tier (issue #7216).
        if detailed
            && (state
                .proxy_state
                .as_ref()
                .is_some_and(|ps| ps.config.load().mesh.is_some())
                || state.mode == "mesh")
        {
            let egress_health = state
                .mesh_runtime_state
                .as_ref()
                .map(|rt| rt.egress_scope_state().health())
                .unwrap_or_default();
            // Configuration-stream attempt/liveness status (issue #3854).
            // Closed-set labels and counters only: readiness class, last
            // attempt outcome, whether a fallback endpoint is active, the
            // consecutive-failure run, the external-credential posture, and the
            // documented half-open detection bound. Never an endpoint URL, node
            // id, credential path, or token-derived value. `null` for the
            // localized `file` source, which has no stream.
            let config_stream = state
                .mesh_runtime_state
                .as_ref()
                .and_then(|rt| rt.config_stream_status());
            health_status["mesh"] = json!({
                "egress_scope": egress_health,
                "config_stream": config_stream,
                "node_waypoint_observability":
                    crate::modes::mesh::node_waypoint_observability::snapshot(),
                "udp_placement_migration":
                    crate::proxy::udp_placement_migration::snapshot(),
            });
        }

        // Sink internals are authenticated detail. The minimal health body
        // below deliberately omits queue sizes, loss counters, and failure
        // timestamps while operators using the established observability auth
        // paths can diagnose stdout/stderr independently.
        if detailed {
            // Counts, backlog, retained/unrecoverable state, sticky
            // degradation, and closed-set reason labels only — never an actor
            // subject, token, diff, resource id, connection string, or spool
            // path (issue #2421). Every field is an atomic or cached background
            // value, so this projection is O(1).
            if state.admin_audit_enabled {
                health_status["audit_pipeline"] =
                    serde_json::to_value(audit::pipeline_status()).unwrap_or_default();
            }
            health_status["logging"] =
                serde_json::to_value(crate::logging::snapshot()).unwrap_or_default();
            // Per-plugin sink record loss (issue #4801). Closed-set plugin and
            // reason labels with process-cumulative counts only — never an
            // endpoint, topic, policy id, or record payload. Surfaced here so
            // an audit-trail truncation is visible without a metrics backend.
            health_status["log_sink_record_loss"] =
                serde_json::to_value(crate::plugins::utils::sink_loss::snapshot())
                    .unwrap_or_default();
            health_status["kafka_logging"] =
                serde_json::to_value(crate::plugins::kafka_logging::snapshots())
                    .unwrap_or_default();
            health_status["ai_transcript_audit"] =
                serde_json::to_value(crate::plugins::ai_transcript_audit::snapshots())
                    .unwrap_or_default();
            // Fixed-cardinality active-remote JWKS trust health only — never
            // URLs, kids, tokens, claims, or key material (issue #3739).
            // Per-upstream discovery lifecycle detail (issues #3717 / #3721).
            // Upstream identity is operator-configured, so it stays inside the
            // authenticated tier; every other field is a count, an age, or a
            // closed-set token — never a registry URL, token, or payload.
            if crate::service_discovery::health::has_tasks() {
                health_status["service_discovery"] =
                    serde_json::to_value(crate::service_discovery::health::snapshot())
                        .unwrap_or_default();
            }
            health_status["jwks_trust"] = json!({
                "fresh": jwks_trust.fresh,
                "grace": jwks_trust.grace,
                "expired": jwks_trust.expired,
                "max_age_seconds": {
                    "fresh": jwks_trust.max_age_seconds_fresh,
                    "grace": jwks_trust.max_age_seconds_grace,
                    "expired": jwks_trust.max_age_seconds_expired,
                },
            });
        }

        let response_code = if !ready {
            // Distinguish "never became ready" (still starting up) from "was
            // ready, then a serving listener died after startup" (degraded).
            // `serving_degraded` is the authoritative signal: the flip helper
            // sets it true AND best-effort clears `startup_ready`, so keying the
            // status off `!startup_ready` would mislabel a post-start
            // degradation as "starting". Use the sticky flag instead.
            // Expired active JWKS trust is also an operator-visible outage of a
            // previously-ready dependency, so it shares `unavailable`. So does
            // a DP whose applied configuration aged past its bound (#3726): it
            // started ready and lost its authority, which is not "starting".
            // A CP that can no longer revalidate its verification trust source
            // within the bound — or whose reload worker died — is the same
            // shape (#3813). A discovery task with fail-readiness policy, or a
            // failed fail-closed withdrawal publication, is likewise
            // unavailable. A dynamic Gateway listener failure is recoverable
            // and partial: healthy listeners are still serving and the next
            // retry can clear it. When an operator opted into failing readiness
            // on it, the status stays `degraded` rather than becoming
            // `unavailable`, so a recoverable partial outage is never reported
            // as a lost dependency.
            // A shared replay authority that a declared-`shared` policy can no
            // longer reach is the same shape: the replica started ready and lost
            // a dependency it has no fallback for.
            let lost_authority = serving_degraded
                || !jwks_ready
                || !discovery_ready
                || dp_config_stale
                || cp_trust_blocked
                || replay_authority_unavailable;
            // A terminating replica is neither "starting" nor a lost
            // dependency: it is doing exactly what it was told to do, and the
            // orchestrator only needs to know to stop steering traffic at it.
            // Draining wins over every other label because it is terminal.
            health_status["status"] = json!(if draining {
                "draining"
            } else if lost_authority {
                "unavailable"
            } else if gateway_listeners_not_ready || stream_listeners_not_ready {
                "degraded"
            } else {
                "starting"
            });
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        };

        // Detailed diagnostics (DB type/pool stats, cached-config proxy/consumer
        // counts, polling-degradation detail, mesh state) are gated. An
        // unauthenticated caller — e.g. a load-balancer / orchestrator probe —
        // receives only liveness + readiness, which is enough to drive health
        // checks without leaking operational internals. Authorized callers
        // (admin JWT that is not namespace-bounded / metrics token /
        // allowlisted CIDR) get the full body.
        if detailed {
            return Ok(json_response(response_code, &health_status));
        }
        // Tenant tier (issue #6095): a namespace-bounded admin JWT
        // ([`AuditActor::is_namespace_bounded`]) without independent detail
        // authorization gets the minimal body plus `mode`,
        // `admin_writes_enabled`, and the `namespace` serving block, under the
        // detailed tier's own field names and shapes. The serving block is
        // always present but never names a namespace outside the token's
        // bound: when the bound does not admit the namespace this data plane
        // routes, `active` is `null` while `serving_scope` and
        // `data_plane_single_namespace` keep their mode-derived values, which
        // reads as "unserved for this token". Every other detailed field
        // describes the whole process and stays out. An unauthenticated probe
        // has no token, so `verified_admin_actor` returned before any
        // signature work.
        if let Some(actor) = admin_actor.filter(AuditActor::is_namespace_bounded) {
            let mut block = namespace_serving_block(&state);
            if active_data_plane_namespace(&state)
                .is_some_and(|namespace| !namespace_bound_admits(&actor, namespace))
            {
                block["active"] = serde_json::Value::Null;
            }
            let tenant = json!({
                "status": health_status["status"],
                "ready": health_status["ready"],
                "mode": health_status["mode"],
                "admin_writes_enabled": health_status["admin_writes_enabled"],
                "namespace": block,
            });
            return Ok(json_response(response_code, &tenant));
        }
        let minimal = json!({
            "status": health_status["status"],
            "ready": health_status["ready"],
        });
        return Ok(json_response(response_code, &minimal));
    }

    // Overload status. Unauthenticated callers (load balancers / monitoring
    // probes) get a coarse, LB-safe `{level}` plus the correct status code
    // (503 at critical); the full pressure/counter snapshot is gated behind
    // observability auth so resource internals are not exposed by default.
    if path == "/overload" && method == Method::GET {
        let detailed = observability_detail_allowed(&state, auth_header.as_deref(), &client_ip);
        if let Some(ref proxy_state) = state.proxy_state {
            if !detailed {
                let level = proxy_state.overload.level();
                let (status, level_str) = match level {
                    crate::overload::OverloadLevel::Normal => (StatusCode::OK, "normal"),
                    crate::overload::OverloadLevel::Pressure => (StatusCode::OK, "pressure"),
                    crate::overload::OverloadLevel::Critical => {
                        (StatusCode::SERVICE_UNAVAILABLE, "critical")
                    }
                };
                return Ok(json_response(status, &json!({ "level": level_str })));
            }
            let snapshot = proxy_state.overload.snapshot();
            let status = match snapshot.level {
                crate::overload::OverloadLevel::Normal => StatusCode::OK,
                crate::overload::OverloadLevel::Pressure => StatusCode::OK,
                crate::overload::OverloadLevel::Critical => StatusCode::SERVICE_UNAVAILABLE,
            };
            let mut snapshot_value = serde_json::to_value(&snapshot).unwrap_or_default();
            if let Some(obj) = snapshot_value.as_object_mut() {
                obj.insert(
                    "stream_listeners".to_string(),
                    serde_json::to_value(proxy_state.stream_listener_manager.overload_snapshot())
                        .unwrap_or_default(),
                );
                if let Some(failures) = state.serving_listener_failures.as_ref() {
                    obj.insert(
                        "listener_failures".to_string(),
                        serde_json::to_value(failures.snapshot()).unwrap_or_default(),
                    );
                }
                // Aggregate buffered-request pressure (issue #4153).
                obj.insert(
                    "request_buffer".to_string(),
                    serde_json::to_value(
                        crate::proxy::response_buffer_budget::request_buffer_snapshot(),
                    )
                    .unwrap_or_default(),
                );
            }
            return Ok(json_response(status, &snapshot_value));
        }
        return Ok(json_response(StatusCode::OK, &json!({"level": "normal"})));
    }

    // Prometheus metrics endpoint. Gated by default — a scraper must present a
    // valid admin JWT, a matching `FERRUM_METRICS_BEARER_TOKEN`, or originate
    // from `FERRUM_METRICS_ALLOWED_CIDRS`. Unauthenticated scraping is an
    // explicit operator opt-in (token or CIDR), not the default.
    if path == "/metrics" && method == Method::GET {
        // Verify the admin JWT once: a presented namespace-bounded JWT is
        // refused here even from an allowlisted source IP (`/metrics` is
        // fleet-global), and passing `admin_jwt_detail` into
        // `observability_detail_allowed_with` avoids verifying the JWT twice.
        let admin_actor = verified_admin_actor(&state, auth_header.as_deref());
        if let Some(ref actor) = admin_actor
            && let Some(response) =
                authorize_namespace_bounded_global_route(&method, &["metrics"], &path, actor)
        {
            return Ok(response);
        }
        let admin_jwt_detail = admin_actor
            .as_ref()
            .is_some_and(|actor| !actor.is_namespace_bounded());
        if !observability_detail_allowed_with(
            &state,
            admin_jwt_detail,
            auth_header.as_deref(),
            &client_ip,
        ) {
            return Ok(metrics_unauthorized_response());
        }
        let registry = admin_metrics_registry(&state);
        // TLS certificate metadata comes from the cached, non-secret inventory
        // snapshot (issue #2410). The scrape performs zero filesystem,
        // Kubernetes, HSM, or cloud-secret I/O and never blocks on a provider:
        // it reads the snapshot lock-free and, when the snapshot is older than
        // the configured bound, only *schedules* a single-flight background
        // refresh. Private-key bytes are never materialized for metrics.
        tls_management::install_metrics_inventory_collector(&state);
        let snapshot_ttl_seconds = tls_inventory_snapshot_ttl_seconds(&state);
        if snapshot_ttl_seconds > 0 {
            let ttl = Duration::from_secs(snapshot_ttl_seconds);
            let _ = tls_inventory_cache(&state).schedule_refresh_if_due(ttl);
        }
        let tls_inventory = TlsInventoryMetricsSource {
            cache: Arc::clone(tls_inventory_cache(&state)),
            snapshot_ttl_seconds,
        };
        let metrics_output = match render_metrics_off_worker(
            registry,
            state.proxy_state.clone(),
            state.mesh_runtime_state.clone(),
            Some(tls_inventory),
        )
        .await
        {
            Ok(output) => output,
            Err(join_error) => {
                error!("/metrics render task failed: {join_error}");
                return Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({"error": "metrics render failed"}),
                ));
            }
        };
        let resp = with_admin_security_headers(Response::builder())
            .status(StatusCode::OK)
            .header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            .body(Full::new(Bytes::from(metrics_output)))
            .unwrap_or_else(|_| admin_builder_failure_response());
        return Ok(resp);
    }

    // Authenticate. The `diagnostics:read` and `charges:collect` scopes are
    // read from the same verified claims, so neither route re-verifies the
    // token.
    let (auth, token_scopes) = match state.jwt_manager.verify_request(auth_header.as_deref()) {
        Ok(token_data) => match AuditActor::from_verified(&token_data) {
            Ok(actor) => {
                // Tier-aware: a viewer-key token's `scope` claims grant nothing.
                let diagnostics_read = token_data.grants_scope(DIAGNOSTICS_READ_SCOPE);
                let charges_collect = charges_collection_granted(&token_data);
                (actor, (diagnostics_read, charges_collect))
            }
            Err(message) => {
                return Ok(with_admin_challenge(
                    json_response(StatusCode::UNAUTHORIZED, &json!({"error": message})),
                    crate::plugins::utils::auth_flow::BEARER_INVALID_TOKEN_CHALLENGE,
                ));
            }
        },
        Err(JwtError::NotConfigured) => {
            return Ok(with_admin_challenge(
                json_response(
                    StatusCode::UNAUTHORIZED,
                    &json!({"error": "Admin authentication is unavailable"}),
                ),
                crate::plugins::utils::auth_flow::BEARER_AUTHENTICATION_CHALLENGE,
            ));
        }
        Err(JwtError::MissingHeader) => {
            return Ok(with_admin_challenge(
                json_response(
                    StatusCode::UNAUTHORIZED,
                    &json!({"error": "Missing Authorization header"}),
                ),
                crate::plugins::utils::auth_flow::BEARER_AUTHENTICATION_CHALLENGE,
            ));
        }
        Err(JwtError::InvalidHeaderFormat) => {
            return Ok(with_admin_challenge(
                json_response(
                    StatusCode::UNAUTHORIZED,
                    &json!({"error": "Invalid Authorization header format"}),
                ),
                crate::plugins::utils::auth_flow::BEARER_INVALID_REQUEST_CHALLENGE,
            ));
        }
        Err(JwtError::VerificationFailed(msg)) => {
            // One static body for every verification failure: reflecting the
            // jsonwebtoken reason (expired vs bad signature vs wrong issuer or
            // audience) would give unauthenticated callers a validation-policy
            // oracle. The reason never contains the token itself.
            debug!(reason = %msg, "Admin API token verification failed");
            return Ok(with_admin_challenge(
                json_response(
                    StatusCode::UNAUTHORIZED,
                    &json!({"error": "Token verification failed"}),
                ),
                crate::plugins::utils::auth_flow::BEARER_INVALID_TOKEN_CHALLENGE,
            ));
        }
    };
    let (diagnostics_read, charges_collect) = token_scopes;

    // Peer address + bounded request ID for security-sensitive audit events.
    // Built after authentication so unauthenticated probes never mint correlation
    // state; the peer IP is the socket address, never a forwarding header.
    let audit_request_ctx =
        audit::AuditRequestContext::from_peer_and_headers(client_ip, req.headers());
    // Attach the authenticated actor to this request's audit slot so the write
    // gate can durably prepare an intent before any mutation runs (issue
    // #2421). Nothing is written to the spool here: an authenticated read never
    // reaches the write gate.
    audit::note_request_actor(&auth, &audit_request_ctx);

    let route_segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if let Some(response) =
        authorize_namespace_bounded_global_route(&method, &route_segments, &path, &auth)
    {
        drop(req.into_body());
        return Ok(response);
    }

    // API chargeback endpoint. Chargeback output contains customer/business data,
    // so it stays behind the standard admin JWT gate even though it is scrapeable.
    // Non-owning: an authenticated scrape before any `api_chargeback` plugin is
    // configured must not claim the process-global OnceLock with auto sharding,
    // or a later accepted generation cannot honor its configured pool shard count.
    if path == "/charges" && method == Method::GET {
        let registry = crate::plugins::api_chargeback::try_global_registry();
        return Ok(charges_response(registry, query.as_deref(), charges_collect).await);
    }

    if path == "/charges/sink/status" && method == Method::GET {
        let status_output = crate::plugins::api_chargeback_sink::render_status_json();
        let resp = with_admin_security_headers(Response::builder())
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(status_output)))
            .unwrap_or_else(|_| admin_builder_failure_response());
        return Ok(resp);
    }

    // Gateway diagnostic reference lookup (issue #5767). Dispatched before the
    // `X-Ferrum-Namespace` gate on purpose: the header selects nothing here.
    // The reference's own namespace is checked against the JWT `ns` claim, and
    // the answer never depends on which namespace the caller asked for.
    if path.starts_with("/diagnostics/") {
        let diagnostic_segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        if let (Method::GET, ["diagnostics", "v1", "refs", reference]) =
            (method.clone(), diagnostic_segments.as_slice())
        {
            return Ok(diagnostic_ref_lookup_response(
                &auth,
                diagnostics_read,
                reference,
            ));
        }
    }

    // Extract namespace from X-Ferrum-Namespace header (defaults to "ferrum")
    let namespace = match extract_namespace(req.headers()) {
        Ok(ns) => ns,
        Err(resp) => {
            // Authenticated GET /backup must still leave a queryable security
            // record when the namespace header fails validation. Store under the
            // valid default audit namespace with fixed-cardinality metadata only
            // — never the raw invalid namespace. Audit failure must not change
            // the original HTTP rejection.
            if method == Method::GET && path == "/backup" {
                let resources = backup_resources_query_audit_value(query.as_deref());
                let event = audit::AuditEvent::new(
                    &auth,
                    "backup",
                    "gateway_config",
                    canonical_global_audit_namespace(),
                    canonical_global_audit_namespace(),
                    audit::backup_namespace_validation_failure_diff(resources),
                )
                .with_request_context(&audit_request_ctx)
                .with_outcome(audit::outcome::VALIDATION_FAILED);
                audit::record_backup_attempt_best_effort(
                    state.db.as_ref(),
                    &event,
                    state.admin_audit_fallback_dir.as_deref(),
                )
                .await;
            }
            return Ok(resp);
        }
    };

    // api-specs routes manage their own body reading (configurable limit,
    // content-type inspection, binary blob).  Dispatch them BEFORE the
    // shared body-read below so we don't consume `req` prematurely.
    let segments_peek: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    // Per-namespace tenancy enforcement on the REST admin plane (issue #2120,
    // option B). Opt-in via FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM and engaged
    // automatically on a multi-namespace CP (issue #4529); mirrors the CP↔DP
    // gRPC `ns` claim so a staging-scoped operator token cannot address prod by
    // swapping X-Ferrum-Namespace. A token that carries an `ns` claim is
    // held to it whatever the flag says; the flag decides only whether a
    // claim-less token is refused. Applies only to namespace-scoped
    // resource routes — global admin surfaces (TLS management, /cluster,
    // /namespaces registry, metrics, mesh introspection) are not selected
    // by X-Ferrum-Namespace, and a namespace-bounded token is refused on
    // them earlier (`authorize_namespace_bounded_global_route`). Registry
    // handlers apply the claim to the path/body name themselves.
    //
    // The viewer-key namespace ceiling (FERRUM_ADMIN_JWT_VIEWER_NAMESPACES,
    // issue #5929) is enforced here too, and unconditionally: a token verified
    // by FERRUM_ADMIN_JWT_VIEWER_SECRET may address only the namespaces it
    // lists, whatever its `ns` claim or the header says.
    let require_claim = state.admin_require_namespace_claim;
    let namespace_denial = if is_namespace_scoped_route(segments_peek.as_slice()) {
        authorize_request_namespace(require_claim, &auth, &namespace, &path)
    } else {
        None
    };
    if let Some(resp) = namespace_denial {
        // `GET` only: `/backup` has no other method, so auditing a denied
        // `POST`/`PUT`/`DELETE` here would fabricate a `backup` security record
        // for an export that was never a reachable route.
        if method == Method::GET && matches!(segments_peek.as_slice(), ["backup"]) {
            let resources = backup_resources_query_audit_value(query.as_deref());
            // The header was just denied: do not file the security record under
            // the unvalidated tenant the caller asked for.
            let diff = audit::with_namespace_ceiling_decision(
                audit::backup_failure_diff(audit::failure_category::NAMESPACE_DENIED, resources),
                &auth,
                &namespace,
            );
            let event = audit::AuditEvent::new(
                &auth,
                "backup",
                "gateway_config",
                canonical_global_audit_namespace(),
                canonical_global_audit_namespace(),
                diff,
            )
            .with_request_context(&audit_request_ctx)
            .with_outcome(audit::outcome::DENIED);
            audit::record_backup_attempt_best_effort(
                state.db.as_ref(),
                &event,
                state.admin_audit_fallback_dir.as_deref(),
            )
            .await;
        }
        drop(req.into_body());
        return Ok(resp);
    }
    let deployment_write_route = matches!(
        (method.clone(), segments_peek.as_slice()),
        (Method::DELETE, ["proxies", _]) | (Method::PUT, ["api-specs", _])
    );
    if deployment_mutations::requested(req.uri().query(), req.headers())
        && matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
        && !deployment_write_route
    {
        if let Some(role) = mutating_route_role(&method, segments_peek.as_slice())
            && let Some(response) = require_admin_role(&auth, role)
        {
            drop(req.into_body());
            return Ok(response);
        }
        drop(req.into_body());
        return Ok(deployment_mutations::refusal(
            "Deployment conditional mode is unsupported on this mutation route",
        ));
    }

    match (method.clone(), segments_peek.as_slice()) {
        (Method::GET, ["backend-egress-policy"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Viewer) {
                return Ok(resp);
            }
            // Like /config/export, a present ns claim always constrains this
            // read, including when optional claim enforcement is disabled.
            if auth.allowed_namespaces.is_present()
                && let Some(resp) = enforce_namespace_claim(&auth, &namespace, &path)
            {
                return Ok(resp);
            }
            drop(req.into_body());
            return Ok(backend_egress_policy::handle_get(&state, &namespace));
        }
        (Method::DELETE, ["proxies", id])
            if deployment_mutations::requested(req.uri().query(), req.headers()) =>
        {
            if let Some(response) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(response);
            }
            if auth.allowed_namespaces.is_present()
                && let Some(response) = enforce_namespace_claim(&auth, &namespace, &path)
            {
                return Ok(response);
            }
            if crate::config::types::validate_resource_id(id).is_err() {
                return Ok(deployment_mutations::refusal(
                    "Invalid deployment target id",
                ));
            }
            let original =
                match deployment_mutations::parse_request(req.uri().query(), req.headers(), true) {
                    Ok(Some(original)) => original,
                    _ => {
                        return Ok(deployment_mutations::refusal(
                            "Invalid deployment mode or precondition",
                        ));
                    }
                };
            drop(req.into_body());
            return Ok(deployment_mutations::remove(&state, &auth, &namespace, id, original).await);
        }
        (Method::POST, ["api-specs"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            // This arm returns before the shared `If-Match` refusal below, so
            // it applies the same fail-closed contract itself: a create never
            // evaluates `If-Match`, so it refuses the header instead of
            // ignoring it (issue #7439).
            if req.headers().contains_key(hyper::header::IF_MATCH) {
                drop(req.into_body());
                return Ok(if_match_unsupported_response());
            }
            return api_specs::handlers::handle_post_api_spec(req, &state, &auth, &namespace).await;
        }
        (Method::PUT, ["api-specs", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            if let Err(e) = crate::config::types::validate_resource_id(id) {
                return Ok(json_response(StatusCode::BAD_REQUEST, &json!({"error": e})));
            }
            let id = id.to_string();
            return api_specs::handlers::handle_put_api_spec(req, &state, &auth, &namespace, &id)
                .await;
        }
        (Method::GET, ["api-specs"]) => {
            return api_specs::handlers::handle_list_api_specs(req, &state, &namespace).await;
        }
        (Method::GET, ["api-specs", "by-proxy", proxy_id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            if let Err(e) = crate::config::types::validate_resource_id(proxy_id) {
                return Ok(json_response(StatusCode::BAD_REQUEST, &json!({"error": e})));
            }
            let proxy_id = proxy_id.to_string();
            return api_specs::handlers::handle_get_api_spec_by_proxy(
                req, &state, &namespace, &proxy_id,
            )
            .await;
        }
        (Method::GET, ["api-specs", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            if let Err(e) = crate::config::types::validate_resource_id(id) {
                return Ok(json_response(StatusCode::BAD_REQUEST, &json!({"error": e})));
            }
            let id = id.to_string();
            return api_specs::handlers::handle_get_api_spec(req, &state, &namespace, &id).await;
        }
        (Method::DELETE, ["api-specs", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            // The cascade delete is unconditional and returns before the shared
            // `If-Match` refusal below. Refuse the header here so a client that
            // sends the spec's `ETag` never believes the delete was conditional
            // (issue #7439).
            if req.headers().contains_key(hyper::header::IF_MATCH) {
                drop(req.into_body());
                return Ok(if_match_unsupported_response());
            }
            if let Err(e) = crate::config::types::validate_resource_id(id) {
                return Ok(json_response(StatusCode::BAD_REQUEST, &json!({"error": e})));
            }
            let id = id.to_string();
            let apply_mode = match parse_live_apply_mode_query(req.uri().query()) {
                Ok(mode) => mode,
                Err(message) => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({"error": message}),
                    ));
                }
            };
            // DELETE should have no body. Drop the receiver so hyper discards
            // any remaining bytes via Drop without buffering them in userspace.
            drop(req.into_body());
            return api_specs::handlers::handle_delete_api_spec(
                &state, &auth, &namespace, &id, apply_mode,
            )
            .await;
        }
        _ => {}
    }

    // Pagination lives in the request line, not the body, so validate it for the
    // GET list routes that consume it BEFORE the shared body read below. Without
    // this, `GET /proxies?limit=abc` carrying an oversized (and entirely unused)
    // body returns `413` and buffers up to the limit instead of the documented
    // malformed-pagination `400`. The route's own role gate is replayed here
    // first so pagination can never preempt the `403` the arm would return; the
    // in-arm gates below remain authoritative and simply re-run idempotently.
    let prevalidated_pagination =
        match paginated_get_list_route_role(&method, segments_peek.as_slice()) {
            Some(required_role) => {
                if let Some(role) = required_role
                    && let Some(resp) = require_admin_role(&auth, role)
                {
                    drop(req.into_body());
                    return Ok(resp);
                }
                match parse_pagination(&uri) {
                    Ok(pagination) => {
                        // Routes whose handler narrows the shared bounds must
                        // apply that ceiling here too, or their documented 400
                        // is still preempted by the body-size 413 below.
                        if let Err(response) =
                            enforce_route_pagination_bounds(segments_peek.as_slice(), &pagination)
                        {
                            drop(req.into_body());
                            return Ok(*response);
                        }
                        Some(pagination)
                    }
                    Err(response) => {
                        drop(req.into_body());
                        return Ok(*response);
                    }
                }
            }
            None => None,
        };

    // Read the body only for routes that actually consume it, and only after
    // the role their arm requires (issue #2404). Unknown paths, wrong methods
    // on known paths, read/delete routes, and callers the route would reject
    // with `403` all fall through with the receiver dropped, so hyper discards
    // any remaining bytes and resets/closes rather than buffering them here.
    //
    // /restore gets a configurable limit (default 100 MiB) for large-scale
    // backups (30K+ proxies / 90K+ plugins can reach ~80 MB); all other
    // endpoints use the standard 1 MiB limit. The size cap is paired with an
    // absolute deadline so a body that never finishes arriving cannot pin the
    // task, its buffer, and the connection or HTTP/2 stream indefinitely.
    let restore_max_mib: usize = if path == "/restore" {
        state.admin_restore_max_body_size_mib
    } else {
        1
    };
    let labels_create_route = method == Method::POST
        && matches!(
            segments_peek.as_slice(),
            ["proxies"]
                | ["consumers"]
                | ["upstreams"]
                | ["plugins", "config"]
                | ["batch"]
                | ["restore"]
        );
    // The header lives in the request line, so it is validated before the
    // shared body read below. The route's own role gate is replayed here first
    // so a malformed header can never preempt the `403` the arm would return
    // (the same rule pagination follows above); the in-arm gates remain
    // authoritative and simply re-run idempotently.
    let provisioner = if labels_create_route {
        if let Some(Some(role)) = body_consuming_route_role(&method, segments_peek.as_slice())
            && let Some(resp) = require_admin_role(&auth, role)
        {
            drop(req.into_body());
            return Ok(resp);
        }
        match provisioning::provisioner(req.headers()) {
            Ok(value) => value,
            Err(error) => {
                drop(req.into_body());
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": error}),
                ));
            }
        }
    } else {
        None
    };

    // `If-Match` makes a full-replacement write conditional. It lives in the
    // request line, so it is parsed before the body read. A client that sends
    // it believes its write is conditional, so a mutating route that does not
    // evaluate it refuses it rather than silently writing unconditionally; the
    // route's role gate is replayed first so the header never preempts a 403.
    let if_match_parsed = preconditions::parse_if_match(req.headers());
    if req.headers().contains_key(hyper::header::IF_MATCH)
        && matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
        && !if_match_route(&method, segments_peek.as_slice())
    {
        if let Some(role) = mutating_route_role(&method, segments_peek.as_slice())
            && let Some(resp) = require_admin_role(&auth, role)
        {
            drop(req.into_body());
            return Ok(resp);
        }
        drop(req.into_body());
        return Ok(if_match_unsupported_response());
    }

    let body_bytes = match body_consuming_route_role(&method, segments_peek.as_slice()) {
        Some(required_role) => {
            if let Some(role) = required_role
                && let Some(resp) = require_admin_role(&auth, role)
            {
                drop(req.into_body());
                return Ok(resp);
            }
            let max_bytes = restore_max_mib * 1024 * 1024;
            // Scaled by this route's size cap, so `/restore`'s 100 MiB body is
            // not held to the same wall clock as a 1 MiB one.
            let deadline = state.admin_request_limits.body_read_timeout_for(max_bytes);
            let collected = collect_body_with_limits(req.into_body(), max_bytes, deadline).await;
            match collected {
                Ok(bytes) => bytes,
                Err(BodyCollectError::TooLarge) => {
                    return Ok(json_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &json!({"error": format!("Request body too large (max {} MiB)", restore_max_mib)}),
                    ));
                }
                Err(BodyCollectError::Timeout) => {
                    // Report the deadline that actually fired, not the
                    // unscaled 1 MiB budget.
                    let seconds = deadline.map(|d| d.as_secs()).unwrap_or_default();
                    warn!(
                        path = %path,
                        timeout_seconds = seconds,
                        "Admin request body was not fully received before the deadline"
                    );
                    return Ok(body_timeout_response(seconds));
                }
                Err(BodyCollectError::Transport(e)) => {
                    warn!(
                        path = %path,
                        error = %e,
                        "Admin request body collection failed"
                    );
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({"error": "Failed to read request body"}),
                    ));
                }
            }
        }
        None => {
            drop(req.into_body());
            Vec::new()
        }
    };

    // Route
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if let Some(required) = tls_route_required_role(&method, segments.as_slice())
        && let Some(resp) = require_admin_role(&auth, required)
    {
        return Ok(resp);
    }

    macro_rules! route_pagination {
        () => {
            match prevalidated_pagination {
                // Validated before the body read for every route in
                // `paginated_get_list_route_role`; reuse it rather than
                // re-parsing so the two paths cannot diverge.
                Some(pagination) => pagination,
                None => match parse_pagination(&uri) {
                    Ok(pagination) => pagination,
                    Err(response) => return Ok(*response),
                },
            }
        };
    }

    // `q` / `ids` / `if_revision` (and `applies_to_proxy` on plugin configs)
    // on the four config-collection list routes. Malformed values are a 400
    // with the shared `{"error": ...}` shape; unknown parameters stay ignored.
    macro_rules! route_list_query {
        ($plugin_config_route:expr) => {
            match crud::list_query::parse_list_query(uri.query(), $plugin_config_route) {
                Ok(query) => query,
                Err(message) => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({"error": message}),
                    ));
                }
            }
        };
    }

    // `?apply=sync|async` on config-database mutations (issue #4139). Strict:
    // an unknown value or duplicate is a 400, because this flag decides
    // whether 2xx still means live.
    macro_rules! route_live_apply_mode {
        () => {
            match parse_live_apply_mode_query(uri.query()) {
                Ok(mode) => mode,
                Err(message) => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({"error": message}),
                    ));
                }
            }
        };
    }

    // Evaluated inside an arm, after its role gate, so a malformed header on a
    // supported route never preempts the 403 the arm would return.
    macro_rules! route_if_match {
        () => {
            match &if_match_parsed {
                Ok(if_match) => if_match.as_ref(),
                Err(message) => {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({"error": message}),
                    ));
                }
            }
        };
    }

    let response = match (method.clone(), segments.as_slice()) {
        // Proxies CRUD
        (Method::GET, ["proxies"]) => {
            let pagination = route_pagination!();
            let query = route_list_query!(false);
            crud::list_query::handle_list_query::<Proxy>(
                &state,
                &pagination,
                auth.role,
                &namespace,
                &query,
            )
            .await
        }
        (Method::GET, ["proxies", id]) => {
            crud::handle_get::<Proxy>(&state, id, auth.role, auth.key_tier, &namespace).await
        }
        (Method::GET, ["proxies", id, "mcp", "tools"]) => {
            let pagination = route_pagination!();
            mcp_tool_catalog::handle_get_mcp_tool_catalog(&state, id, &namespace, &pagination).await
        }
        (Method::POST, ["proxies"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            crud::handle_create::<Proxy>(
                &state,
                &auth,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                provisioner.as_deref(),
            )
            .await
        }
        (Method::PUT, ["proxies", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            crud::handle_update::<Proxy>(
                &state,
                &auth,
                id,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                if_match,
                uri.query(),
            )
            .await
        }
        (Method::DELETE, ["proxies", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            crud::handle_delete::<Proxy>(
                &state,
                &auth,
                id,
                &namespace,
                uri.query(),
                route_live_apply_mode!(),
                if_match,
            )
            .await
        }

        // Consumers CRUD
        (Method::GET, ["consumers"]) => {
            let pagination = route_pagination!();
            let query = route_list_query!(false);
            crud::list_query::handle_list_query::<Consumer>(
                &state,
                &pagination,
                auth.role,
                &namespace,
                &query,
            )
            .await
        }
        (Method::POST, ["consumers"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            crud::handle_create::<Consumer>(
                &state,
                &auth,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                provisioner.as_deref(),
            )
            .await
        }
        (Method::GET, ["consumers", id]) => {
            crud::handle_get::<Consumer>(&state, id, auth.role, auth.key_tier, &namespace).await
        }
        (Method::GET, ["consumers", id, "verification"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            conditional_snapshots::consumer_verification(
                &state,
                &auth,
                id,
                &namespace,
                &audit_request_ctx,
            )
            .await
        }
        (Method::PUT, ["consumers", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            crud::handle_update::<Consumer>(
                &state,
                &auth,
                id,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                if_match,
                uri.query(),
            )
            .await
        }
        (Method::DELETE, ["consumers", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            crud::handle_delete::<Consumer>(
                &state,
                &auth,
                id,
                &namespace,
                uri.query(),
                route_live_apply_mode!(),
                if_match,
            )
            .await
        }

        // Consumer credentials
        (Method::PUT, ["consumers", consumer_id, "credentials", cred_type]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            handle_update_credentials(
                &state,
                &auth,
                consumer_id,
                cred_type,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                if_match,
            )
            .await
        }
        (Method::POST, ["consumers", consumer_id, "credentials", cred_type]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            handle_append_credential(
                &state,
                &auth,
                consumer_id,
                cred_type,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                if_match,
            )
            .await
        }
        (Method::DELETE, ["consumers", consumer_id, "credentials", cred_type, index]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            handle_delete_credential_by_index(
                &state,
                &auth,
                consumer_id,
                cred_type,
                index,
                &namespace,
                route_live_apply_mode!(),
                if_match,
            )
            .await
        }
        (Method::DELETE, ["consumers", consumer_id, "credentials", cred_type]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            handle_delete_credentials(
                &state,
                &auth,
                consumer_id,
                cred_type,
                &namespace,
                route_live_apply_mode!(),
                if_match,
            )
            .await
        }

        // Plugins
        (Method::GET, ["plugins"]) => handle_list_plugin_types().await,
        (Method::GET, ["plugins", "config"]) => {
            let pagination = route_pagination!();
            let proxy_id = match parse_plugin_config_proxy_id(&uri) {
                Ok(proxy_id) => proxy_id,
                Err(response) => return Ok(*response),
            };
            let mut query = route_list_query!(true);
            query.proxy_id = proxy_id;
            match query.applies_to_proxy.clone() {
                Some(target) => {
                    crud::list_query::handle_plugin_configs_applied_to_proxy(
                        &state,
                        &pagination,
                        auth.role,
                        &namespace,
                        &query,
                        &target,
                    )
                    .await
                }
                None => {
                    crud::list_query::handle_list_query::<PluginConfig>(
                        &state,
                        &pagination,
                        auth.role,
                        &namespace,
                        &query,
                    )
                    .await
                }
            }
        }
        (Method::POST, ["plugins", "config"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            crud::handle_create::<PluginConfig>(
                &state,
                &auth,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                provisioner.as_deref(),
            )
            .await
        }
        (Method::GET, ["plugins", "config", id]) => {
            crud::handle_get::<PluginConfig>(&state, id, auth.role, auth.key_tier, &namespace).await
        }
        (Method::PUT, ["plugins", "config", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            crud::handle_update::<PluginConfig>(
                &state,
                &auth,
                id,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                if_match,
                uri.query(),
            )
            .await
        }
        (Method::DELETE, ["plugins", "config", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            crud::handle_delete::<PluginConfig>(
                &state,
                &auth,
                id,
                &namespace,
                uri.query(),
                route_live_apply_mode!(),
                if_match,
            )
            .await
        }

        // Upstreams CRUD
        (Method::GET, ["upstreams"]) => {
            let pagination = route_pagination!();
            let query = route_list_query!(false);
            crud::list_query::handle_list_query::<Upstream>(
                &state,
                &pagination,
                auth.role,
                &namespace,
                &query,
            )
            .await
        }
        (Method::POST, ["upstreams"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            crud::handle_create::<Upstream>(
                &state,
                &auth,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                provisioner.as_deref(),
            )
            .await
        }
        (Method::GET, ["upstreams", id]) => {
            crud::handle_get::<Upstream>(&state, id, auth.role, auth.key_tier, &namespace).await
        }
        (Method::PUT, ["upstreams", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            crud::handle_update::<Upstream>(
                &state,
                &auth,
                id,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                if_match,
                uri.query(),
            )
            .await
        }
        (Method::DELETE, ["upstreams", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            crud::handle_delete::<Upstream>(
                &state,
                &auth,
                id,
                &namespace,
                uri.query(),
                route_live_apply_mode!(),
                if_match,
            )
            .await
        }

        // Gateway trust bundles CRUD (issue #3727).
        //
        // Reads are Operator-gated and writes are Admin-only: a write here
        // changes which peer identities the whole fleet will accept. Every arm
        // is namespace-scoped through `X-Ferrum-Namespace`, and
        // `is_namespace_scoped_route` includes this prefix so
        // `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` enforces the `ns` claim here
        // exactly as it does for proxies and consumers.
        (Method::GET, ["gateway-trust-bundles"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            crud::handle_list::<GatewayTrustBundleRecord>(
                &state,
                &pagination,
                auth.role,
                &namespace,
            )
            .await
        }
        (Method::POST, ["gateway-trust-bundles"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            crud::handle_create::<GatewayTrustBundleRecord>(
                &state,
                &auth,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                provisioner.as_deref(),
            )
            .await
        }
        // Process-wide load/convergence status. Placed BEFORE the `{id}` arm is
        // unnecessary — it is a distinct path prefix, so no id can shadow it.
        (Method::GET, ["gateway-trust", "status"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            handle_gateway_trust_status(&state, &namespace).await
        }
        (Method::GET, ["gateway-trust-bundles", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            crud::handle_get::<GatewayTrustBundleRecord>(
                &state,
                id,
                auth.role,
                auth.key_tier,
                &namespace,
            )
            .await
        }
        (Method::PUT, ["gateway-trust-bundles", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            crud::handle_update::<GatewayTrustBundleRecord>(
                &state,
                &auth,
                id,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                // Trust bundles keep their own body `revision` contract.
                None,
                uri.query(),
            )
            .await
        }
        (Method::DELETE, ["gateway-trust-bundles", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            crud::handle_delete::<GatewayTrustBundleRecord>(
                &state,
                &auth,
                id,
                &namespace,
                uri.query(),
                route_live_apply_mode!(),
                // Trust bundles keep their own body `revision` contract.
                None,
            )
            .await
        }

        // Batch create
        (Method::POST, ["batch"]) => {
            // The pre-body gate in `body_consuming_route_role` already applied
            // this role so an unauthorized caller's body is never buffered.
            // Re-run it here anyway: `handle_batch_create` has no role check of
            // its own, so without this arm the admission table would be the
            // *sole* authority on a bulk-write route, and a future edit to that
            // table would silently open it. Idempotent — matches every other arm.
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            handle_batch_create(
                &state,
                &auth,
                &body_bytes,
                &namespace,
                route_live_apply_mode!(),
                provisioner.as_deref(),
            )
            .await
        }

        // Read-only configuration export (issue #5904). Any authenticated role,
        // including a token verified by FERRUM_ADMIN_JWT_VIEWER_SECRET. It is
        // built from the same projections ordinary viewer reads use, with each
        // withheld value rendered as a keyed fingerprint, plus one per-consumer
        // fingerprint of the credential types viewer reads omit (which does
        // not reveal whether any exist). Namespace-scoped, and a present `ns`
        // claim is always honoured here — even with
        // FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM off — so a namespace-scoped
        // read-only token cannot export another tenant.
        (Method::GET, ["config", "export"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Viewer) {
                return Ok(resp);
            }
            if auth.allowed_namespaces.is_present()
                && let Some(resp) = enforce_namespace_claim(&auth, &namespace, &path)
            {
                return Ok(resp);
            }
            Ok(config_export::handle_config_export(&state, &auth, &namespace).await)
        }

        // Backup & Restore
        (Method::GET, ["deployment-snapshot"]) => {
            if let Some(response) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(response);
            }
            if uri.query().is_some() {
                return Ok(deployment_mutations::refusal(
                    "Deployment snapshot requires an unfiltered read",
                ));
            }
            if auth.allowed_namespaces.is_present()
                && let Some(response) = enforce_namespace_claim(&auth, &namespace, &path)
            {
                return Ok(response);
            }
            Ok(deployment_mutations::snapshot(&state, &auth, &namespace, &audit_request_ctx).await)
        }
        (Method::GET, ["backup"]) => {
            // Backup returns unredacted credentials and consul tokens — Admin only.
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                let resources = backup_resources_query_audit_value(query.as_deref());
                let diff = audit::with_namespace_ceiling_decision(
                    audit::backup_failure_diff(audit::failure_category::FORBIDDEN, resources),
                    &auth,
                    &namespace,
                );
                let event = audit::AuditEvent::new(
                    &auth,
                    "backup",
                    "gateway_config",
                    namespace.as_str(),
                    namespace.as_str(),
                    diff,
                )
                .with_request_context(&audit_request_ctx)
                .with_outcome(audit::outcome::DENIED);
                audit::record_backup_attempt_best_effort(
                    state.db.as_ref(),
                    &event,
                    state.admin_audit_fallback_dir.as_deref(),
                )
                .await;
                return Ok(resp);
            }
            handle_backup(
                &state,
                &auth,
                query.as_deref(),
                &namespace,
                &audit_request_ctx,
            )
            .await
        }
        (Method::POST, ["restore"]) => {
            // As with `/batch`: the pre-body gate already ran, and this replays
            // it because `handle_restore` has no role check of its own. Restore
            // replaces all configuration in the namespace, so it must not be
            // the one route whose authorization lives only in the body
            // admission table.
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            handle_restore(
                &state,
                &auth,
                &body_bytes,
                query.as_deref(),
                &namespace,
                provisioner.as_deref(),
                route_if_match!(),
            )
            .await
        }

        // Audit log
        (Method::GET, ["audit"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            handle_audit_list(&state, &pagination, query.as_deref(), &namespace).await
        }

        // Namespaces (registry CRUD; not selected by X-Ferrum-Namespace)
        (Method::GET, ["namespaces"]) => {
            let pagination = route_pagination!();
            handle_list_namespaces(&state, &auth, &pagination).await
        }
        (Method::GET, ["namespaces", name]) => handle_get_namespace(&state, &auth, name).await,
        (Method::POST, ["namespaces"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            handle_create_namespace(&state, &auth, &body_bytes).await
        }
        (Method::PUT, ["namespaces", name]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            handle_update_namespace(&state, &auth, name, &body_bytes).await
        }
        (Method::DELETE, ["namespaces", name]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            handle_delete_namespace(&state, &auth, name, query.as_deref()).await
        }

        // Metrics
        (Method::GET, ["metrics", "runtime"]) => handle_metrics_runtime(&state).await,
        (Method::GET, ["admin", "metrics"]) => handle_metrics(&state).await,

        // TLS certificate lifecycle helpers.
        (Method::GET, ["admin", "tls", "inventory"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_inventory(&state, &pagination).await
        }
        (Method::GET, ["admin", "tls", "events"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_events(&pagination, query.as_deref()).await
        }
        (Method::GET, ["admin", "tls", "acme", "certificates"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_list_acme_certificates(&pagination).await
        }
        (Method::POST, ["admin", "tls", "acme", "certificates"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_create_acme_certificate(&state, &auth, &body_bytes, if_match)
                .await
        }
        (Method::GET, ["admin", "tls", "acme", "certificates", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            tls_management::handle_get_acme_certificate(&state, auth.key_tier, id).await
        }
        (Method::PUT, ["admin", "tls", "acme", "certificates", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_update_acme_certificate(&state, &auth, id, &body_bytes, if_match)
                .await
        }
        (Method::DELETE, ["admin", "tls", "acme", "certificates", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_delete_acme_certificate(&state, &auth, id, if_match).await
        }
        (Method::GET, ["admin", "tls", "acme", "accounts"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_list_acme_accounts(&pagination).await
        }
        (Method::POST, ["admin", "tls", "acme", "renew", certificate_id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            tls_management::handle_renew_acme_certificate(
                &state,
                &auth,
                certificate_id,
                &body_bytes,
            )
            .await
        }
        (Method::GET, ["admin", "tls", "acme", "orders"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_list_acme_orders(&pagination).await
        }
        (Method::POST, ["admin", "tls", "acme", "orders"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            tls_management::handle_create_acme_order(&state, &auth, &body_bytes).await
        }
        (Method::GET, ["admin", "tls", "acme", "orders", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            tls_management::handle_get_acme_order(id).await
        }
        (Method::POST, ["admin", "tls", "acme", "orders", id, "finalize"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            tls_management::handle_finalize_acme_order(&state, &auth, id, &body_bytes).await
        }
        (Method::DELETE, ["admin", "tls", "acme", "orders", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            tls_management::handle_delete_acme_order(&state, &auth, id).await
        }
        (Method::GET, ["admin", "tls", "certificates"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_list_managed(ManagedTlsMaterialKind::Certificate, &pagination)
                .await
        }
        (Method::POST, ["admin", "tls", "certificates"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_create_certificate(&state, &auth, &body_bytes, if_match).await
        }
        (Method::GET, ["admin", "tls", "certificates", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            tls_management::handle_get_managed(
                &state,
                auth.key_tier,
                ManagedTlsMaterialKind::Certificate,
                id,
            )
            .await
        }
        (Method::PUT, ["admin", "tls", "certificates", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_update_certificate(&state, &auth, id, &body_bytes, if_match)
                .await
        }
        (Method::DELETE, ["admin", "tls", "certificates", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_delete_managed(
                &state,
                &auth,
                ManagedTlsMaterialKind::Certificate,
                id,
                if_match,
            )
            .await
        }
        (Method::GET, ["admin", "tls", "ca-bundles"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_list_managed(ManagedTlsMaterialKind::CaBundle, &pagination).await
        }
        (Method::POST, ["admin", "tls", "ca-bundles"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_create_ca_bundle(&state, &auth, &body_bytes, if_match).await
        }
        (Method::GET, ["admin", "tls", "ca-bundles", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            tls_management::handle_get_managed(
                &state,
                auth.key_tier,
                ManagedTlsMaterialKind::CaBundle,
                id,
            )
            .await
        }
        (Method::PUT, ["admin", "tls", "ca-bundles", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_update_ca_bundle(&state, &auth, id, &body_bytes, if_match).await
        }
        (Method::DELETE, ["admin", "tls", "ca-bundles", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_delete_managed(
                &state,
                &auth,
                ManagedTlsMaterialKind::CaBundle,
                id,
                if_match,
            )
            .await
        }
        (Method::GET, ["admin", "tls", "crls"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_list_managed(ManagedTlsMaterialKind::Crl, &pagination).await
        }
        (Method::POST, ["admin", "tls", "crls"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_create_crl(&state, &auth, &body_bytes, if_match).await
        }
        (Method::GET, ["admin", "tls", "crls", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            tls_management::handle_get_managed(
                &state,
                auth.key_tier,
                ManagedTlsMaterialKind::Crl,
                id,
            )
            .await
        }
        (Method::PUT, ["admin", "tls", "crls", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_update_crl(&state, &auth, id, &body_bytes, if_match).await
        }
        (Method::DELETE, ["admin", "tls", "crls", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_delete_managed(
                &state,
                &auth,
                ManagedTlsMaterialKind::Crl,
                id,
                if_match,
            )
            .await
        }
        (Method::GET, ["admin", "tls", "ocsp-responses"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_list_managed(ManagedTlsMaterialKind::OcspResponse, &pagination)
                .await
        }
        (Method::POST, ["admin", "tls", "ocsp-responses"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_create_ocsp_response(&state, &auth, &body_bytes, if_match).await
        }
        (Method::GET, ["admin", "tls", "ocsp-responses", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            tls_management::handle_get_managed(
                &state,
                auth.key_tier,
                ManagedTlsMaterialKind::OcspResponse,
                id,
            )
            .await
        }
        (Method::PUT, ["admin", "tls", "ocsp-responses", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_update_ocsp_response(&state, &auth, id, &body_bytes, if_match)
                .await
        }
        (Method::DELETE, ["admin", "tls", "ocsp-responses", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_delete_managed(
                &state,
                &auth,
                ManagedTlsMaterialKind::OcspResponse,
                id,
                if_match,
            )
            .await
        }
        (Method::GET, ["admin", "tls", "jwks"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            let pagination = route_pagination!();
            tls_management::handle_list_managed(ManagedTlsMaterialKind::Jwks, &pagination).await
        }
        (Method::POST, ["admin", "tls", "jwks"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_create_jwks(&state, &auth, &body_bytes, if_match).await
        }
        (Method::GET, ["admin", "tls", "jwks", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            tls_management::handle_get_managed(
                &state,
                auth.key_tier,
                ManagedTlsMaterialKind::Jwks,
                id,
            )
            .await
        }
        (Method::PUT, ["admin", "tls", "jwks", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_update_jwks(&state, &auth, id, &body_bytes, if_match).await
        }
        (Method::DELETE, ["admin", "tls", "jwks", id]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Admin) {
                return Ok(resp);
            }
            let if_match = route_if_match!();
            tls_management::handle_delete_managed(
                &state,
                &auth,
                ManagedTlsMaterialKind::Jwks,
                id,
                if_match,
            )
            .await
        }
        (Method::POST, ["admin", "tls", "rotate", surface]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            tls_management::handle_rotate(&state, &auth, surface).await
        }
        (Method::POST, ["admin", "tls", "validate"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            tls_management::handle_validate(&body_bytes).await
        }

        // Mesh service graph
        (Method::GET, ["mesh", "service-graph"]) => handle_mesh_service_graph_get(&state).await,

        // Mesh egress-scope operability
        (Method::GET, ["mesh", "egress-scope"]) => handle_mesh_egress_scope_get(&state).await,
        (Method::POST, ["mesh", "egress-scope", "test"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            handle_mesh_egress_scope_test(&state, &body_bytes).await
        }

        // Mesh trust-bundle federation status (GAP-3C).
        (Method::GET, ["mesh", "federation"]) => handle_mesh_federation_get(&state).await,

        // GAP-3E: xDS RTDS overlay inspection. Read-only operator view of the
        // runtime knobs the CP has shipped via RTDS. 404 outside mesh mode or
        // before the first slice — same shape as `/mesh/egress-scope`.
        (Method::GET, ["mesh", "runtime-overlay"]) => handle_mesh_runtime_overlay_get(&state).await,

        // MESH-T6-C: per-DP config drift introspection. Read-only operator
        // view of the last-applied slice content fingerprint, age, and RTDS
        // overlay summary. 404 outside mesh mode — same shape as the other
        // `/mesh/*` endpoints. Optional `?include_overlay=false` to omit the
        // overlay block.
        (Method::GET, ["mesh", "config-drift"]) => {
            handle_mesh_config_drift_get(&state, query.as_deref()).await
        }

        // Issue #3265: CP-side per-authenticated-DP desired/sent/ack/nack
        // convergence. 404 outside CP mode (no mesh_registry / drift tracker).
        (Method::GET, ["mesh", "slice-drift"]) => handle_mesh_slice_drift_get(&state).await,

        // Issue #2473: operator escape hatch for the config-revision freshness
        // gate. Clears the DP's last-accepted revision so the next slice from
        // ANY authority is eligible again. This is the documented recovery for
        // a config-store sequence rewind inside one authority (restore from
        // backup without bumping `FERRUM_MESH_CONFIG_AUTHORITY_ID`) — the one
        // case the gate never auto-adopts, because it is indistinguishable
        // from the rollback the gate exists to prevent.
        //
        // JWT-authenticated (falls through the admin auth gate above) and
        // Operator-role gated: it does not write configuration, but it lowers
        // a fail-closed guard, so it is audited like any other privileged
        // mutation. It installs nothing itself — the next slice still has to
        // pass subscription binding and update validation.
        (Method::POST, ["mesh", "config-revision", "reset"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            handle_mesh_config_revision_reset(&state, &auth, query.as_deref(), &audit_request_ctx)
                .await
        }

        // F7.2: remote-cluster discovery introspection. Read-only operator
        // view of the DP's multicluster east-west state — clusters it has
        // actually fetched endpoints from (with per-cluster workload/service
        // counts + fetch age) and the remote clusters declared in the accepted
        // slice. 404 outside mesh mode — same shape as the other `/mesh/*`
        // endpoints.
        (Method::GET, ["mesh", "remote-clusters"]) => handle_mesh_remote_clusters_get(&state).await,

        // MESH-T6-D: aggregated recent mesh_authz denies for ad-hoc triage.
        // The recorder is process-singleton and exception-path only — only
        // `mesh_authz` rejects touch it, and they record under a single
        // `std::sync::Mutex`. The endpoint reads the same recorder via a
        // bounded snapshot and groups by `(rule, source, destination, reason)`.
        // 404 outside mesh mode mirrors the other `/mesh/...` endpoints.
        (Method::GET, ["mesh", "policy-denies", "recent"]) => {
            handle_mesh_policy_denies_recent_get(&state, query.as_deref()).await
        }

        // Cluster status (CP/DP connection info)
        (Method::GET, ["cluster"]) => handle_cluster_status(&state).await,

        // Live-apply cursor status (issue #4139). Operator-gated, as the role
        // table in `docs/admin_api.md` lists it, unlike the read-only viewer
        // introspection routes (`/cluster`, `/mesh/config-drift`,
        // `/mesh/slice-drift`, `/mesh/federation`; issue #7216). It discloses
        // only change-log sequence numbers and topology epochs — no resource
        // data — and is how a `?apply=async` bulk client proves its writes are
        // live. Not
        // namespace-scoped: cursors are process-topology values, not
        // tenant-addressed resources (writes to non-served namespaces never
        // mint one).
        (Method::GET, ["config", "apply-status"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            handle_config_apply_status(&state, query.as_deref()).await
        }

        // Backend capability registry introspection + refresh.
        //
        // JWT-authenticated (falls through the admin auth gate above).
        // The registry stores only protocol classifications (h1 / h2_tls
        // / h3 / h2c) per deduplicated backend target identity — no
        // secrets, credentials, or payload data — so it's safe to
        // expose permanently in dev, staging, and production. Operators
        // use `GET /backend-capabilities` for routing-decision debugging
        // (why did this H3-capable backend fall back to reqwest?) and
        // `POST /backend-capabilities/refresh` to force an out-of-band
        // reclassification after a deliberate backend change. The
        // scripted-backend test framework also asserts on these
        // endpoints in its H3 acceptance tests.
        (Method::GET, ["backend-capabilities"]) => handle_backend_capabilities_get(&state).await,
        (Method::POST, ["backend-capabilities", "refresh"]) => {
            if let Some(resp) = require_admin_role(&auth, AdminRole::Operator) {
                return Ok(resp);
            }
            handle_backend_capabilities_refresh(&state).await
        }

        // Node-waypoint enrolled identities (GAP-2M).
        //
        // JWT-authenticated (falls through the admin auth gate above). The
        // resolver is only constructed in mesh-mode `NodeWaypoint` topology;
        // other modes return 404 so unrelated operators don't see a stub
        // empty list and assume node-waypoint is active.
        (Method::GET, ["node-waypoint", "identities"]) => {
            handle_node_waypoint_identities_get(&state).await
        }

        // GAMMA Service-Waypoint resolved binding (GAP-GAMMA-WP).
        //
        // JWT-authenticated. Returns the services bound to this waypoint in
        // the active mesh slice. 404 outside `ServiceWaypoint` topology (the
        // waypoint name and the bound-services projection only exist there).
        (Method::GET, ["service-waypoint", "services"]) => {
            handle_service_waypoint_services_get(&state).await
        }

        _ => Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "Not Found"}),
        )),
    };
    // No `state.db` requirement: `POST /admin/tls/rotate` is served in file,
    // DP and mesh modes too, and `record_operation_audit` finalizes the
    // admitted intent through the spool when there is no database (#7216).
    if state.admin_audit_enabled
        && !audit::current_slot_has_transferred_settlement()
        && let Ok(http_response) = response.as_ref()
        && http_response.status().is_success()
        && tls_mutation_audit_descriptor(&method, segments.as_slice(), None).is_some()
    {
        let response_body = if method == Method::POST
            && matches!(
                segments.as_slice(),
                ["admin", "tls", _] | ["admin", "tls", "acme", _] | ["admin", "tls", "rotate", _]
            ) {
            http_response
                .body()
                .clone()
                .collect()
                .await
                .ok()
                .and_then(|body| serde_json::from_slice::<Value>(&body.to_bytes()).ok())
        } else {
            None
        };
        if let Some((action, resource_type, resource_id)) =
            tls_mutation_audit_descriptor(&method, segments.as_slice(), response_body.as_ref())
        {
            let event = audit::AuditEvent::new(
                &auth,
                action,
                resource_type,
                resource_id,
                audit_namespace_for_request(segments.as_slice(), &namespace),
                json!({"path": path}),
            );
            record_operation_audit(&state, event).await;
        }
    }
    response
}

fn tls_mutation_audit_descriptor(
    method: &Method,
    segments: &[&str],
    response_body: Option<&Value>,
) -> Option<(&'static str, &'static str, String)> {
    if !matches!(segments, ["admin", "tls", ..])
        || (method != Method::POST && method != Method::PUT && method != Method::DELETE)
        || matches!(segments, ["admin", "tls", "validate"])
    {
        return None;
    }
    let action = match segments {
        ["admin", "tls", "acme", "orders", _, "finalize"] if method == Method::POST => "finalize",
        ["admin", "tls", "acme", "renew", _] if method == Method::POST => "renew",
        ["admin", "tls", "rotate", _] if method == Method::POST => "rotate",
        _ if method == Method::POST => "create",
        _ if method == Method::PUT => "update",
        _ if method == Method::DELETE => "delete",
        _ => return None,
    };
    let resource_type = match segments.get(2).copied() {
        Some("certificates") => "tls_certificate",
        Some("ca-bundles") => "tls_ca_bundle",
        Some("crls") => "tls_crl",
        Some("ocsp-responses") => "tls_ocsp_response",
        Some("jwks") => "tls_jwks",
        Some("acme") => "tls_acme",
        Some("rotate") => "tls_rotation",
        _ => "tls_material",
    };
    let resource_id = match segments {
        ["admin", "tls", "acme", "orders", id, "finalize"] => (*id).to_string(),
        ["admin", "tls", "acme", "renew", certificate_id] => (*certificate_id).to_string(),
        // Prefer the normalized surface from the handler's response body so
        // documented aliases (e.g. /rotate/frontend vs the canonical watcher
        // name) audit under the surface that was actually rotated.
        ["admin", "tls", "rotate", surface] => response_body
            .and_then(|body| body.get("surface"))
            .and_then(Value::as_str)
            .unwrap_or(surface)
            .to_string(),
        // Every 4-segment ACME path is a collection (accounts/orders/
        // certificates), so creates take the created resource's id from the
        // response body — this arm must come before the generic
        // `["admin", "tls", _, id]` arm, which would otherwise bind the
        // collection name as the id.
        ["admin", "tls", _] | ["admin", "tls", "acme", _] => response_body
            .and_then(|body| body.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("new")
            .to_string(),
        ["admin", "tls", _, id] | ["admin", "tls", "acme", _, id] => (*id).to_string(),
        _ => segments.last().copied().unwrap_or("new").to_string(),
    };
    Some((action, resource_type, resource_id))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshEgressScopeTestRequest {
    host: String,
    #[serde(default)]
    port: Option<u16>,
}

async fn handle_mesh_egress_scope_get(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let Some(proxy_state) = state.proxy_state.as_ref() else {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "No proxy state available"}),
        ));
    };
    let Some(mesh_runtime) = state.mesh_runtime_state.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh egress scope"}),
        ));
    };
    let egress = mesh_runtime.egress_scope_state();
    let Some(scope) = egress.snapshot() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh egress scope"}),
        ));
    };
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "namespace": proxy_state.env_config.namespace,
            "scope": scope,
            "health": egress.health(),
        }),
    ))
}

async fn handle_mesh_federation_get(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let Some(mesh_runtime) = state.mesh_runtime_state.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh federation"}),
        ));
    };
    let store = mesh_runtime.federation_store();
    if !store.has_first_success() {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No mesh federation bundles cached yet"}),
        ));
    }
    let snapshot = store.snapshot();
    let now = crate::time_compat::UtcTimestamp::now()
        .unix_timestamp()
        .max(0) as u64;
    let mut bundles: Vec<serde_json::Value> = snapshot
        .bundles
        .values()
        .map(|fed| {
            json!({
                "cluster": fed.cluster_name,
                "trust_domain": fed.bundle.trust_domain.as_str(),
                "endpoint": fed.endpoint,
                "fetched_at_unix_seconds": fed.fetched_at_unix_seconds,
                "bundle_age_seconds": now.saturating_sub(fed.fetched_at_unix_seconds),
                "x509_authorities": fed.bundle.x509_authorities.len(),
                "jwt_authorities": fed.bundle.jwt_authorities.len(),
                "refresh_hint_seconds": fed.bundle.refresh_hint_seconds,
            })
        })
        .collect();
    // Deterministic ordering for tooling / human reads — `HashMap` iteration
    // order isn't stable across restarts. Cheap on cold paths.
    bundles.sort_by(|a, b| {
        a.get("trust_domain")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("trust_domain").and_then(|v| v.as_str()).unwrap_or(""))
    });
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "bundles": bundles,
        }),
    ))
}

async fn handle_mesh_service_graph_get(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let Some(mesh_runtime) = state.mesh_runtime_state.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh service graph"}),
        ));
    };
    if !mesh_runtime.has_first_slice() {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh service graph"}),
        ));
    }
    let snapshot = crate::plugins::mesh::service_graph::global_service_graph().snapshot();
    Ok(json_response(StatusCode::OK, &json!(snapshot.as_ref())))
}

async fn handle_mesh_runtime_overlay_get(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let Some(mesh_runtime) = state.mesh_runtime_state.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh runtime overlay"}),
        ));
    };
    // Read the lock-free accepted-slice snapshot once; consumers (fault
    // injection, transformer gates, log level) read the same overlay via
    // `runtime_overlay_consumers::apply_overlay` after proxy config acceptance.
    // Returning 404 before the first accepted slice mirrors `/mesh/egress-scope`
    // so operators can distinguish "not converged yet" from "slice carries an
    // empty overlay".
    let slice = mesh_runtime.applied_snapshot();
    let Some(slice) = slice.as_ref().as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh runtime overlay"}),
        ));
    };
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "namespace": slice.namespace,
            "version": slice.version,
            "runtime_overlay": &slice.runtime_overlay,
        }),
    ))
}

/// `POST /mesh/config-revision/reset` — clear the accepted mesh config
/// revision (issue #2473).
///
/// Returns the cleared revision so the operator can record what the gate was
/// holding. Never logs or returns slice content.
///
/// The revision the gate hands back is already sanitized — the `authority` is
/// control-plane-supplied, so `MeshRevisionGate::reset` strips control
/// characters and truncates before the value can reach this audit log line or
/// the JSON body. Do not swap this for a raw accessor. The audit row is always
/// stored under [`canonical_global_audit_namespace`], not `X-Ferrum-Namespace`.
async fn handle_mesh_config_revision_reset(
    state: &AdminState,
    auth: &AuditActor,
    query: Option<&str>,
    request_ctx: &audit::AuditRequestContext,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let Some(mesh_runtime) = state.mesh_runtime_state.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh runtime state"}),
        ));
    };

    if !parse_restore_confirm(query) {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "Clearing the mesh config-revision freshness gate is a privileged operation. Pass ?confirm=true to proceed."
            }),
        ));
    }

    if let Err(response) = state.admit_audited_operation().await {
        return Ok(response);
    }

    let cleared = mesh_runtime.reset_accepted_revision();
    warn!(
        actor = %auth.sub,
        key_tier = auth.key_tier.as_str(),
        cleared_authority = cleared
            .as_ref()
            .map(|revision| revision.authority.as_str())
            .unwrap_or("<none>"),
        cleared_sequence = cleared.as_ref().map_or(0, |revision| revision.sequence),
        "Mesh config-revision freshness gate reset by operator; the next accepted slice \
         establishes a new ordering baseline"
    );

    let diff = mesh_config_revision_reset_audit_diff(cleared.as_ref());
    let resource_id = cleared
        .as_ref()
        .map(|revision| revision.authority.as_str())
        .unwrap_or("none")
        .to_string();
    let event = audit::AuditEvent::new(
        auth,
        "reset",
        "mesh_config_revision",
        resource_id,
        canonical_global_audit_namespace(),
        diff,
    )
    .with_request_context(request_ctx)
    .with_outcome(audit::outcome::SUCCESS);
    record_operation_audit(state, event).await;

    Ok(json_response(
        StatusCode::OK,
        &json!({
            "status": "reset",
            "cleared_revision": cleared,
        }),
    ))
}

fn mesh_config_revision_reset_audit_diff(
    cleared: Option<&crate::modes::mesh::revision::MeshConfigRevision>,
) -> Value {
    match cleared {
        Some(revision) => json!({
            "cleared_authority": revision.authority.as_str(),
            "cleared_sequence": revision.sequence,
        }),
        None => json!({ "cleared_revision": null }),
    }
}

async fn record_operation_audit(state: &AdminState, event: audit::AuditEvent) {
    let result = if let Some(db) = state.db.as_ref() {
        audit::record(state.admin_audit_enabled, db.clone(), event).await
    } else {
        audit::record_without_database(state.admin_audit_enabled, event).await
    };
    if let Err(error) = result {
        log_audit_enqueue_failure(&error);
    }
}

/// MESH-T6-C: per-DP config drift introspection.
///
/// Returns a structured "where is this DP relative to the CP's last push?"
/// view. Sees only what this DP has accepted into the proxy runtime — cross-DP comparison is
/// done by operator tooling that walks `/mesh/config-drift` on every
/// member of a deployment and diffs the fingerprints.
///
/// Returns 404 outside mesh mode (no `mesh_runtime_state` wired in).
/// Returns 200 with `last_received_at: null` and zeroed `resources` when
/// mesh runtime is wired but no slice has been accepted yet — operators
/// rely on the difference between "404 (wrong mode)" and "200 with
/// `last_received_at: null` (mesh mode, not converged yet)".
async fn handle_mesh_config_drift_get(
    state: &AdminState,
    query: Option<&str>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let Some(mesh_runtime) = state.mesh_runtime_state.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh runtime state"}),
        ));
    };

    let include_overlay = mesh_config_drift::parse_include_overlay(query);

    // `source_protocol` / `source_cp_url` come from the DP's own env config
    // so the response is populated even before the first slice arrives. The
    // proxy state is the only place we have `EnvConfig` available — mesh
    // mode always sets `proxy_state: Some(...)`, but treat `None` as
    // "fields blank" rather than 503 because the slice/overlay halves of
    // the response are still useful for debugging unwired test states.
    let (source_protocol, source_cp_url) = state
        .proxy_state
        .as_ref()
        .map(|ps| {
            let proto = ps.env_config.mesh_config_protocol.as_str();
            let cp_url = ps
                .env_config
                .dp_cp_grpc_urls
                .first()
                .cloned()
                .unwrap_or_default();
            (proto.to_string(), cp_url)
        })
        .unwrap_or_default();

    // Lock-free read of the last proxy-accepted slice and timestamp; received
    // but rejected updates must not appear as the DP's applied fingerprint.
    let slice_snapshot = mesh_runtime.applied_snapshot();
    let last_install_at = mesh_runtime.last_applied_at();

    let resp =
        match mesh_config_drift::try_build_response(mesh_config_drift::MeshConfigDriftInputs {
            slice: slice_snapshot.as_ref().as_ref(),
            last_install_at,
            now: UtcTimestamp::now(),
            source_protocol: &source_protocol,
            source_cp_url: &source_cp_url,
            include_overlay,
            // xDS-mode only; native mode leaves this `None` and the block is omitted.
            convergence: mesh_runtime.xds_convergence(),
            // Issue #2473: accepted config revision + stale-fallback quarantine.
            revision: mesh_runtime.revision_diagnostics(),
        }) {
            Ok(resp) => resp,
            Err(err) => {
                error!(error = %err, "failed to fingerprint mesh config-drift response");
                return Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({"error": "Failed to serialize mesh config-drift response"}),
                ));
            }
        };

    // `MeshConfigDriftResponse` is fully serde-derived; treat a serialize
    // error as a 500 rather than crashing — the admin path has the same
    // "never `.unwrap()` on the request side" rule as the proxy hot path.
    match serde_json::to_value(&resp) {
        Ok(value) => Ok(json_response(StatusCode::OK, &value)),
        Err(err) => {
            error!(error = %err, "failed to serialize mesh config-drift response");
            Ok(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "Failed to serialize mesh config-drift response"}),
            ))
        }
    }
}

/// Issue #3265: CP-side per-authenticated-DP mesh slice convergence.
///
/// Returns desired / sent / acknowledged / rejected version metadata for every
/// tracked local MeshSubscribe identity. Reads an immutable ArcSwap snapshot —
/// no live-map walk on the request path.
///
/// Returns 404 outside CP mode (no mesh registry / drift tracker). Returns 200
/// with an empty `data_planes` list when CP mode is active but no mesh DP has
/// subscribed yet.
async fn handle_mesh_slice_drift_get(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if state.mode != "cp" {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "Mesh slice-drift is only available in control-plane mode"}),
        ));
    }
    let Some(registry) = state.mesh_registry.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No mesh node registry wired"}),
        ));
    };
    let Some(drift) = registry.drift() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No mesh slice-drift tracker wired"}),
        ));
    };

    let snapshot = drift.snapshot();
    let resp = mesh_slice_drift::build_response(snapshot.as_ref());
    match serde_json::to_value(&resp) {
        Ok(value) => Ok(json_response(StatusCode::OK, &value)),
        Err(err) => {
            error!(error = %err, "failed to serialize mesh slice-drift response");
            Ok(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "Failed to serialize mesh slice-drift response"}),
            ))
        }
    }
}

/// `GET /mesh/remote-clusters` (F7.2): the DP's view of multicluster east-west
/// discovery. JWT-authenticated (falls through the admin auth gate); `404`
/// outside mesh mode like the other `/mesh/*` introspection endpoints. The
/// payload surfaces remote-cluster provenance + per-cluster endpoint counts —
/// never raw workload addresses, SPIFFE IDs, or control-plane URLs.
async fn handle_mesh_remote_clusters_get(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let Some(mesh_runtime) = state.mesh_runtime_state.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh runtime state"}),
        ));
    };

    // Lock-free read of the live discovered-remote-cluster snapshot.
    let snapshot = mesh_runtime.remote_endpoint_store().snapshot();

    // The configured remote clusters come from the proxy-accepted slice — a
    // received-but-rejected slice must not appear as the DP's effective
    // multicluster config, matching `/mesh/config-drift`'s accepted-slice read.
    let applied_slice = mesh_runtime.applied_snapshot();
    let multi_cluster = applied_slice
        .as_ref()
        .as_ref()
        .and_then(|slice| slice.multi_cluster.as_ref());
    let trust_bundles = applied_slice
        .as_ref()
        .as_ref()
        .and_then(|slice| slice.trust_bundles.as_ref());
    let federation = mesh_runtime.federation_store().snapshot();

    // Discovery is enabled only when the poll interval is positive. Read from
    // the DP's own env config so the flag is populated even before the first
    // slice / poll. `proxy_state` is always `Some(...)` in mesh mode, but treat
    // `None` as "disabled" rather than 503 — the discovered/configured views
    // are still meaningful for debugging unwired test states.
    let discovery_enabled = state
        .proxy_state
        .as_ref()
        .is_some_and(|ps| ps.env_config.mesh_remote_discovery_poll_interval_seconds > 0);
    let federation_poll_enabled = state
        .proxy_state
        .as_ref()
        .is_some_and(|ps| ps.env_config.mesh_federation_poll_interval_seconds > 0);
    let federation_fail_open = state
        .proxy_state
        .as_ref()
        .is_some_and(|ps| ps.env_config.mesh_federation_fail_open);
    let inbound_spiffe_verifier_configured = state.proxy_state.as_ref().is_some_and(|ps| {
        ps.mesh_inbound_spiffe_verifier_active
            .load(Ordering::Acquire)
    });

    let resp =
        mesh_remote_clusters::build_response(mesh_remote_clusters::MeshRemoteClustersInputs {
            snapshot: snapshot.as_ref(),
            multi_cluster,
            federation: &federation,
            trust_bundles,
            discovery_enabled,
            federation_poll_enabled,
            federation_fail_open,
            inbound_spiffe_verifier_configured,
            // `timestamp()` is non-negative for any realistic wall clock; clamp the
            // theoretical pre-epoch case to 0 rather than casting a negative i64.
            now_unix_seconds: crate::time_compat::UtcTimestamp::now()
                .unix_timestamp()
                .max(0) as u64,
        });

    // `MeshRemoteClustersResponse` is fully serde-derived; treat a serialize
    // error as a 500 rather than `.unwrap()`-ing on the admin path.
    match serde_json::to_value(&resp) {
        Ok(value) => Ok(json_response(StatusCode::OK, &value)),
        Err(err) => {
            error!(error = %err, "failed to serialize mesh remote-clusters response");
            Ok(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "Failed to serialize mesh remote-clusters response"}),
            ))
        }
    }
}

/// Maximum `window` query value accepted by `/mesh/policy-denies/recent`.
/// One hour bounds the snapshot the handler walks; longer windows should
/// scrape the Prometheus deny counters instead.
const MESH_POLICY_DENIES_MAX_WINDOW: Duration = Duration::from_secs(60 * 60);

/// Default `window` when the query param is absent.
const MESH_POLICY_DENIES_DEFAULT_WINDOW: Duration = Duration::from_secs(5 * 60);

/// Maximum `limit` query value accepted by `/mesh/policy-denies/recent`. The
/// recorder's ring already caps total cardinality, but a per-call cap keeps
/// pathological clients from forcing a 10,000-entry grouped response into
/// every poll.
const MESH_POLICY_DENIES_MAX_LIMIT: usize = 1000;

/// Default `limit` when the query param is absent.
const MESH_POLICY_DENIES_DEFAULT_LIMIT: usize = 50;

async fn handle_mesh_policy_denies_recent_get(
    state: &AdminState,
    query: Option<&str>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    // 404 outside mesh mode so non-mesh deployments don't expose a stub
    // empty list and confuse operators about whether mesh_authz is active.
    if state.mesh_runtime_state.is_none() {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh policy-deny recorder"}),
        ));
    }
    let (window, limit) = match parse_mesh_policy_denies_query(query) {
        Ok(parsed) => parsed,
        Err(message) => {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": message}),
            ));
        }
    };
    let recorder = crate::modes::mesh::policy_deny_log::global();
    // Should be unreachable — `parse_mesh_policy_denies_query` clamps to
    // MESH_POLICY_DENIES_MAX_WINDOW, far inside the representable range — but
    // treat overflow defensively rather than panic in production.
    let cutoff = match ::time::SignedDuration::try_from(window)
        .map_err(|e| e.to_string())
        .and_then(|window| {
            UtcTimestamp::now()
                .checked_sub(window)
                .ok_or_else(|| "out of range".to_string())
        }) {
        Ok(cutoff) => cutoff,
        Err(e) => {
            return Ok(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": format!("window overflow: {e}")}),
            ));
        }
    };
    let aggregate = recorder.aggregate_recent(cutoff, limit);
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "window_seconds": window.as_secs(),
            "limit": limit,
            "total_denies": aggregate.total_denies,
            "grouped": aggregate.grouped,
        }),
    ))
}

/// Parse `?window=<dur>&limit=<n>` from the admin query string.
///
/// `window` accepts the compact duration suffixes `s`/`m`/`h` (e.g. `30s`,
/// `5m`, `1h`) as well as bare integer seconds. `limit` is a base-10
/// integer. Both fall back to their `MESH_POLICY_DENIES_DEFAULT_*` constants
/// when absent. Anything else returns `Err(...)` for a 4xx.
fn parse_mesh_policy_denies_query(query: Option<&str>) -> Result<(Duration, usize), String> {
    let mut window = MESH_POLICY_DENIES_DEFAULT_WINDOW;
    let mut limit = MESH_POLICY_DENIES_DEFAULT_LIMIT;
    let Some(raw) = query else {
        return Ok((window, limit));
    };
    for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        match key.as_ref() {
            "window" => {
                window = parse_short_duration(value.as_ref())
                    .map_err(|e| format!("invalid window: {e}"))?;
                if window > MESH_POLICY_DENIES_MAX_WINDOW {
                    return Err(format!(
                        "window exceeds maximum of {} seconds",
                        MESH_POLICY_DENIES_MAX_WINDOW.as_secs()
                    ));
                }
                if window.is_zero() {
                    return Err("window must be > 0".to_string());
                }
            }
            "limit" => {
                let parsed: usize = value
                    .parse()
                    .map_err(|_| "limit must be a non-negative integer".to_string())?;
                if parsed > MESH_POLICY_DENIES_MAX_LIMIT {
                    return Err(format!(
                        "limit exceeds maximum of {MESH_POLICY_DENIES_MAX_LIMIT}"
                    ));
                }
                limit = parsed;
            }
            // Silently ignore unknown query params so future extensions
            // (e.g., `?rule=`) don't 4xx older deployments mid-rollout.
            _ => {}
        }
    }
    Ok((window, limit))
}

/// Parse a short duration string like `30s`, `5m`, `1h`, or a bare integer
/// number of seconds. Rejects empty input, mixed units, fractional values,
/// and overflow.
fn parse_short_duration(raw: &str) -> Result<Duration, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty value".to_string());
    }
    let (number_part, unit_seconds): (&str, u64) = match trimmed.as_bytes().last() {
        Some(b'h') => (&trimmed[..trimmed.len() - 1], 3600),
        Some(b'm') => (&trimmed[..trimmed.len() - 1], 60),
        Some(b's') => (&trimmed[..trimmed.len() - 1], 1),
        Some(b'0'..=b'9') => (trimmed, 1),
        _ => return Err(format!("unrecognised suffix in '{trimmed}'")),
    };
    if number_part.is_empty() {
        return Err(format!("missing number in '{trimmed}'"));
    }
    let value: u64 = number_part
        .parse()
        .map_err(|_| format!("not a non-negative integer: '{number_part}'"))?;
    let total = value
        .checked_mul(unit_seconds)
        .ok_or_else(|| format!("duration overflow for '{trimmed}'"))?;
    Ok(Duration::from_secs(total))
}

async fn handle_mesh_egress_scope_test(
    state: &AdminState,
    body_bytes: &[u8],
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if state.proxy_state.as_ref().is_none() {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "No proxy state available"}),
        ));
    }
    let Some(mesh_runtime) = state.mesh_runtime_state.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh egress scope"}),
        ));
    };
    let egress = mesh_runtime.egress_scope_state();
    let Some(scope) = egress.snapshot() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "No active mesh egress scope"}),
        ));
    };
    let candidate: MeshEgressScopeTestRequest =
        match crate::util::json_object::from_json_object_slice(body_bytes) {
            Ok(candidate) => candidate,
            Err(e) => {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": format!("Invalid JSON body: {e}")}),
                ));
            }
        };
    let host = candidate.host.trim();
    if host.is_empty() {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": "host is required"}),
        ));
    }

    let (host, parsed_port) = crate::plugins::mesh::outbound_registry::split_host_header(host);
    let port = candidate.port.or(parsed_port);
    if port.is_some_and(|port| port == 0) {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": "port must be between 1 and 65535"}),
        ));
    }
    // Memoized — rebuilt only after proxy config accepts a slice. Repeated
    // admin calls reuse the same `Arc<OutboundRegistry>` so we don't re-parse /
    // re-normalise the full registry on every request.
    let registry = match egress.test_registry() {
        Some(registry) => registry,
        None => {
            tracing::error!("mesh egress-scope test registry unavailable");
            return Ok(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "Failed to build mesh egress-scope registry"}),
            ));
        }
    };
    let allowed = registry.contains(host, port);
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "allowed": allowed,
            "decision": if allowed { "admit" } else { "deny" },
            "host": host,
            "port": port,
            "dry_run": scope.dry_run,
        }),
    ))
}

// ---- Consumer CRUD ----

fn require_db(state: &AdminState) -> Result<&Arc<dyn DatabaseBackend>, Box<Response<Full<Bytes>>>> {
    state.db.as_ref().ok_or_else(|| {
        Box::new(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "No database"}),
        ))
    })
}

fn consumer_not_found_response() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::NOT_FOUND,
        &json!({"error": "Consumer not found"}),
    )
}

fn invalid_credential_type_response(cred_type: &str) -> Response<Full<Bytes>> {
    json_response(
        StatusCode::BAD_REQUEST,
        &json!({"error": format!(
            "Unknown credential type '{}'. Allowed types: {:?}",
            cred_type, ALLOWED_CREDENTIAL_TYPES
        )}),
    )
}

fn invalid_credential_fields_response(field_errors: &[String]) -> Response<Full<Bytes>> {
    json_response(
        StatusCode::BAD_REQUEST,
        &json!({"error": format!(
            "Invalid credential fields: {}",
            field_errors.join("; ")
        )}),
    )
}

fn parse_json_value(body: &[u8]) -> Result<Value, Box<Response<Full<Bytes>>>> {
    serde_json::from_slice(body).map_err(|e| {
        Box::new(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": format!("Invalid body: {}", e)}),
        ))
    })
}

fn validate_path_resource_id(id: &str) -> Result<(), Box<Response<Full<Bytes>>>> {
    crate::config::types::validate_resource_id(id).map_err(|error| {
        Box::new(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": error}),
        ))
    })
}

fn extend_prefixed_errors(
    validation_errors: &mut Vec<String>,
    kind: &str,
    id: &str,
    errors: Vec<String>,
) {
    validation_errors.extend(
        errors
            .into_iter()
            .map(|error| format!("{} '{}': {}", kind, id, error)),
    );
}

fn prepare_batch_items<R: crud::AdminResource>(
    items: &mut [R],
    kind: &str,
    namespace: &str,
    now: UtcTimestamp,
    validation_ctx: &crud::ValidationCtx<'_>,
    validation_errors: &mut Vec<String>,
) -> Result<(), String> {
    for item in items {
        match crud::prepare_batch_resource(item, namespace, now, validation_ctx) {
            Ok(()) => {}
            Err(crud::BatchPreparationError::Validation(errors)) => {
                extend_prefixed_errors(validation_errors, kind, item.id(), errors);
            }
            Err(crud::BatchPreparationError::Internal(error)) => {
                return Err(format!("{} '{}': {}", kind, item.id(), error));
            }
        }
    }
    Ok(())
}

async fn load_consumer_in_namespace(
    db: &dyn DatabaseBackend,
    consumer_id: &str,
    namespace: &str,
) -> Result<Consumer, Box<Response<Full<Bytes>>>> {
    match db.get_consumer(namespace, consumer_id).await {
        Ok(Some(consumer)) => Ok(consumer),
        Ok(None) => Err(Box::new(consumer_not_found_response())),
        Err(e) => Err(Box::new(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &db_error_response(&e),
        ))),
    }
}

// Namespace admission failures return a full HTTP response; boxing would
// diverge from the established admin handler error contract.
#[allow(clippy::result_large_err)]
async fn acquire_credential_namespace_admission(
    db: Arc<dyn DatabaseBackend>,
    namespace: &str,
) -> Result<crud::NamespaceConfigAdmissionGuard, Response<Full<Bytes>>> {
    crud::lock_namespace_config_admission(db, namespace)
        .await
        .map_err(|_error| {
            warn_persistence_failure_redacted("credential_namespace_admission_acquire");
            mtls_dns_admission_unavailable_response()
        })
}

pub(crate) fn basic_auth_credential_error_status(
    error: &crate::config::types::BasicAuthCredentialPreparationError,
) -> StatusCode {
    match error {
        crate::config::types::BasicAuthCredentialPreparationError::InvalidCredential(_) => {
            StatusCode::BAD_REQUEST
        }
        crate::config::types::BasicAuthCredentialPreparationError::ServerConfiguration(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

pub(crate) fn hash_credential_if_needed(
    cred_type: &str,
    cred_value: &mut Value,
) -> Result<(), Box<Response<Full<Bytes>>>> {
    if cred_type == "basicauth"
        && let Err(e) = crud::hash_basic_auth_credentials(cred_value)
    {
        let status = basic_auth_credential_error_status(&e);
        return Err(Box::new(json_response(
            status,
            &json!({"error": e.to_string()}),
        )));
    }
    Ok(())
}

async fn ensure_credential_unique(
    db: &dyn DatabaseBackend,
    namespace: &str,
    consumer_id: &str,
    cred_type: &str,
    cred_value: &Value,
) -> Result<(), Box<Response<Full<Bytes>>>> {
    match crud::check_credential_value_uniqueness(
        db,
        namespace,
        cred_type,
        cred_value,
        Some(consumer_id),
    )
    .await
    {
        Ok(Some(message)) => Err(Box::new(json_response(
            StatusCode::CONFLICT,
            &json!({"error": message}),
        ))),
        Ok(None) => Ok(()),
        Err(e) => Err(Box::new(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &db_error_response(&e),
        ))),
    }
}

/// Run the requested consumer credential uniqueness checks against one
/// candidate snapshot and answer the first failing kind (mTLS, then HMAC,
/// then JWT) with `409`, or `503` when the snapshot cannot be loaded.
async fn ensure_consumer_credential_candidate(
    db: &dyn DatabaseBackend,
    namespace: &str,
    consumer: &Consumer,
    checks: crud::ConsumerCredentialChecks,
) -> Result<(), Box<Response<Full<Bytes>>>> {
    match crud::consumer_credential_candidate_errors(db, namespace, consumer, checks).await {
        Ok(found) => {
            for errors in [found.mtls, found.hmac, found.jwt] {
                if !errors.is_empty() {
                    return Err(Box::new(json_response(
                        StatusCode::CONFLICT,
                        &json!({"error": errors.join("; ")}),
                    )));
                }
            }
            Ok(())
        }
        Err(error) => Err(Box::new(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &db_error_response(&error),
        ))),
    }
}

async fn ensure_mtls_consumer_candidate(
    db: &dyn DatabaseBackend,
    namespace: &str,
    consumer: &Consumer,
) -> Result<(), Box<Response<Full<Bytes>>>> {
    ensure_consumer_credential_candidate(
        db,
        namespace,
        consumer,
        crud::ConsumerCredentialChecks {
            mtls: true,
            ..Default::default()
        },
    )
    .await
}

async fn persist_consumer_update(
    db: Arc<dyn DatabaseBackend>,
    mut consumer: Consumer,
    previous: &Consumer,
    success_status: StatusCode,
    mode: &BatchConfigWriteMode,
    admission: &MtlsDnsAdmissionOperation,
    namespace_admission: crud::NamespaceConfigAdmissionGuard,
) -> Response<Full<Bytes>> {
    // Every credential endpoint rewrites the complete Consumer and rebuilds
    // its credential index entries. Revalidate retained HMAC credentials even
    // when the requested mutation targets another credential type, so stale or
    // out-of-band duplicates fail before the datastore uniqueness backstop.
    // Same for retained `jwt` secrets: a secret shared with another Consumer
    // in the namespace lets either sign as the other. Both checks share one
    // candidate snapshot.
    let retained_checks = crud::ConsumerCredentialChecks {
        mtls: false,
        hmac: !consumer.credential_entries("hmac_auth").is_empty(),
        jwt: !consumer.credential_entries("jwt").is_empty(),
    };
    if let Err(response) = ensure_consumer_credential_candidate(
        db.as_ref(),
        &consumer.namespace,
        &consumer,
        retained_checks,
    )
    .await
    {
        return *response;
    }
    consumer.updated_at = UtcTimestamp::now();
    if let Err(_error) = namespace_admission.ensure_held() {
        warn_persistence_failure_redacted("credential_namespace_admission_before_persist");
        return mtls_dns_admission_unavailable_response();
    }
    let persistence = match namespace_admission
        .run_to_completion_while_held(admission.run_mutation(db.update_consumer(&consumer, mode)))
        .await
    {
        Ok(crud::NamespaceConfigAdmissionCompletion::Held(result)) => result,
        Ok(crud::NamespaceConfigAdmissionCompletion::Lost { result, error: _ }) => match result {
            Ok(true) => {
                let lost_generation = namespace_admission.generation();
                if let Err(_release_error) = admission.release_guard().await {
                    error_persistence_failure_redacted(
                        "credential_mtls_guard_release_before_recovery",
                    );
                    return mtls_dns_admission_unavailable_response();
                }
                drop(namespace_admission);
                match recover_late_credential_update(
                    db,
                    &consumer.namespace,
                    lost_generation,
                    &consumer,
                    previous,
                )
                .await
                {
                    Ok(true) => Ok(true),
                    Ok(false) => {
                        warn_persistence_failure_redacted(
                            "credential_namespace_admission_lost_compensated",
                        );
                        return mtls_dns_admission_unavailable_response();
                    }
                    Err(_recovery_error) => {
                        error_persistence_failure_redacted(
                            "credential_namespace_admission_recovery",
                        );
                        return mtls_dns_admission_unavailable_response();
                    }
                }
            }
            other => other,
        },
        Err(_error) => {
            warn_persistence_failure_redacted("credential_namespace_admission_before_persist");
            return mtls_dns_admission_unavailable_response();
        }
    };
    match persistence {
        // The consumer vanished between the namespace-scoped load and the
        // write (concurrent delete) — not-found, not a phantom success.
        Ok(false) => consumer_not_found_response(),
        Ok(true) if success_status == StatusCode::NO_CONTENT => {
            empty_response(StatusCode::NO_CONTENT)
        }
        Ok(true) => {
            let body = crud::consumer_response_body(&consumer);
            json_response(success_status, &body)
        }
        Err(e) => crud::consumer_persist_error_response(&e),
    }
}

async fn recover_late_credential_update(
    db: Arc<dyn DatabaseBackend>,
    namespace: &str,
    lost_generation: u64,
    written: &Consumer,
    previous: &Consumer,
) -> Result<bool, anyhow::Error> {
    let recovery_guard = crud::lock_namespace_config_admission(db.clone(), namespace).await?;
    if recovery_guard.immediately_succeeds_generation(lost_generation) {
        return Ok(true);
    }

    let mut recovery_admission =
        MtlsDnsAdmissionGuardLifecycle::acquire(db.clone(), namespace).await?;
    let recovery_mode = BatchConfigWriteMode::GuardedAdmission {
        guard_owner: recovery_admission.guard_owner().to_string(),
    };
    let recovery_operation = recovery_admission.operation();
    let compensation = recovery_operation.run_mutation(async {
        if db
            .get_consumer(namespace, &written.id)
            .await?
            .is_some_and(|current| current.updated_at == written.updated_at)
            && !db.update_consumer(previous, &recovery_mode).await?
        {
            anyhow::bail!("late credential update compensation found no matching consumer");
        }
        Ok(())
    });
    let completion = recovery_guard
        .run_to_completion_while_held(compensation)
        .await;
    let release_result = recovery_admission.release().await;
    match completion? {
        crud::NamespaceConfigAdmissionCompletion::Held(result) => result?,
        crud::NamespaceConfigAdmissionCompletion::Lost { result, error } => {
            result?;
            return Err(error);
        }
    }
    release_result?;
    Ok(false)
}

const MTLS_DNS_ADMISSION_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// `rollback_errors` entry reported when a failed compensating rollback
/// retains the restore's namespace admission guard for operator recovery.
const RESTORE_ADMISSION_GUARD_RETAINED_MESSAGE: &str =
    "namespace admission guard retained; manual recovery required";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum MtlsDnsAdmissionMutationState {
    NotStarted = 0,
    InFlightOrUncertain = 1,
    Settled = 2,
}

impl MtlsDnsAdmissionMutationState {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::NotStarted,
            1 => Self::InFlightOrUncertain,
            2 => Self::Settled,
            _ => Self::InFlightOrUncertain,
        }
    }

    fn release_on_drop(self) -> bool {
        matches!(self, Self::NotStarted | Self::Settled)
    }
}

/// Phase of a multi-phase restore (clear → import → compensating rollback)
/// held under one mTLS DNS admission guard.
///
/// This is deliberately separate from [`MtlsDnsAdmissionMutationState`]: that
/// state answers "has a single dispatched mutation returned?", and every
/// nested `run_mutation` (the import, the rollback) settles it. The restore
/// phase answers "is the namespace in a half-restored state?", which no
/// single mutation's completion can resolve on its own (issue #7032).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum MtlsDnsRestorePhase {
    /// No multi-phase restore is in progress; Drop follows the single-mutation
    /// state alone.
    Idle = 0,
    /// The namespace clear committed (or its atomic outcome is ambiguous) and
    /// no import or rollback has reached a definitive result yet.
    Cleared = 1,
    /// The import completed without errors.
    ImportedOk = 2,
    /// The import returned errors; the namespace is cleared and partially
    /// imported until a compensating rollback completes.
    ImportedWithErrors = 3,
    /// A compensating rollback completed and the prior config was replayed.
    RolledBack = 4,
    /// A compensating rollback ran but failed: the namespace may be cleared,
    /// partially imported, or partially replayed. The fence stays retained
    /// for operator recovery.
    RollbackIncomplete = 5,
}

impl MtlsDnsRestorePhase {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Idle,
            1 => Self::Cleared,
            2 => Self::ImportedOk,
            3 => Self::ImportedWithErrors,
            4 => Self::RolledBack,
            5 => Self::RollbackIncomplete,
            // Unknown values fail closed: treat them as an incomplete restore.
            _ => Self::Cleared,
        }
    }

    fn release_on_drop(self) -> bool {
        matches!(self, Self::Idle | Self::ImportedOk | Self::RolledBack)
    }
}

/// Shared hold state for one mTLS DNS admission guard, cloned into every
/// [`MtlsDnsAdmissionOperation`]. Drop releases the durable fence only when
/// both the single-mutation state and the restore phase allow it.
#[derive(Debug)]
pub(crate) struct MtlsDnsAdmissionHoldState {
    mutation_state: AtomicU8,
    restore_phase: AtomicU8,
}

impl MtlsDnsAdmissionHoldState {
    pub(crate) fn new() -> Self {
        Self {
            mutation_state: AtomicU8::new(MtlsDnsAdmissionMutationState::NotStarted as u8),
            restore_phase: AtomicU8::new(MtlsDnsRestorePhase::Idle as u8),
        }
    }

    fn restore_phase(&self) -> MtlsDnsRestorePhase {
        MtlsDnsRestorePhase::from_u8(self.restore_phase.load(Ordering::Acquire))
    }

    fn set_restore_phase(&self, phase: MtlsDnsRestorePhase) {
        self.restore_phase.store(phase as u8, Ordering::Release);
    }

    pub(crate) fn release_on_drop(&self) -> bool {
        MtlsDnsAdmissionMutationState::from_u8(self.mutation_state.load(Ordering::Acquire))
            .release_on_drop()
            && self.restore_phase().release_on_drop()
    }

    /// Track one dispatched mutation. On exit the prior state is restored
    /// when it was already uncertain (a nested mutation must not settle an
    /// outer uncertain one); otherwise the mutation is recorded as settled,
    /// which preserves single-mutation behaviour.
    pub(crate) async fn run_mutation<T, F>(&self, mutation: F) -> T
    where
        F: std::future::Future<Output = T>,
    {
        let prior = MtlsDnsAdmissionMutationState::from_u8(self.mutation_state.swap(
            MtlsDnsAdmissionMutationState::InFlightOrUncertain as u8,
            Ordering::AcqRel,
        ));
        let result = mutation.await;
        let exit = match prior {
            MtlsDnsAdmissionMutationState::InFlightOrUncertain => prior,
            MtlsDnsAdmissionMutationState::NotStarted | MtlsDnsAdmissionMutationState::Settled => {
                MtlsDnsAdmissionMutationState::Settled
            }
        };
        self.mutation_state.store(exit as u8, Ordering::Release);
        result
    }

    /// Run the restore's namespace clear. A successful clear enters
    /// [`MtlsDnsRestorePhase::Cleared`] before the future returns, so request
    /// cancellation at any later await point retains the fence.
    pub(crate) async fn run_restore_clear<T, E, F>(&self, clear: F) -> Result<T, E>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        let result = self.run_mutation(clear).await;
        if result.is_ok() {
            self.set_restore_phase(MtlsDnsRestorePhase::Cleared);
        }
        result
    }

    /// Run the restore import and record whether it completed cleanly.
    pub(crate) async fn run_restore_import<T, F>(
        &self,
        import: F,
        succeeded: impl FnOnce(&T) -> bool,
    ) -> T
    where
        F: std::future::Future<Output = T>,
    {
        let result = self.run_mutation(import).await;
        self.set_restore_phase(if succeeded(&result) {
            MtlsDnsRestorePhase::ImportedOk
        } else {
            MtlsDnsRestorePhase::ImportedWithErrors
        });
        result
    }

    /// Run a compensating rollback. Only a completed rollback leaves the
    /// incomplete-restore phase; a failed one enters
    /// [`MtlsDnsRestorePhase::RollbackIncomplete`] and keeps the fence
    /// retained, whatever phase the restore was in before.
    pub(crate) async fn run_restore_rollback<T, E, F>(&self, rollback: F) -> Result<T, E>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        let result = self.run_mutation(rollback).await;
        self.set_restore_phase(if result.is_ok() {
            MtlsDnsRestorePhase::RolledBack
        } else {
            MtlsDnsRestorePhase::RollbackIncomplete
        });
        result
    }

    // External tests reach these through the lib target's `_test_support`
    // shim.
    pub(crate) fn mark_restore_cleared_for_test(&self) {
        self.set_restore_phase(MtlsDnsRestorePhase::Cleared);
    }

    pub(crate) fn mark_restore_import_failed_for_test(&self) {
        self.set_restore_phase(MtlsDnsRestorePhase::ImportedWithErrors);
    }
}

#[derive(Clone)]
struct MtlsDnsAdmissionOperation {
    db: Arc<dyn DatabaseBackend>,
    namespace: String,
    guard_owner: String,
    hold: Arc<MtlsDnsAdmissionHoldState>,
    released: Arc<AtomicBool>,
}

impl MtlsDnsAdmissionOperation {
    fn guard_owner(&self) -> &str {
        &self.guard_owner
    }

    async fn release_guard(&self) -> Result<(), anyhow::Error> {
        if self.released.load(Ordering::Acquire) {
            return Ok(());
        }
        self.db
            .release_mtls_dns_admission_guard(&self.namespace, &self.guard_owner)
            .await?;
        self.released.store(true, Ordering::Release);
        Ok(())
    }

    async fn run_mutation<T, F>(&self, mutation: F) -> T
    where
        F: std::future::Future<Output = T>,
    {
        self.hold.run_mutation(mutation).await
    }

    async fn run_restore_clear<T, E, F>(&self, clear: F) -> Result<T, E>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        self.hold.run_restore_clear(clear).await
    }

    async fn run_restore_import<T, F>(&self, import: F, succeeded: impl FnOnce(&T) -> bool) -> T
    where
        F: std::future::Future<Output = T>,
    {
        self.hold.run_restore_import(import, succeeded).await
    }

    async fn run_restore_rollback<T, E, F>(&self, rollback: F) -> Result<T, E>
    where
        F: std::future::Future<Output = Result<T, E>>,
    {
        self.hold.run_restore_rollback(rollback).await
    }
}

struct MtlsDnsAdmissionGuardLifecycle {
    db: Arc<dyn DatabaseBackend>,
    namespace: String,
    guard_owner: String,
    hold: Arc<MtlsDnsAdmissionHoldState>,
    released: Arc<AtomicBool>,
    armed: bool,
}

impl MtlsDnsAdmissionGuardLifecycle {
    /// Acquire the guard in a detached task. If the request is cancelled while
    /// acquisition is pending, the undelivered lifecycle is dropped in that
    /// task and its Drop releases the new durable owner.
    ///
    /// A restore never reacquires this guard over a half-restored namespace:
    /// lost-lease recovery keeps the original owner across the namespace
    /// lease reacquisition (issue #7062), so no window opens in which the
    /// fence is released.
    async fn acquire(db: Arc<dyn DatabaseBackend>, namespace: &str) -> Result<Self, anyhow::Error> {
        let namespace = namespace.to_string();
        let acquire_db = db.clone();
        let acquire_namespace = namespace.clone();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        let _acquire_task = tokio::spawn(async move {
            let result = acquire_db
                .acquire_mtls_dns_admission_guard(&acquire_namespace)
                .await
                .map(|guard_owner| Self::new(acquire_db, &acquire_namespace, guard_owner));
            // If the request disappeared while acquisition was in flight, the
            // undelivered lifecycle is dropped here and its Drop starts
            // bounded cleanup.
            let _ = result_tx.send(result);
        });
        result_rx.await.map_err(|_| {
            anyhow::anyhow!("mTLS DNS admission guard acquisition task stopped unexpectedly")
        })?
    }

    fn new(db: Arc<dyn DatabaseBackend>, namespace: &str, guard_owner: String) -> Self {
        Self {
            db,
            namespace: namespace.to_string(),
            guard_owner,
            hold: Arc::new(MtlsDnsAdmissionHoldState::new()),
            released: Arc::new(AtomicBool::new(false)),
            armed: true,
        }
    }

    fn operation(&self) -> MtlsDnsAdmissionOperation {
        MtlsDnsAdmissionOperation {
            db: self.db.clone(),
            namespace: self.namespace.clone(),
            guard_owner: self.guard_owner.clone(),
            hold: self.hold.clone(),
            released: self.released.clone(),
        }
    }

    fn guard_owner(&self) -> &str {
        &self.guard_owner
    }

    /// Enter the incomplete-restore phase: the namespace clear committed (or
    /// its atomic outcome is ambiguous), so Drop must retain the durable fence
    /// until an import or compensating rollback reaches a definitive result.
    /// Nested `run_mutation` calls cannot settle this phase.
    fn retain_restore_cleared(&self) {
        self.hold.set_restore_phase(MtlsDnsRestorePhase::Cleared);
    }

    /// Record that the import failed (including a lost admission lease during
    /// import), so the namespace is cleared and partially imported.
    fn retain_restore_import_failed(&self) {
        self.hold
            .set_restore_phase(MtlsDnsRestorePhase::ImportedWithErrors);
    }

    /// Whether the restore phase allows an explicit release: no multi-phase
    /// restore is in progress, the import succeeded, or the compensating
    /// rollback completed. A half-restored namespace keeps its fence.
    fn restore_phase_allows_release(&self) -> bool {
        self.hold.restore_phase().release_on_drop()
    }

    async fn release(&mut self) -> Result<(), anyhow::Error> {
        if self.released.load(Ordering::Acquire) {
            self.armed = false;
            return Ok(());
        }
        let result = self
            .db
            .release_mtls_dns_admission_guard(&self.namespace, &self.guard_owner)
            .await;
        if result.is_ok() {
            self.released.store(true, Ordering::Release);
            self.armed = false;
        }
        result
    }
}

impl Drop for MtlsDnsAdmissionGuardLifecycle {
    fn drop(&mut self) {
        if !self.armed || self.released.load(Ordering::Acquire) {
            return;
        }
        if !self.hold.release_on_drop() {
            warn!(
                namespace = %self.namespace,
                "mTLS DNS admission guard retained because a dispatched mutation or multi-phase restore has an uncertain outcome"
            );
            // Keep the durable fence and fail closed for the namespace, but
            // let the backend drop any process-wide reconnect pin the guard
            // held (issue #7031): this owner will never call release.
            self.db
                .retain_uncertain_mtls_dns_admission_guard(&self.namespace, &self.guard_owner);
            return;
        }

        let db = self.db.clone();
        let namespace = self.namespace.clone();
        let guard_owner = self.guard_owner.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let _cleanup_task = runtime.spawn(async move {
                match tokio::time::timeout(
                    MTLS_DNS_ADMISSION_CLEANUP_TIMEOUT,
                    db.release_mtls_dns_admission_guard(&namespace, &guard_owner),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(_error)) => {
                        error_persistence_failure_redacted("mtls_admission_guard_drop_cleanup");
                    }
                    Err(_) => error!(
                        namespace = %namespace,
                        "mTLS DNS admission guard cancellation cleanup timed out"
                    ),
                }
            });
        } else {
            error!(
                namespace = %namespace,
                "mTLS DNS admission guard cancellation cleanup could not start during runtime shutdown"
            );
        }
    }
}

pub(crate) fn mtls_dns_admission_unavailable_response() -> Response<Full<Bytes>> {
    let mut response = json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({"error": MTLS_DNS_ADMISSION_UNAVAILABLE_MESSAGE}),
    );
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

// External tests reach this through the lib target's `_test_support` shim.
pub(crate) fn mtls_dns_admission_drop_should_release_for_test(
    mutation_started: bool,
    outcome_settled: bool,
) -> bool {
    let state = if outcome_settled {
        MtlsDnsAdmissionMutationState::Settled
    } else if mutation_started {
        MtlsDnsAdmissionMutationState::InFlightOrUncertain
    } else {
        MtlsDnsAdmissionMutationState::NotStarted
    };
    state.release_on_drop()
}

/// Model `handle_restore`'s lost-lease recovery being abandoned (issue
/// #7062): after a committed clear (and, with `after_import`, an import with
/// errors), the namespace lease reacquisition is cancelled while it waits
/// behind another holder, and the request drops the restore guard it kept
/// across that reacquisition. Returns the abandoned guard owner.
// External tests reach this through the lib target's `_test_support` shim.
pub(crate) async fn abandon_restore_lost_lease_recovery_for_test(
    db: Arc<dyn DatabaseBackend>,
    namespace: &str,
    after_import: bool,
) -> Result<String, anyhow::Error> {
    // Another writer holds the namespace lease, so the recovery waits.
    let competing_admission = crud::lock_namespace_config_admission(db.clone(), namespace).await?;
    let restore_guard = MtlsDnsAdmissionGuardLifecycle::acquire(db.clone(), namespace).await?;
    let guard_owner = restore_guard.guard_owner().to_string();
    let operation = restore_guard.operation();
    operation
        .run_restore_clear(async { Ok::<(), ()>(()) })
        .await
        .map_err(|()| anyhow::anyhow!("test clear failed"))?;
    if after_import {
        restore_guard.retain_restore_import_failed();
    }
    {
        let reacquire = crud::lock_namespace_config_admission(db.clone(), namespace);
        tokio::pin!(reacquire);
        std::future::poll_fn(|context| {
            let _ = std::future::Future::poll(reacquire.as_mut(), context);
            std::task::Poll::Ready(())
        })
        .await;
    }
    drop(restore_guard);
    drop(competing_admission);
    Ok(guard_owner)
}

/// Hold the datastore namespace guard across an admin read/modify/write
/// sequence. Cancellation before dispatch or after a definitive result starts
/// a bounded owner-qualified cleanup task. Cancellation while a mutation may
/// be in flight deliberately retains the non-expiring fail-closed fence.
async fn with_mtls_dns_admission_guard<F, Fut>(
    db: Arc<dyn DatabaseBackend>,
    namespace: &str,
    operation: F,
) -> Response<Full<Bytes>>
where
    F: FnOnce(MtlsDnsAdmissionOperation) -> Fut,
    Fut: std::future::Future<Output = Response<Full<Bytes>>>,
{
    let mut guard = match MtlsDnsAdmissionGuardLifecycle::acquire(db, namespace).await {
        Ok(guard) => guard,
        Err(_error) => {
            warn_persistence_failure_redacted("mtls_admission_guard_acquire");
            return mtls_dns_admission_unavailable_response();
        }
    };
    let response = operation(guard.operation()).await;
    if let Err(_error) = guard.release().await {
        error_persistence_failure_redacted("mtls_admission_guard_release");
    }
    response
}

fn apply_payload_namespace(payload: &mut RestorePayload, namespace: &str) {
    for proxy in &mut payload.proxies {
        proxy.namespace = namespace.to_string();
    }
    for consumer in &mut payload.consumers {
        consumer.namespace = namespace.to_string();
    }
    for plugin_config in &mut payload.plugin_configs {
        plugin_config.namespace = namespace.to_string();
    }
    for upstream in &mut payload.upstreams {
        upstream.namespace = namespace.to_string();
    }
    if let Some(section) = payload.api_specs.as_mut() {
        for item in &mut section.items {
            item.namespace = namespace.to_string();
        }
    }
}

fn normalize_restore_payload_timestamps(payload: &mut RestorePayload, restored_at: UtcTimestamp) {
    for proxy in &mut payload.proxies {
        proxy.updated_at = restored_at;
    }
    for consumer in &mut payload.consumers {
        consumer.updated_at = restored_at;
    }
    for plugin_config in &mut payload.plugin_configs {
        plugin_config.updated_at = restored_at;
    }
    for upstream in &mut payload.upstreams {
        upstream.updated_at = restored_at;
    }
}

fn restore_payload_from_config(config: GatewayConfig) -> RestorePayload {
    RestorePayload {
        version: config.version,
        proxies: config.proxies,
        consumers: config.consumers,
        plugin_configs: config.plugin_configs,
        upstreams: config.upstreams,
        api_specs: None,
        // Captured so a failed restore rolls trust back to exactly the prior
        // generation rather than leaving whatever the failed import wrote
        // (issue #3727).
        gateway_trust_bundles: Some(config.gateway_trust_bundles),
        // Rollback replays resources and trust only; the registry row is
        // written after a successful restore, never by its compensation.
        namespace_registry: None,
        // Accepted-and-ignored `GET /backup` metadata. Listed explicitly
        // rather than spread from `Default` so the literal stays exhaustive:
        // a new `RestorePayload` section must make a deliberate choice here.
        _ferrum_version: None,
        _exported_at: None,
        _source: None,
        _counts: None,
        _conditional: None,
    }
}

/// Snapshot of a namespace captured before a destructive restore so a failed
/// import — or a failed clear — can be compensated back to the prior state on
/// every database backend.
struct RestoreSnapshot {
    /// Prior config resources (proxies/consumers/plugin_configs/upstreams).
    payload: RestorePayload,
    /// Authoritative API specs (including compressed documents) captured from
    /// the primary so failed restores can recreate ownership metadata.
    api_specs: Vec<ApiSpec>,
}

impl RestoreSnapshot {
    fn resource_counts(&self) -> NamespaceResourceCounts {
        NamespaceResourceCounts {
            proxies: u64::try_from(self.payload.proxies.len()).unwrap_or(u64::MAX),
            consumers: u64::try_from(self.payload.consumers.len()).unwrap_or(u64::MAX),
            plugin_configs: u64::try_from(self.payload.plugin_configs.len()).unwrap_or(u64::MAX),
            upstreams: u64::try_from(self.payload.upstreams.len()).unwrap_or(u64::MAX),
            api_specs: u64::try_from(self.api_specs.len()).unwrap_or(u64::MAX),
        }
    }

    fn api_specs_total(&self) -> usize {
        self.api_specs.len()
    }
}

/// Capture an authoritative snapshot of `namespace` for restore rollback.
///
/// It does not fail semantic validation of an invalid-but-present config, but
/// it does fail closed for either database unavailability or row/document
/// integrity errors that prevent an exact rollback snapshot.
///
/// Both the config resources and the full `api_specs` documents are read from
/// the PRIMARY (never a lagging read replica) so recovery is authoritative.
async fn snapshot_namespace_for_rollback(
    db: &dyn DatabaseBackend,
    namespace: &str,
) -> Result<RestoreSnapshot, anyhow::Error> {
    // Non-validating raw load from the primary. Invalid-but-present config still
    // snapshots; a real DB error propagates so the caller aborts.
    let config = db.load_namespace_snapshot(namespace).await?;
    let payload = restore_payload_from_config(config);

    // `api_specs` are not part of `GatewayConfig`. Capture the full documents
    // (gzip content + ownership metadata) so rollback can recreate them.
    let api_specs = db.list_api_specs_with_content(namespace).await?;

    Ok(RestoreSnapshot { payload, api_specs })
}

#[derive(Default)]
struct PersistCounts {
    proxies: usize,
    consumers: usize,
    plugin_configs: usize,
    upstreams: usize,
    api_specs: usize,
    gateway_trust_bundles: usize,
}

const DATABASE_OPERATION_FAILED_MESSAGE: &str = "Database unavailable — operation failed";
pub(crate) const IF_MATCH_UNSUPPORTED_MESSAGE: &str = "If-Match is only supported on PUT and \
     DELETE of /proxies/{id}, /upstreams/{id}, /consumers/{id}, /plugins/config/{id}, on the \
     /consumers/{id}/credentials/{type}[/{index}] mutations, on POST /restore, and on POST, PUT \
     and DELETE of the managed TLS records (/admin/tls/{certificates|ca-bundles|crls|\
     ocsp-responses|jwks}[/{id}], /admin/tls/acme/certificates[/{id}])";

/// `400` for a mutating route that does not evaluate `If-Match`.
fn if_match_unsupported_response() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::BAD_REQUEST,
        &json!({"error": IF_MATCH_UNSUPPORTED_MESSAGE}),
    )
}

/// Routes that evaluate `If-Match` (see `preconditions`). Every other mutating
/// route refuses the header instead of ignoring it.
fn if_match_route(method: &Method, segments: &[&str]) -> bool {
    if method == Method::POST && segments == ["restore"] {
        return true;
    }
    // The credential sub-routes rewrite the whole Consumer, so they are
    // conditioned on the Consumer's own tag (issue #7393): an index or a
    // per-type replacement chosen from a read is only meaningful while the
    // Consumer still has the representation that read returned.
    match segments {
        ["consumers", _, "credentials", _] => {
            return matches!(*method, Method::PUT | Method::POST | Method::DELETE);
        }
        ["consumers", _, "credentials", _, _] => return *method == Method::DELETE,
        // Managed TLS material and ACME certificate records: the store
        // evaluates the tag under the exclusive lock that commits the write
        // (`tls_management::TlsWritePrecondition`). A collection `POST`
        // evaluates it for the `allow_overwrite: true` replacement case.
        ["admin", "tls", collection] if is_tls_record_collection(collection) => {
            return *method == Method::POST;
        }
        ["admin", "tls", collection, _] if is_tls_record_collection(collection) => {
            return matches!(*method, Method::PUT | Method::DELETE);
        }
        ["admin", "tls", "acme", "certificates"] => return *method == Method::POST,
        ["admin", "tls", "acme", "certificates", _] => {
            return matches!(*method, Method::PUT | Method::DELETE);
        }
        _ => {}
    }
    (method == Method::PUT || method == Method::DELETE)
        && matches!(
            segments,
            ["proxies", _] | ["upstreams", _] | ["consumers", _] | ["plugins", "config", _]
        )
}

/// The managed TLS collections whose records honour `If-Match`.
fn is_tls_record_collection(collection: &str) -> bool {
    matches!(
        collection,
        "certificates" | "ca-bundles" | "crls" | "ocsp-responses" | "jwks"
    )
}

pub(crate) const RESOURCE_IDENTITY_CONFLICT_MESSAGE: &str =
    "Resource identity conflicts with an existing resource in the namespace";
const CONFIG_ADMISSION_UNAVAILABLE_MESSAGE: &str = "Config admission unavailable";
const NAMESPACE_ADMISSION_LOST_MESSAGE: &str =
    "Namespace config admission was lost during persistence";

/// Sanitize a batch/restore persistence error before it reaches an admin
/// response. Internally constructed conflict messages (mTLS DNS identity,
/// tcp_connection_throttle attachment, proxy route conflicts) are safe to
/// surface; driver-provided strings are classified and replaced so schema,
/// constraint, and backend details never reach the wire or the admin log.
pub(crate) fn payload_persist_error_message(error: &anyhow::Error) -> String {
    if is_mtls_dns_admission_unavailable(error) {
        return MTLS_DNS_ADMISSION_UNAVAILABLE_MESSAGE.to_string();
    }
    if let Some(conflict) = mtls_dns_identity_conflict(error) {
        // Render the typed conflict, not the chain's outermost message, so
        // driver context wrapped above it can never reach the wire.
        return conflict.to_string();
    }
    if let Some(conflict) = tcp_connection_throttle_attachment_conflict(error) {
        return conflict.errors().join("; ");
    }
    // Classification walks the chain because stores wrap driver errors with
    // their own context; rendering stays on constants and static strings.
    if chain_has_proxy_route_conflict(error) {
        PROXY_ROUTE_CONFLICT_ERROR.to_string()
    } else if chain_has_unique_constraint_violation(error) {
        RESOURCE_IDENTITY_CONFLICT_MESSAGE.to_string()
    } else {
        redacted_persistence_error_message("batch_persist", error).to_string()
    }
}

/// Whether every upstream of `payload` that one of its proxies or an enabled
/// `mesh_route_dispatch` plugin config references is stored. A failed read
/// counts as not stored.
async fn referenced_upstreams_stored(
    db: &dyn DatabaseBackend,
    namespace: &str,
    payload: &RestorePayload,
) -> bool {
    let ids: Vec<String> = payload
        .upstreams
        .iter()
        .map(|upstream| upstream.id.clone())
        .collect();
    let stored = match db.get_upstreams_by_ids(namespace, &ids).await {
        Ok(stored) => stored,
        Err(_) => {
            warn_persistence_failure_redacted("restore_upstream_readback");
            return false;
        }
    };
    let mut missing: HashSet<String> = ids.into_iter().collect();
    for upstream in &stored {
        missing.remove(&upstream.id);
    }
    let proxy_misses_one = payload.proxies.iter().any(|proxy| {
        proxy
            .upstream_id
            .as_ref()
            .is_some_and(|id| missing.contains(id))
    });
    // A full load refuses a dispatch config that names a missing upstream too.
    !proxy_misses_one
        && !payload.plugin_configs.iter().any(|plugin| {
            crate::config::store_policy::mesh_route_dispatch_referenced_upstream(plugin, &missing)
                .is_some()
        })
}

async fn persist_payload_resources(
    db: &dyn DatabaseBackend,
    payload: &RestorePayload,
    api_specs: &[crate::config::types::ApiSpec],
    // The AUTHENTICATED target namespace. Gateway trust bundles are keyed by
    // namespace and are a singleton, so the target cannot be inferred from the
    // payload — it is passed explicitly (issue #3727).
    namespace: &str,
    halt_on_error: bool,
    mode: &BatchConfigWriteMode,
) -> (PersistCounts, Vec<String>, bool) {
    let mut counts = PersistCounts::default();
    let mut errors = Vec::new();
    let mut admission_unavailable = false;
    let mut upstreams_persisted = true;
    let should_continue = |errors: &[String]| !halt_on_error || errors.is_empty();

    if should_continue(&errors) && !payload.consumers.is_empty() {
        match db.batch_create_consumers(&payload.consumers, mode).await {
            Ok(n) => counts.consumers = n,
            Err(e) => {
                admission_unavailable |= is_mtls_dns_admission_unavailable(&e);
                errors.push(format!(
                    "consumers: {}",
                    crud::consumer_persist_error_message(&e)
                ));
            }
        }
    }
    if should_continue(&errors) && !payload.upstreams.is_empty() {
        match db.batch_create_upstreams(&payload.upstreams, mode).await {
            Ok(n) => counts.upstreams = n,
            Err(e) => {
                upstreams_persisted = false;
                admission_unavailable |= is_mtls_dns_admission_unavailable(&e);
                let message = payload_persist_error_message(&e);
                errors.push(format!("upstreams: {message}"));
            }
        }
    }
    // A proxy must never become visible to a polling gateway or control plane
    // without the plugins that guard it. Committed one family at a time, a
    // proxy row (and therefore its route) exists before its auth and
    // access-control plugin configs, its proxy↔plugin associations, and any
    // global plugin do, and a reload in that window serves the route without
    // them. Proxies, plugin configs and associations therefore commit in one
    // transaction wherever the store supports it. Consumers and upstreams
    // above still commit first in bounded chunks: without proxies they route
    // nothing.
    let proxy_graph_atomic = db.ensure_atomic_batch_supported().is_ok();
    // A rollback goes on after an error, and its proxy writes do not check
    // references. Proxies or dispatch plugins that point at upstreams which were
    // just not written would make every later load of the namespace fail.
    // Upstreams commit in chunks, so a failed write can still have stored the
    // referenced ones.
    let proxies_blocked = !upstreams_persisted
        && should_continue(&errors)
        && !referenced_upstreams_stored(db, namespace, payload).await;
    if proxies_blocked {
        errors.push(
            "proxies and plugin_configs: not written, because the upstreams they reference \
             could not be written"
                .to_string(),
        );
    }
    if proxy_graph_atomic
        && !proxies_blocked
        && should_continue(&errors)
        && (!payload.proxies.is_empty() || !payload.plugin_configs.is_empty())
    {
        // The caller holds the namespace config admission lease and the
        // restore guard named by `mode` for the whole import, the
        // exclusive guard `AtomicBatchGraph::admission_lease` may stand
        // in for.
        let graph = AtomicBatchGraph {
            namespace,
            consumers: &[],
            upstreams: &[],
            proxies: &payload.proxies,
            plugin_configs: &payload.plugin_configs,
            admission_lease: None,
        };
        match db.batch_create_config_graph_atomically(&graph, mode).await {
            Ok(created) => {
                counts.proxies = created.proxies;
                counts.plugin_configs = created.plugin_configs;
            }
            Err(e) => {
                admission_unavailable |= is_mtls_dns_admission_unavailable(&e);
                let message = payload_persist_error_message(&e);
                errors.push(format!("proxies and plugin_configs: {message}"));
            }
        }
    }
    // Without atomic batches (standalone MongoDB, admitted only through
    // `confirm_non_atomic=true`), write the plugin configs that guard routes
    // without naming one (global and proxy-group scope) before any proxy.
    // This narrows the window in which a reload sees a route without them; it
    // cannot close it (a full reload reads proxies and plugin configs
    // separately). Named-schema graph participants stay with the proxy-scoped
    // configs so definitions and referrers are validated together. If the
    // early write fails, no proxy is written at all.
    let (early_plugin_configs, late_plugin_configs): (Vec<PluginConfig>, Vec<PluginConfig>) =
        if proxy_graph_atomic {
            (Vec::new(), Vec::new())
        } else {
            payload.plugin_configs.iter().cloned().partition(|plugin| {
                plugin.proxy_id.is_none()
                    && !crate::plugins::transaction_log_schema::participates_in_config_graph(plugin)
            })
        };
    let mut shared_plugin_configs_persisted = true;
    if !proxy_graph_atomic
        && !proxies_blocked
        && should_continue(&errors)
        && !early_plugin_configs.is_empty()
    {
        match db
            .batch_create_plugin_configs(&early_plugin_configs, mode)
            .await
        {
            Ok(n) => counts.plugin_configs += n,
            Err(e) => {
                shared_plugin_configs_persisted = false;
                admission_unavailable |= is_mtls_dns_admission_unavailable(&e);
                let message = payload_persist_error_message(&e);
                errors.push(format!("plugin_configs: {message}"));
            }
        }
    }
    if !proxy_graph_atomic
        && !proxies_blocked
        && shared_plugin_configs_persisted
        && should_continue(&errors)
        && !payload.proxies.is_empty()
    {
        match db
            .batch_create_proxies_without_plugins(&payload.proxies, mode)
            .await
        {
            Ok(n) => counts.proxies = n,
            Err(e) => {
                admission_unavailable |= is_mtls_dns_admission_unavailable(&e);
                let message = payload_persist_error_message(&e);
                errors.push(format!("proxies: {message}"));
            }
        }
    }
    if !proxy_graph_atomic
        && !proxies_blocked
        && shared_plugin_configs_persisted
        && should_continue(&errors)
        && !late_plugin_configs.is_empty()
    {
        match db
            .batch_create_plugin_configs(&late_plugin_configs, mode)
            .await
        {
            Ok(n) => counts.plugin_configs += n,
            Err(e) => {
                admission_unavailable |= is_mtls_dns_admission_unavailable(&e);
                let message = payload_persist_error_message(&e);
                errors.push(format!("plugin_configs: {message}"));
            }
        }
    }
    if !proxy_graph_atomic
        && !proxies_blocked
        && shared_plugin_configs_persisted
        && should_continue(&errors)
        && !payload.proxies.is_empty()
        && let Err(e) = db.batch_attach_proxy_plugins(&payload.proxies, mode).await
    {
        admission_unavailable |= is_mtls_dns_admission_unavailable(&e);
        let message = payload_persist_error_message(&e);
        errors.push(format!("proxy_plugins: {message}"));
    }

    // API specs must be inserted after proxies so the FK holds. Ordinary batch
    // inserts omit api_spec_id; stamp ownership from the backup payload next.
    if should_continue(&errors) && !api_specs.is_empty() {
        match db.batch_insert_api_specs(api_specs, mode).await {
            Ok(n) => counts.api_specs = n,
            Err(e) => {
                admission_unavailable |= is_mtls_dns_admission_unavailable(&e);
                let message = payload_persist_error_message(&e);
                errors.push(format!("api_specs: {message}"));
            }
        }
        if should_continue(&errors)
            && let Err(e) = db
                .apply_api_spec_ownership_from_resources(
                    &payload.proxies,
                    &payload.upstreams,
                    &payload.plugin_configs,
                    mode,
                )
                .await
        {
            admission_unavailable |= is_mtls_dns_admission_unavailable(&e);
            let message = payload_persist_error_message(&e);
            errors.push(format!("api_spec_ownership: {message}"));
        }
    }

    // Gateway trust bundles (issue #3727).
    //
    // Reconciled explicitly rather than through the namespace clear: the clear
    // deliberately leaves trust alone, so restoring a config backup can never
    // silently revoke a namespace's roots. An ABSENT section means "the backup
    // says nothing about trust" and is a no-op; a PRESENT section is
    // authoritative and reconciles to exactly what it lists, including the
    // empty case, which revokes.
    if should_continue(&errors)
        && let Some(records) = payload.gateway_trust_bundles.as_ref()
    {
        match reconcile_restored_gateway_trust_bundles(db, namespace, records).await {
            Ok(persisted) => counts.gateway_trust_bundles = persisted,
            Err(message) => errors.push(format!("gateway_trust_bundles: {message}")),
        }
    }

    (counts, errors, admission_unavailable)
}

/// Refusal when a restore payload carries more than one trust record for the
/// target namespace. Names no ids and no material.
pub(crate) const GATEWAY_TRUST_BUNDLE_RESTORE_NOT_SINGLETON_MESSAGE: &str = "restore payload declares more than one gateway trust bundle for the target namespace; the \
     resource is a namespace singleton";

/// Apply the restore payload's trust section to `namespace`.
///
/// Contract (issue #3727):
///
/// - the section is namespace-scoped and the target namespace is the
///   AUTHENTICATED one, passed in — never read from the payload;
/// - the resource is a singleton, so more than one record is refused outright
///   rather than silently reduced to whichever came first;
/// - a PRESENT-but-empty section is an explicit revocation and deletes the
///   namespace's record;
/// - an ABSENT section never reaches here at all (the caller skips), so a
///   backup that predates the resource leaves trust untouched.
///
/// Every record is re-normalized and re-validated through the SAME admission
/// path an admin `POST` uses, so a hand-edited or hostile backup cannot inject
/// oversized or malformed trust material by going around the API. Errors are
/// already redacted by `validate_fields`.
///
/// Returns the number of records persisted (0 for a revoke).
async fn reconcile_restored_gateway_trust_bundles(
    db: &dyn DatabaseBackend,
    namespace: &str,
    records: &[GatewayTrustBundleRecord],
) -> Result<usize, String> {
    if records.len() > 1 {
        return Err(GATEWAY_TRUST_BUNDLE_RESTORE_NOT_SINGLETON_MESSAGE.to_string());
    }

    let desired = match records.first() {
        Some(record) => {
            let mut record = record.clone();
            // The target namespace is server-selected; a payload namespace is
            // never authoritative and never even consulted.
            record.namespace = namespace.to_string();
            record.normalize_fields();
            record.validate_fields().map_err(|e| e.join("; "))?;
            Some(record)
        }
        None => None,
    };

    let existing = db
        .get_namespace_gateway_trust_bundle(namespace)
        .await
        .map_err(|error| redacted_persistence_error_message("restore", &error).to_string())?;

    match (existing, desired) {
        (Some(existing), Some(mut desired)) => {
            // Server-owned fields survive the payload: the record keeps its
            // stored identity and creation time, and `revision` is assigned by
            // the store rather than adopted from a file an operator could edit.
            desired.id = existing.id.clone();
            desired.created_at = existing.created_at;
            desired.updated_at = UtcTimestamp::now();
            // A payload revision is never an expectation and never a stored
            // value; the store assigns the next one from the change sequence.
            desired.revision = 0;
            // Restore runs under the namespace admission lease, so it does not
            // compete with a concurrent admin write and states no revision
            // expectation; the store still compare-and-sets against the
            // revision it reads inside the write transaction.
            db.update_gateway_trust_bundle(&desired, None)
                .await
                .map_err(|error| {
                    redacted_persistence_error_message("restore", &error).to_string()
                })?;
            Ok(1)
        }
        (Some(existing), None) => {
            // Present-but-empty section: an explicit revocation.
            db.delete_gateway_trust_bundle(namespace, &existing.id)
                .await
                .map_err(|error| {
                    redacted_persistence_error_message("restore", &error).to_string()
                })?;
            Ok(0)
        }
        (None, Some(mut desired)) => {
            // `revision` is deliberately NOT seeded here. The store assigns it
            // from the durable change sequence, so a physically recreated record
            // is always strictly newer than the incarnation the restore
            // replaced; replaying a revision out of the payload (or restarting
            // at 1) would let a client that read the previous incarnation
            // compare-and-set against the restored one.
            desired.revision = 0;
            desired.created_at = UtcTimestamp::now();
            desired.updated_at = desired.created_at;
            db.create_gateway_trust_bundle(&desired)
                .await
                .map_err(|error| {
                    redacted_persistence_error_message("restore", &error).to_string()
                })?;
            Ok(1)
        }
        (None, None) => Ok(0),
    }
}

/// Refuse `POST /batch` on a deployment that cannot persist a whole graph
/// all-or-nothing.
///
/// `501 Not Implemented` rather than `503`: the request is well-formed and the
/// server is healthy, but this endpoint's documented atomicity contract is not
/// implementable against the configured database deployment, so retrying
/// unchanged will never succeed. The detail names the configuration to change.
fn atomic_batch_unsupported_response(
    unsupported: &crate::config::db_backend::AtomicBatchUnsupported,
) -> Response<Full<Bytes>> {
    json_response(
        StatusCode::NOT_IMPLEMENTED,
        &json!({
            "error": crate::config::db_backend::ATOMIC_BATCH_UNSUPPORTED_MESSAGE,
            "detail": unsupported.detail(),
        }),
    )
}

/// Map a failed atomic batch write onto a status code.
///
/// Nothing from the request is durable on any of these paths, so no `created`
/// counts and no `207 Multi-Status` are ever reported: the caller can retry the
/// identical payload.
fn atomic_batch_persistence_error_response(error: &anyhow::Error) -> Response<Full<Bytes>> {
    if let Some(unsupported) = crate::config::db_backend::atomic_batch_unsupported(error) {
        return atomic_batch_unsupported_response(unsupported);
    }
    if is_mtls_dns_admission_unavailable(error) {
        return mtls_dns_admission_unavailable_response();
    }
    if crate::config::db_backend::is_batch_admission_lease_lost(error) {
        error_persistence_failure_redacted("batch_namespace_admission_lost");
        let mut response = json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": crate::config::db_backend::BATCH_ADMISSION_LEASE_LOST_MESSAGE,
                "rollback": "not_needed",
            }),
        );
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        return response;
    }
    let message = payload_persist_error_message(error);
    // Identity/route/attachment conflicts are caller-fixable; everything else
    // is reported as a backend failure with the driver detail redacted.
    let caller_fixable = mtls_dns_identity_conflict(error).is_some()
        || tcp_connection_throttle_attachment_conflict(error).is_some()
        || chain_has_proxy_route_conflict(error)
        || chain_has_unique_constraint_violation(error);
    let status = if caller_fixable {
        StatusCode::CONFLICT
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    json_response(
        status,
        &json!({
            "error": message,
            "rollback": "not_needed",
        }),
    )
}

async fn rollback_failed_restore(
    db: &dyn DatabaseBackend,
    namespace: &str,
    snapshot: &RestoreSnapshot,
    guard_owner: &str,
) -> Result<(), Vec<String>> {
    let mode = BatchConfigWriteMode::RestoreRollbackReplay {
        guard_owner: guard_owner.to_string(),
    };
    let mut errors = Vec::new();
    if let Err(error) = db.delete_all_resources(namespace, &mode).await {
        errors.push(redacted_recovery_error_message(
            "restore_rollback_clear",
            "failed to clear partially imported config",
            &error,
        ));
    } else {
        let (_, persist_errors, _) = persist_payload_resources(
            db,
            &snapshot.payload,
            &snapshot.api_specs,
            namespace,
            false,
            &mode,
        )
        .await;
        errors.extend(persist_errors);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn snapshot_resources_missing_after_intervening_write(
    snapshot: &RestorePayload,
    current: &GatewayConfig,
) -> RestorePayload {
    let proxy_ids = current
        .proxies
        .iter()
        .map(|resource| resource.id.as_str())
        .collect::<HashSet<_>>();
    let consumer_ids = current
        .consumers
        .iter()
        .map(|resource| resource.id.as_str())
        .collect::<HashSet<_>>();
    let plugin_config_ids = current
        .plugin_configs
        .iter()
        .map(|resource| resource.id.as_str())
        .collect::<HashSet<_>>();
    let upstream_ids = current
        .upstreams
        .iter()
        .map(|resource| resource.id.as_str())
        .collect::<HashSet<_>>();
    RestorePayload {
        version: snapshot.version.clone(),
        proxies: snapshot
            .proxies
            .iter()
            .filter(|resource| !proxy_ids.contains(resource.id.as_str()))
            .cloned()
            .collect(),
        consumers: snapshot
            .consumers
            .iter()
            .filter(|resource| !consumer_ids.contains(resource.id.as_str()))
            .cloned()
            .collect(),
        plugin_configs: snapshot
            .plugin_configs
            .iter()
            .filter(|resource| !plugin_config_ids.contains(resource.id.as_str()))
            .cloned()
            .collect(),
        upstreams: snapshot
            .upstreams
            .iter()
            .filter(|resource| !upstream_ids.contains(resource.id.as_str()))
            .cloned()
            .collect(),
        api_specs: None,
        // This compensation replays only resources an intervening writer
        // removed. Trust is a namespace singleton with its own optimistic
        // concurrency, so replaying it here could clobber a rotation that
        // intervening writer committed; leave it to the explicit rollback path.
        gateway_trust_bundles: None,
        namespace_registry: None,
        // Accepted-and-ignored `GET /backup` metadata. Listed explicitly
        // rather than spread from `Default` so the literal stays exhaustive:
        // a new `RestorePayload` section must make a deliberate choice here.
        _ferrum_version: None,
        _exported_at: None,
        _source: None,
        _counts: None,
        _conditional: None,
    }
}

fn intervening_clear_recovery_candidate(
    snapshot: &RestorePayload,
    current: &GatewayConfig,
) -> (GatewayConfig, RestorePayload) {
    let missing = snapshot_resources_missing_after_intervening_write(snapshot, current);
    let mut candidate = current.clone();
    candidate.proxies.extend(missing.proxies.iter().cloned());
    candidate
        .consumers
        .extend(missing.consumers.iter().cloned());
    candidate
        .plugin_configs
        .extend(missing.plugin_configs.iter().cloned());
    candidate
        .upstreams
        .extend(missing.upstreams.iter().cloned());
    (candidate, missing)
}

#[doc(hidden)]
// External tests reach this through the lib target's `_test_support` shim.
pub(crate) fn intervening_clear_recovery_candidate_for_test(
    snapshot: GatewayConfig,
    current: GatewayConfig,
) -> GatewayConfig {
    intervening_clear_recovery_candidate(&restore_payload_from_config(snapshot), &current).0
}

/// How many of the `missing` snapshot proxies claim a route that a proxy of the
/// intervening writer already serves.
///
/// The replay writes skip the route check, because a snapshot may conflict with
/// itself. The intervening writer's routes are not part of that snapshot, so
/// this recovery has to compare against them itself.
fn replayed_routes_already_claimed(missing: &[Proxy], current: &[Proxy]) -> usize {
    fn route(proxy: &Proxy) -> Option<(Option<u16>, Option<&str>)> {
        (!proxy.effective_scheme().is_stream())
            .then_some((proxy.listen_port, proxy.listen_path.as_deref()))
    }
    let mut claimed: HashMap<_, Vec<&[String]>> = HashMap::new();
    for proxy in current {
        if let Some(route) = route(proxy) {
            claimed.entry(route).or_default().push(&proxy.hosts);
        }
    }
    missing
        .iter()
        .filter(|proxy| {
            route(proxy)
                .and_then(|route| claimed.get(&route))
                .is_some_and(|claims| {
                    claims
                        .iter()
                        .any(|hosts| crate::config::types::hosts_overlap(&proxy.hosts, hosts))
                })
        })
        .count()
}

#[doc(hidden)]
// External tests reach this through the lib target's `_test_support` shim.
pub(crate) fn replayed_routes_already_claimed_for_test(
    missing: &[Proxy],
    current: &[Proxy],
) -> usize {
    replayed_routes_already_claimed(missing, current)
}

async fn restore_snapshot_after_intervening_clear(
    state: &AdminState,
    db: &dyn DatabaseBackend,
    namespace: &str,
    snapshot: &RestoreSnapshot,
    guard_owner: &str,
) -> Result<(), Vec<String>> {
    let current = db
        .load_namespace_snapshot(namespace)
        .await
        .map_err(|error| {
            vec![redacted_recovery_error_message(
                "restore_additive_rollback_load",
                "failed to load intervening resources",
                &error,
            )]
        })?;
    let (candidate, mut missing) =
        intervening_clear_recovery_candidate(&snapshot.payload, &current);
    let mut identity_errors = candidate
        .validate_mtls_auth_compatibility()
        .err()
        .unwrap_or_default();
    identity_errors.extend(
        candidate
            .validate_unique_mtls_credentials()
            .err()
            .unwrap_or_default(),
    );
    if !identity_errors.is_empty() {
        return Err(vec![format!(
            "additive rollback would leave invalid mTLS identities or associations: {}",
            identity_errors.join("; ")
        )]);
    }
    let claimed_routes = replayed_routes_already_claimed(&missing.proxies, &current.proxies);
    if claimed_routes > 0 {
        return Err(vec![format!(
            "additive rollback would leave conflicting routes: {claimed_routes} pre-restore proxy(ies) claim a route that an intervening writer already serves"
        )]);
    }
    let validation_http_client = match plugin_validation_http_client(state) {
        Ok(client) => client,
        Err(error) => return Err(vec![error]),
    };
    match crud::validate_transaction_log_schema_graph_on_blocking_pool(
        candidate,
        &missing.plugin_configs,
        validation_http_client,
    )
    .await
    {
        Ok(()) => {}
        Err(crud::AfterValidateError::BadRequest(errors))
        | Err(crud::AfterValidateError::Conflict(errors)) => {
            return Err(vec![format!(
                "additive rollback would leave an invalid transaction-log schema graph: {}",
                errors.join("; ")
            )]);
        }
        Err(crud::AfterValidateError::Db(error)) => {
            return Err(vec![redacted_recovery_error_message(
                "restore_additive_rollback_graph",
                "failed to validate the additive rollback graph",
                &error,
            )]);
        }
        Err(crud::AfterValidateError::Response(_)) => {
            return Err(vec![
                "additive rollback graph validation returned an HTTP response".to_string(),
            ]);
        }
    }

    // Restore only snapshot api_specs that are still absent after the
    // intervening writer. Specs committed by that writer are retained.
    let current_spec_ids = match db.list_api_specs_with_content(namespace).await {
        Ok(specs) => specs
            .into_iter()
            .map(|spec| spec.id)
            .collect::<HashSet<_>>(),
        Err(error) => {
            return Err(vec![redacted_recovery_error_message(
                "restore_additive_rollback_api_specs_load",
                "failed to load intervening api_specs",
                &error,
            )]);
        }
    };
    let plan = plan_additive_rollback_api_specs(
        &snapshot.api_specs,
        &snapshot.payload,
        &current_spec_ids,
        &mut missing,
    );
    let mode = BatchConfigWriteMode::RestoreRollbackReplay {
        guard_owner: guard_owner.to_string(),
    };
    let (_, mut errors, _) =
        persist_payload_resources(db, &missing, &plan.replay, namespace, false, &mode).await;
    // Report an incomplete recovery rather than a silent success: the operator
    // must reconcile these by hand. Counts only — no resource ids, which may be
    // attacker-influenced payload values.
    if plan.skipped_specs > 0 {
        errors.push(format!(
            "{} pre-restore API spec(s) were not replayed because an intervening writer already owns their resource ids; the intervening graph was left intact and no snapshot ownership was attached to it",
            plan.skipped_specs
        ));
    }
    if plan.cleared_ownership_tags > 0 {
        errors.push(format!(
            "{} replayed resource(s) were restored as hand-managed because their owning API spec could not be replayed",
            plan.cleared_ownership_tags
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Which pre-restore API specs an additive rollback may safely replay.
struct AdditiveRollbackApiSpecPlan {
    /// Snapshot specs whose entire owning snapshot graph is also being replayed.
    replay: Vec<ApiSpec>,
    /// Snapshot specs deliberately left unrestored.
    skipped_specs: usize,
    /// Replayed resources whose `api_spec_id` was stripped because the spec it
    /// names is not part of this replay.
    cleared_ownership_tags: usize,
}

/// Decide which snapshot API specs an additive rollback replays, and strip
/// ownership tags that would otherwise bind a replayed resource to a spec this
/// replay does not create.
///
/// Selecting specs by spec id alone is unsound: an intervening writer can
/// recreate the snapshot's *proxy* id without recreating the spec. The snapshot
/// proxy is then not in `missing` (current ids win), so inserting the snapshot
/// spec would attach it to the intervening writer's proxy and, because ownership
/// stamping only walks `missing`, leave that proxy untagged — a spec owning a
/// proxy it never generated. A spec is replayed only when its owning snapshot
/// proxy carries its tag *and* is itself being replayed, and when every
/// snapshot resource that spec owns is being replayed too. Everything else is
/// skipped so the intervening writer's resources are never re-parented.
fn plan_additive_rollback_api_specs(
    snapshot_specs: &[ApiSpec],
    snapshot_payload: &RestorePayload,
    current_spec_ids: &HashSet<String>,
    missing: &mut RestorePayload,
) -> AdditiveRollbackApiSpecPlan {
    let replayed_proxy_ids: HashSet<&str> = missing
        .proxies
        .iter()
        .map(|proxy| proxy.id.as_str())
        .collect();
    let replayed_upstream_ids: HashSet<&str> = missing
        .upstreams
        .iter()
        .map(|upstream| upstream.id.as_str())
        .collect();
    let replayed_plugin_ids: HashSet<&str> = missing
        .plugin_configs
        .iter()
        .map(|plugin| plugin.id.as_str())
        .collect();

    let mut snapshot_proxies_by_spec: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    for proxy in &snapshot_payload.proxies {
        if let Some(spec_id) = proxy.api_spec_id.as_deref() {
            snapshot_proxies_by_spec
                .entry(spec_id)
                .or_default()
                .push(proxy.id.as_str());
        }
    }
    let mut snapshot_upstreams_by_spec: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    for upstream in &snapshot_payload.upstreams {
        if let Some(spec_id) = upstream.api_spec_id.as_deref() {
            snapshot_upstreams_by_spec
                .entry(spec_id)
                .or_default()
                .push(upstream.id.as_str());
        }
    }
    let mut snapshot_plugins_by_spec: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::new();
    for plugin in &snapshot_payload.plugin_configs {
        if let Some(spec_id) = plugin.api_spec_id.as_deref() {
            snapshot_plugins_by_spec
                .entry(spec_id)
                .or_default()
                .push(plugin.id.as_str());
        }
    }

    let mut replay = Vec::new();
    let mut skipped_specs = 0usize;
    for spec in snapshot_specs {
        if current_spec_ids.contains(&spec.id) {
            // The intervening writer owns this spec id; leave it untouched.
            continue;
        }
        let owner_tagged = snapshot_proxies_by_spec
            .get(spec.id.as_str())
            .is_some_and(|proxy_ids| proxy_ids.contains(&spec.proxy_id.as_str()));
        let owning_proxy_replayed =
            owner_tagged && replayed_proxy_ids.contains(spec.proxy_id.as_str());
        let owned_upstreams_replayed = snapshot_upstreams_by_spec
            .get(spec.id.as_str())
            .is_none_or(|ids| ids.iter().all(|id| replayed_upstream_ids.contains(id)));
        let owned_plugins_replayed = snapshot_plugins_by_spec
            .get(spec.id.as_str())
            .is_none_or(|ids| ids.iter().all(|id| replayed_plugin_ids.contains(id)));
        if owning_proxy_replayed && owned_upstreams_replayed && owned_plugins_replayed {
            replay.push(spec.clone());
        } else {
            skipped_specs += 1;
        }
    }

    // Any surviving tag must name a spec this replay actually creates. A tag
    // naming an intervening spec would hand that spec resources it never
    // generated, which its own PUT/DELETE cleanup would later delete.
    let replayed_spec_ids: HashSet<&str> = replay.iter().map(|spec| spec.id.as_str()).collect();
    let mut cleared_ownership_tags = 0usize;
    for proxy in &mut missing.proxies {
        if proxy
            .api_spec_id
            .as_deref()
            .is_some_and(|spec_id| !replayed_spec_ids.contains(spec_id))
        {
            proxy.api_spec_id = None;
            cleared_ownership_tags += 1;
        }
    }
    for upstream in &mut missing.upstreams {
        if upstream
            .api_spec_id
            .as_deref()
            .is_some_and(|spec_id| !replayed_spec_ids.contains(spec_id))
        {
            upstream.api_spec_id = None;
            cleared_ownership_tags += 1;
        }
    }
    for plugin in &mut missing.plugin_configs {
        if plugin
            .api_spec_id
            .as_deref()
            .is_some_and(|spec_id| !replayed_spec_ids.contains(spec_id))
        {
            plugin.api_spec_id = None;
            cleared_ownership_tags += 1;
        }
    }

    AdditiveRollbackApiSpecPlan {
        replay,
        skipped_specs,
        cleared_ownership_tags,
    }
}

/// Test view of [`plan_additive_rollback_api_specs`]: the replayed spec ids, the
/// skipped/cleared counts, and each replayed proxy's surviving ownership tag.
#[doc(hidden)]
// External tests reach this through the lib target's `_test_support` shim.
#[allow(clippy::type_complexity)]
pub(crate) fn plan_additive_rollback_api_specs_for_test(
    snapshot: GatewayConfig,
    snapshot_specs: Vec<ApiSpec>,
    current: GatewayConfig,
    current_spec_ids: Vec<String>,
) -> (Vec<String>, usize, usize, Vec<(String, Option<String>)>) {
    let snapshot_payload = restore_payload_from_config(snapshot);
    let (_, mut missing) = intervening_clear_recovery_candidate(&snapshot_payload, &current);
    let plan = plan_additive_rollback_api_specs(
        &snapshot_specs,
        &snapshot_payload,
        &current_spec_ids.into_iter().collect(),
        &mut missing,
    );
    (
        plan.replay.iter().map(|spec| spec.id.clone()).collect(),
        plan.skipped_specs,
        plan.cleared_ownership_tags,
        missing
            .proxies
            .iter()
            .map(|proxy| (proxy.id.clone(), proxy.api_spec_id.clone()))
            .collect(),
    )
}

/// Finalize a failed restore. Attempts a best-effort rollback to the pre-restore
/// snapshot, records the audit event, and builds the operator-facing `500`
/// response. Shared by the delete-failure and import-failure paths so both roll
/// back identically. The caller always holds a snapshot here — restore aborts
/// with `503` before touching durable state when one cannot be captured — so
/// there is no "rollback unavailable" branch.
async fn finish_failed_restore(
    state: &AdminState,
    db: Arc<dyn DatabaseBackend>,
    actor: &AuditActor,
    namespace: &str,
    restore_errors: Vec<String>,
    snapshot: &RestoreSnapshot,
    guard: &mut MtlsDnsAdmissionGuardLifecycle,
) -> Response<Full<Bytes>> {
    let guard_owner = guard.guard_owner().to_string();
    let operation = guard.operation();
    let (mut rollback_status, mut rollback_errors) = match operation
        .run_restore_rollback(rollback_failed_restore(
            db.as_ref(),
            namespace,
            snapshot,
            &guard_owner,
        ))
        .await
    {
        Ok(()) => ("completed", None),
        Err(errors) => {
            error!(
                namespace = %namespace,
                error_count = errors.len(),
                detail_withheld = true,
                "Restore: rollback failed"
            );
            ("incomplete", Some(errors))
        }
    };
    // A failed rollback leaves a cleared, partially imported, or partially
    // replayed namespace: retain the durable fence (as the unknown-outcome
    // clear path does) instead of admitting writes over it (issue #7032).
    let fence_retained = !guard.restore_phase_allows_release();
    if fence_retained {
        error!(
            namespace = %namespace,
            "Restore: rollback incomplete; namespace admission guard retained for manual recovery"
        );
        rollback_status = "incomplete";
        rollback_errors
            .get_or_insert_with(Vec::new)
            .push(RESTORE_ADMISSION_GUARD_RETAINED_MESSAGE.to_string());
    } else if let Err(_error) = guard.release().await {
        error_persistence_failure_redacted("restore_rollback_guard_release");
        rollback_status = "incomplete";
        rollback_errors
            .get_or_insert_with(Vec::new)
            .push("failed to release restore admission guard".to_string());
    }

    let event = audit::AuditEvent::new(
        actor,
        "restore",
        "gateway_config",
        namespace,
        namespace,
        audit::update_diff(
            json!({"replaced_namespace": namespace}),
            json!({"rollback": rollback_status}),
        ),
    )
    .with_outcome(audit::AuditOutcome::Failure);
    if let Err(error) = audit::record(state.admin_audit_enabled, db.clone(), event).await {
        log_audit_enqueue_failure(&error);
    }

    // An incomplete rollback gets no wake: a half-restored namespace must not
    // reach the data planes any sooner than the periodic poll takes it there.
    if rollback_status == "completed" {
        state.wake_control_plane_after_restore_error(namespace);
    }

    let error_message = match rollback_status {
        "completed" => "Restore failed; restore rolled back and prior config retained",
        // "incomplete"
        _ if fence_retained => {
            "Restore failed and rollback of prior config was incomplete; the namespace admission guard was retained and manual recovery is required."
        }
        _ => "Restore failed and rollback of prior config was incomplete; manual recovery required",
    };

    let mut response = json!({
        "error": error_message,
        "restore_errors": restore_errors,
        "rollback": rollback_status,
    });
    if let Some(rollback_errors) = rollback_errors {
        response["rollback_errors"] = json!(rollback_errors);
    }

    // When rollback completed, api_specs were restored from the recovery
    // snapshot alongside config resources. Only report a residual gap when
    // rollback was incomplete and the prior namespace carried specs.
    if rollback_status != "completed" && snapshot.api_specs_total() > 0 {
        let total = snapshot.api_specs_total();
        warn!(
            namespace = %namespace,
            api_spec_count = total,
            "Restore: incomplete rollback may have left api_specs unrestored; verify with GET /api-specs"
        );
        response["api_specs_not_restored"] = json!(total);
        let note = format!(
            "{total} API spec(s) were present before restore and may not have been recovered after incomplete rollback. Verify with GET /api-specs and re-submit originals via POST /api-specs if missing."
        );
        response["api_specs_note"] = json!(note);
    }

    json_response(StatusCode::INTERNAL_SERVER_ERROR, &response)
}

/// Recover a clear that completed after namespace admission expired without
/// deleting resources committed by the intervening lease owner. Current IDs
/// win, the combined transaction-log schema graph is validated, and only
/// snapshot resources that are still absent are replayed.
async fn finish_failed_restore_after_intervening_clear(
    state: &AdminState,
    db: Arc<dyn DatabaseBackend>,
    actor: &AuditActor,
    namespace: &str,
    restore_errors: Vec<String>,
    snapshot: &RestoreSnapshot,
    guard: &mut MtlsDnsAdmissionGuardLifecycle,
) -> Response<Full<Bytes>> {
    let guard_owner = guard.guard_owner().to_string();
    let operation = guard.operation();
    let (mut rollback_status, mut rollback_errors) = match operation
        .run_restore_rollback(restore_snapshot_after_intervening_clear(
            state,
            db.as_ref(),
            namespace,
            snapshot,
            &guard_owner,
        ))
        .await
    {
        Ok(()) => ("completed", None),
        Err(errors) => {
            error!(
                namespace = %namespace,
                error_count = errors.len(),
                detail_withheld = true,
                "Restore: additive rollback after an intervening clear failed"
            );
            ("incomplete", Some(errors))
        }
    };
    // As in `finish_failed_restore`: a failed additive rollback retains the
    // durable fence for operator recovery (issue #7032).
    let fence_retained = !guard.restore_phase_allows_release();
    if fence_retained {
        error!(
            namespace = %namespace,
            "Restore: additive rollback incomplete; namespace admission guard retained for manual recovery"
        );
        rollback_status = "incomplete";
        rollback_errors
            .get_or_insert_with(Vec::new)
            .push(RESTORE_ADMISSION_GUARD_RETAINED_MESSAGE.to_string());
    } else if let Err(_error) = guard.release().await {
        error_persistence_failure_redacted("restore_additive_rollback_guard_release");
        rollback_status = "incomplete";
        rollback_errors
            .get_or_insert_with(Vec::new)
            .push("failed to release restore admission guard".to_string());
    }

    let event = audit::AuditEvent::new(
        actor,
        "restore",
        "gateway_config",
        namespace,
        namespace,
        audit::update_diff(
            json!({"replaced_namespace": namespace}),
            json!({"rollback": rollback_status}),
        ),
    )
    .with_outcome(audit::AuditOutcome::Failure);
    if let Err(error) = audit::record(state.admin_audit_enabled, db, event).await {
        log_audit_enqueue_failure(&error);
    }

    if rollback_status == "completed" {
        state.wake_control_plane_after_restore_error(namespace);
    }

    let mut response = json!({
        "error": if rollback_status == "completed" {
            "Restore lost namespace admission during clear; prior and intervening config resources were preserved"
        } else if fence_retained {
            "Restore lost namespace admission during clear and additive rollback was incomplete; the namespace admission guard was retained and manual recovery is required."
        } else {
            "Restore lost namespace admission during clear and additive rollback was incomplete; manual recovery required"
        },
        "restore_errors": restore_errors,
        "rollback": rollback_status,
    });
    if let Some(errors) = rollback_errors {
        response["rollback_errors"] = json!(errors);
    }
    if rollback_status != "completed" && snapshot.api_specs_total() > 0 {
        response["api_specs_not_restored"] = json!(snapshot.api_specs_total());
        response["api_specs_note"] = json!(format!(
            "{} pre-restore API spec(s) may be missing after incomplete additive rollback. API specs committed by the intervening writer were not deleted. Verify with GET /api-specs.",
            snapshot.api_specs_total()
        ));
    }
    json_response(StatusCode::INTERNAL_SERVER_ERROR, &response)
}

/// Finalize a restore whose atomic clear definitively aborted.
async fn finish_atomic_delete_failure(
    state: &AdminState,
    db: Arc<dyn DatabaseBackend>,
    actor: &AuditActor,
    namespace: &str,
    clear_error: String,
    guard: &mut MtlsDnsAdmissionGuardLifecycle,
) -> Response<Full<Bytes>> {
    if let Err(_error) = guard.release().await {
        error_persistence_failure_redacted("restore_guard_release_after_clear_abort");
    }
    let event = audit::AuditEvent::new(
        actor,
        "restore",
        "gateway_config",
        namespace,
        namespace,
        audit::update_diff(
            json!({"replaced_namespace": namespace}),
            json!({"rollback": "not_needed"}),
        ),
    )
    .with_outcome(audit::AuditOutcome::Failure);
    if let Err(error) = audit::record(state.admin_audit_enabled, db.clone(), event).await {
        log_audit_enqueue_failure(&error);
    }

    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({
            "error": "Restore failed while clearing existing config; the clear is atomic, so the prior config was retained",
            "restore_errors": [clear_error],
            "rollback": "not_needed",
        }),
    )
}

async fn finish_unknown_atomic_delete_failure(
    state: &AdminState,
    db: Arc<dyn DatabaseBackend>,
    actor: &AuditActor,
    namespace: &str,
    clear_error: String,
    guard: &MtlsDnsAdmissionGuardLifecycle,
) -> Response<Full<Bytes>> {
    guard.retain_restore_cleared();
    let event = audit::AuditEvent::new(
        actor,
        "restore",
        "gateway_config",
        namespace,
        namespace,
        audit::update_diff(
            json!({"replaced_namespace": namespace}),
            json!({"rollback": "unknown_outcome"}),
        ),
    )
    .with_outcome(audit::AuditOutcome::UnknownOutcome);
    if let Err(error) = audit::record(state.admin_audit_enabled, db, event).await {
        log_audit_enqueue_failure(&error);
    }

    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({
            "error": "Restore failed while clearing existing config; the atomic clear outcome could not be verified. The namespace admission guard was retained and manual recovery is required.",
            "restore_errors": [clear_error],
            "rollback": "unknown_outcome",
        }),
    )
}

/// Allowed credential types for consumer authentication plugins.
pub const ALLOWED_CREDENTIAL_TYPES: &[&str] =
    &["basicauth", "keyauth", "jwt", "hmac_auth", "mtls_auth"];

fn normalize_credential_set(cred_value: Value) -> Result<Value, Box<Response<Full<Bytes>>>> {
    match cred_value {
        Value::Object(_) => Ok(Value::Array(vec![cred_value])),
        Value::Array(entries) if entries.is_empty() => Err(Box::new(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": "Credential set must contain at least one entry"}),
        ))),
        Value::Array(entries) if entries.iter().all(Value::is_object) => Ok(Value::Array(entries)),
        Value::Array(_) => Err(Box::new(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": "Credential set entries must be JSON objects"}),
        ))),
        _ => Err(Box::new(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": "Credential set must be a JSON object or array of JSON objects"}),
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_update_credentials(
    state: &AdminState,
    actor: &AuditActor,
    consumer_id: &str,
    cred_type: &str,
    body: &[u8],
    namespace: &str,
    apply_mode: LiveApplyMode,
    if_match: Option<&preconditions::IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };

    if let Err(resp) = validate_path_resource_id(consumer_id) {
        return Ok(*resp);
    }

    if !ALLOWED_CREDENTIAL_TYPES.contains(&cred_type) {
        return Ok(invalid_credential_type_response(cred_type));
    }

    let db = match require_db(state) {
        Ok(db) => db,
        Err(resp) => return Ok(*resp),
    };
    let mut cred_value = match parse_json_value(body) {
        Ok(value) => value,
        Err(resp) => return Ok(*resp),
    };
    cred_value = match normalize_credential_set(cred_value) {
        Ok(value) => value,
        Err(resp) => return Ok(*resp),
    };
    if let Err(resp) = hash_credential_if_needed(cred_type, &mut cred_value) {
        return Ok(*resp);
    }
    let namespace_admission =
        match acquire_credential_namespace_admission(db.clone(), namespace).await {
            Ok(guard) => guard,
            Err(response) => return Ok(response),
        };
    let response = with_mtls_dns_admission_guard(db.clone(), namespace, |admission| async move {
        if let Err(_error) = namespace_admission.ensure_held() {
            warn_persistence_failure_redacted("credential_namespace_admission_before_update_read");
            return mtls_dns_admission_unavailable_response();
        }
        let mode = BatchConfigWriteMode::GuardedAdmission {
            guard_owner: admission.guard_owner().to_string(),
        };
        let mut consumer =
            match load_consumer_in_namespace(db.as_ref(), consumer_id, namespace).await {
                Ok(consumer) => consumer,
                Err(resp) => return *resp,
            };
        if let Some(refusal) =
            crud::consumer_if_match_refusal(state, if_match, consumer_id, &consumer)
        {
            return refusal;
        }
        let before = consumer.clone();
        consumer
            .credentials
            .insert(cred_type.to_string(), cred_value);
        consumer.normalize_fields();

        if let Err(field_errors) = consumer.validate_fields() {
            return invalid_credential_fields_response(&field_errors);
        }
        if let Some(normalized_credential) = consumer.credentials.get(cred_type)
            && let Err(resp) = ensure_credential_unique(
                db.as_ref(),
                namespace,
                consumer_id,
                cred_type,
                normalized_credential,
            )
            .await
        {
            return *resp;
        }
        if cred_type == "mtls_auth"
            && let Err(resp) =
                ensure_mtls_consumer_candidate(db.as_ref(), namespace, &consumer).await
        {
            return *resp;
        }
        let response = persist_consumer_update(
            db.clone(),
            consumer.clone(),
            &before,
            StatusCode::OK,
            &mode,
            &admission,
            namespace_admission,
        )
        .await;
        if response.status().is_success() {
            let event = audit::AuditEvent::new(
                actor,
                "update_credentials",
                "consumer_credentials",
                consumer_id,
                namespace,
                audit::credential_update_diff(
                    cred_type,
                    crud::consumer_audit_body(&before),
                    crud::consumer_audit_body(&consumer),
                ),
            );
            if let Err(error) = audit::record(state.admin_audit_enabled, db.clone(), event).await {
                log_audit_enqueue_failure(&error);
            }
        }
        response
    })
    .await;
    Ok(state
        .complete_live_config_mutation_after_commit_boxed(
            namespace,
            _write_permit,
            response,
            apply_mode,
        )
        .await)
}

async fn handle_delete_credentials(
    state: &AdminState,
    actor: &AuditActor,
    consumer_id: &str,
    cred_type: &str,
    namespace: &str,
    apply_mode: LiveApplyMode,
    if_match: Option<&preconditions::IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };

    if let Err(resp) = validate_path_resource_id(consumer_id) {
        return Ok(*resp);
    }

    let db = match require_db(state) {
        Ok(db) => db,
        Err(resp) => return Ok(*resp),
    };
    let namespace_admission =
        match acquire_credential_namespace_admission(db.clone(), namespace).await {
            Ok(guard) => guard,
            Err(response) => return Ok(response),
        };
    let response = with_mtls_dns_admission_guard(db.clone(), namespace, |admission| async move {
        if let Err(_error) = namespace_admission.ensure_held() {
            warn_persistence_failure_redacted("credential_namespace_admission_before_delete_read");
            return mtls_dns_admission_unavailable_response();
        }
        let mode = BatchConfigWriteMode::GuardedAdmission {
            guard_owner: admission.guard_owner().to_string(),
        };
        let mut consumer =
            match load_consumer_in_namespace(db.as_ref(), consumer_id, namespace).await {
                Ok(consumer) => consumer,
                Err(resp) => return *resp,
            };
        if let Some(refusal) =
            crud::consumer_if_match_refusal(state, if_match, consumer_id, &consumer)
        {
            return refusal;
        }
        // Whole-Consumer PUT preserves credential types the ordinary response
        // projection hides, so this route is the only way to remove them. It
        // therefore also accepts an unknown/custom type that the Consumer
        // actually stores; an unknown type it does not store stays a 400, so
        // no new credential-type namespace is opened. Known types keep their
        // idempotent delete regardless of whether an entry is present.
        if !ALLOWED_CREDENTIAL_TYPES.contains(&cred_type)
            && !consumer.credentials.contains_key(cred_type)
        {
            return invalid_credential_type_response(cred_type);
        }
        let before = consumer.clone();
        consumer.credentials.remove(cred_type);
        let response = persist_consumer_update(
            db.clone(),
            consumer.clone(),
            &before,
            StatusCode::NO_CONTENT,
            &mode,
            &admission,
            namespace_admission,
        )
        .await;
        if response.status().is_success() {
            let event = audit::AuditEvent::new(
                actor,
                "delete_credentials",
                "consumer_credentials",
                consumer_id,
                namespace,
                audit::credential_update_diff(
                    cred_type,
                    crud::consumer_audit_body(&before),
                    crud::consumer_audit_body(&consumer),
                ),
            );
            if let Err(error) = audit::record(state.admin_audit_enabled, db.clone(), event).await {
                log_audit_enqueue_failure(&error);
            }
        }
        response
    })
    .await;
    Ok(state
        .complete_live_config_mutation_after_commit_boxed(
            namespace,
            _write_permit,
            response,
            apply_mode,
        )
        .await)
}

/// POST /consumers/:id/credentials/:type — Append a credential entry for zero-downtime rotation.
#[allow(clippy::too_many_arguments)]
async fn handle_append_credential(
    state: &AdminState,
    actor: &AuditActor,
    consumer_id: &str,
    cred_type: &str,
    body: &[u8],
    namespace: &str,
    apply_mode: LiveApplyMode,
    if_match: Option<&preconditions::IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };

    if let Err(resp) = validate_path_resource_id(consumer_id) {
        return Ok(*resp);
    }

    if !ALLOWED_CREDENTIAL_TYPES.contains(&cred_type) {
        return Ok(invalid_credential_type_response(cred_type));
    }

    let db = match require_db(state) {
        Ok(db) => db,
        Err(resp) => return Ok(*resp),
    };
    let mut new_cred = match parse_json_value(body) {
        Ok(value) => value,
        Err(resp) => return Ok(*resp),
    };
    if !new_cred.is_object() {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": "Credential entry must be a JSON object"}),
        ));
    }
    if let Err(resp) = hash_credential_if_needed(cred_type, &mut new_cred) {
        return Ok(*resp);
    }
    let namespace_admission =
        match acquire_credential_namespace_admission(db.clone(), namespace).await {
            Ok(guard) => guard,
            Err(response) => return Ok(response),
        };
    let response = with_mtls_dns_admission_guard(db.clone(), namespace, |admission| async move {
        if let Err(_error) = namespace_admission.ensure_held() {
            warn_persistence_failure_redacted("credential_namespace_admission_before_append_read");
            return mtls_dns_admission_unavailable_response();
        }
        let mode = BatchConfigWriteMode::GuardedAdmission {
            guard_owner: admission.guard_owner().to_string(),
        };
        let mut consumer =
            match load_consumer_in_namespace(db.as_ref(), consumer_id, namespace).await {
                Ok(consumer) => consumer,
                Err(resp) => return *resp,
            };
        if let Some(refusal) =
            crud::consumer_if_match_refusal(state, if_match, consumer_id, &consumer)
        {
            return refusal;
        }
        let before = consumer.clone();
        let new_value = match consumer.credentials.get(cred_type) {
            Some(Value::Array(arr)) => {
                let mut new_arr = arr.clone();
                new_arr.push(new_cred);
                Value::Array(new_arr)
            }
            _ => Value::Array(vec![new_cred]),
        };

        // A configured-but-invalid rotation ceiling is a server-side
        // configuration error: refuse the write with a response instead of
        // enforcing a silently substituted default (issue #6754).
        let limit = match max_credentials_per_type() {
            Ok(limit) => limit,
            Err(error) => {
                return json_response(StatusCode::INTERNAL_SERVER_ERROR, &json!({"error": error}));
            }
        };
        if let Value::Array(ref arr) = new_value
            && arr.len() > limit
        {
            // `arr` already holds the appended entry; report the stored count
            // the operator can see, not the refused post-append length
            // (issue #7715).
            let stored = arr.len().saturating_sub(1);
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": format!(
                    "Cannot exceed {} credentials per type (currently {}; this append would \
                     make {})",
                    limit,
                    stored,
                    arr.len()
                )}),
            );
        }
        consumer
            .credentials
            .insert(cred_type.to_string(), new_value);
        consumer.normalize_fields();

        if let Err(field_errors) = consumer.validate_fields() {
            return invalid_credential_fields_response(&field_errors);
        }
        if let Some(normalized_credential) = consumer.credentials.get(cred_type)
            && let Err(resp) = ensure_credential_unique(
                db.as_ref(),
                namespace,
                consumer_id,
                cred_type,
                normalized_credential,
            )
            .await
        {
            return *resp;
        }
        if cred_type == "mtls_auth"
            && let Err(resp) =
                ensure_mtls_consumer_candidate(db.as_ref(), namespace, &consumer).await
        {
            return *resp;
        }
        let response = persist_consumer_update(
            db.clone(),
            consumer.clone(),
            &before,
            StatusCode::OK,
            &mode,
            &admission,
            namespace_admission,
        )
        .await;
        if response.status().is_success() {
            let event = audit::AuditEvent::new(
                actor,
                "append_credential",
                "consumer_credentials",
                consumer_id,
                namespace,
                audit::credential_update_diff(
                    cred_type,
                    crud::consumer_audit_body(&before),
                    crud::consumer_audit_body(&consumer),
                ),
            );
            if let Err(error) = audit::record(state.admin_audit_enabled, db.clone(), event).await {
                log_audit_enqueue_failure(&error);
            }
        }
        response
    })
    .await;
    Ok(state
        .complete_live_config_mutation_after_commit_boxed(
            namespace,
            _write_permit,
            response,
            apply_mode,
        )
        .await)
}

/// DELETE /consumers/:id/credentials/:type/:index — Remove a specific credential entry by index.
///
/// The index is a position in the array the caller last read, and every entry
/// reads back redacted, so an index alone cannot say which credential the
/// caller meant once another writer has appended or removed one. `If-Match`
/// with the Consumer's `ETag` from that read pins the array: it is compared
/// under the namespace admission lease, so a changed Consumer is refused with
/// `412` and nothing is removed (issue #7393).
#[allow(clippy::too_many_arguments)]
async fn handle_delete_credential_by_index(
    state: &AdminState,
    actor: &AuditActor,
    consumer_id: &str,
    cred_type: &str,
    index_str: &str,
    namespace: &str,
    apply_mode: LiveApplyMode,
    if_match: Option<&preconditions::IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };

    if let Err(resp) = validate_path_resource_id(consumer_id) {
        return Ok(*resp);
    }

    if !ALLOWED_CREDENTIAL_TYPES.contains(&cred_type) {
        return Ok(invalid_credential_type_response(cred_type));
    }

    let index: usize = match index_str.parse() {
        Ok(i) => i,
        Err(_) => {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": "Invalid credential index — must be a non-negative integer"}),
            ));
        }
    };

    let db = match require_db(state) {
        Ok(db) => db,
        Err(resp) => return Ok(*resp),
    };
    let namespace_admission =
        match acquire_credential_namespace_admission(db.clone(), namespace).await {
            Ok(guard) => guard,
            Err(response) => return Ok(response),
        };
    let response = with_mtls_dns_admission_guard(db.clone(), namespace, |admission| async move {
        if let Err(_error) = namespace_admission.ensure_held() {
            warn_persistence_failure_redacted(
                "credential_namespace_admission_before_indexed_delete_read",
            );
            return mtls_dns_admission_unavailable_response();
        }
        let mode = BatchConfigWriteMode::GuardedAdmission {
            guard_owner: admission.guard_owner().to_string(),
        };
        let mut consumer =
            match load_consumer_in_namespace(db.as_ref(), consumer_id, namespace).await {
                Ok(consumer) => consumer,
                Err(resp) => return *resp,
            };
        if let Some(refusal) =
            crud::consumer_if_match_refusal(state, if_match, consumer_id, &consumer)
        {
            return refusal;
        }
        let before = consumer.clone();
        let cred_value = match consumer.credentials.get_mut(cred_type) {
            Some(value) => value,
            None => {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({"error": format!("No '{}' credentials found", cred_type)}),
                );
            }
        };

        match cred_value {
            Value::Array(arr) => {
                if index >= arr.len() {
                    return json_response(
                        StatusCode::NOT_FOUND,
                        &json!({"error": format!(
                            "Credential index {} out of range (have {} entries)",
                            index, arr.len()
                        )}),
                    );
                }
                arr.remove(index);
                if arr.is_empty() {
                    consumer.credentials.remove(cred_type);
                }
            }
            _ => {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({"error": format!("No '{}' credentials found", cred_type)}),
                );
            }
        }

        let response = persist_consumer_update(
            db.clone(),
            consumer.clone(),
            &before,
            StatusCode::OK,
            &mode,
            &admission,
            namespace_admission,
        )
        .await;
        if response.status().is_success() {
            let event = audit::AuditEvent::new(
                actor,
                "delete_credential",
                "consumer_credentials",
                consumer_id,
                namespace,
                audit::credential_update_diff(
                    cred_type,
                    crud::consumer_audit_body(&before),
                    crud::consumer_audit_body(&consumer),
                ),
            );
            if let Err(error) = audit::record(state.admin_audit_enabled, db.clone(), event).await {
                log_audit_enqueue_failure(&error);
            }
        }
        response
    })
    .await;
    Ok(state
        .complete_live_config_mutation_after_commit_boxed(
            namespace,
            _write_permit,
            response,
            apply_mode,
        )
        .await)
}

// ---- Gateway trust bundles (issue #3727) ----

/// `GET /gateway-trust/status` — namespace trust state that reached the live
/// publication boundary, plus process-wide load/convergence counters.
///
/// Redaction contract: the payload carries the trust domain (already public
/// configuration), authority COUNTS, the monotonic revision, timestamps, and a
/// bounded failure-reason enum. It never carries PEM/DER/JWKS bytes, key ids,
/// secret or provider URIs, or any unbounded identifier — an operator can see
/// that a rotation converged without being handed the material.
async fn handle_gateway_trust_status(
    state: &AdminState,
    namespace: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let process = crate::config::gateway_trust::observability_snapshot();
    if state.db.is_none() {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "No database"}),
        ));
    }

    // Read the per-namespace snapshot recorded at the SAME ArcSwap boundary as
    // the live configuration. Reading the database here would let a freshly
    // committed (or invalid out-of-band) revision appear as published before
    // the poller had validated and swapped it, while an unrelated increment of
    // the process-wide counter made the two values look converged.
    let published = crate::config::gateway_trust::published_namespace_state(namespace);
    let generation = published
        .as_ref()
        .map(|state| state.generation.clone())
        .unwrap_or_else(|| crate::config::gateway_trust::published_namespace_generation(namespace));
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "namespace": namespace,
            "configured": published.is_some(),
            // Distinguishes "this namespace has no trust record" from "this
            // process cannot know whether it has one" (issue #3727). Only the
            // database-mode backup bootstrap produces the latter, and it is a
            // fail-closed state: gateway-to-mesh identity is refused while it
            // holds. Carries no material and no path — one boolean.
            "authority_unresolved": state
                .proxy_state
                .as_ref()
                .is_some_and(ProxyState::gateway_trust_authority_is_unresolved),
            "generation": generation,
            "bundle": published.map(|state| state.bundle),
            "process": process,
        }),
    ))
}

// ---- Plugin CRUD ----

async fn handle_list_plugin_types() -> Result<Response<Full<Bytes>>, hyper::Error> {
    Ok(json_response(
        StatusCode::OK,
        &json!(plugins::available_plugins()),
    ))
}

pub(crate) fn plugin_validation_http_client(
    state: &AdminState,
) -> Result<plugins::PluginHttpClient, String> {
    if let Some(proxy_state) = state.proxy_state.as_ref() {
        return Ok(proxy_state.plugin_http_client.clone());
    }
    let compression_policy = crate::config::CompressionAdmissionPolicy::from_process_env()?;
    Ok({
        // No ProxyState (e.g. control plane): build a validation client that
        // still carries the configured backend IP policy, so a plugin whose
        // endpoint resolves to a denied literal IP is rejected at the admin
        // boundary instead of being accepted here and rejected later by DPs.
        // The real-IP header is also safe to resolve from this CP: ConfigSync
        // rejects every DP that does not advertise the same effective value
        // before any snapshot can be distributed.
        //
        // Compression codec gates and the request-body ceiling must also
        // match serving PluginCache admission so CP cannot accept a
        // max_decompressed_request_size that DPs later reject.
        plugins::PluginHttpClient::default_with_backend_allow_ips(state.backend_allow_ips.clone())
            .with_real_ip_header(crate::config::env_config::resolve_real_ip_header())
            .with_compression_admission_policy(compression_policy)
    })
}

/// Collect plugin-name and plugin-definition admission errors for an
/// operator-provided set of `PluginConfig` rows.
///
/// Shared by `POST /batch` and `POST /restore` so the two cannot drift. The
/// checks are deliberately unconditional: an `enabled: false` row with an
/// unknown plugin name, an invalid trigger, or a denied config-graph policy
/// would otherwise be persisted and then be impossible to enable, because
/// every other write path validates it. This is the admission contract only —
/// the runtime pipeline keeps its intentional disabled-plugin construction
/// short circuit, so full schema validation still applies to enabled rows.
///
/// Runs on the plugin-validation lane: construction compiles patterns, and a
/// batch may carry many rows.
pub(crate) async fn collect_plugin_config_admission_errors(
    state: &AdminState,
    plugin_configs: &[PluginConfig],
    validation_errors: &mut Vec<String>,
) {
    // Built once: on a control plane (no `ProxyState`) this constructs a fresh
    // validation client, and restore admits payloads with far more plugin rows
    // than a batch write.
    let http_client = match plugin_validation_http_client(state) {
        Ok(client) => client,
        Err(error) => {
            validation_errors.push(error);
            return;
        }
    };
    if plugin_configs.is_empty() {
        return;
    }
    let backend_allow_ips = state.backend_allow_ips.clone();
    let plugin_configs = plugin_configs.to_vec();
    match pattern_admission::run_plugin_validation(move || {
        let mut errors = Vec::new();
        collect_plugin_config_admission_errors_with(
            &http_client,
            &backend_allow_ips,
            // Submitted routes are weighed with the whole namespace by the
            // plugin-graph check; here only the rows' own patterns are.
            &[],
            &plugin_configs,
            &mut errors,
        );
        errors
    })
    .await
    {
        Ok(errors) => validation_errors.extend(errors),
        Err(error) => validation_errors.push(error),
    }
}

/// [`collect_plugin_config_admission_errors`] with an explicit validation
/// client and egress policy, so restore admission (and the offline
/// `validate --backup` check) can run it without an `AdminState`.
///
/// The patterns of enabled rows, and those of `routes` with a regex
/// `listen_path`, draw on one budget per namespace. Restore passes the whole
/// prospective namespace, so an over-budget backup is refused before anything is
/// cleared.
pub(crate) fn collect_plugin_config_admission_errors_with(
    http_client: &plugins::PluginHttpClient,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
    routes: &[Proxy],
    plugin_configs: &[PluginConfig],
    validation_errors: &mut Vec<String>,
) {
    let mut pattern_budgets = NamespacePatternBudgets::default();
    for route in routes {
        if let Some(pattern) = route.anchored_regex_listen_path()
            && let Err(err) = pattern_budgets.charge_route(&route.namespace, &pattern)
        {
            validation_errors.push(format!("Proxy '{}': listen_path: {}", route.id, err));
        }
    }
    let known_plugins = plugins::available_plugins();
    for plugin_config in plugin_configs {
        if !known_plugins.contains(&plugin_config.plugin_name.as_str()) {
            validation_errors.push(format!(
                "PluginConfig '{}': unknown plugin name '{}'",
                plugin_config.id, plugin_config.plugin_name
            ));
            // The definition check below would report the same unknown name
            // a second time (issue #7216).
            continue;
        }
        let validate = || {
            if crate::plugins::transaction_log_schema::participates_in_config_graph(plugin_config) {
                // Constructed later, with the log schemas of its namespace.
                validate_plugin_config_rules(plugin_config)?;
                crate::plugins::validate_plugin_config_policy_only(
                    &plugin_config.plugin_name,
                    &plugin_config.config,
                    backend_allow_ips,
                )
            } else {
                validate_plugin_config_definition(plugin_config, http_client.clone())
            }
        };
        // No gateway compiles the patterns of a disabled row, and a single write
        // does not count them either: counted here, they would make a backup of
        // a running namespace impossible to restore.
        let validated = if plugin_config.enabled {
            pattern_budgets.run(&plugin_config.namespace, validate)
        } else {
            validate()
        };
        if let Err(err) = validated {
            validation_errors.push(format!(
                "PluginConfig '{}': invalid config: {}",
                plugin_config.id, err
            ));
        } else if plugin_config.enabled {
            // Managed JWKS references must name an existing, usable record
            // (issue #7277), exactly like a single `POST /plugins/config`.
            for err in crate::plugins::utils::jwks_store::plugin_managed_jwks_source_errors(
                &plugin_config.plugin_name,
                &plugin_config.config,
            ) {
                validation_errors.push(format!(
                    "PluginConfig '{}': invalid config: {}",
                    plugin_config.id, err
                ));
            }
        }
    }
}

/// Managed JWKS references (`managed://jwks/<id>#jwks`) an enabled plugin
/// write carries must name a record that exists in this node's managed TLS
/// store and holds a usable key set (issue #7277). The admin node is the one
/// `/admin/tls/jwks` writes land on, so the check is authoritative here even
/// in CP mode. Reads the store on the blocking pool.
pub(crate) async fn managed_jwks_source_admission_errors(pc: &PluginConfig) -> Vec<String> {
    if !pc.enabled
        || !crate::plugins::utils::jwks_store::plugin_may_reference_managed_jwks(&pc.plugin_name)
    {
        return Vec::new();
    }
    let plugin_name = pc.plugin_name.clone();
    let config = pc.config.clone();
    tokio::task::spawn_blocking(move || {
        crate::plugins::utils::jwks_store::plugin_managed_jwks_source_errors(&plugin_name, &config)
    })
    .await
    .unwrap_or_else(|_| vec!["managed JWKS source check did not complete".to_string()])
}

pub(crate) fn validate_plugin_config_definition(
    pc: &PluginConfig,
    http_client: plugins::PluginHttpClient,
) -> Result<(), String> {
    validate_plugin_config_rules(pc)?;
    if !pc.enabled {
        return Ok(());
    }
    plugins::validate_plugin_config_with_http_client(&pc.plugin_name, &pc.config, http_client)
}

/// The part of [`validate_plugin_config_definition`] that does not construct the
/// plugin, for a config whose construction needs a log schema.
pub(crate) fn validate_plugin_config_rules(pc: &PluginConfig) -> Result<(), String> {
    let known_plugins = plugins::available_plugins();
    if !known_plugins.contains(&pc.plugin_name.as_str()) {
        return Err(format!(
            "Unknown plugin name '{}'. Available plugins: {:?}",
            pc.plugin_name, known_plugins
        ));
    }
    // The execution trigger is a generic per-instance field, so it is validated
    // even for a disabled config: enabling later must not be the first time an
    // unbounded regex or malformed CIDR is seen.
    if let Some(trigger) = pc.trigger.as_ref() {
        trigger.validate()?;
    }
    // Native librdkafka keys are refused even on a disabled row, so a stored
    // config can never carry one (issue #6539).
    if let Some(error) =
        plugins::kafka_logging::disabled_config_native_key_refusal(&pc.plugin_name, &pc.config)
    {
        return Err(error);
    }
    if !pc.enabled {
        return Ok(());
    }
    crate::fips::policy::check_plugin_config(pc).map_err(|error| format!("FIPS policy: {error}"))
}

// ---- Metrics ----

use std::sync::{Mutex, OnceLock};

/// Process-global cache for the metrics JSON response.
static METRICS_CACHE: OnceLock<arc_swap::ArcSwap<Option<(Instant, Bytes)>>> = OnceLock::new();
static METRICS_CACHE_REFRESH: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
static RUNTIME_METRICS_CACHE: OnceLock<arc_swap::ArcSwap<Option<(Instant, Bytes)>>> =
    OnceLock::new();
static RUNTIME_METRICS_CACHE_REFRESH: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn metrics_cache() -> &'static arc_swap::ArcSwap<Option<(Instant, Bytes)>> {
    METRICS_CACHE.get_or_init(|| arc_swap::ArcSwap::new(Arc::new(None)))
}

fn metrics_cache_refresh() -> &'static tokio::sync::Mutex<()> {
    METRICS_CACHE_REFRESH.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn runtime_metrics_cache() -> &'static arc_swap::ArcSwap<Option<(Instant, Bytes)>> {
    RUNTIME_METRICS_CACHE.get_or_init(|| arc_swap::ArcSwap::new(Arc::new(None)))
}

fn runtime_metrics_cache_refresh() -> &'static tokio::sync::Mutex<()> {
    RUNTIME_METRICS_CACHE_REFRESH.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Cache TTL for the metrics response.
const METRICS_CACHE_TTL: Duration = Duration::from_secs(5);

async fn handle_metrics(state: &AdminState) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let cache = metrics_cache();
    let cached = cache.load();
    if let Some((cached_at, ref bytes)) = **cached
        && cached_at.elapsed() < METRICS_CACHE_TTL
    {
        let resp = with_admin_security_headers(Response::builder())
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .header("X-Cache", "hit")
            .body(Full::new(bytes.clone()))
            .unwrap_or_else(|_| admin_builder_failure_response());
        return Ok(resp);
    }

    // Single-flight refresh: serialize cache-miss rebuilds so concurrent
    // scrapes wait for one collection instead of stampeding.
    let _refresh_guard = metrics_cache_refresh().lock().await;
    let cached = cache.load();
    if let Some((cached_at, ref bytes)) = **cached
        && cached_at.elapsed() < METRICS_CACHE_TTL
    {
        let resp = with_admin_security_headers(Response::builder())
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .header("X-Cache", "hit")
            .body(Full::new(bytes.clone()))
            .unwrap_or_else(|_| admin_builder_failure_response());
        return Ok(resp);
    }

    let metrics = build_metrics(state);
    let body_str = match serde_json::to_string(&metrics) {
        Ok(json) => json,
        Err(err) => {
            error!(error = %err, "failed to serialize /admin/metrics response");
            return Ok(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "Failed to serialize admin metrics"}),
            ));
        }
    };
    let body_bytes = Bytes::from(body_str);

    cache.store(Arc::new(Some((Instant::now(), body_bytes.clone()))));

    let resp = with_admin_security_headers(Response::builder())
        .status(StatusCode::OK)
        .header("Content-Type", "application/json")
        .header("X-Cache", "miss")
        .body(Full::new(body_bytes))
        .unwrap_or_else(|_| admin_builder_failure_response());
    Ok(resp)
}

/// Build the typed `/admin/metrics` payload from live admin state.
///
/// `gateway.config_source_status` is derived from a lock-free
/// [`AdminState::db_available`] snapshot — never from a per-request DB probe.
pub fn build_metrics(state: &AdminState) -> metrics::AdminMetrics {
    let database_polling = if state.mode == "database" || state.mode == "cp" {
        crate::plugins::prometheus_metrics::global_registry().database_delta_poll_metrics_snapshot()
    } else {
        None
    };
    let db_available = state
        .db_available
        .as_ref()
        .map(|flag| flag.load(Ordering::Relaxed));
    metrics::build_admin_metrics(
        &state.mode,
        db_available,
        state.proxy_state.as_ref(),
        database_polling,
    )
}

async fn handle_metrics_runtime(state: &AdminState) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let ttl_ms = state
        .proxy_state
        .as_ref()
        .map(|ps| ps.env_config.runtime_metrics_cache_ttl_ms)
        .unwrap_or_else(|| crate::runtime_metrics::global_ref().cache_ttl_ms());
    let ttl = Duration::from_millis(ttl_ms);
    let cache = runtime_metrics_cache();
    let cached = cache.load();
    if let Some((cached_at, ref bytes)) = **cached
        && cached_at.elapsed() < ttl
    {
        let resp = with_admin_security_headers(Response::builder())
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .header("X-Cache", "hit")
            .body(Full::new(bytes.clone()))
            .unwrap_or_else(|_| admin_builder_failure_response());
        return Ok(resp);
    }

    let _refresh_guard = runtime_metrics_cache_refresh().lock().await;
    let cached = cache.load();
    if let Some((cached_at, ref bytes)) = **cached
        && cached_at.elapsed() < ttl
    {
        let resp = with_admin_security_headers(Response::builder())
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .header("X-Cache", "hit")
            .body(Full::new(bytes.clone()))
            .unwrap_or_else(|_| admin_builder_failure_response());
        return Ok(resp);
    }

    let snapshot = crate::runtime_metrics::build_snapshot(&state.mode, state.proxy_state.as_ref());
    let body_str = match serde_json::to_string(&snapshot) {
        Ok(json) => json,
        Err(err) => {
            error!(error = %err, "failed to serialize /metrics/runtime response");
            return Ok(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "Failed to serialize runtime metrics"}),
            ));
        }
    };
    let body_bytes = Bytes::from(body_str);
    cache.store(Arc::new(Some((Instant::now(), body_bytes.clone()))));

    let resp = with_admin_security_headers(Response::builder())
        .status(StatusCode::OK)
        .header("Content-Type", "application/json")
        .header("X-Cache", "miss")
        .body(Full::new(body_bytes))
        .unwrap_or_else(|_| admin_builder_failure_response());
    Ok(resp)
}

// ---- Batch Create ----

/// Per-namespace test override for batch reference lookups. Empty in
/// production; the relaxed load is a no-op unless a test installs a fault.
type BatchRefFaultMap = std::collections::HashMap<String, String>;
static ANY_BATCH_REF_FAULT: AtomicBool = AtomicBool::new(false);
static BATCH_REF_FAULTS: OnceLock<Mutex<BatchRefFaultMap>> = OnceLock::new();

fn batch_ref_faults() -> std::sync::MutexGuard<'static, BatchRefFaultMap> {
    BATCH_REF_FAULTS
        .get_or_init(|| Mutex::new(BatchRefFaultMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Structural admission of the closed `POST /restore` envelope (issue #5538).
///
/// Lets the OpenAPI contract test prove that the published `RestoreRequest`
/// property inventory is exactly what serde accepts, without making the
/// crate-private payload type public. Structural admission only: this is the
/// same parse the handler runs before any deletion, not the later semantic
/// validation.
///
/// Reached through `_test_support`.
pub(crate) fn restore_envelope_admission_for_test(body: &[u8]) -> Result<(), serde_json::Error> {
    crate::util::json_object::from_json_object_slice::<RestorePayload>(body).map(|_| ())
}

/// Whether the closed `POST /batch` envelope admits `body` (issue #5565).
///
/// Same object-only parse `POST /batch` maps to `400` with
/// `{"error": "Invalid JSON body: …"}` — the restore envelope's error shape.
///
/// Reached through `_test_support`.
pub(crate) fn batch_envelope_admits_for_test(body: &[u8]) -> bool {
    crate::util::json_object::from_json_object_slice::<BatchCreateRequest>(body).is_ok()
}

/// Captures the accepted field list a derived `Deserialize` hands to
/// `deserialize_struct` before it reads any value.
///
/// Test-only support for [`restore_envelope_field_names_for_test`] and
/// [`batch_envelope_field_names_for_test`]; nothing in the serving paths
/// constructs one.
#[derive(Default)]
struct RestoreFieldNameCollector {
    fields: Vec<String>,
}

impl<'de> serde::Deserializer<'de> for &mut RestoreFieldNameCollector {
    type Error = serde::de::value::Error;

    fn deserialize_any<V>(self, _visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        Err(serde::de::Error::custom("expected a derived struct"))
    }

    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        self.fields
            .extend(fields.iter().map(|field| (*field).to_string()));
        Err(serde::de::Error::custom("field inventory collected"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct
        map enum identifier ignored_any
    }
}

/// Serde-accepted member names of the closed `POST /restore` envelope
/// (issue #5542).
///
/// The derived `Deserialize` passes its complete accepted field list to
/// `deserialize_struct` before reading any value, so capturing that slice
/// recovers the runtime inventory without a second hand-maintained manifest.
/// The OpenAPI contract test asserts set-equality against
/// `RestoreRequest.properties`, so adding a Rust member fails that test until
/// the published schema describes it.
///
/// Reached through `_test_support`.
pub(crate) fn restore_envelope_field_names_for_test() -> Vec<String> {
    serde_struct_field_names::<RestorePayload>()
}

/// Serde-accepted member names of the closed `POST /batch` envelope
/// (issue #5565).
///
/// Recovered from the derived `Deserialize` itself via the same collector
/// [`restore_envelope_field_names_for_test`] uses. The OpenAPI contract test
/// asserts set-equality against `BatchCreateRequest.properties`.
///
/// Reached through `_test_support`.
pub(crate) fn batch_envelope_field_names_for_test() -> Vec<String> {
    serde_struct_field_names::<BatchCreateRequest>()
}

fn serde_struct_field_names<T>() -> Vec<String>
where
    T: for<'de> Deserialize<'de>,
{
    let mut collector = RestoreFieldNameCollector::default();
    // The collector deliberately fails the parse once it has the inventory;
    // the captured names, not the outcome, are the result.
    let _ = T::deserialize(&mut collector);
    collector.fields
}

/// Install (or clear, with `None`) a deterministic reference-check failure
/// for `namespace`. Keyed per namespace so tests sharing a process cannot
/// perturb each other. Always clear the fault when the test finishes.
///
/// Reached through `_test_support`.
pub(crate) fn set_batch_reference_check_fault(namespace: &str, detail: Option<&str>) {
    let mut faults = batch_ref_faults();
    match detail {
        Some(detail) => {
            faults.insert(namespace.to_string(), detail.to_string());
        }
        None => {
            faults.remove(namespace);
        }
    }
    ANY_BATCH_REF_FAULT.store(!faults.is_empty(), Ordering::Release);
}

fn injected_batch_reference_check_error(namespace: &str) -> Option<anyhow::Error> {
    if !ANY_BATCH_REF_FAULT.load(Ordering::Acquire) {
        return None;
    }
    batch_ref_faults()
        .get(namespace)
        .map(|detail| anyhow::anyhow!("{detail}"))
}

/// Map a batch candidate-validation database failure onto the same retryable,
/// redacted 503 that `batch_reference_lookup` and `handle_restore` return. A
/// database outage is not a malformed payload, and a 400 tells an automated
/// caller not to retry (issues #4377, #4527).
fn batch_candidate_db_failure(error: &dyn std::fmt::Display) -> Response<Full<Bytes>> {
    json_response(StatusCode::SERVICE_UNAVAILABLE, &db_error_response(error))
}

/// Map a batch reference-check `Err` onto the same 503 body used by
/// `batch_existing_resource_conflict`. A genuine miss (`Ok(false)`) stays
/// on the 400 `validation_errors` path (issue #4377).
#[allow(clippy::result_large_err)]
fn batch_reference_lookup<T>(
    namespace: &str,
    result: Result<T, anyhow::Error>,
) -> Result<T, Response<Full<Bytes>>> {
    let result = match injected_batch_reference_check_error(namespace) {
        Some(error) => Err(error),
        None => result,
    };
    result
        .map_err(|error| json_response(StatusCode::SERVICE_UNAVAILABLE, &db_error_response(&error)))
}

/// Items covered by one round of bulk uniqueness reads. A conflict found in
/// one window ends the check without reading the windows after it.
const BATCH_UNIQUENESS_WINDOW: usize = 500;

/// Persisted upstreams read at once while checking batch proxy references.
const BATCH_UPSTREAM_READ_SIZE: usize = 20;

/// What batch admission checks on a persisted upstream that a proxy names.
struct PersistedUpstreamReference {
    api_spec_id: Option<String>,
    /// Only the subset names that some batch proxy asks for.
    subsets: HashSet<String>,
}

/// The distinct `values`, owned for a bulk read.
fn distinct_lookup_values<'a>(values: impl Iterator<Item = &'a str>) -> Vec<String> {
    values
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// The string `field` of each `cred_type` credential entry of `consumer`.
fn credential_field_values<'a>(
    consumer: &'a Consumer,
    cred_type: &str,
    field: &str,
) -> Vec<&'a str> {
    consumer
        .credential_entries(cred_type)
        .into_iter()
        .filter_map(|entry| entry.get(field).and_then(|value| value.as_str()))
        .collect()
}

/// Uniqueness checks against already-persisted resources.
///
/// Intra-batch collisions stay on `ValidationPipeline` (HTTP 400). Collisions
/// with existing rows are the same typed 409s as single-resource admission.
/// Every lookup carries the namespace predicate in the query (issue #4234).
///
/// Items are checked in windows (issue #8262). One round of bulk reads usually
/// shows that nothing in the window is stored yet. Otherwise, or when such a
/// read fails, the window runs the point checks in payload order, which alone
/// decide, word and order the outcome.
async fn batch_existing_resource_conflict(
    db: &dyn DatabaseBackend,
    namespace: &str,
    batch: &RestorePayload,
) -> Result<Option<String>, anyhow::Error> {
    for window in batch.consumers.chunks(BATCH_UNIQUENESS_WINDOW) {
        // A failed bulk read is not an answer: the point checks give it.
        if !batch_consumers_may_conflict(db, namespace, window)
            .await
            .unwrap_or(true)
        {
            continue;
        }
        for consumer in window {
            if let Some(message) = db
                .check_consumer_identity_unique(
                    namespace,
                    &consumer.id,
                    &consumer.username,
                    consumer.custom_id.as_deref(),
                    None,
                )
                .await?
            {
                return Ok(Some(message));
            }
            if let Some(message) =
                crud::check_consumer_credential_uniqueness(db, namespace, consumer, None).await?
            {
                return Ok(Some(message));
            }
        }
    }

    for window in batch.proxies.chunks(BATCH_UNIQUENESS_WINDOW) {
        let scope = batch_proxy_check_scope(db, namespace, window).await;
        for proxy in window {
            let check_route = !proxy.dispatch_kind.is_stream()
                && match &scope {
                    ProxyCheckScope::Window => true,
                    // A route without path and hosts is refused without a read.
                    ProxyCheckScope::Routes(stored) => {
                        (proxy.listen_path.is_none() && proxy.hosts.is_empty())
                            || stored.contains(&(proxy.listen_port, proxy.listen_path.clone()))
                    }
                };
            if check_route {
                match db
                    .check_listen_path_unique(
                        namespace,
                        proxy.listen_port,
                        proxy.listen_path.as_deref(),
                        &proxy.hosts,
                        None,
                    )
                    .await?
                {
                    true => {}
                    false => {
                        return Ok(Some(PROXY_ROUTE_CONFLICT_ERROR.to_string()));
                    }
                }
            }
            if matches!(scope, ProxyCheckScope::Window)
                && let Some(name) = proxy.name.as_deref()
            {
                match db.check_proxy_name_unique(namespace, name, None).await? {
                    true => {}
                    false => {
                        return Ok(Some(format!("Proxy name '{}' already exists", name)));
                    }
                }
            }
        }
    }

    for window in batch.upstreams.chunks(BATCH_UNIQUENESS_WINDOW) {
        let names = distinct_lookup_values(
            window
                .iter()
                .filter_map(|upstream| upstream.name.as_deref()),
        );
        if !db
            .any_value_stored(namespace, UniqueValue::UpstreamName, &names)
            .await
            .unwrap_or(true)
        {
            continue;
        }
        for upstream in window {
            if let Some(name) = upstream.name.as_deref() {
                match db.check_upstream_name_unique(namespace, name, None).await? {
                    true => {}
                    false => {
                        return Ok(Some(format!("Upstream name '{}' already exists", name)));
                    }
                }
            }
        }
    }

    Ok(None)
}

/// Whether any identity or credential of `window` is already stored.
async fn batch_consumers_may_conflict(
    db: &dyn DatabaseBackend,
    namespace: &str,
    window: &[Consumer],
) -> Result<bool, anyhow::Error> {
    let identities = distinct_lookup_values(
        window
            .iter()
            .flat_map(crate::config::store_policy::consumer_identity_values),
    );
    let keys = distinct_lookup_values(
        window
            .iter()
            .flat_map(|consumer| credential_field_values(consumer, "keyauth", "key")),
    );
    let mtls_identities = distinct_lookup_values(
        window
            .iter()
            .flat_map(|consumer| credential_field_values(consumer, "mtls_auth", "identity")),
    );
    for (kind, values) in [
        (UniqueValue::ConsumerIdentity, identities),
        (UniqueValue::KeyauthKey, keys),
        (UniqueValue::MtlsIdentity, mtls_identities),
    ] {
        if db.any_value_stored(namespace, kind, &values).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Which point checks one window of batch proxies needs.
enum ProxyCheckScope {
    /// Every route and name.
    Window,
    /// Only the routes in these stored buckets: routes may share a bucket when
    /// their hosts differ. No name is stored yet.
    Routes(HashSet<RouteKey>),
}

async fn batch_proxy_check_scope(
    db: &dyn DatabaseBackend,
    namespace: &str,
    window: &[Proxy],
) -> ProxyCheckScope {
    let names = distinct_lookup_values(window.iter().filter_map(|proxy| proxy.name.as_deref()));
    if db
        .any_value_stored(namespace, UniqueValue::ProxyName, &names)
        .await
        .unwrap_or(true)
    {
        return ProxyCheckScope::Window;
    }
    let submitted: HashSet<RouteKey> = window
        .iter()
        .filter(|proxy| {
            !proxy.dispatch_kind.is_stream()
                && (proxy.listen_path.is_some() || !proxy.hosts.is_empty())
        })
        .map(|proxy| (proxy.listen_port, proxy.listen_path.clone()))
        .collect();
    let keys: Vec<RouteKey> = submitted.iter().cloned().collect();
    match db.stored_route_keys(namespace, &keys).await {
        Ok(stored) if stored.is_subset(&submitted) => ProxyCheckScope::Routes(stored),
        _ => ProxyCheckScope::Window,
    }
}

fn batch_needs_consumer_snapshot(batch: &RestorePayload) -> bool {
    batch.consumers.iter().any(|consumer| {
        consumer.has_credential("mtls_auth")
            || !consumer.credential_entries("hmac_auth").is_empty()
            || !consumer.credential_entries("jwt").is_empty()
    }) || batch
        .plugin_configs
        .iter()
        .any(|plugin| plugin.plugin_name == "mtls_auth")
}

fn batch_needs_mtls_plugin_compat(batch: &RestorePayload) -> bool {
    // A scoped `spiffe_identity` row shares `mtls_auth`'s stream
    // TLS-termination requirement, so it is screened against the persisted
    // stream proxies it can attach to even when the batch carries none.
    batch
        .proxies
        .iter()
        .any(|proxy| proxy.dispatch_kind.is_stream())
        || batch
            .plugin_configs
            .iter()
            .any(|plugin| plugin.plugin_name == "spiffe_identity")
}

fn batch_submits_plugin_graph(batch: &RestorePayload) -> bool {
    // A regex route draws on the same per-namespace pattern budget the graph
    // check enforces for plugins.
    !batch.plugin_configs.is_empty()
        || batch.proxies.iter().any(|proxy| {
            !proxy.plugins.is_empty()
                || proxy
                    .listen_path
                    .as_deref()
                    .is_some_and(|path| path.starts_with('~'))
        })
}

fn overlay_batch_consumers(candidate: &mut GatewayConfig, consumers: &[Consumer]) {
    crud::overlay_resources_by_id(&mut candidate.consumers, consumers, |item| item.id.as_str());
}

/// Assemble the stream-listener port buckets a batch touches from the merged
/// namespace candidate. Only those buckets are validated — legacy conflicts
/// elsewhere in the namespace are quarantined at load time and must not block
/// unrelated batch writes — and the bucket is re-projected with
/// `resolve_upstream_tls` so a shared-`tcps` group compares a resolved peer
/// against an equally resolved candidate (see
/// `crud::validate_stream_port_candidate`).
fn stream_listener_bucket(candidate: &GatewayConfig, ports: &HashSet<u16>) -> GatewayConfig {
    let mut bucket = GatewayConfig {
        proxies: candidate
            .proxies
            .iter()
            .filter(|proxy| {
                proxy.dispatch_kind.is_stream()
                    && proxy.listen_port.is_some_and(|port| ports.contains(&port))
            })
            .cloned()
            .collect(),
        upstreams: candidate.upstreams.clone(),
        ..Default::default()
    };
    bucket.resolve_upstream_tls();
    bucket
}

/// Batch stream ports that a persisted stream proxy in `candidate` (the
/// namespace snapshot, before the batch is overlaid) already listens on. The
/// running listener is expected to own those sockets, so the batch skips the
/// OS bind probe for them, as `crud::validate_stream_port_candidate` reports
/// for a single write.
fn persisted_batch_stream_ports(candidate: &GatewayConfig, ports: &HashSet<u16>) -> HashSet<u16> {
    candidate
        .proxies
        .iter()
        .filter(|proxy| proxy.dispatch_kind.is_stream())
        .filter_map(|proxy| proxy.listen_port)
        .filter(|port| ports.contains(port))
        .collect()
}

fn overlay_batch_proxies(candidate: &mut GatewayConfig, proxies: &[Proxy]) {
    crud::overlay_resources_by_id(&mut candidate.proxies, proxies, |item| item.id.as_str());
}

fn overlay_batch_plugin_configs(candidate: &mut GatewayConfig, plugins: &[PluginConfig]) {
    crud::overlay_resources_by_id(&mut candidate.plugin_configs, plugins, |item| {
        item.id.as_str()
    });
}

/// Batch create endpoint for proxies, consumers, plugin configs, and upstreams.
async fn handle_batch_create(
    state: &AdminState,
    actor: &AuditActor,
    body: &[u8],
    namespace: &str,
    apply_mode: LiveApplyMode,
    provisioner: Option<&str>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };

    let db = match require_db(state) {
        Ok(db) => db,
        Err(resp) => return Ok(*resp),
    };
    // `POST /batch` guarantees the submitted graph is applied all-or-nothing. A
    // deployment that cannot provide that (standalone MongoDB has no
    // multi-document transactions) is refused here, before the request takes a
    // lease or writes anything, rather than silently applying part of a graph.
    if let Err(unsupported) = db.ensure_atomic_batch_supported() {
        return Ok(atomic_batch_unsupported_response(&unsupported));
    }
    let namespace_config_admission_guard =
        match crud::lock_namespace_config_admission(db.clone(), namespace).await {
            Ok(guard) => guard,
            Err(error) => {
                warn_persistence_failure_redacted("batch_namespace_admission_acquire");
                if is_mtls_dns_admission_unavailable(&error) {
                    return Ok(mtls_dns_admission_unavailable_response());
                }
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"error": CONFIG_ADMISSION_UNAVAILABLE_MESSAGE}),
                ));
            }
        };

    let parsed = crate::util::json_object::from_json_object_slice::<BatchCreateRequest>(body);
    let mut batch: RestorePayload = match parsed {
        Ok(request) => request.into(),
        Err(e) => {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": format!("Invalid JSON body: {}", e)}),
            ));
        }
    };
    provisioning::stamp_resources(
        &mut batch.proxies,
        &mut batch.consumers,
        &mut batch.upstreams,
        &mut batch.plugin_configs,
        provisioner,
        false,
    );

    let now = UtcTimestamp::now();
    let validation_ctx = crud::ValidationCtx::from_state(state);
    let mut validation_errors: Vec<String> = Vec::new();

    if let Err(error) = prepare_batch_items(
        &mut batch.consumers,
        "Consumer",
        namespace,
        now,
        &validation_ctx,
        &mut validation_errors,
    ) {
        return Ok(json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": error}),
        ));
    }
    if let Err(error) = prepare_batch_items(
        &mut batch.upstreams,
        "Upstream",
        namespace,
        now,
        &validation_ctx,
        &mut validation_errors,
    ) {
        return Ok(json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": error}),
        ));
    }
    if let Err(error) = prepare_batch_items(
        &mut batch.proxies,
        "Proxy",
        namespace,
        now,
        &validation_ctx,
        &mut validation_errors,
    ) {
        return Ok(json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": error}),
        ));
    }
    if let Err(error) = prepare_batch_items(
        &mut batch.plugin_configs,
        "PluginConfig",
        namespace,
        now,
        &validation_ctx,
        &mut validation_errors,
    ) {
        return Ok(json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({"error": error}),
        ));
    }

    collect_plugin_config_admission_errors(state, &batch.plugin_configs, &mut validation_errors)
        .await;

    if batch
        .plugin_configs
        .iter()
        .any(crate::plugins::transaction_log_schema::is_enabled_config_graph_participant)
    {
        match crud::validate_transaction_log_schema_candidates(
            db.as_ref(),
            state,
            namespace,
            &batch.plugin_configs,
            None,
        )
        .await
        {
            Ok(()) => {}
            Err(
                crud::AfterValidateError::BadRequest(errors)
                | crud::AfterValidateError::Conflict(errors),
            ) => {
                validation_errors.extend(errors);
            }
            Err(crud::AfterValidateError::Db(error)) => {
                warn_persistence_failure_redacted("batch_transaction_log_schema_candidate_load");
                return Ok(batch_candidate_db_failure(&error));
            }
            Err(crud::AfterValidateError::Response(_)) => {
                return Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({
                        "error": "Transaction-log schema candidate validation returned an unexpected response"
                    }),
                ));
            }
        }
    }

    let enabled_prometheus_configs: Vec<&str> = batch
        .plugin_configs
        .iter()
        .filter(|plugin| plugin.enabled && plugin.plugin_name == "prometheus_metrics")
        .map(|plugin| plugin.id.as_str())
        .collect();
    if enabled_prometheus_configs.len() > 1 {
        validation_errors.push(format!(
            "prometheus_metrics permits at most one enabled global instance; batch contains: {}",
            enabled_prometheus_configs.join(", ")
        ));
    } else if let Some(submitted_id) = enabled_prometheus_configs.first() {
        match batch_reference_lookup(
            namespace,
            crud::enabled_prometheus_metrics_owner_exists(db.as_ref(), namespace, None).await,
        ) {
            Ok(true) => validation_errors.push(format!(
                "PluginConfig '{}': prometheus_metrics permits at most one enabled global instance; another config already owns the process registry",
                submitted_id
            )),
            Ok(false) => {}
            Err(response) => return Ok(response),
        }
    }

    // Cross-resource validations require a GatewayConfig view over the batch.
    // Individual items are already normalized and field-validated above, so skip
    // normalize_fields() and validate_all_fields() to avoid redundant work.
    let mut batch_config = GatewayConfig {
        version: crate::config::types::CURRENT_CONFIG_VERSION.to_string(),
        proxies: batch.proxies.clone(),
        consumers: batch.consumers.clone(),
        plugin_configs: batch.plugin_configs.clone(),
        upstreams: batch.upstreams.clone(),
        loaded_at: now,
        known_namespaces: Vec::new(),
        mesh: state
            .cached_gateway_config()
            .and_then(|config| config.mesh.clone()),
        ..Default::default()
    };

    // Stream listeners are admitted as port groups against the authoritative
    // namespace, exactly as single-resource writes do in
    // `crud::validate_stream_port_candidate`: persistence no longer carries a
    // unique `(namespace, listen_port)` index, so a batch landing a port a
    // persisted proxy already owns must be refused here, on the merged
    // candidate, not on the batch alone.
    let batch_stream_ports: HashSet<u16> = batch
        .proxies
        .iter()
        .filter(|proxy| proxy.dispatch_kind.is_stream())
        .filter_map(|proxy| proxy.listen_port)
        .collect();
    // Batch stream ports a persisted stream proxy already listens on; the OS
    // bind probe below skips them. Filled from the full namespace snapshot,
    // which one of the two branches below always loads when the batch carries
    // stream listeners.
    let mut persisted_stream_ports: HashSet<u16> = HashSet::new();

    if batch_needs_consumer_snapshot(&batch) {
        match db.load_namespace_snapshot(namespace).await {
            Ok(mut candidate_config) => {
                persisted_stream_ports.extend(persisted_batch_stream_ports(
                    &candidate_config,
                    &batch_stream_ports,
                ));
                overlay_batch_consumers(&mut candidate_config, &batch.consumers);
                overlay_batch_proxies(&mut candidate_config, &batch.proxies);
                overlay_batch_plugin_configs(&mut candidate_config, &batch.plugin_configs);
                if let Err(errors) = candidate_config.validate_mtls_auth_compatibility() {
                    validation_errors.extend(errors);
                }
                if let Err(errors) = candidate_config.validate_unique_mtls_credentials() {
                    validation_errors.extend(errors);
                }
                if !batch_stream_ports.is_empty() {
                    let bucket = stream_listener_bucket(&candidate_config, &batch_stream_ports);
                    if let Err(errors) = bucket.validate_stream_proxies() {
                        validation_errors.extend(errors);
                    }
                }
                // Match single-resource admission: legacy duplicates are
                // already quarantined at load time and must not block
                // unrelated batch writes. Re-evaluate the authoritative
                // candidate only when this batch submits a Consumer that
                // carries HMAC credentials.
                if batch
                    .consumers
                    .iter()
                    .any(|consumer| !consumer.credential_entries("hmac_auth").is_empty())
                    && let Err(errors) = candidate_config.validate_unique_hmac_credentials()
                {
                    validation_errors.extend(errors);
                }
                // Same for JWT secrets, limited to collisions that involve a
                // submitted Consumer so pre-existing (load-quarantined)
                // duplicates between other Consumers never block the batch.
                let jwt_batch_consumer_ids: Vec<&str> = batch
                    .consumers
                    .iter()
                    .filter(|consumer| !consumer.credential_entries("jwt").is_empty())
                    .map(|consumer| consumer.id.as_str())
                    .collect();
                if !jwt_batch_consumer_ids.is_empty()
                    && let Err(errors) = candidate_config
                        .validate_unique_jwt_credentials_for_consumers(&jwt_batch_consumer_ids)
                {
                    validation_errors.extend(errors);
                }
            }
            Err(error) => {
                warn_persistence_failure_redacted("batch_credential_candidate_load");
                return Ok(batch_candidate_db_failure(&error));
            }
        }
    } else if batch_needs_mtls_plugin_compat(&batch) {
        // Stream proxies reach this branch too. Their port-bucket check needs
        // the namespace's upstreams to re-project backend TLS, which the
        // policy graph deliberately omits (issue #4234), so a batch carrying
        // stream listeners takes the full snapshot exactly as single-resource
        // stream admission does.
        let candidate = if batch_stream_ports.is_empty() {
            db.load_namespace_policy_graph(namespace).await
        } else {
            db.load_namespace_snapshot(namespace).await
        };
        match candidate {
            Ok(mut candidate_config) => {
                persisted_stream_ports.extend(persisted_batch_stream_ports(
                    &candidate_config,
                    &batch_stream_ports,
                ));
                overlay_batch_proxies(&mut candidate_config, &batch.proxies);
                overlay_batch_plugin_configs(&mut candidate_config, &batch.plugin_configs);
                if let Err(errors) = candidate_config.validate_mtls_auth_compatibility() {
                    validation_errors.extend(errors);
                }
                if !batch_stream_ports.is_empty() {
                    let bucket = stream_listener_bucket(&candidate_config, &batch_stream_ports);
                    if let Err(errors) = bucket.validate_stream_proxies() {
                        validation_errors.extend(errors);
                    }
                }
            }
            Err(error) => {
                warn_persistence_failure_redacted("batch_mtls_compat_candidate_load");
                return Ok(batch_candidate_db_failure(&error));
            }
        }
    }

    // Process-level listener admission, mirroring single-resource proxy
    // writes (`after_validate` for `Proxy` in crud.rs, issue #7214): a proxy
    // on a process-global frontend it can never be served on, a stream
    // listener on a reserved gateway port, and a new stream port the host
    // cannot bind are refused here rather than at listener reconcile. A CP
    // cannot know its DPs' ports and skips these, as single writes do.
    if state.mode != "cp" {
        let served_here = namespace_served_by_local_data_plane(state, namespace);
        let mut probed_stream_ports: HashSet<(u16, bool)> = HashSet::new();
        for proxy in &batch.proxies {
            if let Some(error) = crud::process_global_frontend_conflict(state, proxy) {
                validation_errors.push(error);
            }
            if !proxy.dispatch_kind.is_stream() {
                continue;
            }
            let Some(port) = proxy.listen_port else {
                continue;
            };
            if state.reserved_ports.contains(&port) {
                validation_errors.push(format!(
                    "Proxy '{}' listen_port {} conflicts with a gateway reserved port \
                     (proxy/admin/gRPC listener)",
                    proxy.id, port
                ));
                continue;
            }
            let udp = proxy.dispatch_kind.is_udp();
            // Another fleet binds an unserved namespace's listeners on other
            // hosts, so this host's sockets say nothing about them (#7716).
            if !served_here
                || persisted_stream_ports.contains(&port)
                || !probed_stream_ports.insert((port, udp))
            {
                continue;
            }
            if let Err(error) =
                check_port_available(port, &state.stream_proxy_bind_address, udp).await
            {
                validation_errors.push(format!(
                    "Proxy '{}' listen_port {} is not available on the host: {}",
                    proxy.id, port, error
                ));
            }
        }
    }

    if batch_submits_plugin_graph(&batch) {
        // Same namespace-keyed fault hook `batch_reference_lookup` uses, so the
        // 503 classification of this earlier candidate-validation site is
        // testable without a second `_test_support` export (issue #4527).
        if let Some(error) = injected_batch_reference_check_error(namespace) {
            return Ok(batch_candidate_db_failure(&error));
        }
        match crud::validate_plugin_graph_candidates(
            db.as_ref(),
            state,
            namespace,
            &batch.proxies,
            &batch.plugin_configs,
            None,
        )
        .await
        {
            Ok(()) => {}
            Err(
                crud::AfterValidateError::BadRequest(errors)
                | crud::AfterValidateError::Conflict(errors),
            ) => {
                validation_errors.extend(errors);
            }
            Err(crud::AfterValidateError::Db(error)) => {
                warn_persistence_failure_redacted("batch_plugin_graph_candidate_load");
                return Ok(batch_candidate_db_failure(&error));
            }
            Err(crud::AfterValidateError::Response(_)) => {
                return Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({
                        "error": "Plugin-graph candidate validation returned an unexpected response"
                    }),
                ));
            }
        }
    }

    match ValidationPipeline::new(&mut batch_config)
        .validate_unique_resource_ids(ValidationAction::Collect)
        .validate_unique_consumer_identities(ValidationAction::Collect)
        .validate_unique_consumer_credentials(ValidationAction::Collect)
        .validate_unique_upstream_names(ValidationAction::Collect)
        .validate_unique_proxy_names(ValidationAction::Collect)
        .validate_hosts(ValidationAction::Collect)
        .validate_regex_listen_paths(ValidationAction::Collect)
        .validate_listen_path_encodings(ValidationAction::Collect)
        .validate_unique_listen_paths(ValidationAction::Collect)
        .run()
    {
        Ok(errs) => validation_errors.extend(errs),
        Err(err) => validation_errors.push(err.to_string()),
    }

    let batch_proxy_ids: HashSet<&str> = batch
        .proxies
        .iter()
        .map(|proxy| proxy.id.as_str())
        .collect();
    let batch_upstream_ids: HashSet<&str> = batch
        .upstreams
        .iter()
        .map(|upstream| upstream.id.as_str())
        .collect();
    let batch_upstreams: std::collections::HashMap<&str, &crate::config::types::Upstream> = batch
        .upstreams
        .iter()
        .map(|upstream| (upstream.id.as_str(), upstream))
        .collect();
    let batch_plugin_configs: std::collections::HashMap<&str, &PluginConfig> = batch
        .plugin_configs
        .iter()
        .map(|plugin_config| (plugin_config.id.as_str(), plugin_config))
        .collect();

    // Namespace-predicated bulk reads of the persisted upstreams the batch
    // references serve the existence, API-spec ownership and subset checks
    // below for every proxy (issue #8262). Upstreams can be large, so read a
    // few at a time and keep only what those checks need.
    let persisted_upstream_ids = distinct_lookup_values(
        batch
            .proxies
            .iter()
            .filter_map(|proxy| proxy.upstream_id.as_deref())
            .filter(|upstream_id| !batch_upstream_ids.contains(upstream_id)),
    );
    let requested_subsets: HashSet<&str> = batch
        .proxies
        .iter()
        .filter_map(|proxy| proxy.upstream_subset.as_deref())
        .collect();
    let mut persisted_upstreams: HashMap<String, PersistedUpstreamReference> = HashMap::new();
    for ids in persisted_upstream_ids.chunks(BATCH_UPSTREAM_READ_SIZE) {
        match batch_reference_lookup(namespace, db.get_upstreams_by_ids(namespace, ids).await) {
            Ok(upstreams) => {
                persisted_upstreams.extend(upstreams.into_iter().map(|upstream| {
                    let subsets = upstream
                        .subsets
                        .into_iter()
                        .flatten()
                        .map(|subset| subset.name)
                        .filter(|name| requested_subsets.contains(name.as_str()))
                        .collect();
                    (
                        upstream.id,
                        PersistedUpstreamReference {
                            api_spec_id: upstream.api_spec_id,
                            subsets,
                        },
                    )
                }));
            }
            Err(response) => return Ok(response),
        }
    }

    for proxy in &batch.proxies {
        let persisted_upstream = match proxy.upstream_id.as_deref() {
            Some(upstream_id) if !batch_upstream_ids.contains(upstream_id) => {
                match persisted_upstreams.get(upstream_id) {
                    Some(upstream) => Some(upstream),
                    None => {
                        // Upstream reads are namespace-predicated (issue #2122
                        // DB-M1): an upstream in another namespace reports as
                        // missing, so cross-namespace references are rejected
                        // without disclosing other tenants' resources.
                        validation_errors.push(format!(
                            "Proxy '{}' references upstream_id '{}' that does not exist in namespace '{}'",
                            proxy.id, upstream_id, namespace
                        ));
                        None
                    }
                }
            }
            _ => None,
        };
        // Same ownership rule as single-resource proxy admission (issue
        // #7214): a spec-owned upstream may only back a proxy of the same
        // spec. Batch strips `api_spec_id` from every submitted resource, so
        // a batch proxy is never spec-owned and batch upstreams never are.
        if let (Some(upstream_id), Some(owner_spec_id)) = (
            proxy.upstream_id.as_deref(),
            persisted_upstream.and_then(|upstream| upstream.api_spec_id.as_deref()),
        ) {
            validation_errors.push(format!(
                "Proxy '{}' references upstream_id '{}' that is owned by api_spec '{}'; create a hand-managed upstream or update the owning API spec",
                proxy.id, upstream_id, owner_spec_id
            ));
        }
        if let (Some(upstream_id), Some(subset_name)) = (
            proxy.upstream_id.as_deref(),
            proxy.upstream_subset.as_deref(),
        ) {
            let subset_exists = match batch_upstreams.get(upstream_id) {
                Some(upstream) => upstream
                    .subsets
                    .as_ref()
                    .is_some_and(|subsets| subsets.iter().any(|s| s.name == subset_name)),
                None => persisted_upstream
                    .is_some_and(|upstream| upstream.subsets.contains(subset_name)),
            };
            if !subset_exists {
                validation_errors.push(format!(
                    "Proxy '{}' references upstream_subset '{}' that is not defined on upstream_id '{}'",
                    proxy.id, subset_name, upstream_id
                ));
            }
        }

        let mut unresolved = Vec::new();

        for assoc in &proxy.plugins {
            match batch_plugin_configs.get(assoc.plugin_config_id.as_str()) {
                Some(plugin_config) => match plugin_config.scope {
                    PluginScope::Global => {
                        validation_errors.push(format!(
                            "Proxy '{}' references plugin_config '{}' with scope 'global' — proxy associations may only reference proxy-scoped or proxy_group-scoped plugin configs",
                            proxy.id, plugin_config.id
                        ));
                        continue;
                    }
                    PluginScope::Proxy => {
                        if plugin_config.proxy_id.as_deref() != Some(proxy.id.as_str()) {
                            validation_errors.push(format!(
                                "Proxy '{}' references plugin_config '{}' targeted to proxy '{}'",
                                proxy.id,
                                plugin_config.id,
                                plugin_config.proxy_id.as_deref().unwrap_or("<none>")
                            ));
                        }
                    }
                    PluginScope::ProxyGroup => {
                        if plugin_config.proxy_id.is_some() {
                            validation_errors.push(format!(
                                "Proxy '{}' references proxy_group plugin_config '{}' with proxy_id '{}'",
                                proxy.id,
                                plugin_config.id,
                                plugin_config.proxy_id.as_deref().unwrap_or("<none>")
                            ));
                        }
                    }
                },
                None => unresolved.push(assoc.clone()),
            }
        }

        if !unresolved.is_empty() {
            match batch_reference_lookup(
                namespace,
                db.validate_proxy_plugin_associations(&proxy.id, namespace, &unresolved)
                    .await,
            ) {
                Ok(errs) => validation_errors.extend(errs),
                Err(response) => return Ok(response),
            }
        }
    }

    for plugin_config in &batch.plugin_configs {
        if let Some(proxy_id) = plugin_config.proxy_id.as_deref()
            && !batch_proxy_ids.contains(proxy_id)
        {
            match batch_reference_lookup(
                namespace,
                db.check_proxy_exists(proxy_id, namespace).await,
            ) {
                Ok(true) => {}
                Ok(false) => {
                    // Proxy reads are namespace-predicated (issue #2122
                    // DB-M1): a proxy in another namespace reports as
                    // missing, so cross-namespace references are rejected
                    // without disclosing other tenants' resources.
                    validation_errors.push(format!(
                        "PluginConfig '{}' references proxy_id '{}' that does not exist in namespace '{}'",
                        plugin_config.id, proxy_id, namespace
                    ));
                }
                Err(response) => return Ok(response),
            }
        }

        // Single-resource `openapi_validator` precondition (issue #7214): the
        // target proxy must carry an attached API spec. A proxy created by
        // this batch never can (batch strips `api_spec_id`), so only a
        // persisted target can satisfy it.
        if plugin_config.plugin_name == "openapi_validator" {
            if plugin_config.scope != PluginScope::Proxy {
                validation_errors.push(format!(
                    "PluginConfig '{}': openapi_validator requires scope 'proxy'",
                    plugin_config.id
                ));
            } else {
                match plugin_config.proxy_id.as_deref() {
                    None => validation_errors.push(format!(
                        "PluginConfig '{}': openapi_validator requires proxy_id",
                        plugin_config.id
                    )),
                    Some(proxy_id) if batch_proxy_ids.contains(proxy_id) => {
                        validation_errors.push(format!(
                            "PluginConfig '{}': openapi_validator requires a proxy with an attached api_spec; proxy '{}' is created by this batch and cannot carry one",
                            plugin_config.id, proxy_id
                        ));
                    }
                    Some(proxy_id) => {
                        match batch_reference_lookup(
                            namespace,
                            db.get_proxy(namespace, proxy_id).await,
                        ) {
                            Ok(Some(proxy)) if proxy.api_spec_id.is_none() => {
                                validation_errors.push(format!(
                                    "PluginConfig '{}': openapi_validator requires a proxy with an attached api_spec",
                                    plugin_config.id
                                ));
                            }
                            // A missing proxy is already reported above.
                            Ok(_) => {}
                            Err(response) => return Ok(response),
                        }
                    }
                }
            }
        }

        match batch_reference_lookup(
            namespace,
            crud::validate_mesh_route_dispatch_plugin_upstream_references(
                db.as_ref(),
                namespace,
                plugin_config,
                Some(&batch_upstream_ids),
            )
            .await,
        ) {
            Ok(errs) => validation_errors.extend(errs),
            Err(response) => return Ok(response),
        }
    }

    if !validation_errors.is_empty() {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "Batch validation failed",
                "validation_errors": validation_errors
            }),
        ));
    }

    match batch_existing_resource_conflict(db.as_ref(), namespace, &batch).await {
        Ok(Some(message)) => {
            return Ok(json_response(
                StatusCode::CONFLICT,
                &json!({"error": message, "rollback": "not_needed"}),
            ));
        }
        Ok(None) => {}
        Err(error) => {
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &db_error_response(&error),
            ));
        }
    }

    // One transaction covers every dependency phase and every chunk, so there
    // is no partial state to snapshot or compensate: either the whole validated
    // graph commits or nothing from this request is durable (issue #2401). The
    // authorizing admission lease is re-verified inside that same transaction,
    // so a lapsed lease aborts the write instead of leaving a graph an
    // intervening writer may have invalidated.
    if let Err(_error) = namespace_config_admission_guard.ensure_held() {
        warn_persistence_failure_redacted("batch_namespace_admission_before_persist");
        // This check runs BEFORE persist, so nothing from the request is
        // durable — semantically identical to the mid-transaction lease-lost
        // 503 below, which already carries the documented retryable
        // `rollback: not_needed` shape. Issue #4139 follow-up: under heavy
        // background reload load a lease renewal can miss its window and
        // expire a healthy request's lease; without this shape a bulk client
        // has to treat a transient, nothing-was-applied condition as fatal
        // (observed aborting the 30k PostgreSQL scaling leg).
        let mut response = json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": CONFIG_ADMISSION_UNAVAILABLE_MESSAGE,
                "rollback": "not_needed",
            }),
        );
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        return Ok(response);
    }
    let graph = AtomicBatchGraph {
        namespace,
        consumers: &batch.consumers,
        upstreams: &batch.upstreams,
        proxies: &batch.proxies,
        plugin_configs: &batch.plugin_configs,
        admission_lease: Some(namespace_config_admission_guard.lease_ref()),
    };
    let created = match db
        .batch_create_config_graph_atomically(&graph, &BatchConfigWriteMode::Admission)
        .await
    {
        Ok(counts) => counts,
        Err(error) => return Ok(atomic_batch_persistence_error_response(&error)),
    };

    let response = json!({
        "created": {
            "proxies": created.proxies,
            "consumers": created.consumers,
            "plugin_configs": created.plugin_configs,
            "upstreams": created.upstreams,
        }
    });

    if created.any() {
        let event = audit::AuditEvent::new(
            actor,
            "batch_create",
            "gateway_config",
            namespace,
            namespace,
            audit::create_diff(response["created"].clone()),
        );
        if let Err(error) = audit::record(state.admin_audit_enabled, db.clone(), event).await {
            log_audit_enqueue_failure(&error);
        }
    }

    Ok(state
        .complete_live_config_mutation_after_commit_boxed(
            namespace,
            (namespace_config_admission_guard, _write_permit),
            json_response(StatusCode::CREATED, &response),
            apply_mode,
        )
        .await)
}

// ---- Backup & Restore ----

/// Fail-closed response when a database-backed backup that would emit
/// `api_specs` cannot hold the namespace config admission lease for a single
/// generation across config + document reads. Details stay redacted.
fn backup_admission_unavailable_response() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({"error": "Backup aborted: config admission unavailable"}),
    )
}

/// Fail closed when a security-sensitive backup audit event cannot be admitted
/// before releasing unredacted configuration.
fn backup_audit_admit_failed_response() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({
            "error": "Backup aborted: security audit record could not be admitted"
        }),
    )
}

/// Sanitized export counts for the backup success audit record.
///
/// `gateway_trust_bundles` is a count only: exported trust roots are
/// unredacted material, so the audit trail must record that they left the
/// gateway without ever carrying certificate bytes, PEM, subjects, or
/// revisions into an audit field.
fn backup_counts_audit_value(
    proxy_count: usize,
    consumer_count: usize,
    plugin_config_count: usize,
    upstream_count: usize,
    api_specs_count: usize,
    gateway_trust_bundles_count: usize,
) -> Value {
    json!({
        "proxies": proxy_count,
        "consumers": consumer_count,
        "plugin_configs": plugin_config_count,
        "upstreams": upstream_count,
        "api_specs": api_specs_count,
        "gateway_trust_bundles": gateway_trust_bundles_count,
    })
}

struct BackupExportPayload<'filter, 'value> {
    resource_filter: Option<&'filter HashSet<&'value str>>,
    source: &'static str,
    body_bytes: Vec<u8>,
    proxy_count: usize,
    consumer_count: usize,
    plugin_config_count: usize,
    upstream_count: usize,
    api_specs_count: usize,
    gateway_trust_bundles_count: usize,
}

async fn finalize_backup_export(
    state: &AdminState,
    actor: &AuditActor,
    namespace: &str,
    request_ctx: &audit::AuditRequestContext,
    payload: BackupExportPayload<'_, '_>,
) -> Response<Full<Bytes>> {
    let BackupExportPayload {
        resource_filter,
        source,
        body_bytes,
        proxy_count,
        consumer_count,
        plugin_config_count,
        upstream_count,
        api_specs_count,
        gateway_trust_bundles_count,
    } = payload;
    let resources = audit::backup_resources_audit_value(resource_filter);
    let event = audit::AuditEvent::new(
        actor,
        "backup",
        "gateway_config",
        namespace,
        namespace,
        audit::backup_success_diff(
            source,
            resources,
            backup_counts_audit_value(
                proxy_count,
                consumer_count,
                plugin_config_count,
                upstream_count,
                api_specs_count,
                gateway_trust_bundles_count,
            ),
            body_bytes.len(),
        ),
    )
    .with_request_context(request_ctx)
    .with_outcome(audit::outcome::SUCCESS);

    match audit::admit_security_sensitive_event(
        state.db.as_ref(),
        &event,
        state.admin_audit_fallback_dir.as_deref(),
    )
    .await
    {
        Ok(_) => {
            info!(
                "Backup: {} proxies, {} consumers, {} plugin_configs, {} upstreams, {} api_specs, {} gateway_trust_bundles ({} bytes)",
                proxy_count,
                consumer_count,
                plugin_config_count,
                upstream_count,
                api_specs_count,
                gateway_trust_bundles_count,
                body_bytes.len()
            );
            backup_attachment_response(body_bytes, source)
        }
        Err(_error) => backup_audit_admit_failed_response(),
    }
}

async fn audit_backup_failure(
    state: &AdminState,
    actor: &AuditActor,
    namespace: &str,
    request_ctx: &audit::AuditRequestContext,
    resource_filter: Option<&HashSet<&str>>,
    category: audit::BackupFailureCategory,
    outcome: audit::AuditOutcome,
) {
    audit_backup_failure_with_resources(
        state,
        actor,
        namespace,
        request_ctx,
        audit::backup_resources_audit_value(resource_filter),
        category,
        outcome,
    )
    .await;
}

async fn audit_backup_failure_with_resources(
    state: &AdminState,
    actor: &AuditActor,
    namespace: &str,
    request_ctx: &audit::AuditRequestContext,
    resources: serde_json::Value,
    category: audit::BackupFailureCategory,
    outcome: audit::AuditOutcome,
) {
    let event = audit::AuditEvent::new(
        actor,
        "backup",
        "gateway_config",
        namespace,
        namespace,
        audit::backup_failure_diff(category, resources),
    )
    .with_request_context(request_ctx)
    .with_outcome(outcome);
    audit::record_backup_attempt_best_effort(
        state.db.as_ref(),
        &event,
        state.admin_audit_fallback_dir.as_deref(),
    )
    .await;
}

/// Canonical audit `resources` value from the raw backup query string.
///
/// Absent → `"all"`; structurally malformed or unknown tokens → `"invalid"`;
/// allow-listed names → sorted array. Never persists raw hostile tokens.
fn backup_resources_query_audit_value(query: Option<&str>) -> serde_json::Value {
    match parse_backup_resources(query) {
        Ok(filter) => {
            audit::backup_resources_audit_value(borrow_backup_resources(filter.as_ref()).as_ref())
        }
        Err(_) => json!(audit::BACKUP_RESOURCES_INVALID_SENTINEL),
    }
}

/// Outcome of a database-backed export that includes the versioned
/// `api_specs` section under the namespace config admission guard.
enum ConsistentApiSpecsBackup {
    /// Serialized JSON body for `source=database` (guard still held by caller).
    Ready {
        body_bytes: Vec<u8>,
        proxy_count: usize,
        consumer_count: usize,
        plugin_config_count: usize,
        upstream_count: usize,
        api_specs_count: usize,
        gateway_trust_bundles_count: usize,
    },
    /// Authoritative config load failed; caller may use labeled cached fallback.
    ConfigUnavailable,
    /// Spec documents could not be loaded after config succeeded.
    SpecsUnavailable,
    /// The namespace registry row could not be read after config succeeded.
    RegistryUnavailable,
    /// Backup JSON serialization failed (fail closed rather than emitting `{}`).
    SerializationFailed,
}

fn backup_resource_includes(resource_filter: Option<&HashSet<&str>>, name: &str) -> bool {
    resource_filter.is_none_or(|filter| filter.contains(name))
}

/// Build a restorable JSON backup from an already-loaded config snapshot.
///
/// `export_carries_api_specs` must be true only when `api_specs` is present and
/// the caller proved a single generation (admission guard for database exports).
///
/// Returns `(body_bytes, proxies, consumers, plugin_configs, upstreams,
/// api_specs, gateway_trust_bundles)`. The trailing counts are what the backup
/// success audit record reports, so they must describe what this payload
/// actually carries — an omitted trust section counts `0`.
type SerializedBackupPayload = (Vec<u8>, usize, usize, usize, usize, usize, usize);

fn serialize_backup_payload(
    mut config: GatewayConfig,
    source: &'static str,
    resource_filter: Option<&HashSet<&str>>,
    api_specs_owned: Option<ApiSpecsBackupSection>,
    namespace_registry: Option<NamespaceRegistryBackupSection>,
) -> Result<SerializedBackupPayload, serde_json::Error> {
    let include_proxies = backup_resource_includes(resource_filter, "proxies");
    let include_consumers = backup_resource_includes(resource_filter, "consumers");
    let include_plugin_configs = backup_resource_includes(resource_filter, "plugin_configs");
    let include_upstreams = backup_resource_includes(resource_filter, "upstreams");
    let include_api_specs = backup_resource_includes(resource_filter, "api_specs");

    // Backups must stay self-consistent: restore refuses a payload whose
    // resources carry an `api_spec_id` that the payload's `api_specs` section
    // does not contain. Two exports cannot carry spec documents — a
    // resource-filtered export that deliberately drops them, and a cached
    // fallback whose runtime snapshot has already been stripped of ownership
    // tags. Strip the tags in both cases so the exported resources restore as
    // hand-managed instead of producing a file that only fails at restore time.
    let export_carries_api_specs =
        include_api_specs && source == "database" && api_specs_owned.is_some();
    if !export_carries_api_specs {
        crate::config::db_loader::strip_api_spec_id_from_runtime_config(&mut config);
    }

    // Backups must stay restorable. Exactly-one-field Consumer credential
    // entries stored before that contract was enforced can carry ignored extra
    // fields, and legacy single-object credential values are not the array
    // shape `POST /restore` requires, so export the canonical form documented
    // by `ConsumerBackup`. Credential types without a single-field rule, and
    // unknown/custom credential maps, keep their fields verbatim.
    //
    // A resource-filtered backup that excludes consumers must not pay for this:
    // cloning and canonicalizing credential-heavy consumers only to discard
    // them would defeat the documented purpose of `?resources=`.
    let canonical_consumers: Vec<Consumer> = if include_consumers {
        config
            .consumers
            .iter()
            .map(crate::config::types::canonicalize_consumer_credentials_for_backup)
            .collect()
    } else {
        Vec::new()
    };

    let empty_proxies: Vec<Proxy> = Vec::new();
    let empty_plugin_configs: Vec<PluginConfig> = Vec::new();
    let empty_upstreams: Vec<Upstream> = Vec::new();

    let proxies = if include_proxies {
        config.proxies.as_slice()
    } else {
        empty_proxies.as_slice()
    };
    let consumers = canonical_consumers.as_slice();
    let plugin_configs = if include_plugin_configs {
        config.plugin_configs.as_slice()
    } else {
        empty_plugin_configs.as_slice()
    };
    let upstreams = if include_upstreams {
        config.upstreams.as_slice()
    } else {
        empty_upstreams.as_slice()
    };

    // Filtered-out exports still emit an empty versioned section so restore
    // treats them as an intentional wipe rather than a legacy backup. A cached
    // fallback cannot prove ownership (resources were stripped above), so it
    // omits the section and restores through `confirm_api_spec_deletion`.
    let api_specs_owned = if !include_api_specs {
        Some(ApiSpecsBackupSection::empty())
    } else {
        api_specs_owned
    };
    let api_specs_section = api_specs_owned.as_ref();
    let api_specs_count = api_specs_section
        .map(|section| section.items.len())
        .unwrap_or(0);

    // Gateway trust bundles (issue #3727). Full authoritative exports carry the
    // section. A cached-fallback export cannot prove trust rows, and a
    // resource-filtered export must contain ONLY the classes the caller named;
    // both therefore omit the section entirely. This is especially important
    // for partial backups later sent to `POST /batch`: unexpectedly carrying
    // trust there would let `?resources=proxies` rotate a namespace's roots.
    // Absence is the documented no-op on restore/import, so omission preserves
    // trust rather than revoking it.
    let gateway_trust_bundles: Option<&[GatewayTrustBundleRecord]> =
        if source == "database" && resource_filter.is_none() {
            Some(config.gateway_trust_bundles.as_slice())
        } else {
            None
        };
    // Omission counts as zero: the audit record must report what this payload
    // actually released, never what the namespace happens to hold.
    let gateway_trust_bundles_count = gateway_trust_bundles.map(<[_]>::len).unwrap_or(0);

    // The namespace registry row (issue #7532), like trust, is carried only
    // by a full authoritative export: a filtered export must contain only the
    // classes the caller named, and a cached fallback cannot read the
    // registry. Absence leaves the target registry untouched on restore.
    let namespace_registry = if source == "database" && resource_filter.is_none() {
        namespace_registry
    } else {
        None
    };

    let backup = BackupPayload {
        version: &config.version,
        ferrum_version: crate::FERRUM_VERSION,
        exported_at: crate::time_compat::UtcTimestamp::now().to_rfc3339(),
        source,
        counts: BackupCounts {
            proxies: proxies.len(),
            consumers: consumers.len(),
            plugin_configs: plugin_configs.len(),
            upstreams: upstreams.len(),
            api_specs: api_specs_count,
            gateway_trust_bundles: gateway_trust_bundles_count,
        },
        proxies,
        consumers,
        plugin_configs,
        upstreams,
        gateway_trust_bundles,
        api_specs: api_specs_section,
        namespace_registry: namespace_registry.as_ref(),
        conditional: None,
    };

    let body_bytes = serde_json::to_vec(&backup)?;
    Ok((
        body_bytes,
        proxies.len(),
        consumers.len(),
        plugin_configs.len(),
        upstreams.len(),
        api_specs_count,
        gateway_trust_bundles_count,
    ))
}

fn backup_attachment_response(body_bytes: Vec<u8>, source: &'static str) -> Response<Full<Bytes>> {
    with_admin_security_headers(Response::builder())
        .status(StatusCode::OK)
        .header("Content-Type", "application/json")
        .header(
            "Content-Disposition",
            "attachment; filename=\"ferrum-backup.json\"",
        )
        .header("X-Data-Source", source)
        .body(Full::new(Bytes::from(body_bytes)))
        .unwrap_or_else(|_| admin_builder_failure_response())
}

/// Load BackupExport config + raw API-spec documents and serialize them while
/// the caller holds the namespace config admission lease.
async fn build_consistent_api_specs_backup(
    db: &dyn DatabaseBackend,
    namespace: &str,
    resource_filter: Option<&HashSet<&str>>,
) -> ConsistentApiSpecsBackup {
    let config = match db
        .load_full_config_for_purpose(namespace, FullConfigLoadPurpose::BackupExport)
        .await
    {
        Ok(config) => config,
        Err(_error) => {
            warn_persistence_failure_redacted("backup_database_load");
            return ConsistentApiSpecsBackup::ConfigUnavailable;
        }
    };

    let specs = match db.list_api_specs_with_content(namespace).await {
        Ok(specs) => specs,
        Err(_error) => {
            warn_persistence_failure_redacted("backup_api_specs_load");
            return ConsistentApiSpecsBackup::SpecsUnavailable;
        }
    };

    // Only a full export carries the registry row; do not read it otherwise.
    let namespace_registry = if resource_filter.is_none() {
        match db.get_namespace(namespace).await {
            Ok(record) => record
                .as_ref()
                .map(NamespaceRegistryBackupSection::from_record),
            Err(_error) => {
                warn_persistence_failure_redacted("backup_namespace_registry_load");
                return ConsistentApiSpecsBackup::RegistryUnavailable;
            }
        }
    } else {
        None
    };

    let (
        body_bytes,
        proxy_count,
        consumer_count,
        plugin_config_count,
        upstream_count,
        api_specs_count,
        gateway_trust_bundles_count,
    ) = match serialize_backup_payload(
        config,
        "database",
        resource_filter,
        Some(ApiSpecsBackupSection::from_specs(&specs)),
        namespace_registry,
    ) {
        Ok(tuple) => tuple,
        Err(err) => {
            error!(error = %err, "failed to serialize consistent backup payload");
            return ConsistentApiSpecsBackup::SerializationFailed;
        }
    };

    ConsistentApiSpecsBackup::Ready {
        body_bytes,
        proxy_count,
        consumer_count,
        plugin_config_count,
        upstream_count,
        api_specs_count,
        gateway_trust_bundles_count,
    }
}

/// Whether a namespace-filtered config holds any resource. A cached export of
/// a namespace with none could be a namespace this process never loaded; as a
/// "successful" backup it would wipe that namespace when restored.
fn backup_config_has_resources(config: &GatewayConfig) -> bool {
    !(config.proxies.is_empty()
        && config.consumers.is_empty()
        && config.plugin_configs.is_empty()
        && config.upstreams.is_empty())
}

/// Export the current gateway config as a JSON backup payload.
async fn handle_backup(
    state: &AdminState,
    actor: &AuditActor,
    query: Option<&str>,
    namespace: &str,
    request_ctx: &audit::AuditRequestContext,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let decoded_resource_filter = match parse_backup_resources(query) {
        Ok(filter) => filter,
        Err(_) => {
            // Key-only / duplicate / ambiguous `resources` must fail closed with
            // the same static no-echo client text and fixed `invalid` audit
            // sentinel as unknown tokens — never widen to an unfiltered export.
            audit_backup_failure_with_resources(
                state,
                actor,
                namespace,
                request_ctx,
                json!(audit::BACKUP_RESOURCES_INVALID_SENTINEL),
                audit::failure_category::VALIDATION_FAILED,
                audit::outcome::VALIDATION_FAILED,
            )
            .await;
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": BACKUP_UNSUPPORTED_RESOURCE_FILTER_ERROR}),
            ));
        }
    };
    // Decoding owns its tokens; build the borrowed view the allow-list,
    // dependency, inclusion and audit helpers key on exactly once.
    let resource_filter = borrow_backup_resources(decoded_resource_filter.as_ref());
    // Reject unknown resources= tokens fail-closed with static client text
    // that never echoes the rejected token.
    if let Err(_error) = validate_backup_resources_allowlist(resource_filter.as_ref()) {
        audit_backup_failure(
            state,
            actor,
            namespace,
            request_ctx,
            resource_filter.as_ref(),
            audit::failure_category::VALIDATION_FAILED,
            audit::outcome::VALIDATION_FAILED,
        )
        .await;
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": BACKUP_UNSUPPORTED_RESOURCE_FILTER_ERROR}),
        ));
    }
    // Fail closed before database/spec loading when a filtered export would
    // emit api_specs without the owning/generated resource classes required
    // for a directly restorable payload.
    if let Err(_error) = validate_backup_api_specs_resource_filter(resource_filter.as_ref()) {
        audit_backup_failure(
            state,
            actor,
            namespace,
            request_ctx,
            resource_filter.as_ref(),
            audit::failure_category::VALIDATION_FAILED,
            audit::outcome::VALIDATION_FAILED,
        )
        .await;
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": BACKUP_API_SPECS_FILTER_DEPENDENCY_ERROR}),
        ));
    }

    match conditional_snapshots::parse_backup_opt_in(query) {
        Ok(true) => {
            return conditional_snapshots::backup(
                state,
                actor,
                namespace,
                request_ctx,
                resource_filter.as_ref(),
            )
            .await;
        }
        Ok(false) => {}
        Err(message) => {
            audit_backup_failure(
                state,
                actor,
                namespace,
                request_ctx,
                resource_filter.as_ref(),
                audit::failure_category::VALIDATION_FAILED,
                audit::outcome::VALIDATION_FAILED,
            )
            .await;
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": message}),
            ));
        }
    }

    let include_api_specs = backup_resource_includes(resource_filter.as_ref(), "api_specs");

    // Database-backed exports that emit the versioned `api_specs` section must
    // hold the same namespace config admission guard that API-spec POST/PUT/
    // DELETE mutations acquire. Acquire before the first authoritative read and
    // keep it through document load + serialization so a concurrent mutation
    // cannot mix ownership tags from one generation with documents from another.
    //
    // Filtered backups that explicitly omit `api_specs` skip this guard: they
    // strip ownership tags and emit an intentional empty wipe section, so they
    // do not claim a consistent config↔document generation.
    //
    // A lease that cannot be acquired because the datastore failed (as opposed
    // to held by another writer) falls through to the labelled cached export
    // below when a cached config exists, as every other admin read does during
    // an outage (issue #7684). That export omits `api_specs` and clears
    // ownership tags, so it claims no config↔document generation and needs no
    // lease. Contention still fails closed here, and so (below) does a
    // fallback with no cached config or whose cached namespace holds nothing:
    // an empty "successful" export of a namespace this process never loaded
    // would wipe it when restored.
    let mut admission_unavailable_fallback = false;
    let admission = if include_api_specs && let Some(ref db) = state.db {
        match crud::lock_namespace_config_admission(db.clone(), namespace).await {
            Ok(guard) => Some((db, guard)),
            Err(error) if !crud::is_namespace_config_admission_lease_busy(&error) => {
                warn_persistence_failure_redacted("backup_namespace_admission_acquire");
                admission_unavailable_fallback = true;
                None
            }
            Err(_contended) => {
                warn_persistence_failure_redacted("backup_namespace_admission_acquire");
                audit_backup_failure(
                    state,
                    actor,
                    namespace,
                    request_ctx,
                    resource_filter.as_ref(),
                    audit::failure_category::UNAVAILABLE,
                    audit::outcome::UNAVAILABLE,
                )
                .await;
                return Ok(backup_admission_unavailable_response());
            }
        }
    } else {
        None
    };
    if let Some((db, guard)) = admission {
        let export = match guard
            .run_to_completion_while_held(build_consistent_api_specs_backup(
                db.as_ref(),
                namespace,
                resource_filter.as_ref(),
            ))
            .await
        {
            Ok(crud::NamespaceConfigAdmissionCompletion::Held(outcome)) => outcome,
            Ok(crud::NamespaceConfigAdmissionCompletion::Lost {
                result: _,
                error: _,
            }) => {
                // Never emit a payload assembled after the lease was lost —
                // even a completed Ready body may straddle two generations.
                warn_persistence_failure_redacted("backup_namespace_admission_lost");
                audit_backup_failure(
                    state,
                    actor,
                    namespace,
                    request_ctx,
                    resource_filter.as_ref(),
                    audit::failure_category::UNAVAILABLE,
                    audit::outcome::UNAVAILABLE,
                )
                .await;
                return Ok(backup_admission_unavailable_response());
            }
            Err(_error) => {
                warn_persistence_failure_redacted("backup_namespace_admission_before_export");
                audit_backup_failure(
                    state,
                    actor,
                    namespace,
                    request_ctx,
                    resource_filter.as_ref(),
                    audit::failure_category::UNAVAILABLE,
                    audit::outcome::UNAVAILABLE,
                )
                .await;
                return Ok(backup_admission_unavailable_response());
            }
        };
        drop(guard);

        match export {
            ConsistentApiSpecsBackup::Ready {
                body_bytes,
                proxy_count,
                consumer_count,
                plugin_config_count,
                upstream_count,
                api_specs_count,
                gateway_trust_bundles_count,
            } => {
                return Ok(finalize_backup_export(
                    state,
                    actor,
                    namespace,
                    request_ctx,
                    BackupExportPayload {
                        resource_filter: resource_filter.as_ref(),
                        source: "database",
                        body_bytes,
                        proxy_count,
                        consumer_count,
                        plugin_config_count,
                        upstream_count,
                        api_specs_count,
                        gateway_trust_bundles_count,
                    },
                )
                .await);
            }
            ConsistentApiSpecsBackup::SpecsUnavailable => {
                audit_backup_failure(
                    state,
                    actor,
                    namespace,
                    request_ctx,
                    resource_filter.as_ref(),
                    audit::failure_category::UNAVAILABLE,
                    audit::outcome::UNAVAILABLE,
                )
                .await;
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"error": "Database unavailable while exporting API specs"}),
                ));
            }
            ConsistentApiSpecsBackup::RegistryUnavailable => {
                audit_backup_failure(
                    state,
                    actor,
                    namespace,
                    request_ctx,
                    resource_filter.as_ref(),
                    audit::failure_category::UNAVAILABLE,
                    audit::outcome::UNAVAILABLE,
                )
                .await;
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"error": "Database unavailable while exporting the namespace registry"}),
                ));
            }
            ConsistentApiSpecsBackup::SerializationFailed => {
                audit_backup_failure(
                    state,
                    actor,
                    namespace,
                    request_ctx,
                    resource_filter.as_ref(),
                    audit::failure_category::UNAVAILABLE,
                    audit::AuditOutcome::Failure,
                )
                .await;
                return Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({"error": "Failed to serialize backup payload"}),
                ));
            }
            ConsistentApiSpecsBackup::ConfigUnavailable => {
                // Ordinary config-load failure under a held lease: labeled
                // cached fallback (without api_specs) remains semantically safe.
                // Do not treat admission loss as this path — that fails closed
                // above without emitting a database-sourced backup.
            }
        }
    }

    // Unguarded path: no database, filtered omit of api_specs, or cached
    // fallback after a held-lease config load failure or a lease acquisition
    // the unreachable datastore could not serve.
    let (config, source) = if include_api_specs && state.db.is_some() {
        // Reaching here means the guarded path already tried the database:
        // either the lease acquisition failed against an unreachable
        // datastore, or the load under the lease observed ConfigUnavailable.
        // Skip a second unguarded DB read.
        // One snapshot decides both whether the namespace is covered and what
        // is exported.
        let cached = state
            .cached_gateway_config()
            .map(|c| filter_config_by_namespace(&c, namespace));
        match cached {
            Some(filtered)
                if !admission_unavailable_fallback || backup_config_has_resources(&filtered) =>
            {
                (filtered, "cached")
            }
            _ => {
                audit_backup_failure(
                    state,
                    actor,
                    namespace,
                    request_ctx,
                    resource_filter.as_ref(),
                    audit::failure_category::UNAVAILABLE,
                    audit::outcome::UNAVAILABLE,
                )
                .await;
                if admission_unavailable_fallback {
                    return Ok(backup_admission_unavailable_response());
                }
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"error": "Database unavailable and no cached config"}),
                ));
            }
        }
    } else if let Some(ref db) = state.db {
        match db
            .load_full_config_for_purpose(namespace, FullConfigLoadPurpose::BackupExport)
            .await
        {
            Ok(config) => (config, "database"),
            Err(_e) => {
                warn_persistence_failure_redacted("backup_database_load");
                match state.cached_gateway_config() {
                    Some(c) => (filter_config_by_namespace(&c, namespace), "cached"),
                    None => {
                        audit_backup_failure(
                            state,
                            actor,
                            namespace,
                            request_ctx,
                            resource_filter.as_ref(),
                            audit::failure_category::UNAVAILABLE,
                            audit::outcome::UNAVAILABLE,
                        )
                        .await;
                        return Ok(json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            &json!({"error": "Database unavailable and no cached config"}),
                        ));
                    }
                }
            }
        }
    } else {
        match state.cached_gateway_config() {
            Some(c) => (filter_config_by_namespace(&c, namespace), "cached"),
            None => {
                audit_backup_failure(
                    state,
                    actor,
                    namespace,
                    request_ctx,
                    resource_filter.as_ref(),
                    audit::failure_category::UNAVAILABLE,
                    audit::outcome::UNAVAILABLE,
                )
                .await;
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"error": "No database configured and no cached config available"}),
                ));
            }
        }
    };

    if source == "cached" && include_api_specs {
        warn!("Backup: cached fallback omits api_specs (ownership tags unavailable)");
    }

    let (
        body_bytes,
        proxy_count,
        consumer_count,
        plugin_config_count,
        upstream_count,
        api_specs_count,
        gateway_trust_bundles_count,
    ) = match serialize_backup_payload(config, source, resource_filter.as_ref(), None, None) {
        Ok(tuple) => tuple,
        Err(err) => {
            error!(error = %err, "failed to serialize backup payload");
            audit_backup_failure(
                state,
                actor,
                namespace,
                request_ctx,
                resource_filter.as_ref(),
                audit::failure_category::UNAVAILABLE,
                audit::AuditOutcome::Failure,
            )
            .await;
            return Ok(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({"error": "Failed to serialize backup payload"}),
            ));
        }
    };

    Ok(finalize_backup_export(
        state,
        actor,
        namespace,
        request_ctx,
        BackupExportPayload {
            resource_filter: resource_filter.as_ref(),
            source,
            body_bytes,
            proxy_count,
            consumer_count,
            plugin_config_count,
            upstream_count,
            api_specs_count,
            gateway_trust_bundles_count,
        },
    )
    .await)
}

/// Every database-independent admission error for a restore candidate, in the
/// order the restore response reports them: the validation pipeline, then
/// operator-provided upstream fields, then `allowed_ws_origins` admission.
///
/// Runs on the blocking pool inside
/// [`restore_admission::admit_restore_payload`]; tests reach it
/// synchronously through `_test_support`.
fn restore_candidate_validation_errors(
    candidate: &mut GatewayConfig,
    cert_expiry_days: u64,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Vec<String> {
    // Identity first: restore stamps namespaces from the already-validated
    // X-Ferrum-Namespace header, but payload resource IDs are hostile
    // boundary input. Reject malformed IDs before any other domain check so
    // a wiped-and-rewritten namespace cannot persist `|`-bearing identities
    // that would later collide after `namespace|id` encoding (issue #3094).
    //
    // Field validation uses the admission variant: restore refuses `"*"` /
    // non-origin `allowed_ws_origins` below, so the #5454 grandfathering
    // warning ("stored database/control-plane config is still loaded") would
    // be false here. File mode avoids it the same way (issue #7218).
    let result = ValidationPipeline::new(candidate)
        .validate_resource_ids(ValidationAction::Collect)
        .validate_all_fields_for_admission_with_ip_policy(
            cert_expiry_days,
            backend_allow_ips,
            ValidationAction::Collect,
        )
        .validate_unique_resource_ids(ValidationAction::Collect)
        .validate_unique_consumer_identities(ValidationAction::Collect)
        .validate_unique_consumer_credentials(ValidationAction::Collect)
        // Name uniqueness is enforced by `POST /batch`, file mode, and a
        // real unique index on `(namespace, name)` in every backend. It
        // must be refused here too, before the destructive clear, or a
        // duplicate-name payload wipes the namespace and only then fails
        // during persistence (issue #4265).
        .validate_unique_upstream_names(ValidationAction::Collect)
        .validate_unique_proxy_names(ValidationAction::Collect)
        .validate_hosts(ValidationAction::Collect)
        .validate_regex_listen_paths(ValidationAction::Collect)
        .validate_listen_path_encodings(ValidationAction::Collect)
        .validate_unique_listen_paths(ValidationAction::Collect)
        .validate_stream_proxies(ValidationAction::Collect)
        .validate_plugin_configs(backend_allow_ips, ValidationAction::Collect)
        .validate_upstream_references(ValidationAction::Collect)
        .validate_mesh_route_dispatch_references(ValidationAction::Collect)
        .validate_plugin_references(ValidationAction::Collect)
        .run();

    let mut errors = match result {
        Ok(errors) => errors,
        Err(error) => vec![error.to_string()],
    };
    // The stores refuse more same-path host pairs than the runtime does. Found
    // only during the import, such a pair fails after the namespace is cleared.
    errors.extend(candidate.stored_route_conflict_errors());
    // Restore is an operator-provided admin write, so reject mesh-PROJECTED
    // upstream fields the same way direct POST/PUT does. This check is
    // intentionally NOT part of the shared `validate_all_fields` step (that
    // step also runs on the mesh slice-apply path, where mesh-projected
    // upstreams legitimately carry these fields); operator paths invoke it
    // explicitly.
    for upstream in &candidate.upstreams {
        if let Err(errs) = upstream.validate_operator_provided_fields() {
            for e in errs {
                errors.push(format!("Upstream '{}': {}", upstream.id, e));
            }
        }
    }
    // Restore is an operator write, so reject CORS-style `"*"` / non-origin
    // `allowed_ws_origins` the same way `POST /proxies` does. Load snapshots
    // warn instead of failing (issue #5454).
    errors.extend(candidate.allowed_ws_origins_admission_errors());
    // Same for a `backend_path` that is not a path prefix (issue #7678).
    for proxy in &candidate.proxies {
        if let Some(error) = proxy.backend_path_admission_error() {
            errors.push(format!("Proxy '{}': {}", proxy.id, error));
        }
    }
    errors
}

/// Restore candidate admission errors computed on the calling thread, so a
/// test can capture the logs validation emits.
///
/// Reached through `_test_support`.
pub(crate) fn restore_candidate_validation_errors_for_test(
    candidate: &mut GatewayConfig,
    cert_expiry_days: u64,
    backend_allow_ips: &crate::config::BackendEgressPolicy,
) -> Vec<String> {
    restore_candidate_validation_errors(candidate, cert_expiry_days, backend_allow_ips)
}

/// Restore the gateway configuration from a backup payload.
/// `restore_errors` for a lost-lease recovery response that returns while the
/// restore guard is still held (issue #7062). Its Drop retains the durable
/// fence whenever the restore phase forbids release, so the response says the
/// namespace needs manual recovery.
fn restore_recovery_errors(
    guard: &MtlsDnsAdmissionGuardLifecycle,
    namespace: &str,
    mut errors: Vec<String>,
) -> Vec<String> {
    if !guard.restore_phase_allows_release() {
        error!(
            namespace = %namespace,
            "Restore: lost-lease recovery did not complete; namespace admission guard retained for manual recovery"
        );
        errors.push(RESTORE_ADMISSION_GUARD_RETAINED_MESSAGE.to_string());
    }
    errors
}

/// A stored resource that cannot be decoded, as response fields.
///
/// `resource_id` is left out when it is unknown. The decode error itself is
/// never sent: it can quote stored values.
fn data_integrity_error_detail(integrity_error: &SnapshotDataIntegrityError) -> serde_json::Value {
    let mut detail = json!({"resource_type": integrity_error.resource_type()});
    if let Some(resource_id) = integrity_error.resource_id() {
        detail["resource_id"] = json!(resource_id);
    }
    detail
}

/// The `500` body of a restore, with or without `If-Match`, that stops before
/// any delete because a stored resource cannot be decoded for the snapshot.
///
/// `restore_error_details` repeats the identity in `restore_errors` as fields,
/// so a client need not parse the text.
fn restore_data_integrity_body(integrity_error: &SnapshotDataIntegrityError) -> serde_json::Value {
    json!({
        "error": "Restore aborted: the prior configuration contains a data-integrity error and could not be snapshotted for rollback. Existing config was NOT deleted; repair the identified stored resource before retrying.",
        "restore_errors": [integrity_error.to_string()],
        "restore_error_details": [data_integrity_error_detail(integrity_error)],
        "failure_class": "data_integrity",
    })
}

/// Test-support access to [`restore_data_integrity_body`] (see
/// `crate::_test_support`).
#[doc(hidden)]
pub(crate) fn restore_data_integrity_body_for_test(
    integrity_error: &SnapshotDataIntegrityError,
) -> serde_json::Value {
    restore_data_integrity_body(integrity_error)
}

/// Test-support access to the `500` body of a conditional backup (see
/// `crate::_test_support`).
#[doc(hidden)]
pub(crate) fn conditional_backup_data_integrity_body_for_test(
    integrity_error: &SnapshotDataIntegrityError,
) -> serde_json::Value {
    conditional_snapshots::backup_data_integrity_body(integrity_error)
}

/// Test-support access to the `500` body of a deployment snapshot or a
/// conditional deployment mutation (see `crate::_test_support`).
#[doc(hidden)]
pub(crate) fn deployment_data_integrity_body_for_test(
    integrity_error: &SnapshotDataIntegrityError,
    durable: &str,
) -> serde_json::Value {
    deployment_mutations::undecodable_body(integrity_error, durable)
}

/// Why an unconditional restore is refused on a store that cannot commit it
/// atomically, unless the caller opts in with `confirm_non_atomic=true`.
pub(crate) const NON_ATOMIC_RESTORE_REFUSAL_MESSAGE: &str = "Restore refused: this database cannot commit an unconditional restore atomically \
     (MongoDB without a replica set has no multi-document transactions). \
     Proxies, plugin configs and their associations would be written in separate steps, so \
     a gateway or data plane that reloads during the restore may briefly serve routes \
     without their plugins, including authentication and access control. Existing config \
     was NOT deleted. Restore only while no live gateway polls this database and pass \
     confirm_non_atomic=true, or set FERRUM_MONGO_REPLICA_SET (or a ?replicaSet= URL option).";

/// The `409` body for an unconditional restore on a store without atomic
/// batches (standalone MongoDB), or `None` when the restore may proceed: the
/// store commits the proxy/plugin graph atomically, or the caller passed
/// `confirm_non_atomic=true`.
fn non_atomic_restore_refusal_body(
    atomic_supported: bool,
    query: Option<&str>,
) -> Option<serde_json::Value> {
    if atomic_supported || parse_confirm_non_atomic(query) {
        return None;
    }
    Some(json!({
        "error": NON_ATOMIC_RESTORE_REFUSAL_MESSAGE,
        "confirmation_required": "confirm_non_atomic=true",
    }))
}

/// Test seam for [`non_atomic_restore_refusal_body`].
pub(crate) fn non_atomic_restore_refusal_body_for_test(
    atomic_supported: bool,
    query: Option<&str>,
) -> Option<serde_json::Value> {
    non_atomic_restore_refusal_body(atomic_supported, query)
}

async fn handle_restore(
    state: &AdminState,
    actor: &AuditActor,
    body: &[u8],
    query: Option<&str>,
    namespace: &str,
    provisioner: Option<&str>,
    if_match: Option<&preconditions::IfMatch>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let apply_mode = match parse_live_apply_mode_query(query) {
        Ok(mode) => mode,
        Err(message) => {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": message}),
            ));
        }
    };
    // File/DP have no database. Report that before the generic read-only
    // gate so operators get the documented 503 rather than 403. Modes that
    // do have a database still run `admit_write` next, so
    // `FERRUM_ADMIN_READ_ONLY=true` cannot fall through to a write.
    let db = match require_db(state) {
        Ok(db) => db,
        Err(resp) => return Ok(*resp),
    };
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };

    if !parse_restore_confirm(query) {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "Restore is a destructive operation that replaces all existing configuration. Pass ?confirm=true to proceed."
            }),
        ));
    }
    if let Some(if_match) = if_match {
        if matches!(if_match, preconditions::IfMatch::Any) {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": "Conditional restore requires a strong namespace ETag; '*' is not accepted"}),
            ));
        }
        if let Err(unsupported) = db.ensure_atomic_batch_supported() {
            return Ok(atomic_batch_unsupported_response(&unsupported));
        }
    } else if let Some(body) =
        non_atomic_restore_refusal_body(db.ensure_atomic_batch_supported().is_ok(), query)
    {
        // Without multi-document transactions the import below writes
        // proxies and their plugins in separate steps; refuse before
        // anything is deleted unless the operator accepted that window.
        return Ok(json_response(StatusCode::CONFLICT, &body));
    }
    // Phase 1: Parse the body straight into typed structs before deleting
    // anything. `from_json_object_slice` forces the JSON-object branch, and
    // `RestorePayload` denies unknown fields (issue #5538): a top-level array,
    // a positional sequence, a scalar, or a misspelled collection key is a
    // `400` here rather than an envelope whose collections all defaulted to
    // empty and whose "successful" restore deleted the namespace.
    let payload = match restore_admission::parse_restore_payload(body) {
        Ok(payload) => payload,
        Err(error) => return Ok(restore_admission_error_response(&error)),
    };

    // A `namespace_registry` section taken from this namespace makes restore
    // a registry mutation too (issue #7532). It then takes registry admission
    // — the global registry key, then this namespace's key, the total order
    // every registry mutation uses — instead of plain namespace config
    // admission. The namespace guard is the same lease plain admission takes
    // and serves as restore's config admission guard; the global lease is
    // held beside it until the registry row is written, so no registry
    // mutation can interleave and the two acquisitions cannot deadlock.
    let registry_section_applies = payload
        .namespace_registry
        .as_ref()
        .is_some_and(|section| section.name == namespace);
    let admission_unavailable = |error: Option<&anyhow::Error>| {
        warn_persistence_failure_redacted("restore_namespace_admission_acquire");
        // A lease that could not be acquired in time is retryable, not the
        // database outage `failure_class: connectivity` reports.
        if error.is_some_and(is_mtls_dns_admission_unavailable) {
            return mtls_dns_admission_unavailable_response();
        }
        json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "Restore aborted: config admission unavailable. Existing config was NOT deleted.",
                "failure_class": "connectivity",
            }),
        )
    };
    let (mut namespace_registry_lease, mut namespace_config_admission_guard) =
        if registry_section_applies {
            match crud::lock_namespace_registry_admission(db.clone(), &[namespace])
                .await
                .map(crud::NamespaceRegistryAdmission::into_global_and_namespace)
            {
                Ok(Some((registry_lease, guard))) => (Some(registry_lease), guard),
                Ok(None) => return Ok(admission_unavailable(None)),
                Err(error) => return Ok(admission_unavailable(Some(&error))),
            }
        } else {
            match crud::lock_namespace_config_admission(db.clone(), namespace).await {
                Ok(guard) => (None, guard),
                Err(error) => return Ok(admission_unavailable(Some(&error))),
            }
        };
    info!(
        "Restore: parsed payload — {} proxies, {} consumers, {} plugin_configs, {} upstreams, {} api_specs ({} bytes)",
        payload.proxies.len(),
        payload.consumers.len(),
        payload.plugin_configs.len(),
        payload.upstreams.len(),
        payload
            .api_specs
            .as_ref()
            .map(|section| section.items.len())
            .unwrap_or(0),
        body.len()
    );

    // Phase 2: every database-independent admission step — resources,
    // `gateway_trust_bundles`, `api_specs` (with each stored spec document's
    // extension admission) and `namespace_registry` — through the one function
    // `ferrum-edge validate --backup` also runs, so the offline check accepts
    // exactly what this accepts (issue #7532). CPU-bound (normalization,
    // plugin construction, spec decompression), so it runs on the blocking
    // pool; it completes before any durable mutation.
    let policy = restore_admission::RestoreAdmissionPolicy::from_admin_state(state);
    let admission_namespace = namespace.to_string();
    let admission_provisioner = provisioner.map(str::to_string);
    let admission_subject = actor.sub.clone();
    let admitted = match tokio::task::spawn_blocking(move || {
        restore_admission::admit_restore_payload(
            payload,
            &admission_namespace,
            admission_provisioner.as_deref(),
            Some(&admission_subject),
            &policy,
        )
    })
    .await
    {
        Ok(Ok(admitted)) => admitted,
        Ok(Err(error)) => return Ok(restore_admission_error_response(&error)),
        Err(_error) => {
            warn_persistence_failure_redacted("restore_payload_validation_task");
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": "Restore aborted: payload validation could not complete. Existing config was NOT deleted."
                }),
            ));
        }
    };
    let restore_admission::AdmittedRestore {
        mut payload,
        api_specs: admitted_api_specs,
        namespace_registry_description,
        namespace_registry_present: _,
    } = admitted;

    // Phase 3: checks that depend on the target database rather than on the
    // payload.
    if payload
        .plugin_configs
        .iter()
        .any(|plugin| plugin.enabled && plugin.plugin_name == "prometheus_metrics")
    {
        match crud::enabled_prometheus_metrics_owner_exists_outside_namespace(
            db.as_ref(),
            namespace,
        )
        .await
        {
            Ok(true) => {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({
                        "error": restore_admission::RESTORE_VALIDATION_FAILED_MESSAGE,
                        "validation_errors": [
                            "prometheus_metrics permits at most one enabled global instance; another namespace already owns the process registry"
                        ],
                    }),
                ));
            }
            Ok(false) => {}
            Err(_error) => {
                warn_persistence_failure_redacted("restore_prometheus_metrics_ownership_check");
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({
                        "error": "Restore aborted: prometheus_metrics ownership could not be validated because the database is unavailable. Existing config was NOT deleted."
                    }),
                ));
            }
        }
    }

    // A backup without the versioned api_specs section requires an explicit
    // confirmation when the target namespace currently holds specs.
    let validated_api_specs: Vec<crate::config::types::ApiSpec> = match admitted_api_specs {
        Some(specs) => specs,
        None => {
            let existing_specs = match db.count_api_specs(namespace).await {
                Ok(count) => count,
                Err(_error) => {
                    warn_persistence_failure_redacted("restore_api_specs_preflight_count");
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({
                            "error": "Restore aborted: could not inspect existing API specs before delete. Existing config was NOT deleted.",
                            "failure_class": "connectivity",
                        }),
                    ));
                }
            };
            if existing_specs > 0 && !parse_confirm_api_spec_deletion(query) {
                return Ok(json_response(
                    StatusCode::CONFLICT,
                    &json!({
                        "error": format!(
                            "This backup omits the versioned api_specs section, but the target namespace currently has {existing_specs} API spec(s). Restoring would permanently delete those documents. Pass ?confirm=true&confirm_api_spec_deletion=true to proceed, or restore from a backup that includes api_specs."
                        ),
                        "api_specs_at_risk": existing_specs,
                        "confirmation_required": "confirm_api_spec_deletion=true",
                    }),
                ));
            }
            // Legacy backup: strip ownership tags so restored resources become
            // hand-managed rather than pointing at deleted specs.
            clear_api_spec_ownership_tags(&mut payload);
            Vec::new()
        }
    };

    // Complete all payload preparation before changing durable state. The
    // fallible step (Basic-auth credential hashing) already ran inside
    // admission, so the offline check refuses what it would refuse.
    normalize_restore_payload_timestamps(&mut payload, UtcTimestamp::now());
    // Namespace was already stamped on the validated candidate; re-apply
    // idempotently so preparation stays fail-closed if a resource somehow
    // lost its boundary.
    apply_payload_namespace(&mut payload, namespace);

    // Decide the registry row write under the held registry admission, before
    // anything is deleted (issue #7532): an identical row needs no write, and
    // a change the backend cannot make atomically (standalone MongoDB) is
    // refused here, while the existing configuration is untouched.
    let namespace_registry_write = match plan_restore_namespace_registry(
        db.as_ref(),
        namespace,
        namespace_registry_description,
    )
    .await
    {
        Ok(write) => write,
        Err(response) => return Ok(response),
    };

    // Acquire one datastore owner before the authoritative rollback snapshot
    // and retain it through clear, import, and any compensating replay. This is
    // the cross-process counterpart to the in-process admission mutex above.
    let mut restore_guard = match MtlsDnsAdmissionGuardLifecycle::acquire(db.clone(), namespace)
        .await
    {
        Ok(guard) => guard,
        Err(error) => {
            warn_persistence_failure_redacted("restore_mtls_admission_guard_acquire");
            if crate::config::db_loader::is_transient_database_error(&error) {
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({
                        "error": "Restore aborted: the pre-snapshot namespace admission guard could not be acquired because the database is unavailable. Existing config was NOT deleted; retry once the database is reachable.",
                        "restore_errors": ["failed to acquire the pre-snapshot namespace admission guard: database unavailable"],
                        "failure_class": "connectivity",
                    }),
                ));
            }
            return Ok(mtls_dns_admission_unavailable_response());
        }
    };
    let restore_mode = BatchConfigWriteMode::GuardedAdmission {
        guard_owner: restore_guard.guard_owner().to_string(),
    };

    if let Some(if_match) = if_match {
        // The registry row is written inside the conditional replacement
        // transaction itself, which compares the namespace ETag (whose
        // representation includes the registry row) under the same pinned
        // namespace lease: a registry change after the backup is a `412`, and
        // the write can never overwrite a newer description.
        let registry_description = namespace_registry_write
            .as_ref()
            .map(|write| write.description.clone());
        let response = conditional_snapshots::restore(
            state,
            actor,
            db.as_ref(),
            namespace,
            &payload,
            &validated_api_specs,
            registry_description,
            if_match,
            &restore_mode,
            &mut namespace_config_admission_guard,
        )
        .await;
        if restore_guard.release().await.is_err() {
            error_persistence_failure_redacted("conditional_restore_guard_release");
            if response.status().is_success() && apply_mode == LiveApplyMode::Sync {
                state.wake_control_plane_after_restore_error(namespace);
            }
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": "Conditional restore outcome requires verification; admission guard release failed"}),
            ));
        }
        if response.status().is_success() {
            if let Some(write) = namespace_registry_write {
                record_restore_namespace_registry_audit(state, actor, db.clone(), namespace, write)
                    .await;
            }
            // The registry row committed with the replacement; the global
            // registry lease is not needed for live apply.
            drop(namespace_registry_lease);
            return Ok(state
                .complete_live_config_mutation_after_commit_boxed(
                    namespace,
                    (namespace_config_admission_guard, _write_permit),
                    response,
                    apply_mode,
                )
                .await);
        }
        return Ok(response);
    }

    // Snapshot the namespace before deletion so a failure in any independently
    // committed import chunk (or a partial clear) can be compensated on every
    // database backend. The snapshot loads RAW rows from the primary without the
    // fatal validation pipeline, so an invalid-but-present config (exactly what
    // restore is used to repair) still snapshots and keeps rollback available.
    //
    // Fail-safe: abort before delete if either the primary is unavailable or a
    // corrupt row/document prevents an exact rollback snapshot.
    let snapshot = match snapshot_namespace_for_rollback(db.as_ref(), namespace).await {
        Ok(snapshot) => snapshot,
        Err(error) => {
            if let Err(_release_error) = restore_guard.release().await {
                error_persistence_failure_redacted("restore_guard_release_after_snapshot_failure");
            }
            if let Some(integrity_error) = error.downcast_ref::<SnapshotDataIntegrityError>() {
                error!(
                    namespace = %namespace,
                    "Restore: aborting — prior config could not be snapshotted for rollback; existing config NOT deleted"
                );
                return Ok(json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &restore_data_integrity_body(integrity_error),
                ));
            }
            error_persistence_failure_redacted("restore_rollback_snapshot");
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": "Restore aborted: the prior configuration could not be snapshotted for rollback (database unavailable). Existing config was NOT deleted; retry once the database is reachable.",
                    "restore_errors": ["failed to snapshot prior config for rollback: Database unavailable — operation failed"],
                    "failure_class": "connectivity",
                }),
            ));
        }
    };

    // Phase 3: Delete all existing resources in the namespace (safe: payload is
    // validated and the prior state has been snapshotted from the primary above).
    let delete_operation = restore_guard.operation();
    let delete_completion = match namespace_config_admission_guard
        .run_to_completion_while_held(
            // A successful clear enters the incomplete-restore phase inside
            // the dispatched future, so cancellation at any later await point
            // (including inside the admission wrapper) retains the fence.
            delete_operation.run_restore_clear(db.delete_all_resources(namespace, &restore_mode)),
        )
        .await
    {
        Ok(result) => result,
        Err(_error) => {
            warn_persistence_failure_redacted("restore_namespace_admission_before_clear");
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": CONFIG_ADMISSION_UNAVAILABLE_MESSAGE}),
            ));
        }
    };
    let (delete_result, delete_admission_error) = match delete_completion {
        crud::NamespaceConfigAdmissionCompletion::Held(result) => (result, None),
        crud::NamespaceConfigAdmissionCompletion::Lost { result, error } => (result, Some(error)),
    };
    // A successful clear already entered `MtlsDnsRestorePhase::Cleared`
    // (inside `run_restore_clear`): a cancelled restore after the clear is
    // still an incomplete multi-phase mutation, and the durable fence stays
    // retained until import or compensating rollback reaches a definitive
    // result. Nested `run_mutation` calls cannot settle that phase.
    if let Some(_error) = delete_admission_error {
        error_persistence_failure_redacted("restore_namespace_admission_lost_during_clear");
        let lost_generation = namespace_config_admission_guard.generation();
        // The restore guard (the durable mTLS DNS fence) is NOT released for
        // recovery (issue #7062): it stays held across the lease reacquisition
        // below and carries the recovery, so no window exists in which guarded
        // writes are admitted over a cleared or partially cleared namespace.
        // A failed or cancelled reacquisition drops it in an incomplete phase,
        // and its Drop retains the fence. A clear that failed without a
        // definitive atomic abort may have removed some rows, so it is
        // incomplete too.
        let clear_commit_unknown = delete_result
            .as_ref()
            .is_err_and(|error| error.has_unknown_commit_result());
        let clear_may_be_partial = delete_result
            .as_ref()
            .is_err_and(|error| !error.mode().is_atomic() && !error.has_unknown_commit_result());
        if let Err(error) = delete_result.as_ref()
            && (!error.mode().is_atomic() || error.has_unknown_commit_result())
        {
            restore_guard.retain_restore_cleared();
        }
        // Recovery never writes the registry row. Release the global registry
        // lease first, so reacquiring the namespace key alone cannot wait on a
        // registry mutation that is itself waiting for this global key.
        drop(namespace_registry_lease.take());
        drop(namespace_config_admission_guard);
        namespace_config_admission_guard = match crud::lock_namespace_config_admission(
            db.clone(),
            namespace,
        )
        .await
        {
            Ok(guard) => guard,
            Err(recovery_error) => {
                let response_error = redacted_recovery_error_message(
                    "restore_namespace_admission_reacquire_after_clear",
                    if clear_commit_unknown {
                        "Config admission was lost during an ambiguous restore clear (clear commit outcome unknown) and could not be reacquired for recovery"
                    } else {
                        "Config admission was lost during restore clear and could not be reacquired for recovery"
                    },
                    &recovery_error,
                );
                if clear_commit_unknown && state.admin_audit_enabled {
                    let event = audit::AuditEvent::new(
                        actor,
                        "restore",
                        "gateway_config",
                        namespace,
                        namespace,
                        json!({
                            "rollback": "unknown_clear_outcome",
                            "clear_commit_unknown": true,
                            "admission_reacquire_failed": true,
                        }),
                    )
                    .with_outcome(audit::AuditOutcome::UnknownOutcome);
                    record_operation_audit(state, event).await;
                }
                let mut body = json!({
                    "error": response_error,
                    "restore_errors": restore_recovery_errors(
                        &restore_guard,
                        namespace,
                        vec![NAMESPACE_ADMISSION_LOST_MESSAGE.to_string()],
                    ),
                });
                if clear_commit_unknown {
                    body["rollback"] = json!("unknown_clear_outcome");
                }
                return Ok(json_response(StatusCode::SERVICE_UNAVAILABLE, &body));
            }
        };
        let intervening_write =
            !namespace_config_admission_guard.immediately_succeeds_generation(lost_generation);
        if delete_result.is_ok() {
            let restore_errors = vec![NAMESPACE_ADMISSION_LOST_MESSAGE.to_string()];
            let rollback = async {
                if intervening_write {
                    finish_failed_restore_after_intervening_clear(
                        state,
                        db.clone(),
                        actor,
                        namespace,
                        restore_errors,
                        &snapshot,
                        &mut restore_guard,
                    )
                    .await
                } else {
                    finish_failed_restore(
                        state,
                        db.clone(),
                        actor,
                        namespace,
                        restore_errors,
                        &snapshot,
                        &mut restore_guard,
                    )
                    .await
                }
            };
            return Ok(
                match namespace_config_admission_guard
                    .run_to_completion_while_held(rollback)
                    .await
                {
                    Ok(crud::NamespaceConfigAdmissionCompletion::Held(response)) => response,
                    Ok(crud::NamespaceConfigAdmissionCompletion::Lost { result, error: _ }) => {
                        error_persistence_failure_redacted(
                            "restore_namespace_admission_lost_after_clear_recovery",
                        );
                        result
                    }
                    Err(rollback_error) => {
                        let response_error = redacted_recovery_error_message(
                            "restore_namespace_admission_before_clear_recovery",
                            "Config admission was unavailable before restore clear recovery",
                            &rollback_error,
                        );
                        json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            &json!({
                                "error": response_error,
                                "restore_errors": restore_recovery_errors(
                                    &restore_guard,
                                    namespace,
                                    vec![NAMESPACE_ADMISSION_LOST_MESSAGE.to_string()],
                                ),
                            }),
                        )
                    }
                },
            );
        }
        if intervening_write {
            // A clear that may have removed rows leaves the guard in the
            // cleared phase: returning drops it and its Drop keeps the fence.
            let restore_errors = restore_recovery_errors(
                &restore_guard,
                namespace,
                vec![NAMESPACE_ADMISSION_LOST_MESSAGE.to_string()],
            );
            if clear_commit_unknown && state.admin_audit_enabled {
                let event = audit::AuditEvent::new(
                    actor,
                    "restore",
                    "gateway_config",
                    namespace,
                    namespace,
                    json!({
                        "rollback": "unknown_clear_outcome",
                        "clear_commit_unknown": true,
                        "intervening_write": true,
                    }),
                )
                .with_outcome(audit::AuditOutcome::UnknownOutcome);
                record_operation_audit(state, event).await;
            }
            let (error_msg, rollback_status) = if clear_commit_unknown {
                (
                    "Config admission was lost during an ambiguous restore clear (clear commit outcome unknown) after another writer acquired the namespace lease",
                    "unknown_clear_outcome",
                )
            } else if clear_may_be_partial {
                (
                    "Config admission was lost during a potentially partial non-atomic restore clear after another writer acquired the namespace lease; rollback skipped",
                    "skipped_after_intervening_write",
                )
            } else {
                (
                    "Config admission was lost during a failed restore clear after another writer acquired the namespace lease",
                    "not_needed_after_intervening_write",
                )
            };
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": error_msg,
                    "restore_errors": restore_errors,
                    "rollback": rollback_status,
                }),
            ));
        }
    }
    if let Err(e) = delete_result {
        let clear_error = redacted_recovery_error_message(
            "restore_clear_existing_config",
            "failed to clear existing config",
            &e,
        );
        if e.mode().is_atomic() {
            if e.has_unknown_commit_result() {
                // The server may have committed even though the client did not
                // receive an acknowledgement. Retain the fence across
                // cancellation until an owner-qualified verification resolves
                // that ambiguity.
                restore_guard.retain_restore_cleared();
                let verification = db.count_namespace_resources(namespace).await;
                if verification.is_err() {
                    error_persistence_failure_redacted(
                        "restore_ambiguous_atomic_clear_verification",
                    );
                }
                let clear_verification =
                    classify_atomic_clear_verification(snapshot.resource_counts(), verification);
                return Ok(if clear_verification.requires_guard_retention() {
                    finish_unknown_atomic_delete_failure(
                        state,
                        db.clone(),
                        actor,
                        namespace,
                        clear_error,
                        &restore_guard,
                    )
                    .await
                } else {
                    finish_failed_restore(
                        state,
                        db.clone(),
                        actor,
                        namespace,
                        vec![clear_error],
                        &snapshot,
                        &mut restore_guard,
                    )
                    .await
                });
            }
            // A definitive atomic abort retains the prior config, including
            // api_specs. Preserve the short-circuit and do not re-clear it.
            return Ok(finish_atomic_delete_failure(
                state,
                db.clone(),
                actor,
                namespace,
                clear_error,
                &mut restore_guard,
            )
            .await);
        }
        // Non-atomic clear (standalone Mongo deletes collections one-by-one) can
        // leave the namespace in a mixed state, so attempt the same best-effort
        // rollback the import-failure path uses.
        return Ok(finish_failed_restore(
            state,
            db.clone(),
            actor,
            namespace,
            vec![clear_error],
            &snapshot,
            &mut restore_guard,
        )
        .await);
    }

    info!("Restore: cleared existing config, beginning import");

    // Phase 3: Import resources in dependency order.
    // Each batch_create_* method internally chunks into 1,000-record
    // transactions to keep WAL/redo size bounded.
    let import_operation = restore_guard.operation();
    let import_completion = match namespace_config_admission_guard
        .run_to_completion_while_held(import_operation.run_restore_import(
            persist_payload_resources(
                db.as_ref(),
                &payload,
                &validated_api_specs,
                namespace,
                false,
                &restore_mode,
            ),
            |(_, errors, _): &(PersistCounts, Vec<String>, bool)| errors.is_empty(),
        ))
        .await
    {
        Ok(result) => result,
        Err(_error) => {
            warn_persistence_failure_redacted("restore_namespace_admission_before_import");
            // Phase 2 already committed the namespace clear; returning drops
            // `restore_guard` in the cleared phase, retaining the durable
            // admission fence, so signal the retained guard explicitly.
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": "Config admission was lost after restore clear before import could begin; namespace admission guard retained for manual recovery",
                    "restore_errors": restore_recovery_errors(
                        &restore_guard,
                        namespace,
                        vec![NAMESPACE_ADMISSION_LOST_MESSAGE.to_string()],
                    ),
                }),
            ));
        }
    };
    let (created, errors, _) = match import_completion {
        crud::NamespaceConfigAdmissionCompletion::Held(result) => result,
        crud::NamespaceConfigAdmissionCompletion::Lost {
            result: (_, mut errors, _),
            error: _,
        } => {
            error_persistence_failure_redacted("restore_namespace_admission_lost_during_import");
            errors.insert(0, NAMESPACE_ADMISSION_LOST_MESSAGE.to_string());
            restore_guard.retain_restore_import_failed();
            let lost_generation = namespace_config_admission_guard.generation();
            // As after a lost clear (issue #7062): the restore guard keeps the
            // durable fence across the lease reacquisition and carries the
            // rollback. Every early return below drops it in the failed-import
            // phase, so its Drop retains the fence over the partially imported
            // namespace. The registry lease goes first, as after a lost clear.
            drop(namespace_registry_lease.take());
            drop(namespace_config_admission_guard);
            let rollback_guard = match crud::lock_namespace_config_admission(db.clone(), namespace)
                .await
            {
                Ok(guard) => guard,
                Err(rollback_error) => {
                    let response_error = redacted_recovery_error_message(
                        "restore_namespace_admission_reacquire_for_import_rollback",
                        "Config admission was lost during restore and could not be reacquired for rollback",
                        &rollback_error,
                    );
                    return Ok(json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({
                            "error": response_error,
                            "restore_errors": restore_recovery_errors(&restore_guard, namespace, errors),
                        }),
                    ));
                }
            };
            if !rollback_guard.immediately_succeeds_generation(lost_generation) {
                errors.push(RESTORE_ADMISSION_GUARD_RETAINED_MESSAGE.to_string());
                error!(
                    namespace = %namespace,
                    "Restore: import rollback skipped after an intervening namespace lease; namespace admission guard retained for manual recovery"
                );
                return Ok(json_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({
                        "error": "Config admission was lost during restore import; rollback was skipped because another writer acquired the namespace lease",
                        "restore_errors": errors,
                        "rollback": "skipped_after_intervening_write",
                    }),
                ));
            }
            let rollback = finish_failed_restore(
                state,
                db.clone(),
                actor,
                namespace,
                errors,
                &snapshot,
                &mut restore_guard,
            );
            return Ok(
                match rollback_guard.run_to_completion_while_held(rollback).await {
                    Ok(crud::NamespaceConfigAdmissionCompletion::Held(response)) => response,
                    Ok(crud::NamespaceConfigAdmissionCompletion::Lost { result, error: _ }) => {
                        error_persistence_failure_redacted(
                            "restore_namespace_admission_lost_after_import_rollback",
                        );
                        result
                    }
                    Err(rollback_error) => {
                        let response_error = redacted_recovery_error_message(
                            "restore_namespace_admission_before_import_rollback",
                            "Config admission was unavailable before restore import rollback",
                            &rollback_error,
                        );
                        json_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            &json!({
                                "error": response_error,
                                "restore_errors": restore_recovery_errors(
                                    &restore_guard,
                                    namespace,
                                    vec![NAMESPACE_ADMISSION_LOST_MESSAGE.to_string()],
                                ),
                            }),
                        )
                    }
                },
            );
        }
    };

    info!(
        "Restore: imported {} proxies, {} consumers, {} plugin_configs, {} upstreams, {} api_specs",
        created.proxies,
        created.consumers,
        created.plugin_configs,
        created.upstreams,
        created.api_specs
    );

    let response = json!({
        "restored": {
            "proxies": created.proxies,
            "consumers": created.consumers,
            "plugin_configs": created.plugin_configs,
            "upstreams": created.upstreams,
            "api_specs": created.api_specs,
            "gateway_trust_bundles": created.gateway_trust_bundles,
        }
    });

    if !errors.is_empty() {
        error!(
            namespace = %namespace,
            error_count = errors.len(),
            detail_withheld = true,
            "Restore: import failed; rolling back namespace"
        );
        let rollback = finish_failed_restore(
            state,
            db.clone(),
            actor,
            namespace,
            errors,
            &snapshot,
            &mut restore_guard,
        );
        return Ok(
            match namespace_config_admission_guard
                .run_to_completion_while_held(rollback)
                .await
            {
                Ok(crud::NamespaceConfigAdmissionCompletion::Held(response)) => response,
                Ok(crud::NamespaceConfigAdmissionCompletion::Lost { result, error: _ }) => {
                    error_persistence_failure_redacted(
                        "restore_namespace_admission_lost_after_failed_import_rollback",
                    );
                    result
                }
                Err(error) => {
                    let response_error = redacted_recovery_error_message(
                        "restore_namespace_admission_during_rollback",
                        "Config admission unavailable during restore rollback",
                        &error,
                    );
                    json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({"error": response_error}),
                    )
                }
            },
        );
    }

    // Releases are driven by the recorded restore phase, so a successful
    // import must have entered `ImportedOk`. Any other phase means the
    // namespace may be half-restored: fail closed and keep the fence.
    if !restore_guard.restore_phase_allows_release() {
        error!(
            namespace = %namespace,
            "Restore: import outcome was not recorded as successful; namespace admission guard retained for manual recovery"
        );
        return Ok(json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({
                "error": "Restore outcome requires manual verification; the namespace admission guard was retained",
                "restore_errors": [RESTORE_ADMISSION_GUARD_RETAINED_MESSAGE],
            }),
        ));
    }

    if let Err(_error) = restore_guard.release().await {
        error_persistence_failure_redacted("restore_guard_release_after_successful_import");
        if apply_mode == LiveApplyMode::Sync {
            state.wake_control_plane_after_restore_error(namespace);
        }
        return Ok(json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({
                "error": "Restore outcome requires manual verification; the namespace admission guard was retained",
                "restore_errors": ["failed to release restore admission guard"],
            }),
        ));
    }

    let event = audit::AuditEvent::new(
        actor,
        "restore",
        "gateway_config",
        namespace,
        namespace,
        audit::update_diff(
            json!({"replaced_namespace": namespace}),
            response["restored"].clone(),
        ),
    );
    if let Err(error) = audit::record(state.admin_audit_enabled, db.clone(), event).await {
        log_audit_enqueue_failure(&error);
    }

    // The registry row is written while restore still holds the registry
    // admission it took before the clear and the write-topology permit, and
    // before live apply is awaited (issue #7532). It runs after the restore
    // guard is released because a registry write takes that same namespace
    // fence without an owner.
    let response = match namespace_registry_write {
        Some(write) => match namespace_registry_lease.as_ref() {
            Some(registry_lease) => match write_restore_namespace_registry(
                state,
                actor,
                db.clone(),
                namespace,
                registry_lease,
                &namespace_config_admission_guard,
                write,
            )
            .await
            {
                Ok(()) => json_response(StatusCode::OK, &response),
                Err(partial) => partial,
            },
            // A write is planned only when the section applies, which is
            // exactly when the registry lease was taken; fail closed anyway.
            None => restore_namespace_registry_partial_failure(),
        },
        None => json_response(StatusCode::OK, &response),
    };
    // The registry row is settled; live apply needs only the namespace guard
    // and the write-topology permit.
    drop(namespace_registry_lease);

    // The configuration is committed even when the registry row is not. Publish
    // it as a successful restore would: a deferred one waits for the tick.
    if !response.status().is_success() && apply_mode == LiveApplyMode::Sync {
        state.wake_control_plane_after_restore_error(namespace);
    }

    Ok(state
        .complete_live_config_mutation_after_commit_boxed(
            namespace,
            (namespace_config_admission_guard, _write_permit),
            response,
            apply_mode,
        )
        .await)
}

/// Map a restore admission refusal onto the response restore has always
/// returned for it.
fn restore_admission_error_response(
    error: &restore_admission::RestoreAdmissionError,
) -> Response<Full<Bytes>> {
    match error {
        restore_admission::RestoreAdmissionError::Invalid(message) => {
            json_response(StatusCode::BAD_REQUEST, &json!({"error": message}))
        }
        restore_admission::RestoreAdmissionError::Validation(errors) => json_response(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": restore_admission::RESTORE_VALIDATION_FAILED_MESSAGE,
                "validation_errors": errors,
            }),
        ),
        restore_admission::RestoreAdmissionError::Preparation(errors) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({
                "error": "Restore preparation failed; existing config was not changed and prior config retained",
                "restore_errors": errors,
            }),
        ),
        restore_admission::RestoreAdmissionError::Unavailable(_detail) => {
            warn_persistence_failure_redacted("restore_plugin_validation_client");
            json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": "Restore aborted: plugin security composition could not be validated. Existing config was NOT deleted."
                }),
            )
        }
    }
}

/// The registry row write a restore with a same-namespace `namespace_registry`
/// section performs (issue #7532), decided before anything is deleted.
struct RestoreNamespaceRegistryWrite {
    /// The row as it stood under the held registry admission.
    existing: Option<crate::config::namespace_registry::NamespaceRecord>,
    /// The description the backup's section carries.
    description: Option<String>,
}

/// `error` of the `501` a restore whose `namespace_registry` section would
/// change the registry row returns when the backend cannot change it
/// atomically (standalone MongoDB).
const RESTORE_NAMESPACE_REGISTRY_UNSUPPORTED_MESSAGE: &str = "Restore aborted: this backup's namespace_registry section changes the namespace registry row, which this database cannot write atomically. Existing config was NOT deleted. Configure a MongoDB replica set (FERRUM_MONGO_REPLICA_SET), or remove the namespace_registry section to restore the configuration alone.";

/// Decide what restore does with the target namespace's registry row, under
/// the registry admission restore already holds.
///
/// `None` description (no applicable section) and a row that already matches
/// the backup need no write, so an unchanged backup restores on every backend,
/// standalone MongoDB included. A change on a backend without atomic registry
/// writes is refused with `501` before the clear.
#[allow(clippy::result_large_err)]
async fn plan_restore_namespace_registry(
    db: &dyn DatabaseBackend,
    namespace: &str,
    description: Option<Option<String>>,
) -> Result<Option<RestoreNamespaceRegistryWrite>, Response<Full<Bytes>>> {
    let Some(description) = description else {
        return Ok(None);
    };
    let existing = match db.get_namespace(namespace).await {
        Ok(existing) => existing,
        Err(error)
            if crate::config::namespace_registry::is_namespace_registry_corrupt(&error)
                .is_some() =>
        {
            error!(
                namespace = %namespace,
                "Restore: aborting — the namespace registry record cannot be decoded; existing config NOT deleted"
            );
            return Err(json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &restore_data_integrity_body(&SnapshotDataIntegrityError::namespace_record(
                    namespace, error,
                )),
            ));
        }
        Err(_error) => {
            warn_persistence_failure_redacted("restore_namespace_registry_read");
            return Err(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": "Restore aborted: the namespace registry row could not be read. Existing config was NOT deleted.",
                    "failure_class": "connectivity",
                }),
            ));
        }
    };
    if existing
        .as_ref()
        .is_some_and(|record| record.description == description)
    {
        return Ok(None);
    }
    if let Err(unsupported) = db.ensure_namespace_registry_atomicity_supported() {
        return Err(json_response(
            StatusCode::NOT_IMPLEMENTED,
            &json!({
                "error": RESTORE_NAMESPACE_REGISTRY_UNSUPPORTED_MESSAGE,
                "detail": unsupported.detail(),
            }),
        ));
    }
    Ok(Some(RestoreNamespaceRegistryWrite {
        existing,
        description,
    }))
}

/// The `500` a restore returns when its configuration committed but the
/// registry row write that follows it failed.
fn restore_namespace_registry_partial_failure() -> Response<Full<Bytes>> {
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({
            "error": "Restore committed the namespace configuration, but the namespace registry row from the backup's namespace_registry section was not written. Retry the restore, or set the description with PUT /namespaces/{name}.",
            "restore_errors": ["namespace registry write failed after the configuration was restored"],
            "configuration_restored": true,
        }),
    )
}

/// Write the planned registry row after a non-conditional restore committed
/// its configuration, under the registry admission (global key plus the
/// namespace's key) restore took before the clear and while the
/// write-topology permit is still held.
///
/// A row that exists, or a namespace that now holds the restored resources,
/// is updated (which also registers a namespace that had only derived
/// existence); an empty, unregistered namespace is created. A failure is the
/// partial `500`: resource writes are chunked, so there is no transaction the
/// row could join.
#[allow(clippy::result_large_err)]
async fn write_restore_namespace_registry(
    state: &AdminState,
    actor: &AuditActor,
    db: Arc<dyn DatabaseBackend>,
    namespace: &str,
    registry_lease: &crud::NamespaceRegistryGlobalLease,
    namespace_guard: &crud::NamespaceConfigAdmissionGuard,
    write: RestoreNamespaceRegistryWrite,
) -> Result<(), Response<Full<Bytes>>> {
    let occupied = match write.existing {
        Some(_) => true,
        None => match db.namespace_has_resources(namespace).await {
            Ok(occupied) => occupied,
            Err(_error) => {
                warn_persistence_failure_redacted("restore_namespace_registry_occupancy");
                return Err(restore_namespace_registry_partial_failure());
            }
        },
    };
    let holds = registry_lease.holds_with(namespace_guard);
    let written = if occupied {
        settle_namespace_registry_completion(
            registry_lease
                .run_to_completion_while_held(db.update_namespace(
                    namespace,
                    namespace,
                    Some(write.description.clone()),
                    &holds,
                ))
                .await,
        )
    } else {
        let record = crate::config::namespace_registry::NamespaceRecord::new(
            namespace.to_string(),
            write.description.clone(),
            UtcTimestamp::now(),
        );
        settle_namespace_registry_completion(
            registry_lease
                .run_to_completion_while_held(db.create_namespace(&record, &holds))
                .await,
        )
        .map(|()| record)
    };
    drop(holds);
    match written {
        Ok(_record) => {
            record_restore_namespace_registry_audit(state, actor, db, namespace, write).await;
            Ok(())
        }
        Err(_response) => {
            warn_persistence_failure_redacted("restore_namespace_registry_write");
            Err(restore_namespace_registry_partial_failure())
        }
    }
}

/// Audit the registry row a restore wrote: `create` for a namespace that had
/// no row, otherwise `update` with the before/after descriptions.
async fn record_restore_namespace_registry_audit(
    state: &AdminState,
    actor: &AuditActor,
    db: Arc<dyn DatabaseBackend>,
    namespace: &str,
    write: RestoreNamespaceRegistryWrite,
) {
    let event = match write.existing {
        Some(before) => {
            let mut after = before.clone();
            after.description = write.description;
            audit::AuditEvent::new(
                actor,
                "update",
                "namespace",
                namespace,
                namespace,
                audit::update_diff(before.audit_body(), after.audit_body()),
            )
        }
        None => {
            let record = crate::config::namespace_registry::NamespaceRecord::new(
                namespace.to_string(),
                write.description,
                UtcTimestamp::now(),
            );
            audit::AuditEvent::new(
                actor,
                "create",
                "namespace",
                namespace,
                namespace,
                audit::create_diff(record.audit_body()),
            )
        }
    };
    if let Err(error) = audit::record(state.admin_audit_enabled, db, event).await {
        log_audit_enqueue_failure(&error);
    }
}

fn parse_audit_filter(
    query: Option<&str>,
    pagination: &PaginationParams,
) -> Result<audit::AuditListFilter, Box<Response<Full<Bytes>>>> {
    // Shared with the pre-body check in `enforce_route_pagination_bounds`, so a
    // too-large offset yields this same 400 whether or not a body was sent.
    let offset = audit_pagination_offset(pagination.offset)?;
    let mut filter = audit::AuditListFilter {
        limit: pagination.limit.clamp(1, MAX_PAGE_SIZE) as u32,
        offset,
        ..Default::default()
    };

    if let Some(query) = query {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "actor" => filter.actor = Some(value.into_owned()),
                "action" => filter.action = Some(value.into_owned()),
                "resource_type" => filter.resource_type = Some(value.into_owned()),
                "resource_id" => filter.resource_id = Some(value.into_owned()),
                "start" => {
                    // chrono-compatible parse (issue #7419): the same inputs
                    // are accepted; a leap second normalizes and an instant
                    // outside UtcTimestamp's range is rejected like any
                    // invalid value.
                    filter.start = Some(
                        crate::time_compat::parse_rfc3339_chrono(&value)
                            .and_then(|parsed| parsed.to_utc_timestamp())
                            .map_err(|e| {
                                Box::new(json_response(
                                    StatusCode::BAD_REQUEST,
                                    &json!({"error": format!("Invalid audit start timestamp: {}", e)}),
                                ))
                            })?,
                    );
                }
                "end" => {
                    // chrono-compatible parse (issue #7419): the same inputs
                    // are accepted; a leap second normalizes and an instant
                    // outside UtcTimestamp's range is rejected like any
                    // invalid value.
                    filter.end = Some(
                        crate::time_compat::parse_rfc3339_chrono(&value)
                            .and_then(|parsed| parsed.to_utc_timestamp())
                            .map_err(|e| {
                                Box::new(json_response(
                                    StatusCode::BAD_REQUEST,
                                    &json!({"error": format!("Invalid audit end timestamp: {}", e)}),
                                ))
                            })?,
                    );
                }
                // `limit`/`offset` are owned by `parse_pagination`, which has
                // already validated and bounded them into `pagination`.
                "limit" | "offset" => {}
                _ => {}
            }
        }
    }

    Ok(filter)
}

async fn handle_audit_list(
    state: &AdminState,
    pagination: &PaginationParams,
    query: Option<&str>,
    namespace: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let db = match require_db(state) {
        Ok(db) => db,
        Err(resp) => return Ok(*resp),
    };
    let filter = match parse_audit_filter(query, pagination) {
        Ok(filter) => filter,
        Err(resp) => return Ok(*resp),
    };

    match db.list_audit_events(namespace, &filter).await {
        Ok(result) => {
            let next_offset = advancing_u32_offset(filter.offset, result.items.len(), result.total);
            Ok(json_response(
                StatusCode::OK,
                &json!({
                    "items": result.items,
                    "limit": filter.limit,
                    "offset": filter.offset,
                    "next_offset": next_offset,
                    "total": result.total,
                }),
            ))
        }
        Err(error) => Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &db_error_response(&error),
        )),
    }
}

// ---- Namespaces ----

/// When `FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM` is on, or the token carries an
/// `ns` claim, `GET /namespaces` is filtered to the token's claimed names
/// (missing/empty claim → empty list) rather than 403, because the list route
/// is a global surface. A viewer-key token under
/// `FERRUM_ADMIN_JWT_VIEWER_NAMESPACES` is always filtered to that ceiling as
/// well, whatever the claim setting.
fn filter_listed_namespaces(
    require_claim: bool,
    auth: &AuditActor,
    names: Vec<String>,
) -> Vec<String> {
    if !listed_namespaces_filtered(require_claim, auth) {
        return names;
    }
    let claim_applies = require_claim || auth.allowed_namespaces.is_present();
    names
        .into_iter()
        .filter(|name| {
            auth.namespace_ceiling_decision(name) != NamespaceCeilingDecision::Outside
                && (!claim_applies || auth.allowed_namespaces.allows(name))
        })
        .collect()
}

/// Whether [`filter_listed_namespaces`] would drop anything for this caller.
fn listed_namespaces_filtered(require_claim: bool, auth: &AuditActor) -> bool {
    require_claim || auth.is_namespace_bounded()
}

/// Namespace-registry authorization for `name`: the viewer-key namespace
/// ceiling always, and the `ns` claim when claim enforcement is on or the token
/// carries one.
fn maybe_enforce_namespace_claim(
    state: &AdminState,
    auth: &AuditActor,
    name: &str,
    path: &str,
) -> Option<Response<Full<Bytes>>> {
    authorize_request_namespace(state.admin_require_namespace_claim, auth, name, path)
}

/// Detail record for a name that exists only as a derived resource namespace
/// (or, in file mode, only in the loaded config).
///
/// There is no durable registry row, so there is no durable history either:
/// `created_at`/`updated_at` are **observation timestamps** stamped when the
/// request is served, not stable registry metadata. Two `GET`s of the same
/// derived-only namespace return two different values, and they must not be
/// compared, cached as identity, or used for ordering. A `POST /namespaces` or
/// a `PUT` that materializes the row is what gives the tenant durable
/// timestamps. Both timestamps stay required in the response schema so clients
/// never have to special-case a missing field; this repair deliberately does
/// not fabricate durable history for a row that does not exist.
fn synthesized_namespace_record(name: &str) -> crate::config::namespace_registry::NamespaceRecord {
    crate::config::namespace_registry::NamespaceRecord::new(
        name.to_string(),
        None,
        UtcTimestamp::now(),
    )
}

fn namespace_registry_atomicity_unsupported_response(
    unsupported: &crate::config::namespace_registry::NamespaceRegistryAtomicityUnsupported,
) -> Response<Full<Bytes>> {
    json_response(
        StatusCode::NOT_IMPLEMENTED,
        &json!({
            "error": crate::config::namespace_registry::NAMESPACE_REGISTRY_ATOMICITY_UNSUPPORTED_MESSAGE,
            "detail": unsupported.detail(),
        }),
    )
}

/// Map a failed namespace registry mutation onto a documented status.
///
/// Every path here is fail-closed: nothing from the request is durable unless
/// the backend's committing transaction returned success, so a lost lease and a
/// deployment that cannot supply the guarantee both report "nothing changed".
fn map_namespace_registry_error(error: &anyhow::Error) -> Response<Full<Bytes>> {
    if let Some(reg) = crate::config::namespace_registry::is_namespace_registry_error(error) {
        let status = match reg {
            crate::config::namespace_registry::NamespaceRegistryError::NameInUse { .. }
            | crate::config::namespace_registry::NamespaceRegistryError::NotEmpty { .. }
            | crate::config::namespace_registry::NamespaceRegistryError::Protected { .. } => {
                StatusCode::CONFLICT
            }
            crate::config::namespace_registry::NamespaceRegistryError::NotFound { .. } => {
                StatusCode::NOT_FOUND
            }
        };
        return json_response(status, &json!({"error": reg.to_string()}));
    }
    if crate::config::namespace_registry::is_namespace_registry_corrupt(error).is_some() {
        warn_persistence_failure_redacted("namespace_registry_corrupt");
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({
                "error": crate::config::namespace_registry::NamespaceRegistryCorrupt::MESSAGE
            }),
        );
    }
    // `501 Not Implemented` rather than `503`, matching `POST /batch`: the
    // request is well-formed and the server is healthy, but the endpoint's
    // atomicity contract is not implementable against the configured database
    // deployment, so retrying unchanged will never succeed.
    if let Some(unsupported) =
        crate::config::namespace_registry::namespace_registry_atomicity_unsupported(error)
    {
        return namespace_registry_atomicity_unsupported_response(unsupported);
    }
    if is_mtls_dns_admission_unavailable(error) {
        return mtls_dns_admission_unavailable_response();
    }
    // The authorizing lease was not held at the commit boundary, so the
    // transaction aborted: nothing is durable and a retry is safe.
    if crate::config::db_backend::is_batch_admission_lease_lost(error) {
        error_persistence_failure_redacted("namespace_registry_admission_lost");
        let mut response = json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": crate::config::db_backend::BATCH_ADMISSION_LEASE_LOST_MESSAGE,
                "rollback": "not_needed",
            }),
        );
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        return response;
    }
    if chain_has_unique_constraint_violation(error) {
        return json_response(
            StatusCode::CONFLICT,
            &json!({"error": "namespace already exists"}),
        );
    }
    // The database itself aborted the committing transaction as a serialization
    // failure or deadlock victim — PostgreSQL `40001`/`40P01` under the
    // REPEATABLE READ capture a rename/delete uses, which the independent
    // 30-second admission-lease renewer can trigger by updating
    // `config_admission_locks` between this transaction's snapshot and its
    // final `SELECT ... FOR UPDATE`. Nothing committed, so this is the same
    // fail-closed, safe-to-retry answer a lost lease gets rather than a `500`.
    // Classified after the uniqueness branch so a real name conflict — which a
    // retry would only repeat — can never land here.
    if crate::config::namespace_registry::is_namespace_registry_retryable_conflict(error) {
        use crate::config::namespace_registry::NAMESPACE_REGISTRY_RETRYABLE_CONFLICT_MESSAGE;
        error_persistence_failure_redacted("namespace_registry_transaction_conflict");
        let mut response = json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": NAMESPACE_REGISTRY_RETRYABLE_CONFLICT_MESSAGE,
                "rollback": "not_needed",
            }),
        );
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
        return response;
    }
    json_response(StatusCode::INTERNAL_SERVER_ERROR, &db_error_response(error))
}

/// Acquire the global registry lease plus one lease per affected namespace, in
/// the total order that makes concurrent registry mutations serializable across
/// gateway processes.
#[allow(clippy::result_large_err)]
async fn acquire_namespace_registry_admission(
    db: Arc<dyn DatabaseBackend>,
    names: &[&str],
) -> Result<crud::NamespaceRegistryAdmission, Response<Full<Bytes>>> {
    match crud::lock_namespace_registry_admission(db, names).await {
        Ok(guards) => Ok(guards),
        Err(_error) => {
            warn_persistence_failure_redacted("namespace_registry_admission_acquire");
            // Same retryable 503 (with `Retry-After`) every other
            // admission-leased mutation returns, so clients can back off
            // instead of treating contention as a hard failure.
            Err(mtls_dns_admission_unavailable_response())
        }
    }
}

/// Run one registry mutation under the admission guards.
///
/// A `Lost` completion whose persistence returned `Ok` is still a success: the
/// backend verified every lease inside the transaction it committed, against the
/// datastore's own clock, so the write WAS authorized even though this process's
/// local liveness view has since lapsed. A `Lost` completion whose persistence
/// failed is mapped from the backend's typed error (including a commit-boundary
/// lease loss as the retryable fail-closed 503); a lease lost before persistence
/// started is also 503. No unverified late write is ever reported as success.
#[allow(clippy::result_large_err)]
async fn run_namespace_registry_mutation<T, F>(
    admission: &crud::NamespaceRegistryAdmission,
    future: F,
) -> Result<T, Response<Full<Bytes>>>
where
    F: std::future::Future<Output = Result<T, anyhow::Error>>,
{
    settle_namespace_registry_completion(admission.run_to_completion_while_held(future).await)
}

/// The outcome mapping of [`run_namespace_registry_mutation`], shared with
/// restore's registry row write, which observes a split registry lease.
#[allow(clippy::result_large_err)]
fn settle_namespace_registry_completion<T>(
    completion: Result<
        crud::NamespaceConfigAdmissionCompletion<Result<T, anyhow::Error>>,
        anyhow::Error,
    >,
) -> Result<T, Response<Full<Bytes>>> {
    let completion = match completion {
        Ok(completion) => completion,
        Err(_error) => {
            warn_persistence_failure_redacted("namespace_registry_admission_lost_before_write");
            return Err(mtls_dns_admission_unavailable_response());
        }
    };
    let result = match completion {
        crud::NamespaceConfigAdmissionCompletion::Held(result) => result,
        crud::NamespaceConfigAdmissionCompletion::Lost { result, error: _ } => match result {
            Ok(value) => return Ok(value),
            Err(persist_error) => Err(persist_error),
        },
    };
    result.map_err(|error| map_namespace_registry_error(&error))
}

/// Registry names a handler refuses to mutate, as the typed conflict error so
/// the wire shape matches every other registry 409.
///
/// The reason is a fixed constant naming only the configuration keys an
/// operator can change: it must never enumerate the rest of the configured
/// namespace set, which would let a caller probe which tenants this gateway
/// serves.
fn protected_namespace_response(name: &str) -> Response<Full<Bytes>> {
    use crate::config::namespace_registry::NamespaceRegistryError as RegistryError;
    map_namespace_registry_error(&RegistryError::protected(
        name,
        RegistryError::PROTECTED_CONFIGURED_NAMESPACE,
    ))
}

/// The namespace a completed registry mutation moved rows into or out of that
/// this process actually serves (issues #3926 x #3955).
///
/// A registry-only `POST` and a description-only `PUT` write no `config_changes`
/// row at all, so their callers pass an empty slice and never wait. Waiting
/// there would be a lie in both directions: there is no generation of their own
/// to become live, and `latest_change_sequence` is a namespace-wide `MAX`, so
/// they would block on an unrelated concurrent writer and could report a
/// truthful, already-visible mutation as a `503`.
///
/// A rename rewrites every resource `namespace` column and writes `delete` /
/// `upsert` tombstones under BOTH names; a confirmed cascade delete writes
/// `delete` tombstones under the deleted name. When one of those names is the
/// namespace this process serves, the served runtime snapshot changes, so the
/// mutation must not report success before the poll loop accepts it.
fn served_live_apply_namespace<'a>(state: &AdminState, candidates: &[&'a str]) -> Option<&'a str> {
    let apply = state.runtime_config_apply.as_ref()?;
    let served = candidates.iter().find(|name| apply.serves_namespace(name));
    served.copied()
}

/// Finish a committed namespace-registry mutation under the #3926 two-phase
/// completion path.
///
/// `pins` is the write-topology permit plus the registry admission guards. They
/// stay live while the covering `config_changes` watermark is captured from the
/// same pinned topology that persisted the rows, and are dropped **before** the
/// wait so the poll (or a reconnect) that has to publish that generation is not
/// blocked by this request.
///
/// Returns a boxed future behind an `#[inline(never)]` boundary for the same
/// reason [`AdminState::complete_live_config_mutation_after_commit_boxed`] does:
/// at the coverage profile's `opt-level = 0` the whole future would otherwise be
/// an alloca in the admin dispatch frame.
#[inline(never)]
fn complete_namespace_registry_mutation<'a, P>(
    state: &'a AdminState,
    candidates: &[&'a str],
    pins: P,
    response: Response<Full<Bytes>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<Full<Bytes>>> + Send + 'a>>
where
    P: LiveApplyTopologyPins + Send + 'a,
{
    match served_live_apply_namespace(state, candidates) {
        Some(namespace) => {
            // Namespace-registry mutations are rare, whole-tenant operations;
            // they stay on the synchronous read-your-write path and do not
            // accept `?apply=async` (issue #4139 scope).
            state.complete_live_config_mutation_after_commit_boxed(
                namespace,
                pins,
                response,
                LiveApplyMode::Sync,
            )
        }
        None => {
            drop(pins);
            Box::pin(std::future::ready(response))
        }
    }
}

async fn handle_list_namespaces(
    state: &AdminState,
    auth: &AuditActor,
    pagination: &PaginationParams,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Some(ref db) = state.db {
        let require_claim = state.admin_require_namespace_claim;
        if listed_namespaces_filtered(require_claim, auth) {
            match db.list_namespaces().await {
                Ok(names) => {
                    let filtered = filter_listed_namespaces(require_claim, auth, names);
                    return Ok(json_response(
                        StatusCode::OK,
                        &paginate_response(&filtered, pagination),
                    ));
                }
                Err(e) => {
                    return Ok(map_namespace_registry_error(&e));
                }
            }
        }
        match db
            .list_namespaces_paginated(pagination.query_limit_i64(), pagination.query_offset_i64())
            .await
        {
            Ok(result) => Ok(json_response(
                StatusCode::OK,
                &paginate_db_response(&result.items, result.total, pagination),
            )),
            Err(e) => Ok(map_namespace_registry_error(&e)),
        }
    } else if let Some(config) = state.cached_gateway_config() {
        // File mode: return namespaces captured at load time (before namespace filtering)
        let names = filter_listed_namespaces(
            state.admin_require_namespace_claim,
            auth,
            config.known_namespaces.clone(),
        );
        Ok(json_response(
            StatusCode::OK,
            &paginate_response(&names, pagination),
        ))
    } else {
        let names = filter_listed_namespaces(
            state.admin_require_namespace_claim,
            auth,
            vec![crate::config::types::DEFAULT_NAMESPACE.to_string()],
        );
        Ok(json_response(
            StatusCode::OK,
            &paginate_response(&names, pagination),
        ))
    }
}

async fn resolve_namespace_record(
    db: &dyn DatabaseBackend,
    name: &str,
) -> Result<Option<crate::config::namespace_registry::NamespaceRecord>, anyhow::Error> {
    if let Some(record) = db.get_namespace(name).await? {
        return Ok(Some(record));
    }
    if db.namespace_name_in_use(name).await? {
        return Ok(Some(synthesized_namespace_record(name)));
    }
    Ok(None)
}

async fn handle_get_namespace(
    state: &AdminState,
    auth: &AuditActor,
    name: &str,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if let Err(e) = crate::config::namespace_registry::validate_namespace_name(name) {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": format!("Invalid namespace name: {e}")}),
        ));
    }
    if let Some(resp) =
        maybe_enforce_namespace_claim(state, auth, name, &format!("/namespaces/{name}"))
    {
        return Ok(resp);
    }
    if let Some(ref db) = state.db {
        match resolve_namespace_record(db.as_ref(), name).await {
            Ok(Some(record)) => Ok(json_response(
                StatusCode::OK,
                &serde_json::to_value(&record).unwrap_or_else(|_| json!({})),
            )),
            Ok(None) => Ok(json_response(
                StatusCode::NOT_FOUND,
                &json!({"error": format!("namespace '{name}' not found")}),
            )),
            Err(e) => Ok(map_namespace_registry_error(&e)),
        }
    } else if let Some(config) = state.cached_gateway_config() {
        if config
            .known_namespaces
            .iter()
            .any(|existing| existing == name)
        {
            Ok(json_response(
                StatusCode::OK,
                &serde_json::to_value(synthesized_namespace_record(name))
                    .unwrap_or_else(|_| json!({})),
            ))
        } else {
            Ok(json_response(
                StatusCode::NOT_FOUND,
                &json!({"error": format!("namespace '{name}' not found")}),
            ))
        }
    } else if name == crate::config::types::DEFAULT_NAMESPACE {
        Ok(json_response(
            StatusCode::OK,
            &serde_json::to_value(synthesized_namespace_record(name)).unwrap_or_else(|_| json!({})),
        ))
    } else {
        Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": format!("namespace '{name}' not found")}),
        ))
    }
}

async fn handle_create_namespace(
    state: &AdminState,
    actor: &AuditActor,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };
    let request: crate::config::namespace_registry::CreateNamespaceRequest =
        match crate::util::json_object::from_json_object_slice(body) {
            Ok(request) => request,
            Err(e) => {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": format!("Invalid JSON body: {e}")}),
                ));
            }
        };
    if let Err(e) = crate::config::namespace_registry::validate_namespace_name(&request.name) {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": format!("Invalid namespace name: {e}")}),
        ));
    }
    let description =
        match crate::config::namespace_registry::normalize_description(request.description) {
            Ok(description) => description,
            Err(e) => {
                return Ok(json_response(StatusCode::BAD_REQUEST, &json!({"error": e})));
            }
        };
    if let Some(resp) = maybe_enforce_namespace_claim(state, actor, &request.name, "/namespaces") {
        return Ok(resp);
    }
    let db = match require_db(state) {
        Ok(db) => db.clone(),
        Err(resp) => return Ok(*resp),
    };
    if let Err(unsupported) = db.ensure_namespace_registry_atomicity_supported() {
        return Ok(namespace_registry_atomicity_unsupported_response(
            &unsupported,
        ));
    }
    let admission =
        match acquire_namespace_registry_admission(db.clone(), &[request.name.as_str()]).await {
            Ok(admission) => admission,
            Err(resp) => return Ok(resp),
        };
    let record = crate::config::namespace_registry::NamespaceRecord::new(
        request.name.clone(),
        description,
        UtcTimestamp::now(),
    );
    let holds = admission.holds();
    if let Err(resp) =
        run_namespace_registry_mutation(&admission, db.create_namespace(&record, &holds)).await
    {
        return Ok(resp);
    }
    let event = audit::AuditEvent::new(
        actor,
        "create",
        "namespace",
        &record.name,
        &record.name,
        audit::create_diff(record.audit_body()),
    );
    if let Err(error) = audit::record(state.admin_audit_enabled, db, event).await {
        log_audit_enqueue_failure(&error);
    }
    // Registry-only: a create inserts one `namespaces` row and no
    // `config_changes` row, and the runtime snapshot never contains that table.
    // There is nothing for the poll loop to make live, so this must NOT take the
    // #3926 live-apply wait — doing so would block on an unrelated concurrent
    // writer's watermark. The admission guards and the write permit drop here.
    Ok(json_response(
        StatusCode::CREATED,
        &serde_json::to_value(&record).unwrap_or_else(|_| json!({})),
    ))
}

async fn handle_update_namespace(
    state: &AdminState,
    actor: &AuditActor,
    current_name: &str,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };
    if let Err(e) = crate::config::namespace_registry::validate_namespace_name(current_name) {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": format!("Invalid namespace name: {e}")}),
        ));
    }
    let request: crate::config::namespace_registry::UpdateNamespaceBody =
        match serde_json::from_slice(body) {
            Ok(request) => request,
            Err(e) => {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": format!("Invalid JSON body: {e}")}),
                ));
            }
        };
    // Fail-closed field interpretation: an object/array/number/boolean, an
    // over-long description, or `name: null` is a 400 with nothing mutated —
    // never a silent clear and never a silent no-op.
    let update = match request.resolve() {
        Ok(update) => update,
        Err(e) => {
            return Ok(json_response(StatusCode::BAD_REQUEST, &json!({"error": e})));
        }
    };
    let new_name = update
        .name
        .clone()
        .unwrap_or_else(|| current_name.to_string());
    if let Some(resp) = maybe_enforce_namespace_claim(
        state,
        actor,
        current_name,
        &format!("/namespaces/{current_name}"),
    ) {
        return Ok(resp);
    }
    if new_name != current_name
        && let Some(resp) = maybe_enforce_namespace_claim(
            state,
            actor,
            &new_name,
            &format!("/namespaces/{current_name}"),
        )
    {
        return Ok(resp);
    }
    let db = match require_db(state) {
        Ok(db) => db.clone(),
        Err(resp) => return Ok(*resp),
    };
    if let Err(unsupported) = db.ensure_namespace_registry_atomicity_supported() {
        return Ok(namespace_registry_atomicity_unsupported_response(
            &unsupported,
        ));
    }

    // A rename is semantically a removal of the old name, so every namespace
    // this gateway is configured to serve — the resolved `FERRUM_NAMESPACE`
    // plus, on a control plane, each explicitly configured
    // `FERRUM_CP_NAMESPACES` entry — is protected from it. Checked again inside
    // the backend transaction; this precheck only produces a better message.
    if new_name != current_name && db.is_protected_namespace(current_name) {
        return Ok(protected_namespace_response(current_name));
    }

    // Global registry key first, then source and target in ascending order.
    let admission =
        match acquire_namespace_registry_admission(db.clone(), &[current_name, new_name.as_str()])
            .await
        {
            Ok(admission) => admission,
            Err(resp) => return Ok(resp),
        };

    let before = match resolve_namespace_record(db.as_ref(), current_name).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            return Ok(json_response(
                StatusCode::NOT_FOUND,
                &json!({"error": format!("namespace '{current_name}' not found")}),
            ));
        }
        Err(error) => return Ok(map_namespace_registry_error(&error)),
    };

    // Scoped so the lease-hold borrows end before `admission` is moved into the
    // completion pins below.
    let record = {
        let holds = admission.holds();
        match run_namespace_registry_mutation(
            &admission,
            db.update_namespace(current_name, &new_name, update.description, &holds),
        )
        .await
        {
            Ok(record) => record,
            Err(resp) => return Ok(resp),
        }
    };
    let renaming = new_name != current_name;
    let event = audit::AuditEvent::new(
        actor,
        "update",
        "namespace",
        &record.name,
        &record.name,
        audit::update_diff(before.audit_body(), record.audit_body()),
    );
    if let Err(error) = audit::record(state.admin_audit_enabled, db, event).await {
        log_audit_enqueue_failure(&error);
    }
    let response = json_response(
        StatusCode::OK,
        &serde_json::to_value(&record).unwrap_or_else(|_| json!({})),
    );
    // Only a rename moves resource rows. A description-only update touches one
    // registry row that the runtime snapshot does not contain, so it returns
    // without waiting for the poll loop.
    let live_apply_candidates: Vec<&str> = if renaming {
        vec![current_name, new_name.as_str()]
    } else {
        Vec::new()
    };
    Ok(complete_namespace_registry_mutation(
        state,
        &live_apply_candidates,
        (admission, _write_permit),
        response,
    )
    .await)
}

async fn handle_delete_namespace(
    state: &AdminState,
    actor: &AuditActor,
    name: &str,
    query: Option<&str>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let _write_permit = match state.admit_write().await {
        Ok(permit) => permit,
        Err(response) => return Ok(response),
    };
    if let Err(e) = crate::config::namespace_registry::validate_namespace_name(name) {
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            &json!({"error": format!("Invalid namespace name: {e}")}),
        ));
    }
    if let Some(resp) =
        maybe_enforce_namespace_claim(state, actor, name, &format!("/namespaces/{name}"))
    {
        return Ok(resp);
    }
    let db = match require_db(state) {
        Ok(db) => db.clone(),
        Err(resp) => return Ok(*resp),
    };
    if let Err(unsupported) = db.ensure_namespace_registry_atomicity_supported() {
        return Ok(namespace_registry_atomicity_unsupported_response(
            &unsupported,
        ));
    }
    // The namespaces this process is configured to serve — resolved once at
    // startup through EnvConfig (FERRUM_NAMESPACE, plus every explicit
    // FERRUM_CP_NAMESPACES entry on a control plane), never re-read from the
    // environment here. Re-checked inside the backend transaction; this
    // precheck only avoids taking leases for a request that cannot succeed.
    if db.is_protected_namespace(name) {
        return Ok(protected_namespace_response(name));
    }
    let cascade = parse_restore_confirm(query);
    // The last-remaining-namespace invariant is NOT prechecked here: two
    // gateways could each observe two registry rows and concurrently delete a
    // different one. It is re-evaluated at the backend commit boundary against
    // remaining durable registry rows, under the global registry lease. Ordinary
    // resource CRUD is not serialized by that lease and does not create
    // registry rows, so derived-only names cannot be the authority.
    let admission = match acquire_namespace_registry_admission(db.clone(), &[name]).await {
        Ok(admission) => admission,
        Err(resp) => return Ok(resp),
    };
    let before = match resolve_namespace_record(db.as_ref(), name).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            return Ok(json_response(
                StatusCode::NOT_FOUND,
                &json!({"error": format!("namespace '{name}' not found")}),
            ));
        }
        Err(error) => return Ok(map_namespace_registry_error(&error)),
    };
    // Scoped so the lease-hold borrows end before `admission` is moved into the
    // completion pins below.
    {
        let holds = admission.holds();
        match run_namespace_registry_mutation(
            &admission,
            db.delete_namespace(name, cascade, &holds),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    &json!({"error": format!("namespace '{name}' not found")}),
                ));
            }
            Err(resp) => return Ok(resp),
        }
    }
    let event = audit::AuditEvent::new(
        actor,
        "delete",
        "namespace",
        name,
        name,
        audit::delete_diff(before.audit_body()),
    );
    if let Err(error) = audit::record(state.admin_audit_enabled, db, event).await {
        log_audit_enqueue_failure(&error);
    }
    // Only a confirmed cascade removes resource rows and writes polling
    // tombstones. An unconfirmed delete can only remove an empty tenant's
    // registry row, which the runtime snapshot does not contain.
    let live_apply_candidates: Vec<&str> = if cascade { vec![name] } else { Vec::new() };
    Ok(complete_namespace_registry_mutation(
        state,
        &live_apply_candidates,
        (admission, _write_permit),
        empty_response(StatusCode::NO_CONTENT),
    )
    .await)
}

// ---- Helpers ----

/// Response header naming the covering live-apply cursor of a config-database
/// mutation as `"{topology_epoch}:{sequence}"` (issue #4139). Clients feed it
/// to `GET /config/apply-status`. Cursors are monotone per topology, so a bulk
/// client only needs to keep the last one it saw.
pub const CONFIG_CURSOR_HEADER: &str = "x-ferrum-config-cursor";

fn attach_config_cursor_header(
    mut response: Response<Full<Bytes>>,
    cursor: LiveApplyCursor,
) -> Response<Full<Bytes>> {
    if let Ok(value) = crate::util::http_headers::header_value_from_text(&format!(
        "{}:{}",
        cursor.topology_epoch, cursor.sequence
    )) {
        response.headers_mut().insert(CONFIG_CURSOR_HEADER, value);
    }
    response
}

/// Parse `apply` from a config-mutation query string (issue #4139).
///
/// Absent → [`LiveApplyMode::Sync`] (the issue #3926 read-your-write default).
/// Exactly one occurrence of `sync` or `async` is accepted; anything else is an
/// error because this flag decides whether 2xx still means live.
pub(crate) fn parse_live_apply_mode_query(query: Option<&str>) -> Result<LiveApplyMode, String> {
    let Some(query) = query else {
        return Ok(LiveApplyMode::Sync);
    };
    let mut parsed = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key.as_ref() != "apply" {
            continue;
        }
        let mode = match value.as_ref() {
            "sync" => LiveApplyMode::Sync,
            "async" => LiveApplyMode::Deferred,
            other => {
                return Err(format!("apply must be 'sync' or 'async', not '{other}'"));
            }
        };
        if parsed.is_some() {
            return Err("apply must not be supplied more than once".to_string());
        }
        parsed = Some(mode);
    }
    Ok(parsed.unwrap_or_default())
}

fn live_apply_failure_response(failure: LiveApplyFailure) -> Response<Full<Bytes>> {
    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({
            "error": failure.error_message(),
            "applied": false,
            "reason": failure.as_str(),
        }),
    )
}

/// Parsed `GET /config/apply-status` query (issue #4139).
struct ApplyStatusQuery {
    cursor: LiveApplyCursor,
    wait: Option<Duration>,
}

/// Parse `epoch`, `sequence`, and optional `wait_ms` for
/// `GET /config/apply-status`. `epoch`/`sequence` are required u64s;
/// `wait_ms` is bounded by [`ADMIN_WRITE_LIVE_APPLY_TIMEOUT`] so a status
/// probe can never out-wait the synchronous mutation path. Duplicates are
/// rejected; unrelated keys are ignored for forward compatibility.
fn parse_apply_status_query(query: Option<&str>) -> Result<ApplyStatusQuery, String> {
    let mut epoch: Option<u64> = None;
    let mut sequence: Option<u64> = None;
    let mut wait_ms: Option<u64> = None;
    if let Some(query) = query {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            let slot = match key.as_ref() {
                "epoch" => &mut epoch,
                "sequence" => &mut sequence,
                "wait_ms" => &mut wait_ms,
                _ => continue,
            };
            if slot.is_some() {
                return Err(format!("{} must not be supplied more than once", key));
            }
            match value.as_ref().parse::<u64>() {
                Ok(parsed) => *slot = Some(parsed),
                Err(_) => {
                    return Err(format!("{} must be an unsigned integer", key));
                }
            }
        }
    }
    let (Some(epoch), Some(sequence)) = (epoch, sequence) else {
        return Err("epoch and sequence are required".to_string());
    };
    let wait = match wait_ms {
        None | Some(0) => None,
        Some(ms) => {
            let max_ms = ADMIN_WRITE_LIVE_APPLY_TIMEOUT.as_millis() as u64;
            if ms > max_ms {
                return Err(format!("wait_ms must be at most {max_ms}"));
            }
            Some(Duration::from_millis(ms))
        }
    };
    Ok(ApplyStatusQuery {
        cursor: LiveApplyCursor::new(epoch, sequence),
        wait,
    })
}

/// `GET /config/apply-status?epoch=&sequence=[&wait_ms=]` (issue #4139).
///
/// Classifies a previously returned `X-Ferrum-Config-Cursor` against the
/// poll-loop coordinator: `applied` / `pending` / `rejected` / `unverifiable`.
/// With `wait_ms`, blocks (bounded) until the cursor resolves, registering as
/// a live-apply waiter so it inherits the immediate poll nudge — this is how a
/// bulk `?apply=async` client converges with ONE reload instead of one per
/// write. Never reads the database; the topology-epoch checks on both sides of
/// the wait mirror `await_prepared_live_apply` so a concurrent reconnect can
/// never turn into a false `applied`.
async fn handle_config_apply_status(
    state: &AdminState,
    query: Option<&str>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let params = match parse_apply_status_query(query) {
        Ok(params) => params,
        Err(message) => {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": message}),
            ));
        }
    };
    let Some(AdminWriteApply::Live(apply)) = state.runtime_config_apply.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "Live-apply status is only available in database mode with an active poll loop"}),
        ));
    };
    let Some(db) = state.db.as_ref() else {
        return Ok(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "No database"}),
        ));
    };
    let cursor = params.cursor;
    let cursor_state = if db.config_topology_epoch() != cursor.topology_epoch
        || !apply.cursor_was_issued(cursor)
    {
        // Replaced topology (failover/reconnect) — or a cursor this process
        // never minted. Either way liveness cannot be proven here.
        LiveApplyCursorState::Unverifiable
    } else if let Some(wait) = params.wait {
        match apply
            .await_committed_cursor_with_timeout(cursor, wait)
            .await
        {
            Ok(()) if db.config_topology_epoch() == cursor.topology_epoch => {
                LiveApplyCursorState::Applied
            }
            Ok(()) => LiveApplyCursorState::Unverifiable,
            Err(LiveApplyFailure::Timeout) => LiveApplyCursorState::Pending,
            Err(LiveApplyFailure::ConfigRejected) => LiveApplyCursorState::Rejected,
            Err(LiveApplyFailure::SequenceUnavailable) => LiveApplyCursorState::Unverifiable,
        }
    } else {
        apply.cursor_state(cursor)
    };
    let accepted = apply.accepted_cursor();
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "topology_epoch": cursor.topology_epoch,
            "sequence": cursor.sequence,
            "state": cursor_state.as_str(),
            "accepted_topology_epoch": accepted.topology_epoch,
            "accepted_sequence": accepted.sequence,
        }),
    ))
}

/// The response security headers every admin API response carries (issue
/// #7074): `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` and
/// `X-Frame-Options: DENY`.
///
/// The policy is uniform on purpose, including Prometheus text, `401`, `304`
/// and bodiless responses: the admin API is never meant to be framed, sniffed
/// or cached, and a per-endpoint exception is how copies drift. A response
/// builder sets them with [`with_admin_security_headers`]; whatever the
/// dispatcher returns is then completed by
/// [`insert_missing_admin_security_headers`] in [`handle_admin_request`], so a
/// new endpoint that builds its own response still inherits the policy. A
/// handler that needs a different `Cache-Control` sets it explicitly; the
/// final pass only fills absent fields.
pub(crate) fn with_admin_security_headers(
    builder: hyper::http::response::Builder,
) -> hyper::http::response::Builder {
    builder
        .header(hyper::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .header(hyper::header::X_FRAME_OPTIONS, "DENY")
}

/// Insert each admin security header ([`with_admin_security_headers`]) that a
/// response does not already carry. Existing values are left untouched.
pub(crate) fn insert_missing_admin_security_headers(headers: &mut hyper::HeaderMap) {
    headers
        .entry(hyper::header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry(hyper::header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    headers
        .entry(hyper::header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
}

pub(in crate::admin) fn json_response(status: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    let body_str = serde_json::to_string(body).unwrap_or_else(|_| "{}".into());
    with_admin_security_headers(Response::builder())
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body_str)))
        .unwrap_or_else(|_| admin_builder_failure_response())
}

pub(in crate::admin) fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    with_admin_security_headers(Response::builder())
        .status(status)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| admin_builder_failure_response())
}

/// Last-resort answer when an admin `http::response::Builder` rejects a
/// prepared response. `Response::new` defaults to `200 OK`, so a bare fallback
/// would report an internal failure as success to automation and probes
/// (#6775); this one is an explicit `500` with a fixed body.
pub(crate) fn admin_builder_failure_response() -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(
        b"{\"error\":\"Internal Server Error\"}",
    )));
    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    let headers = response.headers_mut();
    headers.insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    insert_missing_admin_security_headers(headers);
    response
}

/// JSON response with X-Data-Source: cached header to indicate stale/cached data.
fn json_response_with_stale(status: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    let body_str = serde_json::to_string(body).unwrap_or_else(|_| "{}".into());
    with_admin_security_headers(Response::builder())
        .status(status)
        .header("Content-Type", "application/json")
        .header("X-Data-Source", "cached")
        .body(Full::new(Bytes::from(body_str)))
        .unwrap_or_else(|_| admin_builder_failure_response())
}

/// Body of the `503` a by-id read answers when the database read failed and
/// the cached config fallback does not hold the resource (issue #6143).
pub const CACHED_FALLBACK_MISS_MESSAGE: &str =
    "Resource state unavailable: database read failed and the cached config does not contain it";

/// A cached-fallback miss after a database read error. The cached snapshot may
/// predate the resource, so the miss is not confirmed absence: answer `503`
/// with the stale marker rather than the authoritative `404`.
fn cached_fallback_miss_response() -> Response<Full<Bytes>> {
    json_response_with_stale(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({"error": CACHED_FALLBACK_MISS_MESSAGE}),
    )
}

/// Return the shared generic database-error body and emit only a content-free
/// structured diagnostic. The error is accepted for a uniform call contract
/// but is deliberately never formatted or inspected.
pub(crate) fn db_error_response(error: &dyn std::fmt::Display) -> Value {
    let message = redacted_persistence_error_message("database_response", error);
    json!({"error": message})
}

/// Check if a database error message indicates a unique constraint violation.
///
/// Covers SQLite ("UNIQUE constraint failed"), PostgreSQL ("duplicate key value
/// violates unique constraint"), and MySQL ("Duplicate entry").
fn is_unique_constraint_violation(error_msg: &str) -> bool {
    let lower = error_msg.to_lowercase();
    lower.contains("unique constraint")
        || lower.contains("duplicate key")
        || lower.contains("duplicate entry")
}

/// Chain-aware unique-constraint classification for the sanitizing responders.
///
/// Persistence layers wrap driver errors with their own context — a MongoDB
/// replica-set write wraps an inner `E11000 duplicate key` with transaction
/// context — so the chain's outermost message alone misses the violation and
/// misroutes a conflict onto the generic branch. Only classification walks the
/// chain; the matched cause's text is never rendered to a client or a log,
/// because a duplicate-key message names the index and echoes the conflicting
/// (credential-derived) key value.
pub(crate) fn chain_has_unique_constraint_violation(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| is_unique_constraint_violation(&cause.to_string()))
}

/// Chain-aware match for the static proxy-route-conflict sentinel. Safe to
/// classify deeply because callers render the constant, not the matched text.
pub(crate) fn chain_has_proxy_route_conflict(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.to_string().contains(PROXY_ROUTE_CONFLICT_ERROR))
}

/// Route an untrusted persistence error through the static fail-closed response
/// and logging contract. The error is deliberately never formatted or
/// inspected: driver messages can contain DSNs, schema/constraint names, and
/// duplicate-key values derived from consumer credentials.
fn redacted_persistence_error_message(
    surface: &'static str,
    _error: &dyn std::fmt::Display,
) -> &'static str {
    warn_persistence_failure_redacted(surface);
    DATABASE_OPERATION_FAILED_MESSAGE
}

pub(crate) fn redacted_recovery_error_message(
    surface: &'static str,
    context: &'static str,
    error: &dyn std::fmt::Display,
) -> String {
    format!(
        "{context}: {}",
        redacted_persistence_error_message(surface, error)
    )
}

/// Emit a persistence-failure diagnostic that carries no error text.
///
/// The repository rule forbids logging unredacted credential metadata, and
/// persistence errors can contain DSNs, schema/index names, and duplicate-key
/// values derived from consumer credentials. Operators get a stable surface
/// identifier for correlation without persisting secret-bearing material here.
pub(crate) fn warn_persistence_failure_redacted(surface: &'static str) {
    warn!(
        surface = surface,
        detail_withheld = true,
        "Persistence failure in admin API; error detail withheld (may contain \
         credential-derived index values, schema names, or connection strings)"
    );
}

pub(crate) fn error_persistence_failure_redacted(surface: &'static str) {
    error!(
        surface = surface,
        detail_withheld = true,
        "Persistence failure in admin API; error detail withheld (may contain \
         credential-derived index values, schema names, or connection strings)"
    );
}

/// Create a copy of the consumer with sensitive credential values redacted
/// for safe inclusion in API responses.
pub fn redact_consumer_credentials(consumer: &Consumer) -> Consumer {
    crate::config::types::redact_consumer_credentials(consumer)
}

fn redact_consumer_credentials_for_audit(consumer: &Consumer) -> Consumer {
    crate::config::types::redact_consumer_credentials_for_audit(consumer)
}

fn hash_consumer_secrets(
    consumer: &mut Consumer,
) -> Result<(), crate::config::types::BasicAuthCredentialPreparationError> {
    crate::config::types::hash_consumer_secrets(consumer)
}

/// Hash passwords in basicauth credential payloads where the credential type is known.
fn hash_credential_passwords(
    cred: &mut serde_json::Value,
) -> Result<(), crate::config::types::BasicAuthCredentialPreparationError> {
    crate::config::types::hash_credential_passwords(cred)
}

/// Best-effort OS-level port availability check for stream proxy listeners.
async fn check_port_available(port: u16, bind_address: &str, udp: bool) -> Result<(), String> {
    let ip: std::net::IpAddr = bind_address
        .parse()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let addr = std::net::SocketAddr::new(ip, port);

    if udp {
        if let Err(e) = tokio::net::UdpSocket::bind(addr).await {
            return Err(format!("UDP bind failed: {}", e));
        }
    } else {
        if let Err(e) = tokio::net::TcpListener::bind(addr).await {
            return Err(format!("TCP bind failed: {}", e));
        }
    }
    Ok(())
}

// ---- Cluster Status ----

async fn handle_cluster_status(state: &AdminState) -> Result<Response<Full<Bytes>>, hyper::Error> {
    match state.mode.as_str() {
        "cp" => {
            let data_planes = state
                .dp_registry
                .as_ref()
                .map(|registry| registry.snapshot())
                .unwrap_or_default();
            let data_plane_details: Vec<serde_json::Value> = data_planes
                .iter()
                .map(|n| {
                    let egress_attestation = attestation_label(n.backend_egress_policy.as_ref());
                    json!({
                        "node_id": n.node_id,
                        "version": n.version,
                        "namespace": n.namespace,
                        "status": "online",
                        "connected_at": n.connected_at.to_rfc3339(),
                        "last_sync_at": n.last_update_at.to_rfc3339(),
                        "backend_egress_policy_attestation": egress_attestation,
                        "backend_egress_policy": n.backend_egress_policy,
                    })
                })
                .collect();
            // Cluster-wide aggregate; `GET /backend-egress-policy` scopes the
            // same aggregate to one authorized namespace.
            let backend_egress_summary = DataPlaneEgressSummary::from_reports(
                data_planes.iter().map(|n| n.backend_egress_policy),
            );
            let mesh_nodes = state
                .mesh_registry
                .as_ref()
                .map(|registry| registry.snapshot())
                .unwrap_or_default();
            let mesh_node_details: Vec<serde_json::Value> = mesh_nodes
                .iter()
                .map(|n| {
                    json!({
                        "node_id": n.node_id,
                        "version": n.version,
                        "namespace": n.namespace,
                        "status": "online",
                        "connected_at": n.connected_at.to_rfc3339(),
                        "last_heartbeat_at": n.last_heartbeat_at.to_rfc3339(),
                        "last_sync_at": n.last_update_at.to_rfc3339(),
                    })
                })
                .collect();
            Ok(json_response(
                StatusCode::OK,
                &json!({
                    "mode": "cp",
                    "connected_data_planes": data_planes.len(),
                    "data_planes": data_plane_details,
                    "data_plane_backend_egress_policy": backend_egress_summary,
                    "connected_mesh_nodes": mesh_nodes.len(),
                    "mesh_nodes": mesh_node_details,
                }),
            ))
        }
        "dp" => {
            if let Some(ref cs) = state.cp_connection_state {
                let snap = cs.load();
                let status = if snap.connected { "online" } else { "offline" };
                Ok(json_response(
                    StatusCode::OK,
                    &json!({
                        "mode": "dp",
                        "control_plane": {
                            "url": snap.cp_url,
                            "status": status,
                            "is_primary": snap.is_primary,
                            "connected_since": snap.connected_since.map(|t| t.to_rfc3339()),
                            "last_config_received_at": snap.last_config_received_at.map(|t| t.to_rfc3339()),
                            "config_diverged": snap.config_diverged,
                            "config_diverged_since": snap.config_diverged_since.map(|t| t.to_rfc3339()),
                            "config_divergence_recoveries_total": snap.config_divergence_recoveries_total,
                        },
                    }),
                ))
            } else {
                Ok(json_response(
                    StatusCode::OK,
                    &json!({
                        "mode": "dp",
                        "control_plane": null,
                    }),
                ))
            }
        }
        _ => Ok(json_response(
            StatusCode::OK,
            &json!({
                "mode": state.mode,
                "message": "Cluster status is only available in cp or dp modes",
            }),
        )),
    }
}

// ---- Backend Capability Registry ----
//
// JWT-authenticated handlers exposing the per-backend-target protocol
// classification cache documented in `src/proxy/backend_capabilities.rs`.
// See `docs/admin_api.md` for operator-facing semantics and
// `openapi.yaml` for the request / response schemas.

async fn handle_backend_capabilities_get(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let proxy_state = match &state.proxy_state {
        Some(ps) => ps,
        None => {
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": "proxy_state unavailable in this mode"}),
            ));
        }
    };
    let snapshot = proxy_state.backend_capabilities.snapshot();
    let entries: Vec<serde_json::Value> = snapshot
        .into_iter()
        .map(|(key, record)| {
            json!({
                "key": key,
                "plain_http": {
                    "h1": protocol_support_label(record.plain_http.h1),
                    "h2_tls": protocol_support_label(record.plain_http.h2_tls),
                    "h3": protocol_support_label(record.plain_http.h3),
                },
                "grpc_transport": {
                    "h2_tls": protocol_support_label(record.grpc_transport.h2_tls),
                    "h2c": protocol_support_label(record.grpc_transport.h2c),
                },
                "hbone": protocol_support_label(record.hbone),
                "last_probe_at_unix_secs": record.last_probe_at_unix_secs,
                "last_probe_error": record.last_probe_error.clone(),
            })
        })
        .collect();
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "entries": entries,
        }),
    ))
}

async fn handle_backend_capabilities_refresh(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let proxy_state = match &state.proxy_state {
        Some(ps) => ps,
        None => {
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": "proxy_state unavailable in this mode"}),
            ));
        }
    };
    // Run synchronously through the shared RefreshCoalescer so concurrent
    // admin callers collapse onto one probe pass while the response still
    // reflects a completed refresh snapshot.
    let outcome = proxy_state.refresh_backend_capabilities_coalesced().await;
    let status = match outcome {
        crate::proxy::backend_capabilities::BackendCapabilityRefreshOutcome::Ran => "refreshed",
        crate::proxy::backend_capabilities::BackendCapabilityRefreshOutcome::Joined => "joined",
    };
    Ok(json_response(StatusCode::OK, &json!({"status": status})))
}

fn protocol_support_label(
    support: crate::proxy::backend_capabilities::ProtocolSupport,
) -> &'static str {
    use crate::proxy::backend_capabilities::ProtocolSupport;
    match support {
        ProtocolSupport::Unknown => "unknown",
        ProtocolSupport::Supported => "supported",
        ProtocolSupport::Unsupported => "unsupported",
    }
}

async fn handle_service_waypoint_services_get(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let Some(mesh_runtime) = state.mesh_runtime_state.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "service-waypoint topology not enabled"}),
        ));
    };
    // Lock-free read of the last proxy-accepted slice; received-but-rejected
    // candidate slices must not appear as actively served waypoint services.
    let snapshot = mesh_runtime.applied_snapshot();
    let Some(slice) = snapshot.as_ref() else {
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "no mesh slice available yet"}),
        ));
    };
    let Some(waypoint_name) = slice.waypoint_name.as_deref() else {
        // Slice has no waypoint binding — DP is in a non-service-waypoint
        // topology. Return 404 so unrelated operators don't see a stub.
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "service-waypoint topology not enabled"}),
        ));
    };
    // Service records and their bound-Service L7 surface (issue #7500) come
    // from ONE published generation: the configuration the proxy currently
    // serves, so a response never pairs one generation's ports with another's
    // L7 ports. Without a proxy runtime the applied slice's Services are
    // listed with no L7 surface. Cold path.
    let served = state
        .proxy_state
        .as_ref()
        .map(|proxy_state| proxy_state.current_config());
    let l7_routes = served
        .as_deref()
        .map(crate::modes::mesh::service_waypoint_l7::ServiceWaypointL7Routes::build);
    let service_records = served
        .as_deref()
        .and_then(|config| config.mesh.as_deref())
        .map_or(slice.services.as_slice(), |mesh| mesh.services.as_slice());
    let services: Vec<serde_json::Value> = service_records
        .iter()
        .map(|svc| {
            let ports: Vec<u16> = svc.ports.iter().map(|p| p.port).collect();
            let l7 = l7_routes
                .as_ref()
                .map(|routes| routes.service_summary(&svc.namespace, &svc.name))
                .unwrap_or_default();
            json!({
                "namespace": svc.namespace,
                "name": svc.name,
                "ports": ports,
                "workload_count": svc.workloads.len(),
                "l7_http_ports": l7.l7_http_ports,
                "virtual_service_route_count": l7.virtual_service_route_count,
            })
        })
        .collect();
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "waypoint_name": waypoint_name,
            "namespace": slice.namespace,
            "service_count": services.len(),
            "services": services,
        }),
    ))
}

async fn handle_node_waypoint_identities_get(
    state: &AdminState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let proxy_state = match &state.proxy_state {
        Some(ps) => ps,
        None => {
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": "proxy_state unavailable in this mode"}),
            ));
        }
    };
    let Some(resolver) = proxy_state.node_waypoint_identity_resolver.as_ref() else {
        // 404 (not 503) because node-waypoint topology is opt-in. Other
        // mesh topologies and non-mesh modes don't have a resolver and the
        // endpoint is meaningless there.
        return Ok(json_response(
            StatusCode::NOT_FOUND,
            &json!({"error": "node-waypoint topology not enabled"}),
        ));
    };
    // Single pass over `cookie_records` returns both the per-identity
    // summaries and the (v4, v6) totals; this honors the documented
    // "iterates each shard of three DashMaps once" cold-path contract.
    let (snapshot, (cookies_v4, cookies_v6)) = resolver.identities_snapshot_with_cookie_totals();
    let entries: Vec<serde_json::Value> = snapshot
        .iter()
        .map(|summary| {
            json!({
                "pod_uid": summary.pod_uid_string(),
                "spiffe_id": summary.spiffe_id,
                "workload_spiffe_hash": summary.workload_spiffe_hash,
                "orig_dst4_cookies": summary.orig_dst4_cookies,
                "orig_dst6_cookies": summary.orig_dst6_cookies,
                "has_policy_scope": summary.has_policy_scope,
            })
        })
        .collect();
    Ok(json_response(
        StatusCode::OK,
        &json!({
            "identity_count": entries.len(),
            "cookies": {
                "orig_dst4": cookies_v4,
                "orig_dst6": cookies_v6,
            },
            "identities": entries,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_scoped_routes_cover_tenant_resources_only() {
        // Tenant-scoped: subject to FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM.
        for segs in [
            vec!["proxies"],
            vec!["proxies", "p1"],
            vec!["consumers"],
            vec!["consumers", "c1", "credentials", "keyauth"],
            vec!["upstreams", "u1"],
            vec!["plugins", "config"],
            vec!["plugins", "config", "pc1"],
            vec!["api-specs"],
            vec!["api-specs", "s1"],
            vec!["gateway-trust-bundles"],
            vec!["gateway-trust", "status"],
            vec!["batch"],
            vec!["backup"],
            vec!["config", "export"],
            vec!["restore"],
            vec!["audit"],
        ] {
            assert!(
                is_namespace_scoped_route(&segs),
                "/{} should be namespace-scoped",
                segs.join("/")
            );
        }

        // Ceiling-bound viewer keys are fail-closed on global routes, except
        // this intentionally small set of filtered or probe-safe endpoints.
        for (method, segs) in [
            (Method::GET, vec!["plugins"]),
            (Method::GET, vec!["namespaces"]),
            (Method::GET, vec!["namespaces", "tenant-a"]),
            (Method::GET, vec!["health"]),
            (Method::GET, vec!["live"]),
            (Method::GET, vec!["status"]),
            (Method::GET, vec!["overload"]),
        ] {
            assert!(
                ceiling_global_route_is_allowed(&method, &segs),
                "{} /{} should be allowlisted",
                method,
                segs.join("/")
            );
        }
        for (method, segs) in [
            (Method::GET, vec!["charges"]),
            (Method::GET, vec!["metrics"]),
            (Method::GET, vec!["admin", "metrics"]),
            (Method::GET, vec!["metrics", "runtime"]),
            (Method::GET, vec!["cluster"]),
            (Method::GET, vec!["backend-capabilities"]),
            (Method::POST, vec!["namespaces"]),
            (Method::PUT, vec!["namespaces", "tenant-a"]),
            (Method::DELETE, vec!["namespaces", "tenant-a"]),
            (Method::POST, vec!["plugins"]),
        ] {
            assert!(
                !ceiling_global_route_is_allowed(&method, &segs),
                "{} /{} should be denied by default",
                method,
                segs.join("/")
            );
        }

        // Tokens with an `ns` claim additionally reach the routes whose
        // handlers authorize the claim themselves, and nothing else global.
        for (method, segs) in [
            (Method::GET, vec!["plugins"]),
            (Method::GET, vec!["namespaces"]),
            (Method::POST, vec!["namespaces"]),
            (Method::PUT, vec!["namespaces", "tenant-a"]),
            (Method::DELETE, vec!["namespaces", "tenant-a"]),
            (Method::GET, vec!["diagnostics", "v1", "refs", "fd1_00"]),
            (Method::GET, vec!["health"]),
        ] {
            assert!(
                ns_claim_global_route_is_allowed(&method, &segs),
                "{} /{} should be allowlisted for ns-claim tokens",
                method,
                segs.join("/")
            );
        }
        for (method, segs) in [
            (Method::GET, vec!["charges"]),
            (Method::GET, vec!["metrics"]),
            (Method::GET, vec!["cluster"]),
            (Method::GET, vec!["config", "apply-status"]),
            (Method::POST, vec!["mesh", "config-revision", "reset"]),
            (Method::POST, vec!["backend-capabilities", "refresh"]),
            (Method::GET, vec!["admin", "tls", "inventory"]),
            (Method::POST, vec!["admin", "tls", "ca-bundles"]),
            (Method::POST, vec!["plugins"]),
            (Method::GET, vec!["unclassified"]),
        ] {
            assert!(
                !ns_claim_global_route_is_allowed(&method, &segs),
                "{} /{} should be denied to ns-claim tokens by default",
                method,
                segs.join("/")
            );
        }

        // Global admin surfaces: never gated on the ns claim.
        for segs in [
            vec!["plugins"], // plugin *type* listing — global metadata
            vec!["namespaces"],
            vec!["namespaces", "tenant-a"],
            vec!["cluster"],
            vec!["config", "apply-status"],
            vec!["backend-capabilities"],
            vec!["metrics", "runtime"],
            vec!["admin", "tls", "inventory"],
            vec!["admin", "tls", "ca-bundles"],
            vec!["admin", "metrics"],
            vec!["mesh", "service-graph"],
            vec!["mesh", "config-revision", "reset"],
            vec!["health"],
            vec!["overload"],
        ] {
            assert!(
                !is_namespace_scoped_route(&segs),
                "/{} should NOT be namespace-scoped",
                segs.join("/")
            );
            assert_eq!(
                audit_namespace_for_request(&segs, "tenant-b"),
                canonical_global_audit_namespace(),
                "/{} must not inherit an unvalidated request namespace on audit rows",
                segs.join("/")
            );
        }

        assert_eq!(
            audit_namespace_for_request(&["proxies"], "tenant-a"),
            "tenant-a"
        );
        assert_eq!(
            audit_namespace_for_request(&["backup"], "tenant-a"),
            "tenant-a"
        );
        assert_eq!(
            canonical_global_audit_namespace(),
            crate::config::types::DEFAULT_NAMESPACE
        );
    }

    #[test]
    fn enforce_namespace_claim_rejects_missing_and_unlisted_namespaces() {
        use crate::grpc::auth::AllowedNamespaces;

        let actor = |allowed: AllowedNamespaces| AuditActor {
            sub: "tester".to_string(),
            role: AdminRole::Admin,
            allowed_namespaces: allowed,
            key_tier: crate::admin::jwt_auth::AdminKeyTier::Primary,
            namespace_ceiling: None,
        };

        // No claim → denied when enforcement is on.
        let denied =
            enforce_namespace_claim(&actor(AllowedNamespaces::empty()), "prod", "/proxies");
        assert_eq!(
            denied.map(|resp| resp.status()),
            Some(StatusCode::FORBIDDEN)
        );

        // Claimed namespace → allowed; unlisted → denied.
        let mut set = std::collections::HashSet::new();
        set.insert("staging".to_string());
        let scoped = AllowedNamespaces::claimed(set);
        assert!(enforce_namespace_claim(&actor(scoped.clone()), "staging", "/proxies").is_none());
        let denied = enforce_namespace_claim(&actor(scoped), "prod", "/proxies");
        assert_eq!(
            denied.map(|resp| resp.status()),
            Some(StatusCode::FORBIDDEN)
        );

        // Present-but-empty claim (operator assigned no namespaces) denies all.
        let empty_set = AllowedNamespaces::claimed(std::collections::HashSet::new());
        let denied = enforce_namespace_claim(&actor(empty_set), "ferrum", "/proxies");
        assert_eq!(
            denied.map(|resp| resp.status()),
            Some(StatusCode::FORBIDDEN)
        );

        // Admin parser semantics: is_present tracks the claim, not a
        // server-derived ceiling (admin has none).
        assert!(!AllowedNamespaces::empty().is_present());
        assert!(AllowedNamespaces::claimed(std::collections::HashSet::new()).is_present());
    }

    #[test]
    fn list_namespaces_claim_filter_is_fail_closed() {
        use crate::grpc::auth::AllowedNamespaces;

        let actor = |allowed: AllowedNamespaces| AuditActor {
            sub: "tester".to_string(),
            role: AdminRole::Viewer,
            allowed_namespaces: allowed,
            key_tier: crate::admin::jwt_auth::AdminKeyTier::Primary,
            namespace_ceiling: None,
        };
        let names = vec![
            "alpha".to_string(),
            "ferrum".to_string(),
            "zeta".to_string(),
        ];

        assert_eq!(
            filter_listed_namespaces(false, &actor(AllowedNamespaces::empty()), names.clone()),
            names
        );

        let mut set = std::collections::HashSet::new();
        set.insert("zeta".to_string());
        assert_eq!(
            filter_listed_namespaces(true, &actor(AllowedNamespaces::claimed(set)), names.clone()),
            vec!["zeta".to_string()]
        );
        assert!(
            filter_listed_namespaces(true, &actor(AllowedNamespaces::empty()), names).is_empty(),
            "a token with no ns claim must not see any registry names"
        );
    }

    #[test]
    fn unpaginated_response_applies_default_page_size() {
        let uri: hyper::Uri = "/proxies".parse().unwrap();
        let pagination = parse_pagination(&uri).expect("no query string is valid");
        let items = (0..150).collect::<Vec<_>>();

        let response = paginate_response(&items, &pagination);

        // An omitted limit applies the 100-item default instead of returning
        // the whole collection (GET /backup is the full-export mechanism).
        assert_eq!(response["data"].as_array().unwrap().len(), 100);
        assert_eq!(response["pagination"]["limit"], 100);
        assert_eq!(response["pagination"]["total"], 150);
        assert_eq!(pagination.query_limit_i64(), 100);
    }

    #[test]
    fn explicit_limit_still_caps_response() {
        let uri: hyper::Uri = "/proxies?limit=25&offset=10".parse().unwrap();
        let pagination = parse_pagination(&uri).expect("valid pagination");
        let items = (0..150).collect::<Vec<_>>();

        let response = paginate_response(&items, &pagination);

        assert_eq!(response["data"].as_array().unwrap().len(), 25);
        assert_eq!(response["pagination"]["offset"], 10);
        assert_eq!(response["pagination"]["limit"], 25);
        assert_eq!(pagination.query_limit_i64(), 25);
        assert_eq!(pagination.query_offset_i64(), 10);
    }

    #[test]
    fn in_memory_pagination_maps_only_the_selected_page() {
        use std::cell::Cell;

        let uri: hyper::Uri = "/proxies?limit=2&offset=10".parse().unwrap();
        let pagination = parse_pagination(&uri).expect("valid pagination");
        let mapped = Cell::new(0);

        let response = paginate_mapped_response(0..150, &pagination, |item| {
            mapped.set(mapped.get() + 1);
            json!(item)
        });

        assert_eq!(mapped.get(), 2, "only page items may be mapped/redacted");
        assert_eq!(response["data"], json!([10, 11]));
        assert_eq!(response["pagination"]["offset"], 10);
        assert_eq!(response["pagination"]["limit"], 2);
        assert_eq!(response["pagination"]["total"], 150);
    }

    #[test]
    fn pagination_limit_zero_uses_default_and_large_values_cap() {
        let uri: hyper::Uri = "/proxies?limit=0".parse().unwrap();
        let pagination = parse_pagination(&uri).expect("limit=0 keeps default meaning");
        assert_eq!(pagination.query_limit_i64(), DEFAULT_PAGE_SIZE as i64);

        let uri: hyper::Uri = "/proxies?limit=5000".parse().unwrap();
        let pagination = parse_pagination(&uri).expect("above-max limit caps");
        assert_eq!(pagination.query_limit_i64(), MAX_PAGE_SIZE as i64);
    }

    #[test]
    fn pagination_rejects_malformed_and_overflowing_values() {
        for uri in [
            "/proxies?offset=abc",
            "/proxies?offset=-1",
            "/proxies?offset=1.5",
            "/proxies?limit=abc",
            "/proxies?limit=-1",
            // i64::MAX + 1 wrapped negative in the old `as i64` cast and
            // became a huge MongoDB u64 skip.
            "/proxies?offset=9223372036854775808",
            // usize::MAX / u64::MAX likewise exceeds the backend-safe range.
            "/proxies?offset=18446744073709551615",
            "/proxies?limit=184467440737095516160",
        ] {
            let uri: hyper::Uri = uri.parse().unwrap();
            let Err(response) = parse_pagination(&uri) else {
                panic!("malformed/overflowing input must be rejected: {uri}");
            };
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "malformed input must be rejected with 400: {uri}"
            );
        }
    }

    #[test]
    fn pagination_offset_at_i64_max_is_backend_safe() {
        let uri: hyper::Uri = "/proxies?offset=9223372036854775807".parse().unwrap();
        let pagination = parse_pagination(&uri).expect("i64::MAX offset is backend-safe");
        assert_eq!(pagination.query_offset_i64(), i64::MAX);
    }

    #[test]
    fn parse_chargeback_format_requires_exact_format_parameter() {
        assert_eq!(
            parse_chargeback_format(Some("xformat=json")).expect("xformat must be ignored"),
            ChargebackFormat::Prometheus
        );
        assert_eq!(
            parse_chargeback_format(Some("format=json")).expect("json accepted"),
            ChargebackFormat::Json
        );
        assert!(
            parse_chargeback_format(Some("format=jsonish")).is_err(),
            "unsupported format values must be rejected"
        );
    }

    #[test]
    fn normalize_credential_set_accepts_object_or_object_array() {
        assert_eq!(
            normalize_credential_set(json!({"key": "one"})).unwrap(),
            json!([{"key": "one"}])
        );
        assert_eq!(
            normalize_credential_set(json!([{"key": "one"}, {"key": "two"}])).unwrap(),
            json!([{"key": "one"}, {"key": "two"}])
        );
        assert!(normalize_credential_set(json!([])).is_err());
        assert!(normalize_credential_set(json!(["not-object"])).is_err());
        assert!(normalize_credential_set(json!("not-object")).is_err());
    }

    #[test]
    fn tls_route_required_role_preserves_tls_security_boundary() {
        let operator_allowed = [
            (Method::GET, vec!["admin", "tls", "inventory"]),
            (Method::GET, vec!["admin", "tls", "events"]),
            (Method::GET, vec!["admin", "tls", "certificates"]),
            (
                Method::GET,
                vec!["admin", "tls", "certificates", "edge-cert"],
            ),
            (Method::POST, vec!["admin", "tls", "validate"]),
            (Method::POST, vec!["admin", "tls", "rotate", "backend_tls"]),
        ];
        for (method, route) in operator_allowed {
            assert_eq!(
                tls_route_required_role(&method, &route),
                Some(AdminRole::Operator),
                "{method} /{} should allow operator role",
                route.join("/")
            );
        }

        let admin_only = [
            (Method::POST, vec!["admin", "tls", "certificates"]),
            (
                Method::PUT,
                vec!["admin", "tls", "certificates", "edge-cert"],
            ),
            (
                Method::DELETE,
                vec!["admin", "tls", "certificates", "edge-cert"],
            ),
            (Method::POST, vec!["admin", "tls", "ca-bundles"]),
            (
                Method::PUT,
                vec!["admin", "tls", "ca-bundles", "internal-ca"],
            ),
            (
                Method::DELETE,
                vec!["admin", "tls", "ca-bundles", "internal-ca"],
            ),
            (Method::POST, vec!["admin", "tls", "crls"]),
            (Method::PUT, vec!["admin", "tls", "crls", "edge-crl"]),
            (Method::DELETE, vec!["admin", "tls", "crls", "edge-crl"]),
            (Method::POST, vec!["admin", "tls", "ocsp-responses"]),
            (
                Method::PUT,
                vec!["admin", "tls", "ocsp-responses", "edge-ocsp"],
            ),
            (
                Method::DELETE,
                vec!["admin", "tls", "ocsp-responses", "edge-ocsp"],
            ),
            (Method::POST, vec!["admin", "tls", "jwks"]),
            (Method::PUT, vec!["admin", "tls", "jwks", "edge-jwks"]),
            (Method::DELETE, vec!["admin", "tls", "jwks", "edge-jwks"]),
            (Method::POST, vec!["admin", "tls", "acme", "certificates"]),
            (
                Method::PUT,
                vec!["admin", "tls", "acme", "certificates", "edge-cert"],
            ),
            (
                Method::DELETE,
                vec!["admin", "tls", "acme", "certificates", "edge-cert"],
            ),
            (Method::POST, vec!["admin", "tls", "acme", "orders"]),
            (
                Method::POST,
                vec!["admin", "tls", "acme", "orders", "edge-order", "finalize"],
            ),
            (
                Method::DELETE,
                vec!["admin", "tls", "acme", "orders", "edge-order"],
            ),
            (
                Method::POST,
                vec!["admin", "tls", "acme", "renew", "edge-cert"],
            ),
        ];
        let operator = AuditActor {
            sub: "operator".to_string(),
            role: AdminRole::Operator,
            allowed_namespaces: crate::grpc::auth::AllowedNamespaces::empty(),
            key_tier: crate::admin::jwt_auth::AdminKeyTier::Primary,
            namespace_ceiling: None,
        };
        let admin = AuditActor {
            sub: "admin".to_string(),
            role: AdminRole::Admin,
            allowed_namespaces: crate::grpc::auth::AllowedNamespaces::empty(),
            key_tier: crate::admin::jwt_auth::AdminKeyTier::Primary,
            namespace_ceiling: None,
        };
        for (method, route) in admin_only {
            let required = tls_route_required_role(&method, &route);
            assert_eq!(
                required,
                Some(AdminRole::Admin),
                "{method} /{} should require admin role",
                route.join("/")
            );
            assert_eq!(
                require_admin_role(&operator, required.unwrap()).map(|response| response.status()),
                Some(StatusCode::FORBIDDEN),
                "operator must be forbidden for {method} /{}",
                route.join("/")
            );
            assert!(
                require_admin_role(&admin, required.unwrap()).is_none(),
                "admin must pass the role gate for {method} /{}",
                route.join("/")
            );
        }
    }

    #[test]
    fn tls_audit_descriptor_uses_acted_on_and_created_resource_ids() {
        let created = json!({"id": "generated-order"});
        let (_, _, create_id) = tls_mutation_audit_descriptor(
            &Method::POST,
            &["admin", "tls", "acme", "orders"],
            Some(&created),
        )
        .expect("ACME order create should be audited");
        assert_eq!(create_id, "generated-order");

        let (_, _, finalize_id) = tls_mutation_audit_descriptor(
            &Method::POST,
            &["admin", "tls", "acme", "orders", "edge-order", "finalize"],
            None,
        )
        .expect("ACME order finalize should be audited");
        assert_eq!(finalize_id, "edge-order");

        let rotated =
            json!({"accepted": true, "requested_surface": "frontend", "surface": "frontend_tls"});
        let (_, _, rotate_id) = tls_mutation_audit_descriptor(
            &Method::POST,
            &["admin", "tls", "rotate", "frontend"],
            Some(&rotated),
        )
        .expect("TLS rotation should be audited");
        assert_eq!(rotate_id, "frontend_tls");
    }

    #[test]
    fn parse_short_duration_accepts_suffix_units() {
        assert_eq!(
            parse_short_duration("30s").unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            parse_short_duration("5m").unwrap(),
            Duration::from_secs(300)
        );
        assert_eq!(
            parse_short_duration("1h").unwrap(),
            Duration::from_secs(3600)
        );
        // Bare integer is treated as seconds — keeps backwards compatibility
        // with `?window=300`-style queries.
        assert_eq!(parse_short_duration("42").unwrap(), Duration::from_secs(42));
    }

    #[test]
    fn parse_short_duration_rejects_bad_input() {
        assert!(parse_short_duration("").is_err());
        assert!(parse_short_duration("m").is_err());
        assert!(parse_short_duration("5x").is_err());
        // Fractional seconds — operator should pick a coarser bucket.
        assert!(parse_short_duration("1.5s").is_err());
        assert!(parse_short_duration("abc").is_err());
    }

    #[test]
    fn parse_mesh_policy_denies_query_defaults_when_absent() {
        let (window, limit) = parse_mesh_policy_denies_query(None).unwrap();
        assert_eq!(window, MESH_POLICY_DENIES_DEFAULT_WINDOW);
        assert_eq!(limit, MESH_POLICY_DENIES_DEFAULT_LIMIT);
    }

    #[test]
    fn parse_mesh_policy_denies_query_honours_overrides() {
        let (window, limit) = parse_mesh_policy_denies_query(Some("window=15m&limit=200")).unwrap();
        assert_eq!(window, Duration::from_secs(15 * 60));
        assert_eq!(limit, 200);
    }

    #[test]
    fn parse_mesh_policy_denies_query_rejects_window_over_cap() {
        let err =
            parse_mesh_policy_denies_query(Some("window=2h")).expect_err("2h must exceed cap");
        assert!(err.contains("window exceeds"));
    }

    #[test]
    fn parse_mesh_policy_denies_query_rejects_zero_window() {
        let err =
            parse_mesh_policy_denies_query(Some("window=0s")).expect_err("zero window not allowed");
        assert!(err.contains("window must be > 0"));
    }

    #[test]
    fn parse_mesh_policy_denies_query_rejects_limit_over_cap() {
        let err =
            parse_mesh_policy_denies_query(Some("limit=99999")).expect_err("99999 must exceed cap");
        assert!(err.contains("limit exceeds"));
    }

    #[test]
    fn parse_mesh_policy_denies_query_ignores_unknown_params() {
        // Future-proof: a new `rule=` filter must not 4xx older deployments.
        let (window, limit) = parse_mesh_policy_denies_query(Some("rule=foo&window=10m")).unwrap();
        assert_eq!(window, Duration::from_secs(600));
        assert_eq!(limit, MESH_POLICY_DENIES_DEFAULT_LIMIT);
    }

    #[test]
    fn normalize_restore_payload_timestamps_sets_uniform_updated_at() {
        // `Proxy`, `Consumer`, `PluginConfig`, and `Upstream` do not impl
        // `Default`, so build the test payload through serde — the domain
        // structs already carry `#[serde(default)]` on every field we don't
        // care about for this test.
        let old = UtcTimestamp::now()
            .checked_sub(::time::SignedDuration::days(90))
            .unwrap();
        let restored_at = UtcTimestamp::now();
        let old_ts = old.to_rfc3339();
        let payload_json = serde_json::json!({
            "proxies": [{
                "id": "p1",
                "updated_at": old_ts,
                "backend_host": "example.test",
                "backend_port": 8080,
            }],
            "consumers": [{
                "id": "c1",
                "username": "alice",
                "updated_at": old_ts,
            }],
            "plugin_configs": [{
                "id": "pc1",
                "plugin_name": "noop",
                "scope": "global",
                "updated_at": old_ts,
            }],
            "upstreams": [{
                "id": "u1",
                "name": "u1",
                "targets": [],
                "updated_at": old_ts,
            }],
        });
        let mut payload: RestorePayload = serde_json::from_value(payload_json)
            .expect("test RestorePayload deserializes from minimal JSON");

        normalize_restore_payload_timestamps(&mut payload, restored_at);

        assert_eq!(payload.proxies[0].updated_at, restored_at);
        assert_eq!(payload.consumers[0].updated_at, restored_at);
        assert_eq!(payload.plugin_configs[0].updated_at, restored_at);
        assert_eq!(payload.upstreams[0].updated_at, restored_at);
    }
}
